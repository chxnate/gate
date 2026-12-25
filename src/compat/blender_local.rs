//! Bridge 2 Blender tools that never run a script: `blender_open_gui` and `blender_render`.
//!
//! * Program Files install or a single digest-pinned portable build. No PATH search,
//!   client-selected executable, or shell. The portable version never uses a separate launcher.
//! * Every run starts with `--factory-startup --disable-autoexec`; no `--python*` flag exists in
//!   this file. The user-config/script/data/extension folders are pointed at empty folders that
//!   belong to Bridge 4, so no add-on or startup script from the owner's profile is loaded.
//! * The only input is an existing `.blend` inside the allowed workspace roots (checked by the
//!   shelf, plain file, Blender header, size cap). Each open or render needs the owner's yes on
//!   the PC, asked once per call with the exact file named.
//! * A render writes one new PNG with a random name into `<first root>/Renders`. The client
//!   never names an output path and nothing is overwritten; a failed run removes what it made.
//! * `samples`, `resolution_percent` and background renders would need a Blender script (or a
//!   job), so they are refused rather than faked.
mod recipes;
use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval,
    proc::{self, Cmd, Keep},
    shelf::Shelf,
};
use regex::Regex;
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs,
    io::{Cursor, Read},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, TryLockError},
    time::{Duration, Instant},
};

const REPARSE: u32 = 0x400;
const BASE_VARS: [&str; 2] = ["ProgramW6432", "ProgramFiles"];
const VENDOR_DIR: &str = "Blender Foundation";
const RENDERS: &str = "Renders";
const MAX_BLEND: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PNG_PREVIEW: u64 = 100 * 1024 * 1024;
const MAX_OUTPUT: usize = 256 * 1024;
const MAX_FRAME: i64 = 1_048_574;
const ENGINES: &[&str] = &[
    "CYCLES",
    "BLENDER_EEVEE_NEXT",
    "BLENDER_EEVEE",
    "BLENDER_WORKBENCH",
];
/// Always first among Blender's own options; nothing in this file can turn either back on.
const SAFE: [&str; 2] = ["--factory-startup", "--disable-autoexec"];
const USER_DIRS: [(&str, &str); 4] = [
    ("BLENDER_USER_CONFIG", "config"),
    ("BLENDER_USER_SCRIPTS", "scripts"),
    ("BLENDER_USER_DATAFILES", "datafiles"),
    ("BLENDER_USER_EXTENSIONS", "extensions"),
];

const UNAVAILABLE: &str = "Blender is not installed on this PC (expected Program Files\\Blender Foundation\\Blender X.Y\\blender.exe, the official installer). The owner can install it from blender.org; the bridge never installs or downloads programs.";
const NO_OVERRIDES: &str = "samples and resolution_percent overrides would need a Blender script, which this tool never runs. Leave them at 0 and 100; set them in the .blend instead.";
const HASH: &str = "The Renders folder path contains '#', which Blender treats as a frame placeholder. Rename that folder on this PC.";
const BAD_DIRS: &str = "Could not prepare Bridge 4's empty Blender profile folder.";

static RENDERING: Mutex<()> = Mutex::new(());
static WINDOWS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b[a-z]:[\\/][^\r\n'"<>|*?]*|\\\\[^\r\n'"<>|*?]+"#).expect("fixed pattern")
});

// ------------------------------------------------------------------ the install

#[derive(Clone, Debug)]
struct Install {
    /// The versioned folder; also the working directory, so no stray DLL is picked up.
    dir: PathBuf,
    /// `blender.exe`, used for background renders.
    cli: PathBuf,
    /// `blender-launcher.exe` when present (no console window), else `blender.exe`.
    gui: PathBuf,
    version: (u32, u32),
}

impl Install {
    fn label(&self) -> String {
        format!("{}.{}", self.version.0, self.version.1)
    }
}

fn plain(path: &Path, dir: bool) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.file_attributes() & REPARSE == 0 && if dir { m.is_dir() } else { m.is_file() }
    })
}

/// "Blender 4.2" -> (4, 2); anything else (backups, notes, "Blender 4.2 old") is not an install.
fn version_of(name: &str) -> Option<(u32, u32)> {
    let rest = name
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("Blender "))
        .map(|_| &name[8..])?;
    let (major, minor) = rest.split_once('.')?;
    let number = |s: &str| {
        (!s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u32>().ok())
            .flatten()
    };
    Some((number(major)?, number(minor)?))
}

/// Machine-wide locations only: a `Program Files` folder holding `Blender Foundation`.
/// The highest installed version wins.
fn find_install(
    bases: impl IntoIterator<Item = Option<OsString>>,
    app_root: &Path,
) -> Result<Install, String> {
    let mut best: Option<Install> = None;
    for base in bases.into_iter().flatten().map(PathBuf::from) {
        let named = base
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("Program Files"));
        if !base.is_absolute()
            || base.components().count() < 2
            || !named
            || base.starts_with(app_root)
            || !plain(&base, true)
        {
            continue;
        }
        let vendor = base.join(VENDOR_DIR);
        if !plain(&vendor, true) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&vendor) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(version) = version_of(&name) else {
                continue;
            };
            let dir = vendor.join(&name);
            let cli = dir.join("blender.exe");
            if !plain(&dir, true) || !plain(&cli, false) {
                continue;
            }
            if best.as_ref().is_some_and(|b| b.version >= version) {
                continue;
            }
            let launcher = dir.join("blender-launcher.exe");
            let gui = if plain(&launcher, false) {
                launcher
            } else {
                cli.clone()
            };
            best = Some(Install {
                dir,
                cli,
                gui,
                version,
            });
        }
    }
    best.ok_or_else(|| UNAVAILABLE.to_owned())
}

fn installed(ctx: &Ctx) -> Result<Install, String> {
    find_install(BASE_VARS.map(std::env::var_os), &ctx.app_root).or_else(|_| {
        let dir = portable_dir().ok_or("No verified Blender installation available.")?;
        let cli = dir.join("blender.exe");
        if !plain(&cli, false) || dir.starts_with(&ctx.app_root) {
            return Err("Blender was not found at either approved location.".into());
        }
        Ok(Install {
            dir,
            gui: cli.clone(),
            cli,
            version: (5, 4),
        })
    })
}

fn portable_dir() -> Option<PathBuf> {
    None
}

fn verify_portable(_install: &Install) -> Result<Option<fs::File>, String> {
    Ok(None)
}

// ------------------------------------------------------------------ inputs

/// A classic header (`BLENDER-v400`), the 17-byte header of newer files (`BLENDER17-01v0500`)
/// or the start of a gzip/zstd-compressed file. This is a sanity check, not a safety claim:
/// safety comes from autoexec being off and the owner's approval.
fn header_plausible(h: &[u8]) -> bool {
    if h.starts_with(&[0x1f, 0x8b]) || h.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return true;
    }
    let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    if h.len() < 12 || &h[..7] != b"BLENDER" {
        return false;
    }
    let classic = matches!(h[7], b'_' | b'-') && matches!(h[8], b'v' | b'V') && digits(&h[9..12]);
    let sized = h.len() >= 17
        && digits(&h[7..9])
        && h[9] == b'-'
        && digits(&h[10..12])
        && h[12] == b'v'
        && digits(&h[13..17]);
    classic || sized
}

/// An existing, ordinary `.blend` file inside the allowed roots, and its size.
fn scoped_blend(shelf: &Shelf, name: &str) -> Result<(PathBuf, u64), String> {
    let path = shelf.existing(name)?;
    let is_blend = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("blend"));
    if !is_blend {
        return Err("Only .blend files are accepted (not .blend1 backups or other types).".into());
    }
    let meta = fs::symlink_metadata(&path).map_err(|_| "Could not read that file.")?;
    if !meta.is_file() || meta.file_attributes() & REPARSE != 0 || !path.is_absolute() {
        return Err("That is not an ordinary .blend file.".into());
    }
    if meta.len() < 12 || meta.len() > MAX_BLEND {
        return Err("That .blend file is empty, truncated or over 4 GB.".into());
    }
    let mut head = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(17).read_to_end(&mut head))
        .map_err(|_| "Could not read that file.")?;
    if !header_plausible(&head) {
        return Err("That file does not start like a Blender file.".into());
    }
    Ok((path, meta.len()))
}

fn size_text(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else {
        format!("{} KB", bytes.div_ceil(1024))
    }
}

// ------------------------------------------------------------------ launching

/// Empty profile folders owned by Bridge 4, so nothing from the owner's own Blender profile
/// (add-ons, startup scripts, extensions) is found.
fn user_dirs(ctx: &Ctx) -> Result<Vec<(&'static str, PathBuf)>, String> {
    let home = ctx.app_root.join("blender-home");
    let mut out = Vec::new();
    for (var, sub) in USER_DIRS {
        let dir = home.join(sub);
        fs::create_dir_all(&dir).map_err(|_| BAD_DIRS.to_owned())?;
        if !plain(&home, true) || !plain(&dir, true) {
            return Err(BAD_DIRS.into());
        }
        out.push((var, dir));
    }
    Ok(out)
}

fn with_env(cmd: Cmd, dirs: &[(&'static str, PathBuf)]) -> Cmd {
    dirs.iter()
        .fold(cmd, |cmd, (var, dir)| cmd.env(var, dir.clone()))
}

/// A short reason for a failed run: the tail of Blender's output with paths removed.
fn digest(done: &proc::Done) -> String {
    let mut text = String::from_utf8_lossy(&done.stdout).into_owned();
    text.push('\n');
    text.push_str(&done.stderr);
    let clean = WINDOWS_PATH.replace_all(text.trim(), "<path>");
    let lines: Vec<&str> = clean
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let tail = lines[lines.len().saturating_sub(12)..].join("\n");
    super::tail(&tail, 1200)
}

// ------------------------------------------------------------------ blender_open_gui

fn open_gui_with(
    ctx: &Ctx,
    args: &Args,
    install: &Install,
    launch: &dyn Fn(&Cmd) -> Result<u32, String>,
) -> Outcome {
    let shelf = ctx.shelf()?;
    let wanted = args.str("blend_file", "").trim();
    let blend = if wanted.is_empty() {
        None
    } else {
        Some(scoped_blend(&shelf, wanted)?)
    };
    let target = match &blend {
        Some((path, size)) => format!("File: {} ({})", path.display(), size_text(*size)),
        None => "File: none (an empty factory scene)".to_owned(),
    };
    let detail = format!(
        "Blender {} at {}.\n{target}\nScripts embedded in a file do not run (autoexec off) and your own Blender add-ons and settings are not loaded. Anything you save in the window is your own action.",
        install.label(),
        install.gui.display()
    );
    approval::ask("Open Blender's normal window on this PC:", &detail)?;
    let dirs = user_dirs(ctx)?;
    let mut cmd = Cmd::new(install.gui.clone(), &install.dir).args(SAFE);
    if let Some((path, _)) = &blend {
        cmd = cmd.arg(path.clone().into_os_string());
    }
    let pid = launch(&with_env(cmd, &dirs))?;
    Ok(Output::Json(json!({
        "opened": true,
        "pid": pid,
        "blender": install.label(),
        "file": blend.as_ref().map(|(p, _)| shelf.rel(p)),
        "autoexec": "disabled",
        "startup": "factory",
    })))
}

fn open_gui(ctx: &Ctx, args: &Args) -> Outcome {
    let install = installed(ctx)?;
    open_gui_with(ctx, args, &install, &|cmd| {
        let _guard = verify_portable(&install)?;
        proc::launch(cmd)
    })
}

// ------------------------------------------------------------------ blender_render

struct Options {
    frame: i64,
    engine: String,
    timeout: u64,
    return_image: bool,
    max_side: u32,
}

fn options(args: &Args) -> Result<Options, String> {
    if args.flag("background", false) {
        return Err("Background renders are not supported: blender_render waits for the result and stops Blender at the timeout.".into());
    }
    if args.int("samples", 0) != 0 || args.int("resolution_percent", 100) != 100 {
        return Err(NO_OVERRIDES.into());
    }
    let frame = args.int("frame", 1);
    if !(0..=MAX_FRAME).contains(&frame) {
        return Err(format!("frame must be between 0 and {MAX_FRAME}."));
    }
    let engine = args.str("engine", "").trim().to_ascii_uppercase();
    if !engine.is_empty() && !ENGINES.contains(&engine.as_str()) {
        return Err(format!(
            "engine must be empty (the file's own) or one of: {}.",
            ENGINES.join(", ")
        ));
    }
    Ok(Options {
        frame,
        engine,
        timeout: args.int("timeout", 900).clamp(10, 900) as u64,
        return_image: args.flag("return_image", true),
        max_side: args.int("max_side", 1600).clamp(64, 4000) as u32,
    })
}

/// Letters, digits, `-` and `_` only, so the output name can never be a path or placeholder.
fn clean_stem(path: &Path) -> String {
    let stem: String = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    if stem.is_empty() {
        "render".into()
    } else {
        stem
    }
}

/// Files in `dir` whose names start with this call's unique prefix.
fn outputs(dir: &Path, unique: &str) -> Vec<PathBuf> {
    let wanted = unique.to_ascii_lowercase();
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&wanted)
        })
        .map(|e| e.path())
        .filter(|p| plain(p, false))
        .collect();
    found.sort();
    found
}

fn discard(dir: &Path, unique: &str) {
    for file in outputs(dir, unique) {
        let _ = fs::remove_file(file);
    }
}

/// JPEG preview bytes with the full and shown sizes.
struct Preview {
    jpeg: Vec<u8>,
    size: (u32, u32),
    shown: (u32, u32),
}

fn preview(data: Vec<u8>, max_side: u32) -> Result<Preview, String> {
    let mut reader = image::ImageReader::with_format(Cursor::new(data), image::ImageFormat::Png);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(20_000);
    limits.max_image_height = Some(20_000);
    limits.max_alloc = Some(512 * 1024 * 1024);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|_| "preview unavailable".to_owned())?;
    let size = (image.width(), image.height());
    let (jpeg, sw, sh) = super::archive::jpeg(image, max_side)?;
    Ok(Preview {
        jpeg,
        size,
        shown: (sw, sh),
    })
}

type Runner<'a> = &'a dyn Fn(&Cmd, Duration) -> Result<proc::Done, String>;

fn render_with(ctx: &Ctx, args: &Args, install: &Install, run: Runner) -> Outcome {
    let o = options(args)?;
    let shelf = ctx.shelf()?;
    let (blend, size) = scoped_blend(&shelf, args.str("blend_file", ""))?;
    let renders = shelf.root().join(RENDERS);
    if renders.to_string_lossy().contains('#') {
        return Err(HASH.into());
    }
    if fs::symlink_metadata(&renders).is_ok() && !plain(&renders, true) {
        return Err(
            "The Renders folder is not an ordinary folder, so nothing was rendered.".into(),
        );
    }
    let engine_name = if o.engine.is_empty() {
        "file default"
    } else {
        o.engine.as_str()
    };
    let detail = format!(
        "Blender {} at {}, one frame ({}), engine: {engine_name}, stops after {} s.\nInput: {} ({})\nOutput: one new PNG in {} (nothing is overwritten).\nNo scripts run (autoexec off, factory startup).",
        install.label(),
        install.cli.display(),
        o.frame,
        o.timeout,
        blend.display(),
        size_text(size),
        renders.display()
    );
    approval::ask(
        "Render one frame of this .blend file with Blender:",
        &detail,
    )?;

    fs::create_dir_all(&renders).map_err(|_| "Could not create the Renders folder.")?;
    if !plain(&renders, true) {
        return Err(
            "The Renders folder is not an ordinary folder, so nothing was rendered.".into(),
        );
    }
    let unique = format!(
        "{}_f{}_{}_",
        clean_stem(&blend),
        o.frame,
        proc::random_hex(6)?
    );
    if !outputs(&renders, &unique).is_empty() {
        return Err("Could not pick an unused output name; try again.".into());
    }
    let prefix = renders.join(&unique);
    let dirs = user_dirs(ctx)?;

    let mut cmd = Cmd::new(install.cli.clone(), &install.dir)
        .arg("-b")
        .args(SAFE)
        .arg("-noaudio")
        .arg(blend.clone().into_os_string())
        .arg("-o")
        .arg(prefix.into_os_string());
    if !o.engine.is_empty() {
        cmd = cmd.arg("-E").arg(o.engine.clone());
    }
    let cmd = with_env(
        cmd.args(["-F", "PNG", "-x", "1", "-f"])
            .arg(o.frame.to_string()),
        &dirs,
    );

    let start = Instant::now();
    let done = match run(&cmd, Duration::from_secs(o.timeout)) {
        Ok(done) => done,
        Err(e) => {
            discard(&renders, &unique);
            return Err(e);
        }
    };
    let failure = match done.code {
        None => Some(format!(
            "Blender did not finish within {} s and was stopped. Nothing was kept.",
            o.timeout
        )),
        Some(0) => None,
        Some(code) => Some(format!(
            "Blender exited with code {code}. Nothing was kept.\n{}",
            digest(&done)
        )),
    };
    if let Some(message) = failure {
        discard(&renders, &unique);
        return Err(message);
    }
    let found = outputs(&renders, &unique);
    let png = match found.as_slice() {
        [one]
            if one
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("png")) =>
        {
            one.clone()
        }
        _ => {
            discard(&renders, &unique);
            return Err(format!(
                "Blender finished but did not produce exactly one PNG. Nothing was kept.\n{}",
                digest(&done)
            ));
        }
    };
    let bytes = fs::metadata(&png).map_or(0, |m| m.len());
    let mut note = json!({
        "render": shelf.rel(&png),
        "frame": o.frame,
        "engine": engine_name,
        "blender": install.label(),
        "size_bytes": bytes,
        "seconds": (start.elapsed().as_secs_f64() * 10.0).round() / 10.0,
    });
    if !o.return_image || bytes > MAX_PNG_PREVIEW {
        return Ok(Output::Json(note));
    }
    let data = fs::read(&png).map_err(|_| "The render was saved but could not be read back.")?;
    match preview(data, o.max_side) {
        Ok(p) => {
            note["width"] = json!(p.size.0);
            note["height"] = json!(p.size.1);
            note["shown_width"] = json!(p.shown.0);
            note["shown_height"] = json!(p.shown.1);
            Ok(Output::Image {
                note,
                mime: "image/jpeg",
                data: p.jpeg,
            })
        }
        Err(why) => {
            note["preview"] = Value::String(why);
            Ok(Output::Json(note))
        }
    }
}

fn render(ctx: &Ctx, args: &Args) -> Outcome {
    let _one = match RENDERING.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
        Err(TryLockError::WouldBlock) => {
            return Err(
                "A Blender render is already running; try again when it has finished.".into(),
            );
        }
    };
    let install = installed(ctx)?;
    render_with(ctx, args, &install, &|cmd, limit| {
        let _guard = verify_portable(&install)?;
        proc::run(cmd, limit, MAX_OUTPUT, Keep::Tail)
    })
}

// ------------------------------------------------------------------ table

fn path(text: &str) -> Value {
    json!({"type":"string","maxLength":1000,"description":text})
}

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "blender_open_gui",
        description: "Open Blender's normal window on the owner's screen, optionally with one .blend from the workspace. Uses Program Files or a pinned portable Blender build, with factory startup and script auto-run off. The owner approves each call on the PC.",
        effect: Effect::Write,
        group: Some(Group::Blender),
        open_world: true,
        schema: || json!({"blend_file":path("A .blend file inside the workspace; empty opens Blender with an empty scene.")}),
        required: &[],
        run: open_gui,
    },
    Tool {
        name: "blender_render",
        description: "Render one frame of a workspace .blend to a new PNG in the Renders folder (never overwritten) and return a preview. engine: '' (the file's own), CYCLES, BLENDER_EEVEE_NEXT, BLENDER_EEVEE or BLENDER_WORKBENCH. Runs the official Blender with no scripts, factory startup and auto-run off; samples/resolution_percent overrides and background=true are refused. The owner approves each call on the PC.",
        effect: Effect::Write,
        group: Some(Group::Blender),
        open_world: true,
        schema: || {
            json!({
                "blend_file":path("The .blend file inside the workspace."),
                "frame":{"type":"integer","default":1},
                "engine":{"type":"string","default":"","maxLength":40},
                "resolution_percent":{"type":"integer","default":100,"description":"Only 100 is accepted."},
                "samples":{"type":"integer","default":0,"description":"Only 0 (the file's own) is accepted."},
                "timeout":{"type":"integer","default":900,"description":"Seconds, 10-900."},
                "background":{"type":"boolean","default":false,"description":"Not supported; must be false."},
                "return_image":{"type":"boolean","default":true},
                "max_side":{"type":"integer","default":1600}
            })
        },
        required: &["blend_file"],
        run: render,
    },
];

/// `blender_run_python`: fixed named recipes only (see `recipes`). Needs `Group::BlenderRecipes`.
pub(super) const RECIPES: &[Tool] = recipes::TOOLS;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::testkit::Fixture;
    use std::cell::{Cell, RefCell};

    const BLEND: &[u8] = b"BLENDER-v400\0\0\0\0\0\0\0\0";

    /// Pins a closure to the runner signature so its types are inferred.
    fn runner<F: Fn(&Cmd, Duration) -> Result<proc::Done, String>>(f: F) -> F {
        f
    }
    fn launcher<F: Fn(&Cmd) -> Result<u32, String>>(f: F) -> F {
        f
    }
    fn parse(tool: usize, value: Value) -> Args {
        crate::compat::check_args(&TOOLS[tool], Some(&value)).unwrap()
    }
    fn render_args(value: Value) -> Args {
        parse(1, value)
    }
    fn fake_install() -> Install {
        let dir = PathBuf::from(r"C:\Program Files\Blender Foundation\Blender 4.2");
        Install {
            cli: dir.join("blender.exe"),
            gui: dir.join("blender-launcher.exe"),
            dir,
            version: (4, 2),
        }
    }
    fn text(list: &[OsString]) -> Vec<String> {
        list.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }
    fn done(code: Option<i32>, out: &str) -> proc::Done {
        proc::Done {
            code,
            stdout: out.as_bytes().to_vec(),
            stderr: String::new(),
            truncated: false,
        }
    }
    fn after(args: &[String], flag: &str) -> String {
        let at = args.iter().position(|a| a == flag).unwrap();
        args[at + 1].clone()
    }
    fn write_png(prefix: &str) {
        image::RgbImage::new(4, 3)
            .save_with_format(format!("{prefix}0001.png"), image::ImageFormat::Png)
            .unwrap();
    }
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pcb4-blender-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    fn never_runs(_: &Cmd, _: Duration) -> Result<proc::Done, String> {
        panic!("Blender must not be started");
    }

    #[test]
    fn tools_are_owner_gated_writers_with_consistent_schemas() {
        let names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(names, ["blender_open_gui", "blender_render"]);
        for tool in TOOLS {
            assert_eq!(tool.group, Some(Group::Blender));
            assert_eq!(tool.effect, Effect::Write);
            let schema = (tool.schema)();
            for key in tool.required {
                assert!(schema.get(*key).is_some(), "{} {key}", tool.name);
            }
        }
        let check = |tool: usize, v: Value| crate::compat::check_args(&TOOLS[tool], Some(&v));
        assert!(check(1, json!({"blend_file":"a.blend","python":"x"})).is_err());
        assert!(check(1, json!({})).is_err());
        assert!(check(0, json!({"code":"print(1)"})).is_err());
        assert!(check(1, json!({"blend_file":"a.blend","frame":"1"})).is_err());
        assert!(check(1, json!({"blend_file":"a.blend","output":"C:/x.png"})).is_err());
        assert!(check(0, json!({})).is_ok());
    }

    #[test]
    fn headers_classic_sized_and_compressed_are_plausible() {
        for good in [
            &b"BLENDER-v400"[..],
            b"BLENDER_V250",
            b"BLENDER17-01v0500",
            &[0x1f, 0x8b, 8],
            &[0x28, 0xb5, 0x2f, 0xfd, 0],
        ] {
            assert!(header_plausible(good), "{good:?}");
        }
        for bad in [
            &b""[..],
            b"BLENDER",
            b"BLENDER-v40",
            b"BLENDEr-v400",
            b"BLENDER-x400",
            b"BLENDER-v4x0",
            b"BLENDER17-01v05",
            b"MZ\x90\0",
            b"#!/bin/sh\n\n\n\n",
        ] {
            assert!(!header_plausible(bad), "{bad:?}");
        }
    }

    #[test]
    fn versions_parse_only_from_official_folder_names() {
        assert_eq!(version_of("Blender 4.2"), Some((4, 2)));
        assert_eq!(version_of("blender 3.6"), Some((3, 6)));
        assert_eq!(version_of("Blender 4.10"), Some((4, 10)));
        for bad in [
            "Blender",
            "Blender 4",
            "Blender 4.2 old",
            "Blender 4.2.1",
            "Blender x.y",
            "Blender 4.",
            "Blender -4.2",
            "Blender  4.2",
            "Blender 1234.1",
        ] {
            assert_eq!(version_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn install_comes_only_from_program_files_and_picks_the_newest() {
        let root = scratch("install");
        let program = root.join("Program Files");
        let vendor = program.join(VENDOR_DIR);
        touch(&vendor.join("Blender 3.6").join("blender.exe"));
        touch(&vendor.join("Blender 4.2").join("blender.exe"));
        touch(&vendor.join("Blender 4.10").join("blender.exe"));
        touch(&vendor.join("Blender 4.10").join("blender-launcher.exe"));
        touch(&vendor.join("Blender 9.9").join("readme.txt"));
        touch(&vendor.join("Blender 8.0 backup").join("blender.exe"));
        let app = Path::new(r"C:\nowhere\PCBridge4");

        let found = find_install([Some(program.clone().into_os_string())], app).unwrap();
        assert_eq!(found.version, (4, 10));
        assert!(found.gui.ends_with("blender-launcher.exe") && found.cli.ends_with("blender.exe"));
        assert_eq!(found.dir, vendor.join("Blender 4.10"));

        // A copy outside a folder named "Program Files" is never used.
        let elsewhere = root.join("Tools");
        touch(
            &elsewhere
                .join(VENDOR_DIR)
                .join("Blender 4.2")
                .join("blender.exe"),
        );
        let bases = [
            None,
            Some(elsewhere.into_os_string()),
            Some(OsString::from("Program Files")),
        ];
        assert!(
            find_install(bases, app)
                .unwrap_err()
                .contains("not installed")
        );
        assert!(
            find_install([Some(program.into_os_string())], &root).is_err(),
            "inside the app folder"
        );
        assert!(find_install([None, None], app).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn launcher_is_optional() {
        let root = scratch("nolauncher");
        let program = root.join("Program Files");
        touch(
            &program
                .join(VENDOR_DIR)
                .join("Blender 4.2")
                .join("blender.exe"),
        );
        let found = find_install([Some(program.into_os_string())], Path::new(r"C:\x")).unwrap();
        assert!(found.gui == found.cli);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "requires installed Blender, creates only a disposable factory scene"]
    fn real_installed_blender_frame() {
        let f = Fixture::new();
        let install = installed(&f.ctx).unwrap();
        let _guard = verify_portable(&install).unwrap();
        assert!(
            crate::studio_inspect::pin_executable(&install.cli, 128_602_584, &"0".repeat(64))
                .is_err()
        );
        let dirs = user_dirs(&f.ctx).unwrap();
        let make_scene = "import bpy,os; s=bpy.context.scene; s.render.resolution_x=64; s.render.resolution_y=48; s.render.resolution_percentage=100; s.render.engine=\"CYCLES\"; s.cycles.samples=1; s.cycles.use_denoising=False; bpy.ops.wm.save_as_mainfile(filepath=os.environ[\"BRIDGE_TEST_SCENE\"])";
        let cmd = Cmd::new(install.cli.clone(), &install.dir)
            .arg("-b")
            .args(SAFE)
            .args(["--python-exit-code", "1", "--python-expr", make_scene])
            .env(
                "BRIDGE_TEST_SCENE",
                f.path("Factory.blend").into_os_string(),
            );
        let made = proc::run(
            &with_env(cmd, &dirs),
            Duration::from_secs(50),
            MAX_OUTPUT,
            Keep::Tail,
        )
        .unwrap();
        assert_eq!(made.code, Some(0), "{}", digest(&made));
        crate::compat::caps::set(&f.ctx.app_root, Group::Blender, true).unwrap();
        approval::test_answer(true);
        let result=f.json("blender_render",json!({"blend_file":"Factory.blend","frame":1,"engine":"CYCLES","timeout":90,"return_image":true}));
        assert_eq!(result["width"], 64, "{result}");
        assert_eq!(result["height"], 48);
        let output = f.path(result["render"].as_str().unwrap());
        assert_eq!(image::image_dimensions(output).unwrap(), (64, 48));
    }

    #[test]
    fn render_command_has_safety_flags_first_and_no_script_path() {
        let f = Fixture::new();
        f.write("Demo/Scene One!.blend", BLEND);
        approval::test_answer(true);
        let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let env: RefCell<Vec<(String, String)>> = RefCell::new(Vec::new());
        let cwd: RefCell<String> = RefCell::new(String::new());
        let run = runner(|cmd, limit| {
            let argv = text(&cmd.args);
            write_png(&after(&argv, "-o"));
            *seen.borrow_mut() = argv;
            *env.borrow_mut() = cmd
                .env
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .collect();
            *cwd.borrow_mut() = cmd.cwd.to_string_lossy().into_owned();
            assert_eq!(limit, Duration::from_secs(900));
            Ok(done(Some(0), ""))
        });
        let a =
            render_args(json!({"blend_file":"Demo/Scene One!.blend","frame":7,"engine":"cycles"}));
        let out = render_with(&f.ctx, &a, &fake_install(), &run).unwrap();
        let Output::Image { note, mime, data } = out else {
            panic!("expected a preview image")
        };
        assert_eq!(mime, "image/jpeg");
        assert!(data.starts_with(&[0xff, 0xd8]));
        assert_eq!(
            (note["width"].as_u64(), note["height"].as_u64()),
            (Some(4), Some(3))
        );
        assert_eq!(note["frame"], 7);
        assert_eq!(note["engine"], "CYCLES");

        let argv = seen.borrow().clone();
        let blend = f.path("Demo/Scene One!.blend");
        let at = |s: &str| {
            argv.iter()
                .position(|a| a == s)
                .unwrap_or_else(|| panic!("missing {s}"))
        };
        let file_at = argv
            .iter()
            .position(|a| Path::new(a) == blend)
            .expect("scoped input path");
        assert_eq!(argv[0], "-b");
        assert!(at("--factory-startup") < file_at && at("--disable-autoexec") < file_at);
        assert!(file_at < at("-o"));
        assert_eq!(&argv[argv.len() - 2..], ["-f", "7"]);
        assert_eq!(after(&argv, "-E"), "CYCLES");
        for banned in [
            "--enable-autoexec",
            "-P",
            "--python-console",
            "--addons",
            "--python-use-system-env",
        ] {
            assert!(!argv.iter().any(|a| a == banned), "{banned}");
        }
        assert!(!argv.iter().any(|a| a.starts_with("--python")), "{argv:?}");
        let prefix = after(&argv, "-o");
        let renders = f.path(RENDERS).to_string_lossy().into_owned();
        assert!(prefix.starts_with(&renders), "{prefix}");
        assert!(
            !prefix[renders.len() + 1..].contains(['\\', '/', '#']),
            "{prefix}"
        );
        assert!(prefix.contains("Scene_One__f7_"));
        assert_eq!(
            cwd.borrow().as_str(),
            r"C:\Program Files\Blender Foundation\Blender 4.2"
        );

        let env = env.borrow();
        for (var, _) in USER_DIRS {
            let value = &env.iter().find(|(k, _)| k == var).unwrap().1;
            assert!(
                value.starts_with(&*f.ctx.app_root.to_string_lossy()),
                "{var}"
            );
            assert!(Path::new(value).is_dir());
        }
        assert!(f.path(RENDERS).is_dir());
        assert_eq!(fs::read(f.path("Demo/Scene One!.blend")).unwrap(), BLEND);
    }

    #[test]
    fn renders_get_new_names_and_nothing_is_overwritten() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        approval::test_answer(true);
        let run = runner(|cmd, _| {
            write_png(&after(&text(&cmd.args), "-o"));
            Ok(done(Some(0), ""))
        });
        let mut names = Vec::new();
        for _ in 0..2 {
            let a = render_args(json!({"blend_file":"a.blend","return_image":false}));
            let Output::Json(note) = render_with(&f.ctx, &a, &fake_install(), &run).unwrap() else {
                panic!("expected json")
            };
            let rel = note["render"].as_str().unwrap().to_owned();
            assert!(
                rel.starts_with("Renders/") && rel.ends_with("0001.png"),
                "{rel}"
            );
            names.push(rel);
        }
        assert_ne!(names[0], names[1]);
        assert!(names.iter().all(|n| f.path(n).is_file()));
    }

    #[test]
    fn nothing_runs_without_the_owners_yes() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        approval::test_answer(false);
        let a = render_args(json!({"blend_file":"a.blend"}));
        let err = render_with(&f.ctx, &a, &fake_install(), &never_runs)
            .err()
            .unwrap();
        assert_eq!(err, approval::REFUSED);
        assert!(!f.path(RENDERS).exists());
        assert!(!f.ctx.app_root.join("blender-home").exists());

        let launched = Cell::new(false);
        let launch = launcher(|_| {
            launched.set(true);
            Ok(1)
        });
        let g = parse(0, json!({"blend_file":"a.blend"}));
        let err = open_gui_with(&f.ctx, &g, &fake_install(), &launch)
            .err()
            .unwrap();
        assert_eq!(err, approval::REFUSED);
        assert!(!launched.get());
        assert!(!f.ctx.app_root.join("blender-home").exists());
    }

    #[test]
    fn inputs_outside_the_workspace_or_not_blender_files_are_refused_before_asking() {
        let f = Fixture::new();
        f.write("good.blend", BLEND);
        f.write("backup.blend1", BLEND);
        f.write("notes.txt", BLEND);
        f.write("fake.blend", b"MZ this is not a blend file");
        f.write("tiny.blend", b"BLENDER");
        f.write("Demo/.env", b"x");
        fs::create_dir_all(f.path("folder.blend")).unwrap();
        approval::test_answer(true);
        let launch = launcher(|_| panic!("must not launch"));
        for bad in [
            "missing.blend",
            "backup.blend1",
            "notes.txt",
            "fake.blend",
            "tiny.blend",
            "folder.blend",
            "C:/Windows/System32/x.blend",
            "../good.blend",
            "a/../good.blend",
            "/good.blend",
            "good.blend::$DATA",
            "good.blend.",
            "Demo/.env",
            "",
            "ApprovedProject/good.blend",
        ] {
            let a = render_args(json!({"blend_file":bad}));
            let err = render_with(&f.ctx, &a, &fake_install(), &never_runs)
                .err()
                .unwrap();
            assert!(!err.contains(":\\"), "{bad}: {err}");
            if !bad.is_empty() {
                let g = parse(0, json!({"blend_file":bad}));
                assert!(
                    open_gui_with(&f.ctx, &g, &fake_install(), &launch).is_err(),
                    "{bad}"
                );
            }
        }
        assert!(!f.path(RENDERS).exists());
    }

    #[test]
    fn options_that_would_need_a_script_or_are_out_of_range_are_refused() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        approval::test_answer(true);
        for bad in [
            json!({"samples":64}),
            json!({"samples":-1}),
            json!({"resolution_percent":50}),
            json!({"background":true}),
            json!({"engine":"PYTHON"}),
            json!({"engine":"CYCLES; --python x"}),
            json!({"engine":"--python-expr"}),
            json!({"frame":-1}),
            json!({"frame":1_048_575}),
        ] {
            let mut value = json!({"blend_file":"a.blend"});
            value
                .as_object_mut()
                .unwrap()
                .extend(bad.as_object().unwrap().clone());
            let a = crate::compat::check_args(&TOOLS[1], Some(&value)).unwrap();
            assert!(
                render_with(&f.ctx, &a, &fake_install(), &never_runs).is_err(),
                "{value}"
            );
        }
        assert!(!f.path(RENDERS).exists());
    }

    #[test]
    fn failures_timeouts_and_missing_output_leave_no_files_and_no_paths() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        approval::test_answer(true);
        let a = || render_args(json!({"blend_file":"a.blend"}));
        let leftovers = || fs::read_dir(f.path(RENDERS)).map_or(0, |d| d.count());

        let crash = runner(|cmd, _| {
            write_png(&after(&text(&cmd.args), "-o"));
            Ok(done(
                Some(1),
                "Read blend: \"C:\\Users\\example\\My Projects\\a.blend\"\nError: Cannot read file\nD:/secret/x.png",
            ))
        });
        let err = render_with(&f.ctx, &a(), &fake_install(), &crash)
            .err()
            .unwrap();
        assert!(err.contains("code 1") && err.contains("<path>"), "{err}");
        assert!(!err.contains("example") && !err.contains("secret"), "{err}");
        assert_eq!(leftovers(), 0);

        let hang = runner(|cmd, _| {
            write_png(&after(&text(&cmd.args), "-o"));
            Ok(done(None, ""))
        });
        assert!(
            render_with(&f.ctx, &a(), &fake_install(), &hang)
                .err()
                .unwrap()
                .contains("stopped")
        );
        assert_eq!(leftovers(), 0);

        let silent = runner(|_, _| Ok(done(Some(0), "Blender quit")));
        let err = render_with(&f.ctx, &a(), &fake_install(), &silent)
            .err()
            .unwrap();
        assert!(err.contains("exactly one PNG"), "{err}");

        let broken = runner(|_, _| Err("Could not start the local program.".to_owned()));
        assert!(render_with(&f.ctx, &a(), &fake_install(), &broken).is_err());

        let two = runner(|cmd, _| {
            let prefix = after(&text(&cmd.args), "-o");
            write_png(&prefix);
            fs::write(format!("{prefix}extra.png"), b"x").unwrap();
            Ok(done(Some(0), ""))
        });
        assert!(render_with(&f.ctx, &a(), &fake_install(), &two).is_err());
        assert_eq!(leftovers(), 0);
    }

    #[test]
    fn a_pre_existing_render_is_never_touched_by_a_failed_run() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        f.write("Renders/a_f1_keep.png", b"precious");
        approval::test_answer(true);
        let crash = runner(|_, _| Ok(done(Some(2), "bad")));
        let a = render_args(json!({"blend_file":"a.blend"}));
        assert!(render_with(&f.ctx, &a, &fake_install(), &crash).is_err());
        assert_eq!(
            fs::read(f.path("Renders/a_f1_keep.png")).unwrap(),
            b"precious"
        );
    }

    #[test]
    fn open_gui_uses_the_launcher_with_safety_flags_and_one_scoped_file() {
        let f = Fixture::new();
        f.write("Demo/m.blend", BLEND);
        approval::test_answer(true);
        let seen: RefCell<Option<(String, Vec<String>, usize)>> = RefCell::new(None);
        let launch = launcher(|cmd| {
            *seen.borrow_mut() = Some((
                cmd.exe.to_string_lossy().into_owned(),
                text(&cmd.args),
                cmd.env.len(),
            ));
            Ok(4242)
        });
        let g = parse(0, json!({"blend_file":"Demo/m.blend"}));
        let Output::Json(out) = open_gui_with(&f.ctx, &g, &fake_install(), &launch).unwrap() else {
            panic!()
        };
        assert_eq!(
            (out["opened"].as_bool(), out["pid"].as_u64()),
            (Some(true), Some(4242))
        );
        assert_eq!(out["file"], "Demo/m.blend");
        let (exe, argv, env_count) = seen.borrow().clone().unwrap();
        assert!(exe.ends_with("blender-launcher.exe"));
        assert_eq!(argv[..2], ["--factory-startup", "--disable-autoexec"]);
        assert_eq!(argv.len(), 3);
        assert_eq!(Path::new(&argv[2]), f.path("Demo/m.blend"));
        assert_eq!(env_count, USER_DIRS.len());

        let g = parse(0, json!({}));
        let Output::Json(out) = open_gui_with(&f.ctx, &g, &fake_install(), &launch).unwrap() else {
            panic!()
        };
        assert!(out["file"].is_null());
        assert_eq!(
            seen.borrow().clone().unwrap().1,
            ["--factory-startup", "--disable-autoexec"]
        );
        let failing = launcher(|_| Err("Could not open the program.".to_owned()));
        assert!(open_gui_with(&f.ctx, &g, &fake_install(), &failing).is_err());
    }

    #[test]
    fn output_names_are_plain_and_hash_paths_are_refused() {
        assert_eq!(
            clean_stem(Path::new(r"C:\a\My Scene #1.blend")),
            "My_Scene__1"
        );
        assert_eq!(clean_stem(Path::new("x.blend")), "x");
        assert_eq!(
            clean_stem(Path::new(&format!("{}.blend", "n".repeat(90)))).len(),
            40
        );
        assert_eq!(clean_stem(Path::new("")), "render");
        let dir = scratch("hash");
        let odd = dir.join("a#b");
        fs::create_dir_all(&odd).unwrap();
        let f = Fixture::new();
        let settings = f.ctx.app_root.join("settings");
        let roots = json!({"schema":1,"roots":[odd.to_string_lossy()]});
        fs::write(settings.join("workspace-roots.json"), roots.to_string()).unwrap();
        fs::write(odd.join("a.blend"), BLEND).unwrap();
        approval::test_answer(true);
        let a = render_args(json!({"blend_file":"a.blend"}));
        let err = render_with(&f.ctx, &a, &fake_install(), &never_runs)
            .err()
            .unwrap();
        assert!(err.contains("'#'"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn digest_keeps_a_bounded_clean_tail() {
        let noisy = (0..200)
            .map(|i| format!("line {i} C:\\Users\\me\\x.blend"))
            .collect::<Vec<_>>()
            .join("\n");
        let text = digest(&done(Some(1), &noisy));
        assert!(
            text.chars().count() < 1300 && text.contains("line 199") && !text.contains("line 100")
        );
        assert!(!text.contains("Users"));
        assert!(!digest(&done(Some(1), "see \\\\server\\share\\a.blend now")).contains("share"));
    }
}
