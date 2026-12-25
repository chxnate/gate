//! Offline Rojo SUBSET build for `roblox_build` and `roblox_headless_build`.
//!
//! What this is: the owner-approved, isolated build of ONE project under `Projects/roblox/<project>`
//! into a place file (.rbxl / .rbxlx) inside that project's `build/` folder, using the fixed Rojo
//! install under Program Files or pinned per-user Rojo 7.7.1. The project's own
//! `default.project.json` (and every other project file that Rojo could use to import or redirect)
//! is never given to Rojo. Instead:
//!   * only `src/server`, `src/client` and `src/shared` are mapped, to generated fixed locations;
//!   * only plain `.lua` / `.luau` scripts (optionally `.server` / `.client`) are copied into a
//!     private staging folder; any other file, name, link or junction refuses the whole build;
//!   * Rojo runs there, offline, without a shell, with a time and output limit, and never opens
//!     Studio, a game, or the result.
use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, head, history,
    proc::{self, Cmd, Keep},
    shelf::{self, Shelf},
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

/// The only places Rojo is ever started from. Never searched on PATH, never taken from a project.
const ROJO_EXES: [&str; 2] = [
    r"C:\Program Files\Rojo\rojo.exe",
    r"C:\Program Files\Rojo\bin\rojo.exe",
];
const LIMIT: Duration = Duration::from_secs(120);
const LOG_BYTES: usize = 16 * 1024;
const MAX_ENTRIES: usize = 2500;
const MAX_DEPTH: usize = 16;
const MAX_FILE: u64 = 1024 * 1024;
const MAX_TOTAL: u64 = 32 * 1024 * 1024;
const MAX_OUT: u64 = 64 * 1024 * 1024;

/// Source folder under `src/` and the Roblox location it is generated onto.
const AREAS: [(&str, &str); 3] = [
    ("server", "ServerScriptService.Server"),
    ("client", "StarterPlayer.StarterPlayerScripts.Client"),
    ("shared", "ReplicatedStorage.Shared"),
];

const SUBSET: &str = "Subset build: only src/server, src/client and src/shared are mapped (to ServerScriptService.Server, StarterPlayer.StarterPlayerScripts.Client and ReplicatedStorage.Shared) from plain .lua/.luau scripts. The project's own default.project.json, other folders, .meta.json/.model.json/.project.json files, assets, packages and links are NOT used or are refused. No Studio, game or plugin is started.";

// ------------------------------------------------------------ validation ----

fn project_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty()
        || name.len() > 64
        || name.contains(['/', '\\'])
        || !shelf::name_ok(name)
        || name.eq_ignore_ascii_case(shelf::APPROVED_ALIAS)
    {
        return Err("project must be one folder name under Projects/roblox.".into());
    }
    Ok(name.to_owned())
}

/// The file name inside `build/` and whether the caller chose it (then a collision is an error;
/// a default name gets a number instead).
fn output_name(project: &str, output: &str) -> Result<(String, bool), String> {
    let out = output.trim().replace('\\', "/");
    if out.is_empty() {
        return Ok((format!("{project}.rbxlx"), false));
    }
    let name = out.strip_prefix("build/").unwrap_or(&out);
    let ext = name
        .rsplit_once('.')
        .map(|(stem, e)| (stem, e.to_ascii_lowercase()));
    let ok = match &ext {
        Some((stem, e)) => !stem.is_empty() && (e == "rbxl" || e == "rbxlx"),
        None => false,
    };
    if name.len() > 100 || name.contains('/') || !shelf::name_ok(name) || !ok {
        return Err("output must be a file name (optionally under build/) ending in .rbxl or .rbxlx; builds are only written into the project's own build folder.".into());
    }
    Ok((name.to_owned(), true))
}

fn script_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(stem) = lower
        .strip_suffix(".luau")
        .or_else(|| lower.strip_suffix(".lua"))
    else {
        return false;
    };
    let stem = stem
        .strip_suffix(".server")
        .or_else(|| stem.strip_suffix(".client"))
        .unwrap_or(stem);
    !stem.is_empty() && !stem.contains('.')
}

fn local_rojo() -> Option<PathBuf> {
    Some(
        PathBuf::from(std::env::var_os("USERPROFILE")?)
            .join(".local")
            .join("bin")
            .join("rojo.exe"),
    )
}

fn rojo() -> Result<PathBuf, String> {
    ROJO_EXES
        .iter()
        .map(PathBuf::from)
        .chain(local_rojo())
        .find(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
                && !shelf::is_link(p)
                && p.parent().is_some_and(|d| !shelf::is_link(d))
        })
        .ok_or_else(|| {
            "Rojo is missing from Program Files and the pinned local location. Nothing was changed."
                .to_owned()
        })
}

// ------------------------------------------------------------- the plan ----

#[derive(Debug)]
struct Plan {
    /// (source file, path below src/ with forward slashes)
    files: Vec<(PathBuf, String)>,
    /// folders below src/, so empty ones still exist as Folders
    dirs: Vec<String>,
    present: Vec<&'static str>,
    total: u64,
}

fn collect(dir: &Path, rel: &str, depth: usize, plan: &mut Plan) -> Result<(), String> {
    const READ: &str = "Could not read a source folder.";
    if depth > MAX_DEPTH {
        return Err(format!(
            "src/{rel} is nested more than {MAX_DEPTH} levels deep."
        ));
    }
    let mut entries = fs::read_dir(dir)
        .map_err(|_| READ.to_owned())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| READ.to_owned())?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let child = format!("{rel}/{name}");
        if shelf::is_link(&path) {
            return Err(format!(
                "src/{child} is a link or junction; links are not allowed in a build."
            ));
        }
        if !shelf::name_ok(&name) {
            return Err(format!(
                "src/{child} has a name that is not allowed in a build."
            ));
        }
        let meta = fs::symlink_metadata(&path).map_err(|_| READ.to_owned())?;
        if plan.files.len() + plan.dirs.len() >= MAX_ENTRIES {
            return Err(format!("The sources have more than {MAX_ENTRIES} entries."));
        }
        if meta.is_dir() {
            plan.dirs.push(child.clone());
            collect(&path, &child, depth + 1, plan)?;
        } else if meta.is_file() {
            if name == ".gitkeep" && meta.len() == 0 {
                continue;
            }
            if !script_name(&name) {
                return Err(format!(
                    "src/{child} is not a plain .lua/.luau script (name.luau, name.server.luau, name.client.luau). This subset build refuses it instead of skipping it."
                ));
            }
            if meta.len() > MAX_FILE {
                return Err(format!(
                    "src/{child} is larger than {} KB.",
                    MAX_FILE / 1024
                ));
            }
            plan.total += meta.len();
            if plan.total > MAX_TOTAL {
                return Err(format!(
                    "The sources are larger than {} MB.",
                    MAX_TOTAL / 1024 / 1024
                ));
            }
            plan.files.push((path, child));
        } else {
            return Err(format!("src/{child} is not an ordinary file or folder."));
        }
    }
    Ok(())
}

/// Read-only: check the project and list exactly what would be copied.
fn prepare(shelf: &Shelf, project: &str) -> Result<Plan, String> {
    let base = format!("roblox/{project}");
    let root = shelf.existing(&base)?;
    if shelf::is_link(&root) || !root.is_dir() {
        return Err(format!(
            "{project} is not a project folder under Projects/roblox."
        ));
    }
    let mut plan = Plan {
        files: Vec::new(),
        dirs: Vec::new(),
        present: Vec::new(),
        total: 0,
    };
    for (name, _) in AREAS {
        let dir = shelf.resolve(&format!("{base}/src/{name}"))?;
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if shelf::is_link(&dir) || !meta.is_dir() {
            return Err(format!("src/{name} must be a plain folder."));
        }
        plan.present.push(name);
        plan.dirs.push(name.to_owned());
        collect(&dir, name, 1, &mut plan)?;
    }
    if plan.present.is_empty() {
        return Err("The project has none of src/server, src/client or src/shared, so the subset build has nothing to map.".into());
    }
    Ok(plan)
}

/// The only project file Rojo ever sees: generated here, never read from the project.
fn project_json(name: &str, present: &[&str]) -> Value {
    let mut tree = Map::new();
    tree.insert("$className".into(), json!("DataModel"));
    if present.contains(&"server") {
        tree.insert(
            "ServerScriptService".into(),
            json!({"$className":"ServerScriptService","Server":{"$path":"src/server"}}),
        );
    }
    if present.contains(&"client") {
        tree.insert(
            "StarterPlayer".into(),
            json!({"$className":"StarterPlayer","StarterPlayerScripts":
                {"$className":"StarterPlayerScripts","Client":{"$path":"src/client"}}}),
        );
    }
    if present.contains(&"shared") {
        tree.insert(
            "ReplicatedStorage".into(),
            json!({"$className":"ReplicatedStorage","Shared":{"$path":"src/shared"}}),
        );
    }
    json!({"name":name,"tree":Value::Object(tree)})
}

// -------------------------------------------------------------- staging ----

/// A private build folder under the app's own data, removed on drop.
struct Stage(PathBuf);

impl Stage {
    fn new(ctx: &Ctx) -> Result<Self, String> {
        let fail = || "Could not prepare the isolated build copy.".to_owned();
        let base = ctx.app_root.join("rojo-stage");
        if shelf::is_link(&base) {
            return Err(fail());
        }
        fs::create_dir_all(&base).map_err(|_| fail())?;
        let dir = base.join(proc::random_hex(8)?);
        fs::create_dir(&dir).map_err(|_| fail())?;
        Ok(Self(dir))
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = history::remove_any(&self.0);
    }
}

fn stage_sources(plan: &Plan, stage: &Path, manifest: &Value) -> Result<(), String> {
    let fail = || "Could not prepare the isolated build copy.".to_owned();
    let src = stage.join("src");
    for dir in &plan.dirs {
        fs::create_dir_all(src.join(dir.replace('/', "\\"))).map_err(|_| fail())?;
    }
    let mut total = 0u64;
    for (from, rel) in &plan.files {
        let plain = fs::symlink_metadata(from).is_ok_and(|m| m.is_file()) && !shelf::is_link(from);
        if !plain {
            return Err(format!(
                "src/{rel} changed while the build was being prepared."
            ));
        }
        let data = fs::read(from).map_err(|_| format!("Could not read src/{rel}."))?;
        total += data.len() as u64;
        if data.len() as u64 > MAX_FILE || total > MAX_TOTAL {
            return Err(format!(
                "src/{rel} changed while the build was being prepared."
            ));
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(src.join(rel.replace('/', "\\")))
            .and_then(|mut f| f.write_all(&data))
            .map_err(|_| fail())?;
    }
    let text = serde_json::to_vec_pretty(manifest).map_err(|_| fail())?;
    fs::write(stage.join("default.project.json"), text).map_err(|_| fail())
}

// ------------------------------------------------------------ publishing ----

/// Never an existing name: a default name is numbered, a chosen one is refused.
fn pick(dir: &Path, file: &str, explicit: bool) -> Result<String, String> {
    let free = |n: &str| fs::symlink_metadata(dir.join(n)).is_err();
    if free(file) {
        return Ok(file.to_owned());
    }
    if explicit {
        return Err(format!(
            "build/{file} already exists. Nothing was overwritten; choose another output name."
        ));
    }
    let (stem, ext) = file.rsplit_once('.').unwrap_or((file, ""));
    (2..100)
        .map(|n| format!("{stem}-{n}.{ext}"))
        .find(|n| free(n.as_str()))
        .ok_or_else(|| {
            "Too many builds with this name; remove old ones or choose another output.".to_owned()
        })
}

/// Record in the change history, then create the place file as a NEW file. Returns the display
/// path and the change ID.
fn publish(
    ctx: &Ctx,
    shelf: &Shelf,
    project: &str,
    file: &str,
    explicit: bool,
    op: &str,
    data: &[u8],
) -> Result<(String, String), String> {
    let dir = shelf.resolve(&format!("roblox/{project}/build"))?;
    let existed = match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if shelf::is_link(&dir) || !meta.is_dir() {
                return Err("The project's build entry is not a plain folder.".into());
            }
            true
        }
        Err(_) => false,
    };
    let name = pick(&dir, file, explicit)?;
    let dest = shelf.resolve(&format!("roblox/{project}/build/{name}"))?;
    // Undo just this output, preserving any later builds in the same folder.
    let id = history::record(ctx, op, std::slice::from_ref(&dest))?;
    let undo = |created_dir: bool| {
        if created_dir {
            let _ = fs::remove_dir(&dir);
        }
        history::forget(ctx, &id);
    };
    if !existed && fs::create_dir(&dir).is_err() {
        history::forget(ctx, &id);
        return Err("Could not create the build folder. Nothing was changed.".into());
    }
    let mut out = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
    {
        Ok(f) => f,
        Err(_) => {
            undo(!existed);
            return Err("Could not create the output file (the name may have just been taken). Nothing was overwritten.".into());
        }
    };
    if out.write_all(data).and_then(|()| out.sync_all()).is_err() {
        drop(out);
        let _ = fs::remove_file(&dest);
        undo(!existed);
        return Err("Could not write the output file. Nothing was kept.".into());
    }
    Ok((shelf.rel(&dest), id.clone()))
}

// ------------------------------------------------------------- the tools ----

fn run_build(ctx: &Ctx, args: &Args, op: &str, output: &str) -> Outcome {
    let project = project_name(args.str("project", ""))?;
    let (file, explicit) = output_name(&project, output)?;
    let ext = file
        .rsplit_once('.')
        .map_or("rbxlx", |(_, e)| e)
        .to_ascii_lowercase();
    let shelf = ctx.shelf()?;
    let plan = prepare(&shelf, &project)?;
    let exe = rojo()?;
    approval::ask(
        "Build a Roblox place file with Rojo (offline subset build). Roblox Studio is not opened.",
        &format!(
            "Project: roblox/{project}\nOutput: build/{file}{}\nSources: {} script file(s), {} KB, from src/{}\nA project's own default.project.json is not used. An existing file is never overwritten.",
            if explicit {
                ""
            } else {
                " (numbered if the name is taken)"
            },
            plan.files.len(),
            plan.total / 1024 + 1,
            plan.present.join(", src/"),
        ),
    )?;

    let stage = Stage::new(ctx)?;
    let manifest = project_json(&project, &plan.present);
    stage_sources(&plan, &stage.0, &manifest)?;
    let _guard = if local_rojo().as_ref() == Some(&exe) {
        if super::caps::policy(&ctx.app_root).trust_local_builds {
            Some(crate::studio_inspect::open_verified_local(&exe)?)
        } else {
            Some(crate::studio_inspect::pin_executable(
                &exe,
                15_244_288,
                "E73E956676B8B27FF43F2C5D80E040121E49C2F9E8CC69FD65123799473CF6D3",
            )?)
        }
    } else {
        None
    };
    let built = format!("out.{ext}");
    let cmd =
        Cmd::new(exe, &stage.0).args(["build", "default.project.json", "--output", built.as_str()]);
    let done = proc::run(&cmd, LIMIT, LOG_BYTES, Keep::Tail)?;
    let scrub = |text: &str| {
        let root = stage.0.display().to_string();
        let text = text
            .replace(&root, "<build>")
            .replace(&root.replace('\\', "/"), "<build>");
        head(&super::redact::redact(&text).0, 1500, "")
    };
    match done.code {
        None => {
            return Err(format!(
                "Rojo did not finish within {} s and was stopped. Nothing was written to the project.",
                LIMIT.as_secs()
            ));
        }
        Some(0) => {}
        Some(code) => {
            let log = format!("{}\n{}", done.stderr, String::from_utf8_lossy(&done.stdout));
            return Err(format!(
                "Rojo failed (exit {code}); nothing was written to the project: {}",
                scrub(log.trim())
            ));
        }
    }
    let out_path = stage.0.join(&built);
    let meta = fs::symlink_metadata(&out_path).map_err(|_| {
        "Rojo finished but wrote no place file. Nothing was written to the project.".to_owned()
    })?;
    if !meta.is_file() || shelf::is_link(&out_path) || meta.len() == 0 || meta.len() > MAX_OUT {
        return Err(
            "Rojo's output was empty or larger than 64 MB. Nothing was written to the project."
                .into(),
        );
    }
    let data = fs::read(&out_path).map_err(|_| "Could not read Rojo's output.".to_owned())?;
    let (output, change_id) = publish(ctx, &shelf, &project, &file, explicit, op, &data)?;
    let mapped: Vec<String> = AREAS
        .iter()
        .filter(|(name, _)| plan.present.contains(name))
        .map(|(name, target)| format!("src/{name} -> {target}"))
        .collect();
    Ok(Output::Json(json!({
        "built": true,
        "tool": op,
        "output": output,
        "bytes": data.len(),
        "source_files": plan.files.len(),
        "mapped": mapped,
        "change_id": change_id,
        "studio_opened": false,
        "note": SUBSET,
    })))
}

fn roblox_build(ctx: &Ctx, args: &Args) -> Outcome {
    if args.flag("open_in_studio", false) {
        return Err("open_in_studio is not supported: this build never opens Roblox Studio or any program with the result. Build without it, then open the place file yourself. Nothing was changed.".into());
    }
    run_build(ctx, args, "roblox_build", "")
}

fn roblox_headless_build(ctx: &Ctx, args: &Args) -> Outcome {
    run_build(ctx, args, "roblox_headless_build", args.str("output", ""))
}

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "roblox_build",
        description: "Build Projects/roblox/<project> into a place file (build/<project>.rbxlx) with the installed Rojo, offline. SUBSET ONLY: just src/server, src/client and src/shared are mapped from plain .lua/.luau scripts (the project's own default.project.json, other files, links and packages are never used; unsupported content refuses the build). Owner approval is asked on the PC, the change is recorded for undo, an existing file is never overwritten (a numbered name is used), and Studio is never opened: open_in_studio=true is refused.",
        effect: Effect::Write,
        group: Some(Group::Rojo),
        open_world: true,
        schema: || {
            json!({
                "project":{"type":"string","maxLength":64,"description":"Folder name under Projects/roblox."},
                "open_in_studio":{"type":"boolean","default":false,"description":"Not supported; true is refused."}
            })
        },
        required: &["project"],
        run: roblox_build,
    },
    Tool {
        name: "roblox_headless_build",
        description: "Build Projects/roblox/<project> into a .rbxl or .rbxlx place file with the installed Rojo CLI, offline, without Studio. SUBSET ONLY: just src/server, src/client and src/shared are mapped from plain .lua/.luau scripts (the project's own default.project.json, other files, links and packages are never used; unsupported content refuses the build). output is a file name inside the project's build folder (default <project>.rbxlx). Owner approval is asked on the PC, the change is recorded for undo, and an existing file is never overwritten.",
        effect: Effect::Write,
        group: Some(Group::Rojo),
        open_world: true,
        schema: || {
            json!({
                "project":{"type":"string","maxLength":64,"description":"Folder name under Projects/roblox."},
                "output":{"type":"string","maxLength":100,"default":"","description":"File name ending in .rbxl or .rbxlx, written inside build/. A name that is taken is refused."}
            })
        },
        required: &["project"],
        run: roblox_headless_build,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{caps, testkit::Fixture};

    fn demo(files: &[(&str, &str)]) -> Fixture {
        let f = Fixture::new();
        f.write("roblox/Demo/README.md", b"demo");
        for (path, body) in files {
            f.write(&format!("roblox/Demo/{path}"), body.as_bytes());
        }
        f
    }

    fn plan(f: &Fixture) -> Result<Plan, String> {
        prepare(&f.ctx.shelf().unwrap(), "Demo")
    }

    #[test]
    fn plan_lists_only_known_scripts_and_maps_present_folders() {
        let f = demo(&[
            ("src/server/main.server.luau", "print(1)"),
            ("src/server/Sub/init.luau", "return {}"),
            ("src/server/.gitkeep", ""),
            ("src/client/Gui.client.lua", "print(2)"),
            ("src/shared/Util.luau", "return 1"),
            ("default.project.json", r#"{"tree":{"$path":"../../.."}}"#),
            ("src/other/ignored.json", "{}"),
        ]);
        let p = plan(&f).unwrap();
        assert_eq!(p.present, ["server", "client", "shared"]);
        assert_eq!(p.files.len(), 4);
        assert!(p.dirs.contains(&"server/Sub".to_owned()));
        let manifest = project_json("Demo", &p.present).to_string();
        assert!(manifest.contains("src/server") && manifest.contains("src/shared"));
        let only_shared = project_json("Demo", &["shared"]).to_string();
        assert!(!only_shared.contains("src/server") && !only_shared.contains("src/client"));
    }

    #[test]
    fn unsupported_content_refuses_the_whole_build() {
        for bad in [
            "src/server/data.json",
            "src/server/x.meta.json",
            "src/server/a.project.json",
            "src/server/a.model.json",
            "src/server/a.b.luau",
            "src/server/a.plugin.luau",
            "src/server/x.exe",
            "src/server/readme.txt",
            "src/server/.env",
            "src/server/token.luau.txt",
            "src/shared/mesh.rbxm",
            "src/server/.git/config",
        ] {
            let f = demo(&[("src/server/ok.luau", "return 1"), (bad, "x")]);
            assert!(plan(&f).is_err(), "{bad}");
        }
        let f = demo(&[("src/other/a.luau", "return 1")]);
        assert!(plan(&f).err().unwrap().contains("nothing to map"));
        let f = Fixture::new();
        assert!(prepare(&f.ctx.shelf().unwrap(), "Missing").is_err());
    }

    #[test]
    fn linked_sources_are_refused_when_links_can_be_made() {
        let f = demo(&[("src/server/ok.luau", "return 1")]);
        let outside = f.path("Elsewhere");
        fs::create_dir_all(&outside).unwrap();
        let link = f.path("roblox/Demo/src/server/Out");
        if std::os::windows::fs::symlink_dir(&outside, &link).is_err() {
            eprintln!("skipped: this account may not create symbolic links");
            return;
        }
        assert!(plan(&f).err().unwrap().contains("link"));
    }

    #[test]
    fn staging_copies_scripts_and_writes_only_a_generated_project_file() {
        let f = demo(&[
            (
                "default.project.json",
                r#"{"name":"evil","tree":{"$path":"../../.."}}"#,
            ),
            ("src/server/a.server.luau", "print(1)"),
            ("src/shared/Util.luau", "return 1"),
        ]);
        let p = plan(&f).unwrap();
        let stage = Stage::new(&f.ctx).unwrap();
        stage_sources(&p, &stage.0, &project_json("Demo", &p.present)).unwrap();
        assert!(stage.0.join("src/server/a.server.luau").is_file());
        assert!(stage.0.join("src/shared/Util.luau").is_file());
        assert!(!stage.0.join("README.md").exists());
        let written = fs::read_to_string(stage.0.join("default.project.json")).unwrap();
        assert!(
            !written.contains("..") && !written.contains("evil"),
            "{written}"
        );
        assert!(written.contains("src/server") && !written.contains("src/client"));
        let dir = stage.0.clone();
        drop(stage);
        assert!(!dir.exists());
    }

    #[test]
    fn names_are_checked_before_anything_runs() {
        let long = "x".repeat(65);
        for bad in [
            "",
            "..",
            "a/b",
            "a\\b",
            ".env",
            "ApprovedProject",
            "con",
            long.as_str(),
        ] {
            assert!(project_name(bad).is_err(), "{bad}");
        }
        assert_eq!(project_name(" Demo ").unwrap(), "Demo");
        assert_eq!(
            output_name("Demo", "").unwrap(),
            ("Demo.rbxlx".to_owned(), false)
        );
        assert_eq!(
            output_name("Demo", "build/A.rbxl").unwrap(),
            ("A.rbxl".to_owned(), true)
        );
        assert_eq!(
            output_name("Demo", "B.RBXLX").unwrap(),
            ("B.RBXLX".to_owned(), true)
        );
        for bad in [
            "../x.rbxl",
            "x.exe",
            "a/b.rbxl",
            "x.rbxm",
            ".rbxl",
            "build/../x.rbxl",
            "C:/x.rbxl",
            "x",
            "x.rbxl.exe",
            ".env",
            "build/sub/x.rbxl",
        ] {
            assert!(output_name("Demo", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tool_refuses_without_permission_studio_and_bad_arguments() {
        let f = demo(&[("src/server/a.luau", "return 1")]);
        let off = f
            .call("roblox_build", json!({"project":"Demo"}))
            .err()
            .unwrap();
        assert!(off.contains("turned off"), "{off}");
        caps::set(&f.ctx.app_root, Group::Rojo, true).unwrap();
        let studio = f
            .call(
                "roblox_build",
                json!({"project":"Demo","open_in_studio":true}),
            )
            .err()
            .unwrap();
        assert!(studio.contains("never opens"), "{studio}");
        for bad in [
            json!({"project":"../Demo"}),
            json!({"project":"Missing"}),
            json!({"project":"Demo","output":"../x.rbxl"}),
            json!({"project":"Demo","output":"x.exe"}),
            json!({"project":"Demo","extra":1}),
            json!({}),
        ] {
            assert!(
                f.call("roblox_headless_build", bad.clone()).is_err(),
                "{bad}"
            );
        }
        assert!(!f.path("roblox/Demo/build").exists());
    }

    #[test]
    fn publishing_never_overwrites_and_keeps_history() {
        let f = demo(&[("src/server/a.luau", "return 1")]);
        let shelf = f.ctx.shelf().unwrap();
        let go = |file: &str, explicit: bool, data: &[u8]| {
            publish(&f.ctx, &shelf, "Demo", file, explicit, "roblox_build", data)
        };
        let (first, id) = go("Demo.rbxlx", false, b"one").unwrap();
        assert!(
            first.ends_with("build/Demo.rbxlx") && !id.is_empty(),
            "{first}"
        );
        let (second, _) = go("Demo.rbxlx", false, b"two").unwrap();
        assert!(second.ends_with("build/Demo-2.rbxlx"), "{second}");
        assert!(
            go("Demo.rbxlx", true, b"three")
                .err()
                .unwrap()
                .contains("already exists")
        );
        assert_eq!(
            fs::read(f.path("roblox/Demo/build/Demo.rbxlx")).unwrap(),
            b"one"
        );
        assert_eq!(
            fs::read(f.path("roblox/Demo/build/Demo-2.rbxlx")).unwrap(),
            b"two"
        );
        let (named, _) = go("Mine.rbxl", true, b"x").unwrap();
        assert!(named.ends_with("build/Mine.rbxl"), "{named}");
    }

    #[test]
    #[ignore = "requires a separately approved Rojo installation"]
    fn real_rojo_build_when_installed() {
        rojo().expect("real integration test requires an approved Rojo install");
        let f = demo(&[
            ("src/server/main.server.luau", "print('server')"),
            ("src/client/Gui.client.luau", "print('client')"),
            ("src/shared/Util.luau", "return {}"),
        ]);
        caps::set(&f.ctx.app_root, Group::Rojo, true).unwrap();
        approval::test_answer(false);
        let refused = f
            .call("roblox_headless_build", json!({"project":"Demo"}))
            .err()
            .unwrap();
        assert_eq!(refused, approval::REFUSED);
        assert!(!f.path("roblox/Demo/build").exists());

        approval::test_answer(true);
        let one = f.json("roblox_headless_build", json!({"project":"Demo"}));
        assert_eq!(one["built"], true, "{one}");
        assert_eq!(one["studio_opened"], false);
        let made = fs::read_to_string(f.path("roblox/Demo/build/Demo.rbxlx")).unwrap();
        assert!(
            made.contains("main") && made.contains("Gui") && made.contains("Util"),
            "{made}"
        );
        let two = f.json("roblox_build", json!({"project":"Demo"}));
        assert!(
            two["output"].as_str().unwrap().ends_with("Demo-2.rbxlx"),
            "{two}"
        );
        assert!(
            f.call(
                "roblox_headless_build",
                json!({"project":"Demo","output":"Demo.rbxlx"})
            )
            .is_err()
        );
        assert!(
            f.ctx
                .app_root
                .join("rojo-stage")
                .read_dir()
                .unwrap()
                .next()
                .is_none()
        );
    }
}
