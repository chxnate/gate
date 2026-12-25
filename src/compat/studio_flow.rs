//! Owner-mediated Roblox Studio workflows. Nothing here talks to Studio.
//!
//! * `roblox_studio_install_plugin`: exports (and, only on request and approval, installs) a fixed
//!   companion plugin. The plugin has Studio-owner buttons and no HTTP.
//! * `roblox_playtest`, `roblox_playtest_stop`, `roblox_playtest_logs`: a per-project mailbox of
//!   request, cancel and result FILES. No program reads a request automatically: the owner imports it
//!   with the plugin and copies the result text back by hand. Result files are untrusted data and are
//!   always reported as unverified. Supplied test scripts are refused.
//! * `vfx_preview`: writes a validated preview (exported VFX module, a fixed runner script and a
//!   generated Rojo project) into the project's `.pcbridge-studio/previews/<id>`. It plays nothing.
//! * `roblox_serve`: serves a byte-checked COPY of one preview with the pinned Rojo, on 127.0.0.1
//!   only, as an owned process with a time limit, after owner approval.
mod plugin;

use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, caps, history, jobs,
    proc::{self, Cmd},
    redact,
    shelf::{self, Shelf},
    vfx,
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const DIR: &str = ".pcbridge-studio";
const MAX_RESULT: u64 = 64 * 1024;
const MAX_LOGS: usize = 500;
const MAX_MSG: usize = 300;
const MAX_MODULE: u64 = 1024 * 1024;
const SERVE_LIMIT: Duration = Duration::from_secs(900);
const DEFAULT_PORT: i64 = 34872;
const FORBIDDEN: [&str; 11] = [
    "loadstring", "require", "HttpService", "HttpGet", "MarketplaceService", "getfenv", "setfenv",
    "InsertService", "LoadAsset", "TeleportService", "DataStoreService",
];

/// Same fixed locations and pin as rojo_build.rs (kept in step by hand).
const ROJO_EXES: [&str; 2] = [
    r"C:\Program Files\Rojo\rojo.exe",
    r"C:\Program Files\Rojo\bin\rojo.exe",
];
const LOCAL_ROJO_SIZE: u64 = 15_244_288;
const LOCAL_ROJO_SHA256: &str = "E73E956676B8B27FF43F2C5D80E040121E49C2F9E8CC69FD65123799473CF6D3";

fn lock<T>(m: &'static Mutex<T>) -> MutexGuard<'static, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ------------------------------------------------------------ validation ----

fn project_ok(name: &str) -> bool {
    name.len() <= 64
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && shelf::name_ok(name)
}

fn snake(text: &str) -> bool {
    let mut chars = text.chars();
    text.len() <= 48
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn hex_id(id: &str, prefix: &str) -> bool {
    id.len() == prefix.len() + 8
        && id.starts_with(prefix)
        && id[prefix.len()..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn plain_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) && !shelf::is_link(path)
}

fn project_dir(shelf: &Shelf, project: &str) -> Result<PathBuf, String> {
    if !project_ok(project) {
        return Err("project must be one folder name under Projects/roblox (letters, digits, _ and -).".into());
    }
    let dir = shelf.existing(&format!("roblox/{project}"))?;
    if !plain_dir(&dir) {
        return Err(format!("{project} is not a project folder under Projects/roblox."));
    }
    Ok(dir)
}

fn has_word(text: &str, word: &str) -> bool {
    let word_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(word_char)
            && !text[at + word.len()..].chars().next().is_some_and(word_char)
    })
}

fn position(args: &Args) -> Result<[String; 3], String> {
    let Some(value) = args.raw("position") else {
        return Ok(["0".into(), "5".into(), "0".into()]);
    };
    let list = value
        .as_array()
        .filter(|a| a.len() == 3)
        .ok_or("position must be [x, y, z].")?;
    let mut out: [String; 3] = Default::default();
    for (slot, n) in out.iter_mut().zip(list) {
        let x = n
            .as_f64()
            .filter(|x| x.is_finite() && x.abs() <= 1000.0)
            .ok_or("position values must be numbers between -1000 and 1000.")?;
        *slot = format!("{x}");
    }
    Ok(out)
}

/// A number written by this module: it must read back to exactly the same text.
fn number_text(text: &str) -> bool {
    text.parse::<f64>()
        .is_ok_and(|x| x.is_finite() && x.abs() <= 1000.0 && format!("{x}") == text)
}

// --------------------------------------------------------------- writing ----

fn topmost_missing(path: &Path) -> PathBuf {
    let mut cur = path.to_owned();
    while let Some(parent) = cur.parent() {
        if fs::symlink_metadata(parent).is_ok() {
            break;
        }
        cur = parent.to_owned();
    }
    cur
}

/// Create NEW files only (never overwrite), after recording the change in the history so that
/// `undo_change` removes them again. Returns their display paths and the change ID.
fn put_files(
    ctx: &Ctx,
    shelf: &Shelf,
    op: &str,
    files: &[(String, Vec<u8>)],
) -> Result<(Vec<String>, String), String> {
    let mut dests = Vec::new();
    for (rel, _) in files {
        let dest = shelf.resolve(rel)?;
        if fs::symlink_metadata(&dest).is_ok() {
            return Err(format!("{} already exists; nothing was overwritten.", shelf.rel(&dest)));
        }
        dests.push(dest);
    }
    let mut targets: Vec<PathBuf> = Vec::new();
    for dest in &dests {
        let top = topmost_missing(dest);
        if !targets.contains(&top) {
            targets.push(top);
        }
    }
    let id = history::record(ctx, op, &targets)?;
    let mut made: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<(), String> {
        for (dest, (_, data)) in dests.iter().zip(files) {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|_| "Could not create a folder.".to_owned())?;
            }
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest)
                .map_err(|_| "Could not create a file (it may have just appeared). Nothing was overwritten.".to_owned())?;
            made.push(dest.clone());
            file.write_all(data)
                .and_then(|()| file.sync_all())
                .map_err(|_| "Could not write a file.".to_owned())?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        for path in &made {
            let _ = fs::remove_file(path);
        }
        for top in targets.iter().filter(|t| !dests.contains(t)) {
            let _ = history::remove_any(top);
        }
        history::forget(ctx, &id);
        return Err(e);
    }
    Ok((dests.iter().map(|d| shelf.rel(d)).collect(), id))
}

fn read_small(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "A required file is missing.".to_owned())?;
    if !meta.is_file() || shelf::is_link(path) || meta.len() > max {
        return Err("A file is not an ordinary file within its size limit.".into());
    }
    fs::read(path).map_err(|_| "Could not read a file.".to_owned())
}

fn names_of(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|_| "Could not read a folder.".to_owned())? {
        let entry = entry.map_err(|_| "Could not read a folder.".to_owned())?;
        if shelf::is_link(&entry.path()) {
            return Err("Links are not allowed in a preview.".into());
        }
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

// ---------------------------------------------------------------- plugin ----

fn plugins_dir() -> Option<PathBuf> {
    Some(
        PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
            .join("Roblox")
            .join("Plugins"),
    )
}

/// New file only. An identical file counts as installed; a different one is never touched.
fn install_into(dir: &Path) -> Result<&'static str, String> {
    if !plain_dir(dir) {
        return Err("Studio's Plugins folder was not found. Copy the exported file there yourself.".into());
    }
    let dest = dir.join(plugin::FILE);
    if fs::symlink_metadata(&dest).is_ok() {
        return if !shelf::is_link(&dest)
            && fs::read(&dest).is_ok_and(|b| b == plugin::PLUGIN.as_bytes())
        {
            Ok("already_installed")
        } else {
            Err("A different file with that name is already in Studio's Plugins folder. Nothing was changed.".into())
        };
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
        .map_err(|_| "Could not create the plugin file.".to_owned())?;
    if file
        .write_all(plugin::PLUGIN.as_bytes())
        .and_then(|()| file.sync_all())
        .is_err()
    {
        drop(file);
        let _ = fs::remove_file(&dest);
        return Err("Could not write the plugin file.".into());
    }
    Ok("installed")
}

fn roblox_studio_install_plugin(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let project = args.str("project", "").trim().to_owned();
    project_dir(&shelf, &project)?;
    let install = args.flag("install_to_studio", false);
    if install {
        approval::ask(
            "Install the PC Bridge companion plugin into Roblox Studio's Plugins folder.",
            &format!(
                "New file only, never overwritten: %LOCALAPPDATA%\\Roblox\\Plugins\\{}\nThis is outside the change history: delete the file to remove it. The plugin makes no HTTP requests and edits no scripts; every action is a button you press in Studio. Restart Studio to load it.",
                plugin::FILE
            ),
        )?;
    }
    let rel = format!("roblox/{project}/{DIR}/{}", plugin::FILE);
    let dest = shelf.resolve(&rel)?;
    let (path, change) = if fs::symlink_metadata(&dest).is_ok() {
        if fs::read(&dest).is_ok_and(|b| b == plugin::PLUGIN.as_bytes()) {
            (shelf.rel(&dest), Value::Null)
        } else {
            return Err("The exported plugin file already exists and differs from this version. Nothing was changed.".into());
        }
    } else {
        let (paths, id) = put_files(ctx, &shelf, "roblox_studio_install_plugin", &[(rel, plugin::PLUGIN.as_bytes().to_vec())])?;
        (paths[0].clone(), json!(id))
    };
    let installed = if install {
        let dir = plugins_dir().ok_or("The Studio Plugins folder could not be located.")?;
        json!(install_into(&dir)?)
    } else {
        Value::Null
    };
    Ok(Output::Json(json!({
        "exported": path,
        "change_id": change,
        "plugin_version": plugin::VERSION,
        "installed_to_studio": installed,
        "note": "Plugin source written from fixed text. It has NOT been run or tested inside Studio by this bridge. Without install_to_studio, copy the exported file into Studio's Plugins folder yourself after reading it, then restart Studio.",
    })))
}

// -------------------------------------------------------------- playtest ----

fn locate(shelf: &Shelf, id: &str) -> Result<(String, PathBuf), String> {
    const NONE: &str = "No request with that test_id exists in any project.";
    if !hex_id(id, "pt-") {
        return Err("test_id must look like pt-1a2b3c4d.".into());
    }
    let base = shelf.resolve("roblox").map_err(|_| NONE.to_owned())?;
    for entry in fs::read_dir(&base).map_err(|_| NONE.to_owned())?.flatten().take(500) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let mail = entry.path().join(DIR);
        let file = mail.join("requests").join(format!("{id}.json"));
        if project_ok(&name)
            && plain_dir(&entry.path())
            && plain_dir(&mail)
            && plain_dir(&mail.join("requests"))
            && fs::symlink_metadata(&file).is_ok_and(|m| m.is_file())
            && !shelf::is_link(&file)
        {
            return Ok((name, mail));
        }
    }
    Err(NONE.into())
}

fn roblox_playtest(ctx: &Ctx, args: &Args) -> Outcome {
    if !args.str("test_script", "").trim().is_empty() {
        return Err("test_script is refused: this bridge never runs supplied scripts. Put the script in the project with roblox_write_script and review it yourself.".into());
    }
    if !args.str("instance_id", "").trim().is_empty() {
        return Err("instance_id is not supported: requests are per project and you choose the Studio window.".into());
    }
    let mode = args.str("mode", "run");
    if mode != "run" && mode != "play" {
        return Err("mode must be run or play.".into());
    }
    let duration = args.int("duration_s", 30);
    if !(5..=120).contains(&duration) {
        return Err("duration_s must be 5 to 120.".into());
    }
    let shelf = ctx.shelf()?;
    let project = args.str("project", "").trim().to_owned();
    project_dir(&shelf, &project)?;
    let id = format!("pt-{}", proc::random_hex(4)?);
    let request = json!({"schema":1,"id":id,"project":project,"mode":mode,"duration_s":duration,"created":unix()});
    let rel = format!("roblox/{project}/{DIR}/requests/{id}.json");
    let data = serde_json::to_vec_pretty(&request).map_err(|_| "Could not write the request.".to_owned())?;
    let (paths, change) = put_files(ctx, &shelf, "roblox_playtest", &[(rel, data)])?;
    Ok(Output::Json(json!({
        "test_id": id,
        "project": project,
        "status": "request_file_written",
        "started": false,
        "request_file": paths[0],
        "change_id": change,
        "consumer": "None: no program reads this file automatically and no test has started.",
        "next_steps": [
            "Export or install the companion plugin (roblox_studio_install_plugin) and restart Studio.",
            "Open the place yourself, then in the PC Bridge plugin widget choose the request file and press Start test.",
            format!("Copy the result text the widget shows into the project's {DIR}/results/{id}.json, then call roblox_playtest_logs."),
        ],
    })))
}

fn roblox_playtest_stop(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let id = args.str("test_id", "").trim().to_owned();
    let (project, mail) = locate(&shelf, &id)?;
    if fs::symlink_metadata(mail.join("results").join(format!("{id}.json"))).is_ok() {
        return Ok(Output::Json(json!({
            "test_id": id, "project": project, "status": "result_file_already_present",
            "note": "A result file already exists, so there is nothing left to cancel.",
        })));
    }
    let rel = format!("roblox/{project}/{DIR}/requests/{id}.cancel.json");
    let data = serde_json::to_vec_pretty(&json!({"schema":1,"id":id,"cancel":true,"created":unix()}))
        .map_err(|_| "Could not write the cancel file.".to_owned())?;
    let (paths, change) = put_files(ctx, &shelf, "roblox_playtest_stop", &[(rel, data)])?;
    Ok(Output::Json(json!({
        "test_id": id, "project": project, "status": "cancel_file_written", "stopped": false,
        "cancel_file": paths[0], "change_id": change,
        "note": "Nothing was stopped: the bridge cannot reach Studio. Press Stop in Studio, or import this cancel file with the PC Bridge plugin so it asks Studio to end the test.",
    })))
}

type Parsed = (String, String, Vec<Value>);

/// An owner-placed result file is untrusted: strict shape, bounded size, redacted text.
fn parse_result(bytes: &[u8], id: &str) -> Result<Parsed, String> {
    const BAD: &str = "The result file does not have the expected format.";
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "The result file is not valid JSON.".to_owned())?;
    let object = value.as_object().ok_or(BAD)?;
    if object.keys().any(|k| !["schema", "id", "status", "ended_by", "logs"].contains(&k.as_str()))
        || value["schema"] != 1
        || value["id"] != id
    {
        return Err(BAD.into());
    }
    let status = value["status"]
        .as_str()
        .filter(|s| ["finished", "failed", "cancelled"].contains(s))
        .ok_or(BAD)?
        .to_owned();
    let ended: String = value["ended_by"].as_str().unwrap_or("").chars().take(40).collect();
    let list = value["logs"].as_array().filter(|l| l.len() <= MAX_LOGS).ok_or(BAD)?;
    let mut logs = Vec::new();
    for entry in list {
        let item = entry.as_object().ok_or(BAD)?;
        let time = entry["t"].as_f64().filter(|t| t.is_finite() && (0.0..=86_400.0).contains(t));
        let level = entry["level"].as_str().filter(|l| ["print", "info", "warn", "error"].contains(l));
        let msg = entry["msg"].as_str();
        let (Some(time), Some(level), Some(msg)) = (time, level, msg) else {
            return Err(BAD.into());
        };
        if item.len() != 3 {
            return Err(BAD.into());
        }
        let text: String = msg.chars().take(MAX_MSG).collect();
        logs.push(json!({"t":time,"level":level,"msg":redact::redact(&text).0.into_owned()}));
    }
    Ok((status, redact::redact(&ended).0.into_owned(), logs))
}

fn roblox_playtest_logs(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let id = args.str("test_id", "").trim().to_owned();
    let (project, mail) = locate(&shelf, &id)?;
    let file = mail.join("results").join(format!("{id}.json"));
    if fs::symlink_metadata(&file).is_err() {
        return Ok(Output::Json(json!({
            "test_id": id, "project": project, "status": "no_result_file", "verified": false,
            "note": format!("No result has been placed at {DIR}/results/{id}.json. A request file alone does not mean a test ran."),
        })));
    }
    let (status, ended_by, logs) = parse_result(&read_small(&file, MAX_RESULT)?, &id)?;
    let offset = usize::try_from(args.int("offset", 0).max(0)).unwrap_or(0);
    let limit = usize::try_from(args.int("limit", 100).clamp(1, MAX_LOGS as i64)).unwrap_or(100);
    let page: Vec<&Value> = logs.iter().skip(offset).take(limit).collect();
    Ok(Output::Json(json!({
        "test_id": id, "project": project, "status": status, "ended_by": ended_by,
        "verified": false, "total_logs": logs.len(), "offset": offset, "logs": page,
        "note": "Read from a file placed by the owner. PC Bridge cannot verify that Studio produced it or that a test really ran.",
    })))
}

// ------------------------------------------------------------ vfx preview ----

fn manifest() -> String {
    let tree = json!({"name":"PCBridgePreview","tree":{"$className":"DataModel",
        "ServerScriptService":{"$className":"ServerScriptService","PCBridgePreview":{"$path":"src"}}}});
    serde_json::to_string_pretty(&tree).unwrap_or_default()
}

fn render_runner(effect: &str, pos: &[String; 3], wait: u64) -> String {
    plugin::RUNNER
        .replace("__EFFECT__", effect)
        .replace("__X__", &pos[0])
        .replace("__Y__", &pos[1])
        .replace("__Z__", &pos[2])
        .replace("__WAIT__", &wait.to_string())
}

fn need_rojo_group(ctx: &Ctx) -> Result<(), String> {
    if caps::enabled(&ctx.app_root, Group::Rojo) {
        Ok(())
    } else {
        Err(format!("\"{}\" is turned off on this PC; this tool also needs it.", Group::Rojo.label()))
    }
}

fn effect_duration(ctx: &Ctx, args: &Args, name: &str) -> Result<f64, String> {
    let tool = vfx::TOOLS
        .iter()
        .find(|t| t.name == "vfx_list")
        .ok_or("vfx_list is not available.")?;
    let mut map = Map::new();
    map.insert("name".into(), json!(name));
    if let Some(project) = args.raw("project") {
        map.insert("project".into(), project.clone());
    }
    match (tool.run)(ctx, &Args(map))? {
        Output::Json(v) => v["definition"]["duration"]
            .as_f64()
            .filter(|d| d.is_finite() && *d > 0.0)
            .ok_or_else(|| "The effect has no usable duration.".to_owned()),
        _ => Err("The VFX library returned something unexpected.".into()),
    }
}

fn vfx_preview(ctx: &Ctx, args: &Args) -> Outcome {
    need_rojo_group(ctx)?;
    let name = args.str("name", "").trim().to_owned();
    if !snake(&name) {
        return Err("name must be one saved snake_case effect name.".into());
    }
    let pos = position(args)?;
    // The existing exporter validates the saved effect and refuses what its runtime cannot play.
    let module = match (vfx::EXPORT[0].run)(ctx, args)? {
        Output::Text(text) => text,
        _ => return Err("The VFX exporter returned something unexpected.".into()),
    };
    if module.len() as u64 > MAX_MODULE || FORBIDDEN.iter().any(|w| has_word(&module, w)) {
        return Err("The exported module failed the safety screen, so no preview was written.".into());
    }
    let wait = ((effect_duration(ctx, args, &name)? + 1.5).ceil() as u64).clamp(2, 40);
    let shelf = ctx.shelf()?;
    let project = args.str("project", "VFXStudio").trim().to_owned();
    project_dir(&shelf, &project)?;
    let id = format!("pv-{}", proc::random_hex(4)?);
    let meta = json!({"schema":1,"id":id,"effect":name,"position":pos,"wait_s":wait,"created":unix()});
    let base = format!("roblox/{project}/{DIR}/previews/{id}");
    let files = vec![
        (format!("{base}/meta.json"), serde_json::to_vec_pretty(&meta).map_err(|_| "Could not write the preview.".to_owned())?),
        (format!("{base}/default.project.json"), manifest().into_bytes()),
        (format!("{base}/src/VFXExport.luau"), module.into_bytes()),
        (format!("{base}/src/PreviewRunner.server.luau"), render_runner(&name, &pos, wait).into_bytes()),
    ];
    let (paths, change) = put_files(ctx, &shelf, "vfx_preview", &files)?;
    Ok(Output::Json(json!({
        "preview_id": id, "project": project, "effect": name, "status": "preview_files_written",
        "played": false, "files": paths, "change_id": change,
        "next_steps": [
            "Review src/PreviewRunner.server.luau and src/VFXExport.luau.",
            "Either serve a checked copy with roblox_serve and sync it into an EMPTY place in Studio with the Rojo plugin, or copy the two scripts there yourself.",
            "Press Run (not Play) in Studio. The runner prints PCBRIDGE_PREVIEW_STARTED/FINISHED markers.",
        ],
        "note": "Files only. Nothing was built, played or sent to Studio; success of the visual result is unverified.",
    })))
}

// ------------------------------------------------------------------ serve ----

struct Meta {
    effect: String,
}

/// The preview must be exactly what vfx_preview writes: the manifest and runner are compared byte for
/// byte against the generated text, the module is screened, and nothing else may be present.
fn check_preview(dir: &Path, id: &str) -> Result<Meta, String> {
    const BAD: &str = "That preview is not exactly what vfx_preview wrote, so it is refused.";
    if names_of(dir)? != ["default.project.json", "meta.json", "src"] || !plain_dir(&dir.join("src")) {
        return Err(BAD.into());
    }
    if names_of(&dir.join("src"))? != ["PreviewRunner.server.luau", "VFXExport.luau"] {
        return Err(BAD.into());
    }
    let value: Value = serde_json::from_slice(&read_small(&dir.join("meta.json"), 4096)?).map_err(|_| BAD.to_owned())?;
    let object = value.as_object().ok_or(BAD)?;
    let keys = ["schema", "id", "effect", "position", "wait_s", "created"];
    if object.len() != keys.len() || !keys.iter().all(|k| object.contains_key(*k)) || value["schema"] != 1 || value["id"] != id {
        return Err(BAD.into());
    }
    let effect = value["effect"].as_str().filter(|e| snake(e)).ok_or(BAD)?.to_owned();
    let list = value["position"].as_array().filter(|a| a.len() == 3).ok_or(BAD)?;
    let mut pos: [String; 3] = Default::default();
    for (slot, item) in pos.iter_mut().zip(list) {
        *slot = item.as_str().filter(|s| number_text(s)).ok_or(BAD)?.to_owned();
    }
    let wait = value["wait_s"].as_u64().filter(|w| (1..=40).contains(w)).ok_or(BAD)?;
    if read_small(&dir.join("default.project.json"), 4096)? != manifest().as_bytes()
        || read_small(&dir.join("src").join("PreviewRunner.server.luau"), 4096)? != render_runner(&effect, &pos, wait).as_bytes()
    {
        return Err(BAD.into());
    }
    let module = String::from_utf8(read_small(&dir.join("src").join("VFXExport.luau"), MAX_MODULE)?).map_err(|_| BAD.to_owned())?;
    if !module.starts_with("--!nocheck\n-- Generated by PC Bridge 4 vfx_export.") || FORBIDDEN.iter().any(|w| has_word(&module, w)) {
        return Err(BAD.into());
    }
    Ok(Meta { effect })
}

fn pick_preview(shelf: &Shelf, project: &str, wanted: &str) -> Result<(String, PathBuf), String> {
    const NONE: &str = "This project has no preview. Call vfx_preview first.";
    let base = shelf.resolve(&format!("roblox/{project}/{DIR}/previews"))?;
    if !wanted.is_empty() {
        let dir = base.join(wanted);
        return if hex_id(wanted, "pv-") && plain_dir(&dir) {
            Ok((wanted.to_owned(), dir))
        } else {
            Err(NONE.into())
        };
    }
    fs::read_dir(&base)
        .map_err(|_| NONE.to_owned())?
        .flatten()
        .filter(|e| hex_id(&e.file_name().to_string_lossy(), "pv-") && plain_dir(&e.path()))
        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .ok_or_else(|| NONE.to_owned())
}

fn local_rojo() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("USERPROFILE")?).join(".local").join("bin").join("rojo.exe"))
}

fn rojo_exe() -> Result<PathBuf, String> {
    ROJO_EXES
        .iter()
        .map(PathBuf::from)
        .chain(local_rojo())
        .find(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
                && !shelf::is_link(p)
                && p.parent().is_some_and(|d| !shelf::is_link(d))
        })
        .ok_or_else(|| "Rojo is missing from Program Files and the pinned local location. Nothing was changed.".to_owned())
}

fn stage_preview(ctx: &Ctx, dir: &Path) -> Result<PathBuf, String> {
    let fail = || "Could not prepare the disposable copy.".to_owned();
    let base = ctx.app_root.join("rojo-serve");
    if shelf::is_link(&base) {
        return Err(fail());
    }
    fs::create_dir_all(&base).map_err(|_| fail())?;
    let stage = base.join(proc::random_hex(8)?);
    let copy = || -> Result<(), String> {
        fs::create_dir_all(stage.join("src")).map_err(|_| fail())?;
        for rel in ["default.project.json", "src/PreviewRunner.server.luau", "src/VFXExport.luau"] {
            let data = read_small(&dir.join(rel), MAX_MODULE)?;
            let target = stage.join(rel.replace('/', "\\"));
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(target)
                .and_then(|mut f| f.write_all(&data))
                .map_err(|_| fail())?;
        }
        Ok(())
    };
    match copy() {
        Ok(()) => Ok(stage),
        Err(e) => {
            let _ = history::remove_any(&stage);
            Err(e)
        }
    }
}

struct Serving {
    job: String,
    stage: PathBuf,
}
static SERVE: Mutex<Option<Serving>> = Mutex::new(None);

fn stop_serving() -> Value {
    match lock(&SERVE).take() {
        Some(s) => {
            let was_running = jobs::stop(&s.job).unwrap_or(false);
            let _ = history::remove_any(&s.stage);
            json!({"serving":false,"stopped":was_running})
        }
        None => json!({"serving":false,"stopped":false,"note":"No Rojo server started by this bridge was running."}),
    }
}

fn roblox_serve(ctx: &Ctx, args: &Args) -> Outcome {
    let port = args.int("port", DEFAULT_PORT);
    if !(1024..=65535).contains(&port) {
        return Err("port must be 1024 to 65535; the server only listens on 127.0.0.1.".into());
    }
    if !args.flag("start", true) {
        return Ok(Output::Json(stop_serving()));
    }
    need_rojo_group(ctx)?;
    let shelf = ctx.shelf()?;
    let project = args.str("project", "").trim().to_owned();
    project_dir(&shelf, &project)?;
    let (id, dir) = pick_preview(&shelf, &project, args.str("preview", "").trim())?;
    let meta = check_preview(&dir, &id)?;
    let mut state = lock(&SERVE);
    if state.as_ref().is_some_and(|s| jobs::running(&s.job)) {
        return Err("A Rojo server started by this bridge is already running. Stop it first with start=false.".into());
    }
    if let Some(old) = state.take() {
        let _ = history::remove_any(&old.stage);
    }
    let exe = rojo_exe()?;
    approval::ask(
        "Start a local Rojo server (127.0.0.1 only) for a VFX preview.",
        &format!(
            "Project: roblox/{project}\nPreview: {id} (effect {})\nAddress: 127.0.0.1:{port}, stops by itself after {} minutes\nServes a disposable copy of three checked files. Rojo runs no script; code only runs if you connect Studio's Rojo plugin and press Run yourself.",
            meta.effect,
            SERVE_LIMIT.as_secs() / 60
        ),
    )?;
    let pinned = if local_rojo().as_ref() == Some(&exe) {
        if super::caps::policy(&ctx.app_root).trust_local_builds {
            Some(crate::studio_inspect::open_verified_local(&exe)?)
        } else {
            Some(crate::studio_inspect::pin_executable(&exe, LOCAL_ROJO_SIZE, LOCAL_ROJO_SHA256)?)
        }
    } else {
        None
    };
    let stage = stage_preview(ctx, &dir)?;
    let port_text = port.to_string();
    let cmd = Cmd::new(exe, &stage).args(["serve", "default.project.json", "--address", "127.0.0.1", "--port", port_text.as_str()]);
    let job = match jobs::start("rojo serve (vfx preview)", &cmd, SERVE_LIMIT, Vec::new()) {
        Ok(job) => job,
        Err(e) => {
            let _ = history::remove_any(&stage);
            return Err(e);
        }
    };
    drop(pinned);
    thread::sleep(Duration::from_millis(1500));
    let status = jobs::status(&job)?;
    if status["running"] != true {
        let _ = history::remove_any(&stage);
        return Err(format!(
            "Rojo stopped right after starting (exit code {}): {}",
            status["exit_code"], status["log_tail"].as_str().unwrap_or("")
        ));
    }
    *state = Some(Serving { job: job.clone(), stage });
    Ok(Output::Json(json!({
        "job_id": job, "project": project, "preview": id, "address": format!("127.0.0.1:{port}"),
        "process_running": true, "listening_verified": false, "stops_after_s": SERVE_LIMIT.as_secs(),
        "note": "The Rojo process is running. Whether Studio connects, syncs or plays anything is not verified here. Check the log with job_status; stop with roblox_serve start=false.",
    })))
}

// ------------------------------------------------------------------ table ----

fn project_prop() -> Value {
    json!({"type":"string","maxLength":64,"description":"Project folder under roblox/."})
}

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "roblox_serve",
        description: "Start (start=true) or stop (start=false) a Rojo server for ONE preview made by vfx_preview. It serves a disposable, byte-checked copy of three files on 127.0.0.1 only, as an owned process with a 15 minute limit, after owner approval, using the pinned Rojo. It does not open Studio and does not confirm that Studio connects.",
        effect: Effect::Write, group: Some(Group::StudioFlow), open_world: false,
        schema: || json!({"project":project_prop(),
            "preview":{"type":"string","maxLength":11,"description":"Preview id such as pv-1a2b3c4d. Default: the newest."},
            "start":{"type":"boolean","default":true},
            "port":{"type":"integer","default":34872,"description":"1024-65535, loopback only."}}),
        required: &["project"], run: roblox_serve,
    },
    Tool {
        name: "roblox_studio_install_plugin",
        description: "Write the fixed PC Bridge companion plugin into roblox/<project>/.pcbridge-studio/ (new file only, undoable). With install_to_studio=true, and only after owner approval, also copy it as a new file into Studio's Plugins folder (never overwriting; not undoable). The plugin is untested inside Studio, makes no HTTP requests and only acts on buttons the Studio owner presses.",
        effect: Effect::Write, group: Some(Group::StudioFlow), open_world: false,
        schema: || json!({"project":project_prop(),"install_to_studio":{"type":"boolean","default":false}}),
        required: &["project"], run: roblox_studio_install_plugin,
    },
    Tool {
        name: "roblox_playtest",
        description: "Write a project-scoped playtest REQUEST FILE (mode run or play, 5-120 s). Nothing starts and no program consumes it automatically: the owner imports it with the companion plugin in Studio and presses Start. test_script and instance_id are refused.",
        effect: Effect::Write, group: Some(Group::StudioFlow), open_world: false,
        schema: || json!({"project":project_prop(),
            "mode":{"type":"string","default":"run","description":"run or play."},
            "duration_s":{"type":"integer","default":30},
            "test_script":{"type":"string","maxLength":2000,"description":"Always refused."},
            "instance_id":{"type":"string","maxLength":100,"description":"Not supported."}}),
        required: &["project"], run: roblox_playtest,
    },
    Tool {
        name: "roblox_playtest_stop",
        description: "Write a cancel file for a request. It cannot stop Studio: the owner presses Stop, or imports the cancel file with the companion plugin.",
        effect: Effect::Write, group: Some(Group::StudioFlow), open_world: false,
        schema: || json!({"test_id":{"type":"string","maxLength":11}}),
        required: &["test_id"], run: roblox_playtest_stop,
    },
    Tool {
        name: "roblox_playtest_logs",
        description: "Read the result file the owner placed for a request, strictly validated and redacted. Always marked unverified; reports no_result_file when none exists.",
        effect: Effect::Read, group: Some(Group::StudioFlow), open_world: false,
        schema: || json!({"test_id":{"type":"string","maxLength":11},
            "offset":{"type":"integer","default":0},"limit":{"type":"integer","default":100}}),
        required: &["test_id"], run: roblox_playtest_logs,
    },
    Tool {
        name: "vfx_preview",
        description: "Validate a saved VFX effect with the existing exporter and write a preview (exported module, fixed Run-mode runner script, generated Rojo project) under roblox/<project>/.pcbridge-studio/previews/. Files only: nothing is built, played or sent to Studio. Also needs the Rojo permission.",
        effect: Effect::Write, group: Some(Group::StudioFlow), open_world: false,
        schema: || json!({"name":{"type":"string","maxLength":48,"description":"Saved snake_case effect name."},
            "project":project_prop(),
            "position":{"type":"array","description":"[x,y,z] each -1000..1000, default [0,5,0]."}}),
        required: &["name"], run: vfx_preview,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::testkit::Fixture;

    fn on() -> Fixture {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Rojo, true).unwrap();
        caps::set(&f.ctx.app_root, Group::StudioFlow, true).unwrap();
        f.write("roblox/Demo/default.project.json", b"{}");
        f
    }
    fn effect() -> Value {
        json!({"version":1,"name":"blue_flash","duration":0.6,
            "layers":[{"id":"core","kind":"Part","offset":[0,0.5,0],"properties":{"Shape":"Ball","Material":"Neon","Size":[0.4,0.4,0.4],"Color":[0.2,0.6,1],"Transparency":0}},
                      {"id":"glow","kind":"PointLight","properties":{"Color":[0.2,0.6,1],"Brightness":2,"Range":8}}],
            "timeline":[{"name":"impact","start":0,"duration":0.6,"layers":["core","glow"],
                "tweens":[{"layer":"core","duration":0.5,"properties":{"Size":[3,3,3]}},{"layer":"glow","duration":0.5,"properties":{"Brightness":0}}]}]})
    }
    fn preview(f: &Fixture) -> Value {
        f.json("vfx_create", json!({"project":"Demo","definition":effect()}));
        f.json("vfx_preview", json!({"project":"Demo","name":"blue_flash","position":[1,2.5,-3]}))
    }

    #[test]
    fn table_is_six_studio_flow_tools_and_gated() {
        let names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(names, ["roblox_serve", "roblox_studio_install_plugin", "roblox_playtest", "roblox_playtest_stop", "roblox_playtest_logs", "vfx_preview"]);
        assert!(TOOLS.iter().all(|t| t.group == Some(Group::StudioFlow) && !t.open_world));
        let f = Fixture::new();
        for t in TOOLS {
            assert!(f.call(t.name, json!({})).is_err());
        }
        assert!(f.call("roblox_playtest", json!({"project":"Demo"})).err().unwrap().contains("turned off"));
    }

    #[test]
    fn playtest_request_result_and_cancel_are_files_with_no_claims() {
        let f = on();
        let made = f.json("roblox_playtest", json!({"project":"Demo","mode":"play","duration_s":20}));
        let id = made["test_id"].as_str().unwrap().to_owned();
        assert_eq!(made["started"], false);
        assert!(f.path(&format!("roblox/Demo/{DIR}/requests/{id}.json")).is_file());
        let none = f.json("roblox_playtest_logs", json!({"test_id":id}));
        assert_eq!(none["status"], "no_result_file");
        let stop = f.json("roblox_playtest_stop", json!({"test_id":id}));
        assert_eq!(stop["stopped"], false);
        assert!(f.path(&format!("roblox/Demo/{DIR}/requests/{id}.cancel.json")).is_file());
        let good = json!({"schema":1,"id":id,"status":"finished","ended_by":"x","logs":[
            {"t":0.5,"level":"print","msg":"hello"},{"t":1,"level":"error","msg":"boom"}]});
        f.write(&format!("roblox/Demo/{DIR}/results/{id}.json"), good.to_string().as_bytes());
        let logs = f.json("roblox_playtest_logs", json!({"test_id":id,"limit":1,"offset":1}));
        assert_eq!(logs["verified"], false);
        assert_eq!(logs["total_logs"], 2);
        assert_eq!(logs["logs"][0]["msg"], "boom");
        for bad in [
            json!({"schema":1,"id":"pt-00000000","status":"finished","ended_by":"","logs":[]}),
            json!({"schema":1,"id":id,"status":"great","ended_by":"","logs":[]}),
            json!({"schema":1,"id":id,"status":"finished","ended_by":"","logs":[{"t":1,"level":"x","msg":"m"}]}),
            json!({"schema":1,"id":id,"status":"finished","ended_by":"","logs":[],"extra":1}),
        ] {
            f.write(&format!("roblox/Demo/{DIR}/results/{id}.json"), bad.to_string().as_bytes());
            assert!(f.call("roblox_playtest_logs", json!({"test_id":id})).is_err(), "{bad}");
        }
        assert_eq!(f.json("roblox_playtest_stop", json!({"test_id":id}))["status"], "result_file_already_present");
    }

    #[test]
    fn playtest_refuses_scripts_and_bad_arguments() {
        let f = on();
        for bad in [
            json!({"project":"Demo","test_script":"print(1)"}),
            json!({"project":"Demo","instance_id":"x"}),
            json!({"project":"Demo","mode":"edit"}),
            json!({"project":"Demo","duration_s":4}),
            json!({"project":"Demo","duration_s":121}),
            json!({"project":"../Demo"}),
            json!({"project":"Missing"}),
        ] {
            assert!(f.call("roblox_playtest", bad.clone()).is_err(), "{bad}");
        }
        assert!(!f.path(&format!("roblox/Demo/{DIR}")).exists());
        for id in ["", "../x", "pt-zzzzzzzz", "pt-1234567"] {
            assert!(f.call("roblox_playtest_logs", json!({"test_id":id})).is_err(), "{id}");
        }
    }

    #[test]
    fn plugin_export_is_new_only_and_install_never_overwrites() {
        let f = on();
        let one = f.json("roblox_studio_install_plugin", json!({"project":"Demo"}));
        assert!(one["change_id"].is_string() && one["installed_to_studio"].is_null());
        let file = f.path(&format!("roblox/Demo/{DIR}/{}", plugin::FILE));
        assert_eq!(fs::read_to_string(&file).unwrap(), plugin::PLUGIN);
        assert!(f.json("roblox_studio_install_plugin", json!({"project":"Demo"}))["change_id"].is_null());
        fs::write(&file, "-- edited").unwrap();
        assert!(f.call("roblox_studio_install_plugin", json!({"project":"Demo"})).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "-- edited");
        let dir = f.path("FakePlugins");
        assert!(install_into(&dir).is_err());
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(install_into(&dir).unwrap(), "installed");
        assert_eq!(install_into(&dir).unwrap(), "already_installed");
        fs::write(dir.join(plugin::FILE), "other").unwrap();
        assert!(install_into(&dir).is_err());
        assert_eq!(fs::read_to_string(dir.join(plugin::FILE)).unwrap(), "other");
        approval::test_answer(false);
        assert_eq!(f.call("roblox_studio_install_plugin", json!({"project":"Demo","install_to_studio":true})).err().unwrap(), approval::REFUSED);
    }

    #[test]
    fn vfx_preview_writes_checked_files_and_undo_removes_them() {
        let f = on();
        let made = preview(&f);
        let id = made["preview_id"].as_str().unwrap().to_owned();
        assert_eq!(made["played"], false);
        let dir = f.path(&format!("roblox/Demo/{DIR}/previews/{id}"));
        let runner = fs::read_to_string(dir.join("src/PreviewRunner.server.luau")).unwrap();
        assert!(runner.contains("\"blue_flash\"") && runner.contains("Vector3.new(1, 2.5, -3)") && !runner.contains("__"));
        assert!(fs::read_to_string(dir.join("default.project.json")).unwrap().contains("\"$path\": \"src\""));
        assert_eq!(check_preview(&dir, &id).unwrap().effect, "blue_flash");
        for bad in [json!({"name":"Blue"}), json!({"name":"missing_one","project":"Demo"}), json!({"name":"blue_flash","project":"Demo","position":[1,2]}), json!({"name":"blue_flash","project":"Demo","position":[1,2,5000]}), json!({"name":"blue_flash","project":"Demo","quality":2})] {
            assert!(f.call("vfx_preview", bad.clone()).is_err(), "{bad}");
        }
        f.json("undo_change", json!({"change_id":made["change_id"]}));
        assert!(!dir.exists());
    }

    #[test]
    fn tampered_previews_are_refused_before_serving() {
        let f = on();
        let id = preview(&f)["preview_id"].as_str().unwrap().to_owned();
        let dir = f.path(&format!("roblox/Demo/{DIR}/previews/{id}"));
        let runner = dir.join("src/PreviewRunner.server.luau");
        let module = dir.join("src/VFXExport.luau");
        let (r0, m0) = (fs::read(&runner).unwrap(), fs::read(&module).unwrap());
        fs::write(&runner, [r0.clone(), b"\nprint('x')\n".to_vec()].concat()).unwrap();
        assert!(check_preview(&dir, &id).is_err());
        fs::write(&runner, &r0).unwrap();
        fs::write(&module, [m0.clone(), b"\nloadstring('x')()\n".to_vec()].concat()).unwrap();
        assert!(check_preview(&dir, &id).is_err());
        fs::write(&module, &m0).unwrap();
        fs::write(dir.join("default.project.json"), r#"{"tree":{"$path":"../../.."}}"#).unwrap();
        assert!(check_preview(&dir, &id).is_err());
        fs::write(dir.join("default.project.json"), manifest()).unwrap();
        assert!(check_preview(&dir, &id).is_ok());
        fs::write(dir.join("extra.json"), "{}").unwrap();
        assert!(check_preview(&dir, &id).is_err());
        assert!(has_word("local x = require(a)", "require") && !has_word("required", "require"));
    }

    #[test]
    fn serve_checks_port_preview_and_approval_before_any_process() {
        let f = on();
        approval::test_answer(false);
        assert!(f.call("roblox_serve", json!({"project":"Demo","port":80})).err().unwrap().contains("port"));
        assert!(f.call("roblox_serve", json!({"project":"Demo"})).err().unwrap().contains("no preview"));
        preview(&f);
        let e = f.call("roblox_serve", json!({"project":"Demo"})).err().unwrap();
        assert!(e.contains("Rojo is missing") || e == approval::REFUSED, "{e}");
        assert_eq!(f.json("roblox_serve", json!({"project":"Demo","start":false}))["serving"], false);
    }

    #[test]
    #[ignore = "starts the real pinned Rojo on 127.0.0.1 for a moment"]
    fn real_rojo_serve_starts_and_stops_an_owned_process() {
        let f = on();
        preview(&f);
        approval::test_answer(true);
        let up = f.json("roblox_serve", json!({"project":"Demo","port":34999}));
        assert_eq!(up["process_running"], true);
        assert_eq!(up["listening_verified"], false);
        assert_eq!(f.json("roblox_serve", json!({"project":"Demo","start":false}))["stopped"], true);
    }
}
