//! Rojo project tools. They create a Rojo project under `roblox/` in the Projects root and write
//! Luau scripts into folders that the project file maps. Nothing here runs Rojo, Studio or any
//! script: files are only created, and every change is saved to the change history first.
use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, history,
    shelf::{LINKED, Shelf, is_link, name_ok, write_atomic},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

const FOLDER: &str = "roblox";
const MANIFEST: &str = "default.project.json";
const MAX_NAME: usize = 48;
const MAX_PART: usize = 64;
const MAX_DEPTH: usize = 10;
const MAX_CODE: usize = 1024 * 1024;
const MAX_MANIFEST: u64 = 256 * 1024;
const MAX_MAPPINGS: usize = 256;
const NAME_RULE: &str =
    "Project names are 1-48 letters, digits, '-' or '_' and start with a letter or digit.";

const HELLO: &str = "local Hello = {}\n\nfunction Hello.greeting(name: string): string\n\treturn \"Hello, \" .. name .. \"!\"\nend\n\nreturn Hello\n";
const SERVER: &str = "local ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\n\nlocal Hello = require(ReplicatedStorage.Shared.Hello)\n\nprint(Hello.greeting(\"server\"))\n";
const CLIENT: &str = "local ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\n\nlocal Hello = require(ReplicatedStorage:WaitForChild(\"Shared\"):WaitForChild(\"Hello\"))\n\nprint(Hello.greeting(\"client\"))\n";

/// One init or script write at a time, so two calls cannot race on the same folder.
static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// A folder or file stem: ASCII letters, digits, '-' and '_' only.
fn word(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= MAX_PART
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && name_ok(part)
}

fn project_name(raw: &str) -> Result<&str, String> {
    let ok = raw.len() <= MAX_NAME
        && word(raw)
        && raw
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric);
    if ok {
        Ok(raw)
    } else {
        Err(NAME_RULE.to_owned())
    }
}

fn manifest(name: &str) -> String {
    let tree = json!({
        "name": name,
        "tree": {
            "$className": "DataModel",
            "ReplicatedStorage": {
                "$className": "ReplicatedStorage",
                "Shared": {"$path": "src/shared"}
            },
            "ServerScriptService": {
                "$className": "ServerScriptService",
                "Server": {"$path": "src/server"}
            },
            "StarterPlayer": {
                "$className": "StarterPlayer",
                "StarterPlayerScripts": {
                    "$className": "StarterPlayerScripts",
                    "Client": {"$path": "src/client"}
                }
            }
        }
    });
    let mut text = serde_json::to_string_pretty(&tree).unwrap_or_default();
    text.push('\n');
    text
}

fn fill(project: &Path, name: &str) -> Result<Vec<&'static str>, String> {
    let files: [(&'static str, String); 4] = [
        (MANIFEST, manifest(name)),
        ("src/shared/Hello.luau", HELLO.to_owned()),
        ("src/server/Main.server.luau", SERVER.to_owned()),
        ("src/client/Main.client.luau", CLIENT.to_owned()),
    ];
    for (rel, text) in &files {
        let path = project.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Could not create a folder ({}).", e.kind()))?;
        }
        write_atomic(&path, text.as_bytes())?;
    }
    Ok(files.iter().map(|(rel, _)| *rel).collect())
}

/// Create the new folders and files. Only what this call created is removed again on a failure.
fn create(
    base: &Path,
    base_new: bool,
    project: &Path,
    name: &str,
) -> Result<Vec<&'static str>, String> {
    let fail = |e: std::io::Error| format!("Could not create the project ({}).", e.kind());
    if base_new {
        fs::create_dir(base).map_err(fail)?;
    }
    if let Err(e) = fs::create_dir(project) {
        if base_new {
            let _ = fs::remove_dir(base);
        }
        return Err(fail(e));
    }
    let result = fill(project, name);
    if result.is_err() {
        let _ = history::remove_any(project);
        if base_new {
            let _ = fs::remove_dir(base);
        }
    }
    result
}

fn init_project(ctx: &Ctx, args: &Args) -> Outcome {
    let name = project_name(args.str("name", "MyGame"))?;
    let shelf = ctx.shelf()?;
    let project = shelf.resolve(&format!("{FOLDER}/{name}"))?;
    let base = project
        .parent()
        .ok_or("Could not place the project.")?
        .to_owned();
    let _one = lock();
    if fs::symlink_metadata(&project).is_ok() {
        return Err(format!(
            "{name} already exists in {FOLDER}/. Nothing was changed; choose another name."
        ));
    }
    let base_new = match fs::symlink_metadata(&base) {
        Ok(meta) if meta.is_dir() && !is_link(&base) => false,
        Ok(_) => {
            return Err(format!(
                "{FOLDER} exists but is not a plain folder, so nothing was changed."
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => {
            return Err(format!(
                "{FOLDER} could not be checked, so nothing was changed."
            ));
        }
    };
    // Never record the common roblox root. Undo must preserve all sibling projects.
    let id = history::record(ctx, "roblox_init_project", std::slice::from_ref(&project))?;
    let files = match create(&base, base_new, &project, name) {
        Ok(files) => files,
        Err(e) => {
            history::forget(ctx, &id);
            return Err(e);
        }
    };
    Ok(Output::Json(json!({
        "project": name,
        "path": shelf.rel(&project),
        "rojo_project": MANIFEST,
        "files": files,
        "mapping": {
            "ReplicatedStorage/Shared": "src/shared",
            "ServerScriptService/Server": "src/server",
            "StarterPlayer/StarterPlayerScripts/Client": "src/client"
        },
        "change_id": id,
        "note": "Files were created only. Rojo, Studio and scripts were not run. Add scripts with roblox_write_script."
    })))
}

/// A folder the project file maps (`$path`) and the Studio instance it becomes.
struct Mapping {
    dir: Vec<String>,
    instance: Vec<String>,
}

fn clean_mapping(path: &str) -> Option<Vec<String>> {
    if path.starts_with(['/', '\\']) {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => return None,
            p if p.contains(':') => return None,
            p => parts.push(p.to_owned()),
        }
    }
    (!parts.is_empty() && parts.len() <= MAX_DEPTH).then_some(parts)
}

fn collect(node: &Value, instance: &mut Vec<String>, out: &mut Vec<Mapping>, depth: usize) {
    let Some(map) = node.as_object() else { return };
    if depth > 32 || out.len() >= MAX_MAPPINGS {
        return;
    }
    if let Some(dir) = map
        .get("$path")
        .and_then(Value::as_str)
        .and_then(clean_mapping)
    {
        out.push(Mapping {
            dir,
            instance: instance.clone(),
        });
    }
    for (key, child) in map {
        if key.starts_with('$') {
            continue;
        }
        instance.push(key.clone());
        collect(child, instance, out, depth + 1);
        instance.pop();
    }
}

fn read_mappings(project: &Path) -> Result<Vec<Mapping>, String> {
    let file = project.join(MANIFEST);
    let bad = || {
        format!("{MANIFEST} is missing, too large or not valid JSON, so no script can be placed.")
    };
    let meta = fs::symlink_metadata(&file).map_err(|_| bad())?;
    if !meta.is_file() || is_link(&file) || meta.len() > MAX_MANIFEST {
        return Err(bad());
    }
    let mut raw = String::new();
    fs::File::open(&file)
        .and_then(|f| f.take(MAX_MANIFEST + 1).read_to_string(&mut raw))
        .map_err(|_| bad())?;
    let json: Value =
        serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|_| bad())?;
    let mut out = Vec::new();
    collect(&json["tree"], &mut Vec::new(), &mut out, 0);
    if out.is_empty() {
        return Err(format!(
            "{MANIFEST} maps no folder with $path, so there is nowhere to put a script."
        ));
    }
    Ok(out)
}

struct Script {
    dirs: Vec<String>,
    file: String,
    base: String,
    class: &'static str,
}

fn script_path(raw: &str) -> Result<Script, String> {
    let bad = || {
        format!(
            "Script paths look like src/server/Name.server.luau: folders and names use letters, digits, '-' or '_', and the file ends in .luau or .lua (optionally .server or .client before it), with at most {MAX_DEPTH} parts."
        )
    };
    let parts: Vec<&str> = raw.split('/').collect();
    if parts.len() < 2 || parts.len() > MAX_DEPTH {
        return Err(bad());
    }
    let (file, dirs) = parts.split_last().ok_or_else(bad)?;
    if !dirs.iter().all(|d| word(d)) {
        return Err(bad());
    }
    let lua = |ext: &str| ext == "lua" || ext == "luau";
    let pieces: Vec<&str> = file.split('.').collect();
    let (base, class) = match pieces.as_slice() {
        [base, ext] if lua(ext) => (*base, "ModuleScript"),
        [base, "server", ext] if lua(ext) => (*base, "Script"),
        [base, "client", ext] if lua(ext) => (*base, "LocalScript"),
        _ => return Err(bad()),
    };
    if !word(base) || !name_ok(file) {
        return Err(bad());
    }
    Ok(Script {
        dirs: dirs.iter().map(|d| (*d).to_owned()).collect(),
        file: (*file).to_owned(),
        base: base.to_owned(),
        class,
    })
}

fn project_dir(shelf: &Shelf, name: &str) -> Result<PathBuf, String> {
    let dir = shelf.resolve(&format!("{FOLDER}/{name}"))?;
    if !dir.is_dir() {
        return Err(format!(
            "No Rojo project named {name} under {FOLDER}/. Create it with roblox_init_project first."
        ));
    }
    Ok(dir)
}

fn write_script(ctx: &Ctx, args: &Args) -> Outcome {
    let raw = args.str("project", "");
    let name = project_name(raw.strip_prefix("roblox/").unwrap_or(raw))?;
    let code = args.str("code", "");
    if code.len() > MAX_CODE {
        return Err("A script is limited to 1 MiB.".into());
    }
    let script = script_path(args.str("path", ""))?;
    let shelf = ctx.shelf()?;
    let project = project_dir(&shelf, name)?;
    let maps = read_mappings(&project)?;
    let Some(map) = maps
        .iter()
        .filter(|m| {
            m.dir.len() <= script.dirs.len()
                && m.dir
                    .iter()
                    .zip(&script.dirs)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
        .max_by_key(|m| m.dir.len())
    else {
        let folders: Vec<String> = maps.iter().map(|m| m.dir.join("/")).collect();
        return Err(format!(
            "That path is not inside a folder mapped by {MANIFEST}, so Rojo would never sync it. Mapped folders: {}.",
            folders.join(", ")
        ));
    };
    let mut instance = map.instance.clone();
    instance.extend(script.dirs[map.dir.len()..].iter().cloned());
    if script.base != "init" {
        instance.push(script.base.clone());
    }
    let mut target = project.clone();
    for part in script.dirs.iter().chain(std::iter::once(&script.file)) {
        target.push(part);
        if is_link(&target) {
            return Err(LINKED.into());
        }
    }
    let existed = match fs::symlink_metadata(&target) {
        Ok(meta) if meta.is_file() => true,
        Ok(_) => {
            return Err(
                "That path is a folder or another kind of entry, not a script file.".into(),
            );
        }
        Err(_) => false,
    };
    let _one = lock();
    let id = history::record(ctx, "roblox_write_script", std::slice::from_ref(&target))?;
    let written = match target.parent() {
        Some(parent) => fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create a folder ({}).", e.kind())),
        None => Err("Could not place the script.".to_owned()),
    }
    .and_then(|()| write_atomic(&target, code.as_bytes()));
    if let Err(e) = written {
        history::forget(ctx, &id);
        return Err(e);
    }
    Ok(Output::Json(json!({
        "project": name,
        "path": shelf.rel(&target),
        "class": script.class,
        "instance": instance.join("/"),
        "mapped_folder": map.dir.join("/"),
        "bytes": code.len(),
        "created": !existed,
        "change_id": id,
        "note": "File written only. Rojo, Studio and scripts were not run."
    })))
}

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "roblox_init_project",
        description: "Create a new Rojo project in roblox/<name> under the Projects folder: default.project.json plus starter Luau in src/shared, src/server and src/client. Never overwrites: an existing project or file of that name is refused. Files only; Rojo and Studio are not run.",
        effect: Effect::Write,
        group: Some(Group::Rojo),
        open_world: false,
        schema: || json!({"name":{"type":"string","default":"MyGame","maxLength":48}}),
        required: &[],
        run: init_project,
    },
    Tool {
        name: "roblox_write_script",
        description: "Write one Luau script (.luau or .lua, optionally .server or .client) into a folder that a roblox/<project> Rojo project file maps with $path. path is relative to the project, for example src/server/Main.server.luau; an existing script is replaced and can be undone with undo_change. Reports the Studio instance the script becomes. The script is not run.",
        effect: Effect::Write,
        group: Some(Group::Rojo),
        open_world: false,
        schema: || {
            json!({
                "project":{"type":"string","maxLength":64},
                "path":{"type":"string","maxLength":300},
                "code":{"type":"string","maxLength":1_048_576}
            })
        },
        required: &["project", "path", "code"],
        run: write_script,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, caps, check_args, testkit::Fixture};

    fn run(f: &Fixture, name: &str, args: Value) -> Outcome {
        let tool = TOOLS
            .iter()
            .find(|t| t.name == name)
            .expect("tool in this table");
        call(tool, &f.ctx, &check_args(tool, Some(&args))?)
    }
    fn ok(f: &Fixture, name: &str, args: Value) -> Value {
        match run(f, name, args).unwrap() {
            Output::Json(v) => v,
            _ => panic!("expected JSON"),
        }
    }
    fn refused(f: &Fixture, name: &str, args: Value) -> String {
        run(f, name, args).err().expect("refused")
    }
    fn enabled() -> Fixture {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Rojo, true).unwrap();
        f
    }
    fn text(f: &Fixture, rel: &str) -> String {
        std::fs::read_to_string(f.path(rel)).unwrap()
    }
    fn script(f: &Fixture, path: &str, code: &str) -> Outcome {
        run(
            f,
            "roblox_write_script",
            json!({"project":"Demo","path":path,"code":code}),
        )
    }

    #[test]
    fn table_is_two_rojo_writers_with_declared_arguments() {
        let names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(names, ["roblox_init_project", "roblox_write_script"]);
        for tool in TOOLS {
            assert_eq!(tool.group, Some(Group::Rojo));
            assert_eq!(tool.effect, Effect::Write);
            assert!(!tool.open_world);
            for key in tool.required {
                assert!((tool.schema)().get(*key).is_some(), "{} {key}", tool.name);
            }
        }
    }

    #[test]
    fn both_tools_are_off_until_the_owner_enables_rojo() {
        let f = Fixture::new();
        for (name, args) in [
            ("roblox_init_project", json!({"name":"Demo"})),
            (
                "roblox_write_script",
                json!({"project":"Demo","path":"src/server/A.luau","code":""}),
            ),
        ] {
            assert!(refused(&f, name, args).contains("turned off"), "{name}");
        }
        assert!(!f.path("roblox").exists());
    }

    #[test]
    fn init_creates_a_mapped_project_records_history_and_never_overwrites() {
        let f = enabled();
        let r = ok(&f, "roblox_init_project", json!({"name":"Demo"}));
        assert_eq!(r["project"], "Demo");
        let project: Value =
            serde_json::from_str(&text(&f, "roblox/Demo/default.project.json")).unwrap();
        assert_eq!(project["name"], "Demo");
        assert_eq!(project["tree"]["$className"], "DataModel");
        assert_eq!(
            project["tree"]["ReplicatedStorage"]["Shared"]["$path"],
            "src/shared"
        );
        assert_eq!(
            project["tree"]["ServerScriptService"]["Server"]["$path"],
            "src/server"
        );
        let client = &project["tree"]["StarterPlayer"]["StarterPlayerScripts"]["Client"];
        assert_eq!(client["$path"], "src/client");
        for rel in [
            "src/shared/Hello.luau",
            "src/server/Main.server.luau",
            "src/client/Main.client.luau",
        ] {
            assert!(f.path(&format!("roblox/Demo/{rel}")).is_file(), "{rel}");
        }
        let id = r["change_id"].as_str().unwrap().to_owned();
        assert!(f.json("list_changes", json!({})).to_string().contains(&id));

        std::fs::write(f.path("roblox/Demo/src/server/Main.server.luau"), "-- mine").unwrap();
        let again = refused(&f, "roblox_init_project", json!({"name":"demo"}));
        assert!(again.contains("already exists"), "{again}");
        assert_eq!(
            text(&f, "roblox/Demo/src/server/Main.server.luau"),
            "-- mine"
        );

        assert_eq!(
            ok(&f, "roblox_init_project", json!({}))["project"],
            "MyGame"
        );
        assert!(f.path("roblox/MyGame/default.project.json").is_file());
    }

    #[test]
    fn undo_first_project_preserves_later_siblings() {
        let f = enabled();
        let first = f.json("roblox_init_project", json!({"name":"First"}));
        f.json("roblox_init_project", json!({"name":"Second"}));
        f.json("undo_change", json!({"change_id":first["change_id"]}));
        assert!(!f.path("roblox/First").exists());
        assert!(f.path("roblox/Second/default.project.json").is_file());
    }

    #[test]
    fn init_refuses_a_roblox_entry_that_is_a_file() {
        let f = enabled();
        f.write("roblox", b"not a folder");
        let e = refused(&f, "roblox_init_project", json!({"name":"Demo"}));
        assert!(e.contains("not a plain folder"), "{e}");
        assert_eq!(std::fs::read(f.path("roblox")).unwrap(), b"not a folder");
    }

    #[test]
    fn init_names_are_constrained() {
        let f = enabled();
        let long = "a".repeat(49);
        for bad in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            "a\\b",
            "x y",
            "x.y",
            "x:y",
            "-x",
            "_x",
            "CON",
            "nul",
            ".git",
            "é",
            long.as_str(),
        ] {
            assert!(
                run(&f, "roblox_init_project", json!({"name":bad})).is_err(),
                "{bad:?}"
            );
        }
        assert!(!f.path("roblox").exists());
        assert!(run(&f, "roblox_init_project", json!({"name":42})).is_err());
        assert!(run(&f, "roblox_init_project", json!({"other":"x"})).is_err());
        for good in ["A1", "my-game_2"] {
            ok(&f, "roblox_init_project", json!({"name":good}));
            assert!(
                f.path(&format!("roblox/{good}/default.project.json"))
                    .is_file()
            );
        }
    }

    #[test]
    fn scripts_land_in_mapped_folders_with_class_and_instance_path() {
        let f = enabled();
        ok(&f, "roblox_init_project", json!({"name":"Demo"}));
        let Output::Json(r) =
            script(&f, "src/server/Spawner.server.luau", "print('hi')\n").unwrap()
        else {
            panic!("json")
        };
        assert_eq!(r["class"], "Script");
        assert_eq!(r["created"], true);
        assert_eq!(r["instance"], "ServerScriptService/Server/Spawner");
        assert_eq!(r["mapped_folder"], "src/server");
        assert_eq!(
            text(&f, "roblox/Demo/src/server/Spawner.server.luau"),
            "print('hi')\n"
        );

        let Output::Json(again) =
            script(&f, "src/server/Spawner.server.luau", "print('v2')\n").unwrap()
        else {
            panic!("json")
        };
        assert_eq!(again["created"], false);
        assert_eq!(
            text(&f, "roblox/Demo/src/server/Spawner.server.luau"),
            "print('v2')\n"
        );
        let id = again["change_id"].as_str().unwrap();
        assert!(f.json("list_changes", json!({})).to_string().contains(id));

        let Output::Json(m) = script(&f, "src/shared/util/Math.luau", "return {}").unwrap() else {
            panic!("json")
        };
        assert_eq!(m["class"], "ModuleScript");
        assert_eq!(m["instance"], "ReplicatedStorage/Shared/util/Math");
        let Output::Json(c) = script(&f, "src/client/Ui.client.lua", "").unwrap() else {
            panic!("json")
        };
        assert_eq!(c["class"], "LocalScript");
        assert_eq!(
            c["instance"],
            "StarterPlayer/StarterPlayerScripts/Client/Ui"
        );
        let Output::Json(i) = script(&f, "src/shared/util/init.luau", "return {}").unwrap() else {
            panic!("json")
        };
        assert_eq!(i["instance"], "ReplicatedStorage/Shared/util");

        let prefixed =
            json!({"project":"roblox/Demo","path":"src/shared/B.luau","code":"return 1"});
        ok(&f, "roblox_write_script", prefixed);
        assert!(f.path("roblox/Demo/src/shared/B.luau").is_file());
    }

    #[test]
    fn script_paths_outside_the_mapping_or_the_name_rules_are_refused() {
        let f = enabled();
        ok(&f, "roblox_init_project", json!({"name":"Demo"}));
        for bad in [
            "README.md",
            "default.project.json",
            "src/other/X.luau",
            "other/server/X.luau",
            "src/server/../../x.luau",
            "src/server/./x.luau",
            "/src/server/x.luau",
            "src\\server\\x.luau",
            "src/server//x.luau",
            "src/server/x.txt",
            "src/server/x.exe",
            "src/server/x.bat",
            "src/server/x.server.client.luau",
            "src/server/x.module.luau",
            "src/server/.hidden.luau",
            "src/server/a b.luau",
            "src/server/CON.luau",
            "src/server/x.luau/y.luau",
            "src/server",
            "x.luau",
            "",
        ] {
            assert!(script(&f, bad, "print(1)").is_err(), "{bad:?}");
        }
        assert!(!f.path("roblox/Demo/src/other").exists());
        assert!(!f.path("roblox/Demo/README.md").exists());
        let none = refused(
            &f,
            "roblox_write_script",
            json!({"project":"Nope","path":"src/server/A.luau","code":""}),
        );
        assert!(none.contains("No Rojo project"), "{none}");
        for project in ["../Demo", "Demo/..", "a/b", "", "roblox/"] {
            let args = json!({"project":project,"path":"src/server/A.luau","code":""});
            assert!(run(&f, "roblox_write_script", args).is_err(), "{project:?}");
        }
        let big = "a".repeat(MAX_CODE + 1);
        assert!(script(&f, "src/server/Big.luau", &big).is_err());
        assert!(!f.path("roblox/Demo/src/server/Big.luau").exists());
    }

    #[test]
    fn mapping_follows_the_project_file_and_a_broken_file_blocks_writes() {
        let f = enabled();
        ok(&f, "roblox_init_project", json!({"name":"Demo"}));
        let extended = json!({"name":"Demo","tree":{"$className":"DataModel",
            "ServerStorage":{"$className":"ServerStorage","Assets":{"$path":"assets/lua"}},
            "Evil":{"$className":"Folder","Away":{"$path":"../outside"}}}});
        f.write(
            "roblox/Demo/default.project.json",
            extended.to_string().as_bytes(),
        );
        let Output::Json(r) = script(&f, "assets/lua/Tool.luau", "return {}").unwrap() else {
            panic!("json")
        };
        assert_eq!(r["instance"], "ServerStorage/Assets/Tool");
        assert!(script(&f, "src/server/A.luau", "").is_err());
        assert!(script(&f, "outside/A.luau", "").is_err());

        f.write("roblox/Demo/default.project.json", b"{broken");
        let e = refused(
            &f,
            "roblox_write_script",
            json!({"project":"Demo","path":"assets/lua/B.luau","code":""}),
        );
        assert!(e.contains(MANIFEST), "{e}");
        assert!(!f.path("roblox/Demo/assets/lua/B.luau").exists());
    }
}
