//! v2 `todo_read` / `todo_write`: one shared, durable plan for every editor client of this bridge.
//!
//! The plan lives in one dedicated file inside the app folder, `<app_root>/plan/shared-plan.json`,
//! never in a workspace root, so no file tool can list, read or change it. It is `{"version":1,
//! "todos":[...]}`. Every read and write goes through `TodoPlan`, which owns the item rules (at
//! most 200 items, one `in_progress`, 100 KB legacy size). Nothing here reads Bridge 2 data, and
//! the plan is not tied to a project.
//!
//! A missing file is an empty plan. A store that is damaged, too large, linked (symlink, junction
//! or hard link) or not a regular file is an explicit error: it is neither read nor replaced, and
//! only the owner, on this PC, removes it.
use super::{Args, Ctx, Effect, Outcome, Output, Tool, shelf::{is_link, write_atomic}};
use crate::project_todo_model::TodoPlan;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    GetFileInformationByHandle,
};

const DIR: &str = "plan";
const FILE: &str = "shared-plan.json";
const VERSION: u64 = 1;
/// The model caps a plan near 100 KB of legacy JSON; the compact file is never larger, plus a few
/// bytes of envelope. Anything above this is not a plan this module wrote.
const MAX_STORE_BYTES: u64 = 128 * 1024;
const UNAVAILABLE: &str = "The shared plan is unavailable, so nothing was read or changed.";
const DAMAGED: &str = "The saved shared plan is damaged, too large, or a linked or irregular file, so it was not read or changed. The owner can fix it on this PC by deleting plan/shared-plan.json in the PC Bridge 4 data folder.";

/// Serializes every read and write of the store (and its temporary file). Never take another
/// lock while holding it.
static STORE: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    STORE.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- store ----

fn plain_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) && !is_link(path)
}

/// The store folder inside the app folder. `None`: it does not exist and `create` is false.
fn store_dir(app_root: &Path, create: bool) -> Result<Option<PathBuf>, String> {
    if !plain_dir(app_root) {
        return Err(UNAVAILABLE.into());
    }
    let dir = app_root.join(DIR);
    match fs::symlink_metadata(&dir) {
        Ok(_) if plain_dir(&dir) => Ok(Some(dir)),
        Ok(_) => Err(UNAVAILABLE.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !create => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(UNAVAILABLE.into()),
            }
            if plain_dir(&dir) {
                Ok(Some(dir))
            } else {
                Err(UNAVAILABLE.into())
            }
        }
        Err(_) => Err(UNAVAILABLE.into()),
    }
}

fn hard_links(file: &fs::File) -> Option<u32> {
    // SAFETY: the structure is plain data that the call fills in, and the handle stays open.
    let (ok, info) = unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        let ok = GetFileInformationByHandle(file.as_raw_handle(), &mut info);
        (ok, info)
    };
    (ok != 0).then_some(info.nNumberOfLinks)
}

/// The store's bytes, or `None` when there is no store yet. The file is opened without following
/// a link, then judged by what the open handle says, so it cannot be swapped between check and read.
fn read_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        // A folder, or a name this process may not open.
        Err(_) => return Err(DAMAGED.into()),
    };
    let meta = file.metadata().map_err(|_| UNAVAILABLE.to_owned())?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.len() > MAX_STORE_BYTES
        || hard_links(&file) != Some(1)
    {
        return Err(DAMAGED.into());
    }
    let mut data = Vec::new();
    file.take(MAX_STORE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|_| UNAVAILABLE.to_owned())?;
    if data.len() as u64 > MAX_STORE_BYTES {
        return Err(DAMAGED.into());
    }
    Ok(Some(data))
}

/// Parse and fully validate the stored plan. It must be exactly what `save` writes: the stored
/// items must equal what `TodoPlan` makes of them, so extra keys or unknown fields mean damage.
fn parse(data: &[u8]) -> Option<TodoPlan> {
    let Value::Object(mut stored) = serde_json::from_slice(data).ok()? else {
        return None;
    };
    if stored.len() != 2 || stored.get("version").and_then(Value::as_u64) != Some(VERSION) {
        return None;
    }
    let todos = stored.remove("todos")?;
    let mut plan = TodoPlan::default();
    let canonical = plan.replace(Some(&json!({"todos": todos}))).ok()?;
    (canonical["todos"] == todos).then_some(plan)
}

/// The current plan; an empty one when nothing was saved yet.
fn load(app_root: &Path) -> Result<TodoPlan, String> {
    let Some(dir) = store_dir(app_root, false)? else {
        return Ok(TodoPlan::default());
    };
    match read_bytes(&dir.join(FILE))? {
        None => Ok(TodoPlan::default()),
        Some(data) => parse(&data).ok_or_else(|| DAMAGED.to_owned()),
    }
}

/// Replace the whole plan. Invalid input creates nothing, and a damaged or linked store is never
/// overwritten.
fn save(app_root: &Path, request: &Value) -> Result<Value, String> {
    let mut plan = TodoPlan::default();
    let reply = plan
        .replace(Some(request))
        .map_err(|e| e.client_text().to_owned())?;
    let data = serde_json::to_vec(&json!({"version": VERSION, "todos": reply["todos"]}))
        .map_err(|_| UNAVAILABLE.to_owned())?;
    if data.len() as u64 > MAX_STORE_BYTES {
        return Err("Todo list exceeds 100 KB.".into());
    }
    let dir = store_dir(app_root, true)?.ok_or_else(|| UNAVAILABLE.to_owned())?;
    let path = dir.join(FILE);
    if let Some(old) = read_bytes(&path)? {
        parse(&old).ok_or_else(|| DAMAGED.to_owned())?;
    }
    write_atomic(&path, &data).map_err(|_| "Could not save the shared plan.".to_owned())?;
    Ok(reply)
}

// ---------------------------------------------------------------- tools ----

fn todo_read(ctx: &Ctx, _args: &Args) -> Outcome {
    let _lock = lock();
    let plan = load(&ctx.app_root)?;
    let reply = plan.read(None).map_err(|e| e.client_text().to_owned())?;
    Ok(Output::Json(reply))
}

fn todo_write(ctx: &Ctx, args: &Args) -> Outcome {
    let todos = args
        .raw("todos")
        .ok_or("Argument 'todos' is required.")?
        .clone();
    let request = json!({"todos": todos});
    let _lock = lock();
    save(&ctx.app_root, &request).map(Output::Json)
}

fn no_arguments() -> Value {
    json!({})
}

fn write_arguments() -> Value {
    json!({"todos": {
        "type": "array",
        "maxItems": 200,
        "description": "The complete plan; it replaces the saved one. At most one item may be in_progress.",
        "items": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "minLength": 1, "description": "What to do, in the imperative."},
                "status": {"type": "string", "enum": ["pending", "in_progress", "completed"]},
                "activeForm": {"type": "string", "description": "Optional present-tense wording while it is in progress."}
            },
            "required": ["content", "status"]
        }
    }})
}

pub(crate) const TOOLS: &[Tool] = &[
    Tool {
        name: "todo_read",
        description: "Read the shared plan (todo list) that every editor client of this bridge sees. It survives restarts. Returns {\"todos\":[{content,status,activeForm?}]}; empty until a plan is written.",
        effect: Effect::Read,
        group: None,
        open_world: false,
        schema: no_arguments,
        required: &[],
        run: todo_read,
    },
    Tool {
        name: "todo_write",
        description: "Replace the shared plan (todo list) with todos=[{content, status: pending|in_progress|completed, activeForm?}]. Up to 200 items and 100 KB, at most one in_progress. Send the whole list every time; all editor clients see the result, and it survives restarts.",
        effect: Effect::Write,
        group: None,
        open_world: false,
        schema: write_arguments,
        required: &["todos"],
        run: todo_write,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, check_args, testkit::Fixture};

    fn run(ctx: &Ctx, name: &str, args: Value) -> Outcome {
        let tool = TOOLS.iter().find(|t| t.name == name).expect("plan tool");
        call(tool, ctx, &check_args(tool, Some(&args))?)
    }

    fn json_of(outcome: Outcome) -> Value {
        match outcome.unwrap() {
            Output::Json(v) => v,
            Output::Text(t) => Value::String(t),
            Output::Image { note, .. } => note,
        }
    }

    fn store_file(ctx: &Ctx) -> PathBuf {
        ctx.app_root.join(DIR).join(FILE)
    }

    fn plan_of(titles: &[&str]) -> Value {
        json!({"todos": titles.iter().enumerate().map(|(n, t)| {
            json!({"content": t, "status": if n == 0 { "in_progress" } else { "pending" }})
        }).collect::<Vec<_>>()})
    }

    fn error(outcome: Outcome) -> String {
        outcome.err().expect("an error")
    }

    #[test]
    fn table_is_well_formed() {
        let names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(names, ["todo_read", "todo_write"]);
        for tool in TOOLS {
            let schema = (tool.schema)();
            for key in tool.required {
                assert!(schema.get(*key).is_some());
            }
            assert!(tool.group.is_none() && !tool.open_world);
        }
        assert_eq!(TOOLS[0].effect, Effect::Read);
        assert_eq!(TOOLS[1].effect, Effect::Write);
    }

    #[test]
    fn empty_then_write_read_and_replace() {
        let f = Fixture::new();
        assert_eq!(json_of(run(&f.ctx, "todo_read", json!({}))), json!({"todos": []}));
        assert!(!store_file(&f.ctx).exists(), "a read creates nothing");

        let first = json!({"todos": [
            {"content": "Design", "status": "completed", "ignored": 1},
            {"content": "Build", "status": "in_progress", "activeForm": "Building"},
            {"content": "Ship", "status": "pending"}
        ]});
        let expected = json!({"todos": [
            {"content": "Design", "status": "completed"},
            {"content": "Build", "status": "in_progress", "activeForm": "Building"},
            {"content": "Ship", "status": "pending"}
        ]});
        assert_eq!(json_of(run(&f.ctx, "todo_write", first)), expected);
        assert_eq!(json_of(run(&f.ctx, "todo_read", json!({}))), expected);

        let second = plan_of(&["Only one"]);
        assert_eq!(json_of(run(&f.ctx, "todo_write", second.clone())), second);
        assert_eq!(json_of(run(&f.ctx, "todo_read", json!({}))), second);
        assert_eq!(
            json_of(run(&f.ctx, "todo_write", json!({"todos": []}))),
            json!({"todos": []})
        );
    }

    #[test]
    fn save_and_reopen_from_disk_outside_the_workspace() {
        let f = Fixture::new();
        let plan = plan_of(&["Persist me ✓", "And me"]);
        json_of(run(&f.ctx, "todo_write", plan.clone()));

        let stored: Value = serde_json::from_slice(&fs::read(store_file(&f.ctx)).unwrap()).unwrap();
        assert_eq!(stored, json!({"version": 1, "todos": plan["todos"]}));
        let dir = store_file(&f.ctx).parent().unwrap().to_owned();
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(FILE)], "no temporary file is left");
        assert!(!store_file(&f.ctx).starts_with(f.path("")));
        assert_eq!(fs::read_dir(f.path("")).unwrap().count(), 0);

        // A new context for the same app folder sees the saved plan: nothing is cached in memory.
        let reopened = Ctx::new(&f.ctx.app_root);
        assert_eq!(json_of(run(&reopened, "todo_read", json!({}))), plan);
    }

    #[test]
    fn app_roots_are_isolated() {
        let (a, b) = (Fixture::new(), Fixture::new());
        let plan = plan_of(&["Only in A"]);
        json_of(run(&a.ctx, "todo_write", plan.clone()));
        assert_eq!(json_of(run(&b.ctx, "todo_read", json!({}))), json!({"todos": []}));
        json_of(run(&b.ctx, "todo_write", plan_of(&["Only in B"])));
        assert_eq!(json_of(run(&a.ctx, "todo_read", json!({}))), plan);
    }

    #[test]
    fn invalid_input_is_refused_and_keeps_the_saved_plan() {
        let f = Fixture::new();
        let prior = plan_of(&["Keep me"]);
        json_of(run(&f.ctx, "todo_write", prior.clone()));
        let before = fs::read(store_file(&f.ctx)).unwrap();

        let item = json!({"content": "a", "status": "pending"});
        for (n, bad) in [
            json!({"todos": "nope"}),
            json!({"todos": null}),
            json!({}),
            json!({"todos": [], "project": "other"}),
            json!({"todos": [null]}),
            json!({"todos": [{"content": "x", "status": "later"}]}),
            json!({"todos": [{"content": "  ", "status": "pending"}]}),
            json!({"todos": [{"content": "x", "status": "pending", "activeForm": 3}]}),
            json!({"todos": [{"content": "x", "status": "in_progress"}, {"content": "y", "status": "in_progress"}]}),
            json!({"todos": vec![item.clone(); 201]}),
            json!({"todos": [{"content": "x".repeat(100_001), "status": "pending"}]}),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(run(&f.ctx, "todo_write", bad).is_err(), "case {n}");
            assert_eq!(fs::read(store_file(&f.ctx)).unwrap(), before);
        }
        assert!(run(&f.ctx, "todo_read", json!({"project": "x"})).is_err());
        assert_eq!(json_of(run(&f.ctx, "todo_read", json!({}))), prior);

        let fresh = Fixture::new();
        assert!(run(&fresh.ctx, "todo_write", json!({"todos": [null]})).is_err());
        assert!(!store_file(&fresh.ctx).exists(), "a refused write creates nothing");
        assert!(run(&f.ctx, "todo_write", json!({"todos": vec![item; 200]})).is_ok());
    }

    #[test]
    fn large_plans_round_trip() {
        let f = Fixture::new();
        let big = json!({"todos": [{"content": format!("a{}", "\"".repeat(40_000)), "status": "pending"},
            {"content": "b".repeat(15_000), "status": "completed"}]});
        assert_eq!(json_of(run(&f.ctx, "todo_write", big.clone())), big);
        assert_eq!(json_of(run(&f.ctx, "todo_read", json!({}))), big);
    }

    #[test]
    fn a_damaged_store_is_an_explicit_error_and_is_never_overwritten() {
        let f = Fixture::new();
        json_of(run(&f.ctx, "todo_write", plan_of(&["Good"])));
        let path = store_file(&f.ctx);
        let valid_item = r#"{"content":"a","status":"pending"}"#;
        let oversized = vec![b' '; MAX_STORE_BYTES as usize + 1];
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("not json", b"{broken".to_vec()),
            ("empty", Vec::new()),
            ("array", b"[]".to_vec()),
            ("wrong version", format!(r#"{{"version":2,"todos":[{valid_item}]}}"#).into_bytes()),
            ("no version", format!(r#"{{"todos":[{valid_item}]}}"#).into_bytes()),
            ("extra key", br#"{"version":1,"todos":[],"x":1}"#.to_vec()),
            ("no todos", br#"{"version":1}"#.to_vec()),
            ("todos not a list", br#"{"version":1,"todos":{}}"#.to_vec()),
            ("bad status", br#"{"version":1,"todos":[{"content":"a","status":"x"}]}"#.to_vec()),
            ("unknown item key", br#"{"version":1,"todos":[{"content":"a","status":"pending","z":1}]}"#.to_vec()),
            ("two in progress", br#"{"version":1,"todos":[{"content":"a","status":"in_progress"},{"content":"b","status":"in_progress"}]}"#.to_vec()),
            ("not utf-8", vec![0xff, 0xfe, 0x00]),
            ("too large", oversized),
        ];
        for (what, bytes) in cases {
            fs::write(&path, &bytes).unwrap();
            let read = error(run(&f.ctx, "todo_read", json!({})));
            assert!(read.contains("damaged"), "{what}: {read}");
            let write = error(run(&f.ctx, "todo_write", plan_of(&["New"])));
            assert!(write.contains("damaged"), "{what}: {write}");
            assert_eq!(fs::read(&path).unwrap(), bytes, "{what}: left untouched");
            assert!(!read.contains(&*f.ctx.app_root.to_string_lossy()));
        }
        // The owner removes it on the PC, and the plan works again.
        fs::remove_file(&path).unwrap();
        assert_eq!(json_of(run(&f.ctx, "todo_read", json!({}))), json!({"todos": []}));
        json_of(run(&f.ctx, "todo_write", plan_of(&["Again"])));
    }

    #[test]
    fn a_folder_or_hard_link_in_place_of_the_store_is_refused() {
        let f = Fixture::new();
        let plan = plan_of(&["Linked"]);
        json_of(run(&f.ctx, "todo_write", plan.clone()));
        let path = store_file(&f.ctx);

        let alias = path.with_file_name("alias.json");
        fs::hard_link(&path, &alias).unwrap();
        assert!(error(run(&f.ctx, "todo_read", json!({}))).contains("damaged"));
        assert!(run(&f.ctx, "todo_write", plan_of(&["x"])).is_err());
        fs::remove_file(&alias).unwrap();
        assert_eq!(json_of(run(&f.ctx, "todo_read", json!({}))), plan);

        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(run(&f.ctx, "todo_read", json!({})).is_err());
        assert!(run(&f.ctx, "todo_write", plan_of(&["x"])).is_err());
        assert!(path.is_dir());
    }

    #[test]
    fn symlinked_store_and_folder_are_not_followed() {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        let f = Fixture::new();
        let elsewhere = f.ctx.app_root.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let target = elsewhere.join("target.json");
        let good = br#"{"version":1,"todos":[{"content":"outside","status":"pending"}]}"#;
        fs::write(&target, good).unwrap();

        let dir = f.ctx.app_root.join(DIR);
        fs::create_dir(&dir).unwrap();
        // Creating links needs a privilege on some Windows setups: skip when it is missing.
        if symlink_file(&target, dir.join(FILE)).is_ok() {
            assert!(error(run(&f.ctx, "todo_read", json!({}))).contains("damaged"));
            assert!(run(&f.ctx, "todo_write", plan_of(&["x"])).is_err());
            assert_eq!(fs::read(&target).unwrap(), good);
            fs::remove_file(dir.join(FILE)).unwrap();
        }
        fs::remove_dir(&dir).unwrap();
        if symlink_dir(&elsewhere, &dir).is_ok() {
            assert!(run(&f.ctx, "todo_read", json!({})).is_err());
            assert!(run(&f.ctx, "todo_write", plan_of(&["x"])).is_err());
            assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);
            fs::remove_dir(&dir).unwrap();
        }
    }

    #[test]
    fn concurrent_writers_leave_one_complete_plan() {
        let f = Fixture::new();
        let ctx = &f.ctx;
        std::thread::scope(|scope| {
            for n in 0..8 {
                scope.spawn(move || {
                    for round in 0..5 {
                        let title = format!("writer {n} round {round}");
                        json_of(run(ctx, "todo_write", plan_of(&[title.as_str(), "tail"])));
                        let seen = json_of(run(ctx, "todo_read", json!({})));
                        assert_eq!(seen["todos"].as_array().map(Vec::len), Some(2));
                    }
                });
            }
        });
        let last = json_of(run(ctx, "todo_read", json!({})));
        assert!(last["todos"][0]["content"].as_str().unwrap().starts_with("writer "));
        assert_eq!(fs::read_dir(ctx.app_root.join(DIR)).unwrap().count(), 1);
    }
}
