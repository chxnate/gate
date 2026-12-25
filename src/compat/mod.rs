//! Bridge 2-compatible tools. One typed table drives discovery, argument checks and dispatch.
pub(crate) mod approval;
mod archive;
mod blender_local;
mod resources;
mod rojo_build;
mod rojo_project;
mod studio_read;
mod vfx;
mod video;
mod branch_local;
mod copy_text;
mod folder_open;
mod window_list;
mod creative_view;
mod cloud_media;
mod preview_browser;
mod discord_bot;
mod repo_actions;
mod studio_flow;
mod dev_jobs;
#[cfg(test)]
mod creative_checks;
pub(crate) mod caps;
mod files;
mod diagnostics;
mod deps;
mod research;
mod github;
#[cfg(test)]
mod workflow;
mod git;
mod guide;
pub(crate) mod history;
mod http;
pub(crate) mod jobs;
mod library;
mod plan;
pub(crate) mod proc;
mod redact;
pub(crate) mod shelf;
mod shell;
mod web;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

pub(crate) use caps::Group;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Does not change files, accounts or running programs.
    Read,
    /// Changes something the owner can see; advertised as a writer.
    Write,
}

pub(crate) enum Output {
    Text(String),
    Json(Value),
    Image {
        note: Value,
        mime: &'static str,
        data: Vec<u8>,
    },
}

/// An `Err` is shown to the client verbatim: never put absolute paths or credentials in it.
pub(crate) type Outcome = Result<Output, String>;

pub(crate) struct Ctx {
    pub app_root: PathBuf,
    selection: Option<std::sync::Arc<shelf::Shelf>>,
}

impl Ctx {
    pub(crate) fn new(app_root: &Path) -> Self {
        Self {
            app_root: app_root.to_owned(),
            selection: None,
        }
    }
    pub(crate) fn shelf(&self) -> Result<shelf::Shelf, String> {
        let mut shelf = shelf::Shelf::open(&self.app_root)?;
        if let Some(snapshot) = &self.selection {
            shelf.inherit(snapshot)?;
        }
        Ok(shelf)
    }
}

pub(crate) struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub effect: Effect,
    /// Locally enabled permission group. `None` means always available to the edit token.
    pub group: Option<Group>,
    /// Reaches a network service or another program's live state.
    pub open_world: bool,
    /// JSON Schema `properties` object and the required names.
    pub schema: fn() -> Value,
    pub required: &'static [&'static str],
    pub run: fn(&Ctx, &Args) -> Outcome,
}

impl Tool {
    fn spec(&self) -> Value {
        let writer = self.effect == Effect::Write;
        let mut description = self.description.to_owned();
        if let Some(group) = self.group {
            description.push_str(&format!(
                " Needs the \"{}\" permission, which only the owner can turn on in the PC Bridge 4 window.",
                group.label()
            ));
        }
        json!({
            "name": self.name,
            "description": description,
            "inputSchema": {"type":"object","properties":(self.schema)(),
                "required":self.required,"additionalProperties":false},
            "annotations": {"readOnlyHint":!writer,"destructiveHint":writer,
                "idempotentHint":!writer,"openWorldHint":self.open_world}
        })
    }
}

/// Checked arguments. Missing optional values fall back to the caller's legacy default.
pub(crate) struct Args(Map<String, Value>);

impl Args {
    pub(crate) fn str<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.0.get(key).and_then(Value::as_str).unwrap_or(default)
    }
    pub(crate) fn int(&self, key: &str, default: i64) -> i64 {
        self.0.get(key).and_then(Value::as_i64).unwrap_or(default)
    }
    #[allow(dead_code)]
    pub(crate) fn num(&self, key: &str, default: f64) -> f64 {
        self.0.get(key).and_then(Value::as_f64).unwrap_or(default)
    }
    pub(crate) fn flag(&self, key: &str, default: bool) -> bool {
        self.0.get(key).and_then(Value::as_bool).unwrap_or(default)
    }
    #[allow(dead_code)]
    pub(crate) fn raw(&self, key: &str) -> Option<&Value> {
        self.0.get(key).filter(|v| !v.is_null())
    }
}

const TABLES: &[&[Tool]] = &[
    web::TOOLS,
    web::pages::TOOLS,
    research::TOOLS,
    files::TOOLS,
    files::coding::TOOLS,
    files::search::TOOLS,
    library::TOOLS,
    plan::TOOLS,
    archive::TOOLS,
    diagnostics::TOOLS,
    deps::TOOLS,
    web::doc_download::TOOLS,
    github::TOOLS,
    git::TOOLS,
    guide::TOOLS,
    shell::TOOLS,
    jobs::TOOLS,
    blender_local::TOOLS,
    resources::TOOLS,
    rojo_build::TOOLS,
    rojo_project::TOOLS,
    studio_read::TOOLS,
    studio_read::LAUNCH,
    vfx::TOOLS,
    video::TOOLS,
    vfx::EXPORT,
    branch_local::TOOLS,
    copy_text::TOOLS,
    folder_open::TOOLS,
    window_list::TOOLS,
    creative_view::TOOLS,
    cloud_media::TOOLS,
    preview_browser::TOOLS,
    discord_bot::TOOLS,
    repo_actions::TOOLS,
    studio_flow::TOOLS,
    dev_jobs::TOOLS,
    blender_local::RECIPES,
];

pub(crate) fn tools() -> impl Iterator<Item = &'static Tool> {
    TABLES.iter().flat_map(|table| table.iter())
}

pub(crate) fn active_groups() -> impl Iterator<Item = Group> {
    Group::ALL.into_iter().filter(|group| *group == Group::Env || tools().any(|t| t.group == Some(*group)))
}

pub(crate) fn active_groups_mask() -> u32 {
    static MASK: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *MASK.get_or_init(|| active_groups().fold(0u32, |m, g| m | g.bit()))
}

pub(crate) fn find(name: &str) -> Option<&'static Tool> {
    static INDEX: std::sync::OnceLock<std::collections::HashMap<&'static str, &'static Tool>> =
        std::sync::OnceLock::new();
    INDEX
        .get_or_init(|| tools().map(|tool| (tool.name, tool)).collect())
        .get(name)
        .copied()
}

pub(crate) fn specs() -> impl Iterator<Item = Value> {
    static CACHED: std::sync::OnceLock<Vec<Value>> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| tools().map(Tool::spec).collect())
        .iter()
        .cloned()
}

fn cached_schema(tool: &Tool) -> std::borrow::Cow<'static, Value> {
    static SCHEMAS: std::sync::OnceLock<std::collections::HashMap<&'static str, Value>> =
        std::sync::OnceLock::new();
    let map = SCHEMAS.get_or_init(|| tools().map(|t| (t.name, (t.schema)())).collect());
    if let Some(found) = find(tool.name)
        && std::ptr::eq(found, tool)
        && let Some(schema) = map.get(tool.name)
    {
        return std::borrow::Cow::Borrowed(schema);
    }
    std::borrow::Cow::Owned((tool.schema)())
}

fn type_matches(expected: &Value, value: &Value) -> bool {
    let one = |name: &str| match name {
        "string" => value.is_string(),
        "integer" => value.as_i64().is_some(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "null" => value.is_null(),
        _ => false,
    };
    match expected {
        Value::String(name) => one(name),
        Value::Array(names) => names.iter().filter_map(Value::as_str).any(one),
        _ => true,
    }
}

/// Refuse unknown, missing and wrongly typed arguments before any tool code runs.
pub(crate) fn check_args(tool: &Tool, args: Option<&Value>) -> Result<Args, String> {
    let map = match args {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Err("Arguments must be an object.".into()),
    };
    let schema = cached_schema(tool);
    for (key, value) in &map {
        let Some(rule) = schema.get(key) else {
            return Err(format!("{} does not take that argument.", tool.name));
        };
        if !type_matches(&rule["type"], value) {
            return Err(format!("Argument '{key}' has the wrong type."));
        }
        if let (Some(text), Some(limit)) = (value.as_str(), rule["maxLength"].as_u64())
            && text.chars().count() as u64 > limit
        {
            return Err(format!("Argument '{key}' is too long."));
        }
        if value.as_str().is_some_and(|text| text.contains('\0')) {
            return Err(format!("Argument '{key}' contains a NUL character."));
        }
    }
    for key in tool.required {
        if !map.contains_key(*key) {
            return Err(format!("Argument '{key}' is required."));
        }
    }
    Ok(Args(map))
}

pub(crate) fn call(tool: &Tool, ctx: &Ctx, args: &Args) -> Outcome {
    if let Some(group) = tool.group
        && !caps::enabled(&ctx.app_root, group)
    {
        return Err(format!(
            "\"{}\" is turned off on this PC. The owner can turn it on in PC Bridge 4 > Modules > Tool permissions.",
            group.label()
        ));
    }
    // Keep collection pins alive across argument resolution, I/O and history recording.
    // Network, shell, account and app tools retain their previous roots.
    let local;
    let ctx = if ctx.selection.is_none() && (tool.name == "server_info"
        || matches!(tool.name, "undo_change" | "list_changes" | "copy_path" | "roblox_open_studio" | "video_import")
        || (tool.schema)().get("project_dir").is_some()) {
        let mut view = shelf::Shelf::open(&ctx.app_root)?;
        view.add_collection(&ctx.app_root)?;
        let project = args.str("project_dir", "");
        let mut extra = view.requested_project(&ctx.app_root, project)?;
        if project.is_empty() {
            let keys: &[&str] = match tool.name {
                "roblox_open_studio" => &["place_file"],
                "copy_path" => &["source", "destination"],
                "video_import" => &["source"],
                _ if (tool.schema)().get("project_dir").is_some() => &["path"],
                _ => &[],
            };
            for key in keys {
                extra |= view.project_for_path(&ctx.app_root, args.str(key, ""))?;
            }
        }
        // This permission extends text tools only, never bulk exports or search.
        view.allow_env = !extra && matches!(tool.name, "list_files" | "read_text_file" | "write_text_file"
            | "edit_file" | "edit_file_multi" | "undo_change" | "list_changes")
            && caps::enabled(&ctx.app_root, Group::Env);
        local = Ctx { app_root: ctx.app_root.clone(), selection: Some(std::sync::Arc::new(view)) };
        &local
    } else { ctx };
    if args.raw("project_dir").is_some() {
        let scoped = files::in_project(ctx, args)?;
        return (tool.run)(ctx, &scoped);
    }
    (tool.run)(ctx, args)
}

// Read-only acceptance. Verifies configured workspace discovery returns structured roots.
pub(crate) fn check_names(info: &Value) -> bool {
    info["roots"]
        .as_array()
        .is_some_and(|roots| !roots.is_empty())
        && info["projects"].as_array().is_some()
}

pub(crate) fn check_collection(app: &Path) -> Result<(), String> {
    let ctx = Ctx::new(app);
    let read = |name: &str, args: Value| -> Result<Value, String> {
        let t = find(name).ok_or("Missing collection reader")?;
        if t.effect != Effect::Read { return Err("Unexpected tool type".into()); }
        match call(t, &ctx, &check_args(t, Some(&args))?)? {
            Output::Json(v) => Ok(v),
            _ => Err("Unexpected collection response".into()),
        }
    };
    let info = read("server_info", json!({}))?;
    if !check_names(&info) { return Err("Project workspace discovery check failed".into()); }
    Ok(())
}

/// MCP content blocks for a finished call.
pub(crate) fn content(outcome: Outcome) -> (Value, bool) {
    let text = |t: String| json!({"type":"text","text":t});
    match outcome {
        Ok(Output::Text(t)) => (json!([text(t)]), false),
        Ok(Output::Json(v)) => (json!([text(v.to_string())]), false),
        Ok(Output::Image { note, mime, data }) => (
            json!([text(note.to_string()),
                {"type":"image","data":STANDARD.encode(data),"mimeType":mime}]),
            false,
        ),
        Err(message) => (json!([text(message)]), true),
    }
}

/// Keep the beginning of a long text, like the legacy `head` helper.
pub(crate) fn head(text: &str, max: usize, hint: &str) -> String {
    match text.char_indices().nth(max) {
        None => text.to_owned(),
        Some((at, _)) => {
            let more = text[at..].chars().count();
            let hint = if hint.is_empty() {
                String::new()
            } else {
                format!("; {hint}")
            };
            format!("{}\n...[truncated: {more} more chars{hint}]", &text[..at])
        }
    }
}

/// Keep the end of a long text, like the legacy `tail` helper.
pub(crate) fn tail(text: &str, max: usize) -> String {
    let total = text.chars().count();
    if total <= max {
        return text.to_owned();
    }
    let cut = total - max;
    let at = text.char_indices().nth(cut).map_or(0, |(i, _)| i);
    format!("...[truncated: {cut} chars]...\n{}", &text[at..])
}

#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A disposable app root named PCBridge4 with an empty Projects shelf; removed on drop.
    pub(crate) struct Fixture {
        base: PathBuf,
        pub ctx: Ctx,
    }
    impl Fixture {
        pub(crate) fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let base = std::env::temp_dir().join(format!(
                "pcb4-compat-{}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let app = base.join("PCBridge4");
            std::fs::create_dir_all(app.join("workspace").join("Projects")).unwrap();
            std::fs::create_dir_all(app.join("settings")).unwrap();
            std::fs::create_dir_all(app.join("logs")).unwrap();
            Self {
                base,
                ctx: Ctx::new(&app),
            }
        }
        pub(crate) fn path(&self, rel: &str) -> PathBuf {
            self.ctx.app_root.join("workspace").join("Projects").join(rel)
        }
        pub(crate) fn write(&self, rel: &str, data: &[u8]) {
            let path = self.path(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, data).unwrap();
        }
        /// Validate arguments and run one registered tool, as the MCP route does.
        pub(crate) fn call(&self, name: &str, args: Value) -> Outcome {
            let tool = find(name).expect("registered tool");
            call(tool, &self.ctx, &check_args(tool, Some(&args))?)
        }
        pub(crate) fn json(&self, name: &str, args: Value) -> Value {
            match self.call(name, args).unwrap() {
                Output::Json(v) => v,
                Output::Text(t) => Value::String(t),
                Output::Image { note, .. } => note,
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_names_are_unique_and_required_arguments_exist() {
        let mut seen = std::collections::BTreeSet::new();
        for tool in tools() {
            assert!(seen.insert(tool.name), "duplicate {}", tool.name);
            let schema = cached_schema(tool);
            for key in tool.required {
                assert!(schema.get(*key).is_some(), "{} {key}", tool.name);
            }
        }
    }

    #[test]
    fn registered_legacy_names_match_the_audited_v2_catalog() {
        use std::collections::BTreeSet;
        let catalog: Value = serde_json::from_str(include_str!("../../docs/2026-12-20_Tool_Catalogs.json")).unwrap();
        let legacy: BTreeSet<_> = catalog["v2_live"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        let video_names: BTreeSet<_> = video::TOOLS.iter().map(|t| t.name).collect();
        let expected: BTreeSet<_> = legacy.union(&video_names).copied().collect();
        let registered: BTreeSet<_> = tools().map(|t| t.name).collect();
        assert_eq!(legacy.len(), 134);
        assert_eq!(registered, expected);
        assert_eq!(tools().count(), expected.len());
    }

    #[test]
    fn groups_are_off_until_enabled_locally() {
        let f = testkit::Fixture::new();
        for tool in tools().filter(|t| t.group.is_some()) {
            let err = call(tool, &f.ctx, &Args(Map::new())).err().unwrap();
            assert!(err.contains("turned off"), "{}", tool.name);
        }
    }
}
