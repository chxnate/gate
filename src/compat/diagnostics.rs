//! `run_diagnostics`: static, read-only checks of a file or project folder.
//!
//! Nothing is built, run or executed: no lint, typecheck, test, build script, package script,
//! Rojo or external program. Rust sources are parsed in-process with `syn` (syntax only); JSON
//! and TOML are parsed and manifests (Cargo.toml, package.json, Rojo `*.project.json`) get shape
//! checks. Findings carry `file:line:column` and a short library message; source text is never
//! echoed. Paths go through the shelf, so roots, protected names, links and size limits apply.
//!
//! Line numbers for Rust need `proc-macro2` built with `span-locations` (a feature of syn's own
//! dependency); without it Rust findings still appear, just without line and column.
use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool,
    redact::redact,
    shelf::{PROTECTED, Shelf, is_link, name_ok},
};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FILES: usize = 2000;
const MAX_ENTRIES: usize = 50_000;
const MAX_DEPTH: usize = 32;
const MAX_TREE_DEPTH: usize = 64;
const MAX_MESSAGE: usize = 200;
const SECONDS: u64 = 20;
const STACK: usize = 16 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    ".git", "target", "node_modules", ".venv", "venv", "__pycache__", ".idea", ".vs", ".vscode",
    ".mypy_cache", ".pytest_cache", ".gradle",
];
const DEP_SECTIONS: &[&str] = &["dependencies", "dev-dependencies", "build-dependencies"];
const ROJO_FIELDS: &[&str] = &[
    "name", "tree", "servePort", "serveAddress", "servePlaceIds", "placeId", "gameId",
    "globIgnorePaths", "emitLegacyScripts",
];
const NOTE: &str = "Static checks only: nothing was built, run or executed. Rust is checked for syntax, JSON/TOML for syntax and manifest shape; types, names and tests are not checked. Manifest line numbers are best effort.";

// ------------------------------------------------------------------ kinds ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Rust,
    Cargo,
    Toml,
    Package,
    Rojo,
    Json,
}

impl Kind {
    const ALL: [Self; 6] = [Self::Rust, Self::Cargo, Self::Toml, Self::Package, Self::Rojo, Self::Json];

    fn key(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Cargo => "cargo",
            Self::Toml => "toml",
            Self::Package => "package",
            Self::Rojo => "rojo",
            Self::Json => "json",
        }
    }

    /// The check a file name asks for, or `None` for files this tool leaves alone. JSON with
    /// comments (tsconfig, jsconfig, eslintrc) is not strict JSON, so it is not judged as such.
    fn of(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        if lower == "cargo.toml" {
            return Some(Self::Cargo);
        }
        if lower == "package.json" {
            return Some(Self::Package);
        }
        if lower.ends_with(".project.json") {
            return Some(Self::Rojo);
        }
        match lower.rsplit_once('.')?.1 {
            "rs" => Some(Self::Rust),
            "toml" => Some(Self::Toml),
            "json" => {
                let commented = lower.starts_with("tsconfig")
                    || lower.starts_with("jsconfig")
                    || lower.starts_with(".eslintrc");
                (!commented).then_some(Self::Json)
            }
            _ => None,
        }
    }
}

fn wanted_kinds(text: &str) -> Result<Vec<Kind>, String> {
    let mut out = Vec::new();
    for word in text.split(',').map(str::trim).filter(|w| !w.is_empty()) {
        let kind = Kind::ALL
            .into_iter()
            .find(|k| k.key().eq_ignore_ascii_case(word))
            .ok_or_else(|| {
                format!("Unknown kind '{}'. Use: rust, cargo, toml, package, rojo, json.", clean(word))
            })?;
        if !out.contains(&kind) {
            out.push(kind);
        }
    }
    Ok(if out.is_empty() { Kind::ALL.to_vec() } else { out })
}

// --------------------------------------------------------------- findings ----

struct Finding {
    error: bool,
    line: Option<usize>,
    col: Option<usize>,
    message: String,
}

fn finding(error: bool, line: Option<usize>, col: Option<usize>, message: &str) -> Finding {
    Finding { error, line, col, message: clean(message) }
}

fn err(line: Option<usize>, message: impl AsRef<str>) -> Finding {
    finding(true, line, None, message.as_ref())
}

fn warn(line: Option<usize>, message: impl AsRef<str>) -> Finding {
    finding(false, line, None, message.as_ref())
}

/// One short line: control characters gone, credential-looking text withheld, length capped.
fn clean(text: &str) -> String {
    let one = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let one: String = one.chars().filter(|c| !c.is_control()).collect();
    let (shown, withheld) = redact(&one);
    if withheld {
        return "(message withheld)".to_owned();
    }
    let mut out: String = shown.chars().take(MAX_MESSAGE).collect();
    if shown.chars().count() > MAX_MESSAGE {
        out.push_str("...");
    }
    out
}

fn line_col(text: &str, at: usize) -> Option<(usize, usize)> {
    let mut at = at.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    let before = text.get(..at)?;
    let line = before.bytes().filter(|b| *b == b'\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    Some((line, col))
}

/// First line holding `"key":`, for findings about a parsed value that has no position.
fn json_line(text: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    let mut from = 0;
    while let Some(i) = text[from..].find(&needle) {
        let at = from + i;
        let end = at + needle.len();
        if text[end..].trim_start().starts_with(':') {
            return line_col(text, at).map(|p| p.0);
        }
        from = end;
    }
    None
}

/// Like `json_line`, preferring the occurrence whose string value is `value`.
fn json_line_with(text: &str, key: &str, value: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    let want = format!("\"{value}\"");
    let mut from = 0;
    while let Some(i) = text[from..].find(&needle) {
        let at = from + i;
        let end = at + needle.len();
        if let Some(rest) = text[end..].trim_start().strip_prefix(':')
            && rest.trim_start().starts_with(&want)
        {
            return line_col(text, at).map(|p| p.0);
        }
        from = end;
    }
    json_line(text, key)
}

/// First line that assigns `key` or opens a table whose dotted name contains it.
fn toml_line(text: &str, key: &str) -> Option<usize> {
    text.lines()
        .position(|line| {
            let t = line.trim_start();
            if let Some(rest) = t.strip_prefix(key) {
                return rest.trim_start().starts_with(['=', '.']);
            }
            t.starts_with('[')
                && t.trim_start_matches('[')
                    .split(']')
                    .next()
                    .unwrap_or("")
                    .split('.')
                    .any(|part| part.trim().trim_matches(|c| c == '"' || c == '\'') == key)
        })
        .map(|i| i + 1)
}

// ----------------------------------------------------------------- parsers ----

fn parse_json(text: &str) -> Result<Value, Finding> {
    serde_json::from_str::<Value>(text).map_err(|e| {
        let full = e.to_string();
        let message = full.split(" at line ").next().unwrap_or(&full);
        finding(
            true,
            (e.line() > 0).then_some(e.line()),
            (e.column() > 0).then_some(e.column()),
            message,
        )
    })
}

fn parse_toml(text: &str) -> Result<toml::Table, Finding> {
    toml::from_str::<toml::Table>(text).map_err(|e| {
        let at = e.span().and_then(|s| line_col(text, s.start));
        finding(true, at.map(|p| p.0), at.map(|p| p.1), e.message())
    })
}

fn check_rust(text: &str) -> Vec<Finding> {
    match syn::parse_file(text) {
        Ok(_) => Vec::new(),
        Err(error) => error
            .into_iter()
            .take(10)
            .map(|one| {
                let start = one.span().start();
                let known = start.line > 0;
                finding(
                    true,
                    known.then_some(start.line),
                    known.then_some(start.column + 1),
                    &one.to_string(),
                )
            })
            .collect(),
    }
}

// ------------------------------------------------------------- Cargo.toml ----

fn crate_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 64
        && chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || c == '-' || c == '_')
}

fn semver_like(version: &str) -> bool {
    let core = version.split(['+', '-']).next().unwrap_or("");
    let parts: Vec<_> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn absolute(path: &str) -> bool {
    path.starts_with(['/', '\\']) || path.as_bytes().get(1) == Some(&b':')
}

fn check_deps(text: &str, value: Option<&toml::Value>, label: &str, out: &mut Vec<Finding>) {
    let Some(value) = value else { return };
    let Some(table) = value.as_table() else {
        out.push(err(toml_line(text, label.rsplit('.').next().unwrap_or(label)), format!("[{label}] must be a table.")));
        return;
    };
    for (name, spec) in table {
        match spec {
            toml::Value::String(version) => {
                if version.trim().is_empty() {
                    out.push(err(toml_line(text, name), format!("Dependency '{name}' has an empty version.")));
                }
            }
            toml::Value::Table(t) => {
                let sourced = ["version", "path", "git", "workspace"].iter().any(|k| t.contains_key(*k));
                if !sourced {
                    out.push(err(
                        toml_line(text, name),
                        format!("Dependency '{name}' needs version, path, git or workspace."),
                    ));
                }
                if let Some(toml::Value::String(path)) = t.get("path")
                    && absolute(path)
                {
                    out.push(warn(
                        toml_line(text, name),
                        format!("Dependency '{name}' uses an absolute path, which will not move between PCs."),
                    ));
                }
            }
            _ => out.push(err(
                toml_line(text, name),
                format!("Dependency '{name}' must be a version string or a table."),
            )),
        }
    }
}

fn check_cargo(text: &str, root: &toml::Table) -> Vec<Finding> {
    let mut out = Vec::new();
    let package = root.get("package").and_then(toml::Value::as_table);
    let workspace = root.get("workspace").and_then(toml::Value::as_table);
    for key in ["package", "workspace"] {
        if root.get(key).is_some_and(|v| !v.is_table()) {
            out.push(err(toml_line(text, key), format!("[{key}] must be a table.")));
        }
    }
    if root.get("package").is_none() && root.get("workspace").is_none() {
        out.push(err(None, "Cargo.toml needs a [package] or [workspace] table."));
    }
    if let Some(p) = package {
        match p.get("name") {
            None => out.push(err(toml_line(text, "package"), "[package] has no name.")),
            Some(toml::Value::String(n)) if crate_name_ok(n) => {}
            Some(toml::Value::String(_)) => out.push(err(
                toml_line(text, "name"),
                "Package name must start with a letter or '_' and use only letters, digits, '-' and '_'.",
            )),
            Some(_) => out.push(err(toml_line(text, "name"), "Package name must be a string.")),
        }
        match p.get("version") {
            None | Some(toml::Value::Table(_)) => {}
            Some(toml::Value::String(v)) if semver_like(v) => {}
            Some(toml::Value::String(_)) => {
                out.push(err(toml_line(text, "version"), "Package version must look like 1.2.3."));
            }
            Some(_) => out.push(err(toml_line(text, "version"), "Package version must be a string.")),
        }
        match p.get("edition") {
            None | Some(toml::Value::Table(_)) => {}
            Some(toml::Value::String(e)) if ["2015", "2018", "2021", "2024"].contains(&e.as_str()) => {}
            Some(_) => out.push(err(toml_line(text, "edition"), "Edition must be \"2015\", \"2018\", \"2021\" or \"2024\".")),
        }
    }
    for section in DEP_SECTIONS {
        check_deps(text, root.get(*section), section, &mut out);
    }
    if let Some(w) = workspace {
        if w.get("members").is_some_and(|m| !m.as_array().is_some_and(|a| a.iter().all(toml::Value::is_str))) {
            out.push(err(toml_line(text, "members"), "workspace.members must be an array of strings."));
        }
        check_deps(text, w.get("dependencies"), "workspace.dependencies", &mut out);
    }
    if let Some(targets) = root.get("target").and_then(toml::Value::as_table) {
        for config in targets.values() {
            if let Some(table) = config.as_table() {
                for &section in DEP_SECTIONS {
                    check_deps(text, table.get(section), section, &mut out);
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------ package.json ----

fn string_map(value: &Value) -> bool {
    value.as_object().is_some_and(|m| m.values().all(Value::is_string))
}

fn string_list(value: &Value) -> bool {
    value.as_array().is_some_and(|a| a.iter().all(Value::is_string))
}

fn check_package(text: &str, value: &Value) -> Vec<Finding> {
    let Some(root) = value.as_object() else {
        return vec![err(None, "package.json must contain a JSON object.")];
    };
    let mut out = Vec::new();
    for key in ["name", "version", "main", "description"] {
        if root.get(key).is_some_and(|v| !v.is_string()) {
            out.push(err(json_line(text, key), format!("\"{key}\" must be a string.")));
        }
    }
    if let Some(Value::String(name)) = root.get("name")
        && (name.trim().is_empty()
            || name.len() > 214
            || name.contains(char::is_whitespace)
            || name.starts_with(['.', '_']))
    {
        out.push(err(json_line(text, "name"), "\"name\" is not a valid npm package name."));
    }
    if root.get("private").is_some_and(|v| !v.is_boolean()) {
        out.push(err(json_line(text, "private"), "\"private\" must be true or false."));
    }
    if root.get("scripts").is_some_and(|v| !string_map(v)) {
        out.push(err(json_line(text, "scripts"), "\"scripts\" must be an object of strings (they are never run here)."));
    }
    for key in ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"] {
        if root.get(key).is_some_and(|v| !string_map(v)) {
            out.push(err(json_line(text, key), format!("\"{key}\" must be an object of version strings.")));
        }
    }
    if let Some(w) = root.get("workspaces")
        && !(string_list(w) || w.get("packages").is_some_and(string_list))
    {
        out.push(err(json_line(text, "workspaces"), "\"workspaces\" must be an array of strings or have a \"packages\" array."));
    }
    out
}

// -------------------------------------------------------------------- Rojo ----

/// `Some(false)` only for a plain relative path below `base` that names nothing. Anything
/// absolute, parent-relative, linked or protected is not looked at.
fn safe_exists(base: &Path, rel: &str) -> Option<bool> {
    let mut cur = base.to_owned();
    let mut any = false;
    for part in rel.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || !name_ok(part) {
            return None;
        }
        cur.push(part);
        any = true;
        if is_link(&cur) {
            return None;
        }
    }
    any.then(|| fs::symlink_metadata(&cur).is_ok())
}

fn rojo_path(text: &str, dir: Option<&Path>, value: &Value, out: &mut Vec<Finding>) {
    let (path, optional) = match value {
        Value::String(s) => (s.as_str(), false),
        Value::Object(o) => match o.get("optional") {
            Some(Value::String(s)) => (s.as_str(), true),
            _ => {
                out.push(err(json_line(text, "$path"), "$path as an object needs a string \"optional\"."));
                return;
            }
        },
        _ => {
            out.push(err(json_line(text, "$path"), "$path must be a string or {\"optional\": string}."));
            return;
        }
    };
    let line = json_line_with(text, "$path", path);
    if path.trim().is_empty() {
        out.push(err(line, "$path is empty."));
    } else if absolute(path) {
        out.push(warn(line, "$path is absolute, so the project will not move between PCs."));
    } else if !optional
        && let Some(dir) = dir
        && safe_exists(dir, path) == Some(false)
    {
        out.push(warn(line, format!("$path target \"{path}\" was not found next to the project file.")));
    }
}

fn rojo_node(text: &str, dir: Option<&Path>, node: &Map<String, Value>, depth: usize, out: &mut Vec<Finding>) {
    if depth > MAX_TREE_DEPTH {
        out.push(err(None, "The tree is nested too deeply to check."));
        return;
    }
    if depth == 0 && !node.contains_key("$className") && !node.contains_key("$path") {
        out.push(err(json_line(text, "tree"), "The tree root needs $className or $path."));
    }
    for (key, value) in node {
        let line = json_line(text, key);
        match key.as_str() {
            "$className" | "$id" => {
                if !value.is_string() {
                    out.push(err(line, format!("{key} must be a string.")));
                }
            }
            "$ignoreUnknownInstances" => {
                if !value.is_boolean() {
                    out.push(err(line, format!("{key} must be true or false.")));
                }
            }
            "$properties" | "$attributes" => {
                if !value.is_object() {
                    out.push(err(line, format!("{key} must be an object.")));
                }
            }
            "$path" => rojo_path(text, dir, value, out),
            other if other.starts_with('$') => out.push(warn(line, format!("Unknown Rojo key {other}."))),
            _ => match value.as_object() {
                Some(child) => rojo_node(text, dir, child, depth + 1, out),
                None => out.push(err(line, format!("Child \"{key}\" must be an object."))),
            },
        }
    }
}

fn check_rojo(text: &str, dir: Option<&Path>, value: &Value) -> Vec<Finding> {
    let Some(root) = value.as_object() else {
        return vec![err(None, "A Rojo project file must contain a JSON object.")];
    };
    let mut out = Vec::new();
    match root.get("name") {
        Some(Value::String(s)) if !s.trim().is_empty() => {}
        Some(_) => out.push(err(json_line(text, "name"), "\"name\" must be a non-empty string.")),
        None => out.push(err(None, "The project has no \"name\".")),
    }
    if root.get("servePort").is_some_and(|p| !p.as_u64().is_some_and(|n| (1..=65535).contains(&n))) {
        out.push(err(json_line(text, "servePort"), "\"servePort\" must be a port number from 1 to 65535."));
    }
    if root.get("globIgnorePaths").is_some_and(|v| !string_list(v)) {
        out.push(err(json_line(text, "globIgnorePaths"), "\"globIgnorePaths\" must be an array of strings."));
    }
    for key in root.keys() {
        if !ROJO_FIELDS.contains(&key.as_str()) {
            out.push(warn(json_line(text, key), format!("Unknown top-level field \"{key}\".")));
        }
    }
    match root.get("tree") {
        Some(Value::Object(tree)) => rojo_node(text, dir, tree, 0, &mut out),
        Some(_) => out.push(err(json_line(text, "tree"), "\"tree\" must be an object.")),
        None => out.push(err(None, "The project has no \"tree\".")),
    }
    out
}

fn run_kind(kind: Kind, text: &str, dir: Option<&Path>) -> Vec<Finding> {
    match kind {
        Kind::Rust => check_rust(text),
        Kind::Toml => parse_toml(text).err().into_iter().collect(),
        Kind::Cargo => match parse_toml(text) {
            Ok(table) => check_cargo(text, &table),
            Err(f) => vec![f],
        },
        Kind::Json => parse_json(text).err().into_iter().collect(),
        Kind::Package => match parse_json(text) {
            Ok(v) => check_package(text, &v),
            Err(f) => vec![f],
        },
        Kind::Rojo => match parse_json(text) {
            Ok(v) => check_rojo(text, dir, &v),
            Err(f) => vec![f],
        },
    }
}

// ------------------------------------------------------------------ report ----

struct Issue {
    finding: Finding,
    file: String,
    check: &'static str,
}

impl Issue {
    fn json(&self) -> Value {
        let f = &self.finding;
        let place = match (f.line, f.col) {
            (Some(l), Some(c)) => format!("{}:{l}:{c}", self.file),
            (Some(l), None) => format!("{}:{l}", self.file),
            _ => self.file.clone(),
        };
        let severity = if f.error { "error" } else { "warning" };
        let mut out = json!({"severity":severity,"check":self.check,"file":self.file,
            "message":f.message,"text":format!("{place}: {severity}: {}", f.message)});
        if let Some(l) = f.line {
            out["line"] = json!(l);
        }
        if let Some(c) = f.col {
            out["column"] = json!(c);
        }
        out
    }
}

struct Report {
    issues: Vec<Issue>,
    max: usize,
    dropped: usize,
    errors: usize,
    warnings: usize,
    checked: usize,
    skipped: BTreeMap<&'static str, usize>,
    stopped: Option<&'static str>,
}

impl Report {
    fn new(max: usize) -> Self {
        Self {
            issues: Vec::new(),
            max,
            dropped: 0,
            errors: 0,
            warnings: 0,
            checked: 0,
            skipped: BTreeMap::new(),
            stopped: None,
        }
    }
    fn skip(&mut self, why: &'static str) {
        *self.skipped.entry(why).or_insert(0) += 1;
    }
    fn add(&mut self, file: &str, kind: Kind, finding: Finding) {
        if finding.error {
            self.errors += 1;
        } else {
            self.warnings += 1;
        }
        if self.issues.len() < self.max {
            self.issues.push(Issue { finding, file: file.to_owned(), check: kind.key() });
        } else {
            self.dropped += 1;
        }
    }
}

#[derive(Clone, Copy)]
enum Skip {
    Protected,
    Linked,
    TooLarge,
    NotText,
    Unreadable,
    Budget,
}

impl Skip {
    fn key(self) -> &'static str {
        match self {
            Self::Protected => "protected",
            Self::Linked => "linked",
            Self::TooLarge => "too_large",
            Self::NotText => "not_text",
            Self::Unreadable => "unreadable",
            Self::Budget => "size_budget",
        }
    }
    fn why(self) -> &'static str {
        match self {
            Self::Protected => PROTECTED,
            Self::Linked => "That path is a link or not a regular file.",
            Self::TooLarge => "That file is larger than 1 MiB; diagnostics do not read it.",
            Self::NotText => "That file is not UTF-8 text (UTF-16 files are not checked).",
            Self::Unreadable => "Could not read that file.",
            Self::Budget => "The 32 MiB read budget is used up.",
        }
    }
}

fn decode(data: &[u8]) -> Option<&str> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    std::str::from_utf8(data).ok()
}

fn check_file(shelf: &Shelf, path: &Path, kind: Kind, bytes: &mut u64, report: &mut Report) -> Result<(), Skip> {
    let checked = shelf.resolve(&path.to_string_lossy()).map_err(|_| Skip::Protected)?;
    let meta = fs::symlink_metadata(&checked).map_err(|_| Skip::Unreadable)?;
    if is_link(&checked) || !meta.is_file() {
        return Err(Skip::Linked);
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(Skip::TooLarge);
    }
    if *bytes + meta.len() > MAX_TOTAL_BYTES {
        return Err(Skip::Budget);
    }
    let mut data = Vec::new();
    fs::File::open(&checked)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut data))
        .map_err(|_| Skip::Unreadable)?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(Skip::TooLarge);
    }
    *bytes += data.len() as u64;
    let text = decode(&data).ok_or(Skip::NotText)?;
    let shown = shelf.rel(&checked);
    report.checked += 1;
    for found in run_kind(kind, text, checked.parent()) {
        report.add(&shown, kind, found);
    }
    Ok(())
}

// -------------------------------------------------------------------- scan ----

enum Target {
    File(PathBuf),
    Folder(PathBuf),
}

/// Candidate files below `base` in name order. Protected names, links and ignored folders are
/// counted and never entered; no folder deeper than `MAX_DEPTH` is read.
fn collect(base: &Path, kinds: &[Kind], deadline: Instant, report: &mut Report) -> Vec<(PathBuf, Kind)> {
    let mut found = Vec::new();
    let mut stack = vec![(base.to_owned(), 0usize)];
    let mut seen = 0usize;
    'walk: while let Some((dir, depth)) = stack.pop() {
        if Instant::now() > deadline {
            report.stopped.get_or_insert("time limit");
            break;
        }
        let Ok(list) = fs::read_dir(&dir) else {
            report.skip("unreadable");
            continue;
        };
        let mut list: Vec<_> = list.flatten().collect();
        list.sort_by_key(|e| e.file_name().to_ascii_lowercase());
        let mut below = Vec::new();
        for entry in list {
            seen += 1;
            if seen > MAX_ENTRIES {
                report.stopped.get_or_insert("entry limit");
                break 'walk;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if !name_ok(&name) {
                report.skip("protected");
                continue;
            }
            if is_link(&path) {
                report.skip("linked");
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                report.skip("unreadable");
                continue;
            };
            if meta.is_dir() {
                if SKIP_DIRS.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                    report.skip("ignored_dirs");
                } else if depth >= MAX_DEPTH {
                    report.skip("too_deep");
                } else {
                    below.push((path, depth + 1));
                }
                continue;
            }
            let Some(kind) = Kind::of(&name) else { continue };
            if !kinds.contains(&kind) {
                report.skip("filtered");
            } else if found.len() >= MAX_FILES {
                report.stopped.get_or_insert("file limit");
                break 'walk;
            } else {
                found.push((path, kind));
            }
        }
        stack.extend(below.into_iter().rev());
    }
    found
}

fn scan(target: &Target, shelf: &Shelf, kinds: &[Kind], max_issues: usize) -> Result<Report, String> {
    let deadline = Instant::now() + Duration::from_secs(SECONDS);
    let mut report = Report::new(max_issues);
    let mut bytes = 0u64;
    match target {
        Target::File(path) => {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let kind = Kind::of(&name)
                .ok_or("Unsupported file type: diagnostics check .rs, .toml and strict .json files.")?;
            if kinds.contains(&kind) {
                check_file(shelf, path, kind, &mut bytes, &mut report).map_err(|s| s.why().to_owned())?;
            } else {
                report.skip("filtered");
            }
        }
        Target::Folder(base) => {
            for (path, kind) in collect(base, kinds, deadline, &mut report) {
                if Instant::now() > deadline {
                    report.stopped.get_or_insert("time limit");
                    break;
                }
                if let Err(skip) = check_file(shelf, &path, kind, &mut bytes, &mut report) {
                    report.skip(skip.key());
                }
            }
        }
    }
    Ok(report)
}

fn run_diagnostics(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let wanted = args.str("path", ".");
    let kinds = wanted_kinds(args.str("kinds", ""))?;
    let max_issues = args.int("max_issues", 100).clamp(1, 500) as usize;
    let target = match shelf.folder(wanted) {
        Ok(dir) => Target::Folder(dir),
        Err(first) => match shelf.existing(wanted) {
            Ok(path) if path.is_file() => Target::File(path),
            _ => return Err(first),
        },
    };
    // A parser gets its own thread with a large stack, so deep nesting or a bug in it cannot
    // take the bridge down.
    let joined = std::thread::scope(|s| {
        match std::thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(s, || scan(&target, &shelf, &kinds, max_issues))
        {
            Ok(handle) => handle.join().ok(),
            Err(_) => None,
        }
    });
    let report = joined.ok_or("Diagnostics stopped unexpectedly; nothing was changed.")??;
    let (mode, shown) = match &target {
        Target::File(p) => ("file", shelf.rel(p)),
        Target::Folder(p) => ("folder", shelf.rel(p)),
    };
    let mut out = json!({"path":shown,"mode":mode,"ok":report.errors == 0,
        "complete":report.stopped.is_none(),"files_checked":report.checked,
        "errors":report.errors,"warnings":report.warnings,
        "issues":report.issues.iter().map(Issue::json).collect::<Vec<_>>(),"note":NOTE});
    if report.dropped > 0 {
        out["more_issues"] = json!(report.dropped);
    }
    if !report.skipped.is_empty() {
        out["skipped"] = json!(report.skipped);
    }
    if let Some(why) = report.stopped {
        out["stopped"] = json!(why);
    }
    Ok(Output::Json(out))
}

pub(crate) const TOOLS: &[Tool] = &[Tool {
    name: "run_diagnostics",
    description: "Static, read-only project diagnostics; nothing is built or run (no lint, typecheck, tests, build scripts, package scripts, Rojo or other programs). Checks one file or a folder (path, default '.'): Rust .rs syntax (parsed in-process), Cargo.toml and other .toml, package.json, Rojo *.project.json and other strict .json. Returns errors and warnings as file:line:column with a short message, never the source text. Skips .git, target, node_modules, links and protected files. Limits: 2000 files, 1 MiB per file, 32 MiB total, 20 s. kinds='rust,cargo,toml,package,rojo,json' narrows the checks.",
    effect: Effect::Read,
    group: Some(Group::Diagnostics),
    open_world: false,
    schema: || -> Value {
        json!({"path":{"type":"string","maxLength":1000,"default":".",
                "description":"A file or folder inside a workspace root."},
            "kinds":{"type":"string","maxLength":100,"default":"",
                "description":"Comma list of rust, cargo, toml, package, rojo, json; empty means all."},
            "max_issues":{"type":"integer","default":100,"description":"Issues listed, 1 to 500; counts stay complete."}})
    },
    required: &[],
    run: run_diagnostics,
}];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{caps, testkit::Fixture};

    fn lab() -> Fixture {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Diagnostics, true).unwrap();
        f
    }

    fn diag(f: &Fixture, args: Value) -> Value {
        f.json("run_diagnostics", args)
    }

    fn files(v: &Value) -> Vec<String> {
        v["issues"].as_array().unwrap().iter().map(|i| i["file"].as_str().unwrap().to_owned()).collect()
    }

    const GOOD_RS: &[u8] = b"//! doc\npub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod t { #[test] fn x() {} }\n";
    const BAD_RS: &[u8] = b"fn main() {\n    let secret_value = ;\n}\n";

    #[test]
    fn tool_is_an_opt_in_reader() {
        let f = Fixture::new();
        f.write("Demo/a.rs", GOOD_RS);
        let tool = crate::compat::find("run_diagnostics").unwrap();
        assert_eq!(tool.group, Some(Group::Diagnostics));
        assert_eq!(tool.effect, Effect::Read);
        assert!(!tool.open_world && tool.required.is_empty());
        let off = f.call("run_diagnostics", json!({"path":"Demo/a.rs"})).err().unwrap();
        assert!(off.contains("turned off"), "{off}");
        caps::set(&f.ctx.app_root, Group::Diagnostics, true).unwrap();
        assert_eq!(diag(&f, json!({"path":"Demo/a.rs"}))["ok"], true);
    }

    #[test]
    fn rust_syntax_is_checked_without_echoing_source() {
        let f = lab();
        f.write("Demo/src/ok.rs", GOOD_RS);
        f.write("Demo/src/bad.rs", BAD_RS);
        f.write("Demo/src/lex.rs", b"fn main() { let s = \"open; }\n");
        f.write("Demo/src/bom.rs", b"\xef\xbb\xbffn a() {}\n");
        let ok = diag(&f, json!({"path":"Demo/src/ok.rs"}));
        assert_eq!((ok["ok"].as_bool(), ok["files_checked"].as_u64(), ok["errors"].as_u64()), (Some(true), Some(1), Some(0)));
        assert_eq!(diag(&f, json!({"path":"Demo/src/bom.rs"}))["ok"], true);

        let bad = diag(&f, json!({"path":"Demo/src/bad.rs"}));
        assert_eq!((bad["ok"].as_bool(), bad["errors"].as_u64()), (Some(false), Some(1)), "{bad}");
        let issue = &bad["issues"][0];
        assert_eq!((issue["file"].as_str(), issue["check"].as_str()), (Some("Demo/src/bad.rs"), Some("rust")));
        assert!(matches!(issue["line"].as_u64(), None | Some(2)), "{bad}");
        assert!(!issue["message"].as_str().unwrap().is_empty());
        let shown = bad.to_string();
        assert!(!shown.contains("secret_value") && !shown.contains("pcb4-compat"), "{shown}");

        let lex = diag(&f, json!({"path":"Demo/src/lex.rs"}));
        assert_eq!(lex["errors"], 1, "{lex}");
    }

    #[test]
    fn json_manifests_are_checked() {
        let f = lab();
        f.write("Demo/ok.json", br#"{"a":[1,2,3]}"#);
        f.write("Demo/bom.json", b"\xef\xbb\xbf{}");
        f.write("Demo/bad.json", b"{\n  \"a\": 1,\n}\n");
        f.write("Demo/package.json", br#"{"name":"demo","version":"1.0.0","scripts":{"build":"tsc"},"dependencies":{"a":"^1"}}"#);
        f.write("Demo/pkg/package.json", br#"{"name":"demo","scripts":{"build":1},"dependencies":[]}"#);
        f.write("Demo/src/server/main.server.luau", b"");
        f.write(
            "Demo/default.project.json",
            br#"{"name":"G","tree":{"$className":"DataModel","ServerScriptService":{"$className":"ServerScriptService","$path":"src/server"}}}"#,
        );
        f.write(
            "Demo/rojo/bad.project.json",
            b"{\n\"name\":\"G\",\n\"tree\":{\"$className\":5,\"$oops\":1,\"A\":{\"$path\":\"missing/dir\"},\"B\":3}}",
        );
        f.write("Demo/rojo/none.project.json", br#"{"name":"G","extra":1}"#);

        for good in ["Demo/ok.json", "Demo/bom.json", "Demo/package.json", "Demo/default.project.json"] {
            let v = diag(&f, json!({"path":good}));
            assert_eq!((v["ok"].as_bool(), v["warnings"].as_u64(), v["files_checked"].as_u64()), (Some(true), Some(0), Some(1)), "{good}: {v}");
        }
        let bad = diag(&f, json!({"path":"Demo/bad.json"}));
        assert_eq!((bad["errors"].as_u64(), bad["issues"][0]["line"].as_u64()), (Some(1), Some(3)), "{bad}");
        assert_eq!(bad["issues"][0]["check"], "json");

        let pkg = diag(&f, json!({"path":"Demo/pkg/package.json"}));
        assert_eq!(pkg["errors"], 2, "{pkg}");
        assert!(pkg["issues"][0]["message"].as_str().unwrap().contains("scripts"), "{pkg}");
        assert_eq!(pkg["issues"][0]["check"], "package");

        let rojo = diag(&f, json!({"path":"Demo/rojo/bad.project.json"}));
        assert_eq!((rojo["errors"].as_u64(), rojo["warnings"].as_u64()), (Some(2), Some(2)), "{rojo}");
        assert!(rojo["issues"].as_array().unwrap().iter().all(|i| i["check"] == "rojo"), "{rojo}");
        let none = diag(&f, json!({"path":"Demo/rojo/none.project.json"}));
        assert_eq!((none["errors"].as_u64(), none["warnings"].as_u64()), (Some(1), Some(1)), "{none}");
    }

    #[test]
    fn toml_and_cargo_manifests_are_checked() {
        let f = lab();
        f.write(
            "Demo/Cargo.toml",
            b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\nlocal = { path = \"../local\" }\n",
        );
        f.write("Demo/dup/Cargo.toml", b"[package]\nname = \"x\"\nname = \"y\"\n");
        f.write(
            "Demo/shape/Cargo.toml",
            b"[package]\nname = \"1bad\"\nedition = \"2099\"\n\n[dependencies]\nfoo = {}\nbar = 3\n",
        );
        f.write("Demo/plain.toml", b"a = = 1\n");
        f.write("Demo/fine.toml", b"[a]\nb = [1, 2]\n");

        let ok = diag(&f, json!({"path":"Demo/Cargo.toml"}));
        assert_eq!((ok["ok"].as_bool(), ok["warnings"].as_u64()), (Some(true), Some(0)), "{ok}");
        assert_eq!(diag(&f, json!({"path":"Demo/fine.toml"}))["ok"], true);

        let dup = diag(&f, json!({"path":"Demo/dup/Cargo.toml"}));
        assert_eq!(dup["errors"], 1, "{dup}");
        assert!(matches!(dup["issues"][0]["line"].as_u64(), Some(2..=3)), "{dup}");

        let plain = diag(&f, json!({"path":"Demo/plain.toml"}));
        assert_eq!((plain["errors"].as_u64(), plain["issues"][0]["line"].as_u64()), (Some(1), Some(1)), "{plain}");
        assert_eq!(plain["issues"][0]["check"], "toml");

        let shape = diag(&f, json!({"path":"Demo/shape/Cargo.toml"}));
        assert_eq!(shape["errors"], 4, "{shape}");
        let edition = shape["issues"].as_array().unwrap().iter().find(|i| i["message"].as_str().unwrap().contains("Edition")).unwrap();
        assert_eq!(edition["line"], 3, "{shape}");
        assert!(edition["text"].as_str().unwrap().starts_with("Demo/shape/Cargo.toml:3: error:"), "{edition}");
    }

    #[test]
    fn folders_skip_ignored_protected_and_filtered_files() {
        let f = lab();
        f.write("Demo/src/ok.rs", GOOD_RS);
        f.write("Demo/src/bad.rs", BAD_RS);
        f.write("Demo/ok.json", b"{}");
        f.write("Demo/target/debug/gen.rs", BAD_RS);
        f.write("Demo/node_modules/p/package.json", b"{");
        f.write("Demo/.vscode/settings.json", b"{ // jsonc\n}");
        f.write("Demo/.git/hooks/x.json", b"{");
        f.write("Demo/secrets/a.json", b"{");
        f.write("Demo/api_tokens.json", b"{");
        f.write("Demo/tsconfig.json", b"{ // comment\n}");
        f.write("Demo/notes.txt", b"{");
        f.write("Demo/bin.json", &[0xff, 0xfe, 0, 1]);

        let all = diag(&f, json!({"path":"Demo"}));
        assert_eq!(files(&all), ["Demo/src/bad.rs"], "{all}");
        assert_eq!((all["mode"].as_str(), all["files_checked"].as_u64(), all["complete"].as_bool()), (Some("folder"), Some(3), Some(true)));
        assert_eq!((all["skipped"]["ignored_dirs"].as_u64(), all["skipped"]["protected"].as_u64()), (Some(3), Some(3)), "{all}");
        assert_eq!(all["skipped"]["not_text"], 1, "{all}");
        assert!(!all.to_string().contains("secret"), "{all}");

        let rust = diag(&f, json!({"path":"Demo","kinds":"rust"}));
        assert_eq!((rust["files_checked"].as_u64(), rust["errors"].as_u64()), (Some(2), Some(1)));
        assert_eq!(rust["skipped"]["filtered"], 2, "{rust}");
        let json_only = diag(&f, json!({"path":"Demo","kinds":" JSON , json"}));
        assert_eq!((json_only["ok"].as_bool(), json_only["files_checked"].as_u64()), (Some(true), Some(1)), "{json_only}");
        assert!(f.call("run_diagnostics", json!({"path":"Demo","kinds":"rust,perl"})).err().unwrap().contains("Unknown kind"));

        let empty = lab();
        let root = diag(&empty, json!({}));
        assert_eq!((root["path"].as_str(), root["files_checked"].as_u64()), (Some("."), Some(0)), "{root}");
        assert_eq!(diag(&f, json!({"path":"."}))["files_checked"], 3);
    }

    #[test]
    fn paths_stay_inside_the_shelf_and_limits_apply() {
        let f = lab();
        f.write("Demo/.env", b"A=1");
        f.write("Demo/a.rs", GOOD_RS);
        f.write("Demo/data.bin", b"x");
        for bad in ["../x", "C:/Windows", "Demo/.env", "Demo/.git", "Missing", "Demo/a.rs/.."] {
            assert!(f.call("run_diagnostics", json!({"path":bad})).is_err(), "{bad}");
        }
        let kind = f.call("run_diagnostics", json!({"path":"Demo/data.bin"})).err().unwrap();
        assert!(kind.contains("Unsupported"), "{kind}");

        f.write("Big/huge.rs", &vec![b' '; 1024 * 1024 + 1]);
        let one = f.call("run_diagnostics", json!({"path":"Big/huge.rs"})).err().unwrap();
        assert!(one.contains("1 MiB"), "{one}");
        let folder = diag(&f, json!({"path":"Big"}));
        assert_eq!((folder["files_checked"].as_u64(), folder["skipped"]["too_large"].as_u64()), (Some(0), Some(1)), "{folder}");

        for n in 0..3 {
            f.write(&format!("Many/{n}.json"), b"{");
        }
        let few = diag(&f, json!({"path":"Many","max_issues":1}));
        assert_eq!((few["errors"].as_u64(), few["issues"].as_array().map(Vec::len), few["more_issues"].as_u64()), (Some(3), Some(1), Some(2)), "{few}");
        assert_eq!(few["ok"], false);
    }
}
