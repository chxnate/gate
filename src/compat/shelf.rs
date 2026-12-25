//! Path scope for compat tools: ordinary entries under the owner's allowed roots, nothing else.
//!
//! The roots are listed in `settings/workspace-roots.json` (local edits only):
//! `{"schema":1,"roots":["C:\\some\\folder", "..."]}`. Without that file the only root is
//! Bridge 4's own `workspace/Projects`. New relative paths are created under the first root.
use serde_json::Value;
use std::{
    fs,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(crate) const OUTSIDE: &str = "That path is outside the allowed workspace roots. Use a path relative to a root, or an absolute Windows path inside one (server_info lists them).";
pub(crate) const PROTECTED: &str =
    "That path is protected (credentials, Git internals or a bridge's own files) and is never read or changed.";
pub(crate) const LINKED: &str = "Links and junctions are not allowed in workspace paths.";
pub(crate) const APPROVED_ALIAS: &str = "ApprovedProject";
const ROOTS_FILE: &str = "workspace-roots.json";
const REPARSE: u32 = 0x400;

#[derive(Debug)]
pub(crate) struct Shelf {
    roots: Vec<PathBuf>,
    ordinary: usize,
    pub(super) allow_env: bool,
    _pins: Vec<fs::File>,
}

/// Compiled or shell-association files that are never created or unpacked remotely.
/// Ordinary source scripts (.ps1, .bat, .py, .js, .sh) are normal project files.
const EXECUTABLE: &[&str] = &[
    "exe", "dll", "com", "scr", "msi", "msix", "lnk", "url", "reg", "cpl", "appref-ms", "scf",
    "pif", "hta", "sys", "ocx",
];

/// Names whose content may never be shared or changed, whether a file or a folder.
pub(crate) fn secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let (stem, ext) = lower.rsplit_once('.').unwrap_or((&lower, ""));
    if matches!(ext, "example" | "sample" | "template") {
        return false;
    }
    lower == ".env"
        || lower.starts_with(".env.")
        || matches!(
            ext,
            "env" | "pem" | "key" | "pfx" | "p12" | "ppk" | "jks" | "keystore" | "kdbx" | "ovpn"
        )
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
            .iter()
            .any(|s| lower.starts_with(s))
        || matches!(
            lower.as_str(),
            ".npmrc"
                | ".netrc"
                | "_netrc"
                | ".pypirc"
                | ".git-credentials"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".azure"
                | ".kube"
                | ".cloudflared"
                | "kubeconfig"
                | "credentials"
                | "secrets"
                | "cookies"
        )
        // Data files named after a credential; source such as tokenizer.py stays readable.
        || matches!(
            ext,
            "" | "txt" | "json" | "yaml" | "yml" | "ini" | "cfg" | "conf" | "toml" | "xml" | "csv"
                | "dat" | "bin" | "bak" | "db" | "sqlite" | "log"
        ) && (stem.split(['-', '_', '.', ' ']).any(|w| {
            matches!(
                w,
                "token" | "tokens" | "secret" | "secrets" | "credential" | "credentials" | "creds"
                    | "password" | "passwords" | "passwd" | "apikey" | "apikeys" | "cookies"
                    | "pairing" | "oauth"
            )
        }) || stem.contains("api_key")
            || stem.contains("api-key")
            || stem.contains("private_key")
            || stem.contains("private-key")
            || stem.contains("service_account")
            || stem.contains("service-account"))
}

/// A name Windows treats literally: no streams, devices, traversal or trailing dots.
fn literal_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or(&lower).trim_end();
    let device = matches!(stem, "con" | "prn" | "aux" | "nul" | "conin$" | "conout$")
        || stem
            .strip_prefix("com")
            .or_else(|| stem.strip_prefix("lpt"))
            .is_some_and(|n| {
                let mut c = n.chars();
                matches!((c.next(), c.next()), (Some('1'..='9' | '¹' | '²' | '³'), None))
            });
    !name.is_empty()
        && name.len() <= 255
        && !name.ends_with(['.', ' '])
        && !name.starts_with(' ')
        && !device
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*' | '/' | '\\'))
}

/// One ordinary name that is not a credential or Git internals.
pub(crate) fn name_ok(name: &str) -> bool {
    literal_name(name) && !name.eq_ignore_ascii_case(".git") && !secret_name(name)
}

pub(crate) fn executable(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| EXECUTABLE.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

pub(crate) fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & REPARSE != 0)
}

fn plain_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && m.file_attributes() & REPARSE == 0)
}

/// The long on-disk form of an existing path, so an 8.3 alias cannot hide what it names.
fn real(path: &Path) -> Option<PathBuf> {
    let text = fs::canonicalize(path).ok()?.to_string_lossy().into_owned();
    Some(PathBuf::from(text.trim_start_matches(r"\\?\")))
}

/// Case-insensitive, component-wise prefix test.
fn strip<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    let head = path.get(..root.len())?;
    let rest = &path[root.len()..];
    (head.eq_ignore_ascii_case(root) && (rest.is_empty() || rest.starts_with('/')))
        .then(|| rest.trim_start_matches('/'))
}

fn slashed(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn within(path: &Path, root: &Path) -> bool {
    strip(&slashed(path), &slashed(root)).is_some()
}

/// An installed PC Bridge 2: its code beside its credential. Only its `workspace` may be used.
fn bridge_2(dir: &Path) -> bool {
    dir.join("server").join("pcbridge_runtime.py").is_file() && dir.join("TOKEN.txt").is_file()
}

/// Bridge 4's data folder, its program folder or checkout, and Windows itself.
fn own_folders(app_root: &Path) -> Vec<PathBuf> {
    let mut out = vec![app_root.to_owned()];
    out.extend(std::env::var_os("SystemRoot").map(PathBuf::from));
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_owned))
    {
        let checkout = dir.ancestors().find(|p| p.join("Cargo.toml").is_file());
        out.push(checkout.unwrap_or(&dir).to_owned());
    }
    out
}

fn root_allowed(root: &Path, app_root: &Path) -> bool {
    root.is_absolute()
        && root.parent().is_some()
        && plain_dir(root)
        && real(root).is_some_and(|r| {
            !own_folders(app_root)
                .iter()
                .any(|own| within(&r, own) || within(own, &r))
                && !r.ancestors().any(|up| {
                    bridge_2(up) && !within(&r, &up.join("workspace"))
                })
        })
}

/// Owner's local switch. While `settings/self-edit.on` exists in the Bridge data folder, the
/// checkout this program runs from is an extra root. The data folder itself is never a root,
/// so the file tools cannot flip the switch; secret names stay blocked.
fn self_edit_checkout(app_root: &Path) -> Option<PathBuf> {
    if !app_root.join("settings").join("self-edit.on").is_file() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let checkout = exe.ancestors().skip(1).find(|p| p.join("Cargo.toml").is_file())?;
    plain_dir(checkout).then(|| checkout.to_owned())
}

/// Local launch arguments are fixed for this process. MCP calls cannot set them.
struct LaunchProjects {
    roots: Vec<PathBuf>,
    _guards: Vec<fs::File>,
}
static LAUNCH: std::sync::OnceLock<LaunchProjects> = std::sync::OnceLock::new();

fn parse_projects(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    while let Some(flag) = args.next() {
        if flag != "--projects-in" || paths.len() >= 16 {
            return Err("Expected up to 16 --projects-in folder pairs.".into());
        }
        let raw = args.next().ok_or("--projects-in needs a local folder.")?;
        let path = raw.to_str().ok_or(OUTSIDE)?.replace('/', "\\");
        let path = PathBuf::from(path);
        if !matches!(path.components().next(), Some(std::path::Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_)))
            || !path.is_absolute() || path.parent().is_none()
            || path.components().any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(OUTSIDE.into());
        }
        paths.push(path);
    }
    Ok(paths)
}

pub(crate) fn launch_projects(app: &Path, args: impl Iterator<Item = std::ffi::OsString>) -> Result<(), String> {
    let paths = parse_projects(args)?;
    if paths.is_empty() {
        return Ok(());
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut guards = Vec::new();
    for path in paths {
        let (folder, pins) = crate::project_scope::pin_projects(&path)?;
        if !root_allowed(&folder, app) || roots.iter().any(|r| within(r, &folder) || within(&folder, r)) {
            return Err("Project folders must be separate, ordinary local directories outside the bridge.".into());
        }
        roots.push(folder);
        guards.extend(pins);
    }
    LAUNCH.set(LaunchProjects { roots, _guards: guards })
        .map_err(|_| "This bridge already has its project locations.".to_owned())
}

fn configured(app_root: &Path, default: &Path) -> Result<Vec<PathBuf>, String> {
    const BROKEN: &str = "settings/workspace-roots.json is not valid, so no workspace is available. Fix it on this PC.";
    let file = app_root.join("settings").join(ROOTS_FILE);
    if let Some(launch) = LAUNCH.get() {
        if !matches!(fs::symlink_metadata(&file), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) {
            return Err("Use either the local roots file or --projects-in, not both.".into());
        }
        if !launch.roots.iter().all(|r| root_allowed(r, app_root)) {
            return Err("A launch project location is no longer available.".into());
        }
        return Ok(launch.roots.clone());
    }
    if fs::symlink_metadata(&file).is_err() {
        return Ok(vec![default.to_owned()]);
    }
    let value: Value = fs::read(&file)
        .ok()
        .filter(|b| b.len() <= 64 * 1024 && !is_link(&file))
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(BROKEN)?;
    let list = value["roots"]
        .as_array()
        .filter(|l| value["schema"] == 1 && !l.is_empty() && l.len() <= 16)
        .ok_or(BROKEN)?;
    let mut roots: Vec<PathBuf> = Vec::new();
    for entry in list {
        let root = PathBuf::from(entry.as_str().ok_or(BROKEN)?.replace('/', "\\"));
        let is_default = slashed(&root).eq_ignore_ascii_case(&slashed(default));
        if !is_default && !root_allowed(&root, app_root) {
            return Err(format!(
                "Workspace root {} in settings/workspace-roots.json is missing, linked or protected. Fix it on this PC.",
                roots.len() + 1
            ));
        }
        if !roots.iter().any(|r| within(&root, r) || within(r, &root)) {
            roots.push(root);
        } else {
            return Err("Workspace roots must not overlap. Fix settings/workspace-roots.json on this PC.".into());
        }
    }
    Ok(roots)
}

use crate::project_scope::{CollectionBase, FolderId, collection_pin, protected_project_name};
use std::{collections::BTreeMap, sync::{Mutex, OnceLock}};
type Identities = Mutex<BTreeMap<String, FolderId>>;
struct Collection { base: CollectionBase, seen: Identities }
static COLLECTION: OnceLock<Collection> = OnceLock::new();
const CHANGED: &str = "Project collection changed or unavailable. Check the local folder before continuing.";

pub(crate) fn enable_collection(app: &Path) -> Result<(), String> {
    let base = CollectionBase::local()?;
    let ordinary = Shelf::open(app)?;
    // The owner's self-edit checkout may sit inside the collection; discovery skips it anyway.
    let own = self_edit_checkout(app);
    if ordinary.roots.iter().any(|r| own.as_ref() != Some(r) && (within(r, &base.path) || within(&base.path, r))) {
        return Err("Project collection overlaps a workspace.".into());
    }
    COLLECTION.set(Collection { base, seen: Mutex::default() }).map_err(|_| CHANGED.to_owned())
}

pub(super) fn collection_entry(path: &Path, name: &str) -> bool {
    if !name_ok(name) || name.contains('~') || name.eq_ignore_ascii_case(APPROVED_ALIAS) {return false;}
    match fs::symlink_metadata(path) {
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        Ok(m) if m.file_attributes() & REPARSE != 0 => false,
        Ok(m) if m.is_dir() => !bridge_folder(path) && !name.to_ascii_lowercase().contains("pcbridge"),
        Ok(m) => m.is_file() && crate::project_scope::single_file(path),
    }
}

pub(super) fn walk_allowed(path: &Path, name: &str) -> bool {
    COLLECTION.get().is_none_or(|c| !path.starts_with(&c.base.path) || collection_entry(path, name))
}

fn bridge_folder(path: &Path) -> bool {
    path.join("server/pcbridge_runtime.py").is_file()
        || path.join("PC Bridge 4.exe").is_file()
        || path.join("pc-bridge-4.exe").is_file()
        || path.join("gate.exe").is_file()
        || (path.join("src/token_ingress.rs").is_file() && path.join("src/project_scope.rs").is_file())
        || path.join("dist/PC Bridge 4/PC Bridge 4.exe").is_file()
}

impl Shelf {
    pub(super) fn env_file(&self, name: &str) -> bool {
        if !self.allow_env || !literal_name(name) || !secret_name(name) { return false; }
        let lower = name.to_ascii_lowercase();
        lower == ".env" || lower.strip_prefix(".env.").is_some_and(|suffix| {
            !executable(name) && !secret_name(suffix) && !secret_name(&format!("config.{suffix}"))
                && suffix.split('.').all(|s| !s.is_empty()
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        })
    }

    pub(super) fn add_collection(&mut self, app: &Path) -> Result<(), String> {
        if let Some(c) = COLLECTION.get() {
            c.base.verify()?;
            self.discover(&c.base.path, &c.seen, app)?;
        }
        Ok(())
    }

    fn discover(&mut self, parent: &Path, seen: &Identities, app: &Path) -> Result<(), String> {
        let mut identities = seen.lock().map_err(|_| CHANGED.to_owned())?;
        let mut roots = Vec::new();
        let mut pins = Vec::new();
        let mut pending = BTreeMap::new();
        for item in fs::read_dir(parent).map_err(|_| CHANGED)? {
            let item = item.map_err(|_| CHANGED)?;
            let path = item.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {continue};
            if !name_ok(name) || name.starts_with('.') || name.contains('~')
                || protected_project_name(name) || name.eq_ignore_ascii_case(APPROVED_ALIAS)
            {continue;}
            let key = name.to_lowercase();
            if !plain_dir(&path) {
                if identities.contains_key(&key) {return Err(CHANGED.into());}
                continue;
            }
            let (pin, id) = collection_pin(&path, false)?;
            if identities.get(&key).is_some_and(|before| *before != id) {return Err(CHANGED.into());}
            if bridge_folder(&path) || !root_allowed(&path, app) {continue;}
            if pending.insert(key, id).is_some() {return Err(CHANGED.into());}
            roots.push(path);
            pins.push(pin);
        }
        identities.extend(pending);
        roots.sort();
        self.roots.extend(roots);
        self._pins.extend(pins);
        Ok(())
    }

    pub(super) fn inherit(&mut self, snapshot: &Shelf) -> Result<(), String> {
        if self.roots.as_slice() != &snapshot.roots[..snapshot.ordinary] {return Err(CHANGED.into());}
        self.roots.extend_from_slice(snapshot.collected());
        self.allow_env = snapshot.allow_env;
        Ok(())
    }

    pub(super) fn collected(&self) -> &[PathBuf] { &self.roots[self.ordinary..] }

    pub(crate) fn open(app_root: &Path) -> Result<Self, String> {
        let workspace = app_root.join("workspace");
        let default = workspace.join("Projects");
        if ![app_root, &workspace, &default].iter().all(|d| plain_dir(d)) {
            return Err("The Bridge Projects workspace is unavailable.".into());
        }
        let mut roots = configured(app_root, &default)?;
        roots.extend(self_edit_checkout(app_root));
        Ok(Self { ordinary: roots.len(), roots, allow_env: false, _pins: Vec::new() })
    }

    /// The first root: where a new relative path is created.
    pub(crate) fn root(&self) -> &Path {
        &self.roots[0]
    }

    pub(crate) fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Split a client path into an allowed root and the part below it ("" for the root itself).
    fn locate(&self, path: &str) -> Result<(&Path, String), String> {
        let path = path.trim().replace('\\', "/");
        let path = path.trim_end_matches('/');
        let path = path.strip_prefix("./").unwrap_or(path);
        if path.is_empty() || path == "." {
            return Ok((self.root(), String::new()));
        }
        if path.len() > 1000 || path.starts_with('/') {
            return Err(OUTSIDE.into());
        }
        if path.as_bytes().get(1) == Some(&b':') {
            // Never normalise "..": a path must be plainly inside a root as written.
            return self
                .roots
                .iter()
                .find_map(|r| strip(path, &slashed(r)).map(|rest| (r.as_path(), rest.to_owned())))
                .ok_or_else(|| OUTSIDE.into());
        }
        let first = path.split('/').next().unwrap_or(path);
        let editing_bridge = self.roots[..self.ordinary].iter().any(|r| {
            r.file_name().is_some_and(|n| n.eq_ignore_ascii_case("PCBridge4")) && r.join("Cargo.toml").is_file()
        });
        if !editing_bridge && self.ordinary < self.roots.len() && first.eq_ignore_ascii_case("PCBridge4") {
            return Err(PROTECTED.into());
        }
        let holders: Vec<_> = if literal_name(first) {
            self.roots[..self.ordinary].iter().filter(|r| r.join(first).exists()).collect()
        } else {
            Vec::new()
        };
        let mut matching = self.roots.iter().enumerate().filter(|(i, _)| *i >= self.ordinary || (auto_projects() && *i > 0)).map(|(_, r)| r).filter(|r| {
            r.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.to_lowercase() == first.to_lowercase())
        });
        if let Some(folder) = matching.next() {
            if !holders.is_empty() || matching.next().is_some() {
                return Err("Ambiguous project name; use its full path.".into());
            }
            let rest = path.split_once('/').map_or("", |(_, s)| s);
            return Ok((folder, rest.to_owned()));
        }
        match holders.as_slice() {
            [] => Ok((self.root(), path.to_owned())),
            [one] => Ok((one, path.to_owned())),
            _ => Err(format!(
                "\"{first}\" exists in more than one workspace root; use its absolute path."
            )),
        }
    }

    /// Map a client path to a checked absolute path strictly below a root. The entry may not
    /// exist yet, but no existing component may be a link.
    pub(crate) fn resolve(&self, path: &str) -> Result<PathBuf, String> {
        let (root, rest) = self.locate(path)?;
        if rest.is_empty() {
            return Err("Name a file or folder inside a workspace root, not the root itself.".into());
        }
        let parts: Vec<_> = rest.split('/').collect();
        if parts.len() > 64 || !parts.iter().all(|p| literal_name(p)) {
            return Err(OUTSIDE.into());
        }
        let env = self.env_file(parts[parts.len() - 1]);
        if !parts.iter().enumerate().all(|(i, p)| name_ok(p) || (env && i + 1 == parts.len()))
            || parts[0].eq_ignore_ascii_case(APPROVED_ALIAS) {
            return Err(PROTECTED.into());
        }
        let mut out = root.to_owned();
        let collected = self.collected().iter().any(|r| r == root);
        for (i, part) in parts.iter().enumerate() {
            out.push(part);
            if is_link(&out) { return Err(LINKED.into()); }
            if env && i + 1 == parts.len() {
                match fs::symlink_metadata(&out) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Ok(m) if m.is_file() && crate::project_scope::single_file(&out) => (),
                    _ => return Err(PROTECTED.into()),
                }
            } else if collected && !collection_entry(&out, part) { return Err(PROTECTED.into()); }
        }
        // An 8.3 alias such as TOKEN~1.TXT names something else: check the real names too.
        if rest.contains('~')
            && let Some(real) = out.ancestors().find_map(real)
            && !real
                .strip_prefix(real_root(root))
                .is_ok_and(|p| p.iter().all(|n| name_ok(&n.to_string_lossy())))
        {
            return Err(PROTECTED.into());
        }
        // A second bridge installation inside a root keeps its own files private.
        if out
            .ancestors()
            .take_while(|p| *p != root)
            .any(|p| bridge_2(p) && !within(&out, &p.join("workspace")))
        {
            return Err(PROTECTED.into());
        }
        Ok(out)
    }

    pub(crate) fn existing(&self, path: &str) -> Result<PathBuf, String> {
        let found = self.resolve(path)?;
        if !found.exists() {
            return Err(format!("Not found: {path}"));
        }
        Ok(found)
    }

    /// An existing folder; "" or "." means the first root, and a root itself is allowed.
    pub(crate) fn folder(&self, path: &str) -> Result<PathBuf, String> {
        let (root, rest) = self.locate(path)?;
        if rest.is_empty() {
            return Ok(root.to_owned());
        }
        let found = self.existing(path)?;
        if !found.is_dir() {
            return Err(format!("Not a folder: {path}"));
        }
        Ok(found)
    }

    /// Display form that resolves back to the same entry: relative when unambiguous,
    /// otherwise the absolute path inside its root.
    pub(crate) fn rel(&self, path: &Path) -> String {
        for root in &self.roots {
            if let Ok(rest) = path.strip_prefix(root) {
                let rest = slashed(rest);
                if self.collected().contains(root) {
                    let Some(name) = root.file_name().and_then(|n| n.to_str()) else {return slashed(path)};
                    let display = if rest.is_empty() {name.to_owned()} else {format!("{name}/{rest}")};
                    return if self.locate(&display).is_ok_and(|(r,_)| r == root) {display} else {slashed(path)};
                }
                if rest.is_empty() {
                    return if root == self.root() { ".".into() } else { slashed(root) };
                }
                return match self.locate(&rest) {
                    Ok((found, _)) if found == root => rest,
                    _ => slashed(path),
                };
            }
        }
        "(outside workspace)".into()
    }

    /// Project folders directly under every root, in display form.
    pub(crate) fn projects(&self) -> Vec<String> {
        let mut names: Vec<_> = self.roots[..self.ordinary]
            .iter()
            .flat_map(|root| fs::read_dir(root).into_iter().flatten().flatten())
            .filter(|e| plain_dir(&e.path()))
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name_ok(&name) && !name.eq_ignore_ascii_case(APPROVED_ALIAS)
            })
            .map(|e| self.rel(&e.path()))
            .collect();
        names.extend(self.collected().iter().map(|r| self.rel(r)));
        names.sort();
        names
    }
}

// Only an explicit project_dir selects an extra workspace, for this file call only.
static AUTO_PROJECTS: OnceLock<()> = OnceLock::new();
pub(crate) fn enable_auto_projects() { let _ = AUTO_PROJECTS.set(()); }
pub(crate) fn auto_projects() -> bool { AUTO_PROJECTS.get().is_some() }

fn project_marker(dir: &Path) -> bool {
    plain_dir(&dir.join(".git")) || [
        "Cargo.toml", "package.json", "go.mod", "pyproject.toml", "default.project.json",
        "PROJECT.md", "requirements.txt", "CMakeLists.txt", "pom.xml", "build.gradle",
        "pubspec.yaml", "project.godot", "composer.json", "deno.json", "main.py",
    ].iter().any(|file| fs::symlink_metadata(dir.join(file))
        .is_ok_and(|m| m.is_file() && m.file_attributes() & REPARSE == 0))
}

impl Shelf {
    // A tool with a full path can select the same project as project_dir.
    // Never expand an existing root, or use an unrestricted parent as a workspace.
    pub(super) fn project_for_path(&mut self, app: &Path, input: &str) -> Result<bool, String> {
        if !auto_projects() || input.is_empty() { return Ok(false); }
        let normalized = input.replace('\\', "/");
        let path = Path::new(&normalized);
        if !path.is_absolute() {
            let Some((first, _)) = normalized.split_once('/') else {return Ok(false)};
            if self.folder(first).is_ok() {return Ok(false);}
            return self.requested_project(app, first);
        }
        if self.roots.iter().any(|r| within(path, r)) {return Ok(false);}
        if normalized.len() > 1000 || normalized.starts_with('/') || normalized.split('/').any(|s| s == "..") {
            return Err(OUTSIDE.into());
        }
        for parent in path.ancestors().take(64) {
            let Some(candidate) = parent.to_str() else { continue };
            if let Ok(true) = self.requested_project(app, candidate) { return Ok(true); }
        }
        Err("Use an existing project file under a configured root or a local project with Git or a manifest. Protected paths are excluded.".into())
    }

    pub(super) fn requested_project(&mut self, app: &Path, request: &str) -> Result<bool, String> {
        if !auto_projects() || request.is_empty() {return Ok(false);}
        let wanted = PathBuf::from(request.replace('/', "\\"));
        if wanted.is_absolute() && self.roots.iter().any(|r| within(&wanted, r)) {return Ok(false);}
        if !wanted.is_absolute() {
            if !literal_name(request) || !name_ok(request) || self.folder(request).is_ok() {return Ok(false);}
            if self.roots[..self.ordinary].iter().any(|r| r.join(request).exists()) {return Ok(false);}
        }
        let home = PathBuf::from(std::env::var_os("USERPROFILE").ok_or(OUTSIDE)?);
        let candidates = if wanted.is_absolute() { vec![wanted] } else {
            ["Documents", "OneDrive/Documents", "Desktop", "OneDrive/Desktop", "Downloads",
             "Projects", "source/repos", "repos", "dev", "code"].iter()
                .map(|base| home.join(base).join(&wanted)).collect()
        };
        let mut found = None;
        for dir in candidates {
            if !within(&dir, &home) || dir.components().any(|c| matches!(c, std::path::Component::ParentDir))
                || dir.iter().skip(home.iter().count()).any(|n| n.to_str().is_none_or(|s|
                    !name_ok(s) || s.starts_with('.') || s.contains('~') || protected_project_name(s)
                    || s.to_ascii_lowercase().replace([' ', '-', '_'], "").contains("pcbridge"))) {continue;}
            let Ok((root, pins)) = crate::project_scope::pin_projects(&dir) else {continue};
            if !within(&root, &home) || !root_allowed(&root, app)
                || self.roots.iter().any(|r| within(&root, r) || within(r, &root))
                || root.ancestors().any(bridge_folder) || !project_marker(&root) {continue;}
            if found.is_some() {return Err("Multiple projects match. Use an absolute project_dir.".into());}
            found = Some((root, pins));
        }
        if let Some((root, pins)) = found {
            self.roots.push(root);
            self._pins.extend(pins);
            return Ok(true);
        }
        if Path::new(request).is_absolute() {
            return Err("Use the full project_dir of an existing local project in your profile with a Git directory or project manifest. Protected folders and links are excluded.".into());
        }
        Ok(false)
    }
}

fn real_root(root: &Path) -> PathBuf {
    real(root).unwrap_or_else(|| root.to_owned())
}

/// Publish a complete file through a create-new sibling, so a failure never leaves half a file.
/// The caller has already checked the path and any overwrite rule.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let fail = || "Could not write the file.".to_owned();
    let parent = path.parent().ok_or_else(fail)?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    use std::sync::atomic::{AtomicU64, Ordering};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".pcb4-{}-{nonce}-{serial}.tmp", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| fail())?;
    let written = f.write_all(data).and_then(|()| f.sync_all());
    drop(f);
    let result = written.and_then(|()| fs::rename(&temp, path));
    result.map_err(|_| {
        let _ = fs::remove_file(&temp);
        fail()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::testkit::Fixture;

    #[test]
    fn collection_discovers_new_projects_and_edits_in_place() {
        use serde_json::json;
        let mut f = Fixture::new();
        let home = f.ctx.app_root.parent().unwrap().join("Collection");
        let a = home.join("Game A");
        fs::create_dir_all(a.join("src")).unwrap();
        fs::write(home.join("never.txt"), b"parent").unwrap();
        fs::write(a.join("src/notes.txt"), b"hello").unwrap();
        fs::create_dir_all(home.join("PCBridge4")).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join("Bridge Copy/server")).unwrap();
        fs::write(home.join("Bridge Copy/server/pcbridge_runtime.py"), b"fixture").unwrap();
        f.write("Older/notes.txt", b"prior");
        let seen = Identities::default();
        let view = || {
            let mut view = Shelf::open(&f.ctx.app_root).unwrap();
            view.discover(&home, &seen, &f.ctx.app_root).unwrap();
            view
        };
        let first = view();
        assert_eq!(first.projects(), ["Game A", "Older"]);
        assert_eq!(first.folder("Game A").unwrap(), a);
        assert_eq!(first.folder(a.to_str().unwrap()).unwrap(), a);
        assert_eq!(first.rel(&a.join("src/notes.txt")), "Game A/src/notes.txt");
        assert!(first.folder(home.to_str().unwrap()).is_err());
        assert!(first.resolve(home.join("never.txt").to_str().unwrap()).is_err());
        assert!(first.resolve("Game A").is_err());
        assert!(first.resolve("Game A/../never.txt").is_err());
        assert!(first.resolve("Game A/.git/config").is_err());
        assert!(first.resolve("Game A/.env").is_err());
        assert!(first.resolve("PCBridge4/src/a").is_err());
        fs::create_dir(home.join("Future")).unwrap();
        assert_eq!(first.projects(), ["Game A", "Older"]);
        let next = view();
        assert_eq!(next.projects(), ["Future", "Game A", "Older"]);
        f.ctx.selection = Some(std::sync::Arc::new(next));
        f.json("edit_file", json!({"project_dir":"Game A","path":"src/notes.txt","old_string":"hello","new_string":"done"}));
        f.json("write_text_file", json!({"project_dir":home.join("Future"),"path":"notes.txt","content":"next"}));
        assert_eq!(fs::read(a.join("src/notes.txt")).unwrap(), b"done");
        assert_eq!(fs::read(home.join("Future/notes.txt")).unwrap(), b"next");
        assert_eq!(fs::read(home.join("never.txt")).unwrap(), b"parent");
        assert_eq!(fs::read(f.path("Older/notes.txt")).unwrap(), b"prior");
        f.write("Game A/other.txt", b"ambiguous");
        assert!(f.call("list_files",json!({"project_dir":"Game A"})).is_err());
        assert!(f.call("list_files",json!({"project_dir":a})).is_ok());
    }

    #[test]
    fn collection_rejects_replaced_folders_and_linked_files() {
        let f = Fixture::new();
        let home = f.ctx.app_root.parent().unwrap().join("Collection");
        let project = home.join("Game");
        fs::create_dir_all(&project).unwrap();
        fs::write(home.join("outside.txt"), b"protected").unwrap();
        fs::hard_link(home.join("outside.txt"), project.join("linked.txt")).unwrap();
        let seen = Identities::default();
        let mut view = f.ctx.shelf().unwrap();
        view.discover(&home, &seen, &f.ctx.app_root).unwrap();
        assert!(view.resolve("Game/linked.txt").is_err());
        drop(view);
        fs::rename(&project, home.join("Retired")).unwrap();
        fs::create_dir(&project).unwrap();
        let mut next = f.ctx.shelf().unwrap();
        assert!(next.discover(&home, &seen, &f.ctx.app_root).is_err());
    }

    #[test]
    fn project_folder_launch_is_local_and_explicit() {
        let parse = |a: &[&str]| parse_projects(a.iter().map(std::ffi::OsString::from));
        assert!(parse(&[]).unwrap().is_empty());
        assert_eq!(parse(&["--projects-in", "C:/work/Game A", "--projects-in", "D:/work/Game B"]).unwrap().len(), 2);
        for s in [".", "../x", "C:/", "C:relative", "C:/p/../q", "//server/share/path"] {
            assert!(parse(&["--projects-in", s]).is_err(), "{s}");
        }
        assert!(parse(&["--projects-in"]).is_err());
        assert!(parse(&["--other", "C:/abc"]).is_err());
        let f = Fixture::new();
        assert!(crate::project_scope::pin_projects(&f.ctx.app_root).is_err());
    }

    #[test]
    fn relative_and_absolute_paths_stay_inside_the_roots() {
        let f = Fixture::new();
        let extra = std::env::temp_dir().join(format!("pcb4-root-{}", std::process::id()));
        fs::create_dir_all(extra.join("other/src")).unwrap();
        f.write("Demo/a.txt", b"a");
        let settings = f.ctx.app_root.join("settings");
        fs::create_dir_all(&settings).unwrap();
        let file = settings.join(ROOTS_FILE);
        let default = f.ctx.app_root.join("workspace").join("Projects");
        let save = |roots: &[&Path]| {
            fs::write(&file, serde_json::json!({"schema":1,"roots":roots}).to_string()).unwrap()
        };
        save(&[&extra, &default]);
        let shelf = f.ctx.shelf().unwrap();
        let absolute = extra.join("other").join("src");
        assert_eq!(shelf.existing("other/src").unwrap(), absolute);
        assert_eq!(shelf.existing(&absolute.to_string_lossy()).unwrap(), absolute);
        assert_eq!(shelf.existing("Demo\\a.txt").unwrap(), default.join("Demo").join("a.txt"));
        assert_eq!(shelf.rel(&absolute), "other/src");
        assert_eq!(shelf.projects(), ["Demo", "other"]);
        for ok in ["other/.gitignore", "other/config.json", "other/tokenizer.py", "x/.env.example"] {
            assert!(shelf.resolve(ok).is_ok(), "{ok}");
        }
        let sibling = format!("{}x/a", extra.display());
        for bad in [
            "", ".", "..", "../x", "a/../b", "/a", "C:/Windows/a", "a//b", "a/.git/config",
            "a/.env", "ApprovedProject/a", "a/token.txt", "a/api_tokens.json", "con", "a/b:c",
            "a/id_rsa", "\\\\?\\C:\\x", &sibling, &format!("{}/../x", extra.display()),
        ] {
            assert!(shelf.resolve(bad).is_err(), "{bad}");
        }
        for bad in [&f.ctx.app_root, &extra.join("missing"), &PathBuf::from("C:\\")] {
            save(&[bad]);
            assert!(f.ctx.shelf().is_err(), "{}", bad.display());
        }
        fs::write(&file, "{").unwrap();
        assert!(f.ctx.shelf().is_err());
        let _ = fs::remove_dir_all(&extra);
    }
}
