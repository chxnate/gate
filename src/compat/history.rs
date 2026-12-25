//! Change history for undo. Backups live under `<app_root>/history`, outside every workspace root,
//! so no tool can list, read or change them. Targets are stored as absolute paths and must pass the
//! shelf's checks again before anything is restored.
use super::{
    Ctx, approval,
    shelf::{Shelf, is_link, write_atomic},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const MAX_BACKUP_BYTES: u64 = 50 * 1024 * 1024;
const KEEP_CHANGES: usize = 300;
const KEEP_DAYS: u64 = 14;
const MAX_ENTRIES: usize = 200_000;
const MAX_DEPTH: usize = 64;
const UNAVAILABLE: &str = "Change history is unavailable, so nothing was changed.";
const NO_SUCH: &str = "No such change to undo. Use list_changes to see what can be reverted.";

/// Guards the index and the backups. Never take another lock while holding it.
static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- trees ----

#[derive(Default)]
pub(super) struct Size {
    pub bytes: u64,
    pub entries: usize,
    pub links: bool,
    /// Too deep, too many entries, or partly unreadable: the totals are incomplete.
    pub partial: bool,
    /// Holds another bridge installation, which must stay in place.
    pub bridge: bool,
}

impl Size {
    pub(super) fn fits(&self) -> bool {
        !self.links && !self.partial && self.bytes <= MAX_BACKUP_BYTES
    }
}

/// Size of a file or folder. Links are noticed but never followed.
pub(super) fn measure(path: &Path) -> Size {
    fn walk(dir: &Path, depth: usize, size: &mut Size) {
        let Ok(list) = fs::read_dir(dir) else {
            size.partial = true;
            return;
        };
        for entry in list {
            size.entries += 1;
            let Ok(entry) = entry else {
                size.partial = true;
                return;
            };
            if size.entries > MAX_ENTRIES || depth > MAX_DEPTH {
                size.partial = true;
                return;
            }
            let path = entry.path();
            if is_link(&path) {
                size.links = true;
                continue;
            }
            match entry.metadata() {
                Ok(m) if m.is_dir() => walk(&path, depth + 1, size),
                Ok(m) => {
                    size.bytes += m.len();
                    size.bridge |= entry.file_name().eq_ignore_ascii_case("pcbridge_runtime.py")
                        && dir.parent().is_some_and(|up| up.join("TOKEN.txt").is_file());
                }
                Err(_) => size.partial = true,
            }
        }
    }
    let mut size = Size::default();
    match fs::symlink_metadata(path) {
        _ if is_link(path) => size.links = true,
        Ok(m) if m.is_dir() => walk(path, 1, &mut size),
        Ok(m) => size.bytes = m.len(),
        Err(_) => size.partial = true,
    }
    size
}

/// Copy one ordinary file or folder to a path that does not exist. `skip(entry, is_link)` may leave
/// out entries below the top; a link that is not left out is an error. A failed copy is removed.
pub(super) fn copy_new(
    src: &Path,
    dst: &Path,
    skip: &mut dyn FnMut(&Path, bool) -> bool,
) -> io::Result<()> {
    fn go(
        src: &Path,
        dst: &Path,
        depth: usize,
        left: &mut usize,
        skip: &mut dyn FnMut(&Path, bool) -> bool,
    ) -> io::Result<()> {
        let linked = || io::Error::other("it contains a link or junction");
        if is_link(src) {
            return Err(linked());
        }
        if !fs::symlink_metadata(src)?.is_dir() {
            return fs::copy(src, dst).map(|_| ());
        }
        fs::create_dir(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let from = entry.path();
            let link = is_link(&from);
            if skip(&from, link) {
                continue;
            }
            if link {
                return Err(linked());
            }
            if *left == 0 || depth > MAX_DEPTH {
                return Err(io::Error::other("the folder has too many entries or levels"));
            }
            *left -= 1;
            go(&from, &dst.join(entry.file_name()), depth + 1, left, skip)?;
        }
        Ok(())
    }
    if fs::symlink_metadata(dst).is_ok() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let mut left = MAX_ENTRIES;
    let result = go(src, dst, 1, &mut left, skip);
    if result.is_err() {
        let _ = remove_any(dst);
    }
    result
}

fn copy_exact(src: &Path, dst: &Path) -> io::Result<()> {
    copy_new(src, dst, &mut |_, _| false)
}

/// Remove a file or a folder. Links inside a folder are removed, never followed.
pub(super) fn remove_any(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() && !is_link(path) {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// Rename, or copy and remove when the two roots are on different drives.
pub(super) fn move_entry(src: &Path, dst: &Path) -> io::Result<()> {
    const NOT_SAME_DEVICE: i32 = 17;
    match fs::rename(src, dst) {
        Err(e) if e.raw_os_error() == Some(NOT_SAME_DEVICE) => {
            copy_exact(src, dst)?;
            remove_any(src)
        }
        other => other,
    }
}

/// A hidden, unused name next to `path`, on the same drive.
pub(super) fn sibling(path: &Path) -> Result<PathBuf, String> {
    let parent = path.parent().ok_or("That location cannot be changed.")?;
    let nanos = now().as_nanos();
    (0..100u128)
        .map(|n| parent.join(format!(".pcb4-{}-{}.tmp", std::process::id(), nanos + n)))
        .find(|p| fs::symlink_metadata(p).is_err())
        .ok_or_else(|| "Could not prepare a temporary name.".into())
}

fn folded(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_lowercase()
}

pub(super) fn same(a: &Path, b: &Path) -> bool {
    folded(a) == folded(b)
}

/// `child` is `parent` or is somewhere below it.
pub(super) fn within(child: &Path, parent: &Path) -> bool {
    folded(child)
        .strip_prefix(&folded(parent))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

// ---------------------------------------------------------------- store ----

fn now() -> std::time::Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn local_time() -> [u16; 6] {
    // SAFETY: SYSTEMTIME is plain data that the call fills in.
    let t = unsafe {
        let mut t = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t);
        t
    };
    [t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond]
}

struct Store {
    index: PathBuf,
    blobs: PathBuf,
}

impl Store {
    fn open(ctx: &Ctx) -> Result<Self, String> {
        let dir = ctx.app_root.join("history");
        let blobs = dir.join("blobs");
        for d in [&dir, &blobs] {
            if let Err(e) = fs::create_dir(d)
                && e.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(UNAVAILABLE.into());
            }
            if is_link(d) || !d.is_dir() {
                return Err(UNAVAILABLE.into());
            }
        }
        let index = dir.join("index.jsonl");
        if is_link(&index) {
            return Err(UNAVAILABLE.into());
        }
        Ok(Self { index, blobs })
    }

    /// A damaged line is skipped, so one bad entry never hides the others.
    fn load(&self) -> Result<Vec<Value>, String> {
        match fs::read(&self.index) {
            Ok(data) => Ok(String::from_utf8_lossy(&data)
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .filter(|e| e["id"].is_string() && e["snaps"].is_array())
                .collect()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err(UNAVAILABLE.into()),
        }
    }

    fn save(&self, entries: &[Value]) -> Result<(), String> {
        let text: String = entries.iter().map(|e| format!("{e}\n")).collect();
        write_atomic(&self.index, text.as_bytes()).map_err(|_| UNAVAILABLE.into())
    }

    fn blob(&self, snap: &Value) -> Result<PathBuf, String> {
        const BAD: &str = "Invalid undo backup name.";
        let name = snap["blob"].as_str().ok_or(BAD)?;
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        let path = self.blobs.join(name);
        if name.is_empty() || name.len() > 64 || !name.bytes().all(plain) || is_link(&path) {
            return Err(BAD.into());
        }
        Ok(path)
    }

    fn drop_blobs(&self, entry: &Value) {
        for snap in snaps(entry) {
            if let Ok(path) = self.blob(snap) {
                let _ = remove_any(&path);
            }
        }
    }

    fn new_id(&self, entries: &[Value], [y, mo, d, h, mi, s]: [u16; 6]) -> String {
        let mut n = now().as_nanos() as u64 ^ (u64::from(std::process::id()) << 40);
        loop {
            // One SplitMix64 step: the suffix only has to be unique, not secret.
            n = n.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut x = n;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let tag = (x ^ (x >> 31)) & 0xF_FFFF;
            let id = format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}-{tag:05x}");
            if !entries.iter().any(|e| e["id"] == id.as_str())
                && !self.blobs.join(format!("{id}_0")).exists()
            {
                return id;
            }
        }
    }

    /// Save the state of one path. `lenient` notes an item that cannot be backed up instead of
    /// refusing the change.
    fn snap(
        &self,
        shelf: &Shelf,
        path: &Path,
        blob: String,
        lenient: bool,
    ) -> Result<Value, String> {
        let target = stored(shelf, path)?;
        if !path.exists() {
            return Ok(json!({"path":target,"state":"absent"}));
        }
        let size = measure(path);
        if !size.fits() {
            let (state, why) = if size.links {
                ("linked", "contains links or junctions")
            } else {
                ("too_big", "is larger than the 50 MB backup limit")
            };
            return if lenient {
                Ok(json!({"path":target,"state":state}))
            } else {
                Err(format!(
                    "{} {why}, so it cannot be backed up for undo. Nothing was changed.",
                    shelf.rel(path)
                ))
            };
        }
        let state = if path.is_dir() { "tree" } else { "file" };
        copy_exact(path, &self.blobs.join(&blob)).map_err(|e| {
            format!(
                "Could not back up {} ({e}). Nothing was changed.",
                shelf.rel(path)
            )
        })?;
        Ok(json!({"path":target,"state":state,"blob":blob}))
    }

    /// Back up `paths`, then add one entry with the `extra` fields. All or nothing.
    fn add(
        &self,
        shelf: &Shelf,
        op: &str,
        paths: &[PathBuf],
        lenient: bool,
        extra: Value,
    ) -> Result<String, String> {
        let mut entries = self.load()?;
        let at @ [y, mo, d, h, mi, s] = local_time();
        let id = self.new_id(&entries, at);
        let time = now().as_secs();
        let mut entry = json!({"id":id,"time":time,
            "local":format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}"),
            "op":op,"snaps":[],"undone":false});
        // The change being undone still needs its backup, even when it is the oldest one.
        let keep_from = entries
            .iter()
            .position(|e| e["id"] == extra["undoes"])
            .unwrap_or(entries.len());
        if let (Some(map), Value::Object(extra)) = (entry.as_object_mut(), extra) {
            map.extend(extra);
        }
        for (n, path) in paths.iter().enumerate() {
            match self.snap(shelf, path, format!("{id}_{n}"), lenient) {
                Ok(snap) => entry["snaps"].as_array_mut().expect("array").push(snap),
                Err(e) => {
                    self.drop_blobs(&entry);
                    return Err(e);
                }
            }
        }
        entries.push(entry);
        let cutoff = time.saturating_sub(KEEP_DAYS * 86_400);
        let old = entries
            .iter()
            .take_while(|e| e["time"].as_u64().unwrap_or(0) < cutoff)
            .count()
            .max(entries.len().saturating_sub(KEEP_CHANGES))
            .min(keep_from);
        let dropped: Vec<_> = entries.drain(..old).collect();
        if let Err(e) = self.save(&entries) {
            self.drop_blobs(entries.last().expect("just added"));
            return Err(e);
        }
        dropped.iter().for_each(|e| self.drop_blobs(e));
        Ok(id)
    }

    fn remove(&self, id: &str) {
        if let Ok(mut entries) = self.load()
            && let Some(at) = entries.iter().position(|e| e["id"] == id)
        {
            let entry = entries.remove(at);
            if self.save(&entries).is_ok() {
                self.drop_blobs(&entry);
            }
        }
    }
}

/// The absolute form kept in the index. It must pass the same checks that undo will make.
fn stored(shelf: &Shelf, path: &Path) -> Result<String, String> {
    let text = path.to_string_lossy().into_owned();
    if shelf.resolve(&text).is_ok_and(|p| same(&p, path)) {
        Ok(text)
    } else {
        Err("That path cannot be kept in the change history, so nothing was changed.".into())
    }
}

fn snaps(entry: &Value) -> &[Value] {
    entry["snaps"].as_array().map_or(&[], Vec::as_slice)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or("")
}

fn entry_paths(entry: &Value) -> BTreeSet<PathBuf> {
    snaps(entry)
        .iter()
        .map(|s| text(s, "path"))
        .chain(["src", "dst"].map(|k| text(entry, k)))
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .collect()
}

// ------------------------------------------------------------------ API ----

/// Save the current state of `paths` BEFORE changing them. Returns the change ID. Files and whole
/// folders are copied; a path that does not exist yet is noted, so undo removes it again.
/// On an error nothing may be changed: something that exists could not be backed up.
pub(crate) fn record(ctx: &Ctx, op: &str, paths: &[PathBuf]) -> Result<String, String> {
    let _lock = lock();
    Store::open(ctx)?.add(&ctx.shelf()?, op, paths, false, Value::Null)
}

/// Record a move BEFORE performing it. An existing file at `to` is backed up.
pub(crate) fn record_move(ctx: &Ctx, from: &Path, to: &Path) -> Result<String, String> {
    let _lock = lock();
    let shelf = ctx.shelf()?;
    let replaced = if to.exists() && !same(from, to) {
        vec![to.to_owned()]
    } else {
        Vec::new()
    };
    let extra = json!({"src":stored(&shelf, from)?,"dst":stored(&shelf, to)?});
    Store::open(ctx)?.add(&shelf, "move", &replaced, false, extra)
}

/// Like `record`, for a deletion the owner approved or that Windows can restore: an item that does
/// not fit in the history is noted instead of refused. Also returns whether undo can restore it.
pub(super) fn record_delete(ctx: &Ctx, op: &str, path: &Path) -> Result<(String, bool), String> {
    let _lock = lock();
    let store = Store::open(ctx)?;
    let id = store.add(&ctx.shelf()?, op, &[path.to_owned()], true, Value::Null)?;
    let backed = store
        .load()?
        .last()
        .is_some_and(|e| e["id"] == id.as_str() && !text(&e["snaps"][0], "blob").is_empty());
    Ok((id, backed))
}

/// Drop an entry whose change did not happen.
pub(crate) fn forget(ctx: &Ctx, id: &str) {
    let _lock = lock();
    if let Ok(store) = Store::open(ctx) {
        store.remove(id);
    }
}

/// True when an append to `path` belongs to the change that is already recorded: the newest entry
/// is the same operation on this file. For a file past the backup limit the newest entry that
/// touches this file counts, so a long chunked upload survives unrelated changes in between.
pub(super) fn continues(ctx: &Ctx, op: &str, path: &Path) -> bool {
    let _lock = lock();
    let Ok(entries) = Store::open(ctx).and_then(|s| s.load()) else {
        return false;
    };
    let big = fs::metadata(path).is_ok_and(|m| m.len() > MAX_BACKUP_BYTES);
    let touches = |e: &Value| entry_paths(e).iter().any(|p| same(p, path));
    entries
        .iter()
        .rev()
        .find(|e| !big || touches(e))
        .is_some_and(|e| text(e, "op") == op && e["undone"] != true && touches(e))
}

/// The wanted file or folder (a root is fine for listing), or `None` for every path.
fn wanted(shelf: &Shelf, path: &str) -> Result<Option<PathBuf>, String> {
    if path.is_empty() {
        return Ok(None);
    }
    shelf
        .resolve(path)
        .or_else(|e| shelf.folder(path).map_err(|_| e))
        .map(Some)
}

pub(super) fn list(ctx: &Ctx, path: &str, limit: i64) -> Result<Value, String> {
    let shelf = ctx.shelf()?;
    let want = wanted(&shelf, path)?;
    let entries = {
        let _lock = lock();
        Store::open(ctx)?.load()?
    };
    let changes: Vec<_> = entries
        .iter()
        .rev()
        .filter_map(|e| {
            let all = entry_paths(e);
            if let Some(want) = &want
                && !all.iter().any(|p| within(p, want))
            {
                return None;
            }
            let mut paths: Vec<_> = all.iter().take(10).map(|p| shelf.rel(p)).collect();
            if all.len() > 10 {
                paths.push(format!("... +{} more", all.len() - 10));
            }
            Some(json!({"change_id":e["id"],"time":e["local"],"op":e["op"],"paths":paths,
                "undone":e["undone"] == true}))
        })
        .take(limit.clamp(1, 200) as usize)
        .collect();
    Ok(json!({"changes":changes,"kept":format!(
        "last {KEEP_CHANGES} changes / {KEEP_DAYS} days, files up to {} MB",
        MAX_BACKUP_BYTES / 1_048_576)}))
}

/// Check every target and every backup before the first change.
fn validate(store: &Store, shelf: &Shelf, entry: &Value) -> Result<(), String> {
    let mut possible = false;
    for snap in snaps(entry) {
        let target = shelf.resolve(text(snap, "path"))?;
        match text(snap, "state") {
            state @ ("file" | "tree") => {
                let blob = store.blob(snap)?;
                if !blob.exists() || blob.is_dir() != (state == "tree") {
                    return Err(format!(
                        "The backup of {} is missing, so this change cannot be undone. Nothing was changed.",
                        shelf.rel(&target)
                    ));
                }
                possible = true;
            }
            "absent" => possible = true,
            "too_big" | "linked" => {}
            _ => return Err("Invalid undo history entry.".into()),
        }
    }
    if text(entry, "op") == "move" {
        let src = shelf.resolve(text(entry, "src"))?;
        let dst = shelf.resolve(text(entry, "dst"))?;
        if !dst.exists() {
            return Err(format!(
                "Cannot move back: {} no longer exists.",
                shelf.rel(&dst)
            ));
        }
        // A redo finds the file that the undo put back; that file is backed up again first.
        if src.exists() && !same(&src, &dst) && !(entry["replaces"] == true && src.is_file()) {
            return Err(format!("Cannot move back: {} exists again.", shelf.rel(&src)));
        }
        possible = true;
    }
    if !possible {
        return Err(if text(entry, "op") == "recycle" {
            "This item did not fit in the undo history. Restore it from the Windows Recycle Bin."
        } else {
            "No backup was kept for this change (too large, or it contained links), so it cannot be undone."
        }
        .into());
    }
    Ok(())
}

/// Prepare the replacement first, and keep the old target until the new one is in place.
fn put_back(blob: &Path, target: &Path) -> Result<(), String> {
    let fail = |e: io::Error| format!("could not restore the backup ({e}).");
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(fail)?;
    }
    let fresh = sibling(target)?;
    copy_exact(blob, &fresh).map_err(fail)?;
    let mut parked = None;
    if target.exists() && !(target.is_file() && blob.is_file()) {
        let aside = sibling(target)?;
        if let Err(e) = fs::rename(target, &aside) {
            let _ = remove_any(&fresh);
            return Err(fail(e));
        }
        parked = Some(aside);
    }
    if let Err(e) = fs::rename(&fresh, target) {
        let _ = remove_any(&fresh);
        return Err(match parked {
            Some(aside) if fs::rename(&aside, target).is_err() => format!(
                "undo failed, and the current data is kept next to its old place as {}.",
                aside.file_name().unwrap_or_default().to_string_lossy()
            ),
            _ => fail(e),
        });
    }
    if let Some(aside) = parked {
        let _ = remove_any(&aside);
    }
    Ok(())
}

fn restore(
    store: &Store,
    shelf: &Shelf,
    entry: &Value,
    done: &mut Vec<String>,
) -> Result<(), String> {
    if text(entry, "op") == "move" {
        let dst = shelf.resolve(text(entry, "dst"))?;
        let src = shelf.resolve(text(entry, "src"))?;
        let (from, to) = (shelf.rel(&dst), shelf.rel(&src));
        let fail = |e: io::Error| format!("Could not move {from} back ({e}).");
        if let Some(parent) = src.parent() {
            fs::create_dir_all(parent).map_err(fail)?;
        }
        if src.is_file() && !same(&src, &dst) {
            fs::remove_file(&src).map_err(fail)?;
        }
        move_entry(&dst, &src).map_err(fail)?;
        done.push(format!("moved back {from} -> {to}"));
    }
    for snap in snaps(entry).iter().rev() {
        let target = shelf.resolve(text(snap, "path"))?;
        let name = shelf.rel(&target);
        match text(snap, "state") {
            state @ ("file" | "tree") => {
                put_back(&store.blob(snap)?, &target).map_err(|e| format!("{name}: {e}"))?;
                let folder = if state == "tree" { "folder " } else { "" };
                done.push(format!("restored {folder}{name}"));
            }
            "absent" if target.exists() => {
                let folder = if target.is_dir() { "folder " } else { "" };
                remove_any(&target).map_err(|e| format!("Could not remove {name} ({e})."))?;
                done.push(format!("removed {folder}{name} (it did not exist before)"));
            }
            "absent" => {}
            _ => done.push(format!("{name}: no backup")),
        }
    }
    Ok(())
}

/// Current states that an undo replaces, and the ones among them that cannot be saved first.
fn replaced(shelf: &Shelf, entry: &Value) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    let mut paths = Vec::new();
    if text(entry, "op") == "move" {
        let src = shelf.resolve(text(entry, "src"))?;
        if src.exists() && !same(&src, Path::new(text(entry, "dst"))) {
            paths.push(src);
        }
    } else {
        for snap in snaps(entry) {
            if matches!(text(snap, "state"), "file" | "tree" | "absent") {
                paths.push(shelf.resolve(text(snap, "path"))?);
            }
        }
    }
    let lost = paths
        .iter()
        .filter(|p| p.exists() && !measure(p).fits())
        .map(|p| shelf.rel(p))
        .collect();
    Ok((paths, lost))
}

/// Revert one change. The state it replaces is saved as a new change first, so an undo can be
/// undone. Only content that cannot be saved that way needs the owner's approval.
pub(super) fn undo(ctx: &Ctx, change_id: &str, path: &str) -> Result<Value, String> {
    let shelf = ctx.shelf()?;
    let want = wanted(&shelf, path)?;
    let pick = |entries: &[Value]| {
        entries
            .iter()
            .rev()
            .find(|e| {
                e["undone"] != true
                    && (change_id.is_empty() || text(e, "id") == change_id)
                    && (!change_id.is_empty() || want.is_some() || e["is_undo"] != true)
                    && want
                        .as_ref()
                        .is_none_or(|w| entry_paths(e).iter().any(|p| same(p, w)))
            })
            .cloned()
            .ok_or_else(|| NO_SUCH.to_owned())
    };
    let (id, lost) = {
        let _lock = lock();
        let store = Store::open(ctx)?;
        let entry = pick(&store.load()?)?;
        validate(&store, &shelf, &entry)?;
        (text(&entry, "id").to_owned(), replaced(&shelf, &entry)?.1)
    };
    if !lost.is_empty() {
        approval::ask(
            "Undo a change and permanently lose the current content, which cannot be backed up.",
            &lost.join("\n"),
        )?;
    }
    let _lock = lock();
    let store = Store::open(ctx)?;
    let entry = pick(&store.load()?)?;
    validate(&store, &shelf, &entry)?;
    let (paths, lost_now) = replaced(&shelf, &entry)?;
    if text(&entry, "id") != id || lost_now != lost {
        return Err(
            "The files changed in the meantime. Nothing was undone; check list_changes.".into(),
        );
    }
    let moved = text(&entry, "op") == "move";
    let mut extra = json!({"is_undo":true,"undoes":id});
    if moved {
        extra["src"] = entry["dst"].clone();
        extra["dst"] = entry["src"].clone();
        extra["replaces"] = json!(snaps(&entry).iter().any(|s| text(s, "state") == "file"));
    }
    let op = if moved { "move" } else { "undo" };
    let saved = store.add(&shelf, op, &paths, true, extra)?;
    let mut done = Vec::new();
    if let Err(e) = restore(&store, &shelf, &entry, &mut done) {
        let so_far = if done.is_empty() {
            "nothing".into()
        } else {
            done.join("; ")
        };
        return Err(format!(
            "{e} Already done: {so_far}. Change {saved} holds the state before this attempt."
        ));
    }
    let mut entries = store.load()?;
    for e in entries.iter_mut().filter(|e| text(e, "id") == id) {
        e["undone"] = json!(true);
    }
    store
        .save(&entries)
        .map_err(|_| "The change was undone, but the history index could not be updated.")?;
    Ok(json!({"undone":id,"op":entry["op"],"result":done}))
}
