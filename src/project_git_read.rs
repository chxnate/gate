//! Bounded reads of conventional Git branch refs and HEAD reflog metadata.
//! Nested in project_git.rs. No Git executable, config, object database,
//! environment overrides, linked-worktree pointers, hooks, or remote operations.

use super::super::{
    DIR_ACCESS, DISALLOWED_ATTRS, NativeOpen, ProjectFiles, READ_ACCESS, STATUS_NAME_NOT_FOUND,
    check_dir, check_file, dword, normalized_name_is, open_checked, open_relative_native,
};
use super::{branch_ok, read_record, workspace_project_name};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    ffi::OsStr,
    fs::File,
    io::{Read, Seek, SeekFrom},
    mem::{offset_of, size_of_val},
    os::windows::{fs::MetadataExt, io::AsRawHandle},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, GetLastError},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_HIDDEN,
        FILE_FULL_DIR_INFO, FILE_READ_ATTRIBUTES, FILE_TRAVERSE, FileFullDirectoryInfo,
        FileFullDirectoryRestartInfo, GetFileInformationByHandleEx, SYNCHRONIZE,
    },
};

const UNAVAILABLE: &str = "Bounded local Git metadata is unavailable for this project.";
const BAD_LIMIT: &str = "HEAD activity limit must be an integer from 1 to 20.";
const PACKED_LIMIT: usize = 64 * 1024;
const PACKED_LINES: usize = 1024;
const SCAN_LIMIT: usize = 256;
const BRANCH_LIMIT: usize = 32;
const REF_LIMIT: usize = 128;
const REFLOG_BYTES: usize = 24 * 1024;
const REFLOG_LINES: usize = 256;
const REFLOG_LINE_BYTES: usize = 2048;
pub(crate) const MAX_ACTIVITY_LIMIT: usize = 20;
const HEAD_REF: &str = "refs/heads/";
const TRAVERSE_ACCESS: u32 = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE;

struct Repo<'a> {
    db: File,
    _project: File,
    _workspace: &'a ProjectFiles,
    head: Value,
}

fn safe_project_name(project: &str) -> bool {
    if !workspace_project_name(project) {
        return false;
    }
    let folded: String = project
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    !folded.contains("pcbridge")
        && !folded
            .strip_prefix("bridge")
            .and_then(|rest| rest.bytes().next())
            .is_some_and(|b| b.is_ascii_digit())
}

fn optional_open(parent: &File, name: &str, access: u32) -> Result<Option<File>, ()> {
    let open = NativeOpen {
        access,
        ..NativeOpen::READ
    };
    match open_relative_native(parent, OsStr::new(name), open) {
        Ok(file) => Ok(Some(file)),
        Err(STATUS_NAME_NOT_FOUND) => Ok(None),
        Err(_) => Err(()),
    }
}

fn optional_dir(
    parent: &File,
    name: &str,
    access: u32,
    forbidden: u32,
) -> Result<Option<File>, ()> {
    let Some(dir) = optional_open(parent, name, access)? else {
        return Ok(None);
    };
    check_dir(&dir, forbidden | FILE_ATTRIBUTE_ENCRYPTED).map_err(|_| ())?;
    if !normalized_name_is(&dir, name) {
        return Err(());
    }
    Ok(Some(dir))
}

fn optional_file(parent: &File, name: &str) -> Result<Option<File>, ()> {
    let Some(file) = optional_open(parent, name, READ_ACCESS)? else {
        return Ok(None);
    };
    check_file(&file).map_err(|_| ())?;
    if !normalized_name_is(&file, name)
        || file.metadata().map_err(|_| ())?.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0
    {
        return Err(());
    }
    Ok(Some(file))
}

fn repo<'a>(files: &'a ProjectFiles, project: &str) -> Result<Repo<'a>, ()> {
    if files.allow.is_some() || !safe_project_name(project) {
        return Err(());
    }
    let project = open_checked(&files.root, project, true).map_err(|_| ())?;
    check_dir(&project, DISALLOWED_ATTRS | FILE_ATTRIBUTE_ENCRYPTED).map_err(|_| ())?;
    let db = optional_dir(
        &project,
        ".git",
        TRAVERSE_ACCESS,
        DISALLOWED_ATTRS & !FILE_ATTRIBUTE_HIDDEN,
    )?
    .ok_or(())?;

    // Refuse alternate storage and out-of-dir/worktree pointers without reading
    // any of their bytes. A reparse/error on a marker is not treated as absence.
    for marker in ["commondir", "gitdir", "reftable"] {
        if optional_open(&db, marker, FILE_READ_ATTRIBUTES | SYNCHRONIZE)?.is_some() {
            return Err(());
        }
    }
    let head = read_record(&optional_file(&db, "HEAD")?.ok_or(())?).ok_or(())?;
    Ok(Repo {
        db,
        _project: project,
        _workspace: files,
        head,
    })
}

fn oid_shape(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn oid_prefix(text: &str) -> Option<String> {
    (oid_shape(text) && text.bytes().any(|b| b != b'0')).then(|| text[..12].to_ascii_lowercase())
}

fn read_small(file: &File, limit: usize) -> Result<Vec<u8>, ()> {
    if file.metadata().map_err(|_| ())?.len() > limit as u64 {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() > limit {
        return Err(());
    }
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coverage {
    Checked,
    Absent,
    Partial,
    Unavailable,
    Withheld,
}

impl Coverage {
    fn name(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::Absent => "absent",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
            Self::Withheld => "withheld",
        }
    }

    fn exhaustive_for_format(self) -> bool {
        matches!(self, Self::Checked | Self::Absent)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Branch {
    name: String,
    oid: String,
    storage: &'static str,
}

fn parse_packed(bytes: &[u8]) -> Result<(BTreeMap<String, Branch>, Coverage), ()> {
    let data = std::str::from_utf8(bytes).map_err(|_| ())?;
    if data
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\r' | '\n'))
    {
        return Err(());
    }
    let mut refs = BTreeMap::new();
    let mut coverage = Coverage::Checked;
    for (i, line) in data.lines().enumerate() {
        if i == PACKED_LINES {
            coverage = Coverage::Partial;
            break;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(peeled) = line.strip_prefix('^') {
            // Peeled tag metadata does not belong to local branch records.
            if !oid_shape(peeled) {
                return Err(());
            }
            continue;
        }
        let (oid, full) = line.split_once(' ').ok_or(())?;
        if !full.starts_with("refs/") || full.contains(' ') || !oid_shape(oid) {
            return Err(());
        }
        let Some(branch) = full.strip_prefix(HEAD_REF) else {
            continue;
        };
        if !branch_ok(branch) {
            coverage = Coverage::Partial;
            continue;
        }
        let oid = oid_prefix(oid).ok_or(())?;
        match refs.entry(branch.to_ascii_lowercase()) {
            Entry::Vacant(entry) => {
                entry.insert(Branch {
                    name: branch.to_owned(),
                    oid,
                    storage: "packed",
                });
            }
            // ASCII-case collisions are deliberately not resolved on NTFS.
            Entry::Occupied(_) => return Err(()),
        }
    }
    Ok((refs, coverage))
}

#[derive(Debug)]
struct DirEntry {
    name: String,
    attrs: u32,
}

// Enumerate only metadata from the already held refs directory. Return at most
// the shared budget; no Win32 pathname lookup, iterator on an absolute path, or
// read of a file comes from the enumeration itself.
fn entries(dir: &File, budget: &mut usize) -> Result<(Vec<DirEntry>, bool), ()> {
    let mut storage = [0u64; 1024];
    let mut kind = FileFullDirectoryRestartInfo;
    let mut result = Vec::new();
    let mut complete = true;
    loop {
        storage.fill(0);
        // SAFETY: live native directory handle and fully initialized aligned storage.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                kind,
                storage.as_mut_ptr().cast(),
                size_of_val(&storage) as u32,
            )
        };
        if ok == 0 {
            // SAFETY: GetLastError is thread local; no API calls have intervened.
            return if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                Ok((result, complete))
            } else {
                Err(())
            };
        }
        kind = FileFullDirectoryInfo;
        // SAFETY: aligned initialized storage covers every byte; accesses below
        // use checked slicing plus bounded per-record offsets.
        let mut page = unsafe {
            std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), size_of_val(&storage))
        };
        loop {
            if *budget == 0 {
                return Ok((result, false));
            }
            *budget -= 1;
            let next = dword(page, offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset))
                .map_err(|_| ())? as usize;
            let attrs =
                dword(page, offset_of!(FILE_FULL_DIR_INFO, FileAttributes)).map_err(|_| ())?;
            let n = dword(page, offset_of!(FILE_FULL_DIR_INFO, FileNameLength)).map_err(|_| ())?
                as usize;
            let start = offset_of!(FILE_FULL_DIR_INFO, FileName);
            if n == 0
                || n > 510
                || !n.is_multiple_of(2)
                || (next != 0 && (!next.is_multiple_of(8) || next < start + n || next > page.len()))
            {
                return Err(());
            }
            let utf16: Vec<_> = page
                .get(start..start + n)
                .ok_or(())?
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            match String::from_utf16(&utf16) {
                Ok(name) if !matches!(name.as_str(), "." | "..") => {
                    result.push(DirEntry { name, attrs })
                }
                Ok(_) => {}
                Err(_) => complete = false,
            }
            if next == 0 {
                break;
            }
            page = page.get(next..).ok_or(())?;
        }
    }
}

struct Loose {
    branches: BTreeMap<String, Branch>,
    directories: BTreeSet<String>,
    ambiguous: BTreeSet<String>,
    coverage: Coverage,
    budget: usize,
}

impl Loose {
    fn empty() -> Self {
        Self {
            branches: BTreeMap::new(),
            directories: BTreeSet::new(),
            ambiguous: BTreeSet::new(),
            coverage: Coverage::Checked,
            budget: SCAN_LIMIT,
        }
    }

    fn scan(&mut self, dir: &File, prefix: &str) {
        let Ok((children, complete)) = entries(dir, &mut self.budget) else {
            self.coverage = Coverage::Partial;
            return;
        };
        if !complete {
            self.coverage = Coverage::Partial;
        }
        for entry in children {
            let rel = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if !branch_ok(&rel) || entry.attrs & (DISALLOWED_ATTRS | FILE_ATTRIBUTE_ENCRYPTED) != 0
            {
                self.coverage = Coverage::Partial;
                continue;
            }
            let folded = rel.to_ascii_lowercase();
            if entry.attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
                if !self.directories.insert(folded.clone()) || self.branches.contains_key(&folded) {
                    self.ambiguous.insert(folded);
                    self.coverage = Coverage::Partial;
                    continue;
                }
                match optional_dir(dir, &entry.name, DIR_ACCESS, DISALLOWED_ATTRS) {
                    Ok(Some(child)) => self.scan(&child, &rel),
                    _ => self.coverage = Coverage::Partial,
                }
                continue;
            }
            let Ok(Some(file)) = optional_file(dir, &entry.name) else {
                self.coverage = Coverage::Partial;
                continue;
            };
            let oid = read_small(&file, REF_LIMIT).ok().and_then(|bytes| {
                let line = std::str::from_utf8(&bytes).ok()?;
                let line = line
                    .strip_suffix("\r\n")
                    .or_else(|| line.strip_suffix('\n'))
                    .unwrap_or(line);
                oid_prefix(line)
            });
            let Some(oid) = oid else {
                // Loose symrefs etc. could shadow a packed branch. Never report
                // the packed branch as authoritative when the loose scan is partial.
                self.coverage = Coverage::Partial;
                continue;
            };
            if self.directories.contains(&folded) || self.branches.contains_key(&folded) {
                self.ambiguous.insert(folded);
                self.coverage = Coverage::Partial;
            } else {
                self.branches.insert(
                    folded,
                    Branch {
                        name: rel,
                        oid,
                        storage: "loose",
                    },
                );
            }
        }
    }

    fn discard_ambiguous(&mut self) {
        self.branches
            .retain(|name, _| !under_prefix(name, &self.ambiguous));
    }
}

fn under_prefix(name: &str, prefixes: &BTreeSet<String>) -> bool {
    std::iter::once(name)
        .chain(name.match_indices('/').map(|(i, _)| &name[..i]))
        .any(|prefix| prefixes.contains(prefix))
}

fn read_loose(db: &File) -> Loose {
    let mut result = Loose::empty();
    let pinned_heads = (|| {
        let Some(refs) = optional_dir(db, "refs", TRAVERSE_ACCESS, DISALLOWED_ATTRS)? else {
            return Ok(None);
        };
        let Some(heads) = optional_dir(&refs, "heads", DIR_ACCESS, DISALLOWED_ATTRS)? else {
            return Ok(None);
        };
        Ok::<_, ()>(Some((refs, heads)))
    })();
    match pinned_heads {
        Ok(Some((_parent, heads))) => result.scan(&heads, ""),
        Ok(None) => result.coverage = Coverage::Absent,
        Err(()) => result.coverage = Coverage::Unavailable,
    }
    result.discard_ambiguous();
    result
}

fn read_packed(db: &File) -> (BTreeMap<String, Branch>, Coverage) {
    match optional_file(db, "packed-refs") {
        Ok(Some(file)) => read_small(&file, PACKED_LIMIT)
            .and_then(|bytes| parse_packed(&bytes))
            .unwrap_or_else(|_| (BTreeMap::new(), Coverage::Unavailable)),
        Ok(None) => (BTreeMap::new(), Coverage::Absent),
        Err(()) => (BTreeMap::new(), Coverage::Unavailable),
    }
}

/// List approved local branch names and abbreviated ref IDs. This is neither
/// Git status nor verification that an object, commit, or working copy exists.
pub(crate) fn branches_in_workspace(files: &ProjectFiles, project: &str) -> Result<Value, String> {
    let repo = repo(files, project).map_err(|_| UNAVAILABLE.to_owned())?;
    let mut loose = read_loose(&repo.db);
    // A loose ref wins only for the same spellings. With a partial or refused
    // scan, there can be unsafe loose shadows; do not even open the packed file.
    let mut ambiguous_merge = false;
    let packed_coverage = if loose.coverage.exhaustive_for_format() {
        let (packed, coverage) = read_packed(&repo.db);
        for (folded, branch) in packed {
            if let Some(existing) = loose.branches.get(&folded) {
                if existing.name != branch.name {
                    ambiguous_merge = true;
                    loose.ambiguous.insert(folded);
                }
                continue;
            }
            let file_parent = folded
                .match_indices('/')
                .any(|(i, _)| loose.branches.contains_key(&folded[..i]));
            if loose.directories.contains(&folded) || file_parent {
                ambiguous_merge = true;
                continue;
            }
            loose.branches.insert(folded, branch);
        }
        loose.discard_ambiguous();
        coverage
    } else {
        Coverage::Withheld
    };
    let truncated = loose.branches.len() > BRANCH_LIMIT || loose.budget == 0;
    let branches: Vec<_> = loose.branches.into_values().take(BRANCH_LIMIT).map(|branch| {
        json!({"name":branch.name,"objectIdPrefix":branch.oid,"storage":branch.storage})
    }).collect();
    let partial = truncated
        || ambiguous_merge
        || !loose.coverage.exhaustive_for_format()
        || !packed_coverage.exhaustive_for_format();
    Ok(json!({
        "head":repo.head,
        "branches":branches,
        "looseRefs":loose.coverage.name(),
        "packedRefs":packed_coverage.name(),
        "truncated":truncated,
        "partial":partial,
        "workingTreeChecked":false,
        "objectVerified":false,
    }))
}

#[derive(Debug, PartialEq, Eq)]
struct Activity {
    recorded_action: &'static str,
    unix_seconds: u64,
    oid: String,
}

fn message_class(message: &str) -> &'static str {
    let verb = message.split_once(": ").map_or("", |(prefix, _)| prefix);
    match verb {
        "commit (initial)" => "initialCommit",
        "commit" => "commit",
        "commit (amend)" => "amend",
        "checkout" => "checkout",
        "reset" => "reset",
        "merge" => "merge",
        "cherry-pick" => "cherryPick",
        "revert" => "revert",
        "rebase (start)" | "rebase (pick)" | "rebase (finish)" => "rebase",
        _ => "other",
    }
}

fn parse_activity(record: &[u8]) -> Option<Activity> {
    if record.is_empty() || record.len() > REFLOG_LINE_BYTES {
        return None;
    }
    let line = std::str::from_utf8(record).ok()?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    let (fields, message) = line.split_once('\t')?;
    let (old, rest) = fields.split_once(' ')?;
    let (new, who_and_time) = rest.split_once(' ')?;
    if old.len() != new.len() || !oid_shape(old) {
        return None;
    }
    let oid = oid_prefix(new)?;
    let (who_seconds, zone) = who_and_time.rsplit_once(' ')?;
    let (who, seconds) = who_seconds.rsplit_once(' ')?;
    let offset = zone.as_bytes();
    if !who.ends_with('>')
        || !who.contains(" <")
        || !matches!(offset, [b'+' | b'-', ..])
        || offset.len() != 5
        || !offset[1..].iter().all(u8::is_ascii_digit)
        || zone[1..3].parse::<u8>().ok()? > 23
        || zone[3..5].parse::<u8>().ok()? > 59
        || seconds.is_empty()
        || seconds.len() > 12
        || !seconds.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let unix_seconds = seconds.parse().ok()?;
    if unix_seconds > 253_402_300_799 {
        return None;
    }
    // Names, email, offset, raw text and full IDs never escape.
    Some(Activity {
        recorded_action: message_class(message),
        unix_seconds,
        oid,
    })
}

fn activity_from_tail(mut file: File, limit: usize) -> Result<(Vec<Activity>, bool), ()> {
    let size = file.metadata().map_err(|_| ())?.len();
    let start = size.saturating_sub(REFLOG_BYTES as u64);
    file.seek(SeekFrom::Start(start)).map_err(|_| ())?;
    let mut bytes = Vec::with_capacity(REFLOG_BYTES);
    file.take(REFLOG_BYTES as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.is_empty() {
        return Ok((Vec::new(), false));
    }
    let offset = if start == 0 {
        0
    } else {
        let Some(i) = bytes.iter().position(|&b| b == b'\n') else {
            return Ok((Vec::new(), true));
        };
        i + 1
    };
    let Some(end) = bytes.iter().rposition(|&b| b == b'\n') else {
        return Ok((Vec::new(), true));
    };
    let mut partial = start != 0 || end + 1 != bytes.len();
    let mut result = Vec::new();
    if offset >= end {
        return Ok((result, partial));
    }
    for (count, record) in bytes[offset..end].rsplit(|&b| b == b'\n').enumerate() {
        if count == REFLOG_LINES || result.len() == limit {
            partial = true;
            break;
        }
        match parse_activity(record) {
            Some(activity) => result.push(activity),
            None => partial = true,
        }
    }
    Ok((result, partial))
}

/// Read the newest eligible local HEAD reflog records, not commit history.
/// Only typed action labels, abbreviated object IDs, and timestamps are exposed.
pub(crate) fn recent_head_activity_in_workspace(
    files: &ProjectFiles,
    project: &str,
    limit: usize,
) -> Result<Value, String> {
    if !(1..=MAX_ACTIVITY_LIMIT).contains(&limit) {
        return Err(BAD_LIMIT.into());
    }
    let repo = repo(files, project).map_err(|_| UNAVAILABLE.to_owned())?;
    let logs = optional_dir(&repo.db, "logs", TRAVERSE_ACCESS, DISALLOWED_ATTRS)
        .ok()
        .flatten()
        .ok_or(UNAVAILABLE)?;
    let log = optional_file(&logs, "HEAD")
        .ok()
        .flatten()
        .ok_or(UNAVAILABLE)?;
    let (events, partial) = activity_from_tail(log, limit).map_err(|_| UNAVAILABLE)?;
    let records: Vec<_> = events
        .into_iter()
        .map(|event| {
            json!({"recordedAction":event.recorded_action,"unixSeconds":event.unix_seconds,
            "objectIdPrefix":event.oid})
        })
        .collect();
    Ok(json!({
        "source":"localHeadReflog",
        "records":records,
        "partial":partial,
        "commitHistoryChecked":false,
        "objectVerified":false,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::super::Allowlist;
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    const A: &str = "1234567890123456789012345678901234567890";
    const B: &str = "abcd0123456789abcdef0123456789abcdef0123";
    const Z: &str = "0000000000000000000000000000000000000000";

    struct Scratch {
        path: PathBuf,
        parent: PathBuf,
        app: PathBuf,
        shelf: PathBuf,
        db: PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let tmp = std::env::temp_dir();
            let parent = fs::canonicalize(&tmp).unwrap();
            let path = tmp.join(format!(
                "pcb4-git-refs-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            let app = path.join("PCBridge4");
            let shelf = app.join("workspace").join("Projects");
            let db = shelf.join("Pier 07").join(".git");
            fs::create_dir_all(db.join("refs").join("heads")).unwrap();
            fs::write(db.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
            Self {
                path,
                parent,
                app,
                shelf,
                db,
            }
        }

        fn files(&self) -> ProjectFiles {
            ProjectFiles::workspace(&self.app).unwrap()
        }
        fn branches(&self) -> Result<Value, String> {
            branches_in_workspace(&self.files(), "Pier 07")
        }
        fn activity(&self, limit: usize) -> Result<Value, String> {
            recent_head_activity_in_workspace(&self.files(), "Pier 07", limit)
        }
        fn log(&self, bytes: &str) {
            let path = self.db.join("logs");
            if !path.exists() {
                fs::create_dir(&path).unwrap();
            }
            fs::write(path.join("HEAD"), bytes).unwrap();
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let Ok(target) = fs::canonicalize(&self.path) else {
                return;
            };
            if target.parent() == Some(&self.parent)
                && target.file_name().is_some_and(|name| {
                    name == self.path.file_name().unwrap()
                        && name.to_string_lossy().starts_with("pcb4-git-refs-test-")
                })
                && target
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_dir() && m.file_attributes() & DISALLOWED_ATTRS == 0)
            {
                let _ = fs::remove_dir_all(target);
            }
        }
    }

    fn logfile(old: &str, new: &str, seconds: u64, message: &str) -> String {
        format!(
            "{old} {new} Fixture Person <fixture-only@example.test> {seconds} +0800\t{message}\n"
        )
    }

    #[test]
    fn packed_parser_only_accepts_safe_local_heads_and_never_returns_full_ids() {
        let packed = format!(
            "# pack-refs with: peeled fully-peeled sorted \n{A} refs/heads/main\n\
             {B} refs/heads/topic/ui\n{A} refs/remotes/origin/hide-remote\n\
             {A} refs/tags/hide-tag\n^{B}\n{A} refs/heads/my-credential\n"
        );
        let (refs, coverage) = parse_packed(packed.as_bytes()).unwrap();
        assert_eq!(coverage, Coverage::Partial);
        assert_eq!(
            refs.keys().map(String::as_str).collect::<Vec<_>>(),
            ["main", "topic/ui"]
        );
        assert_eq!(refs["main"].oid, &A[..12]);
        assert_eq!(refs["topic/ui"].oid, &B[..12]);
        assert!(
            parse_packed(format!("{A} refs/heads/main\n{B} refs/heads/MAIN\n").as_bytes()).is_err()
        );
        assert!(parse_packed(format!("{A} refs/heads/main extra\n").as_bytes()).is_err());
        assert!(parse_packed(format!("{Z} refs/heads/zero\n").as_bytes()).is_err());
        assert!(parse_packed(b"not a packed ref\0").is_err());
    }

    #[test]
    fn real_fixture_lists_loose_and_packed_local_branches_with_precedence() {
        let f = Scratch::new();
        let loose = f.db.join("refs/heads");
        fs::create_dir(loose.join("feature")).unwrap();
        fs::write(loose.join("main"), format!("{B}\n")).unwrap();
        fs::write(loose.join("feature").join("pier.07"), format!("{A}\r\n")).unwrap();
        fs::write(
            f.db.join("packed-refs"),
            format!(
                "# pack-refs with: peeled fully-peeled sorted \n{A} refs/heads/main\n\
             {B} refs/heads/packed-only\n{A} refs/remotes/origin/aside\n"
            ),
        )
        .unwrap();
        let out = f.branches().unwrap();
        assert!(!out["partial"].as_bool().unwrap(), "{out}");
        assert_eq!(out["head"]["branch"], "main");
        assert_eq!(out["workingTreeChecked"], false);
        assert_eq!(out["objectVerified"], false);
        assert_eq!(
            out["branches"],
            json!([
                {"name":"feature/pier.07","objectIdPrefix":&A[..12],"storage":"loose"},
                {"name":"main","objectIdPrefix":&B[..12],"storage":"loose"},
                {"name":"packed-only","objectIdPrefix":&B[..12],"storage":"packed"},
            ])
        );
        assert!(!out.to_string().contains(A));
    }

    #[test]
    fn partial_loose_scope_cannot_silently_fall_back_to_shadowed_packed_tip() {
        let f = Scratch::new();
        let outside = f.path.join("not-project-file.txt");
        fs::write(&outside, A).unwrap();
        fs::hard_link(&outside, f.db.join("refs/heads/main")).unwrap();
        fs::write(f.db.join("refs/heads/okay"), B).unwrap();
        fs::write(f.db.join("packed-refs"), format!("{B} refs/heads/main\n")).unwrap();
        let out = f.branches().unwrap();
        assert_eq!(out["looseRefs"], "partial");
        assert_eq!(out["packedRefs"], "withheld");
        assert_eq!(out["partial"], true);
        assert_eq!(out["branches"][0]["name"], "okay");
        assert_eq!(out["branches"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn parser_and_output_budgets_do_not_claim_complete_results() {
        let f = Scratch::new();
        let packed = (0..BRANCH_LIMIT + 2)
            .map(|i| format!("{A} refs/heads/branch-{i:03}\n"))
            .collect::<String>();
        fs::write(f.db.join("packed-refs"), packed).unwrap();
        let out = f.branches().unwrap();
        assert_eq!(out["branches"].as_array().unwrap().len(), BRANCH_LIMIT);
        assert_eq!(out["truncated"], true);
        assert_eq!(out["partial"], true);
        fs::write(f.db.join("packed-refs"), vec![b'#'; PACKED_LIMIT + 1]).unwrap();
        let out = f.branches().unwrap();
        assert_eq!(out["packedRefs"], "unavailable");
        assert_eq!(out["partial"], true);
    }

    #[test]
    fn alternate_gitdirs_broad_paths_and_external_provider_are_never_allowed() {
        let f = Scratch::new();
        let files = f.files();
        for path in [
            "ApprovedProject",
            "..",
            "Pier 07/sibling",
            "C:\\repo",
            "Bridge 2",
            "Pier~1",
        ] {
            assert_eq!(branches_in_workspace(&files, path), Err(UNAVAILABLE.into()));
        }
        let curated = ProjectFiles::new(
            &f.shelf,
            Allowlist {
                source_dirs: &["Pier 07"],
                root_docs: &[],
            },
        )
        .unwrap();
        assert_eq!(
            branches_in_workspace(&curated, "Pier 07"),
            Err(UNAVAILABLE.into())
        );
        fs::write(f.db.join("commondir"), b"../../outside\n").unwrap();
        assert_eq!(f.branches(), Err(UNAVAILABLE.into()));
        fs::remove_file(f.db.join("commondir")).unwrap();
        let alt = f.shelf.join("Other");
        fs::create_dir(&alt).unwrap();
        fs::write(alt.join(".git"), b"gitdir: ../../outside\n").unwrap();
        assert_eq!(
            branches_in_workspace(&files, "Other"),
            Err(UNAVAILABLE.into())
        );
        fs::create_dir(f.db.join("reftable")).unwrap();
        assert_eq!(f.branches(), Err(UNAVAILABLE.into()));
    }

    #[test]
    fn head_reflog_exposes_only_typed_data_newest_first_and_honors_limit() {
        let f = Scratch::new();
        let log = logfile(Z, A, 1000, "commit (initial): private message")
            + &logfile(A, B, 2000, "checkout: moving from secretOld to secretNew")
            + &logfile(B, A, 3000, "custom: user-authored payload");
        f.log(&log);
        let out = f.activity(2).unwrap();
        assert_eq!(out["source"], "localHeadReflog");
        assert_eq!(out["commitHistoryChecked"], false);
        assert_eq!(out["partial"], true);
        assert_eq!(
            out["records"],
            json!([
                {"recordedAction":"other","unixSeconds":3000,"objectIdPrefix":&A[..12]},
                {"recordedAction":"checkout","unixSeconds":2000,"objectIdPrefix":&B[..12]},
            ])
        );
        for never in [
            "Fixture Person",
            "example.test",
            "private message",
            "secretNew",
            A,
            B,
        ] {
            assert!(!out.to_string().contains(never));
        }
        assert_eq!(f.activity(3).unwrap()["partial"], false);
        assert_eq!(f.activity(0), Err(BAD_LIMIT.into()));
        assert_eq!(f.activity(MAX_ACTIVITY_LIMIT + 1), Err(BAD_LIMIT.into()));
    }

    #[test]
    fn reflog_disk_reads_are_bounded_and_ignore_incomplete_final_line() {
        let f = Scratch::new();
        let large = logfile(Z, A, 10, &format!("commit: {}", "x".repeat(1500))).repeat(20);
        f.log(&(large + &logfile(A, B, 20, "reset: unpublished raw detail") + "partial line"));
        let out = f.activity(1).unwrap();
        assert_eq!(out["partial"], true);
        assert_eq!(out["records"][0]["unixSeconds"], 20);
        assert_eq!(out["records"][0]["recordedAction"], "reset");
        assert!(!out.to_string().contains("raw detail"));
    }

    #[test]
    fn reflog_refuses_hardlinks_and_malformed_identity_records() {
        let f = Scratch::new();
        let log = f.db.join("logs");
        fs::create_dir(&log).unwrap();
        let outside = f.path.join("fixture-only.txt");
        fs::write(&outside, logfile(Z, A, 10, "commit: example")).unwrap();
        fs::hard_link(&outside, log.join("HEAD")).unwrap();
        assert_eq!(f.activity(1), Err(UNAVAILABLE.into()));
        let zone = format!("{Z} {A} Person <ignored@example.test> 10 +9999\tcommit: x");
        let mixed = format!("{Z} {A}{B} Person <ignored@example.test> 10 +0000\tcommit: x");
        assert_eq!(parse_activity(zone.as_bytes()), None);
        assert_eq!(parse_activity(mixed.as_bytes()), None);
    }
}
