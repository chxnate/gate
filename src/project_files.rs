//! Local Projects workspace with bounded, recoverable exact text edits. No general file operations.
#[path = "project_discovery.rs"]
pub(crate) mod discovery;
#[path = "project_multiedit_plan.rs"]
mod multi_plan;
#[path = "project_multi_route.rs"]
pub(crate) mod multi_route;
#[path = "project_copy.rs"]
pub(crate) mod project_copy;
#[path = "project_create.rs"]
pub(crate) mod project_create;
#[path = "project_git.rs"]
pub(crate) mod project_git;
#[path = "project_media_scope.rs"]
pub(crate) mod project_media_scope;
#[path = "project_restore.rs"]
mod project_restore;
use serde_json::{Value, json};
use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    mem::{offset_of, size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, Prefix},
    ptr,
    sync::Mutex,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, GetLastError, HANDLE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FULL_DIR_INFO, FILE_LIST_DIRECTORY,
        FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK, FILE_WRITE_DATA, FileFullDirectoryInfo,
        FileFullDirectoryRestartInfo, GetDriveTypeW, GetFileInformationByHandle,
        GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW, SYNCHRONIZE,
        VOLUME_NAME_NONE,
    },
};

const INVALID: &str = "This path is outside the approved project files.";
const UNAVAILABLE: &str = "The approved project entry is unavailable.";
const INVALID_TEXT: &str = "The approved project entry is not safe, bounded UTF-8 text.";
const NOT_CONFIGURED: &str = "The local project selection is unavailable.";
const MAX_PATH_BYTES: usize = 240;
const MAX_DEPTH: usize = 12;
const MAX_ENTRIES: usize = 64;
const MAX_SCANNED: usize = 384;
const MAX_TEXT: usize = 64 * 1024;
const MAX_PROPOSAL_FRAGMENT: usize = 4 * 1024;
const RECOVERY_SLOTS: u8 = 64;
const RECOVERY_DIR: &str = "ProjectRecovery";
const BACKUP_ERROR: &str =
    "An independent project recovery copy could not be verified; the project file was not changed.";
const ENCRYPTED_REFUSAL: &str = "Encrypted project files cannot be edited through the bridge.";
const INVALID_PROPOSAL: &str =
    "The proposed replacement is empty, unchanged, too large, or not safe text.";
const PROPOSAL_CONFLICT: &str = "The exact original text was not found exactly once.";
const PROTECTED_PROPOSAL_PATH: &str =
    "A proposal cannot target project instructions or skill files.";
const WORKSPACE_ROOT_DOCS: &[&str] = &[
    "README",
    "README.md",
    "README.txt",
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "NOTICE",
    "NOTICE.txt",
    "CHANGELOG",
    "CHANGELOG.md",
    "CONTRIBUTING",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
];

const DISALLOWED_ATTRS: u32 = FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_SYSTEM
    | FILE_ATTRIBUTE_REPARSE_POINT
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
const UNRESOLVABLE_ATTRS: u32 = FILE_ATTRIBUTE_REPARSE_POINT
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
const DIR_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const READ_ACCESS: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_DONT_REPARSE: u32 = 0x1000;
const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OPEN_IF: u32 = 3;
const FILE_DIRECTORY_FILE: u32 = 1;
const STATUS_NAME_INVALID: i32 = 0xc000_0033u32 as i32;
const STATUS_NAME_NOT_FOUND: i32 = 0xc000_0034u32 as i32;
const STATUS_NAME_COLLISION: i32 = 0xc000_0035u32 as i32;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_OPEN_NO_RECALL: u32 = 0x0040_0000;
const DRIVE_FIXED: u32 = 3;

#[derive(Clone, Copy)]
pub(crate) struct Allowlist {
    pub source_dirs: &'static [&'static str],
    pub root_docs: &'static [&'static str],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProjectEditError {
    Refused(String),
    Restored,
    RecoveryNeeded { slot: u8 },
}

impl From<String> for ProjectEditError {
    fn from(message: String) -> Self {
        Self::Refused(message)
    }
}

impl From<&str> for ProjectEditError {
    fn from(message: &str) -> Self {
        Self::Refused(message.to_owned())
    }
}

pub(crate) struct ProjectFiles {
    root: File,
    allow: Option<Allowlist>,
    root_inventory: Mutex<()>,
    recovery_parent: Option<File>,
}

impl ProjectFiles {
    /// The owner opts in by putting projects under this fixed native app-data shelf.
    pub(crate) fn workspace(app_root: &Path) -> Result<Self, String> {
        if app_root
            .file_name()
            .is_none_or(|name| !name.eq_ignore_ascii_case("PCBridge4"))
        {
            return Err(NOT_CONFIGURED.into());
        }
        let root = open_root(&app_root.join("workspace").join("Projects"))?;
        let recovery_parent = open_root(&app_root.join("settings")).ok();
        Ok(Self {
            root,
            allow: None,
            root_inventory: Mutex::new(()),
            recovery_parent,
        })
    }

    // Keep the narrower provider for curated scopes and synthetic fixtures.
    #[allow(dead_code)]
    pub(crate) fn new(path: &Path, allow: Allowlist) -> Result<Self, String> {
        if allow.source_dirs.len() + allow.root_docs.len() > MAX_ENTRIES
            || !allow.source_dirs.iter().all(|name| safe_dir_name(name))
            || !allow.root_docs.iter().all(|name| safe_file_name(name))
        {
            return Err(NOT_CONFIGURED.into());
        }
        let root = open_root(path)?;
        Ok(Self {
            root,
            allow: Some(allow),
            root_inventory: Mutex::new(()),
            recovery_parent: None,
        })
    }

    /// App-owned recovery slot availability, metadata only. No recovery record body is opened
    /// with read-data privilege and the protected store is never provisioned by this check.
    pub(crate) fn recovery_status(&self) -> Result<Value, String> {
        let parent = self
            .recovery_parent
            .as_ref()
            .ok_or_else(|| UNAVAILABLE.to_string())?;
        let dir = match open_relative_native(
            parent,
            OsStr::new(RECOVERY_DIR),
            NativeOpen {
                access: DIR_ACCESS,
                share: FILE_SHARE_READ | FILE_SHARE_WRITE,
                ..NativeOpen::READ
            },
        ) {
            Ok(dir) => dir,
            Err(STATUS_NAME_NOT_FOUND) => return Ok(recovery_status_value(Vec::new(), 0)),
            Err(_) => return Err(UNAVAILABLE.into()),
        };
        check_dir(&dir, DISALLOWED_ATTRS)?;
        if !normalized_name_is(&dir, RECOVERY_DIR) {
            return Err(UNAVAILABLE.into());
        }

        let mut slots = Vec::new();
        let mut blocked = 0;
        for slot in 1..=RECOVERY_SLOTS {
            let id = recovery_id(slot);
            let name = format!("{id}.recovery");
            match open_relative_native(
                &dir,
                OsStr::new(&name),
                NativeOpen {
                    access: FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    share: FILE_SHARE_READ | FILE_SHARE_WRITE,
                    ..NativeOpen::READ
                },
            ) {
                Ok(file) if safe_recovery_handle(&file, &name) => slots.push(id),
                Err(STATUS_NAME_NOT_FOUND) => {}
                _ => blocked += 1,
            }
        }
        Ok(recovery_status_value(slots, blocked))
    }

    pub(crate) fn list(&self, rel: &str) -> Result<Value, String> {
        let parts = path_parts(rel)?;
        if parts.is_empty() {
            let Some(allow) = self.allow else {
                // Native root listing uses the pinned directory's enumeration cursor. Serialize
                // this root-only cursor; nested listings use independent opened handles.
                let _inventory = self
                    .root_inventory
                    .lock()
                    .map_err(|_| UNAVAILABLE.to_string())?;
                return list_directory(&self.root, "", true);
            };
            // For a curated scope, probe only the exact reviewed names.
            let mut entries = Vec::new();
            for &name in allow.source_dirs {
                if open_checked(&self.root, name, true).is_ok() {
                    entries.push((name.to_owned(), "directory"));
                }
            }
            for &name in allow.root_docs {
                if open_checked(&self.root, name, false).is_ok() {
                    entries.push((name.to_owned(), "file"));
                }
            }
            return Ok(list_value(entries, false));
        }
        if self
            .allow
            .is_some_and(|allow| !in_names(allow.source_dirs, parts[0]))
            || !parts.iter().all(|n| safe_dir_name(n))
        {
            return Err(INVALID.into());
        }
        let chain = open_directory(&self.root, &parts)?;
        let folder = chain.last().ok_or_else(|| INVALID.to_string())?;
        list_directory(folder, rel, false)
    }

    pub(crate) fn read(&self, rel: &str) -> Result<Value, String> {
        let text = self.read_approved(rel)?;
        Ok(json!({"path":rel,"text":text}))
    }

    /// Validate a revision against current text, without writing, reserving, or changing a file.
    /// Native Windows rename has no atomic compare-and-replace by expected file identity.
    #[allow(dead_code)]
    pub(crate) fn propose_replace_text(
        &self,
        rel: &str,
        expected_old: &str,
        replacement: &str,
    ) -> Result<Value, String> {
        if self.allow.is_some() {
            return Err(INVALID.into()); // Proposals are only for the dedicated Projects workspace.
        }
        check_proposal_path(rel)?;
        check_fragments(expected_old, replacement)?;
        let text = self.read_approved(rel)?;
        let (offset, result_size) = proposed_replace(&text, expected_old, replacement)?;
        Ok(json!({
            "path": rel,
            "applied": false,
            "atByte": offset,
            "oldBytes": expected_old.len(),
            "replacementBytes": replacement.len(),
            "resultingBytes": result_size,
        }))
    }

    /// Guarded existing-file editing on the Projects shelf. Only the caller's separately
    /// authorized local edit mode may dispatch this operation. Recoverable, not crash-atomic.
    pub(crate) fn replace_text(
        &self,
        rel: &str,
        expected_old: &str,
        replacement: &str,
    ) -> Result<Value, ProjectEditError> {
        if self.allow.is_some() {
            return Err(INVALID.into());
        }
        check_proposal_path(rel)?;
        check_fragments(expected_old, replacement)?;
        let parts = path_parts(rel)?;
        let (name, dirs) = parts.split_last().ok_or_else(|| INVALID.to_string())?;
        self.check_read_name(name, dirs)?;
        let chain = open_directory(&self.root, dirs)?;
        let parent = chain.last().unwrap_or(&self.root);
        let mut target = open_relative_native(
            parent,
            OsStr::new(name),
            NativeOpen {
                access: READ_ACCESS | FILE_WRITE_DATA,
                share: 0, // Deny all readers/writers/deleters through the edit and possible rollback.
                ..NativeOpen::READ
            },
        )
        .map_err(|_| UNAVAILABLE.to_string())?;
        check_file(&target)?;
        if !normalized_name_is(&target, name) {
            return Err(UNAVAILABLE.into());
        }
        let metadata = target.metadata().map_err(|_| UNAVAILABLE.to_string())?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0 {
            return Err(ENCRYPTED_REFUSAL.into());
        }
        let old = read_approved_file(&target)?;
        let (offset, rewritten) = replacement_payload(&old, expected_old, replacement)?;
        let recovery_parent = self
            .recovery_parent
            .as_ref()
            .ok_or_else(|| BACKUP_ERROR.to_string())?;
        let recovery = save_recovery(recovery_parent, rel, old.as_bytes())?;
        let new_len = rewritten.len();
        match commit_or_restore(&mut target, old.as_bytes(), rewritten.as_bytes()) {
            Ok(()) => Ok(json!({
                "updated": true,
                "recoveryId": recovery_id(recovery.slot),
                "atByte": offset,
                "oldBytes": expected_old.len(),
                "replacementBytes": replacement.len(),
                "resultingBytes": new_len,
            })),
            Err(EditFailure::Restored) => Err(ProjectEditError::Restored),
            Err(EditFailure::RecoveryNeeded) => Err(ProjectEditError::RecoveryNeeded {
                slot: recovery.slot,
            }),
        }
    }

    fn read_approved(&self, rel: &str) -> Result<String, String> {
        let parts = path_parts(rel)?;
        let (filename, dirs) = parts.split_last().ok_or_else(|| INVALID.to_string())?;
        self.check_read_name(filename, dirs)?;
        let chain = open_directory(&self.root, dirs)?;
        let file = open_checked(chain.last().unwrap_or(&self.root), filename, false)?;
        read_approved_file(&file)
    }

    fn check_read_name(&self, filename: &str, dirs: &[&str]) -> Result<(), String> {
        let root_docs = self
            .allow
            .map_or(WORKSPACE_ROOT_DOCS, |allow| allow.root_docs);
        if !safe_file_name(filename)
            || if dirs.is_empty() {
                !in_names(root_docs, filename)
            } else {
                self.allow
                    .is_some_and(|allow| !in_names(allow.source_dirs, dirs[0]))
                    || !dirs.iter().all(|n| safe_dir_name(n))
            }
        {
            return Err(INVALID.into());
        }
        Ok(())
    }
}

fn read_approved_file(file: &File) -> Result<String, String> {
    let meta = file.metadata().map_err(|_| UNAVAILABLE.to_string())?;
    if meta.len() > MAX_TEXT as u64 {
        return Err(INVALID_TEXT.into());
    }
    let mut data = Vec::new();
    file.take((MAX_TEXT + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| UNAVAILABLE.to_string())?;
    approved_text(&data)?;
    String::from_utf8(data).map_err(|_| INVALID_TEXT.to_string())
}

fn check_proposal_path(rel: &str) -> Result<(), String> {
    let parts = path_parts(rel)?;
    let (filename, dirs) = parts.split_last().ok_or_else(|| INVALID.to_string())?;
    let filename = filename.to_ascii_lowercase();
    let stem = filename.split('.').next().unwrap_or(&filename).trim_end();
    if matches!(
        stem,
        "agents" | "assistant" | "claude" | "gemini" | "skill" | "skills"
    ) || stem.contains("instruction")
        || dirs
            .iter()
            .any(|n| in_names(&["skill", "skills", "instructions", "prompts"], n))
    {
        return Err(PROTECTED_PROPOSAL_PATH.into());
    }
    Ok(())
}

fn check_fragments(expected_old: &str, replacement: &str) -> Result<(), String> {
    if expected_old.is_empty()
        || expected_old == replacement
        || expected_old.len() > MAX_PROPOSAL_FRAGMENT
        || replacement.len() > MAX_PROPOSAL_FRAGMENT
        || approved_text(expected_old.as_bytes()).is_err()
        || approved_text(replacement.as_bytes()).is_err()
    {
        return Err(INVALID_PROPOSAL.into());
    }
    Ok(())
}

fn proposed_replace(
    text: &str,
    expected_old: &str,
    replacement: &str,
) -> Result<(usize, usize), String> {
    let (offset, rewritten) = replacement_payload(text, expected_old, replacement)?;
    Ok((offset, rewritten.len()))
}

fn replacement_payload(
    text: &str,
    expected_old: &str,
    replacement: &str,
) -> Result<(usize, String), String> {
    check_fragments(expected_old, replacement)?;
    let offset = text
        .find(expected_old)
        .ok_or_else(|| PROPOSAL_CONFLICT.to_string())?;
    let first = expected_old
        .chars()
        .next()
        .ok_or_else(|| INVALID_PROPOSAL.to_string())?;
    // Start one full UTF-8 character later to count overlapping matches, too.
    if text[offset + first.len_utf8()..].contains(expected_old) {
        return Err(PROPOSAL_CONFLICT.into());
    }
    let end = offset + expected_old.len();
    let result_size = text.len() - expected_old.len() + replacement.len();
    if result_size > MAX_TEXT {
        return Err(INVALID_PROPOSAL.into());
    }
    let mut preview = String::with_capacity(result_size);
    preview.push_str(&text[..offset]);
    preview.push_str(replacement);
    preview.push_str(&text[end..]);
    approved_text(preview.as_bytes()).map_err(|_| INVALID_PROPOSAL.to_string())?;
    Ok((offset, preview))
}

trait DurableEdit: Read + Write + Seek {
    fn truncate(&mut self, len: u64) -> io::Result<()>;
    fn sync_contents(&mut self) -> io::Result<()>;
}

impl DurableEdit for File {
    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)
    }
    fn sync_contents(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}

fn durable_bytes(handle: &mut impl DurableEdit, bytes: &[u8]) -> io::Result<()> {
    handle.seek(SeekFrom::Start(0))?;
    handle.write_all(bytes)?;
    handle.truncate(bytes.len() as u64)?;
    handle.sync_contents()?;
    handle.seek(SeekFrom::Start(0))?;
    let mut verify = Vec::with_capacity(bytes.len() + 1);
    handle
        .take((bytes.len() + 1) as u64)
        .read_to_end(&mut verify)?;
    if verify != bytes {
        return Err(io::Error::other("readback differs"));
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum EditFailure {
    Restored,
    RecoveryNeeded,
}

fn commit_or_restore(
    target: &mut impl DurableEdit,
    original: &[u8],
    rewritten: &[u8],
) -> Result<(), EditFailure> {
    if durable_bytes(target, rewritten).is_ok() {
        return Ok(());
    }
    // Caller still has the one exclusive no-delete handle; never reacquire by pathname.
    match durable_bytes(target, original) {
        Ok(()) => Err(EditFailure::Restored),
        Err(_) => Err(EditFailure::RecoveryNeeded),
    }
}

struct RecoveryRecord {
    slot: u8,
    // Deliberately keep the verified backup and its parent open for the whole edit/rollback.
    _backup: File,
    _directory: File,
}

fn recovery_id(slot: u8) -> String {
    format!("project-{slot:02}")
}

fn recovery_status_value(slots: Vec<String>, blocked: u8) -> Value {
    json!({"occupied":slots.len(),"slots":slots,"blocked":blocked,"capacity":RECOVERY_SLOTS})
}

fn safe_recovery_attrs(attrs: u32, links: u32) -> bool {
    links == 1
        && attrs & FILE_ATTRIBUTE_HIDDEN != 0
        && attrs & (UNRESOLVABLE_ATTRS | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_DIRECTORY) == 0
}

fn safe_recovery_handle(file: &File, name: &str) -> bool {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle has read-attributes only and the metadata output is writable.
    let disk = unsafe {
        GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK
            && GetFileInformationByHandle(file.as_raw_handle(), &mut info) != 0
    };
    disk && safe_recovery_attrs(info.dwFileAttributes, info.nNumberOfLinks)
        && normalized_name_is(file, name)
}

fn save_recovery(parent: &File, rel: &str, original: &[u8]) -> Result<RecoveryRecord, String> {
    save_recovery_skipping(parent, rel, original, None)
}

fn save_recovery_skipping(
    parent: &File,
    rel: &str,
    original: &[u8],
    skip: Option<u8>,
) -> Result<RecoveryRecord, String> {
    let recovery = open_relative_native(
        parent,
        OsStr::new(RECOVERY_DIR),
        NativeOpen {
            access: DIR_ACCESS | FILE_ADD_FILE,
            disposition: FILE_OPEN_IF,
            options: FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            ..NativeOpen::READ
        },
    )
    .map_err(|_| BACKUP_ERROR.to_string())?;
    check_dir(&recovery, DISALLOWED_ATTRS).map_err(|_| BACKUP_ERROR.to_string())?;
    if !normalized_name_is(&recovery, RECOVERY_DIR) {
        return Err(BACKUP_ERROR.into());
    }

    // Fixed slots bound retained recovery data. FILE_CREATE never overwrites or follows a slot.
    // The record header gives the validated project-relative path and exact byte count for recovery.
    let mut record = format!(
        "PCBridge4 project recovery v1\n{rel}\n{}\n\n",
        original.len()
    )
    .into_bytes();
    record.extend_from_slice(original);
    for slot in 1..=RECOVERY_SLOTS {
        if skip == Some(slot) {
            continue;
        }
        let name = format!("{}.recovery", recovery_id(slot));
        let mut backup = match open_relative_native(
            &recovery,
            OsStr::new(&name),
            NativeOpen {
                access: READ_ACCESS | FILE_WRITE_DATA,
                share: 0,
                disposition: FILE_CREATE,
                file_attrs: FILE_ATTRIBUTE_HIDDEN,
                ..NativeOpen::READ
            },
        ) {
            Ok(backup) => backup,
            Err(STATUS_NAME_COLLISION) => continue,
            Err(_) => return Err(BACKUP_ERROR.into()),
        };
        durable_bytes(&mut backup, &record).map_err(|_| BACKUP_ERROR.to_string())?;
        return Ok(RecoveryRecord {
            slot,
            _backup: backup,
            _directory: recovery,
        });
    }
    Err(BACKUP_ERROR.into())
}

fn in_names(names: &[&str], candidate: &str) -> bool {
    names.iter().any(|n| n.eq_ignore_ascii_case(candidate))
}

fn path_parts(rel: &str) -> Result<Vec<&str>, String> {
    if rel.is_empty() || rel == "." {
        return Ok(Vec::new());
    }
    if rel.len() > MAX_PATH_BYTES {
        return Err(INVALID.into());
    }
    let parts: Vec<_> = rel.split('/').collect();
    if parts.len() > MAX_DEPTH || !parts.iter().all(|name| safe_component(name)) {
        return Err(INVALID.into());
    }
    Ok(parts)
}

pub(crate) fn safe_component(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 100
        || name.starts_with(['.', ' '])
        || name.ends_with(['.', ' '])
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-'))
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or(&lower).trim_end();
    if matches!(stem, "con" | "prn" | "aux" | "nul")
        || stem
            .strip_prefix("com")
            .or_else(|| stem.strip_prefix("lpt"))
            .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
    {
        return false;
    }
    ![
        "secret",
        "credential",
        "password",
        "token",
        "apikey",
        "api_key",
        "config",
        "setting",
        "wallet",
        "keyring",
        "sshkey",
        "sentry",
        "session",
        "webhook",
        "recovery",
        "backup",
        "private",
        "kubeconfig",
        "certificates",
    ]
    .iter()
    .any(|deny| lower.contains(deny))
        && !lower.split(['.', '-', '_', ' ']).any(|p| {
            matches!(
                p,
                "key"
                    | "keys"
                    | "cert"
                    | "certs"
                    | "pem"
                    | "env"
                    | "auth"
                    | "log"
                    | "logs"
                    | "cache"
                    | "vendor"
                    | "node_modules"
                    | "venv"
                    | "dist"
                    | "build"
                    | "target"
            )
        })
}

fn safe_dir_name(name: &str) -> bool {
    safe_component(name)
        && !in_names(&["node_modules", "third_party", "obj", "bin"], name)
        && !name.contains('.')
}

fn safe_file_name(name: &str) -> bool {
    if !safe_component(name) {
        return false;
    }
    const TEXT_EXT: &[&str] = &[
        "c", "cc", "cpp", "cxx", "h", "hh", "hpp", "cs", "css", "go", "htm", "html", "java", "js",
        "jsx", "kt", "lua", "luau", "md", "markdown", "php", "py", "rb", "rs", "scss", "swift",
        "ts", "tsx", "txt",
    ];
    match name.rsplit_once('.') {
        Some((_, extension)) => in_names(TEXT_EXT, extension),
        None => in_names(
            &[
                "readme",
                "license",
                "licence",
                "notice",
                "changelog",
                "contributing",
            ],
            name,
        ),
    }
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut HANDLE,
        access: u32,
        attributes: *const ObjectAttributes,
        status: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        disposition: u32,
        options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> i32;
}

struct NativeOpen {
    access: u32,
    share: u32,
    disposition: u32,
    options: u32,
    file_attrs: u32,
}

impl NativeOpen {
    const READ: Self = Self {
        access: READ_ACCESS,
        share: FILE_SHARE_READ,
        disposition: FILE_OPEN,
        options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT | FILE_OPEN_NO_RECALL,
        file_attrs: 0,
    };
}

fn open_relative(parent: &File, name: &OsStr, access: u32) -> Result<File, String> {
    open_relative_native(
        parent,
        name,
        NativeOpen {
            access,
            ..NativeOpen::READ
        },
    )
    .map_err(|_| UNAVAILABLE.to_string())
}

fn open_relative_native(parent: &File, name: &OsStr, open: NativeOpen) -> Result<File, i32> {
    let mut units: Vec<u16> = name.encode_wide().collect();
    if units.is_empty()
        || units.len() > 255
        || units.iter().any(|&w| matches!(w, 0 | 47 | 58 | 92))
        || units.last().is_some_and(|&w| matches!(w, 32 | 46))
    {
        return Err(STATUS_NAME_INVALID);
    }
    let length = (units.len() * size_of::<u16>()) as u16;
    let mut name = UnicodeString {
        length,
        maximum_length: length,
        buffer: units.as_mut_ptr(),
    };
    let attrs = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle(),
        object_name: &mut name,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut io = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut out: HANDLE = ptr::null_mut();
    // SAFETY: pinned directory as RootDirectory, one native component, all counted buffers
    // live. OBJ_DONT_REPARSE applies to every open, including the internal recovery directory.
    let result = unsafe {
        NtCreateFile(
            &mut out,
            open.access,
            &attrs,
            &mut io,
            ptr::null(),
            open.file_attrs,
            open.share,
            open.disposition,
            open.options,
            ptr::null(),
            0,
        )
    };
    if result < 0 || out.is_null() {
        return Err(result);
    }
    // SAFETY: successful Native open handed ownership to this caller.
    Ok(unsafe { File::from_raw_handle(out) })
}

fn check_dir(file: &File, forbidden: u32) -> Result<(), String> {
    let meta = file.metadata().map_err(|_| UNAVAILABLE.to_string())?;
    if !meta.is_dir() || meta.file_attributes() & forbidden != 0 {
        return Err(UNAVAILABLE.into());
    }
    Ok(())
}

fn open_root(path: &Path) -> Result<File, String> {
    let mut parts = path.components();
    let disk = match parts.next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(disk) | Prefix::VerbatimDisk(disk) => disk,
            _ => return Err(NOT_CONFIGURED.into()),
        },
        _ => return Err(NOT_CONFIGURED.into()),
    };
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err(NOT_CONFIGURED.into());
    }
    let drive = format!("{}:\\", char::from(disk));
    let wide: Vec<u16> = drive.encode_utf16().chain(Some(0)).collect();
    // SAFETY: a validated NUL-terminated drive root; mapped shares and removable media are out of scope.
    if unsafe { GetDriveTypeW(wide.as_ptr()) } != DRIVE_FIXED {
        return Err(NOT_CONFIGURED.into());
    }
    let mut root = OpenOptions::new()
        .access_mode(DIR_ACCESS)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&drive)
        .map_err(|_| NOT_CONFIGURED.to_string())?;
    check_dir(&root, UNRESOLVABLE_ATTRS).map_err(|_| NOT_CONFIGURED.to_string())?;
    let mut depth = 0;
    for segment in parts {
        let Component::Normal(name) = segment else {
            return Err(NOT_CONFIGURED.into());
        };
        root = open_relative(&root, name, DIR_ACCESS).map_err(|_| NOT_CONFIGURED.to_string())?;
        check_dir(&root, UNRESOLVABLE_ATTRS).map_err(|_| NOT_CONFIGURED.to_string())?;
        depth += 1;
    }
    if depth == 0 {
        return Err(NOT_CONFIGURED.into());
    }
    check_dir(&root, DISALLOWED_ATTRS).map_err(|_| NOT_CONFIGURED.to_string())?;
    Ok(root)
}

fn normalized_name_is(file: &File, name: &str) -> bool {
    let mut buf = [0u16; 1024];
    // SAFETY: file is open and the storage capacity passed to Windows is exact.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_NONE,
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return false;
    }
    // Compare the canonical long name, preventing alternate 8.3 names from bypassing filtering.
    let basename = buf[..n]
        .rsplit(|&u| u == u16::from(b'\\'))
        .next()
        .unwrap_or(&[]);
    String::from_utf16(basename).is_ok_and(|actual| actual.eq_ignore_ascii_case(name))
}

fn open_checked(parent: &File, name: &str, directory: bool) -> Result<File, String> {
    let file = open_relative(
        parent,
        OsStr::new(name),
        if directory { DIR_ACCESS } else { READ_ACCESS },
    )?;
    if directory {
        check_dir(&file, DISALLOWED_ATTRS)?;
    } else {
        check_file(&file)?;
    }
    if !normalized_name_is(&file, name) {
        return Err(UNAVAILABLE.into());
    }
    Ok(file)
}

fn check_file(file: &File) -> Result<(), String> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: owned live handle and a correctly sized metadata out buffer.
    let disk_file = unsafe {
        GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK
            && GetFileInformationByHandle(file.as_raw_handle(), &mut info) != 0
    };
    if !disk_file
        || info.nNumberOfLinks != 1
        || info.dwFileAttributes & (DISALLOWED_ATTRS | FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(UNAVAILABLE.into());
    }
    Ok(())
}

fn open_directory(root: &File, parts: &[&str]) -> Result<Vec<File>, String> {
    let mut chain = Vec::with_capacity(parts.len());
    // Hold every verified component without delete sharing through the subsequent read/list.
    for part in parts {
        let next = open_checked(chain.last().unwrap_or(root), part, true)?;
        chain.push(next);
    }
    Ok(chain)
}

fn list_value(mut entries: Vec<(String, &'static str)>, truncated: bool) -> Value {
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    entries.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
    let entries: Vec<_> = entries
        .into_iter()
        .map(|(name, kind)| json!({"name":name,"kind":kind}))
        .collect();
    json!({"entries":entries,"truncated":truncated})
}

fn dword(page: &[u8], offset: usize) -> Result<u32, String> {
    page.get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| UNAVAILABLE.to_string())
}

fn list_directory(folder: &File, rel: &str, workspace_root: bool) -> Result<Value, String> {
    let mut storage = [0u64; 2048];
    let mut class = FileFullDirectoryRestartInfo;
    let mut count = 0;
    let mut entries = Vec::new();
    loop {
        storage.fill(0);
        // SAFETY: native directory handle and aligned writable buffer.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                folder.as_raw_handle(),
                class,
                storage.as_mut_ptr().cast(),
                size_of_val(&storage) as u32,
            )
        };
        if ok == 0 {
            if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(UNAVAILABLE.into());
        }
        class = FileFullDirectoryInfo;
        // SAFETY: buffer is fully initialized, and all record reads below are bounded.
        let mut page = unsafe {
            std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), size_of_val(&storage))
        };
        loop {
            if count == MAX_SCANNED {
                return Ok(list_value(entries, true));
            }
            count += 1;
            let next = dword(page, offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset))? as usize;
            let attr = dword(page, offset_of!(FILE_FULL_DIR_INFO, FileAttributes))?;
            let len = dword(page, offset_of!(FILE_FULL_DIR_INFO, FileNameLength))? as usize;
            let start = offset_of!(FILE_FULL_DIR_INFO, FileName);
            if len == 0
                || len > 510
                || !len.is_multiple_of(2)
                || (next != 0
                    && (!next.is_multiple_of(8) || next < start + len || next > page.len()))
            {
                return Err(UNAVAILABLE.into());
            }
            let bytes = page
                .get(start..start + len)
                .ok_or_else(|| UNAVAILABLE.to_string())?;
            if attr & DISALLOWED_ATTRS == 0 {
                let units: Vec<_> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&p| u16::from_le_bytes(p))
                    .collect();
                if let Ok(name) = String::from_utf16(&units) {
                    let dir = attr & FILE_ATTRIBUTE_DIRECTORY != 0;
                    let allowed = if dir {
                        safe_dir_name(&name)
                    } else {
                        safe_file_name(&name)
                            && (!workspace_root || in_names(WORKSPACE_ROOT_DOCS, &name))
                    };
                    if allowed && rel.len() + 1 + name.len() <= MAX_PATH_BYTES {
                        if entries.len() == MAX_ENTRIES {
                            return Ok(list_value(entries, true));
                        }
                        entries.push((name, if dir { "directory" } else { "file" }));
                    }
                }
            }
            if next == 0 {
                break;
            }
            page = &page[next..];
        }
    }
    Ok(list_value(entries, false))
}

fn approved_text(data: &[u8]) -> Result<&str, String> {
    if data.len() > MAX_TEXT {
        return Err(INVALID_TEXT.into());
    }
    let text = std::str::from_utf8(data).map_err(|_| INVALID_TEXT.to_string())?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || has_obvious_secret(text)
    {
        return Err(INVALID_TEXT.into());
    }
    Ok(text)
}

pub(crate) fn has_obvious_secret(text: &str) -> bool {
    // Extra guard for common accidental copies; not a claim that source cannot contain a secret.
    let lower = text.to_ascii_lowercase();
    if (lower.contains("-----begin ") && lower.contains("private key-----"))
        || lower.contains("://")
            && lower.lines().any(|line| {
                line.split_once("://").is_some_and(|(_, rest)| {
                    rest.split(['/', ' ', '\t'])
                        .next()
                        .is_some_and(|authority| {
                            authority
                                .split_once('@')
                                .is_some_and(|(userinfo, _)| userinfo.contains(':'))
                        })
                })
            })
    {
        return true;
    }
    for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))) {
        if (word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit()))
            || [
                "ghp_",
                "gho_",
                "github_pat_",
                "xoxb-",
                "xoxp-",
                "sk-live-",
                "sk_live_",
                "sk-proj-",
                "AIza",
            ]
            .iter()
            .any(|prefix| word.starts_with(prefix) && word.len() >= prefix.len() + 12)
        {
            return true;
        }
    }
    lower.lines().any(|line| {
        line.split_once(['=', ':']).is_some_and(|(key, val)| {
            [
                "secret",
                "token",
                "password",
                "api_key",
                "apikey",
                "authorization",
                "credential",
            ]
            .iter()
            .any(|k| key.trim().ends_with(k) || key.trim_matches([' ', '\'', '"']).ends_with(k))
                && val
                    .trim_start()
                    .trim_matches(['"', '\''])
                    .trim_start()
                    .len()
                    >= 8
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SimulatedFile {
        bytes: io::Cursor<Vec<u8>>,
        fail_next_flushes: usize,
    }

    impl Read for SimulatedFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.bytes.read(buf)
        }
    }
    impl Write for SimulatedFile {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Seek for SimulatedFile {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.bytes.seek(pos)
        }
    }
    impl DurableEdit for SimulatedFile {
        fn truncate(&mut self, len: u64) -> io::Result<()> {
            self.bytes.get_mut().resize(len as usize, 0);
            Ok(())
        }
        fn sync_contents(&mut self) -> io::Result<()> {
            if self.fail_next_flushes > 0 {
                self.fail_next_flushes -= 1;
                return Err(io::Error::other("synthetic flush error"));
            }
            Ok(())
        }
    }

    #[test]
    fn recovery_status_reveals_only_bounded_opaque_ids_and_counts() {
        let status = recovery_status_value(vec![recovery_id(1), recovery_id(64)], 1);
        assert_eq!(
            status,
            json!({"slots":["project-01","project-64"],"occupied":2,"blocked":1,"capacity":64})
        );
    }

    #[test]
    fn recovery_slot_metadata_rejects_links_cloud_stubs_and_directories() {
        assert!(safe_recovery_attrs(FILE_ATTRIBUTE_HIDDEN, 1));
        assert!(!safe_recovery_attrs(FILE_ATTRIBUTE_HIDDEN, 2));
        assert!(!safe_recovery_attrs(0, 1));
        for bad in [
            FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_DIRECTORY,
        ] {
            assert!(!safe_recovery_attrs(FILE_ATTRIBUTE_HIDDEN | bad, 1));
        }
    }

    #[test]
    fn simulated_failed_write_restores_exact_original() {
        let mut target = SimulatedFile {
            bytes: io::Cursor::new(b"old project text".to_vec()),
            fail_next_flushes: 1,
        };
        let old = b"old project text";
        assert_eq!(
            commit_or_restore(&mut target, old, b"x"),
            Err(EditFailure::Restored)
        );
        assert_eq!(&target.bytes.into_inner(), old);
    }

    #[test]
    fn simulated_edit_verifies_and_unverified_restore_has_distinct_status() {
        let mut target = SimulatedFile {
            bytes: io::Cursor::new(b"baseline".to_vec()),
            fail_next_flushes: 0,
        };
        assert_eq!(commit_or_restore(&mut target, b"baseline", b"new"), Ok(()));
        assert_eq!(target.bytes.get_ref(), b"new");
        target.fail_next_flushes = 2;
        assert_eq!(
            commit_or_restore(&mut target, b"new", b"y"),
            Err(EditFailure::RecoveryNeeded)
        );
    }

    #[test]
    fn synthetic_revision_requires_a_unique_utf8_match_and_keeps_exact_offsets() {
        assert_eq!(proposed_replace("β fox\n", "fox", "owl").unwrap(), (3, 7));
        assert_eq!(proposed_replace("the end", " end", "").unwrap(), (3, 3));
        assert!(proposed_replace("aaaa", "aaa", "x").is_err());
        assert!(proposed_replace("one one", "one", "x").is_err());
        assert!(proposed_replace("one", "two", "x").is_err());
        assert!(proposed_replace("one", "", "x").is_err());
        assert!(proposed_replace("one", "one", "one").is_err());
        assert!(proposed_replace("one", "one", &"x".repeat(MAX_PROPOSAL_FRAGMENT + 1)).is_err());
    }

    #[test]
    fn proposal_refuses_standard_instruction_files_and_skill_folders() {
        for name in [
            "Demo/AGENTS.md",
            "Demo/src/CLAUDE.txt",
            "Demo/Gemini.md",
            "Demo/docs/SKILL.md",
            "Demo/skills/demo/README.md",
            "Demo/src/assistant-instructions.md",
        ] {
            assert!(check_proposal_path(name).is_err());
        }
        assert!(check_proposal_path("Demo/src/main.rs").is_ok());
    }

    #[test]
    fn client_path_is_strictly_relative_and_not_a_windows_alias() {
        assert_eq!(path_parts("src/hello.rs").unwrap(), vec!["src", "hello.rs"]);
        assert!(path_parts(".").unwrap().is_empty());
        for bad in [
            "../README.md",
            "src/../x.rs",
            "src//x.rs",
            "src\\x.rs",
            "src/f.txt:stream",
            "/src/x.rs",
            r"C:\Windows",
            "src/.env",
            "src/CREDEN~1.TXT",
            "src/COM1.rs",
            "src/LPT0.rs",
            "src/x.rs ",
            "src/x.rs\0",
            "src/secret_token.txt",
        ] {
            assert!(path_parts(bad).is_err());
        }
    }

    #[test]
    fn only_reviewable_text_names_are_eligible() {
        for safe in [
            "README",
            "README.md",
            "hello.rs",
            "main.tsx",
            "Mechanics guide.txt",
        ] {
            assert!(safe_file_name(safe));
        }
        for bad in [
            "app.exe",
            "start.ps1",
            "package.json",
            "settings.txt",
            "auth.rs",
            "cert.pem",
            "app.dll",
            "bundle.zip",
            "secret.txt",
            ".gitignore",
            "license.key",
        ] {
            assert!(!safe_file_name(bad));
        }
        assert!(!safe_dir_name("node_modules"));
        assert!(safe_dir_name("Client Sources"));
        assert!(in_names(WORKSPACE_ROOT_DOCS, "Readme.md"));
        assert!(!in_names(WORKSPACE_ROOT_DOCS, "unreviewed.txt"));
    }

    #[test]
    fn rejects_binary_unbounded_and_obviously_secret_synthetic_content() {
        assert!(approved_text(b"# Demo\nfn main() {}\n").is_ok());
        assert!(approved_text(&[0xff]).is_err());
        assert!(approved_text(b"hello\0world").is_err());
        assert!(approved_text(&vec![b'a'; MAX_TEXT + 1]).is_err());
        assert!(approved_text(b"-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC").is_err());
        assert!(approved_text(b"api_key = 'fixture-placeholder-value'").is_err());
    }
}
