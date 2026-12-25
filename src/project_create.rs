//! Owner-scoped, bounded project text creation.
//!
//! This module must be nested in project_files.rs to share the native provider.
//! Only the separately authorized editor principal may dispatch this operation.
use super::{
    DIR_ACCESS, DISALLOWED_ATTRS, DRIVE_FIXED, FILE_CREATE, NativeOpen, ProjectFiles, READ_ACCESS,
    STATUS_NAME_COLLISION, UNRESOLVABLE_ATTRS, WORKSPACE_ROOT_DOCS, approved_text, check_dir,
    check_file, check_proposal_path, durable_bytes, in_names, normalized_name_is, open_directory,
    open_relative, open_relative_native, path_parts, safe_dir_name, safe_file_name,
};
use serde_json::{Value, json};
use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    mem::size_of,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr,
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_NORMAL,
        FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_WRITE_DATA, FileDispositionInfo, GetDriveTypeW,
        GetFileInformationByHandle, GetVolumeInformationByHandleW, SetFileInformationByHandle,
    },
};

/// The provider enforces UTF-8 bytes; the corresponding JSON schema counts characters.
pub(crate) const MAX_CREATE_BYTES: usize = 8 * 1024;
const EXTERNAL_ALIAS: &str = "ApprovedProject";
const STAGING_PREFIX: &str = ".pcbridge4-create-";
const CREATE_ATTEMPTS: usize = 4;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_RENAME_INFORMATION_CLASS: u32 = 10;
const BAD_ARGS: &str = "Expected exactly the path and text string arguments.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreateError {
    Path,
    Text,
    Denied,
    AlreadyExists,
    Unavailable,
    CleanupUnverified,
}

impl CreateError {
    pub(crate) fn client_text(self) -> &'static str {
        match self {
            Self::Path => "This path is not eligible for project file creation.",
            Self::Text => "The new content must be bounded, approved UTF-8 text (up to 8 KiB).",
            Self::Denied => {
                "New files can only be created in the dedicated Bridge Projects workspace."
            }
            Self::AlreadyExists => "That destination already exists. It was not replaced.",
            Self::Unavailable => "Could not publish the new project file.",
            Self::CleanupUnverified => {
                "Could not publish the new file or confirm temporary-file cleanup."
            }
        }
    }
}

struct Request<'a> {
    parents: Vec<&'a str>,
    leaf: &'a str,
    text: &'a str,
}
pub(super) fn protected_name(name: &str) -> bool {
    // Existing filters already refuse dotfiles, ordinary secret/config spellings,
    // device names, ADS, 8.3 syntax and shell/binary extensions. Treat product
    // spellings, policy names, credentials and common automatic loaders as special.
    let stem = name.split('.').next().unwrap_or(name);
    let fold = |value: &str| -> String {
        value
            .bytes()
            .filter(u8::is_ascii_alphanumeric)
            .map(|v| char::from(v.to_ascii_lowercase()))
            .collect()
    };
    let whole = fold(name);
    let stem = fold(stem);
    whole.contains("pcbridge")
        || whole.contains("instruction")
        || whole.contains("copilotrules")
        || whole.contains("cursorrules")
        || whole.contains("clinerules")
        || whole.contains("windsurfrules")
        || whole.contains("passphrase")
        || whole.contains("passwd")
        || whole.contains("keystore")
        || whole.contains("cloudflared")
        || whole
            .strip_prefix("bridge")
            .and_then(|s| s.bytes().next())
            .is_some_and(|b| b.is_ascii_digit())
        || matches!(
            stem.as_str(),
            "agentrules"
                | "rules"
                | "agent"
                | "agents"
                | "assistant"
                | "claude"
                | "gemini"
                | "codex"
                | "skill"
                | "skills"
                | "prompt"
                | "prompts"
                | "systemprompt"
                | "profile"
                | "profiles"
                | "vault"
                | "keychain"
                | "id"
                | "idrsa"
                | "iddsa"
                | "idecdsa"
                | "ided25519"
                | "authorizedkeys"
                | "knownhosts"
                | "htpasswd"
                | "netrc"
                | "npmrc"
                | "pypirc"
                | "startup"
                | "autostart"
                | "autorun"
                | "hooks"
                | "sitecustomize"
                | "usercustomize"
                | "conftest"
                | "init"
        )
}

/// Reject root overrides and overwrite flags at the MCP boundary.
pub(crate) fn arguments(args: Option<&Value>) -> Result<(&str, &str), &'static str> {
    let object = args.and_then(Value::as_object).ok_or(BAD_ARGS)?;
    if object.len() != 2 {
        return Err(BAD_ARGS);
    }
    Ok((
        object.get("path").and_then(Value::as_str).ok_or(BAD_ARGS)?,
        object.get("text").and_then(Value::as_str).ok_or(BAD_ARGS)?,
    ))
}

fn validate<'a>(rel: &'a str, text: &'a str) -> Result<Request<'a>, CreateError> {
    let mut parents = path_parts(rel).map_err(|_| CreateError::Path)?;
    let leaf = parents.pop().ok_or(CreateError::Path)?;
    if !safe_file_name(leaf)
        || protected_name(leaf)
        || parents
            .first()
            .is_some_and(|name| name.eq_ignore_ascii_case(EXTERNAL_ALIAS))
        || parents
            .iter()
            .any(|part| !safe_dir_name(part) || protected_name(part))
        || (parents.is_empty() && !in_names(WORKSPACE_ROOT_DOCS, leaf))
        || check_proposal_path(rel).is_err()
    {
        return Err(CreateError::Path);
    }
    if text.len() > MAX_CREATE_BYTES || approved_text(text.as_bytes()).is_err() {
        return Err(CreateError::Text);
    }
    Ok(Request {
        parents,
        leaf,
        text,
    })
}

trait HeldCreateRoot {
    type Pending<'a>: UnpublishedCreate
    where
        Self: 'a;
    fn stage_under<'a>(&'a self, parents: &[&str]) -> Result<Self::Pending<'a>, CreateError>;
}

trait UnpublishedCreate {
    fn write_and_verify(&mut self, bytes: &[u8]) -> Result<(), CreateError>;
    fn publish_without_replacement(self, leaf: &str) -> Result<(), CreateError>;
}

fn create_under(root: &impl HeldCreateRoot, request: Request<'_>) -> Result<usize, CreateError> {
    let mut staging = root.stage_under(&request.parents)?;
    staging.write_and_verify(request.text.as_bytes())?;
    staging.publish_without_replacement(request.leaf)?;
    Ok(request.text.len())
}

/// Create only inside the fixed owner Projects workspace. The request supplies
/// relative components, never the workspace root, an external grant, or a native path.
#[cfg(not(test))]
pub(crate) fn create_text(
    files: &ProjectFiles,
    rel: &str,
    text: &str,
) -> Result<Value, CreateError> {
    let local = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or(CreateError::Denied)?;
    create_for_workspace(files, &local, rel, text)
}

#[cfg(test)]
pub(crate) fn create_test_workspace(
    files: &ProjectFiles,
    app_root: &Path,
    rel: &str,
    text: &str,
) -> Result<Value, CreateError> {
    let local = app_root.parent().ok_or(CreateError::Denied)?;
    create_for_workspace(files, local, rel, text)
}

fn create_for_workspace(
    files: &ProjectFiles,
    local_app_data: &Path,
    rel: &str,
    text: &str,
) -> Result<Value, CreateError> {
    let request = validate(rel, text)?;
    // All handles from the volume root through the target directory stay pinned
    // with no delete sharing until publication or disposal of the staged file.
    let ancestors = pin_workspace(files, local_app_data)?;
    let shelf = ancestors.last().ok_or(CreateError::Denied)?;
    let bytes = create_under(&NativeRoot(shelf), request)?;
    Ok(json!({ "created": true, "bytes": bytes }))
}

fn directory_identity(dir: &File) -> Result<(u32, u32, u32), CreateError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: an owned directory handle and a properly sized out-parameter.
    if unsafe { GetFileInformationByHandle(dir.as_raw_handle(), &mut info) } == 0 {
        return Err(CreateError::Unavailable);
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

fn verify_local_ntfs(root: &File) -> Result<(), CreateError> {
    let mut filesystem = [0u16; 32];
    // SAFETY: the handle is live and each supplied pointer has its specified capacity.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            root.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            filesystem.as_mut_ptr(),
            filesystem.len() as u32,
        )
    };
    if ok == 0 || !filesystem.starts_with(&[78, 84, 70, 83, 0]) {
        return Err(CreateError::Denied);
    }
    Ok(())
}

fn pin_workspace(files: &ProjectFiles, local: &Path) -> Result<Vec<File>, CreateError> {
    if files.allow.is_some() {
        return Err(CreateError::Denied);
    }
    // This base comes from the launcher/process, not the remote client.
    let mut parts = local.components();
    let disk = match parts.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(disk) | Prefix::VerbatimDisk(disk) => disk,
            _ => return Err(CreateError::Denied),
        },
        _ => return Err(CreateError::Denied),
    };
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err(CreateError::Denied);
    }
    let drive = format!("{}:\\", char::from(disk));
    let drive_nul: Vec<u16> = drive.encode_utf16().chain(Some(0)).collect();
    // SAFETY: a validated, counted, NUL-terminated drive root.
    if unsafe { GetDriveTypeW(drive_nul.as_ptr()) } != DRIVE_FIXED {
        return Err(CreateError::Denied);
    }
    let volume = OpenOptions::new()
        .access_mode(DIR_ACCESS)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(drive)
        .map_err(|_| CreateError::Unavailable)?;
    check_dir(&volume, UNRESOLVABLE_ATTRS).map_err(|_| CreateError::Denied)?;
    verify_local_ntfs(&volume)?;
    let mut chain = vec![volume];
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(CreateError::Denied);
        };
        if chain.len() >= 64 {
            return Err(CreateError::Denied);
        }
        let name = name.to_str().ok_or(CreateError::Denied)?;
        pin_one(&mut chain, name, UNRESOLVABLE_ATTRS)?;
    }
    if chain.len() == 1 {
        return Err(CreateError::Denied);
    }
    for name in ["PCBridge4", "workspace", "Projects"] {
        pin_one(&mut chain, name, DISALLOWED_ATTRS)?;
    }
    // Compare both live handles. A caller cannot substitute ProjectFiles::new(),
    // an identically named scratch workspace, or the external read-only alias.
    let actual = chain.last().ok_or(CreateError::Denied)?;
    if directory_identity(actual)? != directory_identity(&files.root)? {
        return Err(CreateError::Denied);
    }
    Ok(chain)
}

fn pin_one(chain: &mut Vec<File>, name: &str, forbidden: u32) -> Result<(), CreateError> {
    let parent = chain.last().ok_or(CreateError::Denied)?;
    let dir = open_relative(parent, OsStr::new(name), DIR_ACCESS)
        .map_err(|_| CreateError::Unavailable)?;
    check_dir(&dir, forbidden).map_err(|_| CreateError::Denied)?;
    if !normalized_name_is(&dir, name) {
        return Err(CreateError::Denied);
    }
    chain.push(dir);
    Ok(())
}

fn fresh_suffix() -> Result<String, CreateError> {
    use std::fmt::Write;
    let mut data = [0u8; 16];
    // SAFETY: live, exact-size output buffer; null provider selects the system RNG.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            data.as_mut_ptr(),
            data.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(CreateError::Unavailable);
    }
    let mut suffix = String::with_capacity(data.len() * 2);
    for byte in data {
        write!(&mut suffix, "{byte:02x}").map_err(|_| CreateError::Unavailable)?;
    }
    Ok(suffix)
}

struct NativeRoot<'a>(&'a File);

struct NativePending<'a> {
    // Close the staging handle before releasing the pinned ancestry.
    staging: File,
    _dirs: Vec<File>,
    _shelf: &'a File,
    unpublished: bool,
    verified: bool,
}

impl HeldCreateRoot for NativeRoot<'_> {
    type Pending<'a>
        = NativePending<'a>
    where
        Self: 'a;

    fn stage_under<'a>(&'a self, parents: &[&str]) -> Result<Self::Pending<'a>, CreateError> {
        // The existing provider keeps each canonical, no-reparse component open
        // without delete sharing. In particular no missing parent is created.
        let dirs = open_directory(self.0, parents).map_err(|_| CreateError::Unavailable)?;
        let parent = dirs.last().unwrap_or(self.0);
        for _ in 0..CREATE_ATTEMPTS {
            let name = format!("{STAGING_PREFIX}{}.tmp", fresh_suffix()?);
            let open = NativeOpen {
                access: READ_ACCESS | FILE_WRITE_DATA | DELETE,
                share: 0,
                disposition: FILE_CREATE,
                options: NativeOpen::READ.options | FILE_NON_DIRECTORY_FILE,
                file_attrs: FILE_ATTRIBUTE_NORMAL,
            };
            // Native FILE_CREATE against this held parent cannot reuse an existing entry.
            let file = match open_relative_native(parent, OsStr::new(&name), open) {
                Ok(file) => file,
                Err(STATUS_NAME_COLLISION) => continue,
                Err(_) => return Err(CreateError::Unavailable),
            };
            let mut pending = NativePending {
                staging: file,
                _dirs: dirs,
                _shelf: self.0,
                unpublished: true,
                verified: false,
            };
            if !normalized_name_is(&pending.staging, &name) {
                return Err(pending.discard_after(CreateError::Unavailable));
            }
            if let Err(err) = pending.check_regular() {
                return Err(pending.discard_after(err));
            }
            return Ok(pending);
        }
        Err(CreateError::Unavailable)
    }
}

impl NativePending<'_> {
    fn check_regular(&self) -> Result<(), CreateError> {
        check_file(&self.staging).map_err(|_| CreateError::Unavailable)?;
        let attrs = self
            .staging
            .metadata()
            .map_err(|_| CreateError::Unavailable)?
            .file_attributes();
        if attrs & FILE_ATTRIBUTE_ENCRYPTED != 0 {
            return Err(CreateError::Denied);
        }
        Ok(())
    }

    fn discard(&mut self) -> bool {
        if !self.unpublished {
            return true;
        }
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: we only mark our newly created, exclusive staging handle for
        // removal. We never open an MCP-supplied path for deletion.
        let ok = unsafe {
            SetFileInformationByHandle(
                self.staging.as_raw_handle(),
                FileDispositionInfo,
                (&raw const info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } != 0;
        if ok {
            self.unpublished = false;
        }
        ok
    }

    fn discard_after(&mut self, error: CreateError) -> CreateError {
        if self.discard() {
            error
        } else {
            CreateError::CleanupUnverified
        }
    }
}

impl Drop for NativePending<'_> {
    fn drop(&mut self) {
        self.discard();
    }
}

impl UnpublishedCreate for NativePending<'_> {
    fn write_and_verify(&mut self, bytes: &[u8]) -> Result<(), CreateError> {
        self.verified = false;
        let written = (|| {
            if bytes.len() > MAX_CREATE_BYTES || approved_text(bytes).is_err() {
                return Err(CreateError::Text);
            }
            self.check_regular()?;
            durable_bytes(&mut self.staging, bytes).map_err(|_| CreateError::Unavailable)?;
            self.check_regular()?;
            Ok(())
        })();
        match written {
            Ok(()) => {
                self.verified = true;
                Ok(())
            }
            Err(error) => Err(self.discard_after(error)),
        }
    }

    fn publish_without_replacement(mut self, leaf: &str) -> Result<(), CreateError> {
        if !self.verified || !self.unpublished {
            return Err(self.discard_after(CreateError::Unavailable));
        }
        match rename_new_leaf(&self.staging, leaf) {
            Ok(()) => {
                // From this point the handle names the final file. Never delete it.
                self.unpublished = false;
                Ok(())
            }
            Err(error) => Err(self.discard_after(error)),
        }
    }
}

// WDK FILE_RENAME_INFORMATION: BOOL-like first union, relative root handle,
// byte count, and variable UTF-16 leaf. Fixed buffer is larger than our 100-byte
// ASCII component bound plus structure padding. Zero flags mean no replacement.
#[repr(C)]
struct NewLeaf {
    replace: u32,
    root_directory: HANDLE,
    file_name_length: u32,
    file_name: [u16; 128],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationFile(
        file: HANDLE,
        status: *mut super::IoStatusBlock,
        information: *const c_void,
        length: u32,
        class: u32,
    ) -> i32;
}

fn rename_new_leaf(staging: &File, leaf: &str) -> Result<(), CreateError> {
    // Never hand the native rename a path, stream, reparse traversal, or device name.
    if !safe_file_name(leaf) || protected_name(leaf) {
        return Err(CreateError::Path);
    }
    let mut info = NewLeaf {
        replace: 0,
        // The WDK specifies that a simple leaf with NULL RootDirectory renames
        // *within the open file's current parent*. No path or cwd is consulted.
        root_directory: ptr::null_mut(),
        file_name_length: 0,
        file_name: [0; 128],
    };
    for (out, word) in info.file_name.iter_mut().zip(leaf.encode_utf16()) {
        *out = word;
        info.file_name_length += 2;
    }
    let mut io = super::IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    // SAFETY: synchronous, exclusive, newly created handle; the C-layout
    // information buffer and writable IO_STATUS_BLOCK live through the call.
    match unsafe {
        NtSetInformationFile(
            staging.as_raw_handle(),
            &mut io,
            (&raw const info).cast(),
            size_of::<NewLeaf>() as u32,
            FILE_RENAME_INFORMATION_CLASS,
        )
    } {
        0 => Ok(()),
        STATUS_NAME_COLLISION => Err(CreateError::AlreadyExists),
        _ => Err(CreateError::Unavailable),
    }
}
#[cfg(test)]
mod tests {
    use super::super::Allowlist;
    use super::*;
    use std::{fs, os::windows::fs::symlink_dir};

    struct Scratch {
        directory: PathBuf,
        parent: PathBuf,
        app: PathBuf,
        shelf: PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            // Use an explicit scratch root with a fresh name; do not touch LocalAppData's bridge.
            let temp = std::env::temp_dir();
            let parent = fs::canonicalize(&temp).unwrap();
            let directory = temp.join(format!("bridge-create-fixture-{}", fresh_suffix().unwrap()));
            fs::create_dir(&directory).unwrap();
            let app = directory.join("PCBridge4");
            let shelf = app.join("workspace").join("Projects");
            fs::create_dir_all(shelf.join("src")).unwrap();
            Self {
                directory,
                parent,
                app,
                shelf,
            }
        }

        fn provider(&self) -> ProjectFiles {
            ProjectFiles::workspace(&self.app).unwrap()
        }

        fn create(&self, path: &str, body: &str) -> Result<Value, CreateError> {
            create_test_workspace(&self.provider(), &self.app, path, body)
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = fs::read_dir(self.shelf.join("src"))
                .unwrap()
                .map(|item| item.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let Ok(target) = fs::canonicalize(&self.directory) else {
                return;
            };
            if target.parent() == Some(&self.parent)
                && target.file_name().is_some_and(|n| {
                    n == self.directory.file_name().unwrap()
                        && n.to_string_lossy().starts_with("bridge-create-fixture-")
                })
                && target.symlink_metadata().is_ok_and(|metadata| {
                    metadata.is_dir() && metadata.file_attributes() & DISALLOWED_ATTRS == 0
                })
            {
                let _ = fs::remove_dir_all(target);
            }
        }
    }

    #[test]
    fn rpc_arguments_are_strict_and_provider_validates_paths() {
        assert_eq!(
            arguments(Some(&json!({"path":"src/new.txt","text":""}))),
            Ok(("src/new.txt", ""))
        );
        for obj in [
            json!(null),
            json!({"path":"src/new.txt"}),
            json!({"text":""}),
            json!({"path":3,"text":""}),
            json!({"path":"src/new.txt","text":null}),
            json!({"path":"src/new.txt","text":"","replace":false}),
            json!({"path":"src/new.txt","text":"","root":"a different root"}),
        ] {
            assert_eq!(arguments(Some(&obj)), Err(BAD_ARGS));
        }
        for rel in [
            "",
            ".",
            "../file.txt",
            "src/../file.txt",
            r"C:\temp\file.txt",
            r"\\server\share\file.txt",
            "src/file.txt:stream",
            "SRC~1/file.txt",
            "src/CON.txt",
            "src/.env",
            "src/config.txt",
            "src/AGENTS.local.md",
            "src/copilot-instructions.md",
            "src/rules/write.md",
            "src/credential.txt",
            "src/id_ed25519.txt",
            "src/installer.cmd",
            "src/autoRun.py",
            "pc bridge 4/src/file.txt",
            "Bridge-2/src/file.txt",
            "ApprovedProject/src/file.txt",
        ] {
            assert_eq!(validate(rel, "x").err(), Some(CreateError::Path), "{rel}");
        }
        for rel in [
            "README",
            "src/new.rs",
            "docs/file.md",
            "Project/source/new.txt",
        ] {
            assert!(validate(rel, "x").is_ok(), "{rel}");
        }
    }

    #[test]
    fn approved_content_limit_counts_utf8_bytes() {
        let exact = "\u{e9}".repeat(MAX_CREATE_BYTES / 2);
        assert!(validate("src/new.txt", &exact).is_ok());
        for body in [
            format!("{exact}a"),
            "a\0b".to_owned(),
            "x".repeat(MAX_CREATE_BYTES + 1),
            format!("api_key = {}", "x".repeat(16)),
        ] {
            assert_eq!(
                validate("src/new.txt", &body).err(),
                Some(CreateError::Text)
            );
        }
    }

    #[test]
    fn local_workspace_creates_exact_verified_regular_files() {
        let fixture = Scratch::new();
        let body = "caf\u{e9}\r\n";
        let created = fixture.create("src/new.txt", body).unwrap();
        assert_eq!(created, json!({"created":true,"bytes":body.len()}));
        assert_eq!(
            fs::read(fixture.shelf.join("src/new.txt")).unwrap(),
            body.as_bytes()
        );
        assert_eq!(
            fixture.provider().read("src/new.txt").unwrap()["text"],
            body
        );
        assert_eq!(
            fixture.create("src/empty.txt", ""),
            Ok(json!({"created":true,"bytes":0}))
        );
        assert_eq!(fixture.names(), ["empty.txt", "new.txt"]);
    }

    #[test]
    fn case_insensitive_collision_and_hardlink_do_not_overwrite() {
        let fixture = Scratch::new();
        fs::write(fixture.shelf.join("src/Original.txt"), b"do not overwrite").unwrap();
        assert_eq!(
            fixture.create("src/ORIGINAL.txt", "changed"),
            Err(CreateError::AlreadyExists)
        );
        assert_eq!(
            fs::read(fixture.shelf.join("src/Original.txt")).unwrap(),
            b"do not overwrite"
        );
        let outside = fixture.directory.join("not-in-project.txt");
        fs::write(&outside, b"outside fixture content").unwrap();
        fs::hard_link(&outside, fixture.shelf.join("src/Linked.txt")).unwrap();
        assert_eq!(
            fixture.create("src/linked.txt", "changed"),
            Err(CreateError::AlreadyExists)
        );
        assert_eq!(fs::read(&outside).unwrap(), b"outside fixture content");
        assert_eq!(fixture.names(), ["Linked.txt", "Original.txt"]);
    }

    #[test]
    fn racing_writer_after_staging_wins_without_leftover_or_mutation() {
        let fixture = Scratch::new();
        let provider = fixture.provider();
        let pins = pin_workspace(&provider, &fixture.directory).unwrap();
        let root = NativeRoot(pins.last().unwrap());
        let mut staging = root.stage_under(&["src"]).unwrap();
        let destination = fixture.shelf.join("src/race.txt");
        assert!(!destination.exists());
        staging.write_and_verify(b"bridge contents").unwrap();
        assert!(!destination.exists());
        fs::write(&destination, b"other writer").unwrap();
        assert_eq!(
            staging.publish_without_replacement("race.txt"),
            Err(CreateError::AlreadyExists)
        );
        assert_eq!(fs::read(&destination).unwrap(), b"other writer");
        assert_eq!(fixture.names(), ["race.txt"]);
    }

    #[test]
    fn dropping_unpublished_handle_and_failing_validation_leave_no_destination() {
        let fixture = Scratch::new();
        let provider = fixture.provider();
        let pins = pin_workspace(&provider, &fixture.directory).unwrap();
        let root = NativeRoot(pins.last().unwrap());
        let staging = root.stage_under(&["src"]).unwrap();
        assert_eq!(
            staging.publish_without_replacement("blocked.txt"),
            Err(CreateError::Unavailable)
        );
        let mut staging = root.stage_under(&["src"]).unwrap();
        assert_eq!(staging.write_and_verify(b"\0"), Err(CreateError::Text));
        drop(staging);
        let mut staging = root.stage_under(&["src"]).unwrap();
        staging.write_and_verify(b"never published").unwrap();
        drop(staging);
        assert!(fixture.names().is_empty());
    }

    #[test]
    fn missing_parent_and_external_workspace_handle_are_refused_without_creating_dirs() {
        let fixture = Scratch::new();
        let other = Scratch::new();
        assert_eq!(
            fixture.create("src/missing/new.txt", "x"),
            Err(CreateError::Unavailable)
        );
        assert!(!fixture.shelf.join("src/missing").exists());
        let same_shelf_readonly = ProjectFiles::new(
            &fixture.shelf,
            Allowlist {
                source_dirs: &["src"],
                root_docs: &[],
            },
        )
        .unwrap();
        assert_eq!(
            create_for_workspace(&same_shelf_readonly, &fixture.directory, "src/new.txt", "x"),
            Err(CreateError::Denied)
        );
        assert_eq!(
            create_for_workspace(&other.provider(), &fixture.directory, "src/new.txt", "x"),
            Err(CreateError::Denied)
        );
        assert!(fixture.names().is_empty());
        assert!(other.names().is_empty());
    }

    #[test]
    fn symlink_directory_is_not_followed_when_supported() {
        let fixture = Scratch::new();
        let outside = fixture.directory.join("out-of-project");
        fs::create_dir(&outside).unwrap();
        let symlink = fixture.shelf.join("src/alias");
        match symlink_dir(&outside, &symlink) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(1314) => {
                eprintln!("Reparse fixture skipped: Windows symlink creation privilege missing");
                return;
            }
            Err(error) => panic!("unexpected fixture setup failure: {error}"),
        }
        assert!(fixture.create("src/alias/new.txt", "x").is_err());
        assert!(!outside.join("new.txt").exists());
    }
}
