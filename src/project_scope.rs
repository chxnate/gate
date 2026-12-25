//! Local-only persistence of one explicitly approved external project root.
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    mem::{offset_of, size_of},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr,
    sync::Mutex,
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_WRITE},
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_RENAME_INFO, FILE_SHARE_READ, FILE_TYPE_DISK, FileDispositionInfo, FileRenameInfo,
        GetDriveTypeW, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
        SetFileInformationByHandle,
    },
};

// Never read the retired picker record, even if it remains on disk.
const NAME: &str = "external-project-grant.json";
const DRIVE_FIXED: u32 = 3;
const MAX_BYTES: usize = 8192;
const MAX_PATH_UNITS: usize = 1024;
const INVALID: &str = "PC Bridge 4 project selection is invalid or no longer available.";
const UNAVAILABLE: &str = "PC Bridge 4 project selection is unavailable.";
const WRITE_FAILED: &str = "PC Bridge 4 could not save the project selection. If a project request is in progress, try again.";
static WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(PartialEq, Eq)]
struct Record {
    folder: PathBuf,
    identity: String,
}

fn encode(record: Option<&Record>) -> Result<Vec<u8>, String> {
    let folder = match record {
        Some(record) => Some(record.folder.to_str().ok_or(INVALID)?),
        None => None,
    };
    let data = json!({
        "folder": folder,
        "identity": record.map(|r| r.identity.as_str()),
        "version": 1,
    });
    let data = serde_json::to_vec(&data).map_err(|_| INVALID.to_string())?;
    if data.len() > MAX_BYTES {
        return Err(INVALID.into());
    }
    Ok(data)
}

fn decode(data: &[u8]) -> Result<Option<Record>, String> {
    if data.len() > MAX_BYTES {
        return Err(INVALID.into());
    }
    let data = data.trim_ascii();
    if data.is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_slice(data).map_err(|_| INVALID.to_string())?;
    if value.as_object().is_none_or(|obj| obj.len() != 3) || value["version"].as_u64() != Some(1) {
        return Err(INVALID.into());
    }
    let record = match (value.get("folder"), value.get("identity")) {
        (Some(Value::Null), Some(Value::Null)) => None,
        (Some(Value::String(folder)), Some(Value::String(identity))) => {
            let folder = PathBuf::from(folder);
            let (_, names) = components(&folder).ok_or(INVALID)?;
            if names.is_empty()
                || identity.len() != 25
                || !identity.bytes().enumerate().all(|(i, b)| {
                    if i == 8 {
                        b == b':'
                    } else {
                        b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                    }
                })
            {
                return Err(INVALID.into());
            }
            Some(Record {
                folder,
                identity: identity.clone(),
            })
        }
        _ => return Err(INVALID.into()),
    };
    // Restrict to the exact app-authored schema and reject ambiguous duplicates.
    if encode(record.as_ref())? != data {
        return Err(INVALID.into());
    }
    Ok(record)
}

fn valid_name(name: &str) -> bool {
    if name.is_empty()
        || name.ends_with(['.', ' '])
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        })
    {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| {
            matches!(
                n,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

/// Accept only ordinary drive-absolute spellings; no aliases via separator or dot syntax.
fn components(path: &Path) -> Option<(PathBuf, Vec<&str>)> {
    if path.as_os_str().encode_wide().count() > MAX_PATH_UNITS {
        return None;
    }
    let mut it = path.components();
    let prefix = match it.next()? {
        Component::Prefix(p) if matches!(p.kind(), Prefix::Disk(_)) => p,
        _ => return None,
    };
    if !matches!(it.next(), Some(Component::RootDir)) {
        return None;
    }
    let mut drive = PathBuf::from(prefix.as_os_str());
    drive.push(r"\");
    let mut exact = drive.clone();
    let mut names = Vec::new();
    for part in it {
        let Component::Normal(name) = part else {
            return None;
        };
        let name = name.to_str()?;
        if !valid_name(name) {
            return None;
        }
        exact.push(name);
        names.push(name);
    }
    if exact.as_os_str() != path.as_os_str() {
        return None;
    }
    Some((drive, names))
}

fn common(name: &str) -> bool {
    matches!(
        name,
        "desktop"
            | "documents"
            | "downloads"
            | "pictures"
            | "videos"
            | "music"
            | "favorites"
            | "contacts"
            | "saved games"
            | "links"
            | "projects"
            | "repositories"
            | "repos"
            | "work"
    )
}

fn protected_component(component: &str) -> bool {
    // Compare long path names as well as user-supplied spelling. Folding
    // separators catches PCBridge2.0, PC Bridge 4, and backup-name variants.
    let folded: String = component
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    matches!(
        component,
        ".ssh"
            | ".aws"
            | ".azure"
            | ".gnupg"
            | ".kube"
            | ".git"
            | ".cloudflared"
            | ".codex"
            | ".openai"
            | ".config"
            | ".vscode"
            | ".credentials"
            | ".secrets"
            | ".password-store"
    ) || folded.contains("pcbridge")
        || folded
            .strip_prefix("bridge")
            .and_then(|s| s.bytes().next())
            .is_some_and(|b| b.is_ascii_digit())
        || matches!(
            folded.as_str(),
            "appdata"
                | "settings"
                | "setting"
                | "configuration"
                | "config"
                | "windowscredentials"
                | "credentialmanager"
                | "webcredentials"
                | "credentials"
                | "credential"
                | "secret"
                | "secrets"
                | "vault"
                | "passwords"
                | "cloudflared"
                | "tokens"
        )
}

fn permitted(path: &Path) -> bool {
    let Some((_, names)) = components(path) else {
        return false;
    };
    let parts: Vec<_> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
    let Some(first) = parts.first() else {
        return false;
    };
    if matches!(
        first.as_str(),
        "windows"
            | "windows.old"
            | "windowsapps"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "system volume information"
            | "$recycle.bin"
            | "recovery"
            | "documents and settings"
            | "perflogs"
    ) || parts.iter().any(|p| protected_component(p))
    {
        return false;
    }
    if parts.len() == 1 && (common(first) || first.starts_with("onedrive")) {
        return false;
    }
    if first == "users" {
        let Some(last) = parts.last() else {
            return false;
        };
        if parts.len() <= 2
            || (parts.len() == 3 && (common(last) || last.starts_with("onedrive")))
            || (parts.len() == 4 && parts[2].starts_with("onedrive") && common(last))
        {
            return false;
        }
    }
    // Handle redirected home, OneDrive and known broad folders, even off C:\Users.
    let key = path.to_string_lossy().to_lowercase();
    for var in [
        "USERPROFILE",
        "ONEDRIVE",
        "ONEDRIVECONSUMER",
        "ONEDRIVECOMMERCIAL",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
        "WINDIR",
        "SYSTEMROOT",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "PUBLIC",
    ] {
        if let Some(base) = std::env::var_os(var) {
            let base = base.to_string_lossy().replace('/', "\\").to_lowercase();
            let base = base.trim_end_matches('\\');
            if !base.is_empty()
                && (key == base
                    || (matches!(
                        var,
                        "LOCALAPPDATA"
                            | "APPDATA"
                            | "WINDIR"
                            | "SYSTEMROOT"
                            | "PROGRAMDATA"
                            | "PROGRAMFILES"
                            | "PROGRAMFILES(X86)"
                            | "PROGRAMW6432"
                            | "TEMP"
                            | "TMP"
                            | "PUBLIC"
                    ) && key
                        .strip_prefix(base)
                        .is_some_and(|suffix| suffix.starts_with('\\'))))
            {
                return false;
            }
            if !base.is_empty()
                && matches!(
                    var,
                    "USERPROFILE" | "ONEDRIVE" | "ONEDRIVECONSUMER" | "ONEDRIVECOMMERCIAL"
                )
                && key
                    .strip_prefix(base)
                    .and_then(|s| s.strip_prefix('\\'))
                    .is_some_and(common)
            {
                return false;
            }
        }
    }
    true
}

fn missing(err: &std::io::Error) -> bool {
    let code = err.raw_os_error();
    code == Some(ERROR_FILE_NOT_FOUND as i32) || code == Some(ERROR_PATH_NOT_FOUND as i32)
}

fn dir_open(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn info(file: &File) -> Option<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns the live handle and info points to writable storage.
    (unsafe {
        GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK
            && GetFileInformationByHandle(file.as_raw_handle(), &mut info) != 0
    })
    .then_some(info)
}

fn dir_chain(path: &Path, missing_ok: bool) -> Result<Option<Vec<File>>, String> {
    let (mut current, names) = components(path).ok_or(INVALID)?;
    let drive: Vec<_> = current.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: the fixed-drive root is a NUL-terminated UTF-16 path.
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != DRIVE_FIXED {
        return Err(INVALID.into());
    }
    let mut pinned = Vec::new();
    for name in std::iter::once(None).chain(names.into_iter().map(Some)) {
        if let Some(name) = name {
            current.push(name);
        }
        let file = match dir_open(&current) {
            Ok(file) => file,
            Err(err) if missing_ok && missing(&err) => return Ok(None),
            Err(_) => return Err(UNAVAILABLE.into()),
        };
        let meta = file.metadata().map_err(|_| UNAVAILABLE.to_string())?;
        if info(&file).is_none()
            || !meta.is_dir()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(INVALID.into());
        }
        pinned.push(file);
    }
    Ok(Some(pinned))
}

fn stable_name(file: &File) -> Result<PathBuf, String> {
    let mut output = [0u16; MAX_PATH_UNITS + 8];
    // SAFETY: live handle and writable UTF-16 buffer; flags 0 request normalized DOS names.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            output.as_mut_ptr(),
            output.len() as u32,
            0,
        )
    } as usize;
    if len == 0 || len >= output.len() {
        return Err(INVALID.into());
    }
    let name = std::ffi::OsString::from_wide(&output[..len]);
    let path = PathBuf::from(
        name.to_str()
            .and_then(|name| name.strip_prefix(r"\\?\"))
            .ok_or(INVALID)?,
    );
    components(&path).ok_or(INVALID)?;
    Ok(path)
}

fn inspect_folder(folder: &Path, policy: fn(&Path) -> bool) -> Result<(Record, Vec<File>), String> {
    if !policy(folder) {
        return Err(INVALID.into());
    }
    let guards = dir_chain(folder, false)?.ok_or(INVALID)?;
    let tail = guards.last().ok_or(INVALID)?;
    let folder = stable_name(tail)?;
    if !policy(&folder) {
        return Err(INVALID.into());
    }
    let info = info(tail).ok_or(INVALID)?;
    if info.nFileIndexHigh == 0 && info.nFileIndexLow == 0 {
        return Err(INVALID.into());
    }
    let identity = format!(
        "{:08x}:{:08x}{:08x}",
        info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow,
    );
    Ok((Record { folder, identity }, guards))
}

// The staging collection is a separate policy. Normal project grants still reject
// every reparse point. Only the two named OneDrive ancestors can be cloud entries.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FolderId(u32, u32, u32, u32);

fn cloud_tag(tag: u32) -> bool {
    (tag & 0xffff_0fff) == 0x9000_001a
}

pub(crate) fn collection_pin(path: &Path, allow_cloud: bool) -> Result<(File, FolderId), String> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_TAG_INFO, FileAttributeTagInfo, GetFileInformationByHandleEx,
    };
    let file = dir_open(path).map_err(|_| UNAVAILABLE.to_owned())?;
    let data = info(&file).ok_or(INVALID)?;
    let meta = file.metadata().map_err(|_| UNAVAILABLE.to_owned())?;
    if !meta.is_dir() || (data.nFileIndexHigh == 0 && data.nFileIndexLow == 0) {
        return Err(INVALID.into());
    }
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: live directory handle and a writable buffer of exactly the requested type.
    let ok = unsafe {
        GetFileInformationByHandleEx(file.as_raw_handle(), FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)
    };
    if ok == 0 || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && !(allow_cloud && cloud_tag(tag.ReparseTag)))
        || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 && tag.ReparseTag != 0)
        || !stable_name(&file)?.as_os_str().eq_ignore_ascii_case(path.as_os_str())
    {
        return Err(INVALID.into());
    }
    Ok((file, FolderId(data.dwVolumeSerialNumber, data.nFileIndexHigh, data.nFileIndexLow, tag.ReparseTag)))
}

pub(crate) struct CollectionBase {
    pub(crate) path: PathBuf,
    chain: Vec<(PathBuf, bool, FolderId, File)>,
}

impl CollectionBase {
    pub(crate) fn local() -> Result<Self, String> {
        let profile = PathBuf::from(std::env::var_os("USERPROFILE").ok_or(INVALID)?);
        let one = profile.join("OneDrive");
        let docs = one.join("Documents");
        let path = std::env::var_os("PCBRIDGE_PROJECTS_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| profile.join("Documents").join("Projects"));
        let (drive, _) = components(&path).ok_or(INVALID)?;
        let wide: Vec<u16> = drive.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: NUL-terminated absolute drive root.
        if unsafe { GetDriveTypeW(wide.as_ptr()) } != DRIVE_FIXED || !permitted(&path) {
            return Err(INVALID.into());
        }
        let mut chain = Vec::new();
        let mut dirs: Vec<_> = path.ancestors().take_while(|p| *p != drive.as_path()).collect();
        dirs.reverse();
        for dir in dirs {
            let cloud = dir == one || dir == docs;
            let (pin, id) = collection_pin(dir, cloud)?;
            chain.push((dir.to_owned(), cloud, id, pin));
        }
        Ok(Self { path, chain })
    }
    pub(crate) fn verify(&self) -> Result<(), String> {
        for (path, cloud, id, _) in &self.chain {
            if collection_pin(path, *cloud)?.1 != *id {
                return Err(INVALID.into());
            }
        }
        Ok(())
    }
}

pub(crate) fn single_file(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_WRITE, FILE_SHARE_DELETE};
    OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).ok()
        .and_then(|file| info(&file)).is_some_and(|i| i.nNumberOfLinks == 1 && i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

pub(crate) fn protected_project_name(name: &str) -> bool {
    protected_component(&name.to_ascii_lowercase())
}

struct Profile {
    dir: PathBuf,
    _directories: Vec<File>,
}

impl Profile {
    fn open(app_root: &Path) -> Result<Option<Self>, String> {
        if app_root
            .file_name()
            .is_none_or(|n| !n.eq_ignore_ascii_case("PCBridge4"))
        {
            return Err(UNAVAILABLE.into());
        }
        let dir = app_root.join("settings");
        Ok(dir_chain(&dir, true)?.map(|_directories| Self { dir, _directories }))
    }

    fn grant(&self) -> Result<Option<(File, Option<Record>)>, String> {
        let file = match OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.dir.join(NAME))
        {
            Ok(file) => file,
            Err(err) if missing(&err) => return Ok(None),
            Err(_) => return Err(UNAVAILABLE.into()),
        };
        let meta = file.metadata().map_err(|_| UNAVAILABLE.to_string())?;
        if !meta.is_file()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || meta.len() > MAX_BYTES as u64
            || info(&file).is_none_or(|info| info.nNumberOfLinks != 1)
        {
            return Err(INVALID.into());
        }
        let mut bytes = Vec::new();
        (&file)
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| UNAVAILABLE.to_string())?;
        Ok(Some((file, decode(&bytes)?)))
    }
}

/// Keeps a read-only grant file and the granted directory chain open; their path
/// entries cannot be replaced during a project operation.
pub struct GrantLease {
    folder: Option<PathBuf>,
    _file: Option<File>,
    _profile: Option<Profile>,
    _project_directories: Vec<File>,
}

impl GrantLease {
    pub fn folder(&self) -> Option<&Path> {
        self.folder.as_deref()
    }
}

fn fixed_profile(app_root: &Path) -> Result<(), String> {
    let expected = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|base| base.is_absolute())
        .map(|base| base.join("PCBridge4"))
        .ok_or(UNAVAILABLE)?;
    if app_root != expected.as_path() {
        return Err(UNAVAILABLE.into());
    }
    Ok(())
}

/// Borrow the one active external root for the duration of an operation.
/// Absence grants no external access; a malformed record never falls back.
pub fn hold(app_root: &Path) -> Result<GrantLease, String> {
    fixed_profile(app_root)?;
    hold_with_policy(app_root, permitted)
}

fn hold_with_policy(app_root: &Path, policy: fn(&Path) -> bool) -> Result<GrantLease, String> {
    let mut lease = GrantLease {
        folder: None,
        _file: None,
        _profile: Profile::open(app_root)?,
        _project_directories: Vec::new(),
    };
    let Some(profile) = &lease._profile else {
        return Ok(lease);
    };
    if let Some((file, grant)) = profile.grant()? {
        if let Some(record) = grant {
            let (now, guards) = inspect_folder(&record.folder, policy)?;
            if now != record {
                return Err(INVALID.into());
            }
            lease.folder = Some(now.folder);
            lease._project_directories = guards;
        }
        lease._file = Some(file);
    }
    Ok(lease)
}

#[cfg(test)]
pub fn load(app_root: &Path) -> Result<Option<PathBuf>, String> {
    Ok(hold(app_root)?.folder)
}

pub fn validate_folder(folder: &Path) -> Result<(), String> {
    inspect_folder(folder, permitted).map(|_| ())
}

/// Keep the local directory chain open while the edit process is running.
/// The v2 exception is confined to its exact workspace, never the installation.
pub(crate) fn pin_projects(folder: &Path) -> Result<(PathBuf, Vec<File>), String> {
    fn allowed(path: &Path) -> bool {
        if permitted(path) {
            return true;
        }
        components(path).is_some()
            && path.file_name().is_some_and(|s| s.eq_ignore_ascii_case("workspace"))
            && path.parent().is_some_and(|base| {
                base.file_name().is_some_and(|s| s.eq_ignore_ascii_case("PCBridge2.0"))
                    && base.join("server").join("pcbridge_runtime.py").is_file()
                    && base.join("TOKEN.txt").is_file()
            })
    }
    let (record, guards) = inspect_folder(folder, allowed)?;
    Ok((record.folder, guards))
}


/// Only trusted local code may invoke this after an explicit owner decision.
pub fn save(app_root: &Path, folder: Option<&Path>) -> Result<(), String> {
    fixed_profile(app_root)?;
    save_with_policy(app_root, folder, permitted)
}

fn save_with_policy(
    app_root: &Path,
    folder: Option<&Path>,
    policy: fn(&Path) -> bool,
) -> Result<(), String> {
    let _serial = WRITE_LOCK.lock().map_err(|_| WRITE_FAILED.to_string())?;
    let Some(profile) = Profile::open(app_root)? else {
        return if folder.is_none() {
            Ok(())
        } else {
            Err(UNAVAILABLE.into())
        };
    };
    let exists = profile.grant()?.is_some();
    let selection = folder
        .map(|folder| inspect_folder(folder, policy))
        .transpose()?;
    let record = selection.as_ref().map(|(record, _)| record);
    if !exists && record.is_none() {
        return Ok(());
    }
    let data = encode(record)?;
    let suffix = random_suffix()?;
    let file = OpenOptions::new()
        .access_mode(GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(
            profile
                .dir
                .join(format!(".external-project-grant-{suffix}.tmp")),
        )
        .map_err(|_| WRITE_FAILED.to_string())?;
    let mut pending = Pending {
        file,
        renamed: false,
    };
    pending
        .file
        .write_all(&data)
        .and_then(|()| pending.file.sync_all())
        .map_err(|_| WRITE_FAILED.to_string())?;
    rename_open_file(&pending.file, &profile.dir.join(NAME), exists)?;
    pending.renamed = true;
    Ok(())
}

fn random_suffix() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    // SAFETY: system preferred RNG takes a null provider; the entire buffer is writable.
    if unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(WRITE_FAILED.into());
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn rename_open_file(file: &File, target: &Path, replace: bool) -> Result<(), String> {
    let units: Vec<_> = target.as_os_str().encode_wide().collect();
    let name_len = units.len() * size_of::<u16>();
    let start = offset_of!(FILE_RENAME_INFO, FileName);
    let total = (start + name_len + size_of::<u16>()).max(size_of::<FILE_RENAME_INFO>());
    let mut storage = vec![0u64; total.div_ceil(size_of::<u64>())];
    // SAFETY: initialized, aligned storage valid for the whole byte view and not aliased.
    let bytes = unsafe { std::slice::from_raw_parts_mut(storage.as_mut_ptr().cast::<u8>(), total) };
    bytes[offset_of!(FILE_RENAME_INFO, Anonymous)] = u8::from(replace);
    let length = offset_of!(FILE_RENAME_INFO, FileNameLength);
    bytes[length..length + size_of::<u32>()].copy_from_slice(&(name_len as u32).to_le_bytes());
    for (out, unit) in bytes[start..start + name_len]
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(units)
    {
        *out = unit.to_le_bytes();
    }
    // RootDirectory is null (target is absolute), and file has DELETE access for rename.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            storage.as_ptr().cast(),
            total as u32,
        )
    } == 0
    {
        return Err(WRITE_FAILED.into());
    }
    Ok(())
}

struct Pending {
    file: File,
    renamed: bool,
}
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.renamed {
            let info = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: only the exclusively held, newly created temp file is removed by handle.
            unsafe {
                SetFileInformationByHandle(
                    self.file.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const info).cast(),
                    size_of::<FILE_DISPOSITION_INFO>() as u32,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let base = std::env::temp_dir()
                .join(format!("pcbridge4-grant-test-{}", random_suffix().unwrap()));
            fs::create_dir(&base).unwrap();
            Self(base)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only clean the exact entries created inside this unique fixture.
            let app = self.0.join("PCBridge4");
            let settings = app.join("settings");
            let _ = fs::remove_file(settings.join(NAME));
            let _ = fs::remove_file(settings.join("project-scope.json"));
            let _ = fs::remove_dir(settings);
            let _ = fs::remove_dir(app);
            let _ = fs::remove_dir(self.0.join("project"));
            let _ = fs::remove_dir(self.0.join("different-location"));
            let _ = fs::remove_dir(&self.0);
        }
    }
    fn synthetic(folder: &Path) -> bool {
        components(folder).is_some_and(|(_, parts)| !parts.is_empty())
    }

    #[test]
    fn rejects_broad_alias_and_sensitive_folders_before_open() {
        for input in [
            r"C:\",
            r"C:\Users",
            r"C:\Users\Example",
            r"C:\Users\Example\Downloads",
            r"D:\Windows\System32",
            r"C:\Users\Example\OneDrive\Documents",
            r"C:\Users\Example\AppData\Local\PCBridge4",
            r"C:\Users\Example\.ssh\records",
            r"C:\Users\Example\.cloudflared\records",
            r"C:\Users\Example\.codex\work",
            r"C:\Users\Example\Documents\PCBridge2.0-3c-3h\workspace",
            r"D:\Lab\PC Bridge 3 - Checkpoint\project",
            r"C:\Users\Example\Downloads\Bridge4\project",
            r"D:\Work\Project\Settings\scripts",
            r"D:\Work\Project\Credentials\scripts",
            r"D:\ProgramData\Shared",
            r"D:\Projects",
            r"C:\Work\.\Project",
            r"C:\Work\Project\..",
            r"C:\Work\COM1.txt",
            r"C:\Work\Project.",
            r"C:\Work\Proj:stream",
            r"C:relative",
            r"Project",
            r"\\host.invalid\share\Project",
            r"\\?\C:\Work\Project",
            r"C:\Work\\Project",
        ] {
            assert!(!permitted(Path::new(input)), "synthetic input");
        }
        assert!(permitted(Path::new(r"Z:\Work\Project")));
        assert!(permitted(Path::new(r"Z:\Users\Example\Documents\Project")));
    }

    #[test]
    fn missing_and_empty_grants_are_unconfigured_and_schema_is_checked() {
        let fixture = Fixture::new();
        let app = fixture.0.join("PCBridge4");
        // Public APIs reject all non-native profiles before reading or writing.
        assert!(load(&app).is_err());
        assert!(save(&app, None).is_err());
        let absent = || {
            hold_with_policy(&app, synthetic)
                .unwrap()
                .folder()
                .is_none()
        };
        assert!(absent());
        fs::create_dir_all(app.join("settings")).unwrap();
        assert!(absent());
        // Even malformed obsolete picker data must never be opened or migrated.
        fs::write(app.join("settings").join("project-scope.json"), b"retired").unwrap();
        assert!(absent());
        fs::write(app.join("settings").join(NAME), b"  \r\n").unwrap();
        assert!(absent());
        for bad in [
            b"{}".as_slice(),
            br#"{"folder":null,"identity":null,"version":1,"other":1}"#,
            br#"{"folder":null,"identity":null,"version":1,"version":1}"#,
            br#"{"folder":null,"identity":"arbitrary","version":1}"#,
            br#"{"folder":null,"identity":null,"version":0}"#,
            &[b' '; MAX_BYTES + 1],
        ] {
            assert!(decode(bad).is_err());
        }
        assert!(decode(&encode(None).unwrap()).unwrap().is_none());
    }

    #[test]
    fn held_project_prevents_live_revoke_then_atomic_clear_and_identity_check() {
        let fixture = Fixture::new();
        let app = fixture.0.join("PCBridge4");
        let project = fixture.0.join("project");
        fs::create_dir_all(app.join("settings")).unwrap();
        fs::create_dir(&project).unwrap();
        assert!(
            hold_with_policy(&app, synthetic)
                .unwrap()
                .folder()
                .is_none()
        );

        save_with_policy(&app, Some(&project), synthetic).unwrap();
        let live = hold_with_policy(&app, synthetic).unwrap();
        assert!(live.folder().is_some_and(|path| path.ends_with("project")));
        assert!(save_with_policy(&app, None, synthetic).is_err());
        drop(live);
        save_with_policy(&app, None, synthetic).unwrap();
        assert!(
            hold_with_policy(&app, synthetic)
                .unwrap()
                .folder()
                .is_none()
        );

        save_with_policy(&app, Some(&project), synthetic).unwrap();
        fs::rename(&project, fixture.0.join("different-location")).unwrap();
        fs::create_dir(&project).unwrap();
        assert!(hold_with_policy(&app, synthetic).is_err());
        save_with_policy(&app, None, synthetic).unwrap();
        assert!(
            hold_with_policy(&app, synthetic)
                .unwrap()
                .folder()
                .is_none()
        );
    }
}

#[cfg(test)]
mod collection_tag_tests {
    #[test]
    fn collection_cloud_tags_exclude_links_and_unknown_tags() {
        for tag in [0x9000_601a, 0x9000_701a] { assert!(super::cloud_tag(tag)); }
        for tag in [0, 0xa000_0003, 0xa000_000c, 0x9000_001b, 0x8000_001a] {
            assert!(!super::cloud_tag(tag));
        }
    }
}
