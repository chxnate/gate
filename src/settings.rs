//! Non-secret, per-user desktop preferences. Does not grant IPC or MCP capabilities.
use serde_json::Value;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    mem::{offset_of, size_of},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr,
    sync::Mutex,
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, GENERIC_WRITE},
    Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_RENAME_INFO, FILE_SHARE_READ, FILE_TYPE_DISK, FileDispositionInfo, FileRenameInfo,
        GetFileInformationByHandle, GetFileType, SetFileInformationByHandle,
    },
};

const NAME: &str = "preferences.json";
const MAX_BYTES: usize = 512;
const INVALID: &str = "PC Bridge 4 desktop settings are invalid";
const UNAVAILABLE: &str = "PC Bridge 4 desktop settings are unavailable";
const WRITE_FAILED: &str = "PC Bridge 4 could not save desktop settings";
static IO_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub read_only: bool,
    pub notifications: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self { read_only: true, notifications: false }
    }
}

fn encode(prefs: &Settings) -> Vec<u8> {
    // Fixed alphabetical key order, regardless of serde_json feature unification.
    format!(
        r#"{{"notifications":{},"read_only":{},"version":1}}"#,
        prefs.notifications, prefs.read_only
    ).into_bytes()
}

fn decode(data: &[u8]) -> Result<Settings, String> {
    if data.len() > MAX_BYTES { return Err(INVALID.into()); }
    let data = data.trim_ascii();
    let value: Value = serde_json::from_slice(data).map_err(|_| INVALID.to_string())?;
    let object = value.as_object().ok_or_else(|| INVALID.to_string())?;
    if object.len() != 3 || object.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(INVALID.into());
    }
    let prefs = Settings {
        read_only: value["read_only"].as_bool().ok_or_else(|| INVALID.to_string())?,
        notifications: value["notifications"].as_bool().ok_or_else(|| INVALID.to_string())?,
    };
    // Only accept app-generated JSON. This rejects duplicate object keys, which Value otherwise
    // silently collapses. No raw text or parsed values make it into an error message.
    if encode(&prefs) != data { return Err(INVALID.into()); }
    Ok(prefs)
}

struct Profile {
    dir: PathBuf,
    _directory_guards: Vec<File>,
}

impl Profile {
    fn open(app_root: &Path) -> Result<Self, String> {
        if app_root.file_name().is_none_or(|n| !n.eq_ignore_ascii_case("PCBridge4")) {
            return Err(UNAVAILABLE.into());
        }
        let dir = app_root.join("settings");
        let mut components = dir.components();
        let disk = match components.next() {
            Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)) => p,
            _ => return Err(UNAVAILABLE.into()),
        };
        if !matches!(components.next(), Some(Component::RootDir)) { return Err(UNAVAILABLE.into()); }
        let mut walk = PathBuf::from(disk.as_os_str());
        walk.push(r"\");
        let mut held = vec![open_real_dir(&walk)?];
        // Lock each ancestor against write/delete access before resolving or opening its child.
        // Share-read does not lock independently managed contents of those directories.
        for part in components {
            let Component::Normal(name) = part else { return Err(UNAVAILABLE.into()); };
            let text = name.to_string_lossy();
            if text.contains(':') || text.ends_with(['.', ' ']) { return Err(UNAVAILABLE.into()); }
            walk.push(name);
            held.push(open_real_dir(&walk)?);
        }
        Ok(Self { dir: walk, _directory_guards: held })
    }

    fn read(&self) -> Result<Option<Settings>, String> {
        let file = match OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(self.dir.join(NAME)) {
            Ok(f) => f,
            Err(err) if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => return Ok(None),
            Err(_) => return Err(UNAVAILABLE.into()),
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: file is live and info is writable. Detect link/device files before content reads.
        let ordinary = unsafe {
            GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK &&
            GetFileInformationByHandle(file.as_raw_handle(), &mut info) != 0
        };
        let meta = file.metadata().map_err(|_| UNAVAILABLE.to_string())?;
        if !ordinary || !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || info.nNumberOfLinks != 1 || meta.len() > MAX_BYTES as u64
        {
            return Err(INVALID.into());
        }
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes).map_err(|_| UNAVAILABLE.to_string())?;
        decode(&bytes).map(Some)
    }
}

fn open_real_dir(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)
        .map_err(|_| UNAVAILABLE.to_string())?;
    let meta = file.metadata().map_err(|_| UNAVAILABLE.to_string())?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(UNAVAILABLE.into());
    }
    Ok(file)
}

/// The fixed app root is supplied by native startup; no remotely supplied paths.
pub fn load(app_root: &Path) -> Result<Settings, String> {
    let _serial = IO_LOCK.lock().map_err(|_| UNAVAILABLE.to_string())?;
    Ok(Profile::open(app_root)?.read()?.unwrap_or_default())
}

/// Replace just the fixed preferences directory entry using a flushed create-new sibling.
/// No secrets are ever stored here; interruption before rename can leave an inert temp file.
pub fn save(app_root: &Path, prefs: &Settings) -> Result<(), String> {
    let _serial = IO_LOCK.lock().map_err(|_| WRITE_FAILED.to_string())?;
    let profile = Profile::open(app_root)?;
    // Do not clobber existing unrecognized data, junctions, symlinks, or hard links.
    let exists = profile.read()?.is_some();
    let mut nonce = [0u8; 16];
    // SAFETY: system-preferred Random Number Generator requires a null provider.
    if unsafe { BCryptGenRandom(ptr::null_mut(), nonce.as_mut_ptr(), nonce.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } != 0 {
        return Err(WRITE_FAILED.into());
    }
    let suffix: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let new_file = OpenOptions::new().access_mode(GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES)
        .write(true).create_new(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(profile.dir.join(format!(".preferences-{suffix}.tmp")))
        .map_err(|_| WRITE_FAILED.to_string())?;
    let mut temp = Pending { file: new_file, renamed: false };
    temp.file.write_all(&encode(prefs)).and_then(|()| temp.file.sync_all())
        .map_err(|_| WRITE_FAILED.to_string())?;
    // No path-based copy, target-following open, or raceable source-name lookup. The kernel renames
    // the open temp file to the fixed entry inside the held parent, not to a symlink's referent.
    rename_open_file(&temp.file, &profile.dir.join(NAME), exists)?;
    temp.renamed = true;
    Ok(())
}

fn rename_open_file(file: &File, target: &Path, replace: bool) -> Result<(), String> {
    let units: Vec<_> = target.as_os_str().encode_wide().collect();
    let name_len = units.len() * size_of::<u16>();
    let start = offset_of!(FILE_RENAME_INFO, FileName);
    let total = (start + name_len + size_of::<u16>()).max(size_of::<FILE_RENAME_INFO>());
    let mut storage = vec![0u64; total.div_ceil(size_of::<u64>())];
    // SAFETY: storage is initialized, aligned, valid for the whole byte view, and not aliased.
    let bytes = unsafe { std::slice::from_raw_parts_mut(storage.as_mut_ptr().cast::<u8>(), total) };
    bytes[offset_of!(FILE_RENAME_INFO, Anonymous)] = u8::from(replace);
    let len_offset = offset_of!(FILE_RENAME_INFO, FileNameLength);
    bytes[len_offset..len_offset + size_of::<u32>()].copy_from_slice(&(name_len as u32).to_le_bytes());
    for (out, unit) in bytes[start..start + name_len].as_chunks_mut::<2>().0.iter_mut().zip(units) {
        *out = unit.to_le_bytes();
    }
    // RootDirectory stays null because FileName is absolute. A trailing NUL is present but
    // excluded from FileNameLength. The file handle has delete access for the native rename.
    if unsafe { SetFileInformationByHandle(file.as_raw_handle(), FileRenameInfo, storage.as_ptr().cast(), total as u32) } == 0 {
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
        if self.renamed { return; }
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: Delete the exclusively held temp file by handle, never an arbitrary path.
        unsafe {
            SetFileInformationByHandle(self.file.as_raw_handle(), FileDispositionInfo,
                (&raw const disposition).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_all_preference_combinations_round_trip() {
        assert!(Settings::default().read_only);
        assert!(!Settings::default().notifications);
        for read_only in [false, true] {
            for notifications in [false, true] {
                let prefs = Settings { read_only, notifications };
                assert_eq!(decode(&encode(&prefs)).unwrap(), prefs);
            }
        }
    }

    #[test]
    fn rejects_oversize_malformed_unknown_and_duplicate_json() {
        for invalid in [
            b"{}".as_slice(),
            b"[]",
            br#"{"notifications":false,"read_only":true,"version":1,"port":8932}"#,
            br#"{"notifications":false,"read_only":true,"read_only":false,"version":1}"#,
            br#"{"notifications":"yes","read_only":true,"version":1}"#,
            br#"{"notifications":false,"read_only":true,"version":0}"#,
            br#"{"notifications":false,"read_only":true,"unknown":1}"#,
            br#"{"notifications":false,"read_only":true,"version":1}{}"#,
            &[b' '; MAX_BYTES + 1],
        ] {
            assert!(decode(invalid).is_err());
        }
    }

    #[test]
    fn rejects_untrusted_root_before_mutation() {
        for rejected in [r"c:\OtherApp", r"\\example.invalid\share\PCBridge4", r"PCBridge4", r"C:PCBridge4"] {
            let root = Path::new(rejected);
            assert!(load(root).is_err());
            assert!(save(root, &Settings::default()).is_err());
        }
    }
}
