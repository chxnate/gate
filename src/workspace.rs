//! Fixed local workspace, names and types only. No subpaths, recursion or content reads.
use serde_json::{json, Value};
use std::{
    fs::{File, OpenOptions},
    mem::{offset_of, size_of_val},
    os::windows::{fs::{MetadataExt, OpenOptionsExt}, io::AsRawHandle},
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_NO_MORE_FILES},
    Storage::FileSystem::{
        GetFileInformationByHandleEx, FileFullDirectoryInfo, FileFullDirectoryRestartInfo,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FULL_DIR_INFO,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    },
};
const MAX_ENTRIES: usize = 128;
const MAX_SCANNED: usize = 512;
const UNAVAILABLE: &str = "Workspace inventory unavailable";
const INVALID_ROOT: &str = "Workspace must be a real local directory";
const ROOT_ONLY: &str = "Only the workspace root may be listed";

fn valid_rel(rel: &str) -> bool { rel.is_empty() || rel == "." }

fn visible(name: &str, attrs: u32) -> bool {
    !name.is_empty() && !name.starts_with('.') &&
    (attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) == 0) &&
    !name.chars().any(|c| c.is_control() || matches!(c, '\\' | '/' | ':' | '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

// Keep each ancestor open while resolving its child. Never follow a reparse point.
// The final handle, not the potentially mutable path, is the object we enumerate.
fn open_directory_chain(root: &Path) -> Result<Vec<File>, String> {
    let mut parts = root.components();
    let disk = match parts.next() {
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)) => p,
        _ => return Err(INVALID_ROOT.into()),
    };
    if !matches!(parts.next(), Some(Component::RootDir)) { return Err(INVALID_ROOT.into()); }
    let mut next = PathBuf::from(disk.as_os_str());
    next.push(r"\");
    let mut directories = vec![next.clone()];
    for p in parts {
        let Component::Normal(name) = p else { return Err(INVALID_ROOT.into()); };
        if name.to_string_lossy().contains(':') { return Err(INVALID_ROOT.into()); }
        next.push(name);
        directories.push(next.clone());
    }
    if directories.len() < 2 { return Err(INVALID_ROOT.into()); }
    let mut held = Vec::with_capacity(directories.len());
    for (i, path) in directories.iter().enumerate() {
        let access = FILE_READ_ATTRIBUTES | if i + 1 == directories.len() { FILE_LIST_DIRECTORY } else { 0 };
        let f = OpenOptions::new().access_mode(access)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path).map_err(|_| INVALID_ROOT.to_string())?;
        let metadata = f.metadata().map_err(|_| INVALID_ROOT.to_string())?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(INVALID_ROOT.into());
        }
        held.push(f);
    }
    Ok(held)
}

#[derive(Default)]
struct Inventory {
    entries: Vec<(String, &'static str)>,
    scanned: usize,
    truncated: bool,
}

fn u32_at(data: &[u8], off: usize) -> Result<u32, String> {
    data.get(off..off + 4).and_then(|s| s.try_into().ok()).map(u32::from_le_bytes)
        .ok_or_else(|| UNAVAILABLE.to_string())
}

fn read_page(mut page: &[u8], inventory: &mut Inventory) -> Result<(), String> {
    const NEXT: usize = offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset);
    const ATTR: usize = offset_of!(FILE_FULL_DIR_INFO, FileAttributes);
    const LEN: usize = offset_of!(FILE_FULL_DIR_INFO, FileNameLength);
    const NAME: usize = offset_of!(FILE_FULL_DIR_INFO, FileName);
    loop {
        if inventory.scanned >= MAX_SCANNED {
            inventory.truncated = true;
            return Ok(());
        }
        let next = u32_at(page, NEXT)? as usize;
        if next != 0 && (next < NAME || !next.is_multiple_of(8) || next > page.len()) {
            return Err(UNAVAILABLE.into());
        }
        let record = if next == 0 { page } else { &page[..next] };
        let attrs = u32_at(record, ATTR)?;
        let length = u32_at(record, LEN)? as usize;
        if length == 0 || !length.is_multiple_of(2) || length > 510 { return Err(UNAVAILABLE.into()); }
        let raw_name = record.get(NAME..NAME + length).ok_or_else(|| UNAVAILABLE.to_string())?;
        inventory.scanned += 1;
        if attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) == 0 {
            let units: Vec<_> = raw_name.as_chunks::<2>().0.iter().map(|&b| u16::from_le_bytes(b)).collect();
            if let Ok(name) = String::from_utf16(&units)
                && visible(&name, attrs)
            {
                if inventory.entries.len() == MAX_ENTRIES { inventory.truncated = true; return Ok(()); }
                let kind = if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 { "directory" } else { "file" };
                inventory.entries.push((name, kind));
            }
        }
        if next == 0 { return Ok(()); }
        page = &page[next..];
    }
}

/// The server supplies the fixed workspace root; remote callers can select no other location.
pub fn list_workspace(root: &Path, rel: &str) -> Result<Value, String> {
    if !valid_rel(rel) { return Err(ROOT_ONLY.into()); }
    let held = open_directory_chain(root)?;
    let directory = held.last().ok_or_else(|| INVALID_ROOT.to_string())?;
    let mut inventory = Inventory::default();
    let mut class = FileFullDirectoryRestartInfo;
    let mut storage = [0_u64; 2048];
    while !inventory.truncated {
        storage.fill(0);
        // SAFETY: the handle was opened for directory listing; buffer is writable, aligned and sized.
        let ok = unsafe { GetFileInformationByHandleEx(directory.as_raw_handle(), class, storage.as_mut_ptr().cast(), size_of_val(&storage) as u32) };
        if ok == 0 {
            if unsafe { GetLastError() } == ERROR_NO_MORE_FILES { break; }
            return Err(UNAVAILABLE.into());
        }
        class = FileFullDirectoryInfo;
        // SAFETY: initialized u64 storage can be inspected as bytes; read_page checks record bounds.
        let page = unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), size_of_val(&storage)) };
        read_page(page, &mut inventory)?;
    }
    inventory.entries.sort_unstable_by(|a,b| a.0.cmp(&b.0));
    let entries: Vec<_> = inventory.entries.into_iter().map(|(name,kind)| json!({"name":name, "kind":kind})).collect();
    Ok(json!({"entries":entries,"truncated":inventory.truncated}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_the_root() {
        assert!(valid_rel("") && valid_rel("."));
        for bad in ["..", "/", "\\", "./", "../", "test", "a/b", r"C:\Windows", r"\\host\share", ".\0", " "] {
            let reply = list_workspace(Path::new("nonexistent_root"), bad);
            assert_eq!(reply.unwrap_err(), ROOT_ONLY);
        }
    }

    #[test]
    fn rejects_hidden_junction_and_misleading_names() {
        for name in [".", "..", ".private", "a/b", "a:b", "a\nb", "a\u{202e}x"] { assert!(!visible(name, 0)); }
        for attrs in [FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM] { assert!(!visible("data", attrs)); }
        assert!(visible("Harbor scene.glb", 0));
    }

    #[test]
    fn parser_exposes_only_name_and_kind_and_bounds_results() {
        const NAME: usize = offset_of!(FILE_FULL_DIR_INFO, FileName);
        const LEN: usize = offset_of!(FILE_FULL_DIR_INFO, FileNameLength);
        let mut record = vec![0; NAME + 2];
        record[LEN..LEN+4].copy_from_slice(&2u32.to_le_bytes());
        record[NAME] = b'x';
        let mut inventory = Inventory::default();
        for _ in 0..=MAX_ENTRIES { read_page(&record, &mut inventory).unwrap(); }
        assert_eq!(inventory.entries.len(), MAX_ENTRIES);
        assert_eq!(inventory.entries[0], (String::from("x"), "file"));
        assert!(inventory.truncated);
        assert!(read_page(&record[..NAME], &mut Inventory::default()).is_err());
    }
}
