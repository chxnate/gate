//! The bridge's own per-user Windows Credential Manager record. No legacy lookup.
use std::{ptr, slice, sync::Mutex};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_NOT_FOUND},
    Security::{
        Credentials::{CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC},
        Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
    },
};

const LOCAL_TARGET: &str = "PCBridge4/LocalMcpBearer";
const STAGE_TARGET: &str = "PCBridge4/StageMcpBearer";
const PROJECT_STAGE_TARGET: &str = "PCBridge4/ProjectMcpBearer";
const PROJECT_EDIT_TARGET: &str = "PCBridge4/ProjectEditMcpBearer";
const BYTES: usize = 32;
static INIT: Mutex<()> = Mutex::new(());

fn to_hex(bytes: &[u8; BYTES]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(BYTES * 2);
    for &b in bytes {
        text.push(char::from(DIGITS[usize::from(b >> 4)]));
        text.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    text
}

fn decode(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() != BYTES * 2 ||
        !bytes.iter().all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("PC Bridge 4 credential is malformed; refusing to start".into());
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| "PC Bridge 4 credential is malformed".into())
}

struct OwnedCredential(*mut CREDENTIALW);
impl Drop for OwnedCredential {
    fn drop(&mut self) {
        // SAFETY: a successful CredReadW allocated this non-null pointer.
        unsafe { CredFree(self.0.cast()) };
    }
}

/// Consumers must never log, expose, or persist this value themselves.
pub fn load_or_create() -> Result<String, String> {
    load_target(LOCAL_TARGET)
}

pub(crate) fn load_or_create_stage() -> Result<String, String> {
    load_target(STAGE_TARGET)
}

/// Provision a dedicated project-staging credential only when project staging starts.
/// The caller must not substitute the status or localhost bearer.
pub(crate) fn load_or_create_project_stage() -> Result<String, String> {
    load_target(PROJECT_STAGE_TARGET)
}

/// Provision the dedicated edit credential only from approved local edit setup.
/// It is unrelated to the status, local, or project read credentials.
pub(crate) fn load_or_create_project_edit() -> Result<String, String> {
    load_target(PROJECT_EDIT_TARGET)
}

/// The pinned HTTPS checker can read the existing stage credential only; a
/// missing record is an error and never falls back to a different target.
pub(crate) fn read_stage() -> Result<String, String> {
    read_existing_target(
        STAGE_TARGET,
        "No PC Bridge 4 stage credential has been provisioned.",
    )
}

/// Read the already-provisioned project-staging bearer. Never create or fall back.
pub(crate) fn read_project_stage() -> Result<String, String> {
    read_existing_target(
        PROJECT_STAGE_TARGET,
        "No PC Bridge 4 project staging credential has been provisioned.",
    )
}

/// Read the provisioned edit credential without creating one or falling back.
pub(crate) fn read_project_edit() -> Result<String, String> {
    read_existing_target(
        PROJECT_EDIT_TARGET,
        "No PC Bridge 4 project edit credential has been provisioned.",
    )
}

fn read_existing_target(target: &str, missing: &str) -> Result<String, String> {
    let _guard = INIT.lock().map_err(|_| "Credential initialization unavailable".to_string())?;
    let target: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
    read_target(&target)?.ok_or_else(|| missing.into())
}

fn read_target(target: &[u16]) -> Result<Option<String>, String> {
    let mut raw: *mut CREDENTIALW = ptr::null_mut();
    // SAFETY: target is NUL terminated and the out pointer is valid.
    if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) } != 0 {
        if raw.is_null() {
            return Err("Windows returned an invalid credential".into());
        }
        let record = OwnedCredential(raw);
        // SAFETY: record retains the allocation for the entire validation and copy.
        let c = unsafe { &*record.0 };
        if c.Type != CRED_TYPE_GENERIC || c.CredentialBlob.is_null() || c.CredentialBlobSize as usize != BYTES * 2 {
            return Err("PC Bridge 4 credential is malformed; refusing to start".into());
        }
        return decode(unsafe { slice::from_raw_parts(c.CredentialBlob, BYTES * 2) }).map(Some);
    }
    // Do not replace an unreadable credential or fall back to a static credential.
    if unsafe { GetLastError() } != ERROR_NOT_FOUND {
        return Err("Windows Credential Manager could not read the PC Bridge 4 credential".into());
    }
    Ok(None)
}

fn load_target(target: &str) -> Result<String, String> {
    let _guard = INIT.lock().map_err(|_| "Credential initialization unavailable".to_string())?;
    let mut target: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
    if let Some(existing) = read_target(&target)? {
        return Ok(existing);
    }
    let mut bytes = [0u8; BYTES];
    // SAFETY: system-preferred RNG requires a null provider; buffer length matches.
    if unsafe { BCryptGenRandom(ptr::null_mut(), bytes.as_mut_ptr(), BYTES as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } != 0 {
        return Err("Windows secure random generation failed".into());
    }
    let token = to_hex(&bytes);
    let mut username: Vec<u16> = "PCBridge4".encode_utf16().chain(Some(0)).collect();
    let value = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        TargetName: target.as_mut_ptr(),
        UserName: username.as_mut_ptr(),
        CredentialBlobSize: token.len() as u32,
        // CredWriteW's input record uses a mutable pointer type; the blob is only read.
        CredentialBlob: token.as_ptr().cast_mut(),
        ..Default::default()
    };
    // SAFETY: all referenced buffers remain valid and unchanged until the call returns.
    if unsafe { CredWriteW(&value, 0) } == 0 {
        return Err("Windows Credential Manager could not store the PC Bridge 4 credential".into());
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_targets_are_exact_and_independent() {
        assert_eq!(LOCAL_TARGET, "PCBridge4/LocalMcpBearer");
        assert_eq!(STAGE_TARGET, "PCBridge4/StageMcpBearer");
        assert_eq!(PROJECT_STAGE_TARGET, "PCBridge4/ProjectMcpBearer");
        assert_ne!(LOCAL_TARGET, STAGE_TARGET);
        assert_ne!(LOCAL_TARGET, PROJECT_STAGE_TARGET);
        assert_ne!(STAGE_TARGET, PROJECT_STAGE_TARGET);
        assert_eq!(PROJECT_EDIT_TARGET, "PCBridge4/ProjectEditMcpBearer");
        for read_target in [LOCAL_TARGET, STAGE_TARGET, PROJECT_STAGE_TARGET] {
            assert_ne!(PROJECT_EDIT_TARGET, read_target);
        }
    }

    #[test]
    fn credential_encoding_round_trips_the_specified_format() {
        let mut fixture = [0u8; BYTES];
        for (index, b) in fixture.iter_mut().enumerate() { *b = (index * 7) as u8; }
        let value = to_hex(&fixture);
        assert!(value.len() == 64 && value.starts_with("00070e15"));
        assert!(decode(value.as_bytes()).is_ok_and(|v| v == value));
    }

    #[test]
    fn malformed_credentials_fail_closed() {
        for bad in [b"".as_slice(), &[b'x'; 64], &[b'A'; 64], &[b'1'; 63], &[0xff; 64], &[b'0'; 65]] {
            assert!(decode(bad).is_err());
        }
    }
}
