//! Publish an explicitly requested staging bearer to the local Windows clipboard.
//! Disable Windows history and cloud sync for that item, not for other clipboard items.
use std::{mem::size_of, ptr};
use windows_sys::Win32::{
    Foundation::{GetLastError, GlobalFree, HGLOBAL, HWND, NO_ERROR, SetLastError},
    System::{
        DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW,
            SetClipboardData,
        },
        Memory::{GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock},
    },
};

const HISTORY: &str = "CanIncludeInClipboardHistory";
const CLOUD: &str = "CanUploadToCloudClipboard";
const EXCLUDE: &str = "ExcludeClipboardContentFromMonitorProcessing";
// Predefined Win32 clipboard format from winuser.h (windows-sys also exposes it via Win32_System_Ole).
const CF_UNICODETEXT: u32 = 13;
const TOKEN_LEN: usize = 64;
const TOKEN_UNITS: usize = TOKEN_LEN + 1;
const CLIPBOARD_ERROR: &str = "Could not copy the staging token to the local Windows clipboard.";
const PROTECTION_ERROR: &str = "Windows could not protect the staging token from clipboard history and sync; nothing sensitive was copied.";
const FORMAT_ERROR: &str = "The stored staging token is not in the expected format.";

struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        // SAFETY: an owned string is exclusively accessed; replacing bytes with NUL preserves UTF-8.
        for byte in unsafe { self.0.as_mut_str().as_bytes_mut() } {
            // SAFETY: each byte is valid for writing and cannot be observed concurrently.
            unsafe { ptr::write_volatile(byte, 0) };
        }
    }
}

struct Clipboard {
    open: bool,
}

impl Clipboard {
    fn open(owner: HWND) -> Result<Self, String> {
        // SAFETY: owner is validated by this module's UI caller contract.
        if owner.is_null() || unsafe { OpenClipboard(owner) } == 0 {
            return Err(CLIPBOARD_ERROR.into());
        }
        Ok(Self { open: true })
    }

    fn clear(&self) -> Result<(), String> {
        // SAFETY: this object owns the open clipboard on this UI thread.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(CLIPBOARD_ERROR.into());
        }
        Ok(())
    }

    fn close(mut self) -> Result<(), String> {
        // SAFETY: this object owns the open clipboard on this UI thread.
        if unsafe { CloseClipboard() } == 0 {
            return Err(CLIPBOARD_ERROR.into());
        }
        self.open = false;
        Ok(())
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        if self.open {
            // SAFETY: attempt to release the clipboard on every exit path.
            unsafe { CloseClipboard() };
        }
    }
}

struct Buffer {
    own: HGLOBAL,
    len: usize,
    sensitive: bool,
}

impl Buffer {
    fn zeroed(len: usize, sensitive: bool) -> Result<Self, String> {
        // SAFETY: len is a small positive constant; this is the required movable allocation type.
        let own = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, len) };
        if own.is_null() {
            return Err(CLIPBOARD_ERROR.into());
        }
        Ok(Self {
            own,
            len,
            sensitive,
        })
    }

    fn token(token: &str) -> Result<Self, String> {
        let payload = Self::zeroed(TOKEN_UNITS * size_of::<u16>(), true)?;
        // SAFETY: owned Win32 movable allocation; a successful lock provides an aligned region.
        let out = unsafe { GlobalLock(payload.own) }.cast::<[u16; TOKEN_UNITS]>();
        if out.is_null() {
            return Err(CLIPBOARD_ERROR.into());
        }
        // SAFETY: the handle is locked and the full buffer is initialized and writable.
        let encoded = encode_token(token, unsafe { &mut *out });
        // SAFETY: this is the only lock; the release must return zero with NO_ERROR.
        let still_locked = unsafe {
            SetLastError(NO_ERROR);
            GlobalUnlock(payload.own) != 0 || GetLastError() != NO_ERROR
        };
        if still_locked {
            return Err(CLIPBOARD_ERROR.into());
        }
        encoded?;
        Ok(payload)
    }

    fn publish(&mut self, clipboard: &Clipboard, id: u32) -> Result<(), String> {
        debug_assert!(clipboard.open);
        // SAFETY: the clipboard is owned by our caller and this unlocked buffer was allocated
        // with GMEM_MOVEABLE. On success Win32 (not this object) owns the handle.
        if unsafe { SetClipboardData(id, self.own) }.is_null() {
            return Err(CLIPBOARD_ERROR.into());
        }
        self.own = ptr::null_mut();
        Ok(())
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        if self.own.is_null() {
            return; // Ownership was transferred to Windows.
        }
        // SAFETY: this object still exclusively owns the allocation.
        unsafe {
            if self.sensitive {
                let bytes = GlobalLock(self.own).cast::<u8>();
                if !bytes.is_null() {
                    for offset in 0..self.len {
                        ptr::write_volatile(bytes.add(offset), 0);
                    }
                    GlobalUnlock(self.own);
                }
            }
            GlobalFree(self.own);
        }
    }
}

fn encode_token(token: &str, out: &mut [u16; TOKEN_UNITS]) -> Result<(), String> {
    if token.len() != TOKEN_LEN
        || !token
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(FORMAT_ERROR.into());
    }
    for (slot, byte) in out.iter_mut().zip(token.bytes()) {
        *slot = u16::from(byte);
    }
    out[TOKEN_LEN] = 0;
    Ok(())
}

fn register(name: &str) -> Result<u32, String> {
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: the official name is passed in a live NUL-terminated UTF-16 allocation.
    let format = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
    if format == 0 {
        return Err(PROTECTION_ERROR.into());
    }
    Ok(format)
}

/// Invoked only by the user's local desktop "Copy edit token" button.
///
/// # Safety
/// The caller must supply the bridge's live top-level window handle on its owning UI thread.
pub(crate) unsafe fn copy_project_edit_token(w: HWND) -> Result<(), String> {
    copy_protected_token(w, crate::credential::read_project_edit)
}

fn copy_protected_token(w: HWND, read_token: fn() -> Result<String, String>) -> Result<(), String> {
    if w.is_null() {
        return Err(CLIPBOARD_ERROR.into());
    }
    // Microsoft defines zero DWORD values for history/cloud and any data for exclusion. Windows
    // versions without clipboard history ignore these registered formats. Require all three to
    // be registered and installed before exposing any token bytes to the clipboard.
    let marker = |name| -> Result<_, String> {
        let id = register(name)?;
        let data =
            Buffer::zeroed(size_of::<u32>(), false).map_err(|_| PROTECTION_ERROR.to_string())?;
        Ok((id, data))
    };
    let markers = [marker(HISTORY)?, marker(CLOUD)?, marker(EXCLUDE)?];
    let secret = Secret(read_token()?);
    let mut payload = Buffer::token(&secret.0)?;
    drop(secret);

    let clipboard = Clipboard::open(w)?;
    clipboard.clear()?;
    for (id, mut data) in markers {
        data.publish(&clipboard, id)
            .map_err(|_| PROTECTION_ERROR.to_string())?;
    }
    payload.publish(&clipboard, CF_UNICODETEXT)?;
    clipboard.close()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_a_dummy_token_as_nul_terminated_utf16() {
        let fixture = "0abc".repeat(16);
        let mut out = [u16::MAX; TOKEN_UNITS];
        encode_token(&fixture, &mut out).unwrap();
        assert_eq!(out[TOKEN_LEN], 0);
        assert!(out[..TOKEN_LEN].iter().copied().eq(fixture.encode_utf16()));
    }

    #[test]
    fn malformed_dummy_tokens_do_not_write_any_data() {
        let mut out = [u16::MAX; TOKEN_UNITS];
        for fixture in [
            "".into(),
            "0".repeat(63),
            "0".repeat(65),
            "A".repeat(64),
            "0".repeat(63) + "\0",
        ] {
            assert!(encode_token(&fixture, &mut out).is_err());
            assert!(out.iter().all(|&unit| unit == u16::MAX));
        }
    }
}
