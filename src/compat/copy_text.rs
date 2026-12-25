//! Opt-in, write-only clipboard tool for single-line plain text.
//! Gated by Group::Desktop and an explicit per-call local approval::ask prompt.
//! Refuses multi-line, overlong, control-character, or credential-shaped text.
//! Does not read the clipboard or simulate input.
use super::{Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, caps, redact::secret_line};
use serde_json::json;

pub(crate) const MAX_CHARS: usize = 256;

fn group_off() -> String {
    format!(
        "\"{}\" is turned off on this PC. The owner can turn it on in PC Bridge 4 > Modules > Tool permissions.",
        Group::Desktop.label()
    )
}

fn require_group(ctx: &Ctx) -> Result<(), String> {
    if caps::enabled(&ctx.app_root, Group::Desktop) {
        Ok(())
    } else {
        Err(group_off())
    }
}

/// Validates plain single-line text, refusing controls, newlines, overlong strings, or secrets.
pub(crate) fn validate_text(text: &str) -> Result<(), String> {
    if text.is_empty() {
        return Err("Clipboard text cannot be empty.".into());
    }
    if text.chars().count() > MAX_CHARS {
        return Err(format!(
            "Clipboard text is too long (maximum {MAX_CHARS} characters)."
        ));
    }
    if text.contains('\n') || text.contains('\r') {
        return Err("Clipboard text must be a single line (no newlines permitted).".into());
    }
    if text.trim() != text || text.chars().any(|c| c.is_control() || matches!(c as u32, 0xad | 0x61c | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff)) {
        return Err("Clipboard text contains control or ambiguous characters.".into());
    }
    if secret_line(text) {
        return Err("Refused to copy text: content appears to be a credential or secret.".into());
    }
    Ok(())
}

fn copy_core(
    ctx: &Ctx,
    text: &str,
    confirm: impl FnOnce(&str) -> Result<(), String>,
    setter: impl FnOnce(&str) -> Result<(), String>,
) -> Outcome {
    validate_text(text)?;
    require_group(ctx)?;
    confirm(text)?;
    require_group(ctx)?;

    setter(text)?;

    Ok(Output::Json(json!({
        "copied": true,
        "characters": text.chars().count(),
        "note": "Text was copied to the local Windows clipboard."
    })))
}

#[cfg(windows)]
fn set_clipboard_win32(text: &str) -> Result<(), String> {
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::GlobalFree,
        System::{
            DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
            Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
        },
    };

    const CF_UNICODETEXT: u32 = 13;

    let units: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let bytes = units.len() * std::mem::size_of::<u16>();

    // SAFETY: GlobalAlloc with GMEM_MOVEABLE allocates global heap memory for the clipboard.
    let mem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) };
    if mem.is_null() {
        return Err("Clipboard allocation failed.".into());
    }

    // SAFETY: GlobalLock locks memory handle and returns pointer to the memory block.
    let ptr = unsafe { GlobalLock(mem) } as *mut u16;
    if ptr.is_null() {
        unsafe { GlobalFree(mem) };
        return Err("Clipboard allocation is unavailable.".into());
    }

    // SAFETY: ptr is valid for writes of units.len() u16 elements.
    unsafe {
        ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
        GlobalUnlock(mem);
    }

    // After EmptyClipboard, Windows requires a non-null owner for SetClipboardData.
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, HWND_MESSAGE,
    };
    let class: Vec<u16> = "STATIC".encode_utf16().chain(Some(0)).collect();
    let owner = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if owner.is_null() {
        unsafe { GlobalFree(mem) };
        return Err("Clipboard owner unavailable.".into());
    }
    // Retry briefly if the clipboard is locked by another window (e.g. viewer).
    let mut opened = false;
    for _ in 0..10 {
        if unsafe { OpenClipboard(owner) } != 0 {
            opened = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    if !opened {
        unsafe {
            DestroyWindow(owner);
            GlobalFree(mem);
        }
        return Err("Clipboard is busy; could not obtain ownership.".into());
    }

    // Empty clipboard before setting new data.
    let empty_ok = unsafe { EmptyClipboard() } != 0;
    let set_ok = if empty_ok {
        !unsafe { SetClipboardData(CF_UNICODETEXT, mem) }.is_null()
    } else {
        false
    };

    unsafe {
        CloseClipboard();
        DestroyWindow(owner);
    }

    if set_ok {
        // System now owns `mem`; do not free.
        Ok(())
    } else {
        unsafe { GlobalFree(mem) };
        Err("Failed to set clipboard data.".into())
    }
}

#[cfg(not(windows))]
fn set_clipboard_win32(_text: &str) -> Result<(), String> {
    Err("Clipboard operations are only supported on Windows.".into())
}

fn run_clipboard_set(ctx: &Ctx, args: &Args) -> Outcome {
    let text = args.str("text", "");
    copy_core(
        ctx,
        text,
        |confirmed_text| {
            approval::ask(
                "Copy text to the local Windows clipboard.",
                &format!("Text to copy:\n\"{confirmed_text}\""),
            )
        },
        set_clipboard_win32,
    )
}

pub(super) const TOOLS: &[Tool] = &[Tool {
    name: "clipboard_set",
    description: "Copy bounded single-line plain text to the local Windows clipboard. Requires Desktop permission and per-call local user approval displaying the exact text. Refuses multi-line strings, control characters, overlong text, and credential-shaped data. Does not read clipboard or simulate keystrokes.",
    effect: Effect::Write,
    group: Some(Group::Desktop),
    open_world: true,
    schema: || {
        json!({
            "text": {
                "type": "string",
                "description": "Single-line plain text to copy to the clipboard.",
                "maxLength": MAX_CHARS
            }
        })
    },
    required: &["text"],
    run: run_clipboard_set,
}];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, check_args, testkit::Fixture};
    use std::cell::Cell;

    #[test]
    fn table_attributes_and_arguments() {
        assert_eq!(TOOLS.len(), 1);
        let t = &TOOLS[0];
        assert_eq!(t.name, "clipboard_set");
        assert_eq!(t.effect, Effect::Write);
        assert_eq!(t.group, Some(Group::Desktop));
        assert_eq!(t.required, &["text"]);
        assert!(t.open_world);

        // Required text
        assert!(check_args(t, Some(&json!({}))).is_err());
        assert!(check_args(t, Some(&json!({"text": "hello"}))).is_ok());
    }

    #[test]
    fn text_validation_rules() {
        // Empty
        assert!(validate_text("").is_err());
        // Valid single line
        assert!(validate_text("hello world").is_ok());
        assert!(validate_text("git status").is_ok());
        assert!(validate_text("col1\tcol2").is_err());
        assert!(validate_text("hidden\u{202e}text").is_err());

        // Multi-line
        assert!(validate_text("line1\nline2").is_err());
        assert!(validate_text("line1\r\nline2").is_err());
        assert!(validate_text("line1\rline2").is_err());

        // Control characters
        assert!(validate_text("test\x00data").is_err());
        assert!(validate_text("test\x07bell").is_err());
        assert!(validate_text("test\x1bESC").is_err());

        // Overlong
        let long_str: String = "a".repeat(MAX_CHARS + 1);
        assert!(validate_text(&long_str).is_err());
        let exact_str: String = "a".repeat(MAX_CHARS);
        assert!(validate_text(&exact_str).is_ok());

        // Credentials & secrets
        assert!(validate_text("ghp_0123456789abcdefABCD01234567").is_err());
        assert!(validate_text("api_key = \"hunter2hunter2hunter\"").is_err());
        assert!(validate_text("password: hunter2hunter2").is_err());
    }

    #[test]
    fn refused_when_group_off() {
        let f = Fixture::new();
        approval::test_answer(true);
        let outcome = call(
            &TOOLS[0],
            &f.ctx,
            &check_args(&TOOLS[0], Some(&json!({"text": "valid text"}))).unwrap(),
        );
        assert!(outcome.err().unwrap().contains("turned off"));
    }

    #[test]
    fn prompts_for_approval_and_aborts_on_denial() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Desktop, true).unwrap();
        approval::test_answer(false);

        let outcome = call(
            &TOOLS[0],
            &f.ctx,
            &check_args(&TOOLS[0], Some(&json!({"text": "valid text"}))).unwrap(),
        );
        assert_eq!(outcome.err().unwrap(), approval::REFUSED);
    }

    #[test]
    fn core_workflow_with_fake_setter_and_recheck() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Desktop, true).unwrap();

        let asked = Cell::new(false);
        let copied = Cell::new(false);

        let res = copy_core(
            &f.ctx,
            "sample text",
            |shown| {
                assert_eq!(shown, "sample text");
                asked.set(true);
                Ok(())
            },
            |text| {
                assert_eq!(text, "sample text");
                copied.set(true);
                Ok(())
            },
        );

        assert!(res.is_ok());
        assert!(asked.get());
        assert!(copied.get());
        let out = match res.unwrap() {
            Output::Json(v) => v,
            _ => panic!("expected json"),
        };
        assert_eq!(out["copied"], true);
        assert_eq!(out["characters"], 11);

        // Gate revoked right during confirmation
        let revoked_res = copy_core(
            &f.ctx,
            "sample text",
            |_| {
                caps::set(&f.ctx.app_root, Group::Desktop, false).unwrap();
                Ok(())
            },
            |_| panic!("setter should not be called after gate is off"),
        );
        assert!(revoked_res.err().unwrap().contains("turned off"));
    }

    #[test]
    fn setter_error_propagates() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Desktop, true).unwrap();

        let res = copy_core(
            &f.ctx,
            "sample text",
            |_| Ok(()),
            |_| Err("Clipboard is busy".into()),
        );
        assert_eq!(res.err().unwrap(), "Clipboard is busy");
    }
}
