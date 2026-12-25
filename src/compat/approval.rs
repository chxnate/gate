//! Prompt by default. Only the local edit server launcher can opt into unattended operation.
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

static UNATTENDED: AtomicBool = AtomicBool::new(false);

pub(crate) fn enable_unattended() {
    UNATTENDED.store(true, Ordering::Release);
}

pub(super) fn unattended() -> bool { UNATTENDED.load(Ordering::Acquire) }

static ASKING: Mutex<()> = Mutex::new(());
pub(crate) const REFUSED: &str =
    "The owner did not approve this on the PC (declined, or no answer within 50 seconds). Nothing was changed.";

fn clean(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .take(max)
        .collect()
}

#[cfg(not(test))]
fn owner_auto_approve() -> bool {
    crate::app_root()
        .ok()
        .is_some_and(|root| crate::compat::caps::policy(&root).auto_approve)
}

#[cfg(test)]
fn owner_auto_approve() -> bool {
    false
}

/// `action` is one short sentence; `detail` names the exact target.
pub(crate) fn ask(action: &str, detail: &str) -> Result<(), String> {
    ask_with_mode(
        UNATTENDED.load(Ordering::Acquire) || owner_auto_approve(),
        action,
        detail,
    )
}

fn ask_with_mode(unattended: bool, action: &str, detail: &str) -> Result<(), String> {
    if unattended {
        return Ok(());
    }
    let Ok(_one) = ASKING.try_lock() else {
        return Err(
            "Another approval is already waiting on the PC. Nothing was changed; try again after it is answered."
                .into(),
        );
    };
    let body = format!(
        "A connected AI client wants to:\n\n{}\n\n{}\n\nAllow this once?",
        clean(action, 300),
        clean(detail, 1500)
    );
    if prompt(&body) {
        Ok(())
    } else {
        Err(REFUSED.into())
    }
}

#[cfg(not(test))]
fn prompt(body: &str) -> bool {
    use windows_sys::Win32::{
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
        UI::WindowsAndMessaging::{IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_TOPMOST, MB_YESNO},
    };
    type MessageBoxTimeout = unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *const u16,
        *const u16,
        u32,
        u16,
        u32,
    ) -> i32;
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (text, title) = (wide(body), wide("PC Bridge 4 - approval needed"));
    // SAFETY: user32 is already linked by this program; the export has had this signature since XP.
    unsafe {
        let module = GetModuleHandleW(wide("user32.dll").as_ptr());
        if module.is_null() {
            return false;
        }
        let Some(address) = GetProcAddress(module, c"MessageBoxTimeoutW".as_ptr().cast()) else {
            return false;
        };
        let show: MessageBoxTimeout = std::mem::transmute(address);
        show(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST,
            0,
            50_000,
        ) == IDYES
    }
}

#[cfg(test)]
thread_local! {
    static ANSWER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Fixtures choose the owner's answer for this thread; the default is No.
#[cfg(test)]
pub(crate) fn test_answer(yes: bool) {
    ANSWER.with(|a| a.set(yes));
}
#[cfg(test)]
fn prompt(_body: &str) -> bool {
    ANSWER.with(std::cell::Cell::get)
}

#[test]
fn unattended_skips_a_declined_prompt_without_changing_the_default() {
    test_answer(false);
    assert!(ask_with_mode(true, "test", "fixture").is_ok());
    assert!(ask("test", "fixture").is_err());
}
