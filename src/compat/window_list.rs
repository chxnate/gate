//! Window listing for arranging creative apps.
//! Visible top-level program base name, bounds, size, minimized state and window identifier.
//! No window titles, paths, command lines, process handles, screenshots or control.
//! Requires both `Group::Desktop` permission AND a fresh local owner approval prompt per use.
use super::{Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, caps};
use serde_json::{Value, json};

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 100;
const MAX_FILTER_CHARS: usize = 64;
const MAX_NAME_CHARS: usize = 64;
const MAX_WINDOWS_SEEN: usize = 20_000;
const MAX_CANDIDATES: usize = 4_096;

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

/// Normalized window entry.
#[derive(Clone, Debug, PartialEq)]
struct WindowInfo {
    id: String,
    program: String,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    minimized: bool,
}

fn base_name(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or("");
    file.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect()
}

fn top_level(visible: bool, owned: bool, tool: bool, cloaked: bool) -> bool {
    visible && !owned && !tool && !cloaked
}

fn select_windows(
    mut windows: Vec<WindowInfo>,
    filter: &str,
    limit: usize,
) -> (usize, Vec<WindowInfo>) {
    let filter = filter.trim().to_lowercase();
    if !filter.is_empty() {
        windows.retain(|w| {
            w.program.to_lowercase().contains(&filter) || w.id.to_lowercase() == filter
        });
    }
    let matched = windows.len();
    windows.sort_by(|a, b| {
        a.program
            .to_lowercase()
            .cmp(&b.program.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    windows.truncate(limit);
    (matched, windows)
}

fn list_windows_core(
    ctx: &Ctx,
    args: &Args,
    confirm: impl FnOnce(&str) -> Result<(), String>,
    sweep: impl FnOnce() -> Option<Vec<WindowInfo>>,
) -> Outcome {
    require_group(ctx)?;

    let filter = args.str("filter", "").trim();
    if filter.chars().any(char::is_control) {
        return Err("Argument 'filter' contains control characters.".into());
    }
    let limit = args.int("limit", DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(format!(
            "Argument 'limit' must be between 1 and {MAX_LIMIT}."
        ));
    }

    let detail = if filter.is_empty() {
        format!(
            "List visible top-level windows (up to {limit}) with their program name, position, and dimensions."
        )
    } else {
        format!(
            "List visible top-level windows matching \"{filter}\" (up to {limit}) with their program name, position, and dimensions."
        )
    };
    confirm(&detail)?;
    require_group(ctx)?;

    let Some(found) = sweep() else {
        return Ok(Output::Json(json!({
            "available": false,
            "reason": "window_scan_failed",
            "message": "The window list could not be read completely."
        })));
    };

    let total_seen = found.len();
    let (matched, selected) = select_windows(found, filter, limit as usize);

    let rows: Vec<Value> = selected
        .into_iter()
        .map(|w| {
            json!({
                "id": w.id,
                "program": w.program,
                "bounds": {
                    "x": w.x,
                    "y": w.y,
                    "width": w.width,
                    "height": w.height
                },
                "minimized": w.minimized
            })
        })
        .collect();

    Ok(Output::Json(json!({
        "windows": rows,
        "matched": matched,
        "returned": rows.len(),
        "total_visible": total_seen,
        "note": "Visible top-level windows with program name and bounds. No window titles, paths, content, or control."
    })))
}

fn list_windows(ctx: &Ctx, args: &Args) -> Outcome {
    list_windows_core(
        ctx,
        args,
        |detail| {
            approval::ask(
                "Read visible window layout for creative apps on this PC:",
                detail,
            )
        },
        enumerate,
    )
}

struct SweepState {
    seen: usize,
    found: Vec<WindowInfo>,
    overflow: bool,
}

fn image_name(hwnd: windows_sys::Win32::Foundation::HWND) -> Option<String> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
        UI::WindowsAndMessaging::GetWindowThreadProcessId,
    };
    let mut pid = 0u32;
    // SAFETY: pid is a valid out pointer; hwnd comes from EnumWindows.
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == 0 {
        return None;
    }
    // SAFETY: plain query handle, closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: buf has len elements; handle is open.
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    // SAFETY: handle was opened above and not used again.
    unsafe { CloseHandle(handle) };
    if ok == 0 || len as usize > buf.len() {
        return None;
    }
    let path = String::from_utf16_lossy(&buf[..len as usize]);
    let name = base_name(&path);
    (!name.is_empty()).then_some(name)
}

unsafe extern "system" fn visit(
    hwnd: windows_sys::Win32::Foundation::HWND,
    param: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::core::BOOL {
    use windows_sys::Win32::{
        Foundation::RECT,
        Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute},
        UI::WindowsAndMessaging::{
            GW_OWNER, GWL_EXSTYLE, GetWindow, GetWindowLongW, GetWindowRect, IsIconic,
            IsWindowVisible, WS_EX_TOOLWINDOW,
        },
    };
    // SAFETY: param is the &mut SweepState passed to EnumWindows.
    let sweep = unsafe { &mut *(param as *mut SweepState) };
    sweep.seen += 1;
    if sweep.seen > MAX_WINDOWS_SEEN {
        sweep.overflow = true;
        return 0;
    }

    let visible = unsafe { IsWindowVisible(hwnd) } != 0;
    if !visible {
        return 1;
    }
    let owned = !unsafe { GetWindow(hwnd, GW_OWNER) }.is_null();
    let tool = (unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32) & WS_EX_TOOLWINDOW != 0;
    let mut cloak = 0u32;
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED as u32,
            (&mut cloak as *mut u32).cast(),
            4,
        )
    };
    let cloaked = hr >= 0 && cloak != 0;
    if !top_level(visible, owned, tool, cloaked) {
        return 1;
    }
    if sweep.found.len() >= MAX_CANDIDATES {
        sweep.overflow = true;
        return 0;
    }

    let Some(program) = image_name(hwnd) else {
        return 1;
    };

    let minimized = unsafe { IsIconic(hwnd) } != 0;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let got_rect = unsafe { GetWindowRect(hwnd, &mut rect) } != 0;
    let (x, y, width, height) = if got_rect {
        (
            rect.left,
            rect.top,
            rect.right.saturating_sub(rect.left),
            rect.bottom.saturating_sub(rect.top),
        )
    } else {
        (0, 0, 0, 0)
    };

    sweep.found.push(WindowInfo {
        id: format!("hwnd:0x{:x}", hwnd as usize),
        program,
        x,
        y,
        width,
        height,
        minimized,
    });
    1
}

fn enumerate() -> Option<Vec<WindowInfo>> {
    use windows_sys::Win32::{Foundation::LPARAM, UI::WindowsAndMessaging::EnumWindows};
    let mut sweep = SweepState {
        seen: 0,
        found: Vec::new(),
        overflow: false,
    };
    // SAFETY: the callback only touches sweep, which lives for the synchronous call.
    let ok = unsafe { EnumWindows(Some(visit), &mut sweep as *mut SweepState as LPARAM) };
    (ok != 0 && !sweep.overflow).then_some(sweep.found)
}

pub(super) const TOOLS: &[Tool] = &[Tool {
    name: "list_windows",
    description: "List visible top-level application windows for layout arrangement. Returns program base name, bounds (x, y, width, height), minimized state and window identifier. No window titles, paths, content, or control. Requires Desktop permission and local owner approval.",
    effect: Effect::Read,
    group: Some(Group::Desktop),
    open_world: true,
    schema: || {
        json!({
            "filter": {"type":"string","maxLength":MAX_FILTER_CHARS,"default":""},
            "limit": {"type":"integer","minimum":1,"maximum":MAX_LIMIT,"default":DEFAULT_LIMIT}
        })
    },
    required: &[],
    run: list_windows,
}];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, check_args, testkit::Fixture};

    fn sample_window(
        id: &str,
        program: &str,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        min: bool,
    ) -> WindowInfo {
        WindowInfo {
            id: id.into(),
            program: program.into(),
            x,
            y,
            width: w,
            height: h,
            minimized: min,
        }
    }

    fn sample_windows() -> Vec<WindowInfo> {
        vec![
            sample_window("hwnd:0x100", "blender.exe", 0, 0, 1920, 1080, false),
            sample_window(
                "hwnd:0x200",
                "RobloxStudioBeta.exe",
                100,
                100,
                1280,
                720,
                false,
            ),
            sample_window("hwnd:0x300", "Code.exe", 50, 50, 1000, 800, true),
            sample_window("hwnd:0x400", "photoshop.exe", 200, 200, 1600, 900, false),
        ]
    }

    #[test]
    fn filtering_and_sorting_offline_fixtures() {
        let (total, list) = select_windows(sample_windows(), "", 10);
        assert_eq!(total, 4);
        assert_eq!(list.len(), 4);
        // Sorted by program name case-insensitive
        assert_eq!(list[0].program, "blender.exe");
        assert_eq!(list[1].program, "Code.exe");
        assert_eq!(list[2].program, "photoshop.exe");
        assert_eq!(list[3].program, "RobloxStudioBeta.exe");

        // Filter by program substring
        let (matched, filtered) = select_windows(sample_windows(), "roblox", 10);
        assert_eq!(matched, 1);
        assert_eq!(filtered[0].id, "hwnd:0x200");

        // Filter by id exact
        let (matched, filtered) = select_windows(sample_windows(), "hwnd:0x300", 10);
        assert_eq!(matched, 1);
        assert_eq!(filtered[0].program, "Code.exe");

        // Limit cut
        let (matched, cut) = select_windows(sample_windows(), "", 2);
        assert_eq!(matched, 4);
        assert_eq!(cut.len(), 2);
    }

    #[test]
    fn base_name_sanitizes_paths_and_controls() {
        assert_eq!(
            base_name("C:\\Program Files\\Blender\\blender.exe"),
            "blender.exe"
        );
        assert_eq!(base_name("/usr/bin/tool"), "tool");
        assert_eq!(base_name("game\u{0}\n.exe"), "game.exe");
        assert_eq!(base_name(""), "");
    }

    #[test]
    fn permission_and_approval_gates_enforced() {
        let f = Fixture::new();
        let tool = &TOOLS[0];
        assert_eq!(tool.name, "list_windows");
        assert_eq!(tool.group, Some(Group::Desktop));
        assert_eq!(tool.effect, Effect::Read);

        // 1. Group is off by default
        let err = call(tool, &f.ctx, &check_args(tool, Some(&json!({}))).unwrap())
            .err()
            .unwrap();
        assert!(err.contains("turned off"), "{err}");

        // 2. Enable group, but approval fails (default test_answer is false)
        caps::set(&f.ctx.app_root, Group::Desktop, true).unwrap();
        approval::test_answer(false);
        let err = call(tool, &f.ctx, &check_args(tool, Some(&json!({}))).unwrap())
            .err()
            .unwrap();
        assert!(
            err.contains("did not approve") || err.contains("Nothing was changed"),
            "{err}"
        );

        // 3. Approval succeeds with offline core
        approval::test_answer(true);
        let out = list_windows_core(
            &f.ctx,
            &check_args(tool, Some(&json!({"filter":"blender","limit":5}))).unwrap(),
            |_| Ok(()),
            || Some(sample_windows()),
        )
        .unwrap();

        let Output::Json(v) = out else {
            panic!("expected json")
        };
        assert_eq!(v["matched"], 1);
        assert_eq!(v["windows"][0]["program"], "blender.exe");
        assert_eq!(v["windows"][0]["bounds"]["width"], 1920);
        assert_eq!(v["windows"][0]["minimized"], false);
    }

    #[test]
    fn argument_validation_limits() {
        let tool = &TOOLS[0];
        assert!(check_args(tool, Some(&json!({"limit": 0}))).is_ok()); // limit bounds verified in run
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Desktop, true).unwrap();
        approval::test_answer(true);

        // Out-of-range limit rejected in logic
        let res = list_windows_core(
            &f.ctx,
            &check_args(tool, Some(&json!({"limit": 0}))).unwrap(),
            |_| Ok(()),
            || Some(vec![]),
        );
        assert!(res.is_err());

        let res = list_windows_core(
            &f.ctx,
            &check_args(tool, Some(&json!({"limit": 101}))).unwrap(),
            |_| Ok(()),
            || Some(vec![]),
        );
        assert!(res.is_err());

        // Control characters in filter rejected
        let res = list_windows_core(
            &f.ctx,
            &check_args(tool, Some(&json!({"filter": "bad\nname"}))).unwrap(),
            |_| Ok(()),
            || Some(vec![]),
        );
        assert!(res.is_err());
    }
}
