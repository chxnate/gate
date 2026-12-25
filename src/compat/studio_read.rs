//! Opt-in, read-only Roblox Studio aggregates. Both tools need the owner's "Studio" permission.
//! `roblox_studio_status` also needs a fresh local yes for every call, then runs the pinned
//! StudioMCP helper once and returns a session count only.
//! `roblox_studio_windows` counts visible Roblox Studio windows. Neither returns titles, project
//! names, paths, plugin information or any helper text.
use super::{Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, caps};
use crate::studio_inspect::{Error, ListResult};
use serde_json::json;

fn group_off() -> String {
    format!(
        "\"{}\" is turned off on this PC. The owner can turn it on in PC Bridge 4 > Modules > Tool permissions.",
        Group::Studio.label()
    )
}

/// Checked at the start and again right before the work, so a permission switched off while the
/// prompt was open is honoured.
fn require_group(ctx: &Ctx) -> Result<(), String> {
    if caps::enabled(&ctx.app_root, Group::Studio) {
        Ok(())
    } else {
        Err(group_off())
    }
}

// ---------------------------------------------------------------- roblox_studio_status

fn unavailable(reason: &str, message: &str) -> Outcome {
    Ok(Output::Json(
        json!({"available":false,"reason":reason,"message":message}),
    ))
}

fn status_core(
    ctx: &Ctx,
    confirm: impl FnOnce() -> Result<(), String>,
    probe: impl FnOnce() -> Result<ListResult, Error>,
) -> Outcome {
    require_group(ctx)?;
    confirm()?;
    require_group(ctx)?;
    match probe() {
        Ok(ListResult::Count(count)) => Ok(Output::Json(json!({
            "available": true,
            "sessionCount": count,
            "note": "Sessions reported by the installed Studio MCP helper. This is not a window count. No names, paths or project data are returned."
        }))),
        Ok(ListResult::CountUnavailable) => unavailable(
            "count_unavailable",
            "The helper answered, but not in a form that gives a reliable session count. This does not mean zero sessions.",
        ),
        Err(Error::Busy) => unavailable(
            "busy",
            "A Studio check is already running. Try again shortly.",
        ),
        Err(Error::TimedOut) => {
            unavailable("timed_out", "The Studio helper did not answer in time.")
        }
        Err(Error::CleanupFailed) => unavailable(
            "disabled_until_restart",
            "The helper could not be stopped cleanly, so Studio checks are off until PC Bridge 4 restarts.",
        ),
        Err(Error::HelperUnavailable | Error::HelperNotPinned) => unavailable(
            "helper_unavailable",
            "The expected Studio MCP helper is not installed here or does not match this release.",
        ),
        Err(_) => unavailable(
            "helper_error",
            "The Studio helper did not give a usable answer.",
        ),
    }
}

fn status(ctx: &Ctx, _args: &Args) -> Outcome {
    status_core(
        ctx,
        || {
            approval::ask(
                "Check how many Roblox Studio sessions the installed Studio MCP helper reports.",
                "Runs the pinned local StudioMCP helper once and returns only a number. It does not start Roblox Studio and returns no names, paths or project data.",
            )
        },
        crate::studio_inspect::list_installed_studio_status,
    )
}

// ---------------------------------------------------------------- roblox_studio_windows

const STUDIO_EXE: &str = "RobloxStudioBeta.exe";

/// One visible top-level window, reduced to what the count needs. Titles are never read.
struct Win {
    /// File name of the owning program; `None` when this process may not inspect it.
    exe: Option<String>,
    minimized: bool,
}

/// An ordinary top-level window: visible, not owned by another window, not a tool window and
/// not hidden by the shell (cloaked, for example on another virtual desktop).
fn top_level(visible: bool, owned: bool, tool: bool, cloaked: bool) -> bool {
    visible && !owned && !tool && !cloaked
}

struct Tally {
    studio: usize,
    minimized: usize,
    uninspectable: usize,
}

fn tally(windows: &[Win]) -> Tally {
    let mut t = Tally {
        studio: 0,
        minimized: 0,
        uninspectable: 0,
    };
    for w in windows {
        match &w.exe {
            Some(name) if name.eq_ignore_ascii_case(STUDIO_EXE) => {
                t.studio += 1;
                t.minimized += usize::from(w.minimized);
            }
            Some(_) => {}
            None => t.uninspectable += 1,
        }
    }
    t
}

fn windows_core(ctx: &Ctx, sweep: impl FnOnce() -> Option<Vec<Win>>) -> Outcome {
    require_group(ctx)?;
    let Some(found) = sweep() else {
        return Ok(Output::Json(json!({
            "available": false,
            "reason": "window_scan_failed",
            "message": "The window list could not be read completely. This does not mean zero windows."
        })));
    };
    let t = tally(&found);
    Ok(Output::Json(json!({
        "available": true,
        "windowCount": t.studio,
        "minimizedCount": t.minimized,
        "uninspectableWindows": t.uninspectable,
        "note": "Visible top-level windows of RobloxStudioBeta.exe, matched by program file name only. Windows of programs this app cannot inspect (such as elevated ones) are not counted, so the number is a lower bound when uninspectableWindows is above 0. No titles, project names or process details are returned."
    })))
}

fn windows(ctx: &Ctx, _args: &Args) -> Outcome {
    windows_core(ctx, enumerate)
}

const MAX_WINDOWS_SEEN: usize = 20_000;
const MAX_CANDIDATES: usize = 4_096;

struct Sweep {
    seen: usize,
    found: Vec<Win>,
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
    // SAFETY: `pid` is a valid out pointer; `hwnd` came from EnumWindows.
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == 0 {
        return None;
    }
    // SAFETY: plain query-only handle, closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units; `handle` is valid until closed.
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    // SAFETY: `handle` was opened above and is not used again.
    unsafe { CloseHandle(handle) };
    if ok == 0 || len as usize > buf.len() {
        return None;
    }
    let path = String::from_utf16_lossy(&buf[..len as usize]);
    path.rsplit('\\').next().map(str::to_owned)
}

unsafe extern "system" fn visit(
    hwnd: windows_sys::Win32::Foundation::HWND,
    param: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::core::BOOL {
    use windows_sys::Win32::{
        Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute},
        UI::WindowsAndMessaging::{
            GW_OWNER, GWL_EXSTYLE, GetWindow, GetWindowLongW, IsIconic, IsWindowVisible,
            WS_EX_TOOLWINDOW,
        },
    };
    // SAFETY: `param` is the `&mut Sweep` that `enumerate` passed and keeps alive for the call.
    let sweep = unsafe { &mut *(param as *mut Sweep) };
    sweep.seen += 1;
    if sweep.seen > MAX_WINDOWS_SEEN {
        sweep.overflow = true;
        return 0;
    }
    // SAFETY: each call below only reads state of the window handle we were given.
    let visible = unsafe { IsWindowVisible(hwnd) } != 0;
    if !visible {
        return 1;
    }
    let owned = !unsafe { GetWindow(hwnd, GW_OWNER) }.is_null();
    let tool = (unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32) & WS_EX_TOOLWINDOW != 0;
    let mut cloak = 0u32;
    // SAFETY: `cloak` is a valid 4-byte out buffer for DWMWA_CLOAKED.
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
    let minimized = unsafe { IsIconic(hwnd) } != 0;
    sweep.found.push(Win {
        exe: image_name(hwnd),
        minimized,
    });
    1
}

/// `None` when the scan could not finish, so an incomplete list is never reported as a count.
fn enumerate() -> Option<Vec<Win>> {
    use windows_sys::Win32::{Foundation::LPARAM, UI::WindowsAndMessaging::EnumWindows};
    let mut sweep = Sweep {
        seen: 0,
        found: Vec::new(),
        overflow: false,
    };
    // SAFETY: the callback only touches `sweep`, which outlives the synchronous call.
    let ok = unsafe { EnumWindows(Some(visit), &mut sweep as *mut Sweep as LPARAM) };
    (ok != 0 && !sweep.overflow).then_some(sweep.found)
}

fn studio_binary(trust_local: bool) -> Result<std::path::PathBuf, String> {
    if trust_local {
        return crate::studio_inspect::latest_roblox_exe(STUDIO_EXE);
    }
    Ok(std::path::PathBuf::from(
        std::env::var_os("LOCALAPPDATA").ok_or("Local app folder unavailable.")?,
    )
    .join("Roblox")
    .join("Versions")
    .join("version-f4c79f07a7ec40d0")
    .join(STUDIO_EXE))
}

fn pin_studio(exe: &std::path::Path, trust_local: bool) -> Result<std::fs::File, String> {
    if trust_local {
        return crate::studio_inspect::open_verified_local(exe);
    }
    crate::studio_inspect::pin_executable(
        exe,
        247_101_904,
        "01AC6462A320E99EA784982333613C8A48473E2F6000A5A93BF5D1098F146CC3",
    )
}

fn place(ctx: &Ctx, input: &str) -> Result<Option<std::path::PathBuf>, String> {
    if input.is_empty() {
        return Ok(None);
    }
    let path = ctx.shelf()?.resolve(input)?;
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rbxl") || ext.eq_ignore_ascii_case("rbxlx"))
        || !std::fs::symlink_metadata(&path)
            .is_ok_and(|m| m.is_file() && m.len() > 0 && m.len() <= 64 * 1024 * 1024)
        || super::shelf::is_link(&path)
    {
        return Err("Choose an ordinary workspace .rbxl or .rbxlx file up to 64 MiB.".into());
    }
    Ok(Some(path))
}

fn open_studio(ctx: &Ctx, args: &Args) -> Outcome {
    let trust_local = caps::policy(&ctx.app_root).trust_local_builds;
    let exe = studio_binary(trust_local)?;
    let input = args.str("place_file", "");
    let selected = place(ctx, input)?;
    let label = selected
        .as_ref()
        .map_or_else(|| "No place file".to_owned(), |p| p.display().to_string());
    if label.len() > 950 || label.chars().any(char::is_control) {
        return Err("Invalid place path.".into());
    }
    approval::ask(
        "Open Roblox Studio on this PC?",
        &format!(
            "{label}\nOpen trusted places only. Installed Studio plugins may run. No playtest or publish request."
        ),
    )?;
    if !caps::enabled(&ctx.app_root, Group::StudioLaunch) || selected != place(ctx, input)? {
        return Err("Permission or selection changed.".into());
    }
    let _guard = pin_studio(&exe, trust_local)?;
    let mut cmd = super::proc::Cmd::new(exe.clone(), exe.parent().ok_or("No Studio folder.")?);
    if let Some(path) = selected {
        cmd = cmd.arg(path.into_os_string());
    }
    let pid = super::proc::launch(&cmd)?;
    Ok(Output::Json(
        json!({"launch_requested":true,"pid":pid,"place_loaded_verified":false}),
    ))
}

pub(super) const LAUNCH: &[Tool] = &[Tool {
    name: "roblox_open_studio",
    description: "Request a local owner-approved launch of pinned Roblox Studio, optionally with a trusted .rbxl or .rbxlx from a workspace. Use the full path or ProjectName/folder/file.rbxlx. No load acknowledgement, playtest or publishing.",
    effect: Effect::Write,
    group: Some(Group::StudioLaunch),
    open_world: true,
    schema: || json!({"place_file":{"type":"string","maxLength":512,"default":""}}),
    required: &[],
    run: open_studio,
}];

#[test]
fn launch_requires_a_separate_switch_and_approval() {
    let f = super::testkit::Fixture::new();
    caps::set(&f.ctx.app_root, Group::Studio, true).unwrap();
    assert!(
        f.call("roblox_open_studio", json!({}))
            .err()
            .unwrap()
            .contains("turned off")
    );
    caps::set(&f.ctx.app_root, Group::StudioLaunch, true).unwrap();
    f.write("Demo/test.rbxlx", b"<roblox/>");
    for bad in ["../demo.rbxl", "Demo/nope.rbxlx", "Demo/script.lua"] {
        assert!(place(&f.ctx, bad).is_err());
    }
    approval::test_answer(false);
    assert_eq!(
        f.call(
            "roblox_open_studio",
            json!({"place_file":"Demo/test.rbxlx"})
        )
        .err()
        .unwrap(),
        approval::REFUSED
    );
}

#[test]
#[ignore = "requires this Windows Studio version; no launch"]
fn real_installed_studio_pin() {
    let exe = studio_binary(false).unwrap();
    let _guard = pin_studio(&exe, false).unwrap();
    assert!(crate::studio_inspect::helper_present());
}

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "roblox_studio_status",
        description: "Opt-in Roblox Studio session count. Each call asks the owner for a local yes, then runs the pinned installed Studio MCP helper once. Returns only an aggregate session count, or an honest 'unavailable'. Never returns session names, paths, project data or plugin information, and never starts Roblox Studio.",
        effect: Effect::Read,
        group: Some(Group::Studio),
        open_world: true,
        schema: || json!({}),
        required: &[],
        run: status,
    },
    Tool {
        name: "roblox_studio_windows",
        description: "Read-only count of visible Roblox Studio windows on this PC (and how many are minimized). Aggregate numbers only: no window titles, project names or process details.",
        effect: Effect::Read,
        group: Some(Group::Studio),
        open_world: true,
        schema: || json!({}),
        required: &[],
        run: windows,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, check_args, testkit::Fixture};
    use std::cell::Cell;

    fn run(f: &Fixture, tool: &Tool) -> Outcome {
        call(tool, &f.ctx, &check_args(tool, Some(&json!({}))).unwrap())
    }
    fn json_of(outcome: Outcome) -> serde_json::Value {
        match outcome.unwrap() {
            Output::Json(v) => v,
            _ => panic!("expected json"),
        }
    }
    fn win(exe: Option<&str>, minimized: bool) -> Win {
        Win {
            exe: exe.map(str::to_owned),
            minimized,
        }
    }

    #[test]
    fn table_is_read_only_studio_gated_and_takes_no_arguments() {
        let names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(names, ["roblox_studio_status", "roblox_studio_windows"]);
        for t in TOOLS {
            assert_eq!(t.effect, Effect::Read);
            assert_eq!(t.group, Some(Group::Studio));
            assert!(t.required.is_empty());
            assert!((t.schema)().as_object().unwrap().is_empty());
            assert!(check_args(t, Some(&json!({"title": "x"}))).is_err());
        }
    }

    #[test]
    fn both_tools_are_refused_while_the_group_is_off() {
        let f = Fixture::new();
        approval::test_answer(true);
        for t in TOOLS {
            assert!(
                run(&f, t).err().unwrap().contains("turned off"),
                "{}",
                t.name
            );
        }
    }

    #[test]
    fn status_without_a_local_yes_is_refused_before_any_helper_runs() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Studio, true).unwrap();
        approval::test_answer(false);
        assert_eq!(run(&f, &TOOLS[0]).err().unwrap(), approval::REFUSED);
    }

    #[test]
    fn status_reports_only_a_count_after_group_and_confirmation() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Studio, true).unwrap();
        let asked = Cell::new(0);
        let v = json_of(status_core(
            &f.ctx,
            || {
                asked.set(asked.get() + 1);
                Ok(())
            },
            || Ok(ListResult::Count(2)),
        ));
        assert_eq!(asked.get(), 1);
        assert_eq!(v["available"], true);
        assert_eq!(v["sessionCount"], 2);
        assert!(!v.to_string().to_lowercase().contains("plugin"));
        assert!(
            v.as_object()
                .unwrap()
                .keys()
                .all(|k| ["available", "sessionCount", "note"].contains(&k.as_str()))
        );
    }

    #[test]
    fn status_is_honest_when_there_is_no_reliable_count() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Studio, true).unwrap();
        let v = json_of(status_core(
            &f.ctx,
            || Ok(()),
            || Ok(ListResult::CountUnavailable),
        ));
        assert_eq!(v["available"], false);
        assert!(v.get("sessionCount").is_none());
        for (err, reason) in [
            (Error::Busy, "busy"),
            (Error::TimedOut, "timed_out"),
            (Error::CleanupFailed, "disabled_until_restart"),
            (Error::HelperUnavailable, "helper_unavailable"),
            (Error::HelperNotPinned, "helper_unavailable"),
            (Error::InvalidResponse, "helper_error"),
        ] {
            let v = json_of(status_core(&f.ctx, || Ok(()), move || Err(err)));
            assert_eq!(v["available"], false);
            assert_eq!(v["reason"], reason);
            assert!(v.get("sessionCount").is_none());
        }
    }

    #[test]
    fn status_rechecks_the_group_after_the_prompt_and_never_runs_the_helper_if_it_is_off() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Studio, true).unwrap();
        let err = status_core(
            &f.ctx,
            || caps::set(&f.ctx.app_root, Group::Studio, false),
            || panic!("helper must not run"),
        )
        .err()
        .unwrap();
        assert!(err.contains("turned off"));
    }

    #[test]
    fn status_does_not_prompt_when_the_group_is_off() {
        let f = Fixture::new();
        let err = status_core(
            &f.ctx,
            || panic!("must not prompt"),
            || panic!("helper must not run"),
        )
        .err()
        .unwrap();
        assert!(err.contains("turned off"));
    }

    #[test]
    fn a_declined_prompt_stops_before_the_helper() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Studio, true).unwrap();
        let err = status_core(
            &f.ctx,
            || Err(approval::REFUSED.into()),
            || panic!("helper must not run"),
        )
        .err()
        .unwrap();
        assert_eq!(err, approval::REFUSED);
    }

    #[test]
    fn only_ordinary_visible_top_level_windows_qualify() {
        assert!(top_level(true, false, false, false));
        assert!(!top_level(false, false, false, false));
        assert!(!top_level(true, true, false, false));
        assert!(!top_level(true, false, true, false));
        assert!(!top_level(true, false, false, true));
    }

    #[test]
    fn tally_counts_studio_by_program_name_and_never_guesses_at_unknown_programs() {
        let t = tally(&[
            win(Some("RobloxStudioBeta.exe"), false),
            win(Some("robloxstudiobeta.EXE"), true),
            win(Some("notepad.exe"), false),
            win(None, false),
            win(None, true),
        ]);
        assert_eq!((t.studio, t.minimized, t.uninspectable), (2, 1, 2));
        let t = tally(&[]);
        assert_eq!((t.studio, t.minimized, t.uninspectable), (0, 0, 0));
    }

    #[test]
    fn windows_returns_aggregates_only_and_reports_an_incomplete_scan_as_unavailable() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Studio, true).unwrap();
        let v = json_of(windows_core(&f.ctx, || {
            Some(vec![
                win(Some("RobloxStudioBeta.exe"), true),
                win(None, false),
            ])
        }));
        assert_eq!(v["available"], true);
        assert_eq!(v["windowCount"], 1);
        assert_eq!(v["minimizedCount"], 1);
        assert_eq!(v["uninspectableWindows"], 1);
        assert!(v.as_object().unwrap().keys().all(|k| {
            [
                "available",
                "windowCount",
                "minimizedCount",
                "uninspectableWindows",
                "note",
            ]
            .contains(&k.as_str())
        }));
        let v = json_of(windows_core(&f.ctx, || None));
        assert_eq!(v["available"], false);
        assert!(v.get("windowCount").is_none());
    }

    #[test]
    fn windows_does_not_scan_when_the_group_is_off() {
        let f = Fixture::new();
        let err = windows_core(&f.ctx, || panic!("must not scan"))
            .err()
            .unwrap();
        assert!(err.contains("turned off"));
    }
}
