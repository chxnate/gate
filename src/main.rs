#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod benchmark;
mod bridge_activity;
mod compat;
mod core;
mod credential;
mod legacy_project_contract;
mod pairing_clipboard;
mod project_extras;
mod project_files;
mod project_legacy_list;
mod project_legacy_routes;
mod project_legacy_search;
mod project_notes;
mod project_query;
mod project_scope;
mod project_todo_model;
mod studio_inspect;
mod token_stage_check;
mod ui;
mod ui_gfx;
mod workspace;

use std::{env, fs, path::PathBuf, process::ExitCode};

fn app_root() -> Result<PathBuf, String> {
    env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|base| base.is_absolute())
        .map(|base| base.join("PCBridge4"))
        .ok_or_else(|| "Windows LocalAppData is unavailable".to_owned())
}

struct SingleInstance(windows_sys::Win32::Foundation::HANDLE);

impl SingleInstance {
    fn acquire() -> Result<Option<Self>, String> {
        use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name: Vec<u16> = r"Local\PCBridge4-Windows-Instance"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err("Could not obtain the PC Bridge 4 instance lock.".into());
        }
        let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let guard = Self(handle);
        if exists {
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                FindWindowW, PostMessageW, SW_RESTORE, SetForegroundWindow, ShowWindow,
            };
            let cls: Vec<u16> = "PCBridge4.NativeDashboard"
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let existing = unsafe { FindWindowW(cls.as_ptr(), std::ptr::null()) };
            if !existing.is_null() {
                unsafe {
                    PostMessageW(existing, ui::RESTORE_MSG, 0, 0);
                    ShowWindow(existing, SW_RESTORE);
                    SetForegroundWindow(existing);
                }
                return Ok(None);
            }
            return Err("PC Bridge 4 is already open in this Windows session.".into());
        }
        Ok(Some(guard))
    }
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

fn ensure_real_dir(path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("Could not create application folder: {e}")),
    }
    let info = fs::symlink_metadata(path)
        .map_err(|e| format!("Could not check application folder: {e}"))?;
    if !info.is_dir() || info.file_attributes() & REPARSE_POINT != 0 {
        return Err(
            "PC Bridge 4 application folders must be ordinary directories, not links.".into(),
        );
    }
    Ok(())
}

fn launch() -> Result<(), String> {
    let mode = env::args_os().nth(1);
    if mode.as_ref().is_some_and(|arg| arg == "--check-catalogs") {
        return core::verify_catalogs();
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg == "--token-stage-check")
    {
        return token_stage_check::check(&credential::read_stage()?);
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg == "--token-stage-project-check")
    {
        return token_stage_check::check_project(&credential::read_project_stage()?);
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg == "--token-stage-projects")
    {
        let root = app_root()?;
        let workspace = root.join("workspace");
        for dir in [
            &root,
            &workspace,
            &workspace.join("Projects"),
            &root.join("logs"),
        ] {
            ensure_real_dir(dir)?;
        }
        return core::run_token_stage(Some(root));
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg == "--token-stage-unified-check")
    {
        return token_stage_check::check_unified(&credential::read_project_stage()?);
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg == "--token-stage-unified")
    {
        let root = app_root()?;
        let workspace = root.join("workspace");
        for dir in [
            &root,
            &workspace,
            &workspace.join("Projects"),
            &root.join("logs"),
        ] {
            ensure_real_dir(dir)?;
        }
        return core::run_unified_stage(root);
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg == "--token-stage-edit-check")
    {
        return token_stage_check::check_edit(&credential::read_project_edit()?);
    }
    if mode.as_ref().is_some_and(|arg| arg == "--check-project-collection") {
        let root = app_root()?;
        compat::shelf::launch_projects(&root, env::args_os().skip(2))?;
        compat::shelf::enable_collection(&root)?;
        return compat::check_collection(&root);
    }
    if mode.as_ref().is_some_and(|arg| arg == "--token-stage-edit") {
        let root = app_root()?;
        let workspace = root.join("workspace");
        for dir in [
            &root,
            &workspace,
            &workspace.join("Projects"),
            &root.join("logs"),
            &root.join("settings"),
        ] {
            ensure_real_dir(dir)?;
        }
        let mut flags = env::args_os().skip(2).peekable();
        if flags.next_if(|arg| arg == "--unattended").is_some() {
            compat::approval::enable_unattended();
        }
        let collection = flags.next_if(|arg| arg == "--onedrive-projects").is_some();
        if flags.next_if(|arg| arg == "--auto-projects").is_some() {
            compat::shelf::enable_auto_projects();
        }
        compat::shelf::launch_projects(&root, flags)?;
        if collection { compat::shelf::enable_collection(&root)?; }
        return core::run_unified_edit_stage(root, true);
    }
    if mode.as_ref().is_some_and(|arg| arg == "--token-stage") {
        return core::run_token_stage(None);
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg == "--approve-project-root")
    {
        let mut args = env::args_os().skip(2);
        let folder = args
            .next()
            .map(PathBuf::from)
            .ok_or("An exact locally approved folder path is required.")?;
        if args.next().is_some() {
            return Err("Supply only one locally approved folder.".into());
        }
        let root = app_root()?;
        ensure_real_dir(&root)?;
        ensure_real_dir(&root.join("settings"))?;
        project_scope::validate_folder(&folder)?;
        return project_scope::save(&root, Some(&folder));
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg == "--clear-approved-project-root")
    {
        let root = app_root()?;
        ensure_real_dir(&root)?;
        ensure_real_dir(&root.join("settings"))?;
        return project_scope::save(&root, None);
    }
    if mode
        .as_ref()
        .is_some_and(|arg| arg != "--self-test" && arg != "--benchmark")
    {
        return Err("Unrecognized PC Bridge 4 launch option.".into());
    }
    let Some(_instance) = SingleInstance::acquire()? else {
        return Ok(());
    };
    let root = app_root()?;
    let workspace = root.join("workspace");
    for dir in [
        &root,
        &workspace,
        &workspace.join("Projects"),
        &root.join("logs"),
        &root.join("settings"),
    ] {
        ensure_real_dir(dir)?;
    }
    let controller = core::Controller::new(root.clone(), workspace)?;
    if mode.as_ref().is_some_and(|arg| arg == "--benchmark") {
        return benchmark::run(controller, &root).map(|_| ());
    }
    if mode.as_ref().is_some_and(|arg| arg == "--self-test") {
        return local_smoke(controller);
    }
    ui::run(controller)
}

fn local_smoke(controller: core::Controller) -> Result<(), String> {
    controller.start()?;
    let result = (|| {
        controller.check_local()?;
        controller.set_paused(true);
        if !controller.snapshot().paused {
            return Err("Pause state was not applied".into());
        }
        controller.set_paused(false);
        // Do not change the owner preference during a smoke test.
        controller.restart()?;
        controller.check_local()?;
        Ok(())
    })();
    controller.stop();
    if controller.snapshot().running {
        return Err("Listener did not stop".into());
    }
    result
}

fn main() -> ExitCode {
    match launch() {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            if env::args_os().nth(1).is_some() {
                eprintln!("PC Bridge 4 local check failed: {problem}");
                return ExitCode::FAILURE;
            }
            use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
            let message: Vec<u16> = problem.encode_utf16().chain(Some(0)).collect();
            let title: Vec<u16> = "PC Bridge 4".encode_utf16().chain(Some(0)).collect();
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    message.as_ptr(),
                    title.as_ptr(),
                    MB_OK | MB_ICONERROR,
                );
            }
            ExitCode::FAILURE
        }
    }
}
