//! Bounded Explorer folder opening for PC Bridge 4.
//! Restricted strictly to ordinary folders inside the default Projects root.
//! Refuses URLs, files, shortcuts, executables, external roots, UNC paths, and switches.
//! Rechecks folder validity after owner approval and launches Explorer directly via ShellExecuteW.

use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval,
    shelf::{LINKED, OUTSIDE, PROTECTED, Shelf, is_link, name_ok},
};
use serde_json::json;
use std::{
    fs,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};

const REPARSE: u32 = 0x400;

/// Validate and resolve target strictly into an ordinary directory within default Projects root.
fn validate_target(shelf: &Shelf, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("A target folder inside the default Projects root is required.".into());
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
    {
        return Err(
            "Path must be relative to the default Projects root without prefixes or drives.".into(),
        );
    }
    if trimmed
        .split_whitespace()
        .any(|tok| tok.starts_with('/') || tok.starts_with('-'))
    {
        return Err("Command switches or arguments are not allowed.".into());
    }

    let default_root = shelf.root();
    let resolved = shelf.resolve(trimmed)?;

    if !resolved.starts_with(default_root) {
        return Err("Target must be inside the default Projects root.".into());
    }

    let rel = resolved.strip_prefix(default_root).map_err(|_| OUTSIDE)?;
    for part in rel.iter() {
        if !name_ok(&part.to_string_lossy()) {
            return Err(PROTECTED.into());
        }
    }

    let meta =
        fs::symlink_metadata(&resolved).map_err(|_| format!("Folder not found: {trimmed}"))?;
    if !meta.is_dir() {
        return Err(format!(
            "{trimmed} is a file or non-folder; only folders can be opened."
        ));
    }
    if is_link(&resolved) || (meta.file_attributes() & REPARSE != 0) {
        return Err(LINKED.into());
    }

    Ok(resolved)
}

#[cfg(not(test))]
fn launch_explorer(dir: &Path) -> Result<(), String> {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt, ptr::null};
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};

    let path_wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let verb_wide: Vec<u16> = OsStr::new("explore").encode_wide().chain(Some(0)).collect();

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_wide.as_ptr(),
            path_wide.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) > 32 {
        Ok(())
    } else {
        Err("Windows Explorer could not be opened for this folder.".into())
    }
}

#[cfg(test)]
fn launch_explorer(_dir: &Path) -> Result<(), String> {
    Ok(())
}

fn open_folder(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let target = args.str("target", "");
    let resolved = validate_target(&shelf, target)?;
    let display_path = shelf.rel(&resolved);
    let detail = format!(
        "Open Windows Explorer at folder:\n{}\n\nOnly the folder view will open. No files or scripts will execute.",
        resolved.display()
    );

    approval::ask("Open folder in Windows Explorer:", &detail)?;

    let rechecked = validate_target(&shelf, target)?;
    if rechecked != resolved || !super::caps::enabled(&ctx.app_root, Group::Desktop) {
        return Err("Target folder changed during approval; open cancelled.".into());
    }

    launch_explorer(&rechecked)?;

    Ok(Output::Json(json!({
        "opened": true,
        "folder": display_path,
        "note": "Folder opened in Windows Explorer. No programs or scripts were executed."
    })))
}

pub(super) const TOOLS: &[Tool] = &[Tool {
    name: "open_path",
    description: "Open an ordinary folder inside the default Projects root in Windows Explorer. Requires desktop permission and interactive owner approval. Never opens files, executables, URLs, or external roots.",
    effect: Effect::Write,
    group: Some(Group::Desktop),
    open_world: true,
    schema: || {
        json!({
            "target": {
                "type": "string",
                "description": "Relative path to an ordinary folder inside the Projects root.",
                "maxLength": 500
            }
        })
    },
    required: &["target"],
    run: open_folder,
}];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, caps, check_args, testkit::Fixture};

    fn call_tool(f: &Fixture, args: serde_json::Value) -> Outcome {
        let tool = TOOLS.iter().find(|t| t.name == "open_path").unwrap();
        call(tool, &f.ctx, &check_args(tool, Some(&args))?)
    }

    #[test]
    fn tool_properties_and_desktop_group() {
        let tool = &TOOLS[0];
        assert_eq!(tool.name, "open_path");
        assert_eq!(tool.group, Some(Group::Desktop));
        assert_eq!(tool.effect, Effect::Write);
        assert!(tool.open_world);
    }

    #[test]
    fn opens_ordinary_folder_when_enabled() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Desktop, true).unwrap();
        f.write("subfolder/file.txt", b"content");

        approval::test_answer(false);
        assert!(call_tool(&f, json!({"target":"subfolder"})).is_err());
        approval::test_answer(true);
        let res = call_tool(&f, json!({"target": "subfolder"})).unwrap();
        match res {
            Output::Json(v) => {
                assert_eq!(v["opened"], true);
                assert_eq!(v["folder"], "subfolder");
            }
            _ => panic!("Expected json output"),
        }
    }

    #[test]
    fn rejects_files_and_invalid_paths() {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Desktop, true).unwrap();
        f.write("my_file.txt", b"plain text");

        assert!(call_tool(&f, json!({"target": "my_file.txt"})).is_err());
        assert!(call_tool(&f, json!({"target": ""})).is_err());
        assert!(call_tool(&f, json!({"target": "does_not_exist"})).is_err());
        assert!(call_tool(&f, json!({"target": "../outside"})).is_err());
        assert!(call_tool(&f, json!({"target": "/select,my_file.txt"})).is_err());
        assert!(call_tool(&f, json!({"target": "--switch"})).is_err());
        assert!(call_tool(&f, json!({"target": "https://example.com"})).is_err());
        assert!(call_tool(&f, json!({"target": "C:\\Windows"})).is_err());
    }

    #[test]
    fn disabled_when_permission_off() {
        let f = Fixture::new();
        f.write("subfolder/file.txt", b"content");
        let err = call_tool(&f, json!({"target": "subfolder"})).err().unwrap();
        assert!(err.contains("turned off"));
    }
}
