# Bridge 4 project workspace

This describes the candidate build. It does not mean the build has been deployed.

Open the same launcher: dist/PC Bridge 4/PC Bridge 4.exe. Use **Open project workspace** (Overview or Modules) to open `%LOCALAPPDATA%\PCBridge4\workspace\Projects` in Explorer. There is no folder picker in the window and no setting that lets a client switch to another directory.

## What is exposed, by mode

- **Local mode** (127.0.0.1:47844): `bridge_status` and `workspace_list` only. Names, no file contents.
- **Staging, read-only project profile** (`/project-mcp`): bounded listing and read-only text inspection of approved source files. Status URL (`/mcp`) and its token handle status only.
- **Staging, edit profile** (`--token-stage-edit`): the above plus scoped project edits and compatibility tools that operate within locally configured roots, plus a separate app-owned text library and shared plan (edits made by the compatibility file tools are recorded for undo). Tools in a permission group refuse calls until the owner turns that group on in Modules > Tool permissions (this PC only, all off by default). Editing clients can overwrite project files without a local prompt. Review access before pairing. Permanent file deletion and library deletion require local approval.

Files are rejected if they are unapproved or linked. Put only approved project copies or source files in Projects, and no secrets or private data: the server cannot guarantee that arbitrary source contains no secrets. Bridge 4 app files, settings and credentials stay protected.

## Optional approved external folder

One folder can be approved locally with `--approve-project-root <folder>` and cleared with `--clear-approved-project-root`. The edit profile then shows it as `ApprovedProject`. It is read-only, limited to source/doc folders and standard root docs, and cannot be edited through the bridge.

## Modules page

- **Tool permissions** (a menu of checkboxes; the panel header shows "App and account tools: all off" or the groups that are on).
- **workspace_list**: local name listing only.
- **Project access / workspace only**: pairing does not authorize changes to arbitrary files on this PC.

## Changes page

Recent file changes recorded for undo, newest 50, refreshed automatically every few seconds while the page is open. View only: file contents are never shown and paths are shown workspace-relative. Click a row to pin it by ID, then **Copy change ID**. **Refresh list** rereads it. The window does not undo: ask the connected client to run `undo_change` with that exact ID. Changes made by `run_command` are not tracked.

## Log page

A live page (UTC, auto-refresh) of local dashboard actions and recent project staging outcomes. It does not display credentials, filenames or file contents. The application needs no CMD window or other runtime dependency.
