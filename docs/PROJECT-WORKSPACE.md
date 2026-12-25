# Gate MCP Project Workspace

Use **Open Workspace** (on **Home** or **Settings**) to open your local Projects folder in Windows Explorer. No MCP client can switch workspace roots remotely.

## Exposure by Server Mode

- **Local mode (`gate.exe`, port `47844`):** `bridge_status` and `workspace_list` only. Directory names only—no file contents.
- **Read-only project mode (`--token-stage-projects`, port `47846`, `/project-mcp`):** bounded listing and read-only text inspection of approved source files.
- **Proposal mode (`--token-stage-unified`, port `47847`, `/mcp`):** read-only project inspection plus reviewable edit proposals.
- **Scoped edit mode (`--token-stage-edit`, port `47853`, `/mcp`):** scoped project edits, undo-tracked file operations, notes, and task tracking, plus optional tool groups gated by your local **Security Profile** (`Safe`, `Developer`, `Power User`, `Full Access`). All 23 optional groups start **OFF** by default.

## Filesystem Hardening

- Symlinks, junctions, reparse points, alternate data streams, and reserved Windows device names are rejected on workspace boundaries.
- Sensitive credential files (`.env`, `.ssh`, private keys, tokens) are blocked unless you explicitly enable the **Project Secrets (.env)** group locally.
- Gate MCP's own settings, policy files, and credentials are always off-limits to MCP clients.

## Optional Approved External Folder

You can approve one read-only external folder locally via CLI:

```powershell
gate.exe --approve-project-root "C:\Path\To\Repo"
gate.exe --clear-approved-project-root
```

## Dashboard Tabs

- **Home:** Live connection status, **Copy MCP JSON** / **Copy URL** / **Copy Token**, clickable **Security Profiles**, and persistent local owner switches (**Trust Updated Studio & Local Builds**, **Auto-Approve Actions**).
- **Permissions:** Category-filtered cards with toggle switches for all 23 optional permission groups.
- **Activity:** Recent undo-tracked file changes (workspace-relative paths, no file contents, 1-click Copy Change ID for `undo_change`) and a live UTC event log.
- **Settings:** Local server controls, workspace shortcut, and real-time RAM / tray hibernation status.
