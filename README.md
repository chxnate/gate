# Gate

Ultra-lightweight, native x64 Windows **Model Context Protocol (MCP)** server and desktop control panel written in pure Rust — **zero Electron, zero WebView2, zero Node or Python runtime required.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-6366f1.svg)](#build--verification)

---

## Why Gate?

Most local MCP bridges wrap Chromium, Node.js, or Python runtimes and consume 200–600 MB of RAM just sitting idle. **Gate** is a single self-contained native Windows binary built with Rust, Win32, GDI+, Axum, and Tokio:

- **Tiny RAM Footprint:** ~`4–6 MB` private RAM for the MCP server and ~`4–5 MB` private RAM for the UI—plus automatic **Tray RAM Hibernation** (releases cached views, slows polling, and trims working-set memory whenever minimized or closed to the system tray).
- **Safe by Default, Full Access When You Want It:** Starts completely locked down. Pick from 4 local-only **Security Profiles** (`Safe`, `Developer`, `Power User`, `Full Access`) or toggle any of the 23 permission groups directly. No MCP client can ever escalate its own permissions.
- **Persistent Owner Choices:** Every profile, group toggle, **Trust Updated Studio & Local Builds** switch, and **Auto-Approve Actions** switch is saved locally and remembered across restarts until you turn it off again.
- **Modern Native Windows UI:** Anti-aliased GDI+ canvas with embedded **Inter 4.1** dark-mode typography (grayscale grid-fit AA, zero ClearType color fringing), Per-Monitor DPI v2 scaling, custom indigo bridge icon, 4 clean tabs (**Home**, **Permissions**, **Activity**, **Settings**), 1-click **Copy MCP JSON**, and single-instance window focus.
- **Hardened Local Workspace:** Windows Credential Manager bearer token vault, clipboard-history & cloud-sync exclusion when copying tokens, symlink/junction escape rejection, credential-file guards, and automatic local undo history.

---

## Security Profiles

Only the local owner on the PC can switch profiles or toggle switches (via **Home**, **Permissions**, or the system tray):

| Profile | Scope | Best for |
| --- | --- | --- |
| **Safe (Lockdown)** *(default)* | All optional tool groups off. Strictly scoped workspace files only. | First run, untrusted clients, instant lockdown |
| **Developer** | Static diagnostics, reviewed Git/GitHub actions, local branches, dev jobs, public web reads, previews, process stats | Daily AI coding workflows |
| **Power User** | Developer + desktop helpers, local browser tabs, GitHub account, skill imports, and creator tool packs (Roblox/Rojo/Blender/Engines) | Full local workstation automation |
| **Full Access** | All active groups enabled, including PowerShell commands and project `.env` reads/edits (requires explicit confirmation dialog) | Trusted AI workflows needing full local access |

### Persistent Local Switches (Home Tab)
- **Trust Updated Studio & Local Builds:** Automatically locates and verifies your latest local Roblox Studio (`StudioMCP.exe` / `RobloxStudioBeta.exe`) and Rojo builds under standard local install paths so auto-updates never lock you out—while still rejecting symlinks and arbitrary paths.
- **Auto-Approve Actions (No Popups):** Skips per-action Windows confirmation dialogs for enabled groups until you toggle it off again.

---

## Quick Connect (MCP Client JSON)

Open **Home** and click **Copy MCP JSON**, then click **Copy Token** and paste your bearer token from Windows Credential Manager into the placeholder:

```json
{
  "mcpServers": {
    "gate": {
      "url": "http://127.0.0.1:47853/mcp",
      "headers": {
        "Authorization": "Bearer <paste-token-from-Copy-Token>"
      }
    }
  }
}
```

### Configuration Environment Variables (Optional)

| Variable | Purpose | Default |
| --- | --- | --- |
| `PCBRIDGE_STAGE_HOST` | Hostname enforced on incoming staging/tunnel requests (e.g. `gate.yourdomain.com`) | `bridge.example.invalid` |
| `PCBRIDGE_PUBLIC_URL` | Full MCP URL shown in the dashboard and copied by **Copy URL** / **Copy MCP JSON** | `http://127.0.0.1:47853/mcp` |
| `PCBRIDGE_PROJECTS_DIR` | Optional parent folder for multi-project discovery (`--onedrive-projects`) | `%USERPROFILE%\Documents\Projects` |

---

## Launch Modes

| Mode | Command | Loopback Port & Path | Access |
| --- | --- | --- | --- |
| **Desktop UI + Local** | `gate.exe` | `127.0.0.1:47844` `/mcp` | Local status & workspace listing + tray control panel |
| **Status Stage** | `gate.exe --token-stage` | `127.0.0.1:47845` `/mcp` | Status only |
| **Read-Only Projects** | `gate.exe --token-stage-projects` | `127.0.0.1:47846` `/project-mcp` | Read-only scoped projects |
| **Unified Proposals** | `gate.exe --token-stage-unified` | `127.0.0.1:47847` `/mcp` | Read-only projects + edit proposals |
| **Full Scoped Edit Server** | `gate.exe --token-stage-edit [--unattended] [--projects-in "<dir>"]` | `127.0.0.1:47853` `/mcp` | Full 87-tool catalog gated by your local Security Profile |

Up to **15 concurrent compatibility tool calls** run in parallel with per-destination write locking, bounded Tokio blocking pools, cached permission bitmasks, and pre-compiled tool schemas.

---

## Build & Verification

Requires Windows 10/11 x64 and a stable Rust toolchain (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`):

```powershell
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --test-threads=1
cargo build --locked --release
.\target\release\gate.exe --check-catalogs
```

`--check-catalogs` exits `0` when all compiled local, status, project, proposal, and edit tool catalogs match contract checks.

---

## License & Attribution

- **Source Code:** Free and open source under the [MIT License](LICENSE).
- **Bundled UI Font:** [Inter 4.1](assets/fonts/INTER-OFL-LICENSE.txt) under the SIL Open Font License 1.1.
- **Security Policy:** See [SECURITY.md](SECURITY.md) for the threat model and vulnerability reporting.
