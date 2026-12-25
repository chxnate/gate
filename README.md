# Gate MCP

Ultra-lightweight, native Windows x64 **Model Context Protocol (MCP)** server and desktop control panel written in pure Rust — **zero Electron, zero WebView2, zero Node.js or Python runtime required.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Font: Inter 4.1 OFL](https://img.shields.io/badge/Font-Inter%204.1%20OFL-6366f1.svg)](assets/fonts/INTER-OFL-LICENSE.txt)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-10b981.svg)](https://github.com/chxnate/gate/releases)
[![Release: v1.0.0](https://img.shields.io/badge/Release-v1.0.0-6366f1.svg)](https://github.com/chxnate/gate/releases/tag/v1.0.0)

<p align="center">
  <img src="docs/screenshots/home.png" alt="Gate MCP Home Dashboard showing live status, Security Levels, persistent local owner toggles, and Quick Connect MCP JSON" width="880">
</p>

---

## Why Gate MCP?

Most local MCP bridges wrap Chromium, Electron, Node.js, or Python runtimes and burn 200–600 MB of RAM just sitting idle. **Gate MCP** compiles to a single self-contained native Windows binary (`~8.3 MB`) built with Rust, Win32, dynamic GDI+, Axum, and Tokio:

- **Ultra-Low RAM Footprint:** ~`4–6 MB` private working RAM for the headless MCP server (headless processes never load GDI+ or UI fonts) and automatic **Tray RAM Hibernation** for the desktop UI (closing or minimizing releases cached views, slows polling to 3s, and trims working-set memory via `SetProcessWorkingSetSizeEx`).
- **Safe by Default, Full Access When You Want It:** Launches in **Safe (Lockdown)** mode with all **22 active optional tool groups** turned off. Switch between 4 local-only **Security Levels** (`Safe`, `Developer`, `Power User`, `Full Access`) or toggle individual tool groups on/off directly. **No remote MCP client can ever escalate its own permissions.**
- **Persistent Owner Choices:** Every Security Level, group toggle, **Trust Updated Studio & Local Builds** switch, and **Auto-Approve Actions** switch is saved locally (`settings/tool-permissions.json`, `settings/owner-policy.json`) and remembered across restarts until you flip it back.
- **Native Windows 11 Craft:** Anti-aliased GDI+ vector UI with embedded **Inter 4.1** typography (`Medium`, `SemiBold`, `Bold`, grayscale grid-fit antialiasing with zero ClearType color fringing), Per-Monitor DPI v2 scaling, dark DWM titlebar, custom indigo bridge icon, 4 clean tabs (**Home**, **Permissions**, **Activity**, **Settings**), 1-click **Copy MCP JSON**, and single-instance window restore.
- **Hardened Local Security:** Bearer tokens stored in **Windows Credential Manager**, clipboard history & cloud-sync exclusion when copying tokens, symlink/junction/reparse-point rejection on workspace boundaries, sensitive credential-file guards (`.env`, `.ssh`, private keys), and undo-tracked file changes.

---

## Screenshots

<table>
  <tr>
    <td width="50%">
      <strong>Home — Security Levels &amp; Quick Connect</strong><br>
      <img src="docs/screenshots/home.png" alt="Gate MCP Home tab">
    </td>
    <td width="50%">
      <strong>Permissions — 22 Granular Tool Groups</strong><br>
      <img src="docs/screenshots/permissions.png" alt="Gate MCP Permissions tab">
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Activity — Undo History &amp; Live Event Log</strong><br>
      <img src="docs/screenshots/activity.png" alt="Gate MCP Activity tab">
    </td>
    <td width="50%">
      <strong>Settings — Loopback, Workspace &amp; Tray RAM</strong><br>
      <img src="docs/screenshots/settings.png" alt="Gate MCP Settings tab">
    </td>
  </tr>
</table>

---

## Security Levels & Local Owner Policies

Only the local owner sitting at the Windows PC can switch profiles or toggle switches (via **Home**, **Permissions**, or the system tray):

| Profile | Scope | Best for |
| --- | --- | --- |
| **Safe (Lockdown)** *(default)* | All 22 optional tool groups **OFF**. Strictly scoped workspace listing/files only. | First run, untrusted clients, instant lockdown |
| **Developer** | Static diagnostics, reviewed Git/GitHub actions, local branches, restricted dev jobs, bounded web reads, image/layout previews, process stats | Daily AI coding workflows |
| **Power User** | Developer + desktop helpers, local HTML reader tabs, GitHub account, text-only skill imports, and creator packs (Roblox Studio/Rojo/VFX, Blender) | Full local workstation automation |
| **Full Access** | All active tool groups enabled, including PowerShell commands and project `.env` reads/edits (requires explicit Windows confirmation dialog) | Trusted workflows needing unrestricted local access |

### Persistent Local Switches (Home Tab)
- **Trust Updated Studio & Local Builds:** Automatically locates and verifies your newest local Roblox Studio (`StudioMCP.exe` / `RobloxStudioBeta.exe`) and local Rojo builds under standard local install paths so auto-updates never lock you out—while continuing to reject symlinks and untrusted locations.
- **Auto-Approve Actions (No Popups):** Skips per-action Windows confirmation dialogs for groups you have already enabled, until you toggle it off again.

---

## Quick Start

### Option 1: Download Prebuilt Windows x64 Binary
1. Download `gate-v1.0.0-windows-x64.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/chxnate/gate/releases/latest).
2. Verify the checksum:
   ```powershell
   Get-FileHash .\gate-v1.0.0-windows-x64.zip -Algorithm SHA256
   ```
3. Extract and launch `gate.exe` for the desktop control panel (and `gate.exe --token-stage-edit` for the full scoped MCP server).

### Option 2: Build from Source
Requires Windows 10/11 x64 and a stable Rust toolchain (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`):

```powershell
git clone https://github.com/chxnate/gate.git
cd gate
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --test-threads=1
cargo build --locked --release
.\target\release\gate.exe --check-catalogs
```

`--check-catalogs` exits `0` when every compiled local, status, project, proposal, and edit tool catalog passes contract verification.

---

## Connect an MCP Client

Open **Home**, click **Copy MCP JSON**, then click **Copy Token** to copy your bearer token from Windows Credential Manager into the placeholder:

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

Works with Claude Desktop, Cursor, T3 Code, Windsurf, and any HTTP Streamable / JSON-RPC MCP client supporting bearer headers. See [docs/PAIRING.md](docs/PAIRING.md) and [docs/PROJECT-WORKSPACE.md](docs/PROJECT-WORKSPACE.md) for detailed pairing and workspace guides.

---

## Launch Modes & Environment Variables

| Mode | Command | Default Loopback | Access |
| --- | --- | --- | --- |
| **Desktop Control Panel + Local** | `gate.exe` | `127.0.0.1:47844/mcp` | Local status & workspace listing + tray UI |
| **Status Stage** | `gate.exe --token-stage` | `127.0.0.1:47845/mcp` | Health & capability status only |
| **Read-Only Projects** | `gate.exe --token-stage-projects` | `127.0.0.1:47846/project-mcp` | Read-only scoped project inspection |
| **Unified Proposals** | `gate.exe --token-stage-unified` | `127.0.0.1:47847/mcp` | Read-only projects + reviewable edit proposals |
| **Full Scoped Edit Server** | `gate.exe --token-stage-edit [--unattended] [--projects-in "<dir>"]` | `127.0.0.1:47853/mcp` | Full 97-tool compatibility catalog gated by your Security Level |

| Environment Variable | Purpose | Default |
| --- | --- | --- |
| `GATE_LOCAL_PORT` | Loopback port for the local listener started by the desktop UI (`1024–65535`) | `47844` |
| `PCBRIDGE_STAGE_HOST` | Allowed `Host` header when fronted by a tunnel or reverse proxy | `bridge.example.invalid` |
| `PCBRIDGE_PUBLIC_URL` | Endpoint URL displayed on **Home** and copied by **Copy URL** / **Copy MCP JSON** | `http://127.0.0.1:47853/mcp` |
| `PCBRIDGE_PROJECTS_DIR` | Optional parent directory for multi-project discovery (`--onedrive-projects`) | `%USERPROFILE%\Documents\Projects` |

---

## Architecture & Performance

- **Zero-Allocation Hot Paths:** Permission checks hit a stat-cached `u32` bitmask (`src/compat/caps.rs`); tool dispatch and JSON schema validation hit `OnceLock`-cached tables (`src/compat/mod.rs`).
- **Concurrent Execution:** Up to **15 concurrent MCP tool calls** execute in parallel with per-destination write locking and bounded Tokio blocking thread pools (`max_blocking_threads(12/20)`, `thread_keep_alive(10s)`).
- **Dynamic GDI+ Loading:** `gdiplus.dll` and embedded Inter 4.1 fonts are loaded dynamically only in desktop UI mode (`src/ui_gfx.rs`), keeping headless MCP server processes lean.
- **Automated Verification:** 477 unit tests (`cargo test --locked -- --test-threads=1`), zero-warning `clippy`, and GitHub Actions CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

---

## Licenses & Policies

Gate MCP is **100% free and open source**:

- **Source Code:** Licensed under the **[MIT License](LICENSE)** — Copyright © 2026 Nathan Omo (`chxnate`). Free to use, study, modify, and distribute for personal or commercial use.
- **Bundled Typography:** Embeds the **[Inter 4.1](assets/fonts/INTER-OFL-LICENSE.txt)** font family (`Inter-Medium.ttf`, `Inter-SemiBold.ttf`, `Inter-Bold.ttf`) under the **SIL Open Font License 1.1**.
- **Third-Party Dependencies:** All Rust dependencies are pinned in [Cargo.lock](Cargo.lock) and use permissive open-source licenses (MIT / Apache-2.0 / Unicode-3.0).
- **Security Policy:** See [SECURITY.md](SECURITY.md) for the complete threat model and private vulnerability reporting.
- **Contributing & Changelog:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
