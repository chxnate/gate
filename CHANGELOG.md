# Changelog

All notable changes to **Gate MCP** are documented in this file.

## [1.0.0] — 2026-12-25

### Added
- **Pure Rust Native Windows x64 MCP Server & Control Panel** with zero Electron, WebView2, Node.js, or Python runtime required.
- **Four Local-Only Security Profiles:** `Safe (Lockdown)` (default), `Developer`, `Power User`, and `Full Access`, plus granular switches for all 23 optional tool groups.
- **Persistent Local Owner Policies (`owner-policy.json`):**
  - `Trust Updated Studio & Local Builds` — automatically discovers and trusts updated local Roblox Studio / Rojo installs while still rejecting symlinks and untrusted paths.
  - `Auto-Approve Actions` — optionally skips confirmation popups for already-enabled groups until toggled off.
- **Native Win11 Dark Dashboard (`src/ui.rs`, `src/ui_gfx.rs`):**
  - Dynamic GDI+ anti-aliased vector canvas (headless MCP server processes never load GDI+ or UI fonts).
  - Embedded **Inter 4.1** (`Medium`, `SemiBold`, `Bold`, SIL OFL 1.1) rendered with grayscale grid-fit antialiasing and tuned dark-mode contrast.
  - Per-Monitor DPI v2 scaling, dark DWM titlebar/rounded corners, custom supersampled indigo bridge icon, 4 tabs (**Home**, **Permissions**, **Activity**, **Settings**), 1-click **Copy MCP JSON**, and single-instance window focus.
- **RAM & Hot-Path Optimizations:**
  - Automatic **Tray RAM Hibernation** (releases cached views, slows polling, and trims working-set memory via `SetProcessWorkingSetSizeEx`).
  - Stat-cached `u32` permission bitmask, `OnceLock`-cached tool lookup & schemas, bounded Tokio blocking pools, and LTO release builds (~4–6 MB private RAM).
- **Configurable Environment Variables:** `GATE_LOCAL_PORT`, `PCBRIDGE_STAGE_HOST`, `PCBRIDGE_PUBLIC_URL`, `PCBRIDGE_PROJECTS_DIR`.
- **Open-Source Licensing & Policies:** MIT License (`LICENSE`), Inter 4.1 SIL OFL 1.1 (`assets/fonts/INTER-OFL-LICENSE.txt`), `SECURITY.md`, `CONTRIBUTING.md`, and GitHub Actions CI.
