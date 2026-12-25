# Security Policy

## Security Model

**Gate** is **safe by default** and **strictly owner-controlled**:

- **Zero remote permission escalation:** No MCP client can toggle tool permissions, switch security profiles, enable `Trust Updated Studio & Local Builds`, toggle `Auto-Approve Actions`, or modify workspace roots. Every policy file is local-only.
- **Four Security Profiles:**
  - **Safe (Lockdown):** Default state. All 22 active optional tool groups off. Strictly bounded to approved workspace directories.
  - **Developer:** Enables coding essentials (diagnostics, reviewed Git/GitHub actions, local branches, bounded web reads, dev jobs, previews).
  - **Power User:** Adds desktop utilities, local browser tabs, GitHub account, and creator tool packs.
  - **Full Access:** Explicitly confirmed local opt-in enabling all active groups (including PowerShell commands and project `.env` reads/edits). Instant 1-click return to Safe (Lockdown) is always available from the window or system tray.
- **Credential Isolation:** Bearer tokens are stored in Windows Credential Manager under dedicated targets, excluded from Windows clipboard history and cloud sync when copied, and never written to logs or config files.
- **Filesystem Hardening:** Reparse points, junctions, symlinks, alternate data streams, and Windows device names are rejected on workspace boundaries. Sensitive credential filenames (`.env`, `.ssh`, private keys, tokens) are blocked unless explicitly enabled.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately via GitHub Security Advisories on [chxnate/gate](https://github.com/chxnate/gate/security) or via [chxnate.site](https://chxnate.site/#contact).
