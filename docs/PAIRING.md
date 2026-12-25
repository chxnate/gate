# Bridge 4 pairing and tray

This describes the candidate build. It does not mean the build has been deployed. The old production bridge is unaffected: keep it running until your own client and workflows pass on Bridge 4.

## Local and staging are separate

- **Local** is this PC's listener (127.0.0.1:47844). Start, stop, Pause and Read-only on Control apply only to it. **Check local listener** (Connections) tests only that listener. **Copy local address** copies its address.
- **Staging** is a separate, opt-in process that must be launched on its own. Pairing uses it. Pause and Read-only do not apply to it, and the window cannot start or stop it.

## Pair a client (Overview, "Pairing / staging origin")

1. Close any earlier Bridge 4 test window before launching this build.
2. Launch the staging edit profile (`--token-stage-edit`), then open Overview.
3. **Check staging** tests the staging origin with the project edit token. Results: "Passed", "Failed" (check the running version, tools, reachability and token), or "Cannot check" (no edit token stored on this PC).
4. **Copy URL** copies your configured endpoint (set via `PCBRIDGE_PUBLIC_URL` or `PCBRIDGE_STAGE_HOST`, defaulting to `http://127.0.0.1:47853/mcp`).
5. **Copy MCP JSON** copies a ready-to-paste MCP client configuration snippet without exposing your token.
6. **Copy token** copies only the dedicated project edit token from Windows Credential Manager, as the raw token without a Bearer prefix. Paste it only into a trusted client's private Token field, never into chat. The app asks Windows to exclude it from Clipboard History and cloud sync, but other local clipboard readers are not isolated. Copy harmless text afterward to replace it.

If a client has no secure Token field, leave it unpaired rather than pasting the token elsewhere.

The edit profile includes file operations within configured roots, a shared plan, and a text library; see [project workspace](PROJECT-WORKSPACE.md). Pairing does not grant access to arbitrary files on this PC. Do not shut off the old production bridge until your required workflows pass.

## Window and tray

- **X** and **Minimize** hide the window in the tray when the tray icon is available. If it is not, X closes the window.
- Click the tray icon to restore. Right-click for: PC Bridge app, Console: bridge activity, Check local connection, MCP connection > Copy local address ("Public pairing: see Overview" is a disabled note), Pause, Read only, Settings > Bridge controls / Modules, Start bridge, Stop listener, Restart bridge, **Stop all and exit**.
- **Stop all and exit** quits the dashboard and its local listener. A staging process and the old bridge are separate and are not stopped by it.
