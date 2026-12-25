# Gate MCP Pairing & Tray Guide

## Local vs. Scoped Edit Listener

- **Local listener** (`127.0.0.1:47844`, configurable via `GATE_LOCAL_PORT`): started/stopped from the **Home** tab or system tray. Exposes only `bridge_status` and `workspace_list` (directory names, never file contents).
- **Scoped Edit listener** (`--token-stage-edit`, default `127.0.0.1:47853/mcp`): opt-in background server process for full MCP tool catalogs gated by your local **Security Profile** and **Permissions** toggles.

## Pair an MCP Client (Home Tab)

1. Launch the scoped edit server (`gate.exe --token-stage-edit`) and open the **Gate MCP** desktop window (`gate.exe`).
2. Click **Copy MCP JSON** on **Home** to copy a ready-to-paste client configuration snippet (without exposing your secret token).
3. Click **Copy Token** to copy your dedicated bearer token from **Windows Credential Manager** (raw token, no `Bearer ` prefix). Gate MCP marks the clipboard payload to exclude it from Windows Clipboard History and cloud sync.
4. Paste the token only into a trusted MCP client's private header or token field, then copy harmless text to clear the clipboard.
5. Click **Verify Connection** to confirm the endpoint responds with a valid authenticated MCP handshake.

### Optional Custom Public Endpoint

If you front Gate MCP behind your own reverse proxy or Cloudflare Tunnel, set:

- `PCBRIDGE_STAGE_HOST` — allowed `Host` header (e.g. `gate.yourdomain.com`)
- `PCBRIDGE_PUBLIC_URL` — full MCP URL displayed in **Home** and copied by **Copy URL** / **Copy MCP JSON**

## Window & System Tray

- Closing (`X`) or minimizing hides **Gate MCP** to the Windows system tray and triggers automatic **Tray RAM Hibernation** (releases cached UI views, slows polling to 3s, and trims process working-set memory).
- Click the indigo **Gate MCP** tray icon to restore the window. Right-click for quick actions: **Open Gate MCP**, **Check local connection**, **Copy local address**, **Pause**, **Read only**, **Security Profile switching**, **Restart**, and **Stop all and exit**.
