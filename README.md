# Local PC MCP Server (`local-pc-mcp`)

[English](README.md) | [简体中文](README_ZH.md)

Give **Gemini Web / Desktop App** (and local `stdio` MCP clients) controlled, sandboxed access to your local Windows & WSL workspace — including code reading, search, patching, hardware/GPU monitoring, allowlisted command execution, and long-running background tasks — backed by a **self-hosted OAuth 2.1 + PKCE + Dynamic Client Registration (DCR)** server and **Tailscale Funnel** permanent HTTPS endpoint.

---

## Architecture

```mermaid
flowchart LR
    G["Gemini Web / App<br/>(Custom MCP App)"]
    T["Tailscale Funnel /<br/>Cloudflare Tunnel<br/>(Public HTTPS)"]
    O["Self-Hosted OAuth 2.1<br/>PKCE + DCR + /local-approve<br/>(127.0.0.1:8765)"]
    S["Security Sandbox<br/>Path Jail · Allowlist ·<br/>Self-Mod Guard · Kill Switch"]
    PC["Local Windows PC & WSL<br/>Files · Git · Python · GPU · Tasks"]

    G -- "HTTPS + Bearer Token" --> T
    T -- "Loopback Proxy" --> O
    O -- "Verified Request" --> S
    S -- "Allowed & Audited" --> PC
```

---

## Security Defenses

1. **Path Jail**: Every file operation and command `cwd` is resolved via `Path.resolve()` and strictly confined to `workspace.allowed_roots` in `config.yaml`, blocking `../` traversal and symlink/junction escapes.
2. **Sensitive File & Self-Modification Protection**: Hard-blocks `.ssh`, `.gnupg`, `.aws`, `.kube`, browser profiles, `.env*`, `*.pem`, `*.key`, `id_rsa*`, and `oauth_state.*`. Also prevents MCP tools from modifying `server.py`, `security.py`, `auth.py`, `config.yaml`, `tools/`, or `scripts/`.
3. **Shell-Free Allowlisted Execution**: Uses `subprocess.run(..., shell=False)` with separate Windows and WSL binary allowlists, blocks dangerous flags/subcommands (`--force`, `git reset --hard`, `rm -rf`, etc.), and applies head+tail truncation to oversized outputs.
4. **Physical Kill Switch**: Double-click `scripts\toggle_kill_switch.bat` (or create `~/.mcp_kill_switch`) to immediately block all write and execution tools while keeping `manage_background_task(action="kill")` active for emergency process termination.
5. **Self-Hosted OAuth 2.1 + PKCE + DCR**: Listens only on `127.0.0.1:8765`. First-time connection opens `/local-approve` in your browser and requires your locally generated `MCP_AUTH_PASSPHRASE` (stored in `.env.local`). Includes RFC 6749 Basic Auth `/token` compatibility and sliding refresh tokens tailored for Gemini's OAuth client.
6. **Redacted Audit Logging**: All tool calls and OAuth events are logged to `logs/audit.jsonl` with automatic redaction of tokens, secrets, passphrases, and large file bodies.

---

## Available Tools

| Tier | Tool | Description |
| :--- | :--- | :--- |
| **L1 Read-Only** | `list_directory` | Browse directory trees inside `allowed_roots` (auto-skips `.git`, `.venv`, sensitive paths) |
| **L1 Read-Only** | `read_file` | Read UTF-8 text files by 1-based line ranges |
| **L1 Read-Only** | `search_files` | Fast text/regex search via `ripgrep` (with pure-Python fallback) |
| **L1 Read-Only** | `get_system_status` | Inspect CPU, RAM, disk, NVIDIA GPU (`nvidia-smi`), Kill Switch state, and top processes |
| **L2 Controlled** | `write_file` | Atomic UTF-8 file write inside `allowed_roots` with size limits |
| **L2 Controlled** | `apply_patch` | Exact text block replacement returning a unified diff |
| **L2 Controlled** | `run_command` | Run allowlisted Windows commands (`<15s` synchronous) |
| **L2 Controlled** | `run_wsl_command` | Run allowlisted commands inside WSL mapped to the safe Windows `cwd` |
| **L2 Controlled** | `manage_background_task` | Start, list, tail logs, or kill long-running tasks (avoids Gemini's ~20s tool timeout) |

---

## Quick Start

### 1. Clone & Configure

Requirements: **Python 3.12+**, [`uv`](https://docs.astral.sh/uv/), and **Windows 10/11** (optional WSL2).

```powershell
git clone https://github.com/yeezhouyi/local-pc-mcp.git
cd local-pc-mcp
uv sync
Copy-Item config.example.yaml config.yaml
```

Edit `config.yaml` and set `workspace.allowed_roots` to the project folder(s) you want Gemini to access (defaults to `./workspace` as a safe sandbox).

### 2. Start the Public HTTPS Tunnel & MCP Server

#### Option A: Tailscale Funnel (Free Permanent HTTPS URL — Recommended)

Once configured, you get a permanent `https://<machine>.<tailnet>.ts.net/mcp` URL with no Cloudflare Quick Tunnel rate limits and no need to re-bind Gemini after restarts.

1. Install Tailscale (in Administrator PowerShell):
   ```powershell
   # Ensure IP Helper service is enabled (prevents Tailscale installer error 1603)
   Set-Service iphlpsvc -StartupType Automatic
   Start-Service iphlpsvc
   winget install --id Tailscale.Tailscale --accept-package-agreements --accept-source-agreements
   ```
2. Sign in via the Tailscale tray icon (or `tailscale up`).
3. Start the server:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\start_tailscale_mcp.ps1
   ```
   *(If Funnel is not enabled yet, open the Tailscale URL printed in the terminal and click **Enable**.)*

Optional **Windows silent auto-start with Funnel watchdog**: double-click `scripts\install_autostart.bat` (or `scripts\uninstall_autostart.bat` to remove).
Optional **proxy helper**: if your Tailscale service needs a local HTTP proxy to reach DERP/control servers, see `scripts\set_tailscale_proxy.ps1` and `scripts\disable_tailscale_proxy.bat`.

#### Option B: Cloudflare Quick Tunnel (No Account Required)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start_gemini_mcp.ps1
```

This starts a temporary `https://*.trycloudflare.com/mcp` URL, generates `MCP_AUTH_PASSPHRASE` in `.env.local`, and prints both the **Gemini MCP URL** and **Auth Passphrase**.

### 3. Connect in Gemini Web / Desktop App

1. Open [gemini.google.com](https://gemini.google.com) (or the Gemini Desktop App).
2. Go to **Settings → Connected Apps → Custom apps → Add a custom app**.
3. Paste the full MCP URL printed in your terminal (ending with `/mcp`).
4. Gemini automatically completes OAuth DCR and opens `/local-approve` in your browser.
5. Verify the client details, paste your **Auth Passphrase**, and click **Approve**.
6. Mention your custom app with `@` in any chat to inspect files, run tests, check GPU usage, or launch background builds.

---

## Local `stdio` Client Usage (Optional)

For local IDEs or CLI clients (no tunnel or OAuth needed):

```json
{
  "mcpServers": {
    "local-pc-mcp": {
      "command": "uv",
      "args": [
        "--directory",
        "C:\\path\\to\\local-pc-mcp",
        "run",
        "python",
        "server.py",
        "--transport",
        "stdio"
      ]
    }
  }
}
```

---

## Running Tests

```powershell
uv run pytest -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
