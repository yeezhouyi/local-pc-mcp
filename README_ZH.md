# Local PC MCP Server (`local-pc-mcp`)

[English](README.md) | [简体中文](README_ZH.md)

让 **Gemini 网页端 / 桌面 App**（以及本地 `stdio` MCP 客户端）通过安全的沙箱机制与自建 **OAuth 2.1 + PKCE + 动态客户端注册（DCR）** 链路，具备本机 Windows & WSL 工作区的代码读写、搜索、硬件监控、白名单命令执行与后台长任务管理能力（L1 + L2），配合 **Tailscale Funnel** 实现免费永久固定 HTTPS 地址。

---

## 架构总览

```mermaid
flowchart LR
    G["Gemini 网页端 / App<br/>(自定义 MCP 应用)"]
    T["Tailscale Funnel /<br/>Cloudflare Tunnel<br/>(公网 HTTPS)"]
    O["自建 OAuth 2.1<br/>PKCE + DCR + /local-approve<br/>(127.0.0.1:8765)"]
    S["安全沙箱<br/>路径牢笼 · 命令白名单 ·<br/>防自修改 · 物理急停锁"]
    PC["本机 Windows & WSL<br/>文件 · Git · Python · GPU · 后台任务"]

    G -- "HTTPS + Bearer Token" --> T
    T -- "回环转发" --> O
    O -- "鉴权通过" --> S
    S -- "放行并审计" --> PC
```

---

## 核心安全防线

1. **路径牢笼（Path Jail）**：所有文件读写和终端 `cwd` 均经 `Path.resolve()` 校验，严格限制在 `config.yaml` 的 `allowed_roots` 内，拦截 `../` 目录穿越以及软链接 / NTFS 联接逃逸。
2. **敏感文件与防自修改保护**：硬编码拦截 `.ssh`、`.gnupg`、`.aws`、`.kube`、浏览器配置目录、`.env*`、`*.pem`、`*.key`、`id_rsa*` 和 `oauth_state.*`；同时禁止 MCP 修改 `server.py`、`security.py`、`auth.py`、`config.yaml`、`tools/`、`scripts/` 等自身核心代码。
3. **无 Shell 受控执行 + 头尾截断**：使用 `subprocess.run(..., shell=False)`，Windows 与 WSL 各自维护独立白名单，拦截 `--force`、`git reset --hard`、`rm -rf` 等高危参数，并对超长输出保留头尾截断（默认 8000 字符）。
4. **一键物理急停锁（Kill Switch）**：双击 `scripts\toggle_kill_switch.bat`（或创建 `%USERPROFILE%\.mcp_kill_switch`），立即拒绝一切写文件与命令执行请求，同时保留 `manage_background_task(action="kill")` 用于紧急止损杀进程。
5. **自建 OAuth 2.1 + PKCE + DCR**：服务仅监听 `127.0.0.1:8765`；首次连接会在浏览器弹出 `/local-approve` 确认页，必须输入本机 `.env.local` 中生成的 `MCP_AUTH_PASSPHRASE` 才能放行。内置面向 Gemini OAuth 客户端的 `/token` Basic Auth 兼容中间件与滑动刷新令牌机制。
6. **脱敏审计日志**：所有工具调用和 OAuth 事件均写入 `logs/audit.jsonl`，自动脱敏 Token、密钥、口令以及大段文件内容。

---

## 内置工具列表

| 权限级别 | 工具名 | 说明 |
| :--- | :--- | :--- |
| **L1 只读** | `list_directory` | 列出 `allowed_roots` 内的目录结构（自动跳过 `.git`、`.venv` 及敏感路径） |
| **L1 只读** | `read_file` | 按 1-based 行号切片读取 UTF-8 文本文件 |
| **L1 只读** | `search_files` | 基于 `ripgrep` 的高速文本/正则搜索（无 `rg` 时自动回退纯 Python） |
| **L1 只读** | `get_system_status` | 查看 CPU、内存、磁盘、NVIDIA GPU（`nvidia-smi`）、急停锁状态与 Top 进程 |
| **L2 受控** | `write_file` | 在工作区内原子写入 UTF-8 文件（带单文件体积上限） |
| **L2 受控** | `apply_patch` | 精确代码块替换并返回 Unified Diff |
| **L2 受控** | `run_command` | 执行白名单 Windows 命令（同步命令建议 `<15s`） |
| **L2 受控** | `run_wsl_command` | 将安全 Windows 目录映射为 WSL 路径并执行 WSL 白名单命令 |
| **L2 受控** | `manage_background_task` | 启动、列举、查看日志尾部或终止长耗时后台任务（规避远程 MCP ~20s 超时） |

---

## 快速开始

### 1. 克隆并初始化配置

环境要求：**Python 3.12+**、[`uv`](https://docs.astral.sh/uv/)、**Windows 10/11**（可选 WSL2）。

```powershell
git clone https://github.com/yeezhouyi/local-pc-mcp.git
cd local-pc-mcp
uv sync
Copy-Item config.example.yaml config.yaml
```

打开 `config.yaml`，将 `workspace.allowed_roots` 修改为你希望授权给 Gemini 访问的目录（默认指向安全沙箱目录 `./workspace`）。

### 2. 启动公网 HTTPS 隧道与 MCP 服务

#### 方式 A：Tailscale Funnel（免费永久固定 HTTPS 域名，推荐）

一次配置后，每次启动都是相同的 `https://<机器名>.<tailnet>.ts.net/mcp` 地址，无 Cloudflare 临时隧道 429 限流，重启后无需在 Gemini 中重新绑定。

1. **首次安装（管理员 PowerShell）**：
   ```powershell
   # 若 IP Helper (iphlpsvc) 服务被禁用，Tailscale 安装会报 1603，需先启用
   Set-Service iphlpsvc -StartupType Automatic
   Start-Service iphlpsvc
   winget install --id Tailscale.Tailscale --accept-package-agreements --accept-source-agreements
   ```
2. **登录 Tailscale**：点击系统托盘图标（或运行 `tailscale up`），使用 Google / GitHub 账号免费登录。
3. **启动 MCP 服务**：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\start_tailscale_mcp.ps1
   ```
   *（首次使用 Funnel 时，如果终端提示 `Funnel is not enabled`，打开终端打印的 Tailscale 链接点击 **Enable** 即可。）*

* **可选开机静默自启 + 断线守护**：双击 `scripts\install_autostart.bat` 安装开机自启（含 Funnel 看门狗与崩溃自恢复），卸载双击 `scripts\uninstall_autostart.bat`。
* **可选网络代理助手**：如果所在网络需要让 Tailscale 服务走本机代理，可使用 `scripts\set_tailscale_proxy.ps1` 与 `scripts\disable_tailscale_proxy.bat`。

#### 方式 B：Cloudflare Quick Tunnel（免账号临时域名）

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start_gemini_mcp.ps1
```

脚本会自动申请 `https://*.trycloudflare.com/mcp` 临时公网地址，在 `.env.local` 生成 `MCP_AUTH_PASSPHRASE`，并在终端打印可直接粘贴的 **Gemini MCP URL** 与 **Auth Passphrase**。

### 3. 在 Gemini 网页端 / App 中绑定

1. 打开 [gemini.google.com](https://gemini.google.com) 或 Gemini 桌面 App。
2. 进入 **Settings（设置） → Connected Apps（已关联的应用） → Custom apps（自定义应用） → Add a custom app（添加自定义应用）**。
3. 填入终端打印的完整 URL（以 `/mcp` 结尾），点击下一步。
4. Gemini 会自动完成 OAuth 动态客户端注册并在浏览器打开 `/local-approve` 授权确认页。
5. 核对客户端信息，粘贴终端显示的 **Auth Passphrase**，点击 **批准授权**。
6. 连接成功后，在任意对话中输入 `@` 选中你的自定义应用，即可让 Gemini 帮你读代码、跑测试、查 GPU 或挂起后台任务。

---

## 本地 `stdio` 客户端直连（可选）

如果希望在本地 IDE 或 CLI 中直连（无需公网隧道与 OAuth）：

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

## 运行自测

```powershell
uv run pytest -v
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
