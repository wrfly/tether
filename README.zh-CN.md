<p align="center">
  <img src="docs/assets/tether-logo.jpg" alt="Tether Logo" width="96" />
</p>

<h1 align="center">Tether</h1>

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  将你的本地开发机安全接入 <strong>Gemini™ 自定义应用（MCP）</strong>——无需公网域名、反向代理或开放入站端口，也无需将代码库上传至云端。
</p>

<p align="center">
  <a href="https://tether.kfd.me">在线网关（tether.kfd.me）</a> &middot;
  <a href="https://tether.kfd.me/releases">下载与一键安装</a> &middot;
  <a href="https://github.com/wrfly/tether/releases">GitHub Releases</a> &middot;
  <a href="docs/ARCHITECTURE.md">架构文档</a> &middot;
  <a href="docs/PROTOCOL.md">协议规范</a>
</p>

---

**Tether** 是一个独立开源的多租户远程本地设备控制平台（BYO Machine），可与 **Gemini™ 自定义应用（MCP）**（`gemini.google.com` 及 Gemini™ 手机端 App）以及其他兼容 MCP 的客户端协同工作。

在你的笔记本、工作站或无头 Linux 服务器上运行单文件 Go 客户端（`tether`），它通过纯出站 TLS WebSocket 隧道连接至 Cloudflare Workers 网关（`https://tether.kfd.me` 或自托管实例），同时严格实施本地多目录沙箱护栏、云端零内容持久化、诚实 MCP 工具注解，并可选启用自带密钥（BYOK）的 Gemini™ 三态 AI 安全审查与网页端人工审批。

---

## 安装

> **平台支持说明：** 当前原生提供 **Linux（`amd64` / `arm64`）** 与 **macOS（`Apple Silicon` / `Intel`）** 预编译二进制。暂未提供原生 Windows 版本，Windows 用户当前建议在 **WSL2** 中按下方 Linux 方式一键安装运行。

### 一键安装（macOS 与 Linux）

```sh
curl -fsSL https://tether.kfd.me/install.sh | sh
```

安装脚本会自动识别操作系统与 CPU 架构，从 GitHub Releases 下载对应压缩包与 `SHA256SUMS`，严格校验 SHA-256 校验和后将 `tether` 安装至 `~/.local/bin/tether`。

可选环境变量：

```sh
# 指定安装某个版本
TETHER_VERSION=v0.1.0 curl -fsSL https://tether.kfd.me/install.sh | sh

# 自定义安装目录
TETHER_INSTALL_DIR=/usr/local/bin curl -fsSL https://tether.kfd.me/install.sh | sh
```

### 直接下载二进制包

如需手动下载压缩包，可访问站内 **[下载与安装页面](https://tether.kfd.me/releases)** 或直接前往 **[GitHub Releases](https://github.com/wrfly/tether/releases)**：

| 平台 | 架构 | 发布压缩包 |
| :--- | :--- | :--- |
| macOS（Apple Silicon） | `darwin/arm64` | `tether_<version>_darwin_arm64.tar.gz` |
| macOS（Intel） | `darwin/amd64` | `tether_<version>_darwin_amd64.tar.gz` |
| Linux（x86_64） | `linux/amd64` | `tether_<version>_linux_amd64.tar.gz` |
| Linux（ARM64） | `linux/arm64` | `tether_<version>_linux_arm64.tar.gz` |
| 校验文件 | 全平台 | `SHA256SUMS` |

### 从源码编译（需要 Go 1.25+）

```sh
make agent-build
./agent/bin/tether version
```

---

## 快速开始

### 1. 登录并绑定设备

```sh
# 默认连接 https://tether.kfd.me（可通过 --gateway 或 TETHER_GATEWAY 覆盖）
tether login
```

在浏览器中打开终端输出的一次性配对链接并批准设备授权。凭据以 `0600` 权限保存在本机，网关仅保存每台设备令牌的 SHA-256 哈希。

### 2. 启动代理（支持单目录 / 多目录 `--dir`）

```sh
# 单个工作目录
tether up --name macbook --dir ~/workspace

# 多个工作目录（可重复传入 --dir；支持 name=path 命名别名，不写名称则自动取目录基名并自动去重）
tether up --name macbook --dir api=~/repos/api --dir web=~/repos/web --dir ~/docs
```

### 3. 可选：安装为后台常驻服务

通过 `launchd`（macOS）或 `systemd --user`（Linux）开机自启、后台常驻运行：

```sh
tether service install --name macbook --dir ~/workspace
# 多工作目录同样支持：
tether service install --name macbook --dir api=~/repos/api --dir web=~/repos/web

# 随时查看状态或卸载服务
tether service status
tether service uninstall
```

### 4. 在 Gemini™ 中添加自定义应用（MCP）

1. 打开 [gemini.google.com](https://gemini.google.com) → **设置（Settings）** → **已关联的应用（Connected Apps）** → **添加自定义应用（Add a custom app）**（个人账号需开启 *Keep Activity*）。
2. 填入 Tether MCP 地址：
   ```text
   https://tether.kfd.me/mcp
   ```
   *（如为自托管实例，填入 `https://<your-tether-host>/mcp`。）*
3. 完成 OAuth 2.1 授权登录（支持 Google 或 GitHub）。绑定后 Gemini™ 网页端与手机 App 自动同步，后续新增或切换本地设备无需在 Gemini™ 中重复配置。

---

## 架构总览

```text
┌────────────────────────────┐
│  Gemini Web / Mobile App   │  (自定义远程 MCP：Streamable HTTP + OAuth 2.1)
└─────────────┬──────────────┘
              │ HTTPS POST /mcp  (Bearer OAuth Access Token)
              ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Cloudflare Workers — Tether Gateway (/worker)                          │
│  ┌──────────────────────────────┐   ┌────────────────────────────────┐  │
│  │ OAuth 2.1 + 控制平面          │   │ UserHubDO（每用户独立 SQLite DO）│  │
│  │ - workers-oauth-provider     │◄─►│ - WebSocket Hibernation        │  │
│  │ - Google / GitHub 登录        │   │ - 自动 ping/pong（零唤醒成本）  │  │
│  │ - CLI Device Flow (/device)  │   │ - 多设备 / 多工作目录 MCP 路由   │  │
│  │ - KV (OAuth) + D1 (devices)  │   │ - BYOK AI 审查与网页人工审批     │  │
│  └──────────────────────────────┘   └───────────────▲────────────────┘  │
└─────────────────────────────────────────────────────┼───────────────────┘
                                                      │ 纯出站 WSS 隧道
                                                      │ /agent/connect
                                                      │ (Bearer device_token)
                        ┌─────────────────────────────┴───────────────────┐
                        │  用户本地设备 — Tether Agent (/agent)            │
                        │  单文件 Go 二进制 (`tether`)                     │
                        │  - 多根目录 --dir PathGuard（EvalSymlinks）       │
                        │  - 64 KiB UTF-8 安全输出截断                     │
                        │  - 15 秒同步 bash -> 自动转后台 job_id           │
                        └─────────────────────────────────────────────────┘
```

### 核心特性

- **统一 MCP 入口地址**：所有用户共用 `https://<tether-host>/mcp`，通过 OAuth 2.1 令牌将请求隔离路由至个人专属 `UserHubDO`。
- **完整适配 Gemini™ Custom Apps**：支持 Streamable HTTP（`/mcp`）、RFC 9728 / RFC 8414 自动发现、PKCE（`S256`）、动态客户端注册（DCR）及超长 `state`（≥ 4 KiB）。
- **诚实 MCP 工具注解（零伪装）**：
  - **5 个只读工具**（`list_machines`、`read`、`glob`、`grep`、`bash_status`）：声明 `readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false`。
  - **4 个变更/执行工具**（`write`、`edit`、`bash`、`bash_cancel`）：始终声明 `readOnlyHint: false, destructiveHint: true`，并要求显式填写 `path`/`command`/`job_id` 与 `reason`。
- **15 秒 Bash 自动转后台**：`bash` 同步等待最长 15 秒以安全适配 HTTP 超时限制；耗时命令自动转入本地后台任务并返回 `job_id`，可通过 `bash_status` / `bash_cancel` 查询或中止。
- **极低空闲成本**：基于 Cloudflare Durable Objects WebSocket Hibernation 与 `setWebSocketAutoResponse("ping", "pong")`，空闲心跳保活完全不唤醒 DO。

---

## 核心安全与隐私架构

1. **零内容持久化（仅内存实时转发）**：
   工具参数、文件内容、代码差异、Shell 命令及标准输出/错误仅在内存中通过 TLS 流式转发，**绝不持久化**到 D1、KV、R2、Durable Object 存储或服务端日志。仅向 Workers Logs 输出不含参数与内容负载的瞬态元数据（`call_id`、`device_id`、`machine_name`、`tool`、`status`、`error_code`、`duration_ms`、`truncated`）用于基础排障。
2. **多目录 `--dir` 强隔离 PathGuard**：
   启动时对每个 `--dir` 根目录执行 `filepath.EvalSymlinks` 规范化，每次文件读写与 `bash` 工作目录均独立校验真实路径，彻底防御 `..` 目录穿越、前缀混淆（如 `/tmp/a` 与 `/tmp/ab`）及软链接/悬空软链接逃逸。仅当你明确需要全盘访问时才手动传入 `--dir /`。
3. **BYOK Gemini™ 三态 AI 安全审查 + 网页端人工审批**：
   - 可在 **控制台 → 个人配置** 中自愿开启自带密钥（BYOK）的 Gemini™ API 安全审查器（API Key 通过 HKDF-SHA256 派生的 AES-256-GCM 密钥加密存储，绑定用户隔离空间 AAD，永不明文回传）。
   - 每次变更/执行类工具调用将被裁决为 **`allow`（放行）**、**`ask`（存疑转人工）** 或 **`deny`（直接拒绝）**。
   - 判为 `ask` 时短暂等待（约 12 秒）以便实时审批，超时则返回一次性网页审批链接 `/approvals/<id>`（待审批摘要最长保留 5 分钟并在审批/过期后物理删除；支持勾选 30 分钟同类操作会话放行规则）。
   - *合规提示：* 根据 Google 免费层（Unpaid Services）条款，提交至免费层的数据可能被用于模型训练与人工审阅，请勿在包含敏感或机密代码的仓库中使用免费层 Key，强烈建议使用付费层（Paid Services）Key。
4. **64 KiB 输出上限与一键即时撤销**：
   所有工具输出在 Agent 侧按 UTF-8 边界安全截断至 64 KiB。每台设备持有独立随机令牌（D1 仅存 SHA-256 哈希），在控制台撤销设备会立即断开其活跃 WebSocket 连接。
5. **自助数据导出与一键删号**：
   随时可在 **控制台 → 个人配置** 导出脱敏云端元数据（JSON），或一键永久删除账户（原子清除 D1、Durable Object 数据、活跃设备连接与全部 OAuth 授权）。

---

## 自托管部署与本地开发

### 环境要求

- **Node.js** 22+ 与 **npm**
- **Go** 1.25+
- **Cloudflare 账号**（启用 Workers、D1、Workers KV 与 SQLite Durable Objects）

### 运行全仓校验

```sh
make worker-install
make check
```

### 本地联调（网关 + Agent）

1. 复制 `worker/.dev.vars.example` 为 `worker/.dev.vars`（切勿提交至 Git）：
   ```ini
   GOOGLE_CLIENT_ID=...
   GOOGLE_CLIENT_SECRET=...
   GITHUB_CLIENT_ID=...
   GITHUB_CLIENT_SECRET=...
   SESSION_SECRET=<64位十六进制随机密钥>
   ```
2. 执行本地 D1 迁移并启动 Worker 开发服务器：
   ```sh
   cd worker
   npx wrangler d1 migrations apply tether-db --local
   npm run dev
   ```
3. 启动本地 Agent 连接开发网关：
   ```sh
   ./agent/bin/tether login --gateway http://127.0.0.1:8787
   ./agent/bin/tether up --name local-dev --dir /path/to/sandbox
   ```

### 部署到你自己的 Cloudflare Workers

1. 创建 D1 数据库（`tether-db`）与 KV 命名空间（`OAUTH_KV`），并在 `worker/wrangler.jsonc` 中替换为你的资源 ID 与自定义域名。
2. 执行远端 D1 数据库迁移：
   ```sh
   cd worker
   npx wrangler d1 migrations apply tether-db --remote
   ```
3. 通过 `wrangler secret put` 写入生产密钥：
   ```sh
   npx wrangler secret put SESSION_SECRET
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   npx wrangler secret put GITHUB_CLIENT_ID
   npx wrangler secret put GITHUB_CLIENT_SECRET
   ```
   在 Google OAuth（`https://<your-host>/oauth/callback/google`）与/或 GitHub OAuth（`https://<your-host>/oauth/callback/github`）配置回调地址。
4. 发布部署：
   ```sh
   npm run deploy
   ```

---

## 仓库目录结构

```text
tether/
├── README.md                    # 英文主文档
├── README.zh-CN.md              # 简体中文文档
├── LICENSE                      # MIT 开源协议
├── Makefile                     # 构建、类型检查与全量测试入口
├── .github/workflows/
│   └── release.yml              # GitHub Actions 多平台自动编译与发版工作流
├── scripts/
│   ├── install.sh               # macOS / Linux 一键安装脚本（含 SHA-256 严格校验）
│   └── e2e-local.sh             # 本地全栈端到端验证脚本
├── docs/
│   ├── ARCHITECTURE.md          # 系统架构、OAuth 2.1、DO Hibernation 与安全模型
│   └── PROTOCOL.md              # MCP 工具 Schema、WSS 帧、API 与 SQL 规范
├── worker/                      # Cloudflare Workers TypeScript 网关与 UserHubDO
│   ├── migrations/0001_init.sql # D1 表结构（users, device_codes, devices）
│   ├── src/                     # OAuth 2.1、MCP 路由、UserHubDO、AI 审查器、Web UI（/releases、/dashboard）
│   ├── test/                    # Cloudflare Workers 运行时 Vitest 单测套件
│   └── wrangler.jsonc
└── agent/                       # Go 单文件本地代理 CLI (`github.com/wrfly/tether/agent`)
    ├── cmd/tether/              # CLI 入口（`login`、`up`、`service`、`version`）
    └── internal/
        ├── protocol/            # 线协议类型与常量（与 worker/src/protocol.ts 1:1 对齐）
        ├── tools/               # 本地文件/搜索/Shell 工具与多目录 --dir PathGuard
        ├── client/              # 出站 WSS 客户端、心跳保活与指数退避重连
        ├── config/              # 本机 0600 凭据与网关配置存储
        └── service/             # launchd (macOS) 与 systemd --user (Linux) 服务管理
```

---

## 开源协议与声明

本项目基于 **[MIT License](LICENSE)** 开源发布。

**非关联声明与商标归属：** Tether 为独立开源项目，与 **Google LLC 无隶属、赞助或背书关系**。Google 与 Gemini™ 为 Google LLC 的商标。
