# Free AI Gateway（本地免费 AI 多 Key 轮询与故障转移网关）

> **当前版本**：`v1.3.1` · **开源协议**：MIT · **核心依赖**：100% Python 标准库（零第三方依赖）

专为 **自动聊天软件 / 机器人 + 超长提示词** 打造的极简透明本地 OpenAI 兼容 API 网关。所有密钥与请求均在本机处理，不经过任何第三方中转服务器。

---

## 核心特点
- **零第三方依赖 · 源码透明可审**：100% Python 官方标准库 + 纯原生零 CDN 管理网页，杜绝第三方依赖投毒风险。
- **开箱即用 · 免安装 Python**：
  - **方式 A（推荐）**：直接从 GitHub Releases 下载自动构建好的免安装单文件 **`FreeAIGateway-v*.exe`**，双击即用；
  - **方式 B（源码运行）**：双击 **`run.bat`**，若目标电脑未安装 Python，脚本会自动从官方 `python.org` 拉取约 11MB 绿色嵌入式运行包到 `runtime\python\`（不弹向导、不写注册表）并自动启动。
- **多平台免费额度自动拼池与无感切换**：
  - 支持按优先级（P1/P2/P3）分组、同优先级轮询（Round-Robin）与单次请求内 `429/403/5xx` 自动故障转移；
  - 内置欧美及本机合规免费平台一键注册/查额度传送门（Google AI Studio、Cloudflare Workers AI、NVIDIA NIM、OpenRouter、Groq、SambaNova、本机 Ollama），支持弹窗内 **「🔍 拉取模型」** 自动获取平台在线模型 ID；
  - 支持 **Google AI Studio 7 模型一键导入**（含多账号标签防覆盖）、**同平台 Key 安全复用** 与 **「复制换模型」**。
- **配置一键导入 / 导出（带导出 Key 安全开关）**：
  - 默认导出**不含明文 Key** 的安全模板；个人备份或迁移时可勾选导出明文 Key（永不导出本机 `admin_token`）；导入前自动备份旧配置为 `config.json.bak`。
- **纵深安全加固**：
  - 强制仅监听 `127.0.0.1`、并发连接上限（64）与客户端超时（30s）；
  - 管理口令（`admin_token`）与接口密钥（`gateway_api_key`）分离；全量秘密值与 Bearer Token 彻底脱敏；
  - 禁止跨域重定向与 HTTPS→HTTP 降级重定向；DNS 解析层 SSRF 防护；
  - 严格执行每渠道 RPD/RPM 限额与冷却跳过；显式指定单一渠道失败时严格隔离，不跨平台转发。

---

## 快速开始（3 步）

1. **启动服务**：
   - 下载 Release 里的 **`FreeAIGateway-v*.exe`** 直接双击；或源码目录下双击 **`run.bat`**。
   - 浏览器自动打开 `http://127.0.0.1:18080/`（请保持控制台黑框运行，配置文件 `config.json` 保存在程序同级目录）。
2. **填入免费 Key**：
   - 在后台第 2 区点击传送门申请免费 Key，或点 **「⚡ 一键导入 Google 免费 7 模型」**，配置好后点每行 **「测试」** 确认变绿。
   - 如长提示词较耗 Token，建议在第 4 区将 **「历史消息最多保留条数」** 设为 `8~10`。
3. **接入你的聊天软件**：
   - **Base URL**：`http://127.0.0.1:18080/v1`（部分旧软件填 `http://127.0.0.1:18080/v1/chat/completions`）
   - **API Key**：复制后台第 1 区的本机 `Gateway API Key`
   - **Model**：`auto`

---

## 自动打包 EXE（GitHub Actions & 本地）

### 1. GitHub Actions 自动云端打包（推荐）
本仓库已内置 [`.github/workflows/build.yml`](.github/workflows/build.yml)：
- 每次 `git push` 到 `main` / `master` 分支时，GitHub Actions 会自动在云端构建 **Windows 单文件 `.exe`**（并自动执行启动与内置页面冒烟测试）及 **macOS 二进制包**，可在仓库 `Actions` 页下载构件；
- 推送版本号标签时自动创建 **GitHub Release** 并附带 SHA256 校验文件：
  ```bash
  git tag v1.3.1
  git push origin v1.3.1
  ```

### 2. 本地 Windows 一键打包
在装有 Python 3.9+ 的 Windows 电脑上，直接双击运行 **`build_exe.bat`**，即可在 `dist\` 目录生成独立的 **`FreeAIGateway-v1.3.1.exe`**。
