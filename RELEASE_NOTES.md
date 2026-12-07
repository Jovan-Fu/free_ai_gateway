# Free AI Gateway v1.5.1（全量应用安全加固 + 便携启动修复）

## 本次主要更新

### 1. 深度安全加固（基于应用安全审计）
- **一次性短时登录引导码 + WebView2 隐私模式**：启动桌面窗口或外部浏览器不再把永久 `admin_token` 暴露在 URL、进程命令行或浏览器历史中；改用 60 秒单次有效 `#bootstrap=` 引导码兑换，并开启 Edge WebView2 `private_mode=True`。
- **SSRF 防护补全**：拦截 RFC 6598 CGNAT（`100.64.0.0/10`，含 Tailscale 与阿里云元数据 `100.100.100.200`）以及 IPv6 `6to4`/`Teredo` 封装内网地址。
- **管理后台与请求头硬化**：管理接口 `/api/admin/*` 严格限定同源同端口并拦截 `Sec-Fetch-Site: cross-site`；页面升级为每请求随机 **CSP Nonce**（去除 `script-src 'unsafe-inline'`）与 `Referrer-Policy: no-referrer`；上游域名识别改为精确主机名匹配，消除跨站密钥误发与 `X-Gateway-Model` CRLF 注入风险；阻止复制 `config.example.json` 启用占位符默认口令；配置文件采用 `mkstemp` 原子写入并在 POSIX 强制 `0600` 权限。
- **供应链与脚本安全**：`run.bat` / `prepare_portable.bat` 升级官方绿色嵌入式 Python 至 **`3.14.10`**，增加**官方 SHA-256 强制校验**并修复 PowerShell 路径引号注入；`desktop_app.py` 兼容嵌入式 Python `._pth` 隔离路径，确保无 Python 电脑稳定运行；CI 工作流全部官方 Action 锁定 40 位 Commit SHA、移除第三方发布 Action 改用内置 `gh release create`，并锁定全部构建传递依赖与干净虚拟环境打包。

## 使用与升级
- 下载 `FreeAIGateway-v1.5.1-Windows.zip` 完整解压（必须保留 `_internal` 目录），将旧版 `config.json` 复制到新 EXE 同级目录，双击 `FreeAIGateway-v1.5.1.exe` 即可直接以桌面软件方式运行，无需目标电脑安装 Python。

---

# Free AI Gateway v1.5.0（桌面软件版 + 长对话与安全全面升级）

## 本次主要更新

### 1. 全新 Windows 桌面软件版（无黑框 + 原生内嵌窗口 + 系统托盘常驻）
- **彻底去除黑框窗口**：Windows 打包改为 `--onedir --noupx --windowed`，源码 `run.bat` 默认使用 `pythonw.exe` 无黑框启动，彻底杜绝误关黑框导致网关中断。
- **内嵌原生软件窗口（pywebview + 系统 Edge WebView2）**：独立桌面窗口、任务栏独立显示蓝青闪电图标，支持自由划词复制、导出配置下载与外链自动调用默认浏览器，不再混在浏览器标签页里难找。
- **点 `×` 隐藏到右下角系统托盘**：点击窗口右上角 `×` 自动收起至托盘继续后台服务（首次收起气泡提醒）；点击/双击托盘秒回界面，右键托盘提供「显示主窗口 / 在外部浏览器打开 / 复制 API 地址 / 复制 Gateway API Key / 重置全部冷却 / 打开配置目录 / 退出（带二次确认防误关）」。
- **单实例防重复双开**：程序已在托盘运行时，再次双击 EXE 或 `run.bat` 会自动将已有窗口唤起置顶，不再报端口占用。
- **兼容无头与自动化模式**：完整保留 `--no-browser` / `--headless` / `--port` 命令行模式与 `run.bat --console`。

### 2. 默认权重重新分层 + 新增加拿大 Cohere
- **P1 高质量守流程主力**：`Google Gemini 4 Hydrogen`、`3.8 Flash`、`3.6 Flash`、`3 Flash`、`NVIDIA NIM Llama 3.3 70B / Llama 4 Maverick`、以及新增的 **加拿大 Cohere（Command A，128K~256K 上下文，建议日限 30 次）**。
- **P2 高额度长文本备用**：`Gemini 3.5 Flash Lite`、`3.1 Flash Lite`、`2.5 Flash Lite`、`Cloudflare Llama 3.3 70B FP8`。
- **P3 / P4**：Cloudflare 轻量模型降至 P3；`OpenRouter`（聚合转发平台）降至 P4 且默认停用，并补充隐私风险提示。

### 3. 长对话上下文、防重聊与守流程优化
- 默认 `max_history_messages` 由 `10` 调整为 **`0`（不裁剪，完整保留上下文）**。
- 新增 **「防重聊与严守流程强化」开关**（`enable_context_guard`，默认开启）与 **「温度上限钳制」**（`max_temperature`，默认 `0.5`），支持持久化与导入/导出。

### 4. 在线拉取模型默认隐藏国内模型（防误选）
- 「🔍 拉取模型」默认开启 `exclude_cn_models = true`，精确过滤国内 AI 厂商命名空间与模型族，对欧美主流模型零误杀，并显示已隐藏数量。

## 使用与升级
- 下载 `FreeAIGateway-v1.5.0-Windows.zip` 完整解压（必须保留 `_internal` 目录），将旧版 `config.json` 复制到新 EXE 同级目录，双击 `FreeAIGateway-v1.5.0.exe` 即可直接以桌面软件方式运行。
