# Free AI Gateway

本地 OpenAI 兼容 API 网关（Windows 原生桌面软件版 + 系统托盘常驻），支持多渠道优先级、同级轮询、故障切换、长对话防重聊与守流程强化、在线拉取模型默认过滤国内模型、流式回复和用量统计。当前版本 **v1.5.2**，MIT 许可。核心网关仅使用 Python 标准库，管理页面不使用外部 CDN。

## Windows 桌面版下载与启动

从 [最新 Release](https://github.com/Jovan-Fu/free_ai_gateway/releases/latest) 下载 `FreeAIGateway-v1.5.2-Windows.zip`，完整解压后打开 `FreeAIGateway-v1.5.2` 文件夹，双击 `FreeAIGateway-v1.5.2.exe`，无需安装 Python。请保留同级的 `_internal` 文件夹，不能只复制 EXE。

- **无黑框 + 独立原生窗口**：双击直接打开独立软件窗口（内嵌系统 Edge WebView2 内核），不再混在浏览器海量标签页里。
- **点 `×` 收起到右下角系统托盘（防误关）**：点击窗口右上角 `×` 只是收起界面，网关继续在右下角蓝青闪电托盘图标里后台运行；点击/双击托盘图标随时重新打开，右键托盘提供「显示主窗口 / 复制 API 地址 / 复制 Key / 重置冷却 / 打开配置目录 / 退出（带二次确认）」。
- **单实例防双开**：程序已在托盘运行时，再次双击 EXE 会自动把已有主窗口唤到最前面，不会报端口占用。
- `config.json` 和 `usage_stats.json` 保存在 EXE 同级目录，管理页面和运行依赖位于 `_internal` 中，启动时不自解压到系统临时目录。

1. 在管理页面添加渠道并填写自己的平台 API Key，使用“测试”检查连通性。
2. 在聊天软件中设置 Base URL 为 `http://127.0.0.1:18080/v1`。
3. API Key 填管理页面显示的 Gateway API Key，模型填 `auto`。

`auto` 会在已启用渠道之间切换，请求内容会发送到实际选中的平台。需要固定平台时，使用模型列表中的 `ch:<渠道名>` 或渠道 ID；该渠道不可用时直接返回错误。

平台免费额度及可用模型以各平台官方控制台为准；预设限额与本机计数不能替代平台账单或完整账号用量。

## 升级与配置迁移

关闭旧版，完整解压新版目录，将原来的 `config.json` 复制到新 EXE 同级目录，不需要重新输入密钥。新版 EXE 必须与本次下载的 `_internal` 一起使用。不要用 `config.example.json` 覆盖个人配置。

管理页面支持合并导入、覆盖导入与导出配置。默认导出移除秘密值；选择包含明文 Key 的导出文件只用于个人备份。导入前必须成功保存 `config.json.bak`，否则取消操作。配置与备份是明文文件，不要上传或分享。

## 安全与长对话行为

- 固定监听 `127.0.0.1`，接口与管理口令分开验证，检查本机 Host/Origin。
- **在线拉取模型默认隐藏国内模型**（覆盖 DeepSeek / Qwen / GLM / Kimi / MiniMax / Baichuan / Yi / Ernie / Hunyuan / Doubao / InternLM 等厂商命名空间与模型族），避免在聚合或托管平台误选国内权重或触发国内转发。
- **长流程对话优化**：默认不裁剪历史消息（`max_history_messages = 0`），内置可开关的「防重聊与严守流程强化锚点」（`enable_context_guard = true`）、「温度上限钳制」（`max_temperature = 0.5`）与「自动剥离 `reasoning_effort` 参数」（`strip_reasoning_effort = true`，解决 Cohere 422 / Cloudflare 400 / NVIDIA 万亿模型思考超时），支持 **Google 免费 7 模型** 与 **NVIDIA NIM 欧美 6 模型（1M 上下文，每模型独立 ~40 RPM）** 一键导入，并将高质量模型设为 P1 主力、Flash Lite 设为 P2 备用、OpenRouter 聚合转发默认停用。
- 日志与错误过滤已配置的秘密值，包括请求进行中被替换的旧 Key。
- 拒绝跨域、跨端口及 HTTPS 降级重定向；实际连接固定到校验过的 IP，TLS 校验原始域名。
- 远程上游使用 HTTPS；显式本机地址允许 HTTP，便于接入 Ollama 等本地服务。
- 配置与请求阶段执行 DNS 检查；仅支持代理端 DNS、而本机无法解析上游域名的环境需要先解决本机 DNS。
- 每渠道 RPD/RPM 原子预留，失败、重试与后台测试均计数；冷却或达限渠道会被跳过。
- 连接并发上限 64，空闲读取超时 30 秒，客户端请求总读取期限 60 秒。

目录版减少了单文件自解压行为，但不能保证所有杀毒软件均不误报。程序未使用商业代码签名证书签名。Release 提供 `SHA256SUMS.txt` 校验下载完整性；发布包不包含个人配置、调用用量或备份。

## 源码运行与本地构建

源码运行：双击 `run.bat`（自动通过 `pythonw.exe` 无黑框启动桌面托盘版；若本机已安装 `pywebview` 则启用内嵌原生窗口，否则自动以独立 App 窗口/浏览器打开）。如需命令行黑框日志模式，可运行 `python gateway.py` 或 `run.bat --console`。

Windows 桌面版打包：安装构建依赖后双击 `build_exe.bat`，或运行：

```powershell
python -m pip install -r requirements-build.txt
python -m unittest discover -s tests -v
python -m PyInstaller --noconfirm --clean --onedir --noupx --windowed --icon app.ico --add-data "admin_ui.html;." --add-data "app.ico;." --hidden-import clr --hidden-import pythonnet --collect-all webview --collect-all pythonnet --name FreeAIGateway-v1.5.2 desktop_app.py
python scripts/smoke_binary.py dist/FreeAIGateway-v1.5.2/FreeAIGateway-v1.5.2.exe --version 1.5.2 --expect-onedir
python scripts/package_release.py --version 1.5.2 --platform Windows
```

## GitHub Actions 发布

推送 main/master 默认构建 Windows 目录版，执行自动测试与二进制启动、页面/图标、鉴权、配置重启保留和无自解压缓存检查，然后上传构件。macOS 构建可在手动运行 workflow 时勾选 `build_macos`，Windows 的常规发布不等待 macOS 运行器排队。

以下任一方式在全部检查通过后创建 Release：推送与 `APP_VERSION` 一致的版本标签；手动运行 workflow 并选择 `publish`；或版本提交信息含 `[release]`。现有正式版本不会被覆盖，发布新内容需先递增版本号。

Windows 构建使用 x64 托管运行器；macOS 包使用当次 macOS 运行器的原生架构。完整变更见 [RELEASE_NOTES.md](RELEASE_NOTES.md)。

Windows Release 提供目录版 ZIP、源码 ZIP 和 SHA-256 校验文件，不再单独发布容易被误拷的 Windows 单文件 EXE。
