# Free AI Gateway

本地 OpenAI 兼容 API 网关，支持多渠道优先级、同级轮询、故障切换、流式回复和用量统计。当前版本 **v1.3.2**，MIT 许可。网关源码仅使用 Python 标准库，管理页面不使用外部 CDN。

## Windows 下载与启动

从 [最新 Release](https://github.com/Jovan-Fu/free_ai_gateway/releases/latest) 下载 `FreeAIGateway-v1.3.2.exe`，放入一个可写的独立目录，双击运行，无需安装 Python。ZIP 包额外包含说明、许可证和无个人密钥的示例配置。

启动后浏览器打开本地管理页面 `http://127.0.0.1:18080/`。请保持控制台运行。`config.json` 和 `usage_stats.json` 保存在 EXE 同级目录，管理页面已经内置在 EXE 中。

1. 在管理页面添加渠道并填写自己的平台 API Key，使用“测试”检查连通性。
2. 在聊天软件中设置 Base URL 为 `http://127.0.0.1:18080/v1`。
3. API Key 填管理页面显示的 Gateway API Key，模型填 `auto`。

`auto` 会在已启用渠道之间切换，请求内容会发送到实际选中的平台。需要固定平台时，使用模型列表中的 `ch:<渠道名>` 或渠道 ID；该渠道不可用时直接返回错误。

平台免费额度及可用模型以各平台官方控制台为准；预设限额与本机计数不能替代平台账单或完整账号用量。

## 升级与配置迁移

关闭旧版，将新版 EXE 放回原目录，保留原来的 `config.json`，不需要重新输入密钥。不要用 `config.example.json` 覆盖个人配置。

管理页面支持合并导入、覆盖导入与导出配置。默认导出移除秘密值；选择包含明文 Key 的导出文件只用于个人备份。导入前必须成功保存 `config.json.bak`，否则取消操作。配置与备份是明文文件，不要上传或分享。

## 安全行为

- 固定监听 `127.0.0.1`，接口与管理口令分开验证，检查本机 Host/Origin。
- 日志与错误过滤已配置的秘密值，包括请求进行中被替换的旧 Key。
- 拒绝跨域、跨端口及 HTTPS 降级重定向；实际连接固定到校验过的 IP，TLS 校验原始域名。
- 远程上游使用 HTTPS；显式本机地址允许 HTTP，便于接入 Ollama 等本地服务。
- 配置与请求阶段执行 DNS 检查；仅支持代理端 DNS、而本机无法解析上游域名的环境需要先解决本机 DNS。
- 每渠道 RPD/RPM 原子预留，失败、重试与后台测试均计数；冷却或达限渠道会被跳过。
- 连接并发上限 64，空闲读取超时 30 秒，客户端请求总读取期限 60 秒。

程序未使用商业代码签名证书签名。Release 提供 `SHA256SUMS.txt` 校验下载完整性；发布包不包含个人配置、调用用量或备份。

## 源码运行与本地构建

源码运行：在 Python 3.9+ 环境运行 `python gateway.py`，或双击 `run.bat`。无 Python 时，批处理脚本会从 python.org 下载嵌入式运行包。

Windows 打包：安装构建依赖后双击 `build_exe.bat`，或运行：

```powershell
python -m pip install -r requirements-build.txt
python -m unittest discover -s tests -v
python -m PyInstaller --noconfirm --clean --onefile --console --icon app.ico --add-data "admin_ui.html;." --name FreeAIGateway-v1.3.2 gateway.py
python scripts/smoke_binary.py dist/FreeAIGateway-v1.3.2.exe --version 1.3.2
python scripts/package_release.py --version 1.3.2 --platform Windows
```

## GitHub Actions 发布

推送 main/master 会构建 Windows 和 macOS 程序，执行自动测试与二进制启动、页面/图标、鉴权和配置重启保留检查，然后上传构件。

以下任一方式在全部检查通过后创建 Release：推送与 `APP_VERSION` 一致的版本标签；手动运行 workflow 并选择 `publish`；或版本提交信息含 `[release]`。现有正式版本不会被覆盖，发布新内容需先递增版本号。

Windows 构建使用 x64 托管运行器；macOS 包使用当次 macOS 运行器的原生架构。完整变更见 [RELEASE_NOTES.md](RELEASE_NOTES.md)。
