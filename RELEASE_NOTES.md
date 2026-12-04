# Free AI Gateway v1.3.2（仅重新打包，应用内容不变）

## Windows 改为目录版

Windows 下载 `FreeAIGateway-v1.3.2-Windows.zip`，完整解压后，双击文件夹内的 `FreeAIGateway-v1.3.2.exe`。无需安装 Python。

```text
FreeAIGateway-v1.3.2/
  FreeAIGateway-v1.3.2.exe
  _internal/                 ← 运行依赖和管理页面，必须保留
  README.md
  config.example.json
  LICENSE
```

- 使用 PyInstaller `--onedir --noupx`，不再使用 Windows 单文件自解压打包。
- 运行依赖随 `_internal` 文件夹发布，启动时不再将整个程序释放到系统 TEMP 下的 `_MEI...` 目录。
- 配置与用量继续保存在 EXE 同级目录，重启保留。
- 增加目录完整性、依赖打包和源码隐私检查，共 28 项自动测试。
- 二进制实测包括独立目录启动、页面/图标、鉴权、配置重启保留，以及启动期间没有 `_MEI` 自解压缓存。
- 同时提供源码 ZIP。本次主包为 Windows 目录版；macOS 用户可继续使用 v1.3.2，或在手动工作流中启用 macOS 构建，原有 macOS 打包方式不变。

## 使用与升级

请先关闭旧版，完整解压新版目录，再将已有的 `config.json` 复制到新 EXE 同级目录。保留原配置和备份，不要用示例配置覆盖它们。

必须保留整个目录，不能只复制 EXE，也不能删除 `_internal`。不要在 ZIP 内直接运行。

目录版避开了单文件启动时自解压的行为，但不能保证所有杀毒软件都不误报。程序仍未使用商业代码签名证书签名；无需关闭杀毒软件或设置全盘排除。Release 提供 SHA-256 校验文件，发布包没有个人配置、用量或密钥。

应用的 gateway.py 和 admin_ui.html 与原 v1.3.2 标签逐字节一致；仅调整 Windows 打包、分发和相关验证。原有 macOS 附件保持不变。
