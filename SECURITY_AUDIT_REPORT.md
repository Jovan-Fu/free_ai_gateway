# Free AI Gateway `v1.6.1` 应用安全审核报告

- **审核对象**：`free_ai_gateway_github`（当前版本 `APP_VERSION = "1.6.1"`）
- **审核时间**：2026-12-09
- **审核方式**：只读全量源码逐行复核 + 依赖与运行时 CVE/GHSA/官方 SHA-256 联网核验 + `dist/` 压缩包（Windows 目录版 & Source 源码版）逐条目拆解审计 + 全量单元测试与 Windows 可执行文件冒烟测试

> [!TIP]
> **总体安全结论：通过公开发布安全基线（0 Critical · 0 High）**
> `v1.6.1` 已对 `v1.6.0` 审计指出的 **全部 7 项问题（`SEC-V160-01` ~ `SEC-V160-07`）均完成高质量修复**，全量自动化安全与行为测试达到 **64 / 64 全部通过**，`v1.6.1` Windows 二进制冒烟测试（含 DPAPI 全凭据加密落盘与 `_internal` 零冗余包断言）**全部 PASS**，工作区与两个发布压缩包均 **0 敏感文件残留**。
> 当前仅余 **1 项中危（仅限本机打包包内嵌 Python `3.14.8`，通过 GitHub Actions 云端打包可自动消除）** 与 **3 项低危纵深防御建议**。

---

## 一、项目概况与本次审核范围

| 项目属性 | 详情 |
| --- | --- |
| **应用名称 / 版本** | Free AI Gateway `v1.6.1`（[gateway.py](gateway.py#L65)） |
| **核心技术栈** | Python 3.9+ 纯标准库网关 + 单页原生存放管理界面 HTML/CSS/JS + Windows 原生 Win32 托盘 / `pywebview` (Edge WebView2) 桌面壳 |
| **运行时外部依赖** | **0 个第三方运行时依赖**（纯源码运行）；Windows EXE 仅内嵌 `pywebview==6.2.1` 与 `pythonnet==3.2.1` |
| **构建期依赖清单** | [requirements-build.txt](requirements-build.txt)：3 个直接依赖 + 12 个显式锁版本间接依赖（共 15 项） |
| **版本控制状态** | 本地目录无 `.git/`（远端 GitHub 历史提交是否曾含密钥标注：**「待确认」**） |
| **本次审核文件** | [gateway.py](gateway.py)（6,293 行）、[desktop_app.py](desktop_app.py)（936 行）、[admin_ui.html](admin_ui.html)（2,502 行）、[package_release.py](scripts/package_release.py)（116 行）、[smoke_binary.py](scripts/smoke_binary.py)（166 行）、[build.yml](.github/workflows/build.yml)（160 行）、[build_exe.bat](build_exe.bat)（86 行）、[run.bat](run.bat)（134 行）、[prepare_portable.bat](prepare_portable.bat)（71 行）、[requirements-build.txt](requirements-build.txt)、[RELEASE_NOTES.md](RELEASE_NOTES.md)、`tests/` 全部 64 项测试及 `dist/` 全部产物 |

---

## 二、问题汇总表（含 `v1.6.0` 修复复核与 `v1.6.1` 当前状态）

### 2.1 当前 `v1.6.1` 残余与纵深建议项

| 编号 | 类别 | 严重级别 | 位置 | 简要描述 | 状态 |
| --- | --- | --- | --- | --- | --- |
| **SEC-V161-01** | 依赖 / 运行时 | **Medium**（仅限本地打包包） | `.build_venv/pyvenv.cfg`、`dist/FreeAIGateway-v1.6.1-Windows.zip` | 本机 `.build_venv` 继承系统 Python `3.14.8` / OpenSSL `3.5.9`，导致本地生成的 `Windows.zip` 未含 Python `3.14.10`（`CVE-2026-115557`）与 `3.14.11` 补丁（**GitHub Actions 已锁定 `3.14.11`，走云端发布即自动消除**） | 待开发者决定 |
| **SEC-V161-02** | 代码 / 密钥 | **Low** | [gateway.py](gateway.py#L4840-L4897) | 当用户**显式勾选**联网探活时，未对明显非目标第三方高危前缀（`sk-ant-`、`sk-proj-`、`ghp_`、`AKIA`、`fgw-`、`adm-` 等）前置拒发，且无 AccountID 的传统 Cloudflare Token 仍会先向 Cohere 探测一次 | 建议关注 |
| **SEC-V161-03** | 代码 / 边界鲁棒性 | **Low** | [gateway.py](gateway.py#L208)、[gateway.py](gateway.py#L3235)、[gateway.py](gateway.py#L3679)、[admin_ui.html](admin_ui.html#L916) | `dpapi_decrypt_secret` 解码 UTF-8 未兜底 `UnicodeDecodeError`；渠道保存入口 `api_key` 仅剥离 `\r`/`\n` 未拒绝其余 C0 控制字符；配置导入 `gateway_api_key` 未做占位符检查；前端导入提示文案可补充跨机 DPAPI 迁移说明 | 建议关注 |
| **SEC-V161-04** | 依赖 / 构建期 | **Low**（仅构建期） | [requirements-build.txt](requirements-build.txt#L11)、[build.yml](.github/workflows/build.yml#L26) | 构建期依赖 `setuptools==84.2.1` 已为 PyPI 当前最新版，但 NVD 记录 `CVE-2026-145817` 影响 `<= 84.2.1`（本项目运行时已 `--exclude-module setuptools` 彻底排除，实际无利用面，待上游出 `84.2.2+` 后跟进）；可选 macOS 矩阵仍为 `3.12` | 建议关注 |

### 2.2 上一轮 `v1.6.0` 审计项逐一闭环复核

| 原编号 | 原级别 | `v1.6.1` 实测验证结果 | 复核状态 |
| --- | --- | --- | --- |
| **SEC-V160-01** | High | `detect_provider_for_key`、`auto_import_keys_batch` 与 `/api/admin/channels/auto-import` 默认 `allow_network_probe=False`（100% 离线）；新增 `cohere` 备注离线识别与全角/中文分隔符解析（正则线性无 ReDoS）；前端新增默认**未勾选**的显式联网探测开关且文案与实现完全一致；`test_v161_sec01` 等通过 | **已修复** |
| **SEC-V160-02** | Medium | 5 处 DPAPI 缺陷全部修复：① 覆盖 `gateway_api_key`、`admin_token`、含密代理、`api_key`、`extra_headers`；② `_unreadable_disk_secrets` 持久回填跨机不可解密密文（含临时会话 `admin_token` 与 `/v1/` 空密钥 fail-closed）；③ `CryptProtectData` 失败严格抛错中止并回滚内存状态，绝不明文落盘；④ `import_config_bundle` 自动尝试解密并拒绝不可解密的 `enc:v1:`，上游发包/拉模型/测试/查额度全部增加 `enc:v1:` 防御拦截；⑤ 输入/输出原生缓冲均在 `LocalFree` 前 `ctypes.memset(..., 0, ...)` 清零。`test_v161_sec02` 与 `smoke_binary.py` 通过 | **已修复** |
| **SEC-V160-03** | Medium | `SSEThinkingStreamFilter` 强制实施单行 `1MB`、暂存事件 `512` 条 / `1MB`、正文前思考流 `4MB` 硬上限，超限抛出 `ValueError` 并由 `_handle_chat_completions` 安全捕获切换渠道；勾选探活上限 `10` 条、`6s` 单次超时、`30s` 总预算；渠道计数移入 `state.lock`。`test_v161_sec03` 通过 | **已修复** |
| **SEC-V160-04** | Medium | `.build_venv` 隔离 + `--exclude-module` 已彻底剔除 `cryptography` / `MarkupSafe` / `importlib_metadata` / `setuptools` / `pkg_resources`（`Windows.zip` 由 `18.38 MB` 瘦身至 `13.11 MB`），`smoke_binary.py` 自动断言；`run.bat`、`prepare_portable.bat`、`build.yml` 均升级至 `Python 3.14.11` 且 SHA-256 与官方完全匹配；仅余本机打包包内嵌 `3.14.8`（转列为 `SEC-V161-01`） | **大部分已修复**（余 `SEC-V161-01`） |
| **SEC-V160-05** | Medium | `dist/` 已清理至仅剩 `v1.6.1` 产物与统一 `SHA256SUMS-Windows.txt`；全仓库零 `config.json` / `usage_stats.json` / `gateway_logs.jsonl` 残留；`build_exe.bat` 补充 `gateway_logs.jsonl` 警告与 `build/`/`.spec` 清理；`package_release.py` 补齐无 Git 白名单源码打包。`test_packaging.py` 全部通过 | **已修复** |
| **SEC-V160-06** | Low | `account_tag` 控制字符拦截、`get_log_file_info()` 移除 `path`、POSIX `os.open(..., 0o600 \| O_NOFOLLOW)`、`_read_tail_text_bounded` 16MB 上限、`test_single_channel` 重试配额预留、`run_due_cooldown_retests` 401–404 续冷、`_handle_chat_completions` 超时兜底 `30s` 全部落地。`test_v161_sec06` 通过 | **已修复** |
| **SEC-V160-07** | Low | 移除旧版 `#token=` 入口；2 处独立 `fetch` 补齐 `401` 清理 `sessionStorage`；批量 `<textarea>` 设 `spellcheck="false" autocomplete="off" autocapitalize="off"`；静态徽章更新为 `v1.6.1`；`desktop_app.py` 64 位安全 `OpenProcess`/`GetExitCodeProcess` 自动回收非存活 WebView2 `session_<pid>` 目录。`test_v161_sec07` 与 `test_desktop.py` 通过 | **已修复** |

---

## 三、依赖、运行时与发布产物实测核验

### 3.1 `dist/` 发布产物与校验和实测

| 产物文件 | 大小 | 条目数 | SHA-256 实测值 | 核验结论 |
| --- | --- | --- | --- | --- |
| `dist/FreeAIGateway-v1.6.1-Windows.zip` | `13,108,825 B` (12.50 MiB) | `118` | `16e497ea43ed3babf017079e227f1ba8d9aad7f63b1f1801053214366acae0c9` | 与 `SHA256SUMS-Windows.txt` **一致**；仅内嵌 `pywebview==6.2.1`、`pythonnet==3.2.1`；**0 敏感文件、0 冗余包**；内嵌本机 Python `3.14.8`（见 `SEC-V161-01`） |
| `dist/FreeAIGateway-v1.6.1-Source.zip` | `182,821 B` (178.5 KiB) | `21` | `927ffae43b68c45a33e3b94b8edc07d1dc36678a4b5c1672f7badef68b75ab65` | 与 `SHA256SUMS-Windows.txt` **一致**；仅含白名单干净源码与 `源码运行说明.txt`；**0 `.build_venv`、0 `__pycache__`、0 私有配置** |
| `dist/SHA256SUMS-Windows.txt` | `199 B` | 2 行 | `e174c3e6c97754ae9e868e991b3899a5b74c601bfc8bf7416cf40556deadb9b6` | 与上述两份 ZIP 哈希完全一致 |

### 3.2 官方嵌入式 Python 校验和与构建依赖核验

- **便携脚本运行时校验**（[run.bat](run.bat#L9-L10)、[prepare_portable.bat](prepare_portable.bat#L8-L10)）：
  - 版本已升至 **`Python 3.14.11`**（含 `CVE-2026-115557` eMudhra CA 拉黑、`CVE-2026-116566` `getaddrinfo` 空字节、`libexpat 2.11.0`、`zstd 1.6.0` 等最新补丁）。
  - 经与 `python.org` 官方发布校验和交叉比对，`EXPECTED_SHA256=52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964` 与官方 `python-3.14.11-embed-amd64.zip` **100% 一致**。
- **`requirements-build.txt`（15 项锁版依赖）**：
  - `pyinstaller==6.22.2`、`pywebview==6.2.1`、`pythonnet==3.2.1`、`bottle==0.13.5`、`cffi==2.1.1`、`clr_loader==0.3.1`、`pefile==2024.8.26`、`pycparser==3.0`、`packaging==26.3`、`pyinstaller-hooks-contrib==2026.7`、`pywin32-ctypes==0.2.3`、`altgraph==0.17.5`、`typing_extensions==4.16.0`、`proxy_tools==0.1.0`：均无已知活跃 CVE/GHSA（`proxy_tools` 长期无更新，仅作 `pywebview` 轻量间接依赖）。
  - `setuptools==84.2.1`：已为当前 PyPI 最新版；NVD 披露 `CVE-2026-145817` 影响 `<= 84.2.1`，但仅在构建期使用且已被 `--exclude-module setuptools` 排除出运行时产物，无实际利用路径。

---

## 四、自动化验证结果（全量通过）

| 检查项 | 执行命令 / 范围 | 实测结果 |
| --- | --- | --- |
| Python 字节码语法检查 | `python -m py_compile gateway.py desktop_app.py scripts/package_release.py scripts/smoke_binary.py` | **PASS**（exit 0） |
| 前端 JS 语法与单标签校验 | `admin_ui.html`（1 个 `<script>`，65,029 字符，0 处 `innerHTML`/`eval`）+ `node --check` | **PASS**（exit 0） |
| 全量单元与安全集成测试 | `python -m unittest discover -s tests -v`（`test_gateway.py` 53 项 + `test_desktop.py` 7 项 + `test_packaging.py` 4 项） | **64 / 64 OK**（`1.748s`） |
| `v1.6.1` 二进制冒烟与 DPAPI/包体断言 | `python scripts/smoke_binary.py dist/FreeAIGateway-v1.6.1/FreeAIGateway-v1.6.1.exe --version 1.6.1 --expect-onedir` | **PASS**（验证启动、图标、鉴权、DPAPI 全凭据加密持久化、无 `log_file.path` 暴露、`_internal` 零冗余包、无 `_MEI` 临时释放） |
| 全目录密钥与私密文件扫描 | 扫描源码、测试、文档、配置与 `dist/`（排除 `.build_venv`） | **0 真实密钥泄露 · 0 个人运行文件残留** |

---

## 五、剩余决策与后续建议

### 5.1 需开发者决定：`SEC-V161-01` 本地打包包的 Python `3.14.8` 运行时

- **现状**：[build.yml](.github/workflows/build.yml#L26)（GitHub Actions）与 [run.bat](run.bat#L9) 均已升级至 **`Python 3.14.11`**，但本地构建环境安装的是 `Python 3.14.8`（`.build_venv/pyvenv.cfg`），因此本地产出的 `dist/FreeAIGateway-v1.6.1-Windows.zip` 仍打包了 `python314.dll (3.14.8)`。
- **可选方案**：
  - **方案 A（推荐）**：直接将源码推送到 GitHub（**不要提交 `.build_venv/`、`dist/`、`__pycache__/`**），触发 `build.yml` 工作流（或打 `v1.6.1` 标签）由 GitHub Actions 云端自动使用 `Python 3.14.11` 打包并发布 GitHub Release。
  - **方案 B（若手工上传本地压缩包）**：将本机 Python 升级至官方 `3.14.11`，删除 `.build_venv/` 后重新运行 `build_exe.bat`、`smoke_binary.py` 与 `package_release.py` 生成新版压缩包再上传。

### 5.2 低危纵深加固与上传前提醒

1. **推送 GitHub 注意事项**：
   - 上传仓库代码时只提交源码与文档文件，**切勿**将 `.build_venv/`、`dist/`、`__pycache__/` 提交到源码分支。
   - 远端历史 Commit / 旧 Release 如曾误传过真实 API Key（本机无 `.git/` 标注「待确认」），请务必到对应 AI 平台吊销轮换。
2. **后续迭代可顺手补齐的低危项**（不阻塞 `v1.6.1` 发布）：
   - `SEC-V161-02`：在 `detect_provider_for_key()` 进入显式联网探活前拒发 `sk-ant-` / `sk-proj-` / 非 `sk-or-` 的 `sk-` / `ghp_` / `gho_` / `github_pat_` / `AKIA` / `fgw-` / `adm-` 前缀。
   - `SEC-V161-03`：`dpapi_decrypt_secret` 捕获 `UnicodeDecodeError` 返回 `("", False)`；渠道保存入口 `api_key` 统一执行 `_has_control_chars()` 校验；`import_config_bundle` 校验导入的 `gateway_api_key` 非占位符；微调 [admin_ui.html](admin_ui.html#L916) 导入提示文字补充 DPAPI 跨机迁移提示。
   - `SEC-V161-04`：关注 PyPI `setuptools > 84.2.1` 发布后同步更新 `requirements-build.txt`。
