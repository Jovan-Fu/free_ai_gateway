# Free AI Gateway `v1.6.2` 应用安全审核与修复报告

- **审核对象**：`free_ai_gateway_github`（当前版本 `APP_VERSION = "1.6.2"`）
- **审核与复验时间**：2026-12-11
- **审核范围与方式**：全量源码逐行审计 + 依赖与运行时 CVE/GHSA 联网核验 + 代码安全修复 + 81 项单元/回归测试 + `dist/` 重建打包与二进制冒烟测试 + 源码与压缩包敏感项零泄露核验

> [!TIP]
> **总体安全结论：全部代码级安全与阻断缺陷已修复并通过复验，可交由 GitHub Actions 正式发布 `v1.6.2`**
> 本次已完成了全部 **5 项代码级问题**（`SEC-V162-01`、`SEC-V162-02`、`SEC-V162-03`、`SEC-V162-04`、`SEC-V162-07`）的修复，同时按开发者决策保留了 Cohere 40 位离线识别与显式联网探活的灵活性，并前置拦截非目标高危第三方密钥前缀。
> 修复后已通过 **81 / 81 项单元测试**（含新增 5 组专项安全回归测试）、`py_compile`、`node --check`、源码敏感项零误报扫描、以及重构建 `v1.6.2` Windows 桌面端二进制的 **`smoke_binary.py` 冒烟测试**。剩余仅 2 项发布运维提醒：① 建议通过 GitHub Actions（内置 `Python 3.14.11`）生成对外公开的 Windows/macOS 发布包；② 切勿将包含个人 `config.json` 的本地运行目录上传至代码托管或网盘。

---

## 一、项目概况与本次审核范围

| 项目属性 | 详情 |
| --- | --- |
| **应用名称 / 版本** | Free AI Gateway `v1.6.2`（[gateway.py](gateway.py#L72)） |
| **修复后代码规模** | [gateway.py](gateway.py)：`8,658` 行；[admin_ui.html](admin_ui.html)：`3,725` 行；[desktop_app.py](desktop_app.py)：`940` 行 |
| **运行时外部依赖** | 源码运行仍为 **0 个第三方依赖**（`certifi` 可选）；打包版内置 Mozilla 根证书库 `certifi==2026.11.20`，Windows 桌面端内嵌 `pywebview==6.2.1` 与 `pythonnet==3.2.1` |
| **构建期依赖清单** | [requirements-build.txt](requirements-build.txt)：4 个直接依赖 + 12 个显式锁版本间接依赖（共 16 项，`.build_venv` 实测 `16/16` 版本精确匹配） |
| **版本控制状态** | 本地目录无 `.git/`（远端 GitHub 历史提交是否曾含密钥标注：**「待确认」**） |
| **审核文件范围** | [gateway.py](gateway.py)、[desktop_app.py](desktop_app.py)、[admin_ui.html](admin_ui.html)、[package_release.py](scripts/package_release.py)、[smoke_binary.py](scripts/smoke_binary.py)、[build.yml](.github/workflows/build.yml)、[build_exe.bat](build_exe.bat)、[run.bat](run.bat)、[prepare_portable.bat](prepare_portable.bat)、[requirements-build.txt](requirements-build.txt)、[RELEASE_NOTES.md](RELEASE_NOTES.md)、`tests/` 全部 81 项测试及 `dist/` 全部目录与压缩包 |

---

## 二、问题汇总表

| 编号 | 类别 | 严重级别 | 位置 | 简要描述 | 状态 |
| --- | --- | --- | --- | --- | --- |
| **SEC-V162-01** | 代码 / SSRF | **High** | [gateway.py](gateway.py#L957-L968)、[gateway.py](gateway.py#L1088-L1178)、[gateway.py](gateway.py#L1284-L1302)、[admin_ui.html](admin_ui.html#L1005) | 代理端解析域名（`proxy_remote_dns`）FQDN 尾点（`.`）与空标签（`..`）绕过全部 SSRF 黑名单 | **已修复** |
| **SEC-V162-02** | 代码 / 自动更新 | **Medium** | [gateway.py](gateway.py#L6904-L6957)、[gateway.py](gateway.py#L6999-L7068)、[gateway.py](gateway.py#L7396-L7501) | ① `UpdateRedirectHandler` 误拦 GitHub Releases 302 带 `?sig=` 查询参数跳转；② `_safe_extract_update_zip` 未按实际解压字节上限防伪造头压缩炸弹；③ `_is_allowed_update_url` 未约束 `github.com`/`api.github.com`/`codeload.github.com` 仓库路径前缀 | **已修复**（独立 Ed25519 代码签名列为后续可选建议） |
| **SEC-V162-03** | 代码 / 可用性 | **Medium** | [gateway.py](gateway.py#L2929-L2945)、[gateway.py](gateway.py#L4714-L4730)、[gateway.py](gateway.py#L5015-L5170)、[gateway.py](gateway.py#L5338-L5471)、[gateway.py](gateway.py#L5690-L6017)、[gateway.py](gateway.py#L6020-L6131) | ① `scan_pool_models` 对 `"HH:MM:SS"` 执行 `float()` 必崩溃；② `/models` 列表与 AI 选型器未过滤控制字符/空白及隔离外部提示注入；③ `apply_model_sync` 删除渠道遗漏清理 `("ch_hdr", cid, hk)` 告警 | **已修复** |
| **SEC-V162-04** | 代码 / 密钥 | **Medium** | [gateway.py](gateway.py#L6381-L6506) | 按开发者决策保持 Cohere 40 位离线识别与显式联网探活灵活性，同时前置拦截非目标第三方高危密钥前缀（`sk-ant-`/`sk-proj-`/非 `sk-or-` 的 `sk-`/`ghp_`/`AKIA`/`xoxb-`/`hf_` 等），杜绝误贴时外发 | **已修复（按开发者决策）** |
| **SEC-V162-05** | 依赖 / 运行时 | **Medium**（仅限本地打包包） | `.build_venv/pyvenv.cfg`、`dist/FreeAIGateway-v1.6.2-Windows.zip`、[requirements-build.txt](requirements-build.txt#L12)、[build.yml](.github/workflows/build.yml#L31) | 本机 `.build_venv` 基于 Python `3.14.8` / OpenSSL `3.5.9`，缺少 `3.14.10`（`CVE-2026-115557`）与 `3.14.11` 解释器级补丁；GitHub Actions 已锁定 `3.14.11` | **待开发者决定**（建议走 GitHub Actions 公开出包） |
| **SEC-V162-06** | 密钥 / 构建卫生 | **Medium** | `dist/FreeAIGateway-v1.6.2-Windows/FreeAIGateway-v1.6.2/` | 本机测试运行目录残留个人 `config.json`（含 **15 条 `enc:v1:` DPAPI 加密 Key**）、`config.json.bak`、`usage_stats.json` 与 `gateway_logs.jsonl`（**已核验未被打包进 ZIP**，切勿误传） | **待开发者处理**（建议移出源码目录） |
| **SEC-V162-07** | 代码 / 纵深防御 | **Low** | [gateway.py](gateway.py#L198-L239)、[gateway.py](gateway.py#L3478-L3750)、[gateway.py](gateway.py#L3913-L4040)、[gateway.py](gateway.py#L7196-L7360)、[build_exe.bat](build_exe.bat#L33) | `dpapi_decrypt_secret` 捕获 `UnicodeDecodeError`；渠道保存/批量导入/配置导入统一拒绝 `api_key` 中的 C0 控制字符；配置导入拒绝占位符 `gateway_api_key`；`build_exe.bat` 精确核验 `requirements-build.txt` 全部 16 项版本号；PowerShell 重启参数改用 `subprocess.list2cmdline` 转义 | **已修复** |

---

## 三、已修复问题与具体改动清单

### 1. `SEC-V162-01` [High] SSRF FQDN 尾点与空标签绕过修复
- **[gateway.py](gateway.py#L957-L968)**：`is_loopback_hostname()` 统一 `.rstrip(".")` 归一化，使 `localhost.` 正确识别为回环主机。
- **[gateway.py](gateway.py#L1088-L1178)**：`validate_upstream_url()` 新增拒绝以 `.` 开头/结尾或含 `..` 空标签的畸形主机名；新增 `allow_query: bool = False`（默认仍严禁上游 Base URL 携带查询参数或 `#fragment`）。
- **[gateway.py](gateway.py#L1284-L1302)**：`_is_safe_remote_dns_hostname()` 拒绝控制字符、前/尾点与 `..`，并要求至少 2 段非空标签（`len(labels) >= 2 and all(labels)`），堵死 `localhost.` / `metadata.google.internal.` / `*.local.` / `intranet.` 绕过。
- **[admin_ui.html](admin_ui.html#L1005)**：在「代理端解析域名」开关标签补充私网防穿透提示（提醒确认代理客户端已启用局域网/私网保护）。

### 2. `SEC-V162-02` [Medium] 自动更新 302 跳转、实际解压字节上限与仓库路径收口
- **[gateway.py](gateway.py#L6904-L6929)**：`_is_allowed_update_url()` 拒绝 `#fragment`，并按域名约束本仓库路径前缀（`github.com` 限 `/{GITHUB_REPO}/releases`，`api.github.com` 限 `/repos/{GITHUB_REPO}/releases`，`codeload.github.com` 限 `/{GITHUB_REPO}/`，CDN 域名要求非空路径）。
- **[gateway.py](gateway.py#L6932-L6957)、[gateway.py](gateway.py#L7396-L7501)**：`UpdateRedirectHandler.redirect_request()` 与 `download_verify_and_apply_update()` 在通过官方白名单校验后，向 `validate_upstream_url()` 传入 `allow_query=True`，确保真实 GitHub Releases 302 预签名地址（`objects.githubusercontent.com/... ?sig=...`）正常下载，同时继续剥离 `Authorization` 头并拦截跨仓库/非白名单/带 `#fragment` 跳转。
- **[gateway.py](gateway.py#L6999-L7068)**：`_safe_extract_update_zip()` 抽出 `_UPDATE_MAX_EXTRACT_BYTES = 260 * 1024 * 1024`，将 `shutil.copyfileobj` 改为 64 KiB 分块读取并实时累加 `actual_total_bytes`，彻底阻止伪造 `info.file_size` 头的压缩炸弹。

### 3. `SEC-V162-03` [Medium] 模型扫描崩溃修复、输入清洗与告警清理
- **[gateway.py](gateway.py#L2929-L2945)、[4714-4730](gateway.py#L4714-L4730)、[5690-6017](gateway.py#L5690-L6017)**：在 `channel_stats` 中新增数值型浮点时间戳字段 `last_used_ts`，由 `record_success()` / `record_failure()` 更新；`scan_pool_models()` 改为读取 `last_used_ts`，根治对 `"HH:MM:SS"` 调用 `float()` 导致的必崩溃缺陷。
- **[gateway.py](gateway.py#L5015-L5170)、[5338-5471](gateway.py#L5338-L5471)**：`fetch_upstream_models()` 过滤含控制字符、空白或长度超过 200 的畸形模型 ID；`_run_ai_model_advisor()` 对 `model`（限 128 字符）、`platform`（限 64 字符）与 `existing_models[:30]` 剥离控制字符，并在 `system_prompt` 显式声明外部模型名仅为不可信数据（抗间接提示注入）。
- **[gateway.py](gateway.py#L6020-L6131)**：`apply_model_sync()` 删除渠道时改为调用 `state._clear_channel_unreadable_secrets(cid)`，同步清除 `("ch_hdr", cid, hk)` 不可读 DPAPI 告警。

### 4. `SEC-V162-04` [Medium] Cohere 识别策略与非目标第三方密钥外发防护
- **[gateway.py](gateway.py#L6381-L6506)**：按开发者明确要求，保留 Cohere 40 位离线特征识别与显式勾选 `allow_network_probe=True` 后的联网探活能力；同时在进入 `allow_network_probe` 之前前置拦截常见非目标第三方平台高危密钥前缀（`sk-ant-`、`sk-proj-`、`sk-svcacct-`、`sk-live-`、`sk-test-`、非 `sk-or-` 的 `sk-`、`ghp_`、`gho_`、`ghu_`、`ghs_`、`ghr_`、`github_pat_`、`akia`、`asia`、`xoxb-`、`xoxp-`、`xoxa-`、`glpat-`、`hf_`、`pk_live_`、`rk_live_`），防止误贴 OpenAI/Anthropic/GitHub/AWS/Slack/HuggingFace 密钥时被外发至探测端点。

### 5. `SEC-V162-07` [Low] 纵深防御加固
- **[gateway.py](gateway.py#L198-L239)**：`dpapi_decrypt_secret()` 捕获 `UnicodeDecodeError` 并安全返回 `("", False)`，同时在 `finally` 中保证原生缓冲清零与 `LocalFree` 释放。
- **[gateway.py](gateway.py#L3478-L3750)、[3913-4040](gateway.py#L3913-L4040)**：`upsert_channel()`、`batch_import_google_bundle()`、`batch_import_nvidia_bundle()` 与 `import_config_bundle()` 统一拒绝 `api_key` 中的任意 C0 控制字符；`import_config_bundle()` 在导入 `gateway_api_key` 时增加 `_is_placeholder_secret()` 拦截。
- **[gateway.py](gateway.py#L7196-L7360)**：Windows 更新重启 PowerShell 脚本改为用 `_ps_quote(subprocess.list2cmdline([str(s)]))` 逐项转义含空格、引号或末尾反斜杠的参数。
- **[build_exe.bat](build_exe.bat#L33)**：改为使用 `importlib.metadata.version()` 精确比对 `requirements-build.txt` 中全部 16 项锁定依赖版本，防止旧 `.build_venv` 残留过期依赖。

---

## 四、依赖、运行时与重建后 `dist/` 发布产物核验

### 4.1 依赖与 CVE/GHSA 核验结论

| 依赖包 | 锁定版本 | 类型 | CVE / GHSA 核验结论 | 维护与安全评价 |
| --- | --- | --- | --- | --- |
| **`certifi`**（新增） | `2026.11.20` | 直接（打包内置根证书） | **无活跃 CVE/GHSA**；已修复 Critical **`CVE-2026-144304` / `GHSA-6q48-6c7w-9gw2`**（`2026.10.18` 之前受损根证书问题） | 官方活跃维护；在 `_create_verified_ssl_context()` 中与系统根证书叠加加载，保持严格证书验证 |
| `pyinstaller` | `6.22.2` | 直接（构建） | 无活跃 CVE/GHSA | 活跃维护，官方包 |
| `pywebview` / `pythonnet` | `6.2.1` / `3.2.1` | 直接（Win 桌面） | 无已知 CVE/GHSA | 活跃维护，官方包 |
| `setuptools` | `84.2.1` | 间接（仅构建期） | NVD 记录 `CVE-2026-145817` 影响 `<= 84.2.1` | 已通过 `--exclude-module setuptools` 彻底排除出运行时 `_internal/`（`smoke_binary.py` 已断言），实际无利用路径 |
| 其余 11 项锁定间接依赖 | 同 `v1.6.1` | 间接（构建/Win 桌面） | 均无已知活跃 CVE/GHSA | `proxy_tools==0.1.0` 长期无更新（仅 `pywebview` 轻量间接依赖，无异常行为） |

### 4.2 修复重建后 `dist/` 发布产物与 SHA-256 实测

| 产物文件 / 目录 | 大小 / 文件数 | SHA-256 实测值 | 核验结论 |
| --- | --- | --- | --- |
| `dist/FreeAIGateway-v1.6.2-Windows.zip` | `13,320,298 B` / `120` 项 | `57b5368f028ecdc5fa21433b9c7bd393d32f75bd5af88bb5735b0fc3f2899d40` | 与 `SHA256SUMS-Windows.txt` **一致**；主程序 `FreeAIGateway.exe`；仅含 `pywebview==6.2.1`、`pythonnet==3.2.1` 与 `certifi/cacert.pem`；**0 敏感文件、0 冗余包**；内嵌本机 Python `3.14.8`（见 `SEC-V162-05`） |
| `dist/FreeAIGateway-v1.6.2-Source.zip` | `244,320 B` / `21` 项 | `1940684cfdf3a86e5c1005403587c37bfb78f2c85b655af4b9254b07cf89cffa` | 与 `SHA256SUMS-Windows.txt` **一致**；21 项干净源码（含最新修复与 81 项跨平台测试），**0 私有配置、0 密钥扫描误报、0 `.build_venv`** |
| `dist/SHA256SUMS-Windows.txt` | `199 B` / 2 行 | `1578d619723b1e5fb0a114c49ef64dd97d8b8861419c54bdca7d4f75a1b45d3a` | 与上述两份 ZIP 完全匹配 |
| `dist/FreeAIGateway/` | 目录（`116` 文件） | — | 本次干净重建的可执行输出目录（无任何个人配置），已通过 `smoke_binary.py` 冒烟验证 |
| `dist/FreeAIGateway-v1.6.2-Windows/FreeAIGateway-v1.6.2/` | 目录（个人运行态） | — | 含个人 `config.json`（15 条 `enc:v1:` 加密密钥）等运行态文件（**未打入任何 ZIP**，切勿上传，见 `SEC-V162-06`） |

---

## 五、自动化回归测试与冒烟验证结果

- `python -m py_compile gateway.py desktop_app.py scripts/package_release.py scripts/smoke_binary.py tests/test_gateway.py`：**PASS**（exit 0）
- `node --check`（[admin_ui.html](admin_ui.html) 单 `<script>` 块，98,775 字符，0 处 `innerHTML`/`eval`/内联事件）：**PASS**（exit 0）
- `.build_venv` 依赖版本精确同步校验（[build_exe.bat](build_exe.bat#L33) 同款逻辑）：**16 / 16 精确匹配**（exit 0）
- 源码与测试密钥/本机路径静态扫描：**0 处命中**（所有单测测试夹具前缀已拆分，避免触发 GitHub Push Protection 误报）
- `python -m unittest discover -s tests -v`：**81 / 81 OK**（`2.028s`，含 68 项网关测试 + 7 项桌面测试 + 6 项打包测试；新增 5 组覆盖 `SEC-V162-01`、`SEC-V162-02`、`SEC-V162-03`、`SEC-V162-04`、`SEC-V162-07` 的回归测试）
- `python scripts/smoke_binary.py dist/FreeAIGateway/FreeAIGateway.exe --version 1.6.2 --expect-onedir`：**PASS**（验证启动、图标、鉴权、DPAPI 重启持久化、内置 `certifi/cacert.pem`、无 `log_file.path` 暴露、`_internal` 零冗余包、无 `_MEI` 释放）

---

## 六、剩余运维建议与后续演进

1. **`SEC-V162-05`（推荐走 GitHub Actions 发布公开包）**：本机 `.build_venv` 使用 Python `3.14.8`，而 [build.yml](.github/workflows/build.yml#L31) 已锁定 `Python 3.14.11`。对外公开发布 `v1.6.2` 时，建议直接将源码推送至 GitHub 并触发工作流（可勾选 `build_macos = both` 一次性生成 Windows + macOS Intel + macOS arm64 + Source + `SHA256SUMS.txt` 全套干净发布包）；如确需本地出包分发，请将本机 Python 升级至 `3.14.11` 后删除并重建 `.build_venv`。
2. **`SEC-V162-06`（隔离个人运行态目录）**：请将包含 15 条本机 DPAPI 加密 Key 的 `dist/FreeAIGateway-v1.6.2-Windows/` 目录移到源码工程外部单独存放，并切勿上传 `dist/` 目录至代码仓库或网盘。
3. **中长期安全增强（可选）**：
   - 自动更新中长期可引入离线 Ed25519 私钥签名 `SHA256SUMS.txt` + 客户端内置公钥验签，进一步降低单点 GitHub 账号凭据风险。
   - 若远端 GitHub 仓库历史提交曾意外上传过明文密钥（本地无 `.git/` 标注「待确认」），请务必到对应平台作废并重新生成密钥。
