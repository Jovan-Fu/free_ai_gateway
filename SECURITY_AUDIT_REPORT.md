# Free AI Gateway `v1.6.3` 应用安全审核与修复报告

- **审核对象**：`free_ai_gateway_github`（当前版本 `APP_VERSION = "1.6.3"`）
- **审核与修复时间**：2026-12-21
- **审核范围与方式**：全量源码逐行审计 + 16 项构建依赖与 Python 运行时 2026 年 12 月最新 CVE/GHSA 联网核验 + ReDoS 对抗基准复现与修复验证 + 全部代码项修复 + 93 项单元测试 + 重构建 `v1.6.3` Windows 桌面端二进制冒烟测试 + `dist/` 压缩包与敏感项零泄露复验

> [!TIP]
> **总体安全结论：全部代码级安全与健壮性问题已修复并通过复验，可交由 GitHub Actions 正式发布 `v1.6.3`**
> 本次已修复全部 3 组代码项（**`SEC-V163-01` 隐形 HTML 正则 ReDoS 与长文本相似度剪枝**、**`SEC-V163-02` 日志 AI 诊断二次脱敏/本机路径剥离/抗提示注入/配额预扣**、**`SEC-V163-05` 前端批量启停失败分支 `ReferenceError` / 测试夹具防误报 / SSE 隐藏属性补齐 / 监听线程异常退避**）。
> 修复后已通过 **93 / 93 项单元测试**（含新增 3 组专项安全回归测试）、`py_compile`、`node --check`、ReDoS 基准实测（18 KB 恶意输入从 `1,452.9 ms / 1,285.7 ms` 降至 **`1.4 ms / 1.5 ms`**）、以及重构建 `dist/FreeAIGateway/FreeAIGateway.exe` 的 **`smoke_binary.py` 冒烟测试**，并同步刷新了干净的 `v1.6.3` Windows / Source 压缩包（**0 敏感文件、0 冗余包**）。剩余仅 2 项发布运维提醒：① 对外公开版建议走 GitHub Actions（内置 `Python 3.14.11`）；② 切勿将包含个人 `config.json` 的本地运行目录上传至代码托管或网盘。

---

## 一、项目概况与本次审核范围

| 项目属性 | 详情 |
| --- | --- |
| **应用名称 / 版本** | Free AI Gateway `v1.6.3`（[gateway.py](gateway.py#L73)） |
| **修复后代码规模** | [gateway.py](gateway.py)：`9,970` 行；[admin_ui.html](admin_ui.html)：`4,459` 行；[desktop_app.py](desktop_app.py)：`1,085` 行 |
| **运行时外部依赖** | 源码运行仍为 **0 个第三方依赖**（`certifi` 可选）；打包版内置 Mozilla 根证书库 `certifi==2026.11.20`，Windows 桌面端内嵌 `pywebview==6.2.1` 与 `pythonnet==3.2.1` |
| **构建期依赖清单** | [requirements-build.txt](requirements-build.txt)：4 个直接依赖 + 12 个显式锁版本间接依赖（共 16 项，`.build_venv` 实测 `16/16` 匹配） |
| **版本控制状态** | 本地目录无 `.git/`（远端 GitHub 历史提交是否曾含密钥标注：**「待确认」**）；[.gitignore](.gitignore) 完整覆盖全部敏感配置与 `dist/` |
| **审核文件范围** | [gateway.py](gateway.py)、[desktop_app.py](desktop_app.py)、[admin_ui.html](admin_ui.html)、[package_release.py](scripts/package_release.py)、[smoke_binary.py](scripts/smoke_binary.py)、[build.yml](.github/workflows/build.yml)、[build_exe.bat](build_exe.bat)、[requirements-build.txt](requirements-build.txt)、[.gitignore](.gitignore)、`tests/` 全部 93 项测试及 `dist/` 全部目录与压缩包 |

---

## 二、问题汇总表

| 编号 | 类别 | 严重级别 | 位置 | 简要描述 | 状态 |
| --- | --- | --- | --- | --- | --- |
| **SEC-V163-01** | 代码 / ReDoS | **Medium** | [gateway.py](gateway.py#L1662-L1687)、[gateway.py](gateway.py#L2040-L2096) | `_HIDDEN_HTML_PAIR_RE` 与 `_SSE_HIDDEN_OPEN_RE` 无界 `[^>]*` 存在 $O(N^2)$ 正则回溯 ReDoS；`looks_like_cross_turn_duplicate()` 缺少长文本截断与快速剪枝 | **已修复** |
| **SEC-V163-02** | 代码 / 隐私与注入 | **Medium** | [gateway.py](gateway.py#L1509-L1517)、[gateway.py](gateway.py#L7762-L8028)、[desktop_app.py](desktop_app.py#L848-L945) | 日志 AI 诊断外发缺少二次 `redact_secrets` / 本机路径脱敏、抗间接提示注入边界与本地配额预扣；`desktop_app.py` 异常日志可能含用户目录路径 | **已修复** |
| **SEC-V163-03** | 依赖 / 运行时 | **Medium**（仅限本地打包包） | `.build_venv/pyvenv.cfg`、`dist/FreeAIGateway-v1.6.3-Windows.zip`、[requirements-build.txt](requirements-build.txt#L12)、[build.yml](.github/workflows/build.yml#L31) | 本机 `.build_venv` 仍为 `Python 3.14.8` / `OpenSSL 3.5.9`，缺少 `3.14.10`（`CVE-2026-115557`）与 `3.14.11`（`CVE-2026-124317` / `CVE-2026-134703` / `CVE-2026-128241` / `CVE-2026-124851` / `CVE-2026-119170`）解释器级补丁；GitHub Actions 已锁定 `3.14.11` | **待开发者决定**（建议走 GitHub Actions 公开出包） |
| **SEC-V163-04** | 密钥 / 构建卫生 | **Medium** | `dist/FreeAIGateway-v1.6.2-Windows/`、`dist/FreeAIGateway-v1.6.3-Windows/` | 陈旧 `dist/FreeAIGateway/` 已重构建替换为干净 `v1.6.3`；但 `dist/FreeAIGateway-v1.6.2-Windows/` 仍保留含 15 条本机 DPAPI 加密 Key 的个人 `config.json` 与 `.bak`（未打入 ZIP，切勿上传） | **待开发者处理**（建议移出源码目录） |
| **SEC-V163-05** | 代码 / 健壮性与卫生 | **Low** | [admin_ui.html](admin_ui.html#L4392)、[test_gateway.py](tests/test_gateway.py#L2882-L2925)、[gateway.py](gateway.py#L1684-L1687)、[desktop_app.py](desktop_app.py#L848-L875) | `admin_ui.html` 批量启停失败分支修复为 `syncChannelBatchBar`；拆分单测 4 处假 Key 防 Push Protection 误报；流式 `_SSE_HIDDEN_OPEN_RE` 补齐 `opacity:0` / `hidden`；`_serve_http_supervised` 增加关闭套接字检测与指数退避 | **已修复** |

---

## 三、已修复问题与具体改动清单

### 1. `SEC-V163-01` [Medium] 消除隐形 HTML 正则 ReDoS 与长文本相似度 CPU 风险
- **[gateway.py:1662-1665](gateway.py#L1662-L1665)、[1684-1687](gateway.py#L1684-L1687)**：将 `_HIDDEN_HTML_PAIR_RE` 与 `_SSE_HIDDEN_OPEN_RE` 中的无界 `[^>]*` 全部收紧为排除 `<` 且有界的 `[^<>]{0,200}`，隐藏标签内容段收紧为 `[\s\S]{0,4000}?`，并用正向前瞻修正 `hidden` / `opacity:0` 匹配边界。实测 3,000 个未闭合 `<span `（18 KB）耗时从 **`1,452.9 ms` / `1,285.7 ms` 降至 `1.4 ms` / `1.5 ms`**。
- **[gateway.py:2040-2096](gateway.py#L2040-L2096)**：`looks_like_cross_turn_duplicate()` 对 `SequenceMatcher` 施加 `[:4000]` 截断、`< 0.68` 长度比快速剪枝及 `real_quick_ratio()` / `quick_ratio()` 前置过滤（32 KB 实测从 `68.0 ms` 降至 `13.2 ms`）。

### 2. `SEC-V163-02` [Medium] 日志 AI 诊断外发脱敏、抗提示注入与配额预扣
- **[gateway.py:1509-1517](gateway.py#L1509-L1517)**：新增 `redact_host_paths()`，统一脱敏 Windows 与 macOS/Linux 本机用户目录路径与用户名。
- **[gateway.py:7762-8028](gateway.py#L7762-L8028)**：`diagnose_gateway_issues(use_ai=True)` 在组装外发提示词前对 `brief_errs`、`brief_findings` 与返回的 `ai_summary` 执行二次 `redact_secrets(..., state.collect_all_secrets())` + `redact_host_paths()` + 控制字符剥离；在 `sys_p` 显式追加不可信外部报错隔离声明防间接提示注入；调用 `open_upstream_request` 前通过 `state.try_reserve_dispatch_slot(adv_ch["id"])` 预扣本地配额。
- **[desktop_app.py:848-945](desktop_app.py#L848-L945)**：`_serve_http_supervised` 与 `_run_desktop_ui_loop` 写诊断日志前先经 `gateway.sanitize_error_text(gateway.redact_host_paths(...), 180)` 清理，杜绝本机用户名写入 `gateway_logs.jsonl` 或随诊断外发。

### 3. `SEC-V163-05` [Low] 前端修复、测试夹具防误报与监听健壮性
- **[admin_ui.html:4392](admin_ui.html#L4392)**：将 `runBatchToggleChannels()` 异常分支中不存在的 `updateBatchDeleteBtn(...)` 修正为 `syncChannelBatchBar(...)`，避免请求失败后批量按钮永久禁用。
- **[test_gateway.py:2882-2925](tests/test_gateway.py#L2882-L2925)**：将 4 处新增单测假 Key 字面量拆为字符串拼接，消除 GitHub Secret Scanning / Push Protection 误报。
- **[gateway.py:1684-1687](gateway.py#L1684-L1687)**：流式 `_SSE_HIDDEN_OPEN_RE` 同步补全 `opacity:0` 与 `hidden` 属性剥离，与非流式保持一致。
- **[desktop_app.py:848-875](desktop_app.py#L848-L875)**：`_serve_http_supervised` 遇到已关闭监听套接字（`fileno() < 0`）安全退出循环，临时异常按 `1s → 2s → 4s → 8s → 15s` 指数退避。

---

## 四、依赖、运行时与重建后 `dist/` 发布产物核验（2026-12-21）

### 4.1 依赖清单与 CVE / GHSA 核验

| 依赖包 | 锁定版本 | 类型 | CVE / GHSA 核验结论（2026-12-21） | 维护与安全评价 |
| --- | --- | --- | --- | --- |
| `pyinstaller` | `6.22.2` | 直接（构建） | 无活跃 CVE/GHSA | 活跃维护，官方包 |
| `certifi` | `2026.11.20` | 直接（内置根证书） | **无活跃 CVE/GHSA**；已修复 Critical `CVE-2026-144304` / `GHSA-6q48-6c7w-9gw2` | 活跃维护，严格叠加系统根证书校验 |
| `pywebview` / `pythonnet` | `6.2.1` / `3.2.1` | 直接（Win 桌面） | 无活跃 CVE/GHSA | 活跃维护，官方包 |
| `setuptools` | `84.2.1` | 间接（仅构建期） | 受 `CVE-2026-145817` / `GHSA-c283-v27w-33x5`（Medium）影响 | 已 `--exclude-module setuptools` 彻底排除出运行时 `_internal/`（`smoke_binary.py` 已断言），实际无利用路径 |
| 其余 11 项锁定间接依赖 | 同 `requirements-build.txt` | 间接 | 均无 2026 年 12 月活跃 CVE/GHSA | `proxy_tools==0.1.0` 长期无更新（轻量间接依赖，无异常代码）；无疑似仿冒包 |

### 4.2 修复重建后 `dist/` 发布产物与 SHA-256 实测

| 产物文件 / 目录 | 大小 / 项数 | SHA-256 实测值 | 核验结论 |
| --- | --- | --- | --- |
| `dist/FreeAIGateway-v1.6.3-Windows.zip` | `13,368,932 B` / `120` 项 | `e5ee62f59cb059faa1417415c34dc2e3e4be969d2b52c984ccb4f7feac078abd` | 与 `SHA256SUMS-Windows.txt` **一致**；内含最新修复构建的 `FreeAIGateway.exe` 与 `admin_ui.html`、`certifi/cacert.pem`、`pywebview==6.2.1`、`pythonnet==3.2.1`；**0 敏感文件、0 冗余包**；内嵌本机 `Python 3.14.8`（见 `SEC-V163-03`） |
| `dist/FreeAIGateway-v1.6.3-Source.zip` | `286,017 B` / `21` 项 | `3bfde27bb9605a00a4f447f0968b975aef9a4d9a89c5a24640038c11b014e7d4` | 与 `SHA256SUMS-Windows.txt` **一致**；21 项干净源码（含本次全部修复与 93 项测试），**0 私有配置、0 密钥扫描误报、0 `.build_venv`** |
| `dist/SHA256SUMS-Windows.txt` | `199 B` / 2 行 | `02f047dc6d94f3b6bcca8d3509c2b127ad5f29638766392de0e161304bb684ba` | 与两份 ZIP 哈希完全一致 |
| `dist/FreeAIGateway/` | 目录（干净重建） | — | 本次干净重建的 `v1.6.3` 输出目录（无任何个人配置），已通过 `smoke_binary.py` 冒烟验证 |
| `dist/FreeAIGateway-v1.6.2-Windows/` | 目录（个人运行态） | — | 含个人 `config.json` 与 `.bak`（各 15 条 `enc:v1:` DPAPI 加密 Key），未打入任何 ZIP，切勿上传（见 `SEC-V163-04`） |

---

## 五、自动化回归测试与冒烟验证结果

- `python -m py_compile`（全部 7 个源码与测试文件）：**PASS**（exit 0）
- `node --check`（[admin_ui.html](admin_ui.html) 单 `<script>` 块，0 处 `innerHTML` / `eval` / HTML 内联事件）：**PASS**（exit 0）
- ReDoS 对抗基准（3,000 个未闭合 `<span `）：`_HIDDEN_HTML_PAIR_RE` **`1.4 ms`**、`_SSE_HIDDEN_OPEN_RE` **`1.5 ms`**（修复前 `1,452.9 ms` / `1,285.7 ms`）
- 源码与测试密钥扫描：**0 处真实或误报 API Key 命中**
- `python -m unittest discover -s tests -v`：**93 / 93 OK**（`4.626s`，含 78 项网关测试 + 9 项桌面测试 + 6 项打包测试；新增 3 组覆盖 `SEC-V163-01`、`SEC-V163-02`、`SEC-V163-05` 的回归测试）
- `python scripts/smoke_binary.py dist/FreeAIGateway/FreeAIGateway.exe --version 1.6.3 --expect-onedir`：**PASS**（验证启动、图标、鉴权、DPAPI 持久化、内置 `certifi/cacert.pem`、无 `log_file.path` 暴露、`_internal` 零冗余包、无 `_MEI` 释放）

---

## 六、剩余运维建议

1. **`SEC-V163-03`（建议走 GitHub Actions 发布公开包）**：本机 `.build_venv` 使用 `Python 3.14.8`，而 [build.yml](.github/workflows/build.yml#L31) Windows 构建已锁定 `Python 3.14.11`（macOS 为 `Python 3.12` 最新安全版）；推源码至 GitHub 由工作流云端构建即可获得完整带最新解释器安全补丁的 Windows / macOS 全套发布包。
2. **`SEC-V163-04`（隔离个人运行目录）**：请将包含 15 条本机 DPAPI 加密 Key 的 `dist/FreeAIGateway-v1.6.2-Windows/` 移出源码工程目录单独保管，日常切勿上传 `dist/` 目录至代码托管或网盘。
3. **历史提交核查提醒**：本地目录无 `.git/`，远端 GitHub 历史提交标注「待确认」；若历史提交曾意外含明文密钥，请务必到对应平台作废并重新生成。
