# Free AI Gateway v1.5.1 应用安全审核与最终校验报告

> **审核对象**：`C:\Users\qingxin\.gemini\antigravity\scratch\free_ai_gateway_github`  
> **最终版本**：`v1.5.1`（从 `v1.5.0` 仅递增小版本号）  
> **复核时间**：2026-12-08  
> **最终校验结论**：✅ **通过（可发布）** — 已修复全部 14 项可落地安全与供应链问题；全量单元测试 **43 / 43 通过**、`python -O` 打包安全门禁 **3 / 3 通过**、`v1.5.1` 二进制冒烟测试 **PASS**、隔离打包产物 `_internal` 零冗余依赖、全目录最新密钥扫描 **0 命中**（仅余远端 Git 历史与历史 Cohere Key 是否曾外发需开发者最终确认）。

---

## 一、项目概况与审核范围

| 项目属性 | 详情 |
| --- | --- |
| **项目名称与版本** | Free AI Gateway `v1.5.1`（本地 OpenAI 兼容 API 轮询网关 + Windows 桌面托盘端） |
| **主要语言与框架** | Python（本地构建环境 `3.14.8` / `OpenSSL 3.5.9`；便携自动下载运行时 `3.14.10`）、原生 HTML/CSS/Vanilla JS、Windows Batch / PowerShell、GitHub Actions YAML |
| **包管理器与清单** | `pip`，依赖清单见 [requirements-build.txt](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/requirements-build.txt)（已锁定全部直接与传递构建依赖） |
| **依赖数量** | **核心运行时网关**：0 个第三方依赖（100% Python 标准库）<br>**构建/桌面端直接依赖**：3 个（`pyinstaller==6.22.2`、`pywebview==6.2.1`、`pythonnet==3.2.1`）<br>**锁定传递依赖**：12 个（见第三节）<br>**CI/CD Actions**：4 个官方 `actions/*`（全部锁定 40 位 Commit SHA；**0 个第三方 Action**） |
| **审核范围** | 全部源码（[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py)、[desktop_app.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/desktop_app.py)、[admin_ui.html](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/admin_ui.html)）、打包与冒烟脚本（[package_release.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/scripts/package_release.py)、[smoke_binary.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/scripts/smoke_binary.py)）、批处理脚本（[run.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/run.bat)、[prepare_portable.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/prepare_portable.bat)、[build_exe.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/build_exe.bat)）、CI/CD（[build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml)）、配置与忽略规则（[.gitignore](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.gitignore)、[config.example.json](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/config.example.json)）、测试套件（[tests/](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/tests)）、文档与构建产物（[dist/](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/dist)） |
| **审核局限（待确认项）** | 1. 本地环境未安装 `pip-audit`，依赖安全核验通过 `pip show`、隔离环境安装清单、`dist/_internal/*.dist-info` 清点并与 OSV.dev / GHSA / NVD 公开安全数据库交叉比对完成。<br>2. 当前工作目录不含 `.git/` 元数据，无法离线审计远程 GitHub 仓库历史提交记录（标注为**「待确认」**）。 |

---

## 二、问题汇总表（最终复核状态）

| 编号 | 类别 | 严重级别 | 位置 | 问题描述 | 最终状态 |
| --- | --- | --- | --- | --- | --- |
| **SEC-01** | 密钥 | **High** | 原 `dist/FreeAIGateway-v1.5.0/config.json`、[build_exe.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/build_exe.bat#L65-L70) | 原构建产物目录残留含明文 Cohere API Key（`XqeB46...W7yX`）及本地口令的 `config.json` | **本地文件已清理 + 预警已加固**（若旧包曾外发须到 Cohere 轮换 Key，待开发者确认） |
| **DEP-01** | 依赖 | **High** | [prepare_portable.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/prepare_portable.bat#L8-L46)、[run.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/run.bat#L9-L108) | 原下载过时嵌入式 Python `3.12.10`（缺后续安全补丁）且无 SHA-256 完整性校验 | **已修复**（升级至 `3.14.10` + 强制 SHA-256 校验） |
| **CODE-01** | 代码 | **High** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L719-L741) | SSRF IP 黑名单遗漏 RFC 6598 CGNAT（`100.64.0.0/10`，含 Tailscale / 阿里云元数据 `100.100.100.200`）与 IPv6 `6to4`/`Teredo` 封装内网地址 | **已修复** |
| **CODE-02** | 代码 | **High** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L1297-L1334)、[L3361](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3361)、[desktop_app.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/desktop_app.py#L622-L651)、[L822](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/desktop_app.py#L822)、[admin_ui.html](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/admin_ui.html#L799-L830) | 永久 `admin_token` 经 URL fragment、回退浏览器命令行及 WebView2 `private_mode=False` 历史库暴露 | **已修复**（60 秒单次 `#bootstrap=` 引导码 + `private_mode=True`） |
| **CODE-03** | 代码 | **High** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L815-L824)、[L1489-L1498](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L1489-L1498) | 复制 `config.example.json` 为 `config.json` 启动时，公开占位字符串可直接生效为有效口令 | **已修复** |
| **CODE-04** | 代码 | **High** | [prepare_portable.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/prepare_portable.bat#L31)、[L52](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/prepare_portable.bat#L52)、[run.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/run.bat#L91)、[L114](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/run.bat#L114) | 批处理调用 PowerShell 时单引号拼接路径，路径含 `'` 可触发任意 PowerShell 命令注入 | **已修复** |
| **CODE-05** | 代码 | **High** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L1532-L1566) | 含明文密钥配置文件使用可预测 `.tmp` 路径且 POSIX 端默认 `0644` 权限过宽 | **已修复**（`mkstemp` + `fsync` + POSIX `0600`） |
| **CODE-06a** | 代码（CI） | **High** | [.github/workflows/build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L39-L79)、[L105-L115](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L105-L115) | CI 工作流 `run:` 中直接插值 `${{ steps.version.outputs.value }}` 与 `${{ matrix.platform }}` 且未校验版本格式 | **已修复** |
| **CODE-06b** | 代码（CI） | **High** | [.github/workflows/build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L30-L162) | 具备 `contents: write` 权限的第三方 `softprops/action-gh-release@v2` 及官方 `actions/*` 未锁定至 40 位 Commit SHA | **已修复**（移除第三方 Action 改用内置 `gh release create`，4 个官方 Action 全部锁定 40 位 SHA） |
| **DEP-02** | 依赖 | **Medium** | [requirements-build.txt](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/requirements-build.txt#L1-L18)、[build_exe.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/build_exe.bat#L21-L55) | 原未锁定传递依赖且全局环境打包混入 `cryptography`/`MarkupSafe`/`importlib_metadata` | **已修复**（全量锁定传递依赖 + `.build_venv` 隔离构建，`v1.5.1` `_internal` 零冗余包） |
| **CODE-07** | 代码 | **Medium** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L750-L765)、[L2589-L2870](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L2589-L2870)、[admin_ui.html](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/admin_ui.html#L910-L928) | 上游域名子串匹配导致非 OpenRouter 渠道密钥可能误发往 OpenRouter 端点，Cloudflare Account ID 缺少路径穿越防护 | **已修复** |
| **CODE-08** | 代码 | **Medium** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3046-L3265) | `/api/admin/*` 与 `OPTIONS` 允许任意本机跨端口 `Origin` 携带 `X-Admin-Token`、缺 `Vary: Origin` 与 `Sec-Fetch-Site: cross-site` 拦截 | **已修复** |
| **CODE-09** | 代码 | **Medium** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L785-L802)、[L1673](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L1673)、[L3575](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3575)、[L3647](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3647) | `X-Gateway-Model` 响应头未过滤 CRLF 控制字符、`extra_headers` 未禁传输敏感头且管理快照明文回传自定义头 | **已修复** |
| **CODE-10** | 代码 | **Medium** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L69-L71)、[L3094](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3094)、[L3297-L3318](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3297-L3318)、[admin_ui.html](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/admin_ui.html#L878-L896) | 管理页 CSP 放行 `script-src 'unsafe-inline'`、缺 `Referrer-Policy` / `base-uri` / `form-action` / `object-src`；前端链接未校验 `http(s):`；EXE 优先加载外部 HTML | **已修复** |
| **CODE-11** | 代码 | **Low** | [gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L2907-L2915)、[desktop_app.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/desktop_app.py#L24-L88)、[package_release.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/scripts/package_release.py#L9-L65) | 单渠道测试未保留请求前密钥脱敏；打包隐私门禁依赖 `assert` 且漏拦 `.env`/`*WITH_KEYS*`；回退图标落盘共享临时目录、端口缺范围校验及嵌入式 Python `._pth` 路径缺失 | **已修复** |
| **DEP-03** | 依赖 | **Low** | 间接依赖 `proxy_tools==0.1.0` | 自 2014-05 起长期停更（由 `pywebview` 引入），代码极简无外部依赖，当前无公开 CVE | **建议关注** |
| **SEC-02** | 密钥 | **Low** | 远端 Git 仓库历史 & 旧 `dist/FreeAIGateway-v1.5.0/` | 本地已无任何 `config.json`（全扫 0 命中）；本地无 `.git/` 目录，远端历史记录**待确认**；旧版 `dist/FreeAIGateway-v1.5.0/` 目录（不含 `config.json`）待旧进程退出后删除 | **待开发者确认** |

---

## 三、依赖与运行时安全核验

### 3.1 直接构建依赖、便携运行时与 CI Actions（最终锁定状态）

| 组件 | 最终锁定版本 / 校验指纹 | 位置 | 漏洞库核验（OSV / GHSA / NVD） | 结论 |
| --- | --- | --- | --- | --- |
| `pyinstaller` | `6.22.2` | [requirements-build.txt](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/requirements-build.txt#L2) | 无直接未修复 CVE（CVE-2025-59042 / CVE-2023-49797 均已在 `< 6.0.0` 修复） | 安全 |
| `pywebview` | `6.2.1`（Windows） | [requirements-build.txt](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/requirements-build.txt#L3) | 无直接 CVE / GHSA | 安全 |
| `pythonnet` | `3.2.1`（Windows） | [requirements-build.txt](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/requirements-build.txt#L4) | 无直接 CVE / GHSA | 安全 |
| **Python 嵌入式运行包（Windows 64-bit）** | `3.14.10`<br>SHA-256: `90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159` | [prepare_portable.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/prepare_portable.bat#L8-L10)、[run.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/run.bat#L9-L10) | 官方活跃维护最新安全版本（2026-10-25 发布），包含全部 3.12.11+ 历史标准库安全修复 | **已升级并强制哈希校验** |
| `actions/checkout` | `@11bd71901bbe5b1630ceea73d27597364c9af683` (`v4.2.2`) | [build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L30)、[L96](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L96) | 官方 Action，40 位 SHA 不可变锁定 | 安全 |
| `actions/setup-python` | `@a26af69be951a213d495a4c3e4e4022e16d87065` (`v5.6.0`) | [build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L33)、[L99](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L99) | 官方 Action，40 位 SHA 不可变锁定 | 安全 |
| `actions/upload-artifact` | `@ea165f8d65b6e75b540449e92b4886f43607fa02` (`v4.6.2`) | [build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L80) | 官方 Action，40 位 SHA 不可变锁定 | 安全 |
| `actions/download-artifact` | `@d3f86a106a0bac45b974a628896c90dbdf5c8093` (`v4.3.0`) | [build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L115) | 官方 Action，40 位 SHA 不可变锁定 | 安全 |
| GitHub Release 发布器 | 预装官方 `gh release create` CLI（已彻底移除 `softprops/action-gh-release`） | [build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L156) | 零第三方发布 Action 供应链暴露面 | 安全 |

### 3.2 已锁定的传递构建依赖（共 12 个）

| 依赖包 | 锁定版本 | 引入链路 | 漏洞核验结果 | 维护状态 |
| --- | --- | --- | --- | --- |
| `altgraph` | `0.17.5` | `pyinstaller` | 无公开 CVE | 正常 |
| `packaging` | `26.3` | `pyinstaller` | 无公开 CVE | 活跃 |
| `pyinstaller-hooks-contrib` | `2026.7` | `pyinstaller` | 无公开 CVE | 活跃 |
| `setuptools` | `84.0.0` | `pyinstaller` | 无未修复 CVE（CVE-2024-6345 / CVE-2025-47273 已于 78.1.1 修复） | 活跃 |
| `pefile` | `2024.8.26` | `pyinstaller`（Win） | 无公开 CVE | 正常 |
| `pywin32-ctypes` | `0.2.3` | `pyinstaller`（Win） | 无公开 CVE | 正常 |
| `clr_loader` | `0.3.1` | `pythonnet`（Win） | 无公开 CVE | 正常 |
| `cffi` | `2.1.1` | `clr_loader`（Win） | 无公开 CVE | 正常 |
| `pycparser` | `3.0` | `cffi`（Win） | 无公开 CVE | 正常 |
| `bottle` | `0.13.5` | `pywebview`（Win） | 无未修复 CVE（历史 CVE-2022-31799 等已于 0.12.20 修复） | 活跃 |
| `proxy_tools` | `0.1.0` | `pywebview`（Win） | 无公开 CVE | **2014-05 起停更（DEP-03 关注）** |
| `typing_extensions` | `4.16.0` | `pywebview`（Win） | 无公开 CVE | 活跃 |

> **隔离打包复核结果**：`dist/FreeAIGateway-v1.5.1/_internal/*.dist-info` 仅保留 **`pythonnet-3.2.1.dist-info`** 与 **`pywebview-6.2.1.dist-info`**；旧版误打入的 `cryptography`、`MarkupSafe`、`importlib_metadata` 已全部清除。全部依赖包名均经人工复核，**无仿冒包或遥测后门包**。

---

## 四、已修复问题、具体改动与最终校验结果

### 4.1 代码与安全架构修复清单
1. **SSRF 拦截补全（CODE-01）**：[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L719-L741) 增加 `not ip_obj.is_global`，并递归拆包校验 IPv6 `ipv4_mapped`、`sixtofour`、`teredo` 内嵌地址，封堵 `100.64.0.0/10`（含阿里云元数据 `100.100.100.200`）绕过。
2. **一次性引导码 + WebView2 隐私模式（CODE-02）**：[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L1297-L1334)、[L3361](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3361)、[desktop_app.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/desktop_app.py#L622-L651)、[L822](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/desktop_app.py#L822)、[admin_ui.html](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/admin_ui.html#L799-L830) 改用 60 秒单次有效 `#bootstrap=bst-...` 兑换口令，WebView2 开启 `private_mode=True` 与 PID 隔离临时会话目录，永久 `admin_token` 不再出现在 URL、进程命令行或磁盘历史库中；手动登录成功后立即清空密码输入框 DOM 值。
3. **占位符口令自动替换（CODE-03）**：[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L815-L824)、[L1489-L1498](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L1489-L1498) 自动识别 `config.example.json` 占位符并强制重生成高熵随机令牌，同时校验 `port` 范围与过滤非法 `channels` 条目。
4. **批处理 PowerShell 注入修复 + 嵌入式 Python 3.14.10 与 SHA-256 强制校验（CODE-04 / DEP-01）**：[prepare_portable.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/prepare_portable.bat#L8-L52) 与 [run.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/run.bat#L9-L114) 全面改用环境变量 `$env:...` 传参消除引号注入，升级拉取官方 `Python 3.14.10` 并用 `Get-FileHash -Algorithm SHA256` 强制校验（不匹配立刻删包中止）；32 位系统在无官方校验和时安全拒绝自动下载并引导官网安装。
5. **配置文件原子落盘与权限收紧（CODE-05）**：[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L1532-L1566) 改用 `tempfile.mkstemp` + `fsync` + POSIX `chmod 0o600` + `os.replace`。
6. **CI/CD 供应链全面锁定（CODE-06a / CODE-06b）**：[.github/workflows/build.yml](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.github/workflows/build.yml#L30-L162) 增加 `APP_VERSION` 严格正则校验并全部改用 `env:` 传递消除脚本注入；4 个官方 `actions/*` 锁定至 40 位 Commit SHA；移除第三方 `softprops/action-gh-release@v2`，改用预装 `gh release create`。
7. **精确域名匹配防跨站密钥误发（CODE-07）**：[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L750-L765)、[L2589-L2870](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L2589-L2870) 与 [admin_ui.html](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/admin_ui.html#L910-L928) 改用严格 `hostname` 匹配，阻止伪造路径/子域触发 OpenRouter 密钥外发或 Cloudflare 路径穿越。
8. **管理接口同源同端口隔离与 CORS 加固（CODE-08）**：[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3046-L3265) 要求 `Origin` 无 path/query/fragment、拦截 `/api/*` 与 `/v1/*` 的 `Sec-Fetch-Site: cross-site`、`/api/admin/*` 严限同源同端口、`/v1/*` CORS 移除 `X-Admin-Token` 并补齐 `Vary: Origin`。
9. **防响应头 CRLF 注入与敏感头过滤（CODE-09）**：[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L785-L802)、[L1673](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L1673)、[L3575](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3575)、[L3647](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3647) 拒绝 `name`/`model`/`proxy_url` 控制字符、安全编码 `X-Gateway-Model`、禁止 `extra_headers` 覆盖传输/代理头并在管理快照脱敏。
10. **CSP Nonce + Referrer 策略 + 协议校验 + 内置 UI 优先（CODE-10）**：[gateway.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L69-L71)、[L3094](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3094)、[L3297-L3318](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/gateway.py#L3297-L3318) 注入每请求随机 CSP nonce（移除 `script-src 'unsafe-inline'`）与 `Referrer-Policy: no-referrer`，打包模式优先加载 `_internal/admin_ui.html`；[admin_ui.html](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/admin_ui.html#L878-L896) 强制链接为 `https:`/`http:` 协议。
11. **隔离打包、门禁增强与嵌入式路径修复（DEP-02 / CODE-11）**：[desktop_app.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/desktop_app.py#L24-L88) 显式注入脚本目录至 `sys.path` 兼容嵌入式 Python `._pth`、私有目录写入回退图标、校验端口范围；[package_release.py](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/scripts/package_release.py#L9-L65) 将 `assert` 替换为不可被 `-O` 跳过的 `_require()` 并拦截 `.env*`/`*WITH_KEYS*`/`*.pem`/`*.key`；[build_exe.bat](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/build_exe.bat#L21-L70) 改用 `.build_venv` 隔离构建并增加个人配置预警；[.gitignore](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/.gitignore) 补全 `.env*`、`.build_venv/`、`.venv/` 及私钥证书忽略规则。

### 4.2 最终测试与构建产物校验结果

| 校验项 | 执行命令 / 范围 | 结果 |
| --- | --- | --- |
| **Python & 前端 JS 语法检查** | `python -m py_compile` + `node --check`（`admin_ui.html` 内联脚本） | ✅ 全部 0 错误 |
| **完整单元测试与安全回归** | `python -m unittest discover -s tests -v`（含新增 7 组安全测试） | ✅ **43 / 43 OK**（1.042s） |
| **优化模式打包门禁测试** | `python -O -m unittest tests.test_packaging -v` | ✅ **3 / 3 OK** |
| **`v1.5.1` 二进制冒烟验收** | `python scripts/smoke_binary.py dist/FreeAIGateway-v1.5.1/FreeAIGateway-v1.5.1.exe --version 1.5.1 --expect-onedir` | ✅ **PASS**（启动、页面/图标、401 鉴权、重启配置持久化、无 `_MEI` 自解压） |
| **全目录与压缩包密钥复扫** | 覆盖全部源码、脚本、文档、`dist/` 目录及 2 个 `v1.5.1` 压缩包 | ✅ **0 处密钥命中**，压缩包 `private_or_bloat=[]` |
| **隔离构建纯净度核验** | `dist/FreeAIGateway-v1.5.1/_internal/*.dist-info` | ✅ 仅含 `pythonnet-3.2.1`、`pywebview-6.2.1` |

### 4.3 `v1.5.1` 发布包与 SHA-256 校验清单（[SHA256SUMS.txt](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/dist/SHA256SUMS.txt)）

| 文件名 | 文件大小 | 包含文件数 | SHA-256 校验和 |
| --- | --- | --- | --- |
| [FreeAIGateway-v1.5.1-Windows.zip](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/dist/FreeAIGateway-v1.5.1-Windows.zip) | 14,063,252 bytes (14.06 MB) | 126 | `b986f68750f6c09c1fea06a3cd4fc662f8292d658cbd268bf7eaedc3bbe1125d` |
| [FreeAIGateway-v1.5.1-Source.zip](file:///C:/Users/qingxin/.gemini/antigravity/scratch/free_ai_gateway_github/dist/FreeAIGateway-v1.5.1-Source.zip) | 126,304 bytes (126 KB) | 21 | `1d0f3e7cdca5ac158232a4c42a65dee5174456f39899928cbabcb37693157190` |

---

## 五、仍需开发者最终确认的 3 项跟进事项

1. **Cohere API Key 轮换确认（SEC-01）**：原 `dist/FreeAIGateway-v1.5.0/config.json`（现已被移除）曾含明文 Cohere API Key（`XqeB46...W7yX`）。若旧版 `dist/FreeAIGateway-v1.5.0/` 目录**曾外发或上传**，请务必登录 Cohere 控制台（`https://dashboard.cohere.com/api-keys`）作废并重新生成；若从未离开本机则无外泄风险。
2. **清理残留旧版空壳目录 `dist/FreeAIGateway-v1.5.0/`**：该目录已不含 `config.json`（仅剩 `FreeAIGateway-v1.5.0.exe` 与 `_internal/`），此前因旧托盘进程占用 `ClrLoader.dll` 未能删除；退出旧版后可直接手动删除，使 `dist/` 内只剩 `v1.5.1`。
3. **远端 GitHub 仓库历史复核（SEC-02，待确认）**：因本目录无 `.git/`，建议在完整 Git 克隆仓库中执行一次历史排查，确认早期提交未曾夹带密钥：
   ```bash
   git log --all --stat -- config.json "config.json.*" "*WITH_KEYS*" ".env"
   ```

---

## 六、其余审查结果与剩余风险

- **无未修复的代码漏洞**：本次逐文件核查覆盖了注入、SSRF、DNS Rebinding、XSS/DOM Sink（`admin_ui.html` 全文 0 处 `innerHTML`/`eval`/`new Function`/`document.write`）、CSRF/CORS、加密与 TLS（全程 `ssl.create_default_context()`，无禁用证书校验）、日志脱敏、桌面 WebView2 安全及 CI/CD 供应链。
- **剩余固有风险与长期建议**：
  1. **本机明文配置存储**：`config.json` 仍为明文 JSON（方便便携升级），建议在文档提醒勿解压至多用户共享目录，后续可考虑引入 Windows DPAPI 可选加密存储。
  2. **无商业代码签名证书**：公开分发仍可能触发个别杀软启发式告警，建议配合 GitHub Actions `SHA256SUMS.txt` 与可选的 `actions/attest-build-provenance` 提供构建溯源。
  3. **Windows 剪贴板历史**：点击复制 API Key 会进入系统剪贴板，若开启了 Windows 剪贴板云同步建议留意清理。
  4. **发布触发治理**：`build.yml` 支持 commit message 含 `[release]` 直接发版，多人协作时建议收敛为仅受保护的 `v*` Tag 或带审批的手动 `workflow_dispatch`。
  5. **间接依赖关注**：`proxy_tools==0.1.0` 长期停更，暂无已知 CVE，后续随 `pywebview` 上游版本迭代持续观察即可。
