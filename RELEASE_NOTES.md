# Free AI Gateway v1.6.3（7×24 托盘保活根治断连 + 跨轮复读/隐形 HTML/提前发链接硬门禁 + 429 指数退避 + 跟随系统深浅色）

## 本次主要更新

### 1. 桌面端 7×24 托盘保活加固（根治每日 `Connection error.` 与微软 Edge 图标回退）
- **WebView2 与 HTTP 网关彻底解耦**：当 Windows / 微软 Edge 后台静默自动更新或渲染器意外关闭桌面窗口（用户并未点击「退出」）时，网关不再连带停服，而是立即写入 `桌面窗口意外退出` 诊断日志并自动转入右下角系统托盘继续 7×24 运行（点击托盘图标可随时重新打开管理页）。
- **HTTP 监听守护 + 回退可观测**：`GatewayHTTPThread` 新增异常自恢复监督循环；若本机缺少 WebView2 运行库或模块受安全软件拦截回退至独立浏览器窗口，将明确记录 `桌面窗口初始化回退` 原因，正常退出记录 `网关正常退出`，方便快速定位故障源。

### 2. 长对话防偏轨加固：隐形 HTML 剥离、跨轮复读/畸形空 JSON 拦截、短回复语言锚定与防提前发链接硬门禁
- **全链路剥离隐形 HTML 标签 + 畸形空 JSON 拦截与键名纠错**：在非流式（含 JSON 感知）与流式 SSE 响应中无条件剥离 `<span style="display:none">...</span>`、`<div>` 与 `<!-- ... -->` 注释；自动修复开源模型偶发手滑写错的 `._chat` / `._tag` 等 JSON 键名（防止正文被聊天软件吞掉），并在运行日志中透明记录「模型标记停止聊天」与「修复畸形JSON键名」；同步拦截空键/空壳 JSON（如 `{"": ""}`、`{}`、`{"_chat": "", "_tag": ""}`）自动切渠道（保留带 `_tag` 的正常静默停止指令）；加固 `conversation_allows_cjk`，忽略 `[人工发送]`/`[当前时间：...]` 元标签干扰。
- **单字母/短回复语言继承锚定**：当多轮外语对话中客户仅回复 `A`/`B`/`1`/表情等无明显语言特征的短消息时，自动向轻量模型注入「严格沿用上文会话语言，禁止切换为提示词中提及的其他国家语言（如意大利语）」锚定提醒，防止轻量模型答非所问变语种。
- **跨轮复读硬拦截**：开启「防重聊与严守流程强化」时，自动将本轮回复与最近 3 轮助手回复做相似度比对（≥82% 照搬复读或无故重发上一轮相同链接即触发带防复读纠偏指令 + 温度微调的自动重试/切渠道），同时强化单语护栏严禁把提示词内部等待说明/阶段注释翻译发送给客户。
- **防提前发链接硬门禁（可配置 `0~20` 轮）**：设置页新增 **「防提前发链接硬门禁」**，设定后若客户回复轮数未达阈值且前文尚未发过链接，将硬拦截回复中的一切 URL 并注入纠偏指令自动重写，杜绝首轮跳步直接发群链接。

### 3. Google 思考提速调优 + 429 深度根因提取 + 同 Key 速跳与保底降级 P2 + 日志一键诊断
- **Google 思考档位实测调优**：开启「关闭深度思考」时，自动为 `gemini-3.1-flash-lite` 注入 `reasoning_effort="none"`（3K 长提示词实测提速约 **2.5 倍**），为 `gemini-4-hydrogen` / `gemini-3.8-flash` / `gemini-3.7-flash` / `gemini-3.6-flash` / `gemini-3.5-flash` 注入 `"low"` 压低思考耗时（避开不支持 `"none"` 的 `3.5-flash-lite`），并在上游返回 400/422 时自动剥离重试。
- **429 深度根因提取 + 指数退避 + 同 Key 速跳保底降级 P2**：在截断日志前先完整解析 Google 429 原文，自动前置标明 `[limit:0 账号或代理地区无免费额度]` / `[今日/本月免费额度已满]` / `[每分钟并发限流(RPM)]`；同渠道连续 `429` 按 `65s → 300s → 1800s(停复测)` 指数退避，后台复测失败零刷屏并退还预扣额度；同一请求内遇到同账号 Key 的 `limit:0` 或连续 2 次 `429` 自动跳过同 Key 其余模型，并至少预留 2 次故障切换名额给 P2/P3 备用池（不再被多个 P1 失效通道耗尽 8 次重试导致 502）。
- **日志页「🩺 一键诊断报错」（离线规则引擎 + 可选健康 AI 总结）**：在「运行日志」页点击一键诊断，即使所有 Key 全挂也能 100% 离线精准定位失效 Key、Google `limit:0` 代理地区受限、代理断流、P1 阻塞与畸形空 JSON 并给出中文排查建议；可选勾选让池内健康渠道基于脱敏摘要二次总结（不传密钥与聊天内容）。
- **云端前缀缓存友好微粘性（可配置 `0~300s`）**：设置页新增「云端前缀缓存友好微粘性」，设 60 秒可在短时间内优先复用刚成功的同一快渠道，提高 Google / NVIDIA 云端隐式前缀缓存命中率。

### 4. 模型池实测更新（2026-12-16）与防小参数复读
- **NVIDIA 一键导入精简为 2 款超大参数旗舰**：保留 55B 激活的 `nemotron-3-ultra-550b-a55b` 与 12B 激活的 `nemotron-3.5-super-vl-120b-a12b`；剔除仅 3B 激活、长提示词易复读的 `nemotron-3.5-lightning-30b-a3b`（降至 P3 仅限短对话警示，并在模型扫描顾问中自动标为不建议）。
- **Google 预设同步更新**：一键导入优先排布两个 500 次高速 `Flash Lite` 主力，并新增 `gemini-3.7-flash`（P1）与 `gemma-4-26b-a4b-it`（P2）快捷模板。

### 5. 首页免费 API 隐私警示横幅 + 批量启停 + 一线大厂付费算账与接入 + 跟随系统深浅色
- **首页大红色隐私与训练风险警示横幅**：概览页置顶常驻醒目提醒，告知免费 API Key 可能被平台用于模型训练或人工审核，严禁输入敏感隐私内容并由使用者自负风险，同时提供一键直达付费大厂测算入口。
- **一线大厂官方付费接口 & 日/月花销实时计算器**：新增「💰 付费大厂与算账」分页，仅收录 Google Gemini 付费版、OpenAI 官方、Mistral AI 欧洲官方等一线大厂；输入提示词字数与每天回复条数即可实时算出每个模型的每日/每月（30天）美元与人民币花销（支持切换云端前缀缓存折扣），并支持「➕ 一键接入」。
- **渠道池批量停用 / 批量启用**：在渠道池批量操作栏新增「⏸️ 批量停用」与「▶️ 批量启用」，配合「同平台同模型机房宕机（如 NVIDIA `DEGRADED`）5 分钟级联绕行」与默认 **`60` 秒**云端前缀缓存微粘性，运维更省心。
- **短句完全照搬复读硬拦截**：修补 `< 25` 字符短句复读盲区，只要与上一轮回复一字不差完全照搬（≥6 字符）立即拦截重写；同步支持自适应识别原提示词及历史回复中的 `chat`/`tag` 或 `_chat`/`_tag` 键名并剥离多余 ```` ```json``` ```` 围栏。
- **跟随系统深色 / 浅色主题（Light / Dark）**：管理后台全面支持随 Windows / macOS 系统外观自动切换深色与浅色模式（`prefers-color-scheme: dark`），顶栏新增 **「🌗 跟随系统 / ☀️ 浅色 / 🌙 深色」** 一键切换按钮；Windows 原生桌面窗口同步适配深色背景与 Win10/11 沉浸式深色标题栏。

## 使用与升级
- 已安装 `v1.6.2` 的电脑可直接点击后台右上角 **「🔄 检查更新 → ⚡ 一键校验更新并重启」** 无缝原地升级至 `v1.6.3`（100% 保留全部配置与密钥）。

---

# Free AI Gateway v1.6.2（一键在线自动更新 + JSON 感知防混发 + Google 高峰分流 + Cohere 离线直认 + macOS 双架构与根证书完善）

## 本次主要更新

### 1. 一键在线自动更新（Windows + macOS Intel / Apple Silicon + 源码版）
- **自动匹配系统与芯片**：后台自动识别 Windows、macOS Intel（`x86_64`）、macOS Apple Silicon（`arm64`）及源码版对应官方发布包。
- **静默提示、可控更新**：启动后延迟静默检查 GitHub Releases，发现新版本仅在页面顶部温和提示，绝不未经确认强行重启打断回消息；也支持随时点击右上角 **「🔄 检查更新」**。
- **SHA-256 强校验与原地零损升级**：仅信任官方 GitHub Releases HTTPS 域名白名单，自动下载并核验 `SHA256SUMS.txt` 与 Zip-Slip 防护；更新时只替换程序文件，**100% 原地保留 `config.json`（含 Windows DPAPI 加密密钥）、`usage_stats.json` 与 `gateway_logs.jsonl`**，异常自动回滚，完成后自动重启。
- **主程序名统一**：Windows 桌面版主程序统一命名为 `FreeAIGateway.exe`（与 macOS 版 `FreeAIGateway` 一致），以后自动更新永不断裂桌面快捷方式。

### 2. JSON 感知防中外文混发 & `<中文标签>` 精准拦截
- 合法 JSON 结构（如 `{"_chat": "...", "_tag": "<有网><已发小组链接>"}`）仅检测面向客户的 `_chat` 正文，原样保留 `_tag` 等内部中文字段，绝不再破坏 JSON 留下非法逗号导致发不出消息。
- 当轻量模型漏写 JSON 外壳直接把 `<有网><已发小组链接>` 贴到外语纯文本时，自动拦截切换渠道重试，兜底时剥离 `<中文标签>`，确保客户绝不会看到内部标签；同步修复短回复 `"A"` / `"1"` 被历史 `_tag` 误判成中文客户的问题。

### 3. Cohere 40 位无前缀 Key 离线直认 + 同 Key 失效联动熔断
- **Cohere 一键识别修复**：支持 100% 本机离线识别 Cohere 40 位纯字母数字无前缀 Key（直接粘贴即可，无需手写 `cohere,` 前缀、也无需勾选联网探活），支持中英文逗号/顿号/冒号/空格分隔，并自动拦截误贴的本机 `fgw-` / `adm-` 密钥。
- **同 Key 失效联动熔断**：任一渠道触发 `401`、`403`（项目无免费层/需绑卡）或 `400`（API Key 无效）时，自动将同平台共享该 Key 的全部兄弟渠道一次性标红 **「Key失效/无免费额度」** 并停止循环复测；达到今日上限的渠道卡片明确显示橙色 **「今日达限」**。

### 4. 模型变动实时扫描同步（免软件升级）+ 侧边栏导航 + 渠道批量删除
- **在线扫描模型下架 / 新增（实测验真 + 池内 AI 自动把关一键选型）**：新增 **「🔍 扫描模型下架/新增」** 功能，直接拉取已配置各平台官方 `/models` 实时目录并并发发轻量探测验真，精准揪出僵尸 404（如 Google `2.5` / `4-argon`）、仅付费 `limit:0`、非聊天工具模型与重复别名；随后自动结合内置规则与**池内就绪主力 AI** 对每个新模型分出 **⭐ 推荐加入（自动勾选） / 💡 可选备用 / ⏭️ 不建议（自动折叠）** 并附中文大白话原因，不懂参数也能一键同步，**无需等待软件发版也能随时跟进模型变动**。
- **VPN 风格可折叠左侧导航栏**：管理后台重构为醒目的左侧可折叠侧边导航栏（支持展开文字 / 收起仅图标并记住状态，自带绿/黄/红实时状态角标），划分为 **「概览与接入」 / 「渠道池与模型」 / 「调度与保护设置」 / 「运行日志与排障」** 四大视图，告别单页拥挤滚动。
- **渠道池勾选批量删除**：渠道表新增多选复选框（支持表头全选与 `Shift` 连选），搭配 **「🎯 选中同 Key 全部」**（填错一把 6 模型 Key 时一秒全选删光）、**「🔴 选中失效 Key」**、**「选中未填 Key」** 快捷按钮及原子化 **「🗑️ 批量删除已选」**。

### 5. Google 高峰拥堵实时感知、24 小时热力图与智能随机分流 + 400 兼容修复
- **Google 尾部 `assistant` 轮次 400 修复**：发往 Google 的对话历史以 `assistant` 结尾时自动补中性续接轮，消除 `Requests ending with a model turn are not supported` 报错。
- **高峰拥堵感知与智能分流**：实时统计近 10 分钟与 24 小时 Google 429/503/超时拥堵率；检测到高峰拥堵（默认 ≥ 35%）时按可配置比例（默认 50%）将部分请求分流给健康 P2（NVIDIA / Cohere），两边互为即时故障兜底。
- **免费模型清单同步更新**：Google 一键导入剔除已下线报 404 的 `gemini-2.5-flash-lite`（精简为 6 个实测在线 P1 免费模型，共 1,080 次/天），官网入口更新为 `https://aistudio.google.com/api-keys`；Groq 预设同步更新为免费在线的 `openai/gpt-oss-120b`（`100次/天 · 10 RPM · 8K TPM`）。

### 6. 全平台内置最新根证书库 + macOS 双架构 + 代理兼容性增强
- Windows 与 macOS 打包版均内置最新 Mozilla 官方根证书包（`certifi`），并无条件叠加加载系统根证书（含 macOS `/etc/ssl/cert.pem`），彻底根治老旧 macOS / 精简版 Windows 报 `[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate` 的问题（保持 100% 严格 HTTPS 验证）；连接改为 IPv4 优先且不再把 `ssl.SSLError` 误报为 IPv6 `Errno 65`；提供 `macOS-Intel` 与 `macOS-arm64` 双架构发布包及双击可用的 `点我启动.command`。
- 设置页新增 **「代理端解析域名」** 兼容开关（适配 Clash / v2rayN 规则模式与 Fake-IP，消除 `Remote end closed` 断连问题）；后台复测连续网络异常达 2 次自动停止无效重试，本地 429 不覆盖上游冷却时间。

## 使用与升级
- 本次升级至 `v1.6.2` 后，后续新版本均可直接在管理后台点击 **「🔄 检查更新 → ⚡ 一键校验更新并重启」** 无缝升级，无需再次手动导出/导入配置。

---

# Free AI Gateway v1.6.1（全面安全审计修复：零外泄本地识别 + DPAPI 全凭据加密加固 + SSE/导入资源边界 + 干净隔离打包）

## 本次主要安全修复（对应安全审计 `SEC-V160-01` ~ `SEC-V160-07`）

### 1. 智能导入默认 100% 离线零外泄（`SEC-V160-01`）
- `detect_provider_for_key`、`auto_import_keys_batch` 与 `/api/admin/channels/auto-import` 默认 **`allow_network_probe = False`**，绝不再把未知前缀或误贴内容外发到 Cohere / Cloudflare 接口。
- 新增 100% 离线备注识别（Cohere Key 在同行写 `cohere, 你的Key` 或 `cohere:你的Key` 即可零联网入池）；管理页新增默认**不勾选**的「主动联网探活未知前缀 Key」显式确认开关，提示文案与实际行为完全一致。

### 2. Windows 原生 DPAPI 加密 5 项缺陷全量修复（`SEC-V160-02`）
- **全量敏感凭据加密**：除上游 `api_key` 与 `extra_headers` 外，同步加密 `gateway_api_key`、`admin_token` 以及含用户名/密码的 `default_proxy` / 渠道 `proxy_url`。
- **外部不可解密密文持久保护**：跨机 `config.json` 中无法解密的 `enc:v1:` 密文由 `_unreadable_disk_secrets` 严格追踪，后续修改其他设置或渠道保存时完整回填原密文，不再覆盖为空。
- **失败严格 Fail-Closed**：移除加密异常静默吞错，DPAPI 加密失败立即终止写盘并回滚内存状态，绝不静默退回明文落盘。
- **禁止密文误当 Bearer 外发**：`import_config_bundle` 自动尝试本机解密 `enc:v1:` 字段，无法解密时直接拒绝导入并提示使用「导出含明文 Key」迁移；上游发包、拉取模型、测试与查额度入口均增加 `enc:v1:` 防御拦截。
- **非托管内存清零**：`dpapi_encrypt_secret` / `dpapi_decrypt_secret` 在 `LocalFree` 前对输入与输出原生缓冲执行 `ctypes.memset(..., 0, ...)` 清零。

### 3. 流式内存上限与批量导入耗时/并发保护（`SEC-V160-03`）
- `SSEThinkingStreamFilter` 为 `_byte_buf`（单行 `1MB`）、`_pending_lines`（`512` 条 / `1MB`）与正文出现前累计思考流（`4MB`）设置硬上限，异常上游超限时自动中止并切换渠道，杜绝内存耗尽。
- 显式勾选联网探活时强制限制单次最多 `10` 条、单次超时 `6s`、总墙钟预算 `30s`；修复 `auto_import_keys_batch` 锁外读取渠道计数的竞态条件。

### 4. 构建供应链、运行时与目录卫生治理（`SEC-V160-04`、`SEC-V160-05`）
- `run.bat` / `prepare_portable.bat` 升级官方绿色嵌入式 Python 至 **`3.14.11`**（含官方 SHA-256 校验，修复 `CVE-2026-115557` 等运行时补丁）；GitHub Actions Windows 构建同步锁定 `Python 3.14.11`。
- `build_exe.bat` 与 CI 强制在隔离 `.build_venv` 打包并显式 `--exclude-module setuptools/pkg_resources/cryptography/markupsafe/jinja2`，杜绝多余第三方包混入 `_internal/`（`smoke_binary.py` 自动断言核验）；构建依赖 `setuptools` 升级至 `84.2.1`（仅构建期使用，不进入运行包）。
- `build_exe.bat` 自动清理临时 `build/` 与 `.spec`，并新增 `gateway_logs.jsonl` 分发前安全警告；`scripts/package_release.py` 补全无 Git 本机环境的白名单源码包生成，确保 `dist/` 仅保留当前版本目录版 ZIP、源码 ZIP 与统一 `SHA256SUMS-Windows.txt`。

### 5. 纵深防御与前端/桌面细节加固（`SEC-V160-06`、`SEC-V160-07`）
- `batch_import_google_bundle` / `batch_import_nvidia_bundle` 补全 `account_tag` 控制字符拦截；`get_log_file_info()` 移除本机绝对路径暴露；日志读写统一受 `16MB` 尾部读取上限保护，POSIX 日志创建改用 `os.open(..., 0o600)` 消除短暂权限窗口；`test_single_channel` 无 `chat_template_kwargs` 重试补全配额预留；后台复测遇到 `401/402/403/404` 自动续冷；`_handle_chat_completions` 超时兜底同步修正为 `30s`。
- 管理页清理旧版 `#token=` URL 哈希入口、补全 2 处 `fetch` 的 `401` 令牌清除、为批量密钥 `<textarea>` 关闭 `spellcheck`/`autocomplete`、更新静态版本标签为 `v1.6.1`；桌面端 `desktop_app.py` 启动与退出自动回收非存活 WebView2 `session_<pid>` 临时目录。

## 使用与升级
- 下载 `FreeAIGateway-v1.6.1-Windows.zip` 完整解压（保留 `_internal` 目录），复制旧版 `config.json` 到同级目录双击启动即可（首次启动会自动将本机口令与含密码代理一并升级为 DPAPI 加密落盘）。

---

# Free AI Gateway v1.6.0（防延迟漏消息重塑 + 智能识别批量导入 + 精准额度/30天趋势 + 智能均衡/自动复测 + DPAPI 加密）

## 本次主要更新

### 1. 权重重排与 NVIDIA 毒瘤模型剔除（彻底根治 95 秒延迟与漏消息）
- **Google 两个 500 次稳速主力全面上调至 P1**：`gemini-3.5-flash-lite`（500次/天）与 `gemini-3.1-flash-lite`（500次/天）默认优先级调升至 **`P1`**，与 4 个正代主力合计 P1 谷歌日额 **1,080 次/天**，绝对优先承接日常聊天。
- **剔除实测超时/慢速的 NVIDIA 毒瘤模型，精选 3 款高速模型降为 P2**：彻底移除实测 90 秒读超时（93% 失败率）的 `mistralai/mistral-large-4-1t-a52b` 与 50 秒高失败的 `thinkingmachines/inkling-2-small`；一键导入改为精选 3 款实测 2.9~3.9 秒秒回的欧美 1M 上下文模型（`nemotron-3-ultra-550b-a55b`、`nemotron-3.5-super-vl-120b-a12b`、`nemotron-3.5-lightning-30b-a3b`），全部设为 **P2** 接力谷歌。
- **30 秒快速超时 + 读超时阶梯重冷却**：默认 `request_timeout` 从 `90s` 降至 **`30s`**，避免单个卡死渠道耗尽聊天软件超时导致漏消息；读超时启用阶梯重惩罚冷却（`120s → 300s → 连续 ≥3 次冷却 30 分钟`），彻底杜绝坏渠道每隔几分钟复活拖累客户。

### 2. 双调度模式（优先级速度优先 / 智能均衡含慢渠道降权）+ 冷却到期自动后台复测
- **优先级模式升级**：同优先级内自动把健康且响应快（`≤15s`）的渠道排在前面轮询，慢渠道与刚失败过的渠道自动沉底。
- **新增可选「智能均衡调度」模式**（`routing_mode = "balanced"`）：采用平滑加权轮询（SWRR），综合优先级基权 × 剩余额度（日额 / Cohere 月额 / Cloudflare Neurons）× 健康度 × 延迟惩罚（`>15s`、`>25s`、`>45s` 分档降权）动态分摊请求。
- **冷却到期后台自动复测恢复**（`auto_retest_cooldown = true`）：429 限流或读超时冷却到期后，后台守护线程自动执行轻量探活——恢复即重新上架，仍异常则自动续冷，不让真实客户请求去踩雷。

### 3. 单框粘贴 Key 自动识别平台 + 本地多行/Excel 粘贴批量导入（零公网表格风险）
- 新增 **「✨ 粘贴 Key 智能识别 / 批量导入」** 弹窗与 `/api/admin/channels/auto-import` 接口：支持粘贴 1 把 Key 或直接从 Excel/CSV 粘贴多行（`备注, Key` / `备注, AccountID, Token`），100% 本地处理不走公网表格，自动识别 **Google / NVIDIA / Cohere / Cloudflare / Groq / OpenRouter**、去重并可选自动展开 Google 7 模型 / NVIDIA 精选 3 模型组合。

### 4. 平台专属精准额度 + 30 天趋势图 + 异常日志筛选
- **Cohere 月度累计进度条**：按自然月精准追踪 `已用 / 1,000 次`，次日不归零、跨月自动重置。
- **Cloudflare 每日 Neurons 实时折算**：内置各模型官方单价表，实时估算今日 Neurons 消耗与 `/ 10,000` 进度。
- **最近 30 天趋势统计**：顶部新增可展开的 30 天每日调用量、成功率与 Token 走势图。
- **日志排障升级**：界面展示上限提升至 `500` 条（本地文件 `gateway_logs.jsonl` 保留 `5,000` 条 / 7 天），新增 **「只看异常/切换」** 与关键词搜索框。

### 5. Windows 原生 DPAPI 本地密钥加密落盘（零第三方依赖）
- 默认开启 `encrypt_keys_dpapi = true`：通过 Python 标准库 `ctypes` 调用 Windows 原生 DPAPI 将 `config.json` 中的上游 `api_key` 与自定义密钥请求头加密为 `enc:v1:` 落盘，旧明文配置首次启动自动迁移加密；若检测到来自其他电脑无法解密的密文，自动保留原文件不覆盖并提示通过“导出配置”安全迁移。

## 使用与升级
- 下载 `FreeAIGateway-v1.6.0-Windows.zip` 完整解压（保留 `_internal` 目录），复制旧版 `config.json` 到同级目录双击启动即可（旧明文密钥将自动转为本机 DPAPI 加密落盘；建议在后台手动删除旧配置里残留的 `Mistral Large 4 1T` 与 `Inkling 2`，并确认单次请求超时已改为 `30` 秒、Google 两个 500 次模型已设为 `P1`）。

---

# Free AI Gateway v1.5.3（关闭深度思考防独白泄漏 + 全球防中外文混发 + 本地运行日志持久化与清理）

## 本次主要更新

### 1. 彻底根治 NVIDIA 混合推理模型「英文思考独白泄漏与死循环」
- **请求侧自动切回标准对话模式**（`disable_thinking`，默认开启）：向 NVIDIA NIM（Nemotron 3 / 3.5 等）及混合推理端点自动注入官方参数 `"chat_template_kwargs": {"enable_thinking": false}`，跳过冗长英文草稿、保留完整大模型智商并显著提速；若个别模型端点不识别该参数返回 `400/422`，自动剔除秒级重试。
- **响应侧流式 + 非流式双保险清洗与自动故障转移**：
  - 统一剥离上游返回的 `reasoning_content` / `reasoning` 字段与 `<think>...</think>`（含前置孤立 `</think>` 及截断未闭合 `<think>...`）；
  - 流式 SSE 模式下延迟发送响应头直至真正非思考正文出现，若上游全程仅输出思考无正文也能无缝切换到下一个渠道；
  - 非流式下自动拦截未包裹标签的英文内部思考独白（如 `The user says ... We need to follow the flow ...`）与全语种长段复读死循环，判定渠道异常并自动无缝切换到其他健康渠道（如 Google / Cohere / Cloudflare）。
- **优化 NVIDIA 一键导入清单与测试校验**：移出纯推理模型 `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`（改为精选 5 款欧美 1M 上下文主力）；后台「测试」接口不再把仅含 `reasoning_content` 的响应误判为正常聊天。

### 2. 面向全球所有语言的「防中外文混发」保护（零单一语种硬编码）
- **中性化防重聊/守流程锚点**：将内置 `CONTEXT_GUARD_TEXT` 改为中性简洁指令，避免向全球外语对话尾部注入中文段落诱发中文翻译泄漏；同步新增 `[FreeAIGateway-LanguageGuard]` 单语纯度规则。
- **全球多语种混发拦截**（`prevent_bilingual_leak`，默认开启）：自动识别对话客户语言——中文与日文客户正常放行零误伤；英语、西班牙语、法语、阿拉伯语、葡萄牙语、印尼语、斯瓦希里语、俄语、越南语、泰语等全球其他语言对话中，一旦模型混入中文翻译/括号注释/流程旁白或直接回了中文，网关优先自动无缝切换渠道重试；若所有备选渠道不可用且中文附注可干净剥离，则自动剥离中文附注后只返回纯净目标语言。

### 3. 本地持久化运行记录（`gateway_logs.jsonl`）+ 开关、导出与一键清理
- **本地落盘便于事后复盘**：默认开启 `enable_local_log_file = true`，将脱敏调度、切换、思考/混发拦截、状态码与耗时记录持久化保存到 EXE/脚本同级目录的 `gateway_logs.jsonl`（重启自动加载，默认保留 7 天、上限 5,000 条，绝不记录聊天正文与明文 Key）。
- **后台可视化控制**：运行日志区新增 **「本地保存日志」实时开关**、**「📥 导出日志」**（下载 `.jsonl` 复盘文件）与 **「🗑️ 清理日志」** 一键清理按钮；高级设置区支持自定义日志自动清理天数（`0~365` 天），并同步排除在发布包与 Git 追踪之外。

## 使用与升级
- 下载 `FreeAIGateway-v1.5.3-Windows.zip` 完整解压（保留 `_internal` 目录），将旧版 `config.json` 复制到同级目录双击启动即可（旧配置会自动开启深度思考防护、防中外文混发与本地运行日志持久化）。

---

# Free AI Gateway v1.5.2（Cohere/NVIDIA 深度兼容修复 + NVIDIA 6 模型一键导入 + macOS 构建修复）

## 本次主要更新

### 1. 彻底解决 Cohere 422、Cloudflare 400 与 NVIDIA 大模型 90 秒超时
- **新增「自动剥离 `reasoning_effort` 参数」开关**（`strip_reasoning_effort`，默认开启，支持持久化与配置导入/导出）：
  - 自动剥离聊天插件默认附加的 `reasoning_effort: "medium"`，彻底解决 Cohere 兼容接口 `HTTP 422 Unprocessable Entity` 报错、Cloudflare `HTTP 400` 校验报错，以及 NVIDIA 万亿参数模型长时间隐藏思考导致的 `90s` 读取超时；
  - 即使手动关闭该开关，网关遇到任意上游返回 `400/422` 提示不支持 `reasoning_effort` 时也会自动剥离并重试一次。

### 2. 新增「⚡ 一键导入 NVIDIA NIM 免费 6 模型」+ 更新在线预设
- 后台新增与 Google 一键导入同款的 **NVIDIA 6 模型一键导入弹窗**（支持多账号标签隔离与自动复用已保存的 `nvapi-` Key），一键导入当前实测在线、每模型独立限流约 `40 RPM`、无总余额扣点的 6 款纯欧美长上下文大模型：
  - **P1（1M 上下文主力）**：`nvidia/nemotron-3.5-super-vl-120b-a12b`（响应快）、`mistralai/mistral-large-4-1t-a52b`（法国 1T 旗舰）、`nvidia/nemotron-3-ultra-550b-a55b`、`thinkingmachines/inkling-2-small`；
  - **P2（极速 30B 备用）**：`nvidia/nemotron-3.5-lightning-30b-a3b`、`nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`。
- 替换旧预设中已 410 下线的 `meta/llama-3.3-70b-instruct`，并补全加拿大 Cohere 最新官方预设：`command-a-plus-05-2026`、`command-a-03-2025`、`command-a-reasoning-08-2025`。

### 3. 修复 macOS 云端构建兼容性
- 将 `desktop_app.py` 中的 Windows 专属 `ctypes.wintypes` 导入移入 `if os.name == "nt":` 分支并修正类型注解，修复 macOS 运行测试与打包时的 `ValueError: _type_ 'v' not supported`。

## 使用与升级
- 下载 `FreeAIGateway-v1.5.2-Windows.zip` 完整解压（保留 `_internal` 目录），复制旧版 `config.json` 到同级目录双击启动即可（旧配置会自动开启 `strip_reasoning_effort` 兼容开关）。

---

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
