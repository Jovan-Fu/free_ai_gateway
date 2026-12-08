# -*- coding: utf-8 -*-
"""
Free AI Gateway v1.5.2 - 极简透明本地多免费 Key 轮询与故障转移网关
特点：
- 100% Python 官方标准库，零第三方依赖，源码透明可审，支持 PyInstaller 打包分发
- 仅监听本机 127.0.0.1，防公网暴露、防 SSRF、防 DNS Rebinding、防 CSRF、密钥自动脱敏
- 统一 OpenAI 兼容接口 (/v1/chat/completions, /v1/models)，支持流式与非流式
- 多渠道优先级 + 同级轮询 + 429/403/401/404/5xx 自动冷却与单次请求内无缝切换
- 长对话与复杂流程优化：默认完整保留上下文 + 可选防重聊/守流程强化锚点 + 温度上限钳制
- 实时额度监控：本地持久化今日 RPD/RPM/Token 进度条 + 自动抓取上游真实 x-ratelimit 响应头 + OpenRouter 实时余额接口
- 一键拉取各平台真实可用模型列表 (/models，默认隐藏国内模型防误选) + 欧美及加拿大合规免费平台传送门 + Cloudflare Workers AI 专属适配
"""

import collections
import copy
import datetime
import hmac
import http.server
import http.client
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import ssl
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zlib

def get_runtime_dirs() -> tuple:
    """
    区分持久化配置目录与只读内置资源目录，兼容源码运行与 PyInstaller 单文件 EXE：
    - data_dir: 存放 config.json 与 usage_stats.json（打包为 .exe 时位于 .exe 同级目录，重启不丢失）
    - resource_dir: 读取内置 admin_ui.html（--onefile 模式位于 sys._MEIPASS）
    """
    if getattr(sys, "frozen", False):
        data_dir = os.path.dirname(os.path.abspath(sys.executable))
        resource_dir = getattr(sys, "_MEIPASS", data_dir)
    else:
        data_dir = os.path.dirname(os.path.abspath(__file__))
        resource_dir = data_dir
    return data_dir, resource_dir


def configure_console_output():
    """Keep startup messages valid on English Windows consoles and redirected output."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


APP_VERSION = "1.5.2"
BASE_DIR, RESOURCE_DIR = get_runtime_dirs()
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
USAGE_PATH = os.path.join(BASE_DIR, "usage_stats.json")
_EXT_HTML_PATH = os.path.join(BASE_DIR, "admin_ui.html")
_RES_HTML_PATH = os.path.join(RESOURCE_DIR, "admin_ui.html")
if getattr(sys, "frozen", False):
    ADMIN_HTML_PATH = _RES_HTML_PATH if os.path.exists(_RES_HTML_PATH) else _EXT_HTML_PATH
else:
    ADMIN_HTML_PATH = _EXT_HTML_PATH if os.path.exists(_EXT_HTML_PATH) else _RES_HTML_PATH

MAX_CHAT_BODY_BYTES = 10 * 1024 * 1024  # 10 MB（适配超长提示词）
MAX_ADMIN_BODY_BYTES = 1 * 1024 * 1024  # 1 MB
MAX_LOGS = 200
MAX_CONCURRENT_CONNECTIONS = 64
CLIENT_SOCKET_TIMEOUT = 30  # 秒（客户端连接读写超时，防御慢连接耗尽线程）
MAX_CLIENT_REQUEST_SECONDS = 60  # 请求行、请求头与请求体的总读取期限

# 强制仅允许本机监听
LOOPBACK_HOST = "127.0.0.1"

# 内置高辨识度网页图标（蓝青渐变圆角底 + 白色闪电路由徽标 + 金色双节点，零外部依赖）
FAVICON_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">'
    b'<defs>'
    b'<linearGradient id="g" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">'
    b'<stop offset="0%" stop-color="#1d4ed8"/>'
    b'<stop offset="55%" stop-color="#0284c7"/>'
    b'<stop offset="100%" stop-color="#06b6d4"/>'
    b'</linearGradient>'
    b'</defs>'
    b'<rect x="2" y="2" width="60" height="60" rx="15" fill="url(#g)"/>'
    b'<rect x="3" y="3" width="58" height="58" rx="14" fill="none" stroke="#ffffff" stroke-opacity="0.28" stroke-width="2"/>'
    b'<circle cx="17" cy="17" r="4.2" fill="#fde047"/>'
    b'<circle cx="47" cy="47" r="4.2" fill="#fde047"/>'
    b'<path d="M36 10 L17 35 H31 L27 54 L47 29 H33 Z" fill="#ffffff"/>'
    b'</svg>'
)


def _point_in_poly(x: float, y: float, poly: list) -> bool:
    inside = False
    x1, y1 = poly[-1]
    for x2, y2 in poly:
        if (y1 > y) != (y2 > y):
            if x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
                inside = not inside
        x1, y1 = x2, y2
    return inside


def _encode_png(width: int, height: int, rgba: bytes) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    stride = width * 4
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def _downsample_rgba_2x(width: int, height: int, rgba: bytes) -> bytes:
    nw, nh = width // 2, height // 2
    out = bytearray(nw * nh * 4)
    for y in range(nh):
        y0 = (y * 2) * width
        y1 = (y * 2 + 1) * width
        for x in range(nw):
            i00 = (y0 + x * 2) * 4
            i10 = i00 + 4
            i01 = (y1 + x * 2) * 4
            i11 = i01 + 4
            a00, a10, a01, a11 = rgba[i00 + 3], rgba[i10 + 3], rgba[i01 + 3], rgba[i11 + 3]
            a_sum = a00 + a10 + a01 + a11
            di = (y * nw + x) * 4
            if a_sum == 0:
                continue
            for c in range(3):
                v = rgba[i00 + c] * a00 + rgba[i10 + c] * a10 + rgba[i01 + c] * a01 + rgba[i11 + c] * a11
                out[di + c] = min(255, (v + a_sum // 2) // a_sum)
            out[di + 3] = (a_sum + 2) // 4
    return bytes(out)


def _build_favicon_assets() -> tuple:
    """用 Python 标准库生成抗锯齿 64x64 PNG 与多尺寸 (16x16 + 32x32) 标准 .ico 图标，兼容所有浏览器。"""
    bolt = [(36.0, 10.0), (17.0, 35.0), (31.0, 35.0), (27.0, 54.0), (47.0, 29.0), (33.0, 29.0)]
    size = 64
    rgba64 = bytearray(size * size * 4)
    offsets = (0.25, 0.75)

    for py in range(size):
        for px in range(size):
            r_acc = g_acc = b_acc = a_acc = 0.0
            for oy in offsets:
                y = py + oy
                dy = max(abs(y - 32.0) - 15.0, 0.0)
                for ox in offsets:
                    x = px + ox
                    dx = max(abs(x - 32.0) - 15.0, 0.0)
                    dist_sq = dx * dx + dy * dy
                    if dist_sq > 225.0:
                        continue
                    t = (x + y) / 128.0
                    if t <= 0.55:
                        k = t / 0.55
                        r = 29.0 + (2.0 - 29.0) * k
                        g = 78.0 + (132.0 - 78.0) * k
                        b = 216.0 + (199.0 - 216.0) * k
                    else:
                        k = (t - 0.55) / 0.45
                        r = 2.0 + (6.0 - 2.0) * k
                        g = 132.0 + (182.0 - 132.0) * k
                        b = 199.0 + (212.0 - 199.0) * k
                    if 156.25 <= dist_sq <= 210.25:
                        r = r * 0.72 + 255.0 * 0.28
                        g = g * 0.72 + 255.0 * 0.28
                        b = b * 0.72 + 255.0 * 0.28
                    if (x - 17.0) ** 2 + (y - 17.0) ** 2 <= 19.36 or (x - 47.0) ** 2 + (y - 47.0) ** 2 <= 19.36:
                        r, g, b = 253.0, 224.0, 71.0
                    elif _point_in_poly(x, y, bolt):
                        r, g, b = 255.0, 255.0, 255.0
                    r_acc += r
                    g_acc += g
                    b_acc += b
                    a_acc += 255.0
            if a_acc > 0.0:
                n = a_acc / 255.0
                idx = (py * size + px) * 4
                rgba64[idx] = int(r_acc / n + 0.5)
                rgba64[idx + 1] = int(g_acc / n + 0.5)
                rgba64[idx + 2] = int(b_acc / n + 0.5)
                rgba64[idx + 3] = int(a_acc / 4.0 + 0.5)

    rgba64_b = bytes(rgba64)
    rgba32_b = _downsample_rgba_2x(64, 64, rgba64_b)
    rgba16_b = _downsample_rgba_2x(32, 32, rgba32_b)

    png64 = _encode_png(64, 64, rgba64_b)
    png32 = _encode_png(32, 32, rgba32_b)
    png16 = _encode_png(16, 16, rgba16_b)

    header = struct.pack("<HHH", 0, 1, 2)
    off16 = 6 + 16 * 2
    off32 = off16 + len(png16)
    ent16 = struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, len(png16), off16)
    ent32 = struct.pack("<BBBBHHII", 32, 32, 0, 0, 1, 32, len(png32), off32)
    return png64, header + ent16 + ent32 + png16 + png32


FAVICON_PNG, FAVICON_ICO = _build_favicon_assets()

# 合规免费 AI 平台一键传送门（严格仅含欧美、加拿大及本机开源平台，不含中国/俄罗斯/朝鲜平台）
PROVIDER_PORTALS = [
    {
        "id": "google_ai_studio",
        "name": "Google AI Studio (Gemini API)",
        "region": "美国 Google",
        "badge": "长提示词首选 · 最高 1,100 次/天",
        "summary": "免绑卡、25万 TPM 超长上下文。同一个 Key 可建 7 条渠道：P1 放 4 Hydrogen / 3.8 / 3.6 / 3 Flash 正代高质量主力，P2 放 3.5/3.1 Flash Lite（各 500 次/天）兜底。",
        "key_url": "https://aistudio.google.com/apikey",
        "key_label": "去申请免费 Key",
        "quota_url": "https://aistudio.google.com/rate-limit",
        "quota_label": "查我账号所有免费模型与实时额度",
        "docs_url": "https://ai.google.dev/gemini-api/docs/models",
        "docs_label": "官方模型清单",
    },
    {
        "id": "nvidia_nim",
        "name": "NVIDIA NIM (build.nvidia.com)",
        "region": "美国英伟达",
        "badge": "每模型独立约 40 RPM · 1M 长上下文主力",
        "summary": "免绑卡原型测试免费（无总余额扣点、按模型独立限流约 40 RPM），托管在英伟达海外 GPU 集群。支持一键导入 Nemotron 3.5 Super 120B / Mistral Large 4 1T / Nemotron 3 Ultra 550B 等 6 款欧美 1M 上下文大模型。",
        "key_url": "https://build.nvidia.com/explore/discover",
        "key_label": "注册并获取免费 Key",
        "quota_url": "https://build.nvidia.com/models",
        "quota_label": "浏览全部可用模型",
        "docs_url": "https://docs.api.nvidia.com/nim/reference/llm-apis",
        "docs_label": "接口文档",
    },
    {
        "id": "cohere",
        "name": "Cohere (Command A / A+)",
        "region": "加拿大 Cohere",
        "badge": "长流程强遵循 · 128K~256K 上下文",
        "summary": "免绑卡免费 Trial Key（20 RPM / 每月 1,000 次，建议设日限 30 次）。原生 OpenAI 兼容接口，中文自然且擅长严格遵循多步骤流程与长上下文记忆。",
        "key_url": "https://dashboard.cohere.com/api-keys",
        "key_label": "申请免费 Trial Key",
        "quota_url": "https://dashboard.cohere.com/billing",
        "quota_label": "查看本月调用次数",
        "docs_url": "https://docs.cohere.com/docs/compatibility-api",
        "docs_label": "OpenAI 兼容文档",
    },
    {
        "id": "cloudflare",
        "name": "Cloudflare Workers AI",
        "region": "美国 Cloudflare",
        "badge": "每天免费 10,000 Neurons",
        "summary": "免绑卡、稳定抗封、直连自家边缘 GPU。需要 Account ID（填进网关自动拼接口）+ 带 Workers AI 权限的 API Token，推荐优先选 Llama 3.3 70B FP8。",
        "key_url": "https://dash.cloudflare.com/profile/api-tokens",
        "key_label": "创建 API Token",
        "quota_url": "https://dash.cloudflare.com/?to=/:account/ai/workers-ai",
        "quota_label": "查 Account ID 与用量",
        "docs_url": "https://developers.cloudflare.com/workers-ai/models/",
        "docs_label": "免费模型目录",
    },
    {
        "id": "groq",
        "name": "Groq Cloud",
        "region": "美国 Groq",
        "badge": "极速推理 · 返回实时剩余额度头",
        "summary": "永久免费免绑卡，1,000 次/天但每分钟约 8K TPM / 每天 20 万 TPD，适合中短提示词或应急补位，响应头自带实时剩余额度。",
        "key_url": "https://console.groq.com/keys",
        "key_label": "申请免费 Key",
        "quota_url": "https://console.groq.com/docs/rate-limits",
        "quota_label": "查看各模型限流表",
        "docs_url": "https://console.groq.com/docs/models",
        "docs_label": "模型列表",
    },
    {
        "id": "sambanova",
        "name": "SambaNova Cloud",
        "region": "美国 SambaNova",
        "badge": "高速开源模型备选",
        "summary": "免绑卡免费层每模型每天 20 次 / 20 万 Token，适合放进备用池顺带补量。",
        "key_url": "https://cloud.sambanova.ai/apis",
        "key_label": "申请免费 Key",
        "quota_url": "https://docs.sambanova.ai/cloud/docs/get-started/rate-limits",
        "quota_label": "查看限流说明",
        "docs_url": "https://docs.sambanova.ai/cloud/docs/get-started/supported-models",
        "docs_label": "支持模型列表",
    },
    {
        "id": "openrouter",
        "name": "OpenRouter (聚合转发通道 · 慎用)",
        "region": "美国 OpenRouter",
        "badge": "聚合转发 · 需手动配隐私与上游过滤",
        "summary": "注意：OpenRouter 属于 API 聚合转发平台（非自建机房），openrouter/free 可能二次转发给随机第三方供应商；如需使用，请先在官网隐私设置中关闭训练收集并手动指定可信欧美模型，默认建议停用。",
        "key_url": "https://openrouter.ai/settings/keys",
        "key_label": "申请免费 Key",
        "quota_url": "https://openrouter.ai/settings/privacy",
        "quota_label": "隐私与上游过滤设置",
        "docs_url": "https://openrouter.ai/docs/api-reference/limits",
        "docs_label": "免费限额说明",
    },
    {
        "id": "ollama",
        "name": "本机 Ollama（独立显卡推荐）",
        "region": "美国开源 MIT",
        "badge": "0 元无限次 · 无限 Token",
        "summary": "如果电脑有 8GB+ 独显，装本机 Ollama 跑 Gemma 3 / Llama 3.1，彻底告别限流与费用，免 Key 直连。",
        "key_url": "https://ollama.com/download",
        "key_label": "官网下载 Ollama",
        "quota_url": "https://ollama.com/library",
        "quota_label": "开源模型库",
        "docs_url": "https://github.com/ollama/ollama",
        "docs_label": "GitHub 开源仓库",
    },
]

# 一键渠道预设模板（按「长流程高质量主力 P1 → 高额度备用 P2 → 轻量/聚合兜底 P3~P5」分层）
PROVIDER_PRESETS = [
    {
        "provider": "google_4_hydrogen",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 4 Hydrogen (⭐P1 高质量守流程主力 · 20次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-4-hydrogen",
        "priority": 1,
        "daily_limit": 20,
        "rpm_limit": 5,
        "use_proxy": True,
    },
    {
        "provider": "google_38_flash",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 3.8 Flash (⭐P1 正代主力 · 20次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-3.8-flash",
        "priority": 1,
        "daily_limit": 20,
        "rpm_limit": 5,
        "use_proxy": True,
    },
    {
        "provider": "google_36_flash",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 3.6 Flash (⭐P1 正代主力 · 20次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-3.6-flash",
        "priority": 1,
        "daily_limit": 20,
        "rpm_limit": 5,
        "use_proxy": True,
    },
    {
        "provider": "google_3_flash",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 3 Flash (⭐P1 正代主力 · 20次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-3-flash-preview",
        "priority": 1,
        "daily_limit": 20,
        "rpm_limit": 5,
        "use_proxy": True,
    },
    {
        "provider": "nvidia_nim_nemotron_super",
        "portal_id": "nvidia_nim",
        "label": "NVIDIA NIM - Nemotron 3.5 Super 120B (⭐P1 1M 上下文 · 响应快)",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "model": "nvidia/nemotron-3.5-super-vl-120b-a12b",
        "priority": 1,
        "daily_limit": 0,
        "rpm_limit": 40,
        "use_proxy": True,
    },
    {
        "provider": "nvidia_nim_mistral_large4",
        "portal_id": "nvidia_nim",
        "label": "NVIDIA NIM - Mistral Large 4 1T (⭐P1 法国旗舰 · 1M 上下文)",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "model": "mistralai/mistral-large-4-1t-a52b",
        "priority": 1,
        "daily_limit": 0,
        "rpm_limit": 40,
        "use_proxy": True,
    },
    {
        "provider": "nvidia_nim_nemotron_ultra",
        "portal_id": "nvidia_nim",
        "label": "NVIDIA NIM - Nemotron 3 Ultra 550B (⭐P1 旗舰 · 1M 上下文)",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "model": "nvidia/nemotron-3-ultra-550b-a55b",
        "priority": 1,
        "daily_limit": 0,
        "rpm_limit": 40,
        "use_proxy": True,
    },
    {
        "provider": "nvidia_nim_nemotron_lightning",
        "portal_id": "nvidia_nim",
        "label": "NVIDIA NIM - Nemotron 3.5 Lightning 30B (P2 极速 1M 上下文备用)",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
        "priority": 2,
        "daily_limit": 0,
        "rpm_limit": 40,
        "use_proxy": True,
    },
    {
        "provider": "cohere_command_a_plus",
        "portal_id": "cohere",
        "label": "Cohere (加拿大) - Command A+ (⭐P1 最新旗舰 MoE · 月限1000共享)",
        "base_url": "https://api.cohere.ai/compatibility/v1",
        "model": "command-a-plus-05-2026",
        "priority": 1,
        "daily_limit": 30,
        "rpm_limit": 20,
        "use_proxy": True,
    },
    {
        "provider": "cohere_command_a",
        "portal_id": "cohere",
        "label": "Cohere (加拿大) - Command A (⭐P1 256K 强遵循 · 月限1000共享)",
        "base_url": "https://api.cohere.ai/compatibility/v1",
        "model": "command-a-03-2025",
        "priority": 1,
        "daily_limit": 30,
        "rpm_limit": 20,
        "use_proxy": True,
    },
    {
        "provider": "cohere_command_a_reasoning",
        "portal_id": "cohere",
        "label": "Cohere (加拿大) - Command A Reasoning (P1 256K 推理 · 月限1000共享)",
        "base_url": "https://api.cohere.ai/compatibility/v1",
        "model": "command-a-reasoning-08-2025",
        "priority": 1,
        "daily_limit": 30,
        "rpm_limit": 20,
        "use_proxy": True,
    },
    {
        "provider": "google_35_flash_lite",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 3.5 Flash Lite (P2 高额度备用 · 500次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-3.5-flash-lite",
        "priority": 2,
        "daily_limit": 500,
        "rpm_limit": 15,
        "use_proxy": True,
    },
    {
        "provider": "google_31_flash_lite",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 3.1 Flash Lite (P2 高额度备用 · 500次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-3.1-flash-lite",
        "priority": 2,
        "daily_limit": 500,
        "rpm_limit": 15,
        "use_proxy": True,
    },
    {
        "provider": "google_25_flash_lite",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 2.5 Flash Lite (P2 备用 · 20次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-2.5-flash-lite",
        "priority": 2,
        "daily_limit": 20,
        "rpm_limit": 10,
        "use_proxy": True,
    },
    {
        "provider": "google_gemma4_31b",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemma 4 31B (P2 托管开源备选)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemma-4-31b-it",
        "priority": 2,
        "daily_limit": 1000,
        "rpm_limit": 30,
        "use_proxy": True,
    },
    {
        "provider": "cloudflare_llama70b",
        "portal_id": "cloudflare",
        "label": "Cloudflare Workers AI - Llama 3.3 70B FP8 (P2 长提示词备选)",
        "base_url": "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1",
        "model": "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
        "priority": 2,
        "daily_limit": 200,
        "rpm_limit": 60,
        "use_proxy": True,
    },
    {
        "provider": "cloudflare_mistral24b",
        "portal_id": "cloudflare",
        "label": "Cloudflare Workers AI - Mistral Small 3.1 24B (P3 128K 轻量备选)",
        "base_url": "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1",
        "model": "@cf/mistralai/mistral-small-3.1-24b-instruct",
        "priority": 3,
        "daily_limit": 250,
        "rpm_limit": 80,
        "use_proxy": True,
    },
    {
        "provider": "cloudflare_gemma4",
        "portal_id": "cloudflare",
        "label": "Cloudflare Workers AI - Gemma 4 26B (P3 Google 开源 MoE)",
        "base_url": "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1",
        "model": "@cf/google/gemma-4-26b-a4b-it",
        "priority": 3,
        "daily_limit": 300,
        "rpm_limit": 80,
        "use_proxy": True,
    },
    {
        "provider": "cloudflare_llama4_scout",
        "portal_id": "cloudflare",
        "label": "Cloudflare Workers AI - Llama 4 Scout 17B (P3 轻量省额度)",
        "base_url": "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1",
        "model": "@cf/meta/llama-4-scout-17b-16e-instruct",
        "priority": 3,
        "daily_limit": 400,
        "rpm_limit": 100,
        "use_proxy": True,
    },
    {
        "provider": "cloudflare_gpt_oss_20b",
        "portal_id": "cloudflare",
        "label": "Cloudflare Workers AI - OpenAI GPT-OSS 20B (P3 轻量备选)",
        "base_url": "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1",
        "model": "@cf/openai/gpt-oss-20b",
        "priority": 3,
        "daily_limit": 300,
        "rpm_limit": 80,
        "use_proxy": True,
    },
    {
        "provider": "groq_llama",
        "portal_id": "groq",
        "label": "Groq - Llama 3.3 70B (P4 适合中短提示词 · 1000次/天)",
        "base_url": "https://api.groq.com/openai/v1",
        "model": "llama-3.3-70b-versatile",
        "priority": 4,
        "daily_limit": 1000,
        "rpm_limit": 30,
        "use_proxy": True,
    },
    {
        "provider": "sambanova_llama",
        "portal_id": "sambanova",
        "label": "SambaNova - Llama 3.3 70B (P4 备用 · 20次/天)",
        "base_url": "https://api.sambanova.ai/v1",
        "model": "Meta-Llama-3.3-70B-Instruct",
        "priority": 4,
        "daily_limit": 20,
        "rpm_limit": 20,
        "use_proxy": True,
    },
    {
        "provider": "openrouter_free",
        "portal_id": "openrouter",
        "label": "OpenRouter - 聚合转发兜底 (P4 慎用 · 需配隐私与上游过滤)",
        "base_url": "https://openrouter.ai/api/v1",
        "model": "openrouter/free",
        "priority": 4,
        "daily_limit": 50,
        "rpm_limit": 20,
        "use_proxy": True,
    },
    {
        "provider": "ollama_local",
        "portal_id": "ollama",
        "label": "本机 Ollama (P5 0元无限次 · 免 Key)",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "gemma3:12b",
        "priority": 5,
        "daily_limit": 0,
        "rpm_limit": 0,
        "use_proxy": False,
    },
]

# Google AI Studio 7 个实测免费文本模型一键导入清单（总计 1,100 次/天）
# P1: 正代高质量守流程主力（80次/天）；P2: 高额度 Flash Lite 长文本备用（1,020次/天）
GOOGLE_FREE_BUNDLE = [
    ("Google - Gemini 4 Hydrogen", "gemini-4-hydrogen", 1, 20, 5),
    ("Google - Gemini 3.8 Flash", "gemini-3.8-flash", 1, 20, 5),
    ("Google - Gemini 3.6 Flash", "gemini-3.6-flash", 1, 20, 5),
    ("Google - Gemini 3 Flash", "gemini-3-flash-preview", 1, 20, 5),
    ("Google - Gemini 3.5 Flash Lite", "gemini-3.5-flash-lite", 2, 500, 15),
    ("Google - Gemini 3.1 Flash Lite", "gemini-3.1-flash-lite", 2, 500, 15),
    ("Google - Gemini 2.5 Flash Lite", "gemini-2.5-flash-lite", 2, 20, 10),
]

# NVIDIA NIM 6 个实测在线欧美长上下文聊天模型一键导入清单（按模型独立限流 ~40 RPM，无总余额扣点）
# P1: 1M 上下文旗舰主力（响应快的 120B MoE 排首位）；P2: 极速 30B 备用
NVIDIA_FREE_BUNDLE = [
    ("NVIDIA - Nemotron 3.5 Super 120B", "nvidia/nemotron-3.5-super-vl-120b-a12b", 1, 0, 40),
    ("NVIDIA - Mistral Large 4 1T", "mistralai/mistral-large-4-1t-a52b", 1, 0, 40),
    ("NVIDIA - Nemotron 3 Ultra 550B", "nvidia/nemotron-3-ultra-550b-a55b", 1, 0, 40),
    ("NVIDIA - ThinkingMachines Inkling 2", "thinkingmachines/inkling-2-small", 1, 0, 40),
    ("NVIDIA - Nemotron 3.5 Lightning 30B", "nvidia/nemotron-3.5-lightning-30b-a3b", 2, 0, 40),
    ("NVIDIA - Nemotron 3 Nano Reasoning 30B", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", 2, 0, 40),
]

# 拉取在线模型时默认过滤的中国大陆 AI 厂商命名空间与模型族规则（防止误选）
CN_MODEL_VENDORS = {
    "deepseek", "deepseek-ai",
    "qwen", "alibaba", "alibabacloud", "aliyun", "tongyi",
    "zhipu", "zhipuai", "z-ai", "thudm",
    "moonshot", "moonshotai", "kimi",
    "baichuan", "baichuan-inc",
    "minimax", "minimaxai",
    "01-ai", "01ai", "lingyiwanwu",
    "stepfun", "stepfun-ai",
    "sensetime", "internlm", "shanghai-ai-lab",
    "baidu", "paddlepaddle",
    "tencent", "hunyuan",
    "bytedance", "bytedance-seed", "doubao",
    "iflytek", "spark",
    "openbmb", "modelbest",
    "skywork", "kunlun", "kunluninc",
    "inclusionai", "antgroup", "bailing",
    "meituan", "longcat",
    "xiaomi", "mimo",
    "teleai", "chinatelecom", "cmcc",
    "infly", "360", "qihoo360",
    "netease", "youdao",
    "huawei", "pangu",
    "inspur", "yuan", "xverse", "aquila", "baai",
    "kwai", "kuaishou", "kwaipilot",
    "rednote", "xiaohongshu",
}

_CN_MODEL_LEAF_RE = re.compile(
    r"(?:^|[-_.])("
    r"deepseek|qwen\d*|qwq|qvq|marco-o1|"
    r"glm-?\d|chatglm|codegeex|cogvlm|cogagent|"
    r"kimi|moonshot|minimax|abab\d|baichuan|"
    r"yi-(?:1\.5|34b|6b|9b|large|medium|lightning|vision|coder)|yi1\.5|"
    r"ernie|wenxin|hunyuan|doubao|seed-(?:oss|1|2|thinking)|ui-tars|"
    r"internlm|internvl|minicpm|step-?[123]|skywork|sparkdesk|"
    r"longcat|mimo|bge-|kat-coder|kwaipilot|pangu|aquila|xverse|telechat"
    r")(?:$|[-_.:/0-9])",
    re.IGNORECASE,
)


def is_china_model_id(model_id: str) -> bool:
    """判断在线拉取的模型 ID 是否属于中国大陆厂商模型（精确按命名空间与边界匹配，避免误伤欧美模型）。"""
    raw = str(model_id or "").strip().lower()
    if not raw:
        return False
    base_no_tag = raw.split(":", 1)[0]
    parts = [p for p in base_no_tag.split("/") if p and not p.startswith("@")]
    if not parts:
        return False
    # 1. 命中国内厂商命名空间（路径中除最后一段外的任意组织段，或整体单段直接匹配厂商名）
    for seg in parts[:-1]:
        if seg in CN_MODEL_VENDORS:
            return True
    leaf = parts[-1]
    if leaf in CN_MODEL_VENDORS:
        return True
    # 2. 命中常见国内模型族名称边界（覆盖无厂商前缀或跨平台蒸馏/重命名模型）
    return bool(_CN_MODEL_LEAF_RE.search(leaf))


CONTEXT_GUARD_MARKER = "[FreeAIGateway-ContextGuard]"
CONTEXT_GUARD_TEXT = (
    "\n\n[FreeAIGateway-ContextGuard]\n"
    "回复前强制自检（最高优先级）：\n"
    "1. 必须先通读上方完整历史对话，严禁重复提问或重聊已经聊过/已确认的话题；\n"
    "2. 严格按既定提示词流程顺序推进，一次只执行当前所处阶段，严禁跳步、简化或合并步骤；\n"
    "3. 结合已有上下文进度自然衔接下一步。"
)


def apply_context_guard(messages: list) -> list:
    """在不修改原始入参的前提下，为系统指令或长对话末尾追加防重聊与严守流程锚点。"""
    if not isinstance(messages, list) or not messages:
        return messages
    sys_indices = []
    conv_count = 0
    for idx, m in enumerate(messages):
        if isinstance(m, dict):
            role = m.get("role")
            if role in ("system", "developer"):
                sys_indices.append(idx)
                c = m.get("content", "")
                if isinstance(c, str) and CONTEXT_GUARD_MARKER in c:
                    return messages
                if isinstance(c, list) and any(
                    isinstance(p, dict) and CONTEXT_GUARD_MARKER in str(p.get("text", "")) for p in c
                ):
                    return messages
            else:
                conv_count += 1

    # 仅在带系统提示词或至少 2 条多轮对话时生效，不打扰单句极简连通性探测
    if not sys_indices and conv_count < 2:
        return messages

    out = [dict(m) if isinstance(m, dict) else m for m in messages]
    if sys_indices:
        last_sys = out[sys_indices[-1]]
        c = last_sys.get("content", "")
        if isinstance(c, str):
            last_sys["content"] = c + CONTEXT_GUARD_TEXT
        elif isinstance(c, list):
            last_sys["content"] = list(c) + [{"type": "text", "text": CONTEXT_GUARD_TEXT}]
        else:
            last_sys["content"] = CONTEXT_GUARD_TEXT.strip()
        return out

    out.insert(0, {"role": "system", "content": CONTEXT_GUARD_TEXT.strip()})
    return out

# Cloudflare Workers AI 常用免费欧美开源聊天模型目录（供模型拉取兜底）
CLOUDFLARE_COMMON_MODELS = [
    "@cf/meta/llama-4-scout-17b-16e-instruct",
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    "@cf/google/gemma-4-26b-a4b-it",
    "@cf/mistralai/mistral-small-3.1-24b-instruct",
    "@cf/openai/gpt-oss-20b",
    "@cf/openai/gpt-oss-120b",
    "@cf/meta/llama-3.2-11b-vision-instruct",
]


def today_date_str() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d")


def mask_secret(secret: str) -> str:
    """对密钥进行脱敏显示，绝不在日志或管理接口回传明文 Key"""
    if not secret:
        return ""
    s = str(secret).strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}****{s[-4:]}"


def is_loopback_hostname(hostname: str) -> bool:
    if not hostname:
        return False
    h = hostname.strip().lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False


def _is_disallowed_remote_ip(ip_obj) -> bool:
    """检查 IP 是否属于非公网地址（内网、回环、链路本地/云元数据、CGNAT 100.64.0.0/10、组播、保留或隧道封装内网）"""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_disallowed_remote_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and _is_disallowed_remote_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            for embedded in ip_obj.teredo:
                if _is_disallowed_remote_ip(embedded):
                    return True
    return bool(
        (not ip_obj.is_global)
        or ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _normalized_origin(url: str) -> tuple:
    p = urllib.parse.urlparse(url)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").strip().lower()
    port = p.port or (443 if scheme == "https" else (80 if scheme == "http" else 0))
    return scheme, host, port


def _url_hostname(url: str) -> str:
    try:
        return (urllib.parse.urlparse(str(url or "")).hostname or "").strip().lower()
    except ValueError:
        return ""


def _host_matches_domain(url: str, domain: str, allow_subdomains: bool = False) -> bool:
    host = _url_hostname(url)
    target = domain.strip().lower()
    if not host or not target:
        return False
    if host == target:
        return True
    return bool(allow_subdomains and host.endswith("." + target))


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in str(value or ""))


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_FORBIDDEN_EXTRA_HEADERS = frozenset({
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
})


def _sanitize_extra_headers(raw_headers) -> dict:
    """严格校验上游自定义请求头：仅允许合法 RFC 7230 Header 名、拒绝控制字符并禁止覆盖传输/代理敏感头"""
    cleaned = {}
    if not isinstance(raw_headers, dict):
        return cleaned
    for hk, hv in raw_headers.items():
        k_str = str(hk or "").strip()
        v_str = str(hv or "").strip()
        if not k_str or not v_str:
            continue
        if _has_control_chars(k_str) or _has_control_chars(v_str):
            continue
        if not _HEADER_NAME_RE.match(k_str):
            continue
        if k_str.lower() in _FORBIDDEN_EXTRA_HEADERS:
            continue
        cleaned[k_str] = v_str
    return cleaned


_PLACEHOLDER_SECRET_MARKERS = (
    "首次启动由程序自动生成",
    "change_me",
    "replace_me",
    "your_api_key",
    "your_admin_token",
    "your_gateway_key",
)


def _is_placeholder_secret(value) -> bool:
    if not value or not isinstance(value, str):
        return True
    s = value.strip()
    if not s:
        return True
    low = s.lower()
    return any(m in low for m in _PLACEHOLDER_SECRET_MARKERS)


def _validate_port(port_val, default: int = 18080) -> int:
    try:
        p = int(port_val)
    except (TypeError, ValueError):
        return default
    if 1 <= p <= 65535:
        return p
    return default


def validate_upstream_url(
    url: str,
    allow_loopback_http: bool = True,
    resolve_dns: bool = True,
    using_proxy: bool = False,
) -> tuple:
    """
    SSRF 安全校验：
    - 远程上游仅允许 https://
    - 仅本机回环 (127.0.0.1 / localhost) 允许 http://（用于本机 Ollama / LM Studio）
    - 拦截字面内网/云元数据 IP、元数据域名、非 HTTP(S) 协议
    - 校验非本机域名的实际 DNS 解析结果，拦截解析到内网/回环/元数据段的域名
    返回: (ok: bool, cleaned_url_or_err: str)
    """
    if not url or not isinstance(url, str):
        return False, "上游 Base URL 不能为空"
    u = url.strip().rstrip("/")
    if any(ord(c) < 32 or ord(c) == 127 for c in u):
        return False, "URL 不能包含控制字符"
    try:
        parsed = urllib.parse.urlparse(u)
        parsed.port
    except ValueError:
        return False, "URL 主机或端口格式无效"
    if parsed.query or parsed.fragment:
        return False, "Base URL 不允许包含查询参数或片段，请通过密钥字段或请求头配置认证"
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()

    if scheme not in ("http", "https"):
        return False, "仅允许 https://（或本机 http://127.0.0.1）地址"
    if not host:
        return False, "URL 缺少有效主机名"
    if parsed.username or parsed.password:
        return False, "URL 不允许包含内嵌用户名或密码"
    if "YOUR_ACCOUNT_ID" in u:
        return False, "请先将 Cloudflare URL 中的 YOUR_ACCOUNT_ID 替换为你真实的 Account ID"

    try:
        ip = ipaddress.ip_address(host)
        ip_check = ip.ipv4_mapped if (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None) else ip
        if ip_check.is_loopback:
            if scheme == "http" and not allow_loopback_http:
                return False, "不允许本机 HTTP 地址"
            return True, u
        if _is_disallowed_remote_ip(ip_check):
            return False, f"安全拦截：禁止访问内网或云元数据 IP ({host})"
        if scheme != "https":
            return False, "远程地址必须使用 https://"
        return True, u
    except ValueError:
        pass

    if host == "localhost":
        if scheme == "http" and not allow_loopback_http:
            return False, "不允许本机 HTTP 地址"
        return True, u

    if host in ("metadata.google.internal", "metadata", "metadata.goog", "instance-data"):
        return False, f"安全拦截：禁止访问云元数据域名 ({host})"

    if scheme != "https":
        return False, "非本机上游地址必须使用 https:// 协议"

    if resolve_dns:
        port = parsed.port or 443
        try:
            addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return False, f"安全拦截：无法解析上游域名 ({host})，如网络需走代理请先配置代理地址"

        if not addr_infos:
            return False, "安全拦截：上游域名没有可用地址"
        for info in addr_infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            try:
                resolved_ip = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                continue
            if _is_disallowed_remote_ip(resolved_ip):
                return False, f"安全拦截：域名 {host} 解析到受限内网/回环/云元数据地址 ({resolved_ip})"

    return True, u


def validate_proxy_url(proxy_url: str) -> tuple:
    """校验可选的 HTTP/HTTPS 代理地址格式"""
    if not proxy_url or not str(proxy_url).strip():
        return True, ""
    p = str(proxy_url).strip()
    if _has_control_chars(p):
        return False, "代理地址不能包含控制字符或换行符"
    try:
        parsed = urllib.parse.urlparse(p)
        parsed.port
    except ValueError:
        return False, "代理主机或端口格式无效"
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return False, "代理地址仅支持 http:// 或 https:// 格式（例如 http://127.0.0.1:7890）"
    if not parsed.hostname or not parsed.port:
        return False, "代理地址必须包含主机与端口（例如 http://127.0.0.1:7890）"
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False, "代理地址不支持路径、查询参数或片段"
    return True, p


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """严格防御重定向泄密与 SSRF：拒绝跨域重定向与 HTTPS->HTTP 协议降级"""

    def __init__(self, using_proxy: bool = False):
        super().__init__()
        self.using_proxy = using_proxy

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        src_url = req.full_url
        resolved_new = urllib.parse.urljoin(src_url, newurl)
        src_scheme, src_host, src_port = _normalized_origin(src_url)
        dst_scheme, dst_host, dst_port = _normalized_origin(resolved_new)

        # 1. 严禁 HTTPS -> 非 HTTPS 协议降级（包括禁止跳到本机 HTTP）
        if src_scheme == "https" and dst_scheme != "https":
            raise urllib.error.URLError("安全拦截：拒绝协议降级重定向，防止密钥泄露")

        # 2. 严禁跨域或跨端口重定向（避免 Authorization 头携带上游密钥发往其他服务）
        if (src_scheme, src_host, src_port) != (dst_scheme, dst_host, dst_port):
            raise urllib.error.URLError(
                f"安全拦截：拒绝跨域重定向 ({src_host}:{src_port} -> {dst_host}:{dst_port})，防止上游密钥泄露"
            )

        # 3. 再次校验目标地址与 DNS 解析结果
        allow_local_http = src_scheme == "http" and is_loopback_hostname(src_host)
        ok, err = validate_upstream_url(
            resolved_new,
            allow_loopback_http=allow_local_http,
            resolve_dns=True,
            using_proxy=self.using_proxy,
        )
        if not ok:
            raise urllib.error.URLError(f"重定向目标被安全策略拒绝: {err}")

        return super().redirect_request(req, fp, code, msg, headers, resolved_new)


def _safe_connect_addresses(host: str, port: int) -> list:
    """Resolve once and connect only to checked numeric addresses, including CONNECT tunnels."""
    host = host.strip("[]")
    if is_loopback_hostname(host):
        return ["127.0.0.1" if host.lower() == "localhost" else host]
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    if not addresses or any(_is_disallowed_remote_ip(ipaddress.ip_address(a)) for a in addresses):
        raise OSError("安全拦截：上游 DNS 地址不符合公网访问策略")
    return addresses


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        hostname = self._tunnel_host or self.host
        port = self._tunnel_port if self._tunnel_host else self.port
        addresses = _safe_connect_addresses(hostname, port)
        original_create = self._create_connection
        tunnel_host = self._tunnel_host
        for index, address in enumerate(addresses):
            try:
                if tunnel_host:
                    # Trusted proxy connects to the checked IP; TLS still verifies the original hostname.
                    self._tunnel_host = f"[{address}]" if ":" in address else address
                else:
                    self._create_connection = lambda addr, timeout, source_address=None: socket.create_connection(
                        (address, port), timeout, source_address)
                http.client.HTTPConnection.connect(self)
                self._tunnel_host = tunnel_host
                self.sock = self._context.wrap_socket(self.sock, server_hostname=hostname)
                return
            except OSError:
                self.close()
                if index == len(addresses) - 1:
                    raise
            finally:
                self._tunnel_host = tunnel_host
                self._create_connection = original_create


class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(PinnedHTTPSConnection, req, context=self._context)


class LoopbackHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        if not is_loopback_hostname(self.host):
            raise OSError("安全拦截：明文 HTTP 仅允许显式本机地址")
        original_create = self._create_connection
        address = "127.0.0.1" if self.host.lower() == "localhost" else self.host
        try:
            self._create_connection = lambda addr, timeout, source_address=None: socket.create_connection(
                (address, self.port), timeout, source_address)
            super().connect()
        finally:
            self._create_connection = original_create


class LoopbackHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(LoopbackHTTPConnection, req)


def build_opener(proxy_url: str = "", bypass_env_proxy: bool = False):
    """构造带防跨域重定向保护与可选代理的 urllib Opener"""
    ssl_ctx = ssl.create_default_context()
    handlers = [
        SafeRedirectHandler(using_proxy=bool(proxy_url)),
        PinnedHTTPSHandler(context=ssl_ctx),
        LoopbackHTTPHandler(),
    ]
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    elif bypass_env_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def build_chat_endpoint(base_url: str) -> str:
    u = base_url.strip().rstrip("/")
    if u.endswith("/chat/completions"):
        return u
    return u + "/chat/completions"


def build_models_endpoint(base_url: str) -> str:
    u = base_url.strip().rstrip("/")
    if u.endswith("/chat/completions"):
        u = u[: -len("/chat/completions")]
    if u.endswith("/models"):
        return u
    return u + "/models"


def extract_ratelimit_headers(resp_headers: dict) -> dict:
    """从上游响应头中自动解析实时剩余额度（支持 Groq / OpenRouter / SambaNova 等标准 x-ratelimit 头）"""
    if not resp_headers:
        return {}
    keys = [
        "x-ratelimit-limit-requests",
        "x-ratelimit-remaining-requests",
        "x-ratelimit-reset-requests",
        "x-ratelimit-limit-tokens",
        "x-ratelimit-remaining-tokens",
        "x-ratelimit-reset-tokens",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
    ]
    found = {}
    for k in keys:
        if k in resp_headers and str(resp_headers[k]).strip():
            found[k] = str(resp_headers[k]).strip()
    if found:
        found["updated_at"] = datetime.datetime.now().strftime("%H:%M:%S")
    return found


_BEARER_TOKEN_RE = re.compile(r"(Bearer\s+)([^\s\"'`,;)\]\}]+)", re.IGNORECASE)
_QUERY_SECRET_RE = re.compile(r"([?&](?:api_?key|key|token|access_token)=)([^&\s\"'`,;)\]\}]+)", re.IGNORECASE)
_KNOWN_SECRET_RE = re.compile(
    r"\b(?:AIza[0-9A-Za-z_-]{16,}|AQ\.[0-9A-Za-z._-]{16,}|sk-[0-9A-Za-z._-]{16,}|"
    r"nvapi-[0-9A-Za-z._-]{16,}|gsk_[0-9A-Za-z._-]{16,}|cfut_[0-9A-Za-z._-]{16,}|"
    r"fgw-[0-9A-Za-z._-]{16,}|adm-[0-9A-Za-z._-]{16,})\b"
)


def redact_secrets(text: str, secrets_to_redact=None) -> str:
    """彻底移除日志与错误回显中的 Bearer Token、常见 Key 及所有已配置的秘密值"""
    if not text:
        return ""
    s = str(text)
    if secrets_to_redact:
        uniq = set()
        for sec in secrets_to_redact:
            if not sec:
                continue
            sv = str(sec).strip()
            if sv:
                uniq.add(sv)
                uniq.add(json.dumps(sv, ensure_ascii=True)[1:-1])
                enc = urllib.parse.quote(sv, safe="")
                if enc != sv:
                    uniq.add(enc)
        for sv in sorted(uniq, key=len, reverse=True):
            if sv in s:
                s = s.replace(sv, "[REDACTED]")
    s = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", s)
    s = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", s)
    s = _KNOWN_SECRET_RE.sub("[REDACTED]", s)
    return s


def redact_object(value, secret_values):
    if isinstance(value, str):
        return redact_secrets(value, secret_values)
    if isinstance(value, dict):
        return {redact_secrets(str(k), secret_values): redact_object(v, secret_values) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_object(v, secret_values) for v in value]
    return value


def sanitize_error_text(raw_text: str, max_len: int = 240, secrets_to_redact=None) -> str:
    """清理上游报错文本，截断过长正文并彻底过滤密钥与配置中的全部秘密值"""
    if not raw_text:
        return ""
    s = str(raw_text).replace("\r", " ").replace("\n", " ").strip()
    s = redact_secrets(s, secrets_to_redact=secrets_to_redact)
    if s.startswith("{") or s.startswith("["):
        try:
            obj = json.loads(s)
            if isinstance(obj, list) and obj and isinstance(obj[0], dict):
                obj = obj[0]
            if isinstance(obj, dict):
                err = obj.get("error")
                if isinstance(err, dict):
                    msg = err.get("message") or err.get("status") or ""
                    if msg:
                        s = str(msg)
                elif isinstance(err, str) and err:
                    s = err
                elif isinstance(obj.get("message"), str):
                    s = obj["message"]
                elif isinstance(obj.get("errors"), list) and obj["errors"]:
                    first_e = obj["errors"][0]
                    if isinstance(first_e, dict) and first_e.get("message"):
                        s = str(first_e["message"])
        except Exception:
            pass
    s = redact_secrets(s, secrets_to_redact=secrets_to_redact)
    if len(s) > max_len:
        s = s[:max_len] + "..."
    return s


def trim_messages_history(messages: list, max_history: int) -> tuple:
    """
    省 Token 历史裁剪：
    - 始终完整保留所有开头的 system / developer 提示词
    - 仅保留最近 max_history 条对话消息
    返回: (trimmed_messages, removed_count)
    """
    if not isinstance(messages, list) or max_history <= 0:
        return messages, 0

    system_msgs = []
    conv_msgs = []
    for msg in messages:
        if isinstance(msg, dict) and msg.get("role") in ("system", "developer") and not conv_msgs:
            system_msgs.append(msg)
        else:
            conv_msgs.append(msg)

    if len(conv_msgs) <= max_history:
        return messages, 0

    kept = conv_msgs[-max_history:]
    while kept and isinstance(kept[0], dict) and kept[0].get("role") == "tool":
        kept.pop(0)

    removed = len(conv_msgs) - len(kept)
    return system_msgs + kept, removed


def fold_system_into_user_messages(messages: list) -> list:
    """兼容部分不支持独立 system 角色的开源托管模型（例如部分 Gemma 端点）"""
    if not isinstance(messages, list):
        return messages
    sys_parts = []
    rest = []
    for m in messages:
        if isinstance(m, dict) and m.get("role") in ("system", "developer"):
            content = m.get("content", "")
            if isinstance(content, str) and content.strip():
                sys_parts.append(content.strip())
            elif isinstance(content, list):
                txt = "\n".join(
                    p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text"
                ).strip()
                if txt:
                    sys_parts.append(txt)
        else:
            rest.append(dict(m) if isinstance(m, dict) else m)

    if not sys_parts:
        return messages

    prefix = "[System Instructions]\n" + "\n\n".join(sys_parts) + "\n[End System Instructions]\n\n"
    for item in rest:
        if isinstance(item, dict) and item.get("role") == "user":
            c = item.get("content", "")
            if isinstance(c, str):
                item["content"] = prefix + c
            elif isinstance(c, list):
                item["content"] = [{"type": "text", "text": prefix}] + c
            return rest

    rest.insert(0, {"role": "user", "content": prefix})
    return rest


def clean_openai_payload(
    payload: dict,
    target_model: str,
    max_history: int,
    max_temperature: float = 0.0,
    enable_context_guard: bool = False,
    strip_reasoning_effort: bool = False,
) -> tuple:
    """清洗发往上游的 OpenAI 请求体：映射模型、剔除 null 字段、按需裁剪历史、防重聊强化、温度钳制与剥离不兼容推理参数"""
    out = {}
    for k, v in payload.items():
        if v is not None:
            out[k] = v

    if strip_reasoning_effort:
        out.pop("reasoning_effort", None)

    out["model"] = target_model
    trimmed_count = 0
    if "messages" in out and isinstance(out["messages"], list):
        msgs, trimmed_count = trim_messages_history(out["messages"], max_history)
        if enable_context_guard:
            msgs = apply_context_guard(msgs)
        out["messages"] = msgs

    if max_temperature and max_temperature > 0:
        cap = round(float(max_temperature), 2)
        if "temperature" in out:
            try:
                cur_temp = float(out["temperature"])
                if cur_temp > cap:
                    out["temperature"] = cap
            except (TypeError, ValueError):
                out["temperature"] = cap
        else:
            out["temperature"] = cap
    return out, trimmed_count


class GatewayState:
    """线程安全的配置管理、渠道轮询调度、实时额度统计、冷却熔断与调用日志中心"""

    def __init__(self, config_path: str = CONFIG_PATH, usage_path: str = ""):
        self.config_path = config_path
        self.usage_path = usage_path or os.path.join(os.path.dirname(os.path.abspath(config_path)), "usage_stats.json")
        self.lock = threading.RLock()
        self.config = self._load_or_init_config()
        self.channel_stats = {}
        self.rpm_windows = collections.defaultdict(collections.deque)
        self.daily_usage = self._load_daily_usage()
        self.rr_counters = collections.defaultdict(int)
        self.logs = collections.deque(maxlen=MAX_LOGS)
        self.total_requests = 0
        self.total_success = 0
        self.total_failed = 0
        self.started_at = time.time()
        self._bootstrap_codes = {}

    def issue_admin_bootstrap_code(self, ttl_seconds: float = 60.0) -> str:
        """签发一次性、短时有效的管理页登录引导码，避免将永久 admin_token 暴露在 URL / 命令行 / 浏览器历史中"""
        now = time.monotonic()
        with self.lock:
            self._bootstrap_codes = {
                c: exp for c, exp in self._bootstrap_codes.items() if exp > now
            }
            if len(self._bootstrap_codes) >= 32:
                oldest = sorted(self._bootstrap_codes.items(), key=lambda kv: kv[1])
                for old_c, _ in oldest[: len(self._bootstrap_codes) - 31]:
                    self._bootstrap_codes.pop(old_c, None)
            code = "bst-" + secrets.token_urlsafe(24)
            self._bootstrap_codes[code] = now + max(5.0, float(ttl_seconds))
            return code

    def exchange_admin_bootstrap_code(self, code: str) -> str:
        """原子校验并销毁一次性登录引导码；验证成功返回当前 admin_token，否则返回空串"""
        cand = str(code or "").strip()
        if not cand:
            return ""
        now = time.monotonic()
        with self.lock:
            matched_key = None
            expired_keys = []
            for stored, exp in list(self._bootstrap_codes.items()):
                if exp <= now:
                    expired_keys.append(stored)
                elif hmac.compare_digest(stored, cand):
                    matched_key = stored
            for k in expired_keys:
                self._bootstrap_codes.pop(k, None)
            if matched_key is None:
                return ""
            self._bootstrap_codes.pop(matched_key, None)
            return str(self.config.get("admin_token", ""))

    def _default_config(self) -> dict:
        return {
            "host": LOOPBACK_HOST,
            "port": 18080,
            "gateway_api_key": "fgw-" + secrets.token_urlsafe(24),
            "admin_token": "adm-" + secrets.token_urlsafe(24),
            "require_api_key": True,
            "default_proxy": "",
            "request_timeout": 90,
            "max_history_messages": 0,
            "max_temperature": 0.5,
            "enable_context_guard": True,
            "strip_reasoning_effort": True,
            "cooldown_429_seconds": 65,
            "cooldown_auth_seconds": 1800,
            "cooldown_error_seconds": 45,
            "max_retries_per_request": 8,
            "channels": [
                {
                    "id": "ch_google_4_hydrogen",
                    "name": "Google - Gemini 4 Hydrogen (P1 正代主力)",
                    "provider": "google_4_hydrogen",
                    "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
                    "api_key": "",
                    "model": "gemini-4-hydrogen",
                    "priority": 1,
                    "daily_limit": 20,
                    "rpm_limit": 5,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_google_38_flash",
                    "name": "Google - Gemini 3.8 Flash (P1 正代主力)",
                    "provider": "google_38_flash",
                    "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
                    "api_key": "",
                    "model": "gemini-3.8-flash",
                    "priority": 1,
                    "daily_limit": 20,
                    "rpm_limit": 5,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_nvidia_nemotron_super",
                    "name": "NVIDIA NIM - Nemotron 3.5 Super 120B (P1 1M 上下文)",
                    "provider": "nvidia_nim_nemotron_super",
                    "base_url": "https://integrate.api.nvidia.com/v1",
                    "api_key": "",
                    "model": "nvidia/nemotron-3.5-super-vl-120b-a12b",
                    "priority": 1,
                    "daily_limit": 0,
                    "rpm_limit": 40,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_cohere_command_a",
                    "name": "Cohere (加拿大) - Command A+ (P1 强遵循)",
                    "provider": "cohere_command_a_plus",
                    "base_url": "https://api.cohere.ai/compatibility/v1",
                    "api_key": "",
                    "model": "command-a-plus-05-2026",
                    "priority": 1,
                    "daily_limit": 30,
                    "rpm_limit": 20,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_google_35_lite",
                    "name": "Google - Gemini 3.5 Flash Lite (P2 高额度备用)",
                    "provider": "google_35_flash_lite",
                    "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
                    "api_key": "",
                    "model": "gemini-3.5-flash-lite",
                    "priority": 2,
                    "daily_limit": 500,
                    "rpm_limit": 15,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_google_31_lite",
                    "name": "Google - Gemini 3.1 Flash Lite (P2 高额度备用)",
                    "provider": "google_31_flash_lite",
                    "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
                    "api_key": "",
                    "model": "gemini-3.1-flash-lite",
                    "priority": 2,
                    "daily_limit": 500,
                    "rpm_limit": 15,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_cloudflare_llama",
                    "name": "Cloudflare Workers AI - Llama 3.3 70B (P2 备选)",
                    "provider": "cloudflare_llama70b",
                    "base_url": "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1",
                    "api_key": "",
                    "model": "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
                    "priority": 2,
                    "daily_limit": 200,
                    "rpm_limit": 60,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_openrouter_free",
                    "name": "OpenRouter - 聚合转发兜底（默认停用）",
                    "provider": "openrouter_free",
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key": "",
                    "model": "openrouter/free",
                    "priority": 4,
                    "daily_limit": 50,
                    "rpm_limit": 20,
                    "enabled": False,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
            ],
        }

    def _load_or_init_config(self) -> dict:
        defaults = self._default_config()
        if not os.path.exists(self.config_path):
            self._save_json_atomic(self.config_path, defaults)
            return defaults
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if not isinstance(loaded, dict):
                raise ValueError("config root must be object")
        except Exception as e:
            print(f"[警告] 读取 config.json 失败 ({e})，将保留默认配置。", file=sys.stderr)
            return defaults

        merged = dict(defaults)
        merged.update(loaded)
        merged["host"] = LOOPBACK_HOST
        merged["port"] = _validate_port(merged.get("port", 18080), 18080)
        if _is_placeholder_secret(merged.get("gateway_api_key")):
            merged["gateway_api_key"] = defaults["gateway_api_key"]
        if _is_placeholder_secret(merged.get("admin_token")):
            merged["admin_token"] = defaults["admin_token"]
        if not isinstance(merged.get("channels"), list):
            merged["channels"] = []
        else:
            merged["channels"] = [ch for ch in merged["channels"] if isinstance(ch, dict)]
        # 补齐旧配置文件渠道缺失的配额字段
        for ch in merged["channels"]:
            ch.setdefault("daily_limit", 0)
            ch.setdefault("rpm_limit", 0)
        self._save_json_atomic(self.config_path, merged)
        return merged

    def _load_daily_usage(self) -> dict:
        today = today_date_str()
        if not os.path.exists(self.usage_path):
            return {"date": today, "channels": {}}
        try:
            with open(self.usage_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("date") == today and isinstance(data.get("channels"), dict):
                return data
        except Exception:
            pass
        return {"date": today, "channels": {}}

    def _ensure_today_usage(self):
        today = today_date_str()
        if self.daily_usage.get("date") != today:
            self.daily_usage = {"date": today, "channels": {}}
            self._save_json_atomic(self.usage_path, self.daily_usage)

    def _get_today_entry(self, ch_id: str) -> dict:
        self._ensure_today_usage()
        chs = self.daily_usage["channels"]
        if ch_id not in chs or not isinstance(chs[ch_id], dict):
            chs[ch_id] = {"requests": 0, "prompt_tokens": 0, "completion_tokens": 0}
        return chs[ch_id]

    def _save_json_atomic(self, target_path: str, data: dict):
        parent_dir = os.path.dirname(os.path.abspath(target_path))
        os.makedirs(parent_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{os.path.basename(target_path)}.",
            suffix=".tmp",
            dir=parent_dir,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
            if os.name != "nt":
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
            os.replace(tmp_path, target_path)
            if os.name != "nt":
                try:
                    os.chmod(target_path, 0o600)
                except OSError:
                    pass
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def _ensure_stat(self, ch_id: str) -> dict:
        if ch_id not in self.channel_stats:
            self.channel_stats[ch_id] = {
                "cooldown_until": 0.0,
                "cooldown_reason": "",
                "success_count": 0,
                "fail_count": 0,
                "consecutive_failures": 0,
                "last_status": 0,
                "last_error": "",
                "last_latency_ms": 0,
                "last_used_at": "",
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "live_ratelimit": {},
                "remote_quota": {},
            }
        return self.channel_stats[ch_id]

    def _count_rpm(self, ch_id: str, now: float) -> int:
        dq = self.rpm_windows[ch_id]
        cutoff = now - 60.0
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq)

    def collect_all_secrets(self, extra=None) -> list:
        """收集当前所有已配置的秘密值（用于日志与错误回显的彻底脱敏）"""
        res = []
        with self.lock:
            for k in ("gateway_api_key", "admin_token"):
                v = self.config.get(k)
                if v:
                    res.append(str(v))
            for ch in self.config.get("channels", []):
                ak = ch.get("api_key")
                if ak:
                    res.append(str(ak))
                res.extend(str(v) for v in (ch.get("extra_headers") or {}).values() if v)
            for proxy in [self.config.get("default_proxy", "")] + [ch.get("proxy_url", "") for ch in self.config.get("channels", [])]:
                try:
                    parsed = urllib.parse.urlparse(proxy)
                    res.extend(urllib.parse.unquote(v) for v in (parsed.username, parsed.password) if v)
                except ValueError:
                    pass
        if extra:
            for item in extra:
                if item:
                    res.append(str(item))
        return res

    def add_log(self, level: str, event: str, channel_name: str = "", model: str = "", status: int = 0, latency_ms: int = 0, detail: str = "", extra_secrets=None):
        with self.lock:
            sec_list = self.collect_all_secrets(extra_secrets)
            self.logs.appendleft({
                "time": datetime.datetime.now().strftime("%H:%M:%S"),
                "level": level,
                "event": redact_secrets(event, sec_list),
                "channel": redact_secrets(channel_name, sec_list),
                "model": redact_secrets(model, sec_list),
                "status": status,
                "latency_ms": latency_ms,
                "detail": sanitize_error_text(detail, 180, secrets_to_redact=sec_list),
            })

    def get_public_config_snapshot(self) -> dict:
        """返回给管理网页的脱敏配置、实时额度与运行状态快照（绝不包含上游明文 Key）"""
        with self.lock:
            now = time.time()
            self._ensure_today_usage()
            channels_out = []
            pool_today_used = 0
            pool_daily_budget = 0

            for ch in self.config.get("channels", []):
                cid = ch.get("id", "")
                st = self._ensure_stat(cid)
                cd_left = max(0, int(st["cooldown_until"] - now))
                raw_key = ch.get("api_key", "")
                today_entry = self._get_today_entry(cid)
                rpm_used = self._count_rpm(cid, now)
                daily_limit = int(ch.get("daily_limit") or 0)
                rpm_limit = int(ch.get("rpm_limit") or 0)

                base_url = ch.get("base_url", "")
                parsed_u = urllib.parse.urlparse(base_url)
                is_local = is_loopback_hostname(parsed_u.hostname or "")
                is_configured = bool(raw_key or is_local) and ("YOUR_ACCOUNT_ID" not in base_url)
                if ch.get("enabled", True) and is_configured:
                    pool_today_used += self._daily_dispatch_count(cid)
                    if daily_limit > 0:
                        pool_daily_budget += daily_limit

                channels_out.append({
                    "id": cid,
                    "name": ch.get("name", ""),
                    "provider": ch.get("provider", "custom"),
                    "base_url": base_url,
                    "api_key_masked": mask_secret(raw_key),
                    "has_api_key": bool(raw_key),
                    "model": ch.get("model", ""),
                    "priority": int(ch.get("priority", 1)),
                    "daily_limit": daily_limit,
                    "rpm_limit": rpm_limit,
                    "enabled": bool(ch.get("enabled", True)),
                    "use_proxy": bool(ch.get("use_proxy", True)),
                    "proxy_url": ch.get("proxy_url", ""),
                    "extra_headers": {k: mask_secret(v) for k, v in (ch.get("extra_headers") or {}).items()},
                    "quota": {
                        "date": self.daily_usage["date"],
                        "today_requests": self._daily_dispatch_count(cid),
                        "today_prompt_tokens": int(today_entry.get("prompt_tokens", 0)),
                        "today_completion_tokens": int(today_entry.get("completion_tokens", 0)),
                        "rpm_used": rpm_used,
                        "daily_limit": daily_limit,
                        "rpm_limit": rpm_limit,
                        "live_ratelimit": dict(st.get("live_ratelimit") or {}),
                        "remote_quota": dict(st.get("remote_quota") or {}),
                    },
                    "status": {
                        "cooldown_left": cd_left,
                        "cooldown_reason": st["cooldown_reason"] if cd_left > 0 else "",
                        "success_count": st["success_count"],
                        "fail_count": st["fail_count"],
                        "consecutive_failures": st["consecutive_failures"],
                        "last_status": st["last_status"],
                        "last_error": st["last_error"],
                        "last_latency_ms": st["last_latency_ms"],
                        "last_used_at": st["last_used_at"],
                        "prompt_tokens": st["prompt_tokens"],
                        "completion_tokens": st["completion_tokens"],
                    },
                })

            return {
                "version": APP_VERSION,
                "host": LOOPBACK_HOST,
                "port": int(self.config.get("port", 18080)),
                "gateway_api_key": self.config.get("gateway_api_key", ""),
                "require_api_key": bool(self.config.get("require_api_key", True)),
                "default_proxy": self.config.get("default_proxy", ""),
                "request_timeout": int(self.config.get("request_timeout", 90)),
                "max_history_messages": int(self.config.get("max_history_messages", 0)),
                "max_temperature": round(float(self.config.get("max_temperature", 0.5)), 2),
                "enable_context_guard": bool(self.config.get("enable_context_guard", True)),
                "strip_reasoning_effort": bool(self.config.get("strip_reasoning_effort", True)),
                "cooldown_429_seconds": int(self.config.get("cooldown_429_seconds", 65)),
                "cooldown_auth_seconds": int(self.config.get("cooldown_auth_seconds", 1800)),
                "cooldown_error_seconds": int(self.config.get("cooldown_error_seconds", 45)),
                "max_retries_per_request": int(self.config.get("max_retries_per_request", 8)),
                "uptime_seconds": int(now - self.started_at),
                "metrics": {
                    "total_requests": self.total_requests,
                    "total_success": self.total_success,
                    "total_failed": self.total_failed,
                    "pool_today_used": pool_today_used,
                    "pool_daily_budget": pool_daily_budget,
                    "usage_date": self.daily_usage["date"],
                },
                "channels": channels_out,
                "presets": PROVIDER_PRESETS,
                "portals": PROVIDER_PORTALS,
                "logs": list(self.logs),
            }

    def update_settings(self, data: dict) -> tuple:
        with self.lock:
            proxy_ok, clean_proxy = validate_proxy_url(data.get("default_proxy", self.config.get("default_proxy", "")))
            if not proxy_ok:
                return False, clean_proxy

            def clamp_int(val, default, lo, hi):
                try:
                    n = int(val)
                except (TypeError, ValueError):
                    n = default
                return max(lo, min(hi, n))

            def clamp_float(val, default, lo, hi):
                try:
                    n = float(val)
                except (TypeError, ValueError):
                    n = default
                return round(max(lo, min(hi, n)), 2)

            self.config["require_api_key"] = bool(data.get("require_api_key", self.config.get("require_api_key", True)))
            self.config["default_proxy"] = clean_proxy
            self.config["request_timeout"] = clamp_int(data.get("request_timeout"), self.config["request_timeout"], 10, 300)
            self.config["max_history_messages"] = clamp_int(data.get("max_history_messages"), self.config["max_history_messages"], 0, 200)
            self.config["max_temperature"] = clamp_float(
                data.get("max_temperature", self.config.get("max_temperature", 0.5)),
                float(self.config.get("max_temperature", 0.5)),
                0.0,
                2.0,
            )
            self.config["enable_context_guard"] = bool(
                data.get("enable_context_guard", self.config.get("enable_context_guard", True))
            )
            self.config["strip_reasoning_effort"] = bool(
                data.get("strip_reasoning_effort", self.config.get("strip_reasoning_effort", True))
            )
            self.config["cooldown_429_seconds"] = clamp_int(data.get("cooldown_429_seconds"), self.config["cooldown_429_seconds"], 5, 3600)
            self.config["cooldown_auth_seconds"] = clamp_int(data.get("cooldown_auth_seconds"), self.config["cooldown_auth_seconds"], 30, 86400)
            self.config["cooldown_error_seconds"] = clamp_int(data.get("cooldown_error_seconds"), self.config["cooldown_error_seconds"], 5, 3600)
            self.config["max_retries_per_request"] = clamp_int(data.get("max_retries_per_request"), self.config["max_retries_per_request"], 1, 20)

            if data.get("regenerate_gateway_key"):
                self.config["gateway_api_key"] = "fgw-" + secrets.token_urlsafe(24)

            self._save_json_atomic(self.config_path, self.config)
            self.add_log("info", "更新全局设置", detail="已保存网关配置")
            return True, "设置已保存"

    def upsert_channel(self, data: dict) -> tuple:
        with self.lock:
            name = str(data.get("name", "")).strip()
            if not name:
                return False, "渠道名称不能为空"
            if _has_control_chars(name):
                return False, "渠道名称不能包含控制字符或换行符"
            model = str(data.get("model", "")).strip()
            if not model:
                return False, "目标模型名称不能为空"
            if _has_control_chars(model):
                return False, "目标模型名称不能包含控制字符或换行符"
            ok_proxy, clean_proxy = validate_proxy_url(data.get("proxy_url", ""))
            if not ok_proxy:
                return False, clean_proxy
            use_proxy = bool(data.get("use_proxy", True))
            eff_proxy = clean_proxy or str(self.config.get("default_proxy", "")).strip()
            ok_url, clean_url = validate_upstream_url(
                data.get("base_url", ""),
                allow_loopback_http=True,
                resolve_dns=True,
                using_proxy=bool(use_proxy and eff_proxy),
            )
            if not ok_url:
                return False, clean_url

            def safe_int(val, default, lo, hi):
                try:
                    return max(lo, min(hi, int(val)))
                except (TypeError, ValueError):
                    return default

            priority = safe_int(data.get("priority"), 1, 1, 99)
            daily_limit = safe_int(data.get("daily_limit"), 0, 0, 1000000)
            rpm_limit = safe_int(data.get("rpm_limit"), 0, 0, 10000)

            extra_headers = _sanitize_extra_headers(data.get("extra_headers"))

            ch_id = str(data.get("id", "")).strip()
            channels = self.config.get("channels", [])
            existing = None
            for ch in channels:
                if ch_id and ch.get("id") == ch_id:
                    existing = ch
                    break

            incoming_key = data.get("api_key", None)
            reuse_id = str(data.get("reuse_key_from_channel_id", "")).strip()
            reused_key = ""
            if reuse_id:
                for ch in channels:
                    if ch.get("id") == reuse_id and ch.get("api_key"):
                        reused_key = ch.get("api_key", "")
                        break

            if existing is not None:
                if incoming_key == "__CLEAR__":
                    final_key = ""
                elif incoming_key is not None and incoming_key != "__KEEP__" and str(incoming_key).strip():
                    final_key = str(incoming_key).replace("\r", "").replace("\n", "").strip()
                elif reused_key:
                    final_key = reused_key
                else:
                    final_key = existing.get("api_key", "")
                existing.update({
                    "name": name,
                    "provider": str(data.get("provider", existing.get("provider", "custom"))).strip(),
                    "base_url": clean_url,
                    "api_key": final_key,
                    "model": model,
                    "priority": priority,
                    "daily_limit": daily_limit,
                    "rpm_limit": rpm_limit,
                    "enabled": bool(data.get("enabled", True)),
                    "use_proxy": bool(data.get("use_proxy", True)),
                    "proxy_url": clean_proxy,
                    "extra_headers": extra_headers,
                })
                st = self._ensure_stat(existing["id"])
                st["cooldown_until"] = 0.0
                st["cooldown_reason"] = ""
                st["consecutive_failures"] = 0
                saved_id = existing["id"]
                action_label = "更新渠道"
            else:
                saved_id = "ch_" + secrets.token_hex(6)
                if incoming_key not in (None, "__KEEP__", "__CLEAR__") and str(incoming_key).strip():
                    final_key = str(incoming_key).replace("\r", "").replace("\n", "").strip()
                else:
                    final_key = reused_key
                channels.append({
                    "id": saved_id,
                    "name": name,
                    "provider": str(data.get("provider", "custom")).strip(),
                    "base_url": clean_url,
                    "api_key": final_key,
                    "model": model,
                    "priority": priority,
                    "daily_limit": daily_limit,
                    "rpm_limit": rpm_limit,
                    "enabled": bool(data.get("enabled", True)),
                    "use_proxy": bool(data.get("use_proxy", True)),
                    "proxy_url": clean_proxy,
                    "extra_headers": extra_headers,
                })
                action_label = "新增渠道"

            self._save_json_atomic(self.config_path, self.config)
            self.add_log("info", action_label, channel_name=name, model=model, detail=f"优先级 P{priority}")
            return True, saved_id

    def batch_import_google_bundle(self, api_key: str, account_tag: str = "", reuse_key_from_channel_id: str = "") -> tuple:
        """一键导入 Google AI Studio 7 个免费文本模型（支持多账号标签并存，绝不误覆盖其他账号 Key）"""
        clean_key = str(api_key or "").replace("\r", "").replace("\n", "").strip()
        tag = str(account_tag or "").strip()

        google_base = "https://generativelanguage.googleapis.com/v1beta/openai"
        created = 0
        updated = 0
        with self.lock:
            channels = self.config.get("channels", [])
            if not clean_key and reuse_key_from_channel_id:
                for ch in channels:
                    if ch.get("id") == reuse_key_from_channel_id and ch.get("api_key"):
                        clean_key = ch.get("api_key", "")
                        break
            if not clean_key:
                return False, "请先粘贴你的 Google AI Studio 免费 API Key（或选择复用已有 Key）"

            # 如果未填标签但已经存在另一把不同的 Google Key，自动生成区分标签避免混淆
            existing_diff_keys = {
                ch.get("api_key", "")
                for ch in channels
                if ch.get("base_url", "").rstrip("/") == google_base and ch.get("api_key") and ch.get("api_key") != clean_key
            }
            if not tag and existing_diff_keys:
                tag = f"号{len(existing_diff_keys) + 1}"

            for base_name, model, prio, daily_lim, rpm_lim in GOOGLE_FREE_BUNDLE:
                display_name = (
                    f"{base_name.replace('Google - ', f'Google[{tag}] - ', 1)} ({daily_lim}次/天)"
                    if tag
                    else f"{base_name} ({daily_lim}次/天)"
                )
                matched = None
                for ch in channels:
                    if ch.get("base_url", "").rstrip("/") != google_base or ch.get("model") != model:
                        continue
                    ch_key = ch.get("api_key", "")
                    # 仅更新：空 Key 模板槽位，或同一个 Key，或明确同标签的槽位；绝不覆盖其他账号的 Key！
                    if ch_key == clean_key or (not ch_key and not tag) or (tag and f"[{tag}]" in ch.get("name", "")):
                        matched = ch
                        break

                if matched is not None:
                    matched["name"] = display_name
                    matched["api_key"] = clean_key
                    matched["priority"] = prio
                    matched["daily_limit"] = daily_lim
                    matched["rpm_limit"] = rpm_lim
                    matched["enabled"] = True
                    st = self._ensure_stat(matched["id"])
                    st["cooldown_until"] = 0.0
                    st["cooldown_reason"] = ""
                    updated += 1
                else:
                    channels.append({
                        "id": "ch_" + secrets.token_hex(6),
                        "name": display_name,
                        "provider": "google_ai_studio",
                        "base_url": google_base,
                        "api_key": clean_key,
                        "model": model,
                        "priority": prio,
                        "daily_limit": daily_lim,
                        "rpm_limit": rpm_lim,
                        "enabled": True,
                        "use_proxy": True,
                        "proxy_url": "",
                        "extra_headers": {},
                    })
                    created += 1

            self._save_json_atomic(self.config_path, self.config)
            tag_msg = f"[{tag}] " if tag else ""
            self.add_log("success", f"一键导入 Google 7 模型 {tag_msg}", detail=f"新增 {created} 条，更新 {updated} 条（合计约 1,100 次/天）")
            return True, f"导入成功！{tag_msg}新增 {created} 条、更新 {updated} 条 Google 免费模型（P1 正代高质量 80 次/天 + P2 高额度备用 1,020 次/天）"

    def batch_import_nvidia_bundle(self, api_key: str, account_tag: str = "", reuse_key_from_channel_id: str = "") -> tuple:
        """一键导入 NVIDIA NIM 6 个实测在线欧美长上下文大模型（每模型独立 ~40 RPM，支持多账号标签并存）"""
        clean_key = str(api_key or "").replace("\r", "").replace("\n", "").strip()
        tag = str(account_tag or "").strip()

        nvidia_base = "https://integrate.api.nvidia.com/v1"
        created = 0
        updated = 0
        with self.lock:
            channels = self.config.get("channels", [])
            if not clean_key and reuse_key_from_channel_id:
                for ch in channels:
                    if ch.get("id") == reuse_key_from_channel_id and ch.get("api_key"):
                        clean_key = ch.get("api_key", "")
                        break
            if not clean_key:
                return False, "请先粘贴你的 NVIDIA NIM API Key（nvapi-...），或选择复用已保存的 Key"

            existing_diff_keys = {
                ch.get("api_key", "")
                for ch in channels
                if ch.get("base_url", "").rstrip("/") == nvidia_base and ch.get("api_key") and ch.get("api_key") != clean_key
            }
            if not tag and existing_diff_keys:
                tag = f"号{len(existing_diff_keys) + 1}"

            for base_name, model, prio, daily_lim, rpm_lim in NVIDIA_FREE_BUNDLE:
                display_name = (
                    base_name.replace("NVIDIA - ", f"NVIDIA[{tag}] - ", 1)
                    if tag
                    else base_name
                )
                matched = None
                for ch in channels:
                    if ch.get("base_url", "").rstrip("/") != nvidia_base or ch.get("model") != model:
                        continue
                    ch_key = ch.get("api_key", "")
                    if ch_key == clean_key or (not ch_key and not tag) or (tag and f"[{tag}]" in ch.get("name", "")):
                        matched = ch
                        break

                if matched is not None:
                    matched["name"] = display_name
                    matched["api_key"] = clean_key
                    matched["priority"] = prio
                    matched["daily_limit"] = daily_lim
                    matched["rpm_limit"] = rpm_lim
                    matched["enabled"] = True
                    st = self._ensure_stat(matched["id"])
                    st["cooldown_until"] = 0.0
                    st["cooldown_reason"] = ""
                    updated += 1
                else:
                    channels.append({
                        "id": "ch_" + secrets.token_hex(6),
                        "name": display_name,
                        "provider": "nvidia_nim",
                        "base_url": nvidia_base,
                        "api_key": clean_key,
                        "model": model,
                        "priority": prio,
                        "daily_limit": daily_lim,
                        "rpm_limit": rpm_lim,
                        "enabled": True,
                        "use_proxy": True,
                        "proxy_url": "",
                        "extra_headers": {},
                    })
                    created += 1

            self._save_json_atomic(self.config_path, self.config)
            tag_msg = f"[{tag}] " if tag else ""
            self.add_log("success", f"一键导入 NVIDIA 6 模型 {tag_msg}", detail=f"新增 {created} 条，更新 {updated} 条（每模型独立 ~40 RPM）")
            return True, f"导入成功！{tag_msg}新增 {created} 条、更新 {updated} 条 NVIDIA 欧美长上下文模型（P1 4条旗舰 + P2 2条极速备用，每模型独立 ~40 RPM）"

    def export_config_bundle(self, include_keys: bool = False, include_gateway_key: bool = False) -> dict:
        """
        导出配置备份/分享模板：
        - 默认 include_keys=False（脱敏模板，安全分享）
        - 永不导出本机 admin_token（各电脑独立管理口令）
        """
        with self.lock:
            settings_out = {
                "require_api_key": bool(self.config.get("require_api_key", True)),
                "default_proxy": self.config.get("default_proxy", ""),
                "request_timeout": int(self.config.get("request_timeout", 90)),
                "max_history_messages": int(self.config.get("max_history_messages", 0)),
                "max_temperature": round(float(self.config.get("max_temperature", 0.5)), 2),
                "enable_context_guard": bool(self.config.get("enable_context_guard", True)),
                "strip_reasoning_effort": bool(self.config.get("strip_reasoning_effort", True)),
                "cooldown_429_seconds": int(self.config.get("cooldown_429_seconds", 65)),
                "cooldown_auth_seconds": int(self.config.get("cooldown_auth_seconds", 1800)),
                "cooldown_error_seconds": int(self.config.get("cooldown_error_seconds", 45)),
                "max_retries_per_request": int(self.config.get("max_retries_per_request", 8)),
            }
            if include_gateway_key:
                settings_out["gateway_api_key"] = self.config.get("gateway_api_key", "")

            channels_out = []
            for ch in self.config.get("channels", []):
                channels_out.append({
                    "name": ch.get("name", ""),
                    "provider": ch.get("provider", "custom"),
                    "base_url": ch.get("base_url", ""),
                    "api_key": ch.get("api_key", "") if include_keys else "",
                    "model": ch.get("model", ""),
                    "priority": int(ch.get("priority", 1)),
                    "daily_limit": int(ch.get("daily_limit") or 0),
                    "rpm_limit": int(ch.get("rpm_limit") or 0),
                    "enabled": bool(ch.get("enabled", True)),
                    "use_proxy": bool(ch.get("use_proxy", True)),
                    "proxy_url": ch.get("proxy_url", ""),
                    "extra_headers": dict(ch.get("extra_headers") or {}),
                })

            bundle = {
                "format": "free_ai_gateway_config",
                "format_version": 1,
                "app_version": APP_VERSION,
                "exported_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "includes_api_keys": bool(include_keys),
                "includes_gateway_key": bool(include_gateway_key),
                "settings": settings_out,
                "channels": channels_out,
            }
            if not include_keys:
                # Sharing a template must also remove secrets in proxy credentials and custom headers.
                for settings in [settings_out] + channels_out:
                    field = "default_proxy" if settings is settings_out else "proxy_url"
                    raw_p = settings.get(field, "")
                    try:
                        proxy = urllib.parse.urlsplit(raw_p)
                        settings[field] = urllib.parse.urlunsplit(proxy._replace(
                            netloc=proxy.netloc.rsplit("@", 1)[-1], path="", query="", fragment=""))
                    except ValueError:
                        settings[field] = ""
                # Also sanitize non-channel settings; a gateway key is exported only by explicit opt-in.
                gateway_key = settings_out.pop("gateway_api_key", None)
                bundle["settings"] = redact_object(settings_out, self.collect_all_secrets())
                if include_gateway_key and gateway_key:
                    bundle["settings"]["gateway_api_key"] = gateway_key
                for item in channels_out:
                    item["extra_headers"] = {}
                bundle["channels"] = redact_object(channels_out, self.collect_all_secrets())
            self.add_log(
                "warning" if include_keys else "info",
                "导出配置",
                detail=f"共 {len(channels_out)} 条渠道 | {'含明文 Key（完整备份）' if include_keys else '不含 Key（分享模板）'}",
            )
            return bundle

    def import_config_bundle(
        self,
        bundle: dict,
        mode: str = "merge",
        import_settings: bool = True,
        import_gateway_key: bool = False,
    ) -> tuple:
        """
        安全导入配置（支持导出格式与原生 config.json）：
        - 强制锁定 host=127.0.0.1，永不覆盖 admin_token
        - 对每条渠道执行完整 SSRF（含 DNS 解析）、代理格式、CRLF 与范围校验
        - 导入前自动备份当前配置为 config.json.bak
        - merge 模式：追加新渠道；遇到同名同模型渠道仅在导入项自带非空 Key 时更新，绝不把已有 Key 覆盖为空
        - replace 模式：整体替换渠道列表；若导入模板不含 Key，可选择跳过或清空（默认按导入内容替换）
        """
        if not isinstance(bundle, dict):
            return False, "导入文件格式错误：JSON 根节点必须为对象"
        if mode not in ("merge", "replace"):
            return False, "无效的导入模式（仅支持 merge 或 replace）"

        raw_channels = bundle.get("channels")
        if raw_channels is None:
            return False, "导入文件中未找到 channels 渠道列表"
        if not isinstance(raw_channels, list):
            return False, "导入文件中的 channels 必须为数组"
        if len(raw_channels) > 200:
            return False, "单次最多导入 200 条渠道配置"

        # 兼容两种格式：带 settings 子对象的导出包，或直接导出的原生 config.json
        raw_settings = bundle.get("settings") if isinstance(bundle.get("settings"), dict) else bundle

        with self.lock:
            # 1. 先校验全局代理与设置（若启用 import_settings）
            eff_default_proxy = str(self.config.get("default_proxy", "")).strip()
            validated_settings = {}
            if import_settings and isinstance(raw_settings, dict):
                if "default_proxy" in raw_settings:
                    ok_dp, clean_dp = validate_proxy_url(raw_settings.get("default_proxy", ""))
                    if not ok_dp:
                        return False, f"全局代理校验失败: {clean_dp}"
                    validated_settings["default_proxy"] = clean_dp
                    eff_default_proxy = clean_dp

                def clamp_int(val, default, lo, hi):
                    try:
                        n = int(val)
                    except (TypeError, ValueError):
                        n = default
                    return max(lo, min(hi, n))

                if "require_api_key" in raw_settings:
                    validated_settings["require_api_key"] = bool(raw_settings["require_api_key"])
                if "enable_context_guard" in raw_settings:
                    validated_settings["enable_context_guard"] = bool(raw_settings["enable_context_guard"])
                if "strip_reasoning_effort" in raw_settings:
                    validated_settings["strip_reasoning_effort"] = bool(raw_settings["strip_reasoning_effort"])
                if "max_temperature" in raw_settings:
                    try:
                        mt = float(raw_settings["max_temperature"])
                    except (TypeError, ValueError):
                        mt = float(self.config.get("max_temperature", 0.5))
                    validated_settings["max_temperature"] = round(max(0.0, min(2.0, mt)), 2)
                for key, lo, hi in (
                    ("request_timeout", 10, 300),
                    ("max_history_messages", 0, 200),
                    ("cooldown_429_seconds", 5, 3600),
                    ("cooldown_auth_seconds", 30, 86400),
                    ("cooldown_error_seconds", 5, 3600),
                    ("max_retries_per_request", 1, 20),
                ):
                    if key in raw_settings:
                        validated_settings[key] = clamp_int(raw_settings[key], self.config.get(key, lo), lo, hi)

                if import_gateway_key and raw_settings.get("gateway_api_key"):
                    cand_gk = str(raw_settings["gateway_api_key"]).replace("\r", "").replace("\n", "").strip()
                    if len(cand_gk) < 12:
                        return False, "导入的 Gateway API Key 长度过短（至少 12 位）"
                    validated_settings["gateway_api_key"] = cand_gk

            # 2. 逐条严格校验全部渠道（任意一条触发 SSRF/协议违规即拒绝整次导入）
            cleaned_channels = []
            for idx, item in enumerate(raw_channels, start=1):
                if not isinstance(item, dict):
                    return False, f"第 {idx} 条渠道格式无效"
                name = str(item.get("name", "")).strip()
                model = str(item.get("model", "")).strip()
                base_url_raw = str(item.get("base_url", "")).strip()
                if not name or not model or not base_url_raw:
                    return False, f"第 {idx} 条渠道缺少必填项（名称、模型或 Base URL）"
                if _has_control_chars(name) or _has_control_chars(model):
                    return False, f"第 {idx} 条渠道名称或模型包含非法控制字符"

                ok_cp, clean_cp = validate_proxy_url(item.get("proxy_url", ""))
                if not ok_cp:
                    return False, f"第 {idx} 条渠道 ({name}) 代理格式无效: {clean_cp}"

                use_proxy = bool(item.get("use_proxy", True))
                api_key_clean = str(item.get("api_key") or "").replace("\r", "").replace("\n", "").strip()

                # 允许原样保留未填写的官方 Cloudflare 占位模板槽位（无 Key 且精确匹配官方占位 URL），其余全部走完整 SSRF + DNS 校验
                is_cf_placeholder = (
                    base_url_raw.rstrip("/") == "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1"
                    and not api_key_clean
                )
                if is_cf_placeholder:
                    clean_url = base_url_raw.rstrip("/")
                else:
                    ok_u, clean_url = validate_upstream_url(
                        base_url_raw,
                        allow_loopback_http=True,
                        resolve_dns=True,
                        using_proxy=bool(use_proxy and (clean_cp or eff_default_proxy)),
                    )
                    if not ok_u:
                        return False, f"第 {idx} 条渠道 ({name}) 安全校验失败: {clean_url}"

                def safe_int(val, default, lo, hi):
                    try:
                        return max(lo, min(hi, int(val)))
                    except (TypeError, ValueError):
                        return default

                extra_headers = _sanitize_extra_headers(item.get("extra_headers"))

                cleaned_channels.append({
                    "id": "ch_" + secrets.token_hex(6),
                    "name": name,
                    "provider": str(item.get("provider", "custom")).strip() or "custom",
                    "base_url": clean_url,
                    "api_key": api_key_clean,
                    "model": model,
                    "priority": safe_int(item.get("priority"), 1, 1, 99),
                    "daily_limit": safe_int(item.get("daily_limit"), 0, 0, 1000000),
                    "rpm_limit": safe_int(item.get("rpm_limit"), 0, 0, 10000),
                    "enabled": bool(item.get("enabled", True)),
                    "use_proxy": use_proxy,
                    "proxy_url": clean_cp,
                    "extra_headers": extra_headers,
                })

            # 3. 写入前自动备份当前 config.json -> config.json.bak
            try:
                self._save_json_atomic(self.config_path + ".bak", self.config)
            except OSError:
                return False, "旧配置备份失败，导入已取消，现有渠道与密钥未更改"

            original_config = self.config
            original_stats = copy.deepcopy(self.channel_stats)
            self.config = copy.deepcopy(self.config)

            # 4. 应用全局设置（严禁改写 host / admin_token）
            if validated_settings:
                self.config.update(validated_settings)
                self.config["host"] = LOOPBACK_HOST

            # 5. 应用渠道列表
            added = 0
            updated = 0
            if mode == "replace":
                self.config["channels"] = cleaned_channels
                self.channel_stats = {}
                added = len(cleaned_channels)
            else:
                existing_list = self.config.get("channels", [])
                for new_ch in cleaned_channels:
                    matched = None
                    for ex in existing_list:
                        if (
                            ex.get("name") == new_ch["name"]
                            and ex.get("model") == new_ch["model"]
                            and ex.get("base_url", "").rstrip("/") == new_ch["base_url"].rstrip("/")
                        ):
                            matched = ex
                            break
                    if matched is not None:
                        # 合并模式下：仅当导入文件带非空 Key 时才覆盖旧 Key，绝不把现有 Key 清空
                        keep_key = new_ch["api_key"] if new_ch["api_key"] else matched.get("api_key", "")
                        matched.update({
                            "provider": new_ch["provider"],
                            "api_key": keep_key,
                            "priority": new_ch["priority"],
                            "daily_limit": new_ch["daily_limit"],
                            "rpm_limit": new_ch["rpm_limit"],
                            "enabled": new_ch["enabled"],
                            "use_proxy": new_ch["use_proxy"],
                            "proxy_url": new_ch["proxy_url"],
                            "extra_headers": new_ch["extra_headers"],
                        })
                        st = self._ensure_stat(matched["id"])
                        st["cooldown_until"] = 0.0
                        st["cooldown_reason"] = ""
                        updated += 1
                    else:
                        existing_list.append(new_ch)
                        added += 1

            try:
                self._save_json_atomic(self.config_path, self.config)
            except OSError:
                self.config = original_config
                self.channel_stats = original_stats
                return False, "配置保存失败，已保留原有渠道与密钥"
            mode_label = "覆盖替换" if mode == "replace" else "合并追加"
            msg = f"导入成功（{mode_label}）：新增 {added} 条、更新 {updated} 条渠道（旧配置已自动备份为 config.json.bak）"
            self.add_log("success", "导入配置", detail=msg)
            return True, msg

    def delete_channel(self, ch_id: str) -> tuple:
        with self.lock:
            channels = self.config.get("channels", [])
            before = len(channels)
            removed_name = ""
            new_list = []
            for ch in channels:
                if ch.get("id") == ch_id:
                    removed_name = ch.get("name", ch_id)
                else:
                    new_list.append(ch)
            if len(new_list) == before:
                return False, "未找到该渠道"
            self.config["channels"] = new_list
            self.channel_stats.pop(ch_id, None)
            self._save_json_atomic(self.config_path, self.config)
            self.add_log("warning", "删除渠道", channel_name=removed_name)
            return True, "渠道已删除"

    def toggle_channel(self, ch_id: str, enabled: bool) -> tuple:
        with self.lock:
            for ch in self.config.get("channels", []):
                if ch.get("id") == ch_id:
                    ch["enabled"] = bool(enabled)
                    if enabled:
                        st = self._ensure_stat(ch_id)
                        st["cooldown_until"] = 0.0
                        st["cooldown_reason"] = ""
                    self._save_json_atomic(self.config_path, self.config)
                    self.add_log("info", "启用渠道" if enabled else "停用渠道", channel_name=ch.get("name", ""))
                    return True, "状态已更新"
            return False, "未找到该渠道"

    def reset_cooldowns(self, ch_id: str = ""):
        with self.lock:
            if ch_id:
                st = self._ensure_stat(ch_id)
                st["cooldown_until"] = 0.0
                st["cooldown_reason"] = ""
                st["consecutive_failures"] = 0
                self.add_log("info", "重置单渠道冷却", channel_name=ch_id)
            else:
                for st in self.channel_stats.values():
                    st["cooldown_until"] = 0.0
                    st["cooldown_reason"] = ""
                    st["consecutive_failures"] = 0
                self.add_log("info", "一键重置全部冷却")

    def reset_daily_usage(self, ch_id: str = ""):
        with self.lock:
            self._ensure_today_usage()
            if ch_id:
                self.daily_usage["channels"].pop(ch_id, None)
            else:
                self.daily_usage["channels"] = {}
            self._save_json_atomic(self.usage_path, self.daily_usage)
            self.add_log("info", "清零今日计数", channel_name=ch_id or "全部渠道")

    def get_channel_by_id(self, ch_id: str):
        with self.lock:
            for ch in self.config.get("channels", []):
                if ch.get("id") == ch_id:
                    return dict(ch)
        return None

    def pick_candidate_channels(self, requested_model: str = "") -> tuple:
        """
        构造本次请求的候选渠道尝试列表，返回 (candidates: list, meta: dict)：
        1. 若客户端显式指定某单一渠道（ch:<渠道名> 或某渠道 ID），严格只返回该渠道，
           失败/冷却/达限时绝不跨平台切换到其他渠道，防止提示词发往非指定平台；
        2. 普通轮询模式下：严格排除冷却中、已达每日限额 (daily_limit) 或已达每分钟限额 (rpm_limit) 的渠道；
        3. 剩余可用渠道按 priority 升序分组，同优先级内部轮询 (Round-Robin)；
        4. 若全部已启用渠道均冷却或达限，返回空列表并在 meta 中返回 429 与具体原因，不再强行撞上游。
        """
        with self.lock:
            now = time.time()
            self._ensure_today_usage()
            req_m = (requested_model or "").strip()
            all_channels = self.config.get("channels", [])

            # 1. 检测是否显式指定了某个单一渠道（ID 或 ch:<渠道名>）
            if req_m:
                for ch in all_channels:
                    cid = ch.get("id", "")
                    cname = ch.get("name", "")
                    if req_m == cid or req_m == f"ch:{cname}":
                        base_url = ch.get("base_url", "")
                        parsed = urllib.parse.urlparse(base_url)
                        is_local = is_loopback_hostname(parsed.hostname or "")
                        if not ch.get("enabled", True) or "YOUR_ACCOUNT_ID" in base_url or (not ch.get("api_key") and not is_local):
                            return [], {
                                "pinned": True,
                                "http_status": 503,
                                "code": "pinned_channel_unavailable",
                                "reason": f"指定渠道 [{cname}] 未启用或未配置完整 Key，已按隔离策略拒绝切换到其他平台。",
                            }
                        st = self._ensure_stat(cid)
                        if st["cooldown_until"] > now:
                            left = max(1, int(st["cooldown_until"] - now))
                            return [], {
                                "pinned": True,
                                "http_status": 429,
                                "code": "pinned_channel_cooldown",
                                "reason": f"指定渠道 [{cname}] 正在冷却中（剩余 {left}s），已按隔离策略拒绝切换到其他平台。",
                            }
                        today_req = self._daily_dispatch_count(cid)
                        daily_lim = int(ch.get("daily_limit") or 0)
                        if daily_lim > 0 and today_req >= daily_lim:
                            return [], {
                                "pinned": True,
                                "http_status": 429,
                                "code": "pinned_daily_limit_exceeded",
                                "reason": f"指定渠道 [{cname}] 已达到今日请求上限 ({today_req}/{daily_lim})，已按隔离策略拒绝切换到其他平台。",
                            }
                        rpm_used = self._count_rpm(cid, now)
                        rpm_lim = int(ch.get("rpm_limit") or 0)
                        if rpm_lim > 0 and rpm_used >= rpm_lim:
                            return [], {
                                "pinned": True,
                                "http_status": 429,
                                "code": "pinned_rpm_limit_exceeded",
                                "reason": f"指定渠道 [{cname}] 已达到每分钟 RPM 上限 ({rpm_used}/{rpm_lim})，请稍后重试。",
                            }
                        return [dict(ch)], {"pinned": True}

            if req_m.startswith(("ch:", "ch_")):
                return [], {"pinned": True, "http_status": 404, "code": "unknown_channel", "reason": "指定渠道不存在"}

            # 2. 常规渠道池模式
            eligible = []
            for ch in all_channels:
                if not ch.get("enabled", True):
                    continue
                base_url = ch.get("base_url", "")
                if "YOUR_ACCOUNT_ID" in base_url:
                    continue
                parsed = urllib.parse.urlparse(base_url)
                is_local = is_loopback_hostname(parsed.hostname or "")
                if not ch.get("api_key") and not is_local:
                    continue
                eligible.append(dict(ch))

            if not eligible:
                return [], {
                    "pinned": False,
                    "http_status": 503,
                    "code": "no_channels_available",
                    "reason": "当前没有已启用且配置了 API Key 的可用免费渠道，请先打开本地管理页面配置至少 1 个免费 Key。",
                }

            normal_ready = collections.defaultdict(list)
            skipped_cooldown = 0
            skipped_daily = 0
            skipped_rpm = 0

            for ch in eligible:
                cid = ch["id"]
                st = self._ensure_stat(cid)
                if st["cooldown_until"] > now:
                    skipped_cooldown += 1
                    continue
                today_req = self._daily_dispatch_count(cid)
                daily_lim = int(ch.get("daily_limit") or 0)
                if daily_lim > 0 and today_req >= daily_lim:
                    skipped_daily += 1
                    continue
                rpm_used = self._count_rpm(cid, now)
                rpm_lim = int(ch.get("rpm_limit") or 0)
                if rpm_lim > 0 and rpm_used >= rpm_lim:
                    skipped_rpm += 1
                    continue
                normal_ready[int(ch.get("priority", 1))].append(ch)

            if not normal_ready:
                return [], {
                    "pinned": False,
                    "http_status": 429,
                    "code": "all_channels_limited_or_cooling",
                    "reason": (
                        f"所有 {len(eligible)} 个已启用渠道当前均不可用"
                        f"（冷却中: {skipped_cooldown}，已达每日限额: {skipped_daily}，已达每分钟 RPM 上限: {skipped_rpm}），"
                        "请稍后重试或在后台重置冷却/调整限额。"
                    ),
                }

            ordered = []
            for prio in sorted(normal_ready.keys()):
                group = normal_ready[prio]
                n = len(group)
                idx = self.rr_counters[prio] % n
                self.rr_counters[prio] = (self.rr_counters[prio] + 1) % max(n, 1)
                rotated = group[idx:] + group[:idx]
                ordered.extend(rotated)

            return ordered, {"pinned": False}

    def _daily_dispatch_count(self, ch_id: str) -> int:
        entry = self._get_today_entry(ch_id)
        return max(int(entry.get("requests", 0)), int(entry.get("dispatch_requests", 0)))

    def try_reserve_dispatch_slot(self, ch_id: str) -> tuple:
        """
        发往上游前在锁内原子复查冷却、每日限额 (RPD) 与每分钟限额 (RPM)，并登记本次 RPM 槽位，
        防止高并发请求击穿设定限额。返回: (ok: bool, reason: str)
        """
        with self.lock:
            now = time.time()
            self._ensure_today_usage()
            ch = None
            for item in self.config.get("channels", []):
                if item.get("id") == ch_id:
                    ch = item
                    break
            if ch is None or not ch.get("enabled", True):
                return False, "渠道已停用"
            st = self._ensure_stat(ch_id)
            if st["cooldown_until"] > now:
                return False, f"渠道处于冷却中（剩余 {max(1, int(st['cooldown_until'] - now))}s）"
            today_req = self._daily_dispatch_count(ch_id)
            daily_lim = int(ch.get("daily_limit") or 0)
            if daily_lim > 0 and today_req >= daily_lim:
                return False, f"渠道已达到今日请求上限 ({today_req}/{daily_lim})"
            rpm_used = self._count_rpm(ch_id, now)
            rpm_lim = int(ch.get("rpm_limit") or 0)
            if rpm_lim > 0 and rpm_used >= rpm_lim:
                return False, f"渠道已达到每分钟 RPM 上限 ({rpm_used}/{rpm_lim})"
            entry = self._get_today_entry(ch_id)
            previous = entry.get("dispatch_requests")
            entry["dispatch_requests"] = today_req + 1
            try:
                self._save_json_atomic(self.usage_path, self.daily_usage)
            except OSError:
                if previous is None:
                    entry.pop("dispatch_requests", None)
                else:
                    entry["dispatch_requests"] = previous
                return False, "无法持久化配额记录，本次调用已取消"
            self.rpm_windows[ch_id].append(now)
            return True, ""

    def update_live_ratelimit(self, ch_id: str, resp_headers: dict):
        rl = extract_ratelimit_headers(resp_headers)
        if not rl:
            return
        with self.lock:
            st = self._ensure_stat(ch_id)
            st["live_ratelimit"] = rl

    def update_remote_quota(self, ch_id: str, quota_info: dict):
        with self.lock:
            st = self._ensure_stat(ch_id)
            st["remote_quota"] = quota_info

    def record_success(self, ch_id: str, ch_name: str, model: str, latency_ms: int, usage: dict = None, trimmed_count: int = 0, resp_headers: dict = None):
        with self.lock:
            now = time.time()
            st = self._ensure_stat(ch_id)
            st["success_count"] += 1
            st["consecutive_failures"] = 0
            st["cooldown_until"] = 0.0
            st["cooldown_reason"] = ""
            st["last_status"] = 200
            st["last_error"] = ""
            st["last_latency_ms"] = latency_ms
            st["last_used_at"] = datetime.datetime.now().strftime("%H:%M:%S")
            if resp_headers:
                rl = extract_ratelimit_headers(resp_headers)
                if rl:
                    st["live_ratelimit"] = rl

            self._count_rpm(ch_id, now)

            p_tok = 0
            c_tok = 0
            if isinstance(usage, dict):
                p_tok = int(usage.get("prompt_tokens") or 0)
                c_tok = int(usage.get("completion_tokens") or 0)
                st["prompt_tokens"] += p_tok
                st["completion_tokens"] += c_tok

            today_entry = self._get_today_entry(ch_id)
            today_entry["requests"] = int(today_entry.get("requests", 0)) + 1
            today_entry["prompt_tokens"] = int(today_entry.get("prompt_tokens", 0)) + p_tok
            today_entry["completion_tokens"] = int(today_entry.get("completion_tokens", 0)) + c_tok
            try:
                self._save_json_atomic(self.usage_path, self.daily_usage)
            except Exception:
                pass

            detail_parts = []
            if p_tok or c_tok:
                detail_parts.append(f"tokens={p_tok}+{c_tok}")
            if trimmed_count > 0:
                detail_parts.append(f"已裁剪{trimmed_count}条旧历史")
            self.add_log("success", "调用成功", channel_name=ch_name, model=model, status=200, latency_ms=latency_ms, detail=" | ".join(detail_parts))

    def record_failure(self, ch_id: str, ch_name: str, model: str, status_code: int, err_msg: str, latency_ms: int, retry_after_sec: int = 0, resp_headers: dict = None):
        with self.lock:
            sec_list = self.collect_all_secrets()
            clean_msg = sanitize_error_text(err_msg, 180, secrets_to_redact=sec_list)
            st = self._ensure_stat(ch_id)
            st["fail_count"] += 1
            st["consecutive_failures"] += 1
            st["last_status"] = status_code
            st["last_error"] = clean_msg
            st["last_latency_ms"] = latency_ms
            st["last_used_at"] = datetime.datetime.now().strftime("%H:%M:%S")
            if resp_headers:
                rl = extract_ratelimit_headers(resp_headers)
                if rl:
                    st["live_ratelimit"] = rl

            now = time.time()
            cd_429 = int(self.config.get("cooldown_429_seconds", 65))
            cd_auth = int(self.config.get("cooldown_auth_seconds", 1800))
            cd_err = int(self.config.get("cooldown_error_seconds", 45))

            if status_code == 429:
                cd_sec = max(cd_429, min(retry_after_sec, 600)) if retry_after_sec > 0 else cd_429
                reason = f"429 限流/配额耗尽 ({cd_sec}s)"
            elif status_code in (401, 402, 403, 404):
                cd_sec = cd_auth
                reason = f"HTTP {status_code} 鉴权/结算/模型不可用 ({cd_sec // 60}m)"
            else:
                cd_sec = min(cd_err * min(st["consecutive_failures"], 4), 600)
                reason = f"HTTP {status_code or 'NET'} 异常 ({cd_sec}s)"

            st["cooldown_until"] = now + cd_sec
            st["cooldown_reason"] = reason
            self.add_log("error", "失败并切换", channel_name=ch_name, model=model, status=status_code, latency_ms=latency_ms, detail=f"{reason}: {clean_msg}")


def resolve_channel_proxy(channel: dict, default_proxy: str) -> tuple:
    parsed = urllib.parse.urlparse(channel.get("base_url", ""))
    if is_loopback_hostname(parsed.hostname or ""):
        return "", True
    if not channel.get("use_proxy", True):
        return "", True
    ch_proxy = (channel.get("proxy_url") or "").strip()
    if ch_proxy:
        return ch_proxy, False
    if default_proxy:
        return default_proxy.strip(), False
    return "", False


def open_upstream_request(channel: dict, payload: dict, timeout: int, default_proxy: str):
    """向上游发送 POST 请求并返回 (status_code, headers_dict, response_obj_or_error_body, retry_after_sec)"""
    proxy_url, bypass_env = resolve_channel_proxy(channel, default_proxy)
    ok_url, clean_base = validate_upstream_url(
        channel.get("base_url", ""),
        allow_loopback_http=True,
        resolve_dns=True,
        using_proxy=bool(proxy_url),
    )
    if not ok_url:
        return 0, {}, clean_base, 0

    endpoint = build_chat_endpoint(clean_base)
    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream" if payload.get("stream") else "application/json",
        "User-Agent": f"FreeAIGateway/{APP_VERSION}",
    }
    api_key = (channel.get("api_key") or "").replace("\r", "").replace("\n", "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    if _host_matches_domain(clean_base, "openrouter.ai", allow_subdomains=True):
        headers.setdefault("X-Title", "Free AI Local Gateway")

    for k_str, v_str in _sanitize_extra_headers(channel.get("extra_headers")).items():
        if api_key and k_str.lower() == "authorization":
            continue
        headers[k_str] = v_str

    opener = build_opener(proxy_url=proxy_url, bypass_env_proxy=bypass_env)
    req = urllib.request.Request(endpoint, data=body_bytes, headers=headers, method="POST")

    try:
        resp = opener.open(req, timeout=timeout)
        status = getattr(resp, "status", 200) or 200
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return status, resp_headers, resp, 0
    except urllib.error.HTTPError as e:
        code = e.code
        resp_headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        retry_after = 0
        ra = resp_headers.get("retry-after", "")
        if ra.isdigit():
            retry_after = int(ra)
        try:
            err_body = e.read(8192).decode("utf-8", errors="replace")
        except Exception:
            err_body = str(e.reason)
        finally:
            try:
                e.close()
            except Exception:
                pass
        return code, resp_headers, err_body, retry_after
    except Exception as e:
        return 0, {}, str(e), 0


def fetch_upstream_models(state: GatewayState, body: dict) -> dict:
    """一键从上游平台拉取当前真实可用的模型 ID 列表（兼容 Google / NVIDIA / OpenRouter / Groq / Cloudflare / Ollama）"""
    ch_id = str(body.get("id", "")).strip()
    reuse_id = str(body.get("reuse_key_from_channel_id", "")).strip()
    saved_ch = state.get_channel_by_id(ch_id) if ch_id else None
    reuse_ch = state.get_channel_by_id(reuse_id) if reuse_id else None

    base_url = str(body.get("base_url", "") or (saved_ch.get("base_url", "") if saved_ch else "")).strip()
    temp_proxy_raw = str(body.get("proxy_url", saved_ch.get("proxy_url", "") if saved_ch else "")).strip()
    ok_p, clean_p = validate_proxy_url(temp_proxy_raw)
    if not ok_p:
        return {"ok": False, "models": [], "message": clean_p}

    with state.lock:
        default_proxy = state.config.get("default_proxy", "")
        timeout = min(25, int(state.config.get("request_timeout", 25)))

    temp_ch = {
        "base_url": base_url,
        "use_proxy": bool(body.get("use_proxy", saved_ch.get("use_proxy", True) if saved_ch else True)),
        "proxy_url": clean_p,
    }
    proxy_url, bypass_env = resolve_channel_proxy(temp_ch, default_proxy)
    ok_url, clean_base = validate_upstream_url(
        base_url,
        allow_loopback_http=True,
        resolve_dns=True,
        using_proxy=bool(proxy_url),
    )
    if not ok_url:
        return {"ok": False, "models": [], "message": clean_base}

    incoming_key = body.get("api_key")
    if incoming_key and incoming_key != "__KEEP__":
        api_key = str(incoming_key).replace("\r", "").replace("\n", "").strip()
    elif reuse_ch and reuse_ch.get("api_key"):
        api_key = str(reuse_ch.get("api_key", "")).replace("\r", "").replace("\n", "").strip()
    elif saved_ch:
        api_key = str(saved_ch.get("api_key", "")).replace("\r", "").replace("\n", "").strip()
    else:
        api_key = ""

    parsed = urllib.parse.urlparse(clean_base)
    is_local = is_loopback_hostname(parsed.hostname or "")
    if not api_key and not is_local:
        return {"ok": False, "models": [], "message": "请先粘贴该平台的 API Key，再点击拉取模型列表"}

    # Cloudflare Workers AI 专属模型搜索端点（严格按主机名与路径段匹配，防子串伪造与路径穿越）
    parsed_path = parsed.path or ""
    path_segs = [seg for seg in parsed_path.split("/") if seg]
    is_cloudflare = (
        _host_matches_domain(clean_base, "api.cloudflare.com")
        and "/ai/" in parsed_path.lower()
        and ".." not in path_segs
    )
    if is_cloudflare:
        cf_base = clean_base.split("/ai/", 1)[0]
        endpoint = cf_base + "/ai/models/search?task=Text+Generation&per_page=100"
    else:
        endpoint = build_models_endpoint(clean_base)

    opener = build_opener(proxy_url=proxy_url, bypass_env_proxy=bypass_env)
    headers = {"Accept": "application/json", "User-Agent": f"FreeAIGateway/{APP_VERSION}"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(endpoint, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
        data = json.loads(raw)
        models = []
        if is_cloudflare and isinstance(data, dict) and isinstance(data.get("result"), list):
            for item in data["result"]:
                if isinstance(item, dict) and item.get("name"):
                    models.append(str(item["name"]))
        elif isinstance(data, dict) and isinstance(data.get("data"), list):
            for item in data["data"]:
                if isinstance(item, dict) and item.get("id"):
                    mid = str(item["id"]).strip()
                    if mid.startswith("models/"):
                        mid = mid[len("models/"):]
                    models.append(mid)
        elif isinstance(data, dict) and isinstance(data.get("models"), list):
            for item in data["models"]:
                if isinstance(item, dict) and item.get("name"):
                    mid = str(item["name"]).strip()
                    if mid.startswith("models/"):
                        mid = mid[len("models/"):]
                    models.append(mid)

        # OpenRouter 优先把 :free 免费模型排在最前面
        models = sorted(set(models))
        if _host_matches_domain(clean_base, "openrouter.ai", allow_subdomains=True):
            free_first = [m for m in models if ":free" in m or m == "openrouter/free"]
            others = [m for m in models if m not in free_first]
            models = free_first + others

        exclude_cn = bool(body.get("exclude_cn_models", True))
        filtered_cn_count = 0
        if exclude_cn:
            kept = [m for m in models if not is_china_model_id(m)]
            filtered_cn_count = len(models) - len(kept)
            models = kept

        if not models and is_cloudflare:
            return {
                "ok": True,
                "models": CLOUDFLARE_COMMON_MODELS,
                "filtered_cn_count": filtered_cn_count,
                "exclude_cn_models": exclude_cn,
                "message": "已加载 Cloudflare 常用免费欧美聊天模型目录",
            }

        extra_note = f"（已默认隐藏 {filtered_cn_count} 个国内模型，防止误选）" if (exclude_cn and filtered_cn_count > 0) else ""
        return {
            "ok": True,
            "models": models,
            "filtered_cn_count": filtered_cn_count,
            "exclude_cn_models": exclude_cn,
            "message": f"成功拉取到 {len(models)} 个可用模型{extra_note}",
        }
    except urllib.error.HTTPError as e:
        try:
            err_txt = e.read(4096).decode("utf-8", errors="replace")
        except Exception:
            err_txt = str(e.reason)
        if is_cloudflare:
            return {
                "ok": True,
                "models": CLOUDFLARE_COMMON_MODELS,
                "message": f"在线目录拉取受限 (HTTP {e.code})，已为你载入 Cloudflare 常用免费聊天模型",
            }
        sec_list = state.collect_all_secrets([api_key])
        return {"ok": False, "models": [], "message": f"HTTP {e.code}: {sanitize_error_text(err_txt, 180, secrets_to_redact=sec_list)}"}
    except Exception as e:
        sec_list = state.collect_all_secrets([api_key])
        if is_cloudflare:
            return {
                "ok": True,
                "models": CLOUDFLARE_COMMON_MODELS,
                "message": f"网络拉取失败 ({sanitize_error_text(str(e), 80, secrets_to_redact=sec_list)})，已载入 Cloudflare 常用模型",
            }
        return {"ok": False, "models": [], "message": f"拉取失败: {sanitize_error_text(str(e), 180, secrets_to_redact=sec_list)}"}


def query_channel_live_quota(state: GatewayState, ch_id: str) -> dict:
    """
    实时查询指定渠道额度：
    - OpenRouter：直接请求官方 /api/v1/auth/key 获取实时余额/免费档状态/今日用量
    - 其他平台（Google AI Studio / Cloudflare / NVIDIA / Groq 等）：
      返回本地持久化的今日用量 + 最近捕获的上游 x-ratelimit 实时头 + 官方控制台直达链接
    """
    ch = state.get_channel_by_id(ch_id)
    if not ch:
        return {"ok": False, "message": "未找到该渠道"}

    base_url = ch.get("base_url", "")
    api_key = (ch.get("api_key") or "").replace("\r", "").replace("\n", "").strip()

    if _host_matches_domain(base_url, "openrouter.ai", allow_subdomains=True):
        if not api_key:
            return {"ok": False, "message": "请先填写 OpenRouter API Key"}
        with state.lock:
            default_proxy = state.config.get("default_proxy", "")
        proxy_url, bypass_env = resolve_channel_proxy(ch, default_proxy)
        opener = build_opener(proxy_url=proxy_url, bypass_env_proxy=bypass_env)
        req = urllib.request.Request(
            "https://openrouter.ai/api/v1/auth/key",
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json", "User-Agent": f"FreeAIGateway/{APP_VERSION}"},
            method="GET",
        )
        try:
            with opener.open(req, timeout=15) as resp:
                raw = resp.read(65536).decode("utf-8", errors="replace")
            obj = json.loads(raw)
            d = obj.get("data") if isinstance(obj, dict) else {}
            if not isinstance(d, dict):
                d = {}
            is_free = bool(d.get("is_free_tier", True))
            usage = d.get("usage", 0)
            limit = d.get("limit")
            remaining = d.get("limit_remaining")
            summary = f"{'免费档(50次/天)' if is_free else '已解锁付费/1000次免费档'} | 累计消费 ${usage}"
            if remaining is not None:
                summary += f" | 剩余额度 ${remaining}"
            elif limit is not None:
                summary += f" | 上限 ${limit}"
            info = {
                "summary": summary,
                "is_free_tier": is_free,
                "usage": usage,
                "limit": limit,
                "limit_remaining": remaining,
                "updated_at": datetime.datetime.now().strftime("%H:%M:%S"),
            }
            state.update_remote_quota(ch_id, info)
            state.add_log("info", "实时额度查询", channel_name=ch["name"], detail=summary)
            return {"ok": True, "message": f"OpenRouter 实时状态: {summary}", "remote_quota": info}
        except urllib.error.HTTPError as e:
            return {"ok": False, "message": f"OpenRouter 查询失败 HTTP {e.code}"}
        except Exception as e:
            sec_list = state.collect_all_secrets([api_key])
            return {"ok": False, "message": f"查询失败: {sanitize_error_text(str(e), 140, secrets_to_redact=sec_list)}"}

    # Google AI Studio / Cloudflare / NVIDIA / Groq 等说明实时监测情况
    with state.lock:
        today_e = state._get_today_entry(ch_id)
        st = state._ensure_stat(ch_id)
        rl = dict(st.get("live_ratelimit") or {})
        used_req = state._daily_dispatch_count(ch_id)
        daily_lim = int(ch.get("daily_limit") or 0)
        tot_tok = int(today_e.get("prompt_tokens", 0)) + int(today_e.get("completion_tokens", 0))

    parts = [f"本机今日已统计 {used_req}" + (f" / {daily_lim} 次" if daily_lim > 0 else " 次")]
    if tot_tok > 0:
        parts.append(f"今日 Token: {tot_tok}")
    if rl.get("x-ratelimit-remaining-requests"):
        parts.append(f"上游实时剩余请求: {rl.get('x-ratelimit-remaining-requests')}/{rl.get('x-ratelimit-limit-requests', '?')}")
    if rl.get("x-ratelimit-remaining-tokens"):
        parts.append(f"上游实时剩余 Token: {rl.get('x-ratelimit-remaining-tokens')}/{rl.get('x-ratelimit-limit-tokens', '?')}")
    if _host_matches_domain(base_url, "generativelanguage.googleapis.com"):
        parts.append("（Google 未开放查额度 API，已通过本机精准计数追踪；官方实时表请点顶部 Google 传送门查看）")
    return {"ok": True, "message": " | ".join(parts)}


def test_single_channel(state: GatewayState, ch_id: str) -> dict:
    """管理后台一键测试指定渠道连通性（同时捕获上游实时 x-ratelimit 响应头）"""
    ch = state.get_channel_by_id(ch_id)
    if not ch:
        return {"ok": False, "status": 404, "latency_ms": 0, "message": "未找到该渠道"}

    with state.lock:
        timeout = min(30, int(state.config.get("request_timeout", 30)))
        default_proxy = state.config.get("default_proxy", "")

    proxy_url, _ = resolve_channel_proxy(ch, default_proxy)
    ok_u, clean_or_err = validate_upstream_url(
        ch.get("base_url", ""),
        allow_loopback_http=True,
        resolve_dns=True,
        using_proxy=bool(proxy_url),
    )
    if not ok_u:
        return {"ok": False, "status": 400, "latency_ms": 0, "message": clean_or_err}

    parsed = urllib.parse.urlparse(clean_or_err)
    if not ch.get("api_key") and not is_loopback_hostname(parsed.hostname or ""):
        return {"ok": False, "status": 400, "latency_ms": 0, "message": "请先填写 API Key 并保存后再测试"}

    payload = {
        "model": ch["model"],
        "messages": [{"role": "user", "content": "Reply with OK only."}],
        "max_tokens": 16,
        "stream": False,
    }

    slot_ok, slot_reason = state.try_reserve_dispatch_slot(ch_id)
    if not slot_ok:
        return {"ok": False, "status": 429, "message": slot_reason}
    request_secrets = state.collect_all_secrets(
        [ch.get("api_key", "")] + list((ch.get("extra_headers") or {}).values())
    )
    t0 = time.monotonic()
    status, resp_headers, resp_or_err, _ = open_upstream_request(ch, payload, timeout, default_proxy)
    latency_ms = int((time.monotonic() - t0) * 1000)

    state.update_live_ratelimit(ch_id, resp_headers)
    sec_list = request_secrets + state.collect_all_secrets()

    if status == 200 and hasattr(resp_or_err, "read"):
        try:
            raw = resp_or_err.read(65536).decode("utf-8", errors="replace")
        finally:
            resp_or_err.close()

        ctype = resp_headers.get("content-type", "").lower()
        if "text/html" in ctype or raw.lstrip().lower().startswith("<!doctype"):
            msg = "上游返回了 HTML 页面而非 JSON（请检查 Base URL 是否缺少 /openai 或 /v1）"
            state.add_log("error", "测试失败", channel_name=ch["name"], model=ch["model"], status=200, latency_ms=latency_ms, detail=msg)
            return {"ok": False, "status": 200, "latency_ms": latency_ms, "message": msg}

        try:
            parsed_json = json.loads(raw)
            choices = parsed_json.get("choices") or []
            reply = ""
            if choices and isinstance(choices[0], dict):
                msg_obj = choices[0].get("message") or {}
                reply = (msg_obj.get("content") or msg_obj.get("reasoning_content") or "").strip()
            safe_reply = redact_secrets(reply, sec_list)
            state.reset_cooldowns(ch_id)
            state.add_log("success", "测试连通成功", channel_name=ch["name"], model=ch["model"], status=200, latency_ms=latency_ms, detail=f"回复: {safe_reply[:40]}")
            return {
                "ok": True,
                "status": 200,
                "latency_ms": latency_ms,
                "message": f"连通正常！模型回复: {safe_reply[:60] or '(空内容但接口正常)'}",
            }
        except Exception:
            msg = f"上游返回非标准 JSON: {sanitize_error_text(raw, 120, secrets_to_redact=sec_list)}"
            state.add_log("error", "测试失败", channel_name=ch["name"], model=ch["model"], status=200, latency_ms=latency_ms, detail=msg)
            return {"ok": False, "status": 200, "latency_ms": latency_ms, "message": msg}

    clean_err = sanitize_error_text(str(resp_or_err), 220, secrets_to_redact=sec_list)
    state.add_log("error", "测试失败", channel_name=ch["name"], model=ch["model"], status=status, latency_ms=latency_ms, detail=clean_err)
    return {
        "ok": False,
        "status": status,
        "latency_ms": latency_ms,
        "message": f"HTTP {status or '网络异常'}: {clean_err}",
    }


class DeadlineSocketReader(io.RawIOBase):
    """A buffered reader must recheck the absolute deadline on every socket receive."""

    def __init__(self, sock, deadline, idle_timeout):
        super().__init__()
        self.sock = sock
        self.deadline = deadline
        self.idle_timeout = idle_timeout

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = self.deadline() - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("客户端请求读取超过总时间限制")
        self.sock.settimeout(min(self.idle_timeout, remaining))
        return self.sock.recv_into(buffer)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = MAX_CONCURRENT_CONNECTIONS

    def __init__(self, server_address, RequestHandlerClass, max_concurrent: int = MAX_CONCURRENT_CONNECTIONS):
        self._conn_semaphore = threading.BoundedSemaphore(max(1, int(max_concurrent)))
        super().__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()

    def process_request(self, request, client_address):
        if not self._conn_semaphore.acquire(blocking=False):
            try:
                request.setblocking(False)
                try:
                    request.recv(65536)
                except (BlockingIOError, OSError):
                    pass
                request.settimeout(0.05)
                body = json.dumps(
                    {"error": {"message": "本机网关并发连接数已达上限，请稍后重试", "type": "server_busy", "code": "too_many_connections"}},
                    ensure_ascii=False,
                ).encode("utf-8")
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                request.sendall(resp)
            except Exception:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_semaphore.release()
            raise


def make_handler_class(state: GatewayState):
    class GatewayHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = CLIENT_SOCKET_TIMEOUT

        def setup(self):
            super().setup()
            self._read_deadline = time.monotonic() + MAX_CLIENT_REQUEST_SECONDS
            self.rfile.close()
            self.rfile = io.BufferedReader(DeadlineSocketReader(
                self.connection, lambda: self._read_deadline, self.timeout))

        def log_message(self, format, *args):
            pass

        def parse_request(self):
            if not super().parse_request():
                return False
            try:
                host = self.headers.get("Host", "")
                p = urllib.parse.urlsplit("http://" + host)
                valid_host = (is_loopback_hostname(p.hostname or "") and not p.username and not p.password
                              and not p.path and not p.query and not p.fragment
                              and (p.port is None or p.port == self.server.server_port))
                origin = (self.headers.get("Origin") or "").strip()
                o = urllib.parse.urlsplit(origin) if origin else None
                valid_origin = not o or (
                    o.scheme in ("http", "https")
                    and is_loopback_hostname(o.hostname or "")
                    and not o.username
                    and not o.password
                    and not o.path
                    and not o.query
                    and not o.fragment
                )
            except ValueError:
                valid_host = valid_origin = False
            sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            req_path = urllib.parse.urlparse(self.path).path
            if sec_fetch_site == "cross-site" and (
                req_path.startswith("/api/")
                or req_path.startswith("/v1/")
                or req_path in ("/models", "/chat/completions")
            ):
                valid_origin = False
            if not valid_host or not valid_origin:
                self.close_connection = True
                self._send_json(403, {"error": "禁止非本机 Host 或来源访问网关"})
                return False
            return True

        def handle_one_request(self):
            self._read_deadline = time.monotonic() + MAX_CLIENT_REQUEST_SECONDS
            try:
                super().handle_one_request()
            except (socket.timeout, TimeoutError, ConnectionError):
                self.close_connection = True

        def _send_json(self, code: int, obj: dict, extra_headers: dict = None):
            if code >= 400 or (isinstance(obj, dict) and obj.get("ok") is False):
                obj = redact_object(obj, state.collect_all_secrets())
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, code: int, content_type: str, data: bytes, extra_headers: dict = None):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self, max_bytes: int) -> tuple:
            try:
                cl = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.close_connection = True
                return None, "无效的 Content-Length"
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1:
                self.close_connection = True
                return None, "不支持的请求体编码或重复长度头"
            if cl < 0:
                self.close_connection = True
                return None, "无效的 Content-Length"
            if cl == 0:
                return {}, ""
            if cl > max_bytes:
                self.close_connection = True
                return None, f"请求体超过大小限制 ({max_bytes // (1024 * 1024)}MB)"
            try:
                raw = self.rfile.read(cl)
            except (socket.timeout, TimeoutError):
                self.close_connection = True
                return None, "读取客户端请求体超时"
            finally:
                self.connection.settimeout(self.timeout)
            try:
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    return None, "JSON 根节点必须为对象"
                return data, ""
            except Exception:
                return None, "无法解析 JSON 请求体"

        def _check_admin_host_and_origin(self) -> bool:
            # 校验 Host 防御 DNS Rebinding 攻击
            host_hdr = (self.headers.get("Host") or "").strip()
            if host_hdr:
                parsed_host = urllib.parse.urlparse("http://" + host_hdr).hostname or ""
                if not is_loopback_hostname(parsed_host):
                    self._send_json(403, {"error": "禁止非本机 Host 访问管理接口"})
                    return False

            # 管理接口严格限定同源同端口（防御本机其他端口 Web 应用跨站请求）
            origin = (self.headers.get("Origin") or "").strip()
            if origin:
                try:
                    p = urllib.parse.urlsplit(origin)
                    origin_port = p.port or (443 if p.scheme == "https" else (80 if p.scheme == "http" else 0))
                    same_port_ok = (
                        p.scheme == "http"
                        and is_loopback_hostname(p.hostname or "")
                        and origin_port == self.server.server_port
                        and not p.username
                        and not p.password
                        and not p.path
                        and not p.query
                        and not p.fragment
                    )
                except ValueError:
                    same_port_ok = False
                if not same_port_ok:
                    self._send_json(403, {"error": "禁止非同源或跨端口来源访问管理接口"})
                    return False
            return True

        def _check_admin_auth(self) -> bool:
            if not self._check_admin_host_and_origin():
                return False

            token = (self.headers.get("X-Admin-Token") or "").strip()
            with state.lock:
                expected = state.config.get("admin_token", "")
            if not token or not expected or not hmac.compare_digest(token, expected):
                self._send_json(401, {"error": "管理口令无效，请重新输入终端显示的 Admin Token"})
                return False
            return True

        def _check_gateway_api_auth(self) -> bool:
            with state.lock:
                require_key = bool(state.config.get("require_api_key", True))
                expected = state.config.get("gateway_api_key", "")
            if not require_key:
                return True

            auth_hdr = (self.headers.get("Authorization") or "").strip()
            token = ""
            if auth_hdr.lower().startswith("bearer "):
                token = auth_hdr[7:].strip()
            elif self.headers.get("x-api-key"):
                token = self.headers.get("x-api-key", "").strip()

            if not token or not expected or not hmac.compare_digest(token, expected):
                self._send_json(
                    401,
                    {
                        "error": {
                            "message": "Invalid Gateway API Key. 请在客户端填入本机网关提供的 Gateway API Key。",
                            "type": "authentication_error",
                            "code": "invalid_api_key",
                        }
                    },
                )
                return False
            return True

        def _localhost_cors_headers(self) -> dict:
            origin = (self.headers.get("Origin") or "").strip()
            if origin:
                try:
                    p = urllib.parse.urlsplit(origin)
                    if (
                        p.scheme in ("http", "https")
                        and is_loopback_hostname(p.hostname or "")
                        and not p.username
                        and not p.password
                        and not p.path
                        and not p.query
                        and not p.fragment
                    ):
                        return {
                            "Access-Control-Allow-Origin": origin,
                            "Access-Control-Allow-Headers": "Authorization, Content-Type, x-api-key",
                            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                            "Vary": "Origin",
                        }
                except ValueError:
                    pass
            return {}

        def do_OPTIONS(self):
            path = urllib.parse.urlparse(self.path).path
            if path.startswith("/api/admin/"):
                # 管理接口严禁向其他本机端口开放跨源预检
                if not self._check_admin_host_and_origin():
                    return
                cors = {"Vary": "Origin"}
            else:
                cors = self._localhost_cors_headers()
            self.send_response(204)
            self.send_header("Content-Length", "0")
            for k, v in cors.items():
                self.send_header(k, v)
            self.end_headers()

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path

            if path == "/favicon.png":
                self._send_bytes(
                    200,
                    "image/png",
                    FAVICON_PNG,
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path == "/favicon.ico":
                self._send_bytes(
                    200,
                    "image/x-icon",
                    FAVICON_ICO,
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path == "/favicon.svg":
                self._send_bytes(
                    200,
                    "image/svg+xml",
                    FAVICON_SVG,
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path in ("/", "/index.html", "/admin"):
                if not os.path.exists(ADMIN_HTML_PATH):
                    self._send_json(404, {"error": "缺少 admin_ui.html 文件"})
                    return
                with open(ADMIN_HTML_PATH, "rb") as f:
                    html_bytes = f.read()
                csp_nonce = secrets.token_urlsafe(16)
                if b"<script>" in html_bytes:
                    html_bytes = html_bytes.replace(
                        b"<script>",
                        f'<script nonce="{csp_nonce}">'.encode("ascii"),
                        1,
                    )
                    script_csp = f"'nonce-{csp_nonce}'"
                else:
                    script_csp = "'self'"
                self._send_bytes(
                    200,
                    "text/html; charset=utf-8",
                    html_bytes,
                    extra_headers={
                        "Content-Security-Policy": (
                            f"default-src 'self'; script-src {script_csp}; "
                            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                            "connect-src 'self'; base-uri 'none'; form-action 'none'; "
                            "object-src 'none'; frame-ancestors 'none';"
                        ),
                        "Cache-Control": "no-store",
                    },
                )
                return

            if path == "/health":
                self._send_json(200, {"status": "ok", "version": APP_VERSION})
                return

            if path == "/api/admin/state":
                if not self._check_admin_auth():
                    return
                self._send_json(200, state.get_public_config_snapshot())
                return

            if path in ("/v1/models", "/models"):
                if not self._check_gateway_api_auth():
                    return
                now_ts = int(time.time())
                models_list = [
                    {"id": "auto", "object": "model", "created": now_ts, "owned_by": "free-ai-gateway"}
                ]
                seen = {"auto"}
                with state.lock:
                    for ch in state.config.get("channels", []):
                        if not ch.get("enabled", True):
                            continue
                        m_id = ch.get("model", "")
                        if m_id and m_id not in seen:
                            seen.add(m_id)
                            models_list.append({"id": m_id, "object": "model", "created": now_ts, "owned_by": ch.get("provider", "custom")})
                        pin_id = f"ch:{ch.get('name', '')}"
                        if ch.get("name") and pin_id not in seen:
                            seen.add(pin_id)
                            models_list.append({"id": pin_id, "object": "model", "created": now_ts, "owned_by": "channel-direct"})
                self._send_json(200, {"object": "list", "data": models_list}, extra_headers=self._localhost_cors_headers())
                return

            self._send_json(404, {"error": {"message": f"Unknown endpoint: {path}", "type": "invalid_request_error"}})

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path

            if path == "/api/admin/bootstrap":
                if not self._check_admin_host_and_origin():
                    return
                body, err = self._read_json_body(4096)
                if err:
                    self._send_json(400, {"error": err})
                    return
                exchanged = state.exchange_admin_bootstrap_code(body.get("code", ""))
                if not exchanged:
                    self._send_json(401, {"error": "一次性登录引导码无效或已过期，请手动输入 Admin Token"})
                    return
                self._send_json(200, {"ok": True, "admin_token": exchanged})
                return

            if path.startswith("/api/admin/"):
                if not self._check_admin_auth():
                    return
                body, err = self._read_json_body(MAX_ADMIN_BODY_BYTES)
                if err:
                    self._send_json(400, {"error": err})
                    return

                if path == "/api/admin/settings":
                    ok, msg = state.update_settings(body)
                    self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
                    return

                if path == "/api/admin/channels":
                    ok, res = state.upsert_channel(body)
                    self._send_json(200 if ok else 400, {"ok": ok, "id": res if ok else "", "message": "已保存" if ok else res})
                    return

                if path == "/api/admin/channels/import-google":
                    ok, msg = state.batch_import_google_bundle(
                        body.get("api_key", ""),
                        account_tag=body.get("account_tag", ""),
                        reuse_key_from_channel_id=body.get("reuse_key_from_channel_id", ""),
                    )
                    self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
                    return

                if path == "/api/admin/channels/import-nvidia":
                    ok, msg = state.batch_import_nvidia_bundle(
                        body.get("api_key", ""),
                        account_tag=body.get("account_tag", ""),
                        reuse_key_from_channel_id=body.get("reuse_key_from_channel_id", ""),
                    )
                    self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
                    return

                if path == "/api/admin/channels/toggle":
                    ok, msg = state.toggle_channel(str(body.get("id", "")), bool(body.get("enabled", True)))
                    self._send_json(200 if ok else 404, {"ok": ok, "message": msg})
                    return

                if path == "/api/admin/channels/delete":
                    ok, msg = state.delete_channel(str(body.get("id", "")))
                    self._send_json(200 if ok else 404, {"ok": ok, "message": msg})
                    return

                if path == "/api/admin/channels/test":
                    res = test_single_channel(state, str(body.get("id", "")))
                    self._send_json(200, res)
                    return

                if path == "/api/admin/channels/fetch-models":
                    res = fetch_upstream_models(state, body)
                    self._send_json(200 if res.get("ok") else 400, res)
                    return

                if path == "/api/admin/channels/quota":
                    res = query_channel_live_quota(state, str(body.get("id", "")))
                    self._send_json(200 if res.get("ok") else 400, res)
                    return

                if path == "/api/admin/config/export":
                    bundle = state.export_config_bundle(
                        include_keys=bool(body.get("include_keys", False)),
                        include_gateway_key=bool(body.get("include_gateway_key", False)),
                    )
                    self._send_json(200, {"ok": True, "bundle": bundle})
                    return

                if path == "/api/admin/config/import":
                    ok, msg = state.import_config_bundle(
                        body.get("bundle"),
                        mode=str(body.get("mode", "merge")),
                        import_settings=bool(body.get("import_settings", True)),
                        import_gateway_key=bool(body.get("import_gateway_key", False)),
                    )
                    self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
                    return

                if path == "/api/admin/reset-cooldowns":
                    state.reset_cooldowns(str(body.get("id", "")))
                    self._send_json(200, {"ok": True, "message": "已重置冷却状态"})
                    return

                if path == "/api/admin/reset-usage":
                    state.reset_daily_usage(str(body.get("id", "")))
                    self._send_json(200, {"ok": True, "message": "已清零今日计数"})
                    return

                self._send_json(404, {"error": "未知管理接口"})
                return

            if path in ("/v1/chat/completions", "/chat/completions"):
                if not self._check_gateway_api_auth():
                    return
                self._handle_chat_completions()
                return

            self._send_json(404, {"error": {"message": f"Unknown endpoint: {path}", "type": "invalid_request_error"}})

        def _handle_chat_completions(self):
            payload, err = self._read_json_body(MAX_CHAT_BODY_BYTES)
            if err:
                self._send_json(400, {"error": {"message": err, "type": "invalid_request_error"}})
                return

            with state.lock:
                state.total_requests += 1
                timeout = int(state.config.get("request_timeout", 90))
                max_history = int(state.config.get("max_history_messages", 0))
                max_temperature = float(state.config.get("max_temperature", 0.5))
                enable_context_guard = bool(state.config.get("enable_context_guard", True))
                strip_reasoning_effort = bool(state.config.get("strip_reasoning_effort", True))
                default_proxy = state.config.get("default_proxy", "")
                max_retries = int(state.config.get("max_retries_per_request", 8))

            requested_model = str(payload.get("model", "auto"))
            is_stream = bool(payload.get("stream", False))
            candidates, pick_meta = state.pick_candidate_channels(requested_model)

            if not candidates:
                with state.lock:
                    state.total_failed += 1
                err_code = int(pick_meta.get("http_status", 503))
                self._send_json(
                    err_code,
                    {
                        "error": {
                            "message": pick_meta.get("reason", "当前没有可用的免费渠道"),
                            "type": "rate_limit_error" if err_code == 429 else "service_unavailable",
                            "code": pick_meta.get("code", "no_channels_available"),
                        }
                    },
                    extra_headers=self._localhost_cors_headers(),
                )
                return

            is_pinned = bool(pick_meta.get("pinned", False))
            attempts = candidates[:1] if is_pinned else candidates[: max(1, min(max_retries, len(candidates)))]
            last_status = 502
            last_error_summary = "所有候选渠道均调用失败"
            dispatched_any = False
            all_request_secrets = []

            for ch in attempts:
                ch_id = ch["id"]
                ch_name = ch["name"]
                ch_model = ch["model"]

                # 发往上游前原子校验冷却/RPD/RPM 并占用 RPM 槽位
                slot_ok, slot_reason = state.try_reserve_dispatch_slot(ch_id)
                if not slot_ok:
                    last_status = 429
                    last_error_summary = f"[{ch_name}] {slot_reason}"
                    continue

                dispatched_any = True
                fwd_payload, trimmed_count = clean_openai_payload(
                    payload,
                    ch_model,
                    max_history,
                    max_temperature=max_temperature,
                    enable_context_guard=enable_context_guard,
                    strip_reasoning_effort=strip_reasoning_effort,
                )
                # Retain this request's credentials even if the channel is edited while waiting upstream.
                request_secrets = state.collect_all_secrets(
                    [ch.get("api_key", "")] + list((ch.get("extra_headers") or {}).values()))
                all_request_secrets.extend(request_secrets)
                t0 = time.monotonic()
                status, resp_headers, resp_or_err, retry_after = open_upstream_request(ch, fwd_payload, timeout, default_proxy)

                if status in (400, 422) and "reasoning_effort" in fwd_payload and isinstance(resp_or_err, str) and (
                    "reasoning_effort" in resp_or_err.lower()
                    or "unprocessable entity" in resp_or_err.lower()
                    or "extra_forbidden" in resp_or_err.lower()
                ):
                    retry_ok, retry_reason = state.try_reserve_dispatch_slot(ch_id)
                    if not retry_ok:
                        last_status, last_error_summary = 429, retry_reason
                        continue
                    cleaned_retry = dict(fwd_payload)
                    cleaned_retry.pop("reasoning_effort", None)
                    fwd_payload = cleaned_retry
                    status, resp_headers, resp_or_err, retry_after = open_upstream_request(ch, fwd_payload, timeout, default_proxy)

                if status == 400 and isinstance(resp_or_err, str) and (
                    "developer instruction is not enabled" in resp_or_err.lower()
                    or "system role" in resp_or_err.lower()
                ):
                    retry_ok, retry_reason = state.try_reserve_dispatch_slot(ch_id)
                    if not retry_ok:
                        last_status, last_error_summary = 429, retry_reason
                        continue
                    folded = dict(fwd_payload)
                    folded["messages"] = fold_system_into_user_messages(fwd_payload.get("messages", []))
                    status, resp_headers, resp_or_err, retry_after = open_upstream_request(ch, folded, timeout, default_proxy)

                latency_ms = int((time.monotonic() - t0) * 1000)
                sec_list = request_secrets + state.collect_all_secrets()

                if status == 200 and hasattr(resp_or_err, "read"):
                    ctype = resp_headers.get("content-type", "").lower()
                    if is_stream:
                        try:
                            if "text/html" in ctype:
                                resp_or_err.close()
                                state.record_failure(ch_id, ch_name, ch_model, 502, "上游返回 HTML 而非流式事件", latency_ms, resp_headers=resp_headers)
                                last_status, last_error_summary = 502, "上游返回 HTML 页面"
                                continue

                            first_chunk = resp_or_err.read(4096)
                            if not first_chunk or first_chunk.lstrip().lower().startswith(b"<!doctype"):
                                resp_or_err.close()
                                state.record_failure(ch_id, ch_name, ch_model, 502, "上游返回空流或 HTML 错误页", latency_ms, resp_headers=resp_headers)
                                last_status, last_error_summary = 502, "上游返回空流"
                                continue

                            self.close_connection = True
                            self.send_response(200)
                            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                            self.send_header("Cache-Control", "no-cache")
                            self.send_header("Connection", "close")
                            self.send_header("X-Accel-Buffering", "no")
                            self.send_header("X-Gateway-Channel", urllib.parse.quote(ch_name))
                            self.send_header("X-Gateway-Model", urllib.parse.quote(ch_model, safe="/:@.-_"))
                            for k, v in self._localhost_cors_headers().items():
                                self.send_header(k, v)
                            self.end_headers()

                            self.wfile.write(first_chunk)
                            self.wfile.flush()
                            while True:
                                chunk = resp_or_err.read(4096)
                                if not chunk:
                                    break
                                self.wfile.write(chunk)
                                self.wfile.flush()

                            resp_or_err.close()
                            with state.lock:
                                state.total_success += 1
                            state.record_success(ch_id, ch_name, ch_model, latency_ms, usage=None, trimmed_count=trimmed_count, resp_headers=resp_headers)
                            return
                        except (BrokenPipeError, ConnectionResetError, socket.timeout, TimeoutError):
                            try:
                                resp_or_err.close()
                            except Exception:
                                pass
                            return
                        except Exception as stream_err:
                            try:
                                resp_or_err.close()
                            except Exception:
                                pass
                            safe_stream_err = sanitize_error_text(str(stream_err), 160, secrets_to_redact=sec_list)
                            state.record_failure(ch_id, ch_name, ch_model, 502, f"流式读取中断: {safe_stream_err}", latency_ms, resp_headers=resp_headers)
                            self.close_connection = True
                            return

                    try:
                        raw_bytes = resp_or_err.read(MAX_CHAT_BODY_BYTES)
                    finally:
                        resp_or_err.close()

                    if "text/html" in ctype or raw_bytes.lstrip().lower().startswith(b"<!doctype"):
                        state.record_failure(ch_id, ch_name, ch_model, 502, "上游返回 HTML 页面而非 JSON", latency_ms, resp_headers=resp_headers)
                        last_status, last_error_summary = 502, "上游返回 HTML 页面"
                        continue

                    try:
                        parsed_resp = json.loads(raw_bytes.decode("utf-8"))
                    except Exception:
                        state.record_failure(ch_id, ch_name, ch_model, 502, "上游返回非有效 JSON", latency_ms, resp_headers=resp_headers)
                        last_status, last_error_summary = 502, "上游返回非有效 JSON"
                        continue

                    if not isinstance(parsed_resp, dict) or not parsed_resp.get("choices"):
                        err_detail = sanitize_error_text(json.dumps(parsed_resp, ensure_ascii=False), 160, secrets_to_redact=sec_list)
                        state.record_failure(ch_id, ch_name, ch_model, 502, f"上游返回缺少 choices: {err_detail}", latency_ms, resp_headers=resp_headers)
                        last_status, last_error_summary = 502, err_detail
                        continue

                    with state.lock:
                        state.total_success += 1
                    state.record_success(
                        ch_id,
                        ch_name,
                        ch_model,
                        latency_ms,
                        usage=parsed_resp.get("usage"),
                        trimmed_count=trimmed_count,
                        resp_headers=resp_headers,
                    )

                    extra_hdrs = self._localhost_cors_headers()
                    extra_hdrs["X-Gateway-Channel"] = urllib.parse.quote(ch_name)
                    extra_hdrs["X-Gateway-Model"] = urllib.parse.quote(ch_model, safe="/:@.-_")
                    self._send_json(200, parsed_resp, extra_headers=extra_hdrs)
                    return

                clean_err = sanitize_error_text(str(resp_or_err), 200, secrets_to_redact=sec_list)
                state.record_failure(ch_id, ch_name, ch_model, status, clean_err, latency_ms, retry_after_sec=retry_after, resp_headers=resp_headers)
                last_status = status if status in (400, 401, 402, 403, 404, 422, 429, 500, 502, 503, 504) else 502
                last_error_summary = f"[{ch_name}] HTTP {status or 'NET'}: {clean_err}"

            with state.lock:
                state.total_failed += 1
            safe_summary = sanitize_error_text(last_error_summary, 240, secrets_to_redact=all_request_secrets + state.collect_all_secrets())
            prefix_msg = (
                "指定渠道调用失败（已按隔离策略不切换到其他平台）。详情: "
                if is_pinned
                else (f"已自动轮询尝试 {len(attempts)} 个渠道均未成功。最后错误: " if dispatched_any else "所有候选渠道均已达并发/频率上限。")
            )
            self._send_json(
                last_status,
                {
                    "error": {
                        "message": f"{prefix_msg}{safe_summary}",
                        "type": "rate_limit_error" if last_status == 429 else "upstream_exhausted",
                        "code": str(last_status),
                    }
                },
                extra_headers=self._localhost_cors_headers(),
            )

    return GatewayHTTPRequestHandler


def main():
    configure_console_output()
    open_browser = "--no-browser" not in sys.argv
    port_override = None
    for i, arg in enumerate(sys.argv):
        if arg == "--port" and i + 1 < len(sys.argv):
            try:
                cand_port = int(sys.argv[i + 1])
                if 1 <= cand_port <= 65535:
                    port_override = cand_port
            except ValueError:
                pass

    state = GatewayState(CONFIG_PATH, USAGE_PATH)
    port = port_override or _validate_port(state.config.get("port", 18080), 18080)
    handler_cls = make_handler_class(state)

    try:
        server = ThreadingHTTPServer((LOOPBACK_HOST, port), handler_cls)
    except OSError as e:
        print(f"[错误] 无法监听 {LOOPBACK_HOST}:{port}（可能端口已被占用）: {e}")
        if getattr(sys, "frozen", False):
            try:
                input("按回车键退出...")
            except EOFError:
                pass
        sys.exit(1)

    bootstrap_code = state.issue_admin_bootstrap_code() if open_browser else ""
    admin_url = (
        f"http://{LOOPBACK_HOST}:{port}/#bootstrap={bootstrap_code}"
        if bootstrap_code
        else f"http://{LOOPBACK_HOST}:{port}/"
    )
    api_base_url = f"http://{LOOPBACK_HOST}:{port}/v1"

    print("=" * 68)
    print(f"  Free AI Gateway v{APP_VERSION} 已启动（纯 Python 标准库 · 仅本机监听）")
    print("=" * 68)
    print(f"  配置保存目录 : {BASE_DIR}")
    print(f"  管理后台地址 : http://{LOOPBACK_HOST}:{port}/")
    print(f"  本机管理口令 : {state.config['admin_token']}")
    print("-" * 68)
    print(f"  聊天软件 Base URL : {api_base_url}")
    print(f"  聊天软件 API Key  : {state.config['gateway_api_key']}")
    print(f"  聊天软件推荐模型名 : auto")
    print("=" * 68)
    print("  提示：请保持本窗口运行，按 Ctrl+C 可安全停止服务。")

    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(admin_url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止 Free AI Gateway...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
