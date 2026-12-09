# -*- coding: utf-8 -*-
"""
Free AI Gateway v1.6.1 - 极简透明本地多免费 Key 轮询与故障转移网关
特点：
- 100% Python 官方标准库，零第三方依赖，源码透明可审，支持 PyInstaller 打包分发
- 仅监听本机 127.0.0.1，防公网暴露、防 SSRF、防 DNS Rebinding、防 CSRF、密钥脱敏 + Windows 原生 DPAPI 加密落盘
- 统一 OpenAI 兼容接口 (/v1/chat/completions, /v1/models)，支持流式与非流式
- 双调度模式：优先级速度优先轮询 + 可选智能均衡调度（权重 × 剩余额度 × 健康度 × 延迟惩罚）+ 超时阶梯重冷却 + 冷却到期后台自动复测恢复
- 单框粘贴 Key 自动识别平台 + 本地多行/CSV 批量导入（不走公网表格防泄密）
- 长对话与全球多语种聊天防护：完整上下文 + 中性防重聊守流程 + 关闭深度思考与剥离思考泄漏/复读死循环 + 全球防中外文混发
- 实时额度与 30 天趋势监控：今日 RPD/RPM/Token + Cohere 月度 /1000 进度 + Cloudflare 每日 Neurons 折算 + 30 天历史走势 + 本地持久化日志 (gateway_logs.jsonl)
"""

import base64
import collections
import copy
import csv
import ctypes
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


APP_VERSION = "1.6.1"
BASE_DIR, RESOURCE_DIR = get_runtime_dirs()
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
USAGE_PATH = os.path.join(BASE_DIR, "usage_stats.json")
LOG_PATH = os.path.join(BASE_DIR, "gateway_logs.jsonl")
_EXT_HTML_PATH = os.path.join(BASE_DIR, "admin_ui.html")
_RES_HTML_PATH = os.path.join(RESOURCE_DIR, "admin_ui.html")
if getattr(sys, "frozen", False):
    ADMIN_HTML_PATH = _RES_HTML_PATH if os.path.exists(_RES_HTML_PATH) else _EXT_HTML_PATH
else:
    ADMIN_HTML_PATH = _EXT_HTML_PATH if os.path.exists(_EXT_HTML_PATH) else _RES_HTML_PATH

MAX_CHAT_BODY_BYTES = 10 * 1024 * 1024  # 10 MB（适配超长提示词）
MAX_ADMIN_BODY_BYTES = 1 * 1024 * 1024  # 1 MB
MAX_LOGS = 500
MAX_PERSISTED_LOGS = 5000
MAX_LOG_FILE_READ_BYTES = 16 * 1024 * 1024  # 16 MB 读取上限，防超大日志文件耗尽内存
MAX_SSE_LINE_BYTES = 1 * 1024 * 1024        # 单行 SSE 缓冲上限 1 MB
MAX_SSE_PENDING_BYTES = 1 * 1024 * 1024     # 暂存前导 SSE 事件上限 1 MB
MAX_SSE_PENDING_EVENTS = 512                # 暂存前导 SSE 事件条数上限
MAX_SSE_PRE_CONTENT_BYTES = 4 * 1024 * 1024 # 正文出现前累计思考流上限 4 MB
MAX_AUTO_IMPORT_PROBES = 10                 # 单次勾选主动联网探活时最多外发探活条数
AUTO_IMPORT_PROBE_TIMEOUT = 6.0             # 单次主动联网探活超时（秒）
MAX_AUTO_IMPORT_SECONDS = 30.0              # 批量自动导入总墙钟预算上限（秒）
HISTORY_DAYS = 30
COHERE_MONTHLY_FREE_LIMIT = 1000
CLOUDFLARE_DAILY_NEURON_LIMIT = 10000
DPAPI_ENC_PREFIX = "enc:v1:"

# Cloudflare Workers AI 各模型官方 Neurons 折算单价（每百万 tokens 的输入/输出 Neurons）
CLOUDFLARE_NEURON_PRICES = {
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast": (26667.0, 204545.0),
    "@cf/meta/llama-4-scout-17b-16e-instruct": (24545.0, 77273.0),
    "@cf/google/gemma-4-26b-a4b-it": (10000.0, 20000.0),
    "@cf/mistralai/mistral-small-3.1-24b-instruct": (31818.0, 50000.0),
    "@cf/openai/gpt-oss-20b": (18182.0, 27273.0),
    "@cf/openai/gpt-oss-120b": (31818.0, 68182.0),
    "@cf/meta/llama-3.2-11b-vision-instruct": (4410.0, 61493.0),
    "@cf/meta/llama-3.2-3b-instruct": (4625.0, 30475.0),
}

if os.name == "nt":
    from ctypes import wintypes

    class _DPAPI_DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _CRYPTPROTECT_UI_FORBIDDEN = 0x01
    _dpapi_crypt32 = ctypes.WinDLL("crypt32")
    _dpapi_kernel32 = ctypes.WinDLL("kernel32")
    _dpapi_crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DPAPI_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DPAPI_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DPAPI_DATA_BLOB),
    ]
    _dpapi_crypt32.CryptProtectData.restype = wintypes.BOOL
    _dpapi_crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DPAPI_DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DPAPI_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DPAPI_DATA_BLOB),
    ]
    _dpapi_crypt32.CryptUnprotectData.restype = wintypes.BOOL
    _dpapi_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _dpapi_kernel32.LocalFree.restype = ctypes.c_void_p


def dpapi_available() -> bool:
    """Windows 下通过纯标准库 ctypes 调用系统原生 DPAPI（绑定当前登录用户，零第三方依赖）。"""
    return os.name == "nt"


def dpapi_encrypt_secret(plain: str) -> str:
    val = str(plain or "")
    if not val or val.startswith(DPAPI_ENC_PREFIX) or not dpapi_available():
        return val
    raw = val.encode("utf-8")
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DPAPI_DATA_BLOB(len(raw), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DPAPI_DATA_BLOB()
    try:
        ok = _dpapi_crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "FreeAIGateway",
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise OSError("Windows DPAPI CryptProtectData failed")
        try:
            cipher = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData and out_blob.cbData:
                ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            if out_blob.pbData:
                _dpapi_kernel32.LocalFree(out_blob.pbData)
        return DPAPI_ENC_PREFIX + base64.b64encode(cipher).decode("ascii")
    finally:
        ctypes.memset(ctypes.addressof(in_buf), 0, len(in_buf))


def dpapi_decrypt_secret(stored: str) -> tuple:
    """解密 enc:v1: 密文，返回 (plaintext, ok)。若输入本身为明文则直接返回 (stored, True)。解密后立即清零原生内存缓冲。"""
    val = str(stored or "")
    if not val.startswith(DPAPI_ENC_PREFIX):
        return val, True
    if not dpapi_available():
        return "", False
    try:
        cipher = base64.b64decode(val[len(DPAPI_ENC_PREFIX):].encode("ascii"), validate=True)
    except Exception:
        return "", False
    if not cipher:
        return "", False
    in_buf = ctypes.create_string_buffer(cipher, len(cipher))
    in_blob = _DPAPI_DATA_BLOB(len(cipher), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DPAPI_DATA_BLOB()
    try:
        ok = _dpapi_crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            return "", False
        try:
            plain = ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
        finally:
            if out_blob.pbData and out_blob.cbData:
                ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            if out_blob.pbData:
                _dpapi_kernel32.LocalFree(out_blob.pbData)
        return plain, True
    finally:
        ctypes.memset(ctypes.addressof(in_buf), 0, len(in_buf))


def _proxy_has_credentials(proxy_url: str) -> bool:
    s = str(proxy_url or "").strip()
    if not s or s.startswith(DPAPI_ENC_PREFIX):
        return False
    try:
        p = urllib.parse.urlparse(s)
        return bool(p.username or p.password or "@" in (p.netloc or ""))
    except ValueError:
        return "@" in s


def _read_tail_text_bounded(file_path: str, max_bytes: int = MAX_LOG_FILE_READ_BYTES) -> str:
    """按字节上限读取文本文件尾部内容（避免异常超大日志文件耗尽进程内存）。"""
    with open(file_path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size > max_bytes:
            f.seek(size - max_bytes)
            f.readline()  # 丢弃可能被截断的首行残片
        else:
            f.seek(0)
        return f.read(max_bytes).decode("utf-8", errors="replace")


def estimate_cloudflare_neurons(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """按 Cloudflare 官方单价估算本次请求消耗的 Neurons（未知模型按主流中等单价保守估算）。"""
    p_tok = max(0, int(prompt_tokens or 0))
    c_tok = max(0, int(completion_tokens or 0))
    if p_tok == 0 and c_tok == 0:
        return 0.0
    in_rate, out_rate = CLOUDFLARE_NEURON_PRICES.get(str(model or "").strip().lower(), (24545.0, 77273.0))
    return round((p_tok * in_rate + c_tok * out_rate) / 1_000_000.0, 2)


def month_date_str() -> str:
    return datetime.datetime.now().strftime("%Y-%m")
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
        "summary": "免绑卡、25万 TPM 超长上下文、实测最稳最快。同一个 Key 可建 7 条渠道：P1 放 4 Hydrogen / 3.8 / 3.6 / 3 Flash 正代与 3.5/3.1 Flash Lite（各 500 次/天，合计 P1 共 1,080 次/天），P3 放 2.5 Flash Lite 兜底。",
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
        "summary": "免绑卡原型测试免费（无总余额扣点、按模型独立限流约 40 RPM）。已剔除 90 秒超时的 Mistral 1T 与慢速 Inkling，仅精选实测 2.9~3.9 秒秒回的 3 款 Nemotron 欧美 1M 上下文高速模型（P2 接力谷歌，自动关闭深度思考）。",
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
        "provider": "nvidia_nim_nemotron_ultra",
        "portal_id": "nvidia_nim",
        "label": "NVIDIA NIM - Nemotron 3 Ultra 550B (P2 实测 2.9s / 100%稳定 · 1M 上下文)",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "model": "nvidia/nemotron-3-ultra-550b-a55b",
        "priority": 2,
        "daily_limit": 0,
        "rpm_limit": 40,
        "use_proxy": True,
    },
    {
        "provider": "nvidia_nim_nemotron_super",
        "portal_id": "nvidia_nim",
        "label": "NVIDIA NIM - Nemotron 3.5 Super 120B (P2 实测 3.9s / 98.5%稳定 · 1M 上下文)",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "model": "nvidia/nemotron-3.5-super-vl-120b-a12b",
        "priority": 2,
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
        "label": "Cohere (加拿大) - Command A+ (P2 旗舰 MoE · 月限1000共享)",
        "base_url": "https://api.cohere.ai/compatibility/v1",
        "model": "command-a-plus-05-2026",
        "priority": 2,
        "daily_limit": 30,
        "rpm_limit": 20,
        "use_proxy": True,
    },
    {
        "provider": "cohere_command_a",
        "portal_id": "cohere",
        "label": "Cohere (加拿大) - Command A (P2 256K 强遵循 · 月限1000共享)",
        "base_url": "https://api.cohere.ai/compatibility/v1",
        "model": "command-a-03-2025",
        "priority": 2,
        "daily_limit": 30,
        "rpm_limit": 20,
        "use_proxy": True,
    },
    {
        "provider": "cohere_command_a_reasoning",
        "portal_id": "cohere",
        "label": "Cohere (加拿大) - Command A Reasoning (P2 256K 推理 · 月限1000共享)",
        "base_url": "https://api.cohere.ai/compatibility/v1",
        "model": "command-a-reasoning-08-2025",
        "priority": 2,
        "daily_limit": 30,
        "rpm_limit": 20,
        "use_proxy": True,
    },
    {
        "provider": "google_35_flash_lite",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 3.5 Flash Lite (⭐P1 高额度稳定主力 · 500次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-3.5-flash-lite",
        "priority": 1,
        "daily_limit": 500,
        "rpm_limit": 15,
        "use_proxy": True,
    },
    {
        "provider": "google_31_flash_lite",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 3.1 Flash Lite (⭐P1 高额度稳定主力 · 500次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-3.1-flash-lite",
        "priority": 1,
        "daily_limit": 500,
        "rpm_limit": 15,
        "use_proxy": True,
    },
    {
        "provider": "google_25_flash_lite",
        "portal_id": "google_ai_studio",
        "label": "Google AI Studio - Gemini 2.5 Flash Lite (P3 备用 · 20次/天)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-2.5-flash-lite",
        "priority": 3,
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
# P1: 4 个正代主力 + 2 个 500 次 Flash Lite 高额度稳速主力（合计 P1 共 1,080 次/天，严格优先于 P2 的 NVIDIA/Cohere）
# P3: 2.5 Flash Lite 兜底（20 次/天）
GOOGLE_FREE_BUNDLE = [
    ("Google - Gemini 4 Hydrogen", "gemini-4-hydrogen", 1, 20, 5),
    ("Google - Gemini 3.8 Flash", "gemini-3.8-flash", 1, 20, 5),
    ("Google - Gemini 3.6 Flash", "gemini-3.6-flash", 1, 20, 5),
    ("Google - Gemini 3 Flash", "gemini-3-flash-preview", 1, 20, 5),
    ("Google - Gemini 3.5 Flash Lite", "gemini-3.5-flash-lite", 1, 500, 15),
    ("Google - Gemini 3.1 Flash Lite", "gemini-3.1-flash-lite", 1, 500, 15),
    ("Google - Gemini 2.5 Flash Lite", "gemini-2.5-flash-lite", 3, 20, 10),
]

# NVIDIA NIM 精选 3 款实测高速稳定欧美 1M 上下文模型一键导入清单（均设 P2 接力谷歌，每模型独立 ~40 RPM）
# 已彻底剔除实测 90s 超时的 mistral-large-4-1t-a52b、50s 高失败的 inkling-2-small 与纯推理模型 (-reasoning)
NVIDIA_FREE_BUNDLE = [
    ("NVIDIA - Nemotron 3 Ultra 550B", "nvidia/nemotron-3-ultra-550b-a55b", 2, 0, 40),
    ("NVIDIA - Nemotron 3.5 Super 120B", "nvidia/nemotron-3.5-super-vl-120b-a12b", 2, 0, 40),
    ("NVIDIA - Nemotron 3.5 Lightning 30B", "nvidia/nemotron-3.5-lightning-30b-a3b", 2, 0, 40),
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
    "Mandatory pre-reply checklist (highest priority):\n"
    "1. Read the full conversation history carefully; never repeat questions or re-cover topics already discussed or confirmed.\n"
    "2. Strictly follow the workflow step by step; execute only the current stage without skipping, simplifying, or merging steps.\n"
    "3. Advance naturally to the next step based on existing conversation progress."
)
LANGUAGE_GUARD_MARKER = "[FreeAIGateway-LanguageGuard]"
LANGUAGE_GUARD_TEXT = (
    "\n\n[FreeAIGateway-LanguageGuard]\n"
    "Language & direct-reply rule (highest priority): Reply ONLY in the single language used by the user "
    "(or the single target language required by the workflow). NEVER mix languages, NEVER append translations, "
    "bilingual subtitles, parenthetical explanations, workflow notes, or internal reasoning. "
    "Output ONLY the final message meant for the recipient."
)


def _append_system_guard(messages: list, marker: str, guard_text: str) -> list:
    """在不修改原始入参的前提下，向系统指令尾部安全且幂等地追加防重聊或单语约束锚点。"""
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
                if isinstance(c, str) and marker in c:
                    return messages
                if isinstance(c, list) and any(
                    isinstance(p, dict) and marker in str(p.get("text", "")) for p in c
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
            last_sys["content"] = c + guard_text
        elif isinstance(c, list):
            last_sys["content"] = list(c) + [{"type": "text", "text": guard_text}]
        else:
            last_sys["content"] = guard_text.strip()
        return out

    out.insert(0, {"role": "system", "content": guard_text.strip()})
    return out


def apply_context_guard(messages: list) -> list:
    """在不修改原始入参的前提下，为系统指令或长对话末尾追加中性防重聊与严守流程锚点。"""
    return _append_system_guard(messages, CONTEXT_GUARD_MARKER, CONTEXT_GUARD_TEXT)


def apply_language_guard(messages: list) -> list:
    """在不修改原始入参的前提下，追加全球多语种纯净单语回复约束（严禁中外文混发与附带翻译/思考独白）。"""
    return _append_system_guard(messages, LANGUAGE_GUARD_MARKER, LANGUAGE_GUARD_TEXT)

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


_THINK_PAIR_RE = re.compile(r"<(think|thinking|thought)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_THINK_CLOSE_RE = re.compile(r"</(think|thinking|thought)>", re.IGNORECASE)
_THINK_OPEN_RE = re.compile(r"<(think|thinking|thought)\b[^>]*>", re.IGNORECASE)
_THINK_PARTIAL_TAG_RE = re.compile(r"<(?:/?(?:t(?:h(?:i(?:n(?:k(?:i(?:n(?:g)?)?)?)?)?|o(?:u(?:g(?:h(?:t)?)?)?)?)?)?)?)?$", re.IGNORECASE)

_COT_OPENING_RE = re.compile(
    r"^\s*(?:"
    r"the\s+user\s+(?:says|said|wrote|replied|is\s+asking|wants|just\s+said)|"
    r"user\s+(?:says|said|wrote)|"
    r"let'?s\s+(?:check|analyze|craft|review|think|see|follow|draft|respond)|"
    r"we\s+need\s+to\s+(?:follow|respond|check|ask|confirm|reply|keep)|"
    r"according\s+to\s+the\s+(?:flow|prompt|instructions|rules|script)|"
    r"okay,\s*(?:the\s+user|so\s+the\s+user|let'?s)"
    r")\b",
    re.IGNORECASE,
)
_COT_MARKER_PATTERNS = (
    re.compile(r"\bthe\s+user\s+(?:says|said|just\s+said|is\s+likely|wants|replied)\b", re.IGNORECASE),
    re.compile(r"\bwe\s+need\s+to\s+(?:follow|check|respond|ask|keep|craft|include|confirm|reply)\b", re.IGNORECASE),
    re.compile(r"\b(?:according\s+to|as\s+per)\s+the\s+(?:flow|prompt|instructions|rules|script)\b", re.IGNORECASE),
    re.compile(r"\bthe\s+flow\s+says\b", re.IGNORECASE),
    re.compile(r"\bfollow\s+the\s+(?:flow|rule|rules|steps|instructions)\b", re.IGNORECASE),
    re.compile(r"\blet'?s\s+(?:craft|draft|write)\s+a\s+(?:response|reply|message)\b", re.IGNORECASE),
    re.compile(r"\bconversation\s+(?:context|history)\b", re.IGNORECASE),
    re.compile(r"\bsystem\s+(?:prompt|instructions)\b", re.IGNORECASE),
    re.compile(r"\bthis\s+is\s+[a-z]{3,20},?\s+likely\s+meaning\b", re.IGNORECASE),
    re.compile(r"\b(?:so\s+)?we\s+(?:should|can)\s+respond(?:\s+in\s+[a-z]+)?\s*:", re.IGNORECASE),
)

_HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3040-\u309f\u30a0-\u30ff]")
_NON_CJK_LETTER_RE = re.compile(r"[^\W\d_\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3040-\u309f\u30a0-\u30ff]", re.UNICODE)
_ASK_CHINESE_RE = re.compile(r"\b(?:chinese|mandarin|cantonese|hanzi|pinyin|zh-cn|zh-tw)\b|中文|汉语|漢語|普通话|华语", re.IGNORECASE)
_BRACKET_NOTE_RE = re.compile(r"(?:\([^\n()]{1,260}\)|（[^\n（）]{1,260}）|\[[^\n\[\]]{1,260}\]|【[^\n【】]{1,260}】)")
_CN_META_LINE_RE = re.compile(r"^\s*(?:中文|翻译|译文|解释|说明|注|备注|回复|提示|下一步|阶段|步骤|参考翻译)\s*[:：]")


def should_inject_disable_thinking(channel_base_url: str, target_model: str) -> bool:
    """判断是否为默认开启深度思考的混合推理渠道/模型（如 NVIDIA NIM Nemotron 3/3.5），需注入 enable_thinking=false。"""
    if _host_matches_domain(channel_base_url, "integrate.api.nvidia.com"):
        return True
    if (
        _host_matches_domain(channel_base_url, "generativelanguage.googleapis.com")
        or _host_matches_domain(channel_base_url, "api.cohere.ai", allow_subdomains=True)
        or _host_matches_domain(channel_base_url, "api.cohere.com", allow_subdomains=True)
        or _host_matches_domain(channel_base_url, "api.cloudflare.com")
    ):
        return False
    m = str(target_model or "").lower()
    return any(tok in m for tok in ("nemotron", "reasoning", "thinking", "inkling", "qwq", "deepseek-r1"))


def strip_thinking_from_text(text: str) -> tuple:
    """剥离回复中的 <think>...</think>、前置孤立 </think> 与截断未闭合的 <think>...，返回 (cleaned, had_thinking)。"""
    if not isinstance(text, str) or not text:
        return "", False
    out = text
    had = False
    new_out, n1 = _THINK_PAIR_RE.subn("", out)
    if n1 > 0:
        out = new_out
        had = True
    # 若聊天模板已在提示词尾部预置 <think>，正文可能以思考内容开头、以 </think> 结束
    last_close = None
    for m in _THINK_CLOSE_RE.finditer(out):
        last_close = m
    if last_close is not None:
        out = out[last_close.end():]
        had = True
    # 若思考阶段耗尽 max_tokens 导致未闭合 <think>...
    open_m = _THINK_OPEN_RE.search(out)
    if open_m is not None:
        out = out[: open_m.start()]
        had = True
    if had:
        out = out.strip()
    return out, had


def looks_like_untagged_cot_leak(text: str) -> bool:
    """识别未包裹 <think> 标签却直接吐出的英文内部思考独白（零误伤正常英文客服回复）。"""
    if not isinstance(text, str):
        return False
    s = text.strip()
    if len(s) < 100:
        return False
    hits = sum(1 for pat in _COT_MARKER_PATTERNS if pat.search(s))
    if _COT_OPENING_RE.search(s) and hits >= 1:
        return True
    return hits >= 3


def looks_like_repetition_loop(text: str, finish_reason: str = "") -> bool:
    """全语种通用的长段复读死循环检测（避免模型卡死循环发出一大段垃圾刷屏）。"""
    if not isinstance(text, str) or len(text) < 320:
        return False
    norm = re.sub(r"\s+", " ", text).strip().lower()
    if len(norm) < 300:
        return False

    is_truncated = str(finish_reason or "").lower() == "length"
    # 1. 滑动窗口检测超长相同片段高频重复（不依赖空格分词，全球所有语言通用）
    win = 48
    min_rep = 4 if is_truncated else 5
    seen = set()
    for i in range(0, len(norm) - win + 1, 16):
        seg = norm[i : i + win]
        if seg in seen:
            continue
        seen.add(seg)
        if norm.count(seg) >= min_rep:
            return True

    # 2. 按句/行分割检测长句重复
    clauses = [c.strip() for c in re.split(r"[.!?。！？\n]+", norm) if len(c.strip()) >= 24]
    if clauses:
        counts = collections.Counter(clauses)
        top_cnt = counts.most_common(1)[0][1]
        if top_cnt >= (3 if is_truncated else 4):
            return True
    return False


def _extract_message_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return "\n".join(parts)
    return ""


def conversation_allows_cjk(messages: list) -> bool:
    """
    自动判断当前对话本身是否为中文/日文对话（或客户明确要求翻译/学习中文）。
    - 中文客户（含汉字）或日文客户（含假名/汉字）：返回 True，完全正常放行；
    - 全球其他任意语言客户（英/西/法/阿/葡/印尼/斯瓦希里/俄/越/泰/印地/韩等）：返回 False，开启防中文混发保护。
    """
    if not isinstance(messages, list):
        return True
    user_texts = []
    assistant_texts = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        txt = _extract_message_text(m.get("content"))
        if role == "user":
            user_texts.append(txt)
        elif role == "assistant":
            assistant_texts.append(txt)
    if not user_texts:
        return True

    # 任意一条用户消息含汉字或日文假名 -> 本身就是中文/日文对话
    for ut in user_texts:
        if _CJK_RE.search(ut):
            return True

    # 最新用户消息明确提到中文/翻译成中文 -> 放行
    if _ASK_CHINESE_RE.search(user_texts[-1]):
        return True

    # 若用户目前只发了极短选项/数字/表情（如 "1" / "A" / "👍"），且历史助手回复原本就是中文/日文 -> 放行
    non_cjk_letters = sum(len(_NON_CJK_LETTER_RE.findall(ut)) for ut in user_texts)
    if non_cjk_letters <= 2 and any(_CJK_RE.search(at) for at in assistant_texts):
        return True

    return False


def inspect_and_strip_cjk_leak(text: str) -> dict:
    """
    检测非中文/非日文对话回复中是否混入中文（中外文混发），并尝试保守剥离可清晰分离的中文注释/翻译段。
    返回: {"has_leak": bool, "han_count": int, "clean_fallback": str}
    - 若无法干净剥离（如纯中文回复或句中严重交错混杂），clean_fallback 为空串，网关将拒绝发出并切换渠道。
    """
    if not isinstance(text, str) or not text:
        return {"has_leak": False, "han_count": 0, "clean_fallback": ""}
    han_count = len(_HAN_RE.findall(text))
    if han_count == 0:
        return {"has_leak": False, "han_count": 0, "clean_fallback": text}

    # 1. 移除括号内的中文翻译/注释（如 （中文翻译：...） / (意思是...) / 【说明：...】）
    def _strip_cn_bracket(m):
        inner = m.group(0)[1:-1].strip()
        h = len(_HAN_RE.findall(inner))
        if h == 0:
            return m.group(0)
        other = len(_NON_CJK_LETTER_RE.findall(inner))
        if _CN_META_LINE_RE.match(inner) or (h / max(1, h + other) >= 0.35):
            return ""
        return m.group(0)

    cleaned = _BRACKET_NOTE_RE.sub(_strip_cn_bracket, text)

    # 2. 移除独立的中文旁白/流程说明/中文翻译行
    kept_lines = []
    for line in cleaned.splitlines():
        s = line.strip()
        if not s:
            kept_lines.append("")
            continue
        h = len(_HAN_RE.findall(s))
        if h > 0:
            other = len(_NON_CJK_LETTER_RE.findall(s))
            if _CN_META_LINE_RE.match(s) or (h >= 2 and h / max(1, h + other) >= 0.35):
                continue
        kept_lines.append(line.rstrip())

    cleaned = "\n".join(kept_lines).strip()
    cleaned = re.sub(r"^(?:[-—=_*]{3,}\s*\n+)+", "", cleaned)
    cleaned = re.sub(r"(?:\n+\s*[-—=_*]{3,})+$", "", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned).strip()

    # 若剥离后仍残留汉字，或剩余文本过短/无有效非中文字母，则视为严重污染不可兜底
    if not cleaned or _HAN_RE.search(cleaned) or len(cleaned) < 4 or not _NON_CJK_LETTER_RE.search(cleaned):
        return {"has_leak": True, "han_count": han_count, "clean_fallback": ""}
    return {"has_leak": True, "han_count": han_count, "clean_fallback": cleaned}


def sanitize_nonstream_chat_response(
    parsed_resp: dict,
    messages: list,
    disable_thinking: bool = True,
    prevent_bilingual_leak: bool = True,
) -> dict:
    """
    对非流式 OpenAI 响应执行安全清洗与质量闸门：
    1. 移除 reasoning_content / reasoning 字段及 <think>...</think>；
    2. 拦截思考耗尽导致的空正文、未带标签的英文思考独白、长段复读死循环；
    3. 针对全球非中文/非日文对话，拦截中外文混发或纯中文错发，优先触发自动切渠道重试。
    """
    resp = copy.deepcopy(parsed_resp)
    choices = resp.get("choices")
    if not isinstance(choices, list) or not choices:
        return {"action": "ok", "resp": resp, "stripped_thinking": False}

    had_thinking = False
    primary_had_reasoning = False
    for idx, ch_item in enumerate(choices):
        if not isinstance(ch_item, dict):
            continue
        msg = ch_item.get("message")
        if not isinstance(msg, dict):
            continue
        if disable_thinking:
            for rf in ("reasoning_content", "reasoning"):
                if rf in msg:
                    if idx == 0 and str(msg.get(rf) or "").strip():
                        primary_had_reasoning = True
                    msg.pop(rf, None)
                    had_thinking = True
            if isinstance(msg.get("content"), str):
                cleaned_c, stripped = strip_thinking_from_text(msg["content"])
                if stripped:
                    had_thinking = True
                    msg["content"] = cleaned_c

    first = choices[0] if isinstance(choices[0], dict) else {}
    msg0 = first.get("message") if isinstance(first.get("message"), dict) else {}
    has_tools = bool(msg0.get("tool_calls") or msg0.get("function_call"))
    content0 = msg0.get("content")
    text0 = content0 if isinstance(content0, str) else ""
    finish0 = str(first.get("finish_reason") or "")

    if disable_thinking and not has_tools:
        if not text0.strip():
            if primary_had_reasoning or had_thinking or content0 is None or content0 == "":
                return {
                    "action": "failover",
                    "reason": "模型仅输出思考过程或空回复未生成正文，已拦截并切换渠道",
                    "fallback_resp": None,
                }
        if looks_like_untagged_cot_leak(text0):
            return {
                "action": "failover",
                "reason": "检测到未闭合内部思考独白泄漏，已拦截并切换渠道",
                "fallback_resp": None,
            }
        if looks_like_repetition_loop(text0, finish0):
            return {
                "action": "failover",
                "reason": "检测到回复陷入复读死循环，已拦截并切换渠道",
                "fallback_resp": None,
            }

    if prevent_bilingual_leak and not has_tools and text0.strip() and not conversation_allows_cjk(messages):
        check = inspect_and_strip_cjk_leak(text0)
        if check["has_leak"]:
            fb = None
            if check["clean_fallback"]:
                fb = copy.deepcopy(resp)
                fb["choices"][0]["message"]["content"] = check["clean_fallback"]
            return {
                "action": "bilingual_failover",
                "reason": f"检测到非中文对话混入中文（{check['han_count']}字，中外文混发），自动切换渠道重试",
                "fallback_resp": fb,
            }

    return {"action": "ok", "resp": resp, "stripped_thinking": had_thinking}


class SSEThinkingStreamFilter:
    """
    流式 SSE 深度思考实时过滤器：
    - 剔除 delta.reasoning_content / delta.reasoning
    - 跨分片剥离 <think>...</think> / <thinking>...</thinking> / <thought>...</thought>
    - 在真正非思考正文（或 tool_calls）出现前暂存前导事件，确保「全程只思考无正文」也能无缝自动切渠道！
    """

    def __init__(self):
        self._byte_buf = b""
        self._in_think = False
        self._tag_buf = ""
        self.has_real_content = False
        self.saw_thinking = False
        self._pending_lines = []
        self._pending_bytes = 0
        self._pre_content_bytes = 0

    def _append_pending(self, data: bytes):
        if len(self._pending_lines) >= MAX_SSE_PENDING_EVENTS or (self._pending_bytes + len(data)) > MAX_SSE_PENDING_BYTES:
            raise ValueError("流式前导缓冲超过安全上限，已中止并切换渠道")
        self._pending_lines.append(data)
        self._pending_bytes += len(data)

    def _filter_content_piece(self, text: str, flush: bool = False) -> str:
        if not text and not flush:
            return ""
        buf = self._tag_buf + (text or "")
        self._tag_buf = ""
        out_parts = []

        while buf:
            if self._in_think:
                m_close = _THINK_CLOSE_RE.search(buf)
                if m_close:
                    buf = buf[m_close.end():]
                    self._in_think = False
                    continue
                if not flush:
                    pm = _THINK_PARTIAL_TAG_RE.search(buf)
                    if pm and len(pm.group(0)) <= 12:
                        self._tag_buf = pm.group(0)
                buf = ""
                break
            else:
                m_open = _THINK_OPEN_RE.search(buf)
                m_close = _THINK_CLOSE_RE.search(buf)
                # 若出现孤立 </think> 且还没输出任何正文，丢弃其前内容
                if m_close and (not m_open or m_close.start() < m_open.start()):
                    self.saw_thinking = True
                    if not self.has_real_content:
                        out_parts.clear()
                        buf = buf[m_close.end():]
                        continue
                    out_parts.append(buf[: m_close.start()])
                    buf = buf[m_close.end():]
                    continue
                if m_open:
                    if m_open.start() > 0:
                        out_parts.append(buf[: m_open.start()])
                    buf = buf[m_open.end():]
                    self._in_think = True
                    self.saw_thinking = True
                    continue
                if not flush:
                    pm = _THINK_PARTIAL_TAG_RE.search(buf)
                    if pm and len(pm.group(0)) <= 12:
                        if pm.start() > 0:
                            out_parts.append(buf[: pm.start()])
                        self._tag_buf = pm.group(0)
                        buf = ""
                        break
                out_parts.append(buf)
                buf = ""
                break

        return "".join(out_parts)

    def _process_line(self, raw_line: bytes) -> list:
        line_str = raw_line.decode("utf-8", errors="replace")
        stripped = line_str.strip()
        if not stripped:
            out_b = b"\n"
            if self.has_real_content:
                return [out_b]
            return []

        if not stripped.startswith("data:"):
            # SSE comment / event / id lines
            if self.has_real_content:
                return [raw_line]
            return []

        data_part = stripped[5:].strip()
        if data_part == "[DONE]":
            out_done = []
            tail = self._filter_content_piece("", flush=True)
            if tail and not self._in_think:
                tail_obj = {"choices": [{"index": 0, "delta": {"content": tail}, "finish_reason": None}]}
                enc_tail = ("data: " + json.dumps(tail_obj, ensure_ascii=False) + "\n\n").encode("utf-8")
                if not self.has_real_content:
                    self.has_real_content = True
                    out_done.extend(self._pending_lines)
                    self._pending_lines.clear()
                    self._pending_bytes = 0
                out_done.append(enc_tail)
            if self.has_real_content:
                out_done.append(b"data: [DONE]\n\n")
            return out_done

        try:
            obj = json.loads(data_part)
        except Exception:
            if self.has_real_content:
                return [raw_line]
            self._append_pending(raw_line)
            return []

        if not isinstance(obj, dict) or not isinstance(obj.get("choices"), list):
            encoded = ("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n").encode("utf-8")
            if self.has_real_content:
                return [encoded]
            self._append_pending(encoded)
            return []

        drop_event = True
        became_real = False
        for ch_item in obj["choices"]:
            if not isinstance(ch_item, dict):
                continue
            delta = ch_item.get("delta")
            if isinstance(delta, dict):
                for rf in ("reasoning_content", "reasoning"):
                    if rf in delta:
                        if str(delta.get(rf) or "").strip():
                            self.saw_thinking = True
                        delta.pop(rf, None)
                if isinstance(delta.get("content"), str):
                    cleaned = self._filter_content_piece(delta["content"], flush=False)
                    if cleaned:
                        delta["content"] = cleaned
                        became_real = True
                        drop_event = False
                    else:
                        delta.pop("content", None)
                if delta.get("tool_calls") or delta.get("function_call"):
                    became_real = True
                    drop_event = False
                if delta.get("role") and not self.has_real_content and not became_real:
                    drop_event = False
            msg = ch_item.get("message")
            if isinstance(msg, dict):
                for rf in ("reasoning_content", "reasoning"):
                    if rf in msg:
                        self.saw_thinking = True
                        msg.pop(rf, None)
                if isinstance(msg.get("content"), str):
                    cleaned_m, had_m = strip_thinking_from_text(msg["content"])
                    if had_m:
                        self.saw_thinking = True
                    msg["content"] = cleaned_m
                    if cleaned_m.strip():
                        became_real = True
                        drop_event = False
            if ch_item.get("finish_reason") is not None:
                drop_event = False

        if drop_event and not obj.get("usage"):
            return []

        encoded = ("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n").encode("utf-8")
        if became_real and not self.has_real_content:
            self.has_real_content = True
            flushed = list(self._pending_lines)
            self._pending_lines.clear()
            self._pending_bytes = 0
            flushed.append(encoded)
            return flushed
        if self.has_real_content:
            return [encoded]
        self._append_pending(encoded)
        return []

    def feed(self, chunk: bytes) -> list:
        if not chunk:
            return []
        if not self.has_real_content:
            self._pre_content_bytes += len(chunk)
            if self._pre_content_bytes > MAX_SSE_PRE_CONTENT_BYTES:
                raise ValueError("流式思考内容超长未见正文，已中止并切换渠道")
        if b"\n" not in chunk:
            if len(self._byte_buf) + len(chunk) > MAX_SSE_LINE_BYTES:
                raise ValueError("单行 SSE 数据超过安全上限，已中止并切换渠道")
            self._byte_buf += chunk
            return []
        emitted = []
        pos = 0
        while True:
            nl = chunk.find(b"\n", pos)
            if nl == -1:
                tail_chunk = chunk[pos:]
                if len(self._byte_buf) + len(tail_chunk) > MAX_SSE_LINE_BYTES:
                    raise ValueError("单行 SSE 数据超过安全上限，已中止并切换渠道")
                self._byte_buf += tail_chunk
                break
            seg = chunk[pos : nl + 1]
            if len(self._byte_buf) + len(seg) > MAX_SSE_LINE_BYTES:
                raise ValueError("单行 SSE 数据超过安全上限，已中止并切换渠道")
            line = self._byte_buf + seg
            self._byte_buf = b""
            emitted.extend(self._process_line(line))
            pos = nl + 1
        return emitted

    def finish(self) -> list:
        emitted = []
        if self._byte_buf:
            rem = self._byte_buf
            self._byte_buf = b""
            emitted.extend(self._process_line(rem))
        tail = self._filter_content_piece("", flush=True)
        if tail and not self._in_think:
            tail_obj = {"choices": [{"index": 0, "delta": {"content": tail}, "finish_reason": None}]}
            enc = ("data: " + json.dumps(tail_obj, ensure_ascii=False) + "\n\n").encode("utf-8")
            if not self.has_real_content:
                self.has_real_content = True
                emitted.extend(self._pending_lines)
                self._pending_lines.clear()
                self._pending_bytes = 0
            emitted.append(enc)
        return emitted


def clean_openai_payload(
    payload: dict,
    target_model: str,
    max_history: int,
    max_temperature: float = 0.0,
    enable_context_guard: bool = False,
    strip_reasoning_effort: bool = False,
    prevent_bilingual_leak: bool = False,
    disable_thinking: bool = False,
    channel_base_url: str = "",
) -> tuple:
    """清洗发往上游的 OpenAI 请求体：映射模型、剔除 null 字段、按需裁剪历史、防重聊/单语强化、温度钳制、剥离不兼容推理参数与关闭混合推理深度思考"""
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
        if prevent_bilingual_leak:
            msgs = apply_language_guard(msgs)
        out["messages"] = msgs

    if disable_thinking and should_inject_disable_thinking(channel_base_url, target_model):
        ctk = dict(out.get("chat_template_kwargs")) if isinstance(out.get("chat_template_kwargs"), dict) else {}
        ctk.setdefault("enable_thinking", False)
        out["chat_template_kwargs"] = ctk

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

    def __init__(self, config_path: str = CONFIG_PATH, usage_path: str = "", log_path: str = ""):
        self.config_path = config_path
        base_dir = os.path.dirname(os.path.abspath(config_path))
        self.usage_path = usage_path or os.path.join(base_dir, "usage_stats.json")
        self.log_path = log_path or os.path.join(base_dir, "gateway_logs.jsonl")
        self.lock = threading.RLock()
        self._dpapi_decrypt_warnings = 0
        self._dpapi_preserve_disk_secrets = False
        self._unreadable_disk_secrets = {}
        self._ephemeral_admin_token = ""
        self.config = self._load_or_init_config()
        self.channel_stats = {}
        self.rpm_windows = collections.defaultdict(collections.deque)
        self.daily_usage = self._load_daily_usage()
        self.rr_counters = collections.defaultdict(int)
        self.balanced_weights = {}
        self.logs = collections.deque(maxlen=MAX_LOGS)
        self._persisted_log_count = 0
        self.total_requests = 0
        self.total_success = 0
        self.total_failed = 0
        self.started_at = time.time()
        self._bootstrap_codes = {}
        self._retest_stop_event = threading.Event()
        self._retest_thread = None
        self._load_persisted_logs()
        if self._dpapi_decrypt_warnings > 0:
            self.add_log(
                "warning",
                "DPAPI 密钥解密提示",
                detail=f"检测到 {self._dpapi_decrypt_warnings} 项加密密钥无法在本机当前用户下解密（可能来自其他电脑的 config.json），已保留磁盘密文未覆盖；跨电脑迁移请在原电脑使用“导出配置(含明文Key)”。",
            )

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
            "request_timeout": 30,
            "routing_mode": "priority",
            "auto_retest_cooldown": True,
            "encrypt_keys_dpapi": True,
            "max_history_messages": 0,
            "max_temperature": 0.5,
            "enable_context_guard": True,
            "strip_reasoning_effort": True,
            "disable_thinking": True,
            "prevent_bilingual_leak": True,
            "enable_local_log_file": True,
            "log_retention_days": 7,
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
                    "id": "ch_google_35_lite",
                    "name": "Google - Gemini 3.5 Flash Lite (P1 500次稳速主力)",
                    "provider": "google_35_flash_lite",
                    "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
                    "api_key": "",
                    "model": "gemini-3.5-flash-lite",
                    "priority": 1,
                    "daily_limit": 500,
                    "rpm_limit": 15,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_google_31_lite",
                    "name": "Google - Gemini 3.1 Flash Lite (P1 500次稳速主力)",
                    "provider": "google_31_flash_lite",
                    "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
                    "api_key": "",
                    "model": "gemini-3.1-flash-lite",
                    "priority": 1,
                    "daily_limit": 500,
                    "rpm_limit": 15,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_nvidia_nemotron_ultra",
                    "name": "NVIDIA NIM - Nemotron 3 Ultra 550B (P2 2.9s 接力)",
                    "provider": "nvidia_nim_nemotron_ultra",
                    "base_url": "https://integrate.api.nvidia.com/v1",
                    "api_key": "",
                    "model": "nvidia/nemotron-3-ultra-550b-a55b",
                    "priority": 2,
                    "daily_limit": 0,
                    "rpm_limit": 40,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_nvidia_nemotron_super",
                    "name": "NVIDIA NIM - Nemotron 3.5 Super 120B (P2 3.9s 接力)",
                    "provider": "nvidia_nim_nemotron_super",
                    "base_url": "https://integrate.api.nvidia.com/v1",
                    "api_key": "",
                    "model": "nvidia/nemotron-3.5-super-vl-120b-a12b",
                    "priority": 2,
                    "daily_limit": 0,
                    "rpm_limit": 40,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_cohere_command_a",
                    "name": "Cohere (加拿大) - Command A+ (P2 强遵循 · 月限1000)",
                    "provider": "cohere_command_a_plus",
                    "base_url": "https://api.cohere.ai/compatibility/v1",
                    "api_key": "",
                    "model": "command-a-plus-05-2026",
                    "priority": 2,
                    "daily_limit": 30,
                    "rpm_limit": 20,
                    "enabled": True,
                    "use_proxy": True,
                    "proxy_url": "",
                    "extra_headers": {},
                },
                {
                    "id": "ch_cloudflare_llama",
                    "name": "Cloudflare Workers AI - Llama 3.3 70B (P3 兜底)",
                    "provider": "cloudflare_llama70b",
                    "base_url": "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1",
                    "api_key": "",
                    "model": "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
                    "priority": 3,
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

    def _sync_dpapi_warning_flags(self):
        self._dpapi_decrypt_warnings = len(self._unreadable_disk_secrets)
        self._dpapi_preserve_disk_secrets = bool(self._unreadable_disk_secrets)

    def _clear_channel_unreadable_secrets(self, cid: str):
        if not cid or not self._unreadable_disk_secrets:
            return
        to_remove = [
            k for k in self._unreadable_disk_secrets
            if len(k) >= 2 and k[0] in ("ch_key", "ch_proxy", "ch_hdr") and k[1] == cid
        ]
        for k in to_remove:
            self._unreadable_disk_secrets.pop(k, None)
        self._sync_dpapi_warning_flags()

    def _encrypt_config_for_disk(self, cfg_obj: dict) -> dict:
        disk = copy.deepcopy(cfg_obj)
        preserved = self._unreadable_disk_secrets

        # 1. 恢复本机无法解密的磁盘 DPAPI 密文（防止常规保存把跨机密文覆盖为空或临时口令）
        if ("top", "admin_token") in preserved:
            if not disk.get("admin_token") or disk.get("admin_token") == self._ephemeral_admin_token:
                disk["admin_token"] = preserved[("top", "admin_token")]
        if ("top", "gateway_api_key") in preserved and not disk.get("gateway_api_key"):
            disk["gateway_api_key"] = preserved[("top", "gateway_api_key")]
        if ("top", "default_proxy") in preserved and not disk.get("default_proxy"):
            disk["default_proxy"] = preserved[("top", "default_proxy")]

        for ch in disk.get("channels", []):
            if not isinstance(ch, dict):
                continue
            cid = str(ch.get("id") or "")
            if cid:
                if ("ch_key", cid) in preserved and not ch.get("api_key"):
                    ch["api_key"] = preserved[("ch_key", cid)]
                if ("ch_proxy", cid) in preserved and not ch.get("proxy_url"):
                    ch["proxy_url"] = preserved[("ch_proxy", cid)]
                eh = ch.get("extra_headers")
                if not isinstance(eh, dict):
                    eh = {}
                    ch["extra_headers"] = eh
                for k_tuple, enc_v in preserved.items():
                    if len(k_tuple) == 3 and k_tuple[0] == "ch_hdr" and k_tuple[1] == cid:
                        hk = k_tuple[2]
                        if hk not in eh or not eh[hk]:
                            eh[hk] = enc_v

        use_dpapi = bool(disk.get("encrypt_keys_dpapi", True)) and dpapi_available()
        if not use_dpapi:
            return disk

        # 2. Windows 原生 DPAPI 加密全量敏感凭据；失败时抛出 OSError 立即中止写盘（严禁静默明文落盘）
        for top_secret in ("gateway_api_key", "admin_token"):
            tv = str(disk.get(top_secret) or "")
            if tv and not tv.startswith(DPAPI_ENC_PREFIX):
                disk[top_secret] = dpapi_encrypt_secret(tv)
        dp = str(disk.get("default_proxy") or "")
        if dp and not dp.startswith(DPAPI_ENC_PREFIX) and _proxy_has_credentials(dp):
            disk["default_proxy"] = dpapi_encrypt_secret(dp)

        for ch in disk.get("channels", []):
            if not isinstance(ch, dict):
                continue
            ak = str(ch.get("api_key") or "")
            if ak and not ak.startswith(DPAPI_ENC_PREFIX):
                ch["api_key"] = dpapi_encrypt_secret(ak)
            cp = str(ch.get("proxy_url") or "")
            if cp and not cp.startswith(DPAPI_ENC_PREFIX) and _proxy_has_credentials(cp):
                ch["proxy_url"] = dpapi_encrypt_secret(cp)
            eh = ch.get("extra_headers")
            if isinstance(eh, dict):
                enc_eh = {}
                for hk, hv in eh.items():
                    hv_s = str(hv or "")
                    if hv_s and not hv_s.startswith(DPAPI_ENC_PREFIX):
                        enc_eh[hk] = dpapi_encrypt_secret(hv_s)
                    else:
                        enc_eh[hk] = hv_s
                ch["extra_headers"] = enc_eh
        return disk

    def _decrypt_config_from_disk(self, cfg_obj: dict) -> tuple:
        """解密磁盘配置中的 enc:v1: 字段，返回 (decrypted_cfg, unreadable_map)。"""
        mem = copy.deepcopy(cfg_obj)
        unreadable = {}

        for top_secret in ("gateway_api_key", "admin_token", "default_proxy"):
            tv = str(mem.get(top_secret) or "")
            if tv.startswith(DPAPI_ENC_PREFIX):
                plain, ok = dpapi_decrypt_secret(tv)
                if ok:
                    mem[top_secret] = plain
                else:
                    mem[top_secret] = ""
                    unreadable[("top", top_secret)] = tv

        for ch in mem.get("channels", []):
            if not isinstance(ch, dict):
                continue
            cid = str(ch.get("id") or "")
            ak = str(ch.get("api_key") or "")
            if ak.startswith(DPAPI_ENC_PREFIX):
                plain, ok = dpapi_decrypt_secret(ak)
                if ok:
                    ch["api_key"] = plain
                else:
                    ch["api_key"] = ""
                    unreadable[("ch_key", cid or f"idx_{id(ch)}")] = ak
            cp = str(ch.get("proxy_url") or "")
            if cp.startswith(DPAPI_ENC_PREFIX):
                plain_p, ok_p = dpapi_decrypt_secret(cp)
                if ok_p:
                    ch["proxy_url"] = plain_p
                else:
                    ch["proxy_url"] = ""
                    unreadable[("ch_proxy", cid or f"idx_{id(ch)}")] = cp
            eh = ch.get("extra_headers")
            if isinstance(eh, dict):
                dec_eh = {}
                for hk, hv in eh.items():
                    hv_s = str(hv or "")
                    if hv_s.startswith(DPAPI_ENC_PREFIX):
                        plain_h, ok_h = dpapi_decrypt_secret(hv_s)
                        if ok_h:
                            dec_eh[hk] = plain_h
                        else:
                            unreadable[("ch_hdr", cid or f"idx_{id(ch)}", str(hk))] = hv_s
                    else:
                        dec_eh[hk] = hv_s
                ch["extra_headers"] = dec_eh
        return mem, unreadable

    def _save_config_atomic(self, target_path: str = "", config_obj: dict = None):
        dest = target_path or self.config_path
        src = config_obj if config_obj is not None else self.config
        self._save_json_atomic(dest, self._encrypt_config_for_disk(src))

    def _load_or_init_config(self) -> dict:
        defaults = self._default_config()
        if not os.path.exists(self.config_path):
            try:
                self._save_config_atomic(self.config_path, defaults)
            except OSError as e:
                print(f"[警告] 初始化保存 config.json 失败 ({e})，已避免明文落盘。", file=sys.stderr)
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
        if merged.get("routing_mode") not in ("priority", "balanced"):
            merged["routing_mode"] = "priority"
        if not isinstance(merged.get("channels"), list):
            merged["channels"] = []
        else:
            merged["channels"] = [ch for ch in merged["channels"] if isinstance(ch, dict)]
        for ch in merged["channels"]:
            ch.setdefault("daily_limit", 0)
            ch.setdefault("rpm_limit", 0)

        decrypted, unreadable = self._decrypt_config_from_disk(merged)
        self._unreadable_disk_secrets = unreadable
        self._sync_dpapi_warning_flags()

        if ("top", "gateway_api_key") not in unreadable and _is_placeholder_secret(decrypted.get("gateway_api_key")):
            decrypted["gateway_api_key"] = defaults["gateway_api_key"]
        if ("top", "admin_token") in unreadable:
            # 磁盘 admin_token 密文不可解密时，仅在内存使用本次会话临时口令，绝不覆盖磁盘密文
            self._ephemeral_admin_token = defaults["admin_token"]
            decrypted["admin_token"] = self._ephemeral_admin_token
        elif _is_placeholder_secret(decrypted.get("admin_token")):
            decrypted["admin_token"] = defaults["admin_token"]

        if unreadable:
            # 存在无法解密的密文时不主动重写原磁盘文件，后续保存也会通过 _unreadable_disk_secrets 保留原密文
            return decrypted
        try:
            self._save_config_atomic(self.config_path, decrypted)
        except OSError as e:
            print(f"[警告] 加密写回 config.json 失败 ({e})，已保留原磁盘文件未覆盖。", file=sys.stderr)
        return decrypted

    def _prune_usage_history(self, history: dict) -> dict:
        if not isinstance(history, dict):
            return {}
        cutoff = (datetime.datetime.now() - datetime.timedelta(days=HISTORY_DAYS)).strftime("%Y-%m-%d")
        return {
            d: v for d, v in history.items()
            if isinstance(d, str) and len(d) == 10 and d >= cutoff and isinstance(v, dict)
        }

    def _load_daily_usage(self) -> dict:
        today = today_date_str()
        cur_month = month_date_str()
        base = {
            "date": today,
            "month": cur_month,
            "channels": {},
            "monthly_channels": {},
            "history": {},
        }
        if not os.path.exists(self.usage_path):
            return base
        try:
            with open(self.usage_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return base
            out = dict(base)
            if data.get("date") == today and isinstance(data.get("channels"), dict):
                out["channels"] = data["channels"]
            if data.get("month") == cur_month and isinstance(data.get("monthly_channels"), dict):
                out["monthly_channels"] = data["monthly_channels"]
            elif isinstance(data.get("channels"), dict) and str(data.get("date", "")).startswith(cur_month):
                # 兼容旧版 usage_stats.json：无缝迁移同月已统计次数
                migrated = {}
                for cid, entry in data["channels"].items():
                    if isinstance(entry, dict):
                        migrated[cid] = {
                            "requests": int(entry.get("requests", 0)),
                            "dispatch_requests": max(int(entry.get("requests", 0)), int(entry.get("dispatch_requests", 0))),
                            "prompt_tokens": int(entry.get("prompt_tokens", 0)),
                            "completion_tokens": int(entry.get("completion_tokens", 0)),
                        }
                out["monthly_channels"] = migrated
            out["history"] = self._prune_usage_history(data.get("history") or {})
            return out
        except Exception:
            return base

    def _ensure_today_usage(self):
        today = today_date_str()
        cur_month = month_date_str()
        changed = False
        if self.daily_usage.get("date") != today:
            self.daily_usage["date"] = today
            self.daily_usage["channels"] = {}
            self.daily_usage["history"] = self._prune_usage_history(self.daily_usage.get("history") or {})
            changed = True
        if self.daily_usage.get("month") != cur_month:
            self.daily_usage["month"] = cur_month
            self.daily_usage["monthly_channels"] = {}
            changed = True
        self.daily_usage.setdefault("channels", {})
        self.daily_usage.setdefault("monthly_channels", {})
        self.daily_usage.setdefault("history", {})
        if changed:
            try:
                self._save_json_atomic(self.usage_path, self.daily_usage)
            except OSError:
                pass

    def _get_today_entry(self, ch_id: str) -> dict:
        self._ensure_today_usage()
        chs = self.daily_usage["channels"]
        if ch_id not in chs or not isinstance(chs[ch_id], dict):
            chs[ch_id] = {"requests": 0, "prompt_tokens": 0, "completion_tokens": 0, "neurons": 0.0}
        else:
            chs[ch_id].setdefault("neurons", 0.0)
        return chs[ch_id]

    def _get_month_entry(self, ch_id: str) -> dict:
        self._ensure_today_usage()
        mchs = self.daily_usage["monthly_channels"]
        if ch_id not in mchs or not isinstance(mchs[ch_id], dict):
            mchs[ch_id] = {"requests": 0, "dispatch_requests": 0, "prompt_tokens": 0, "completion_tokens": 0}
        return mchs[ch_id]

    def _record_history_day(self, ok: bool, prompt_tokens: int = 0, completion_tokens: int = 0):
        self._ensure_today_usage()
        today = self.daily_usage["date"]
        hist = self.daily_usage.setdefault("history", {})
        day_e = hist.get(today)
        if not isinstance(day_e, dict):
            day_e = {"requests": 0, "success": 0, "failed": 0, "prompt_tokens": 0, "completion_tokens": 0}
            hist[today] = day_e
        day_e["requests"] = int(day_e.get("requests", 0)) + 1
        if ok:
            day_e["success"] = int(day_e.get("success", 0)) + 1
        else:
            day_e["failed"] = int(day_e.get("failed", 0)) + 1
        day_e["prompt_tokens"] = int(day_e.get("prompt_tokens", 0)) + max(0, int(prompt_tokens or 0))
        day_e["completion_tokens"] = int(day_e.get("completion_tokens", 0)) + max(0, int(completion_tokens or 0))

    def get_daily_history(self, days: int = HISTORY_DAYS) -> list:
        with self.lock:
            self._ensure_today_usage()
            hist = self.daily_usage.get("history") or {}
            out = []
            now_dt = datetime.datetime.now()
            for offset in range(max(1, int(days)) - 1, -1, -1):
                d_str = (now_dt - datetime.timedelta(days=offset)).strftime("%Y-%m-%d")
                e = hist.get(d_str) if isinstance(hist.get(d_str), dict) else {}
                req = int(e.get("requests", 0))
                ok = int(e.get("success", 0))
                fail = int(e.get("failed", 0))
                tok = int(e.get("prompt_tokens", 0)) + int(e.get("completion_tokens", 0))
                out.append({
                    "date": d_str,
                    "requests": req,
                    "success": ok,
                    "failed": fail,
                    "success_rate": round(ok * 100.0 / req, 1) if req > 0 else 100.0,
                    "tokens": tok,
                })
            return out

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
                "latency_sum_ms": 0,
                "latency_count": 0,
                "last_used_at": "",
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "live_ratelimit": {},
                "remote_quota": {},
                "retest_needed": False,
                "retest_last_at": 0.0,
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

    def _parse_log_timestamp(self, entry: dict):
        ts = str(entry.get("timestamp") or "").strip()
        if ts:
            try:
                return datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                pass
        return None

    def _rewrite_log_file_atomic(self, entries: list):
        parent_dir = os.path.dirname(os.path.abspath(self.log_path))
        os.makedirs(parent_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{os.path.basename(self.log_path)}.",
            suffix=".tmp",
            dir=parent_dir,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for item in entries:
                    f.write(json.dumps(item, ensure_ascii=False) + "\n")
                f.flush()
            if os.name != "nt":
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
            os.replace(tmp_path, self.log_path)
            if os.name != "nt":
                try:
                    os.chmod(self.log_path, 0o600)
                except OSError:
                    pass
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def _load_persisted_logs(self):
        """启动时加载本地 gateway_logs.jsonl 历史运行记录，并按字节上限、保留天数与条数上限自动清理过期记录。"""
        with self.lock:
            if not os.path.isfile(self.log_path):
                self._persisted_log_count = 0
                return
            retention_days = int(self.config.get("log_retention_days", 7) or 0)
            cutoff = (
                datetime.datetime.now() - datetime.timedelta(days=retention_days)
                if retention_days > 0
                else None
            )
            loaded = []
            dropped_any = False
            try:
                if os.path.getsize(self.log_path) > MAX_LOG_FILE_READ_BYTES:
                    dropped_any = True
                raw_text = _read_tail_text_bounded(self.log_path, MAX_LOG_FILE_READ_BYTES)
                for raw_line in raw_text.splitlines():
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        dropped_any = True
                        continue
                    if not isinstance(obj, dict):
                        dropped_any = True
                        continue
                    if cutoff is not None:
                        dt = self._parse_log_timestamp(obj)
                        if dt is not None and dt < cutoff:
                            dropped_any = True
                            continue
                    loaded.append(obj)
            except OSError:
                return

            if len(loaded) > MAX_PERSISTED_LOGS:
                loaded = loaded[-MAX_PERSISTED_LOGS:]
                dropped_any = True

            if dropped_any:
                try:
                    self._rewrite_log_file_atomic(loaded)
                except OSError:
                    pass

            self._persisted_log_count = len(loaded)
            self.logs.clear()
            for item in loaded[-MAX_LOGS:]:
                self.logs.appendleft(item)

    def _append_log_file(self, entry: dict):
        if not self.config.get("enable_local_log_file", True):
            return
        try:
            parent_dir = os.path.dirname(os.path.abspath(self.log_path))
            os.makedirs(parent_dir, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self.log_path, flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._persisted_log_count += 1
            if self._persisted_log_count > MAX_PERSISTED_LOGS + 200:
                self._compact_log_file()
        except OSError:
            pass

    def _compact_log_file(self):
        if not os.path.isfile(self.log_path):
            self._persisted_log_count = 0
            return
        retention_days = int(self.config.get("log_retention_days", 7) or 0)
        cutoff = (
            datetime.datetime.now() - datetime.timedelta(days=retention_days)
            if retention_days > 0
            else None
        )
        kept = []
        try:
            raw_text = _read_tail_text_bounded(self.log_path, MAX_LOG_FILE_READ_BYTES)
            for raw_line in raw_text.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                if cutoff is not None:
                    dt = self._parse_log_timestamp(obj)
                    if dt is not None and dt < cutoff:
                        continue
                kept.append(obj)
            if len(kept) > MAX_PERSISTED_LOGS:
                kept = kept[-MAX_PERSISTED_LOGS:]
            self._rewrite_log_file_atomic(kept)
            self._persisted_log_count = len(kept)
        except OSError:
            pass

    def get_log_file_info(self) -> dict:
        with self.lock:
            exists = os.path.isfile(self.log_path)
            size_bytes = 0
            if exists:
                try:
                    size_bytes = os.path.getsize(self.log_path)
                except OSError:
                    size_bytes = 0
            return {
                "enabled": bool(self.config.get("enable_local_log_file", True)),
                "retention_days": int(self.config.get("log_retention_days", 7) or 0),
                "filename": os.path.basename(self.log_path),
                "exists": exists,
                "size_bytes": size_bytes,
                "entry_count": self._persisted_log_count if exists else 0,
            }

    def clear_logs(self, clear_file: bool = True) -> tuple:
        """一键清理内存与本地持久化运行日志（gateway_logs.jsonl）。"""
        with self.lock:
            self.logs.clear()
            if clear_file:
                self._persisted_log_count = 0
                if os.path.exists(self.log_path):
                    try:
                        os.unlink(self.log_path)
                    except OSError:
                        try:
                            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                            if hasattr(os, "O_NOFOLLOW"):
                                flags |= os.O_NOFOLLOW
                            fd = os.open(self.log_path, flags, 0o600)
                            with os.fdopen(fd, "w", encoding="utf-8") as f:
                                f.write("")
                        except OSError as e:
                            return False, f"清理本地日志文件失败: {e}"
            return True, "已清理全部界面与本地运行日志" if clear_file else "已清理界面运行日志"

    def read_persisted_logs_text(self, limit: int = MAX_PERSISTED_LOGS) -> str:
        """导出本地脱敏运行日志（JSONL 格式，受字节上限保护，便于事后复盘排查）。"""
        with self.lock:
            sec_list = self.collect_all_secrets()
            lines = []
            if os.path.isfile(self.log_path):
                try:
                    raw_text = _read_tail_text_bounded(self.log_path, MAX_LOG_FILE_READ_BYTES)
                    for raw_line in raw_text.splitlines():
                        s = raw_line.strip()
                        if s:
                            lines.append(redact_secrets(s, sec_list))
                except OSError:
                    lines = []
            if not lines and self.logs:
                for item in reversed(self.logs):
                    lines.append(redact_secrets(json.dumps(item, ensure_ascii=False), sec_list))
            if limit > 0 and len(lines) > limit:
                lines = lines[-limit:]
            return ("\n".join(lines) + "\n") if lines else ""

    def add_log(self, level: str, event: str, channel_name: str = "", model: str = "", status: int = 0, latency_ms: int = 0, detail: str = "", extra_secrets=None):
        with self.lock:
            now_dt = datetime.datetime.now()
            sec_list = self.collect_all_secrets(extra_secrets)
            entry = {
                "timestamp": now_dt.strftime("%Y-%m-%d %H:%M:%S"),
                "time": now_dt.strftime("%H:%M:%S"),
                "level": level,
                "event": redact_secrets(event, sec_list),
                "channel": redact_secrets(channel_name, sec_list),
                "model": redact_secrets(model, sec_list),
                "status": status,
                "latency_ms": latency_ms,
                "detail": sanitize_error_text(detail, 240, secrets_to_redact=sec_list),
            }
            self.logs.appendleft(entry)
            self._append_log_file(entry)

    def get_public_config_snapshot(self) -> dict:
        """返回给管理网页的脱敏配置、实时额度与运行状态快照（绝不包含上游明文 Key）"""
        with self.lock:
            now = time.time()
            self._ensure_today_usage()
            channels_out = []
            pool_today_used = 0
            pool_daily_budget = 0
            cohere_month_used = 0
            cohere_distinct_keys = set()
            cf_neurons_by_account = collections.defaultdict(float)

            for ch in self.config.get("channels", []):
                cid = ch.get("id", "")
                st = self._ensure_stat(cid)
                cd_left = max(0, int(st["cooldown_until"] - now))
                raw_key = ch.get("api_key", "")
                today_entry = self._get_today_entry(cid)
                month_entry = self._get_month_entry(cid)
                month_req = max(int(month_entry.get("requests", 0)), int(month_entry.get("dispatch_requests", 0)))
                today_neurons = round(float(today_entry.get("neurons", 0.0)), 1)
                rpm_used = self._count_rpm(cid, now)
                daily_limit = int(ch.get("daily_limit") or 0)
                rpm_limit = int(ch.get("rpm_limit") or 0)

                base_url = ch.get("base_url", "")
                parsed_u = urllib.parse.urlparse(base_url)
                is_local = is_loopback_hostname(parsed_u.hostname or "")
                is_configured = bool(raw_key or is_local) and ("YOUR_ACCOUNT_ID" not in base_url)
                is_cohere = _host_matches_domain(base_url, "api.cohere.ai", allow_subdomains=True) or _host_matches_domain(base_url, "api.cohere.com", allow_subdomains=True)
                is_cf = _host_matches_domain(base_url, "api.cloudflare.com")
                if ch.get("enabled", True) and is_configured:
                    pool_today_used += self._daily_dispatch_count(cid)
                    if daily_limit > 0:
                        pool_daily_budget += daily_limit
                if is_cohere and raw_key:
                    cohere_month_used += month_req
                    cohere_distinct_keys.add(raw_key)
                if is_cf and is_configured:
                    m_acc = re.search(r"/accounts/([^/]+)/ai/", base_url, re.IGNORECASE)
                    acc_key = m_acc.group(1).lower() if m_acc else cid
                    cf_neurons_by_account[acc_key] += today_neurons

                avg_lat = int(st["latency_sum_ms"] / st["latency_count"]) if st.get("latency_count") else int(st.get("last_latency_ms") or 0)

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
                        "month": self.daily_usage.get("month", month_date_str()),
                        "today_requests": self._daily_dispatch_count(cid),
                        "month_requests": month_req,
                        "monthly_limit": COHERE_MONTHLY_FREE_LIMIT if is_cohere else 0,
                        "today_neurons": today_neurons if is_cf else 0.0,
                        "daily_neurons_limit": CLOUDFLARE_DAILY_NEURON_LIMIT if is_cf else 0,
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
                        "avg_latency_ms": avg_lat,
                        "last_used_at": st["last_used_at"],
                        "prompt_tokens": st["prompt_tokens"],
                        "completion_tokens": st["completion_tokens"],
                    },
                })

            cf_accounts = len(cf_neurons_by_account)
            cf_used_total = round(sum(cf_neurons_by_account.values()), 1)
            cohere_key_count = len(cohere_distinct_keys)

            return {
                "version": APP_VERSION,
                "host": LOOPBACK_HOST,
                "port": int(self.config.get("port", 18080)),
                "gateway_api_key": self.config.get("gateway_api_key", ""),
                "require_api_key": bool(self.config.get("require_api_key", True)),
                "default_proxy": self.config.get("default_proxy", ""),
                "request_timeout": int(self.config.get("request_timeout", 30)),
                "routing_mode": self.config.get("routing_mode", "priority"),
                "auto_retest_cooldown": bool(self.config.get("auto_retest_cooldown", True)),
                "encrypt_keys_dpapi": bool(self.config.get("encrypt_keys_dpapi", True)),
                "dpapi_active": bool(self.config.get("encrypt_keys_dpapi", True)) and dpapi_available(),
                "dpapi_decrypt_warnings": self._dpapi_decrypt_warnings,
                "max_history_messages": int(self.config.get("max_history_messages", 0)),
                "max_temperature": round(float(self.config.get("max_temperature", 0.5)), 2),
                "enable_context_guard": bool(self.config.get("enable_context_guard", True)),
                "strip_reasoning_effort": bool(self.config.get("strip_reasoning_effort", True)),
                "disable_thinking": bool(self.config.get("disable_thinking", True)),
                "prevent_bilingual_leak": bool(self.config.get("prevent_bilingual_leak", True)),
                "enable_local_log_file": bool(self.config.get("enable_local_log_file", True)),
                "log_retention_days": int(self.config.get("log_retention_days", 7) or 0),
                "log_file": self.get_log_file_info(),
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
                    "usage_month": self.daily_usage.get("month", month_date_str()),
                    "cohere_month_used": cohere_month_used,
                    "cohere_month_limit": cohere_key_count * COHERE_MONTHLY_FREE_LIMIT,
                    "cohere_keys": cohere_key_count,
                    "cloudflare_neurons_used": cf_used_total,
                    "cloudflare_neurons_limit": cf_accounts * CLOUDFLARE_DAILY_NEURON_LIMIT,
                    "cloudflare_accounts": cf_accounts,
                },
                "daily_history": self.get_daily_history(HISTORY_DAYS),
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

            orig_config = copy.deepcopy(self.config)
            orig_unreadable = dict(self._unreadable_disk_secrets)
            old_retention = int(self.config.get("log_retention_days", 7) or 0)

            self.config["require_api_key"] = bool(data.get("require_api_key", self.config.get("require_api_key", True)))
            self.config["default_proxy"] = clean_proxy
            if clean_proxy or data.get("clear_default_proxy"):
                self._unreadable_disk_secrets.pop(("top", "default_proxy"), None)
            self.config["request_timeout"] = clamp_int(data.get("request_timeout"), self.config["request_timeout"], 10, 300)
            req_mode = str(data.get("routing_mode", self.config.get("routing_mode", "priority"))).strip().lower()
            self.config["routing_mode"] = req_mode if req_mode in ("priority", "balanced") else "priority"
            self.config["auto_retest_cooldown"] = bool(
                data.get("auto_retest_cooldown", self.config.get("auto_retest_cooldown", True))
            )
            self.config["encrypt_keys_dpapi"] = bool(
                data.get("encrypt_keys_dpapi", self.config.get("encrypt_keys_dpapi", True))
            )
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
            self.config["disable_thinking"] = bool(
                data.get("disable_thinking", self.config.get("disable_thinking", True))
            )
            self.config["prevent_bilingual_leak"] = bool(
                data.get("prevent_bilingual_leak", self.config.get("prevent_bilingual_leak", True))
            )
            self.config["enable_local_log_file"] = bool(
                data.get("enable_local_log_file", self.config.get("enable_local_log_file", True))
            )
            self.config["log_retention_days"] = clamp_int(
                data.get("log_retention_days", old_retention), old_retention, 0, 365
            )
            self.config["cooldown_429_seconds"] = clamp_int(data.get("cooldown_429_seconds"), self.config["cooldown_429_seconds"], 5, 3600)
            self.config["cooldown_auth_seconds"] = clamp_int(data.get("cooldown_auth_seconds"), self.config["cooldown_auth_seconds"], 30, 86400)
            self.config["cooldown_error_seconds"] = clamp_int(data.get("cooldown_error_seconds"), self.config["cooldown_error_seconds"], 5, 3600)
            self.config["max_retries_per_request"] = clamp_int(data.get("max_retries_per_request"), self.config["max_retries_per_request"], 1, 20)

            if data.get("regenerate_gateway_key"):
                self.config["gateway_api_key"] = "fgw-" + secrets.token_urlsafe(24)
                self._unreadable_disk_secrets.pop(("top", "gateway_api_key"), None)

            try:
                self._save_config_atomic(self.config_path, self.config)
            except OSError:
                self.config = orig_config
                self._unreadable_disk_secrets = orig_unreadable
                self._sync_dpapi_warning_flags()
                return False, "配置加密保存失败，已取消写入以避免明文落盘"

            self._sync_dpapi_warning_flags()
            if self.config["log_retention_days"] != old_retention and self.config["log_retention_days"] > 0:
                self._compact_log_file()
            self.add_log("info", "更新全局设置", detail=f"已保存网关配置（调度: {'智能均衡' if self.config['routing_mode'] == 'balanced' else '优先级轮询'} · 超时 {self.config['request_timeout']}s）")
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
            for hk, hv in extra_headers.items():
                if hv.startswith(DPAPI_ENC_PREFIX):
                    return False, f"自定义请求头 {hk} 不能直接填入加密密文（{DPAPI_ENC_PREFIX}...）"

            incoming_key = data.get("api_key", None)
            if isinstance(incoming_key, str) and incoming_key.strip().startswith(DPAPI_ENC_PREFIX):
                return False, f"API Key 不能直接填入 DPAPI 加密密文（{DPAPI_ENC_PREFIX}...），请粘贴原始明文密钥"

            orig_config = copy.deepcopy(self.config)
            orig_stats = copy.deepcopy(self.channel_stats)
            orig_unreadable = dict(self._unreadable_disk_secrets)

            ch_id = str(data.get("id", "")).strip()
            channels = self.config.get("channels", [])
            existing = None
            for ch in channels:
                if ch_id and ch.get("id") == ch_id:
                    existing = ch
                    break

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
                    self._unreadable_disk_secrets.pop(("ch_key", existing["id"]), None)
                elif incoming_key is not None and incoming_key != "__KEEP__" and str(incoming_key).strip():
                    final_key = str(incoming_key).replace("\r", "").replace("\n", "").strip()
                    self._unreadable_disk_secrets.pop(("ch_key", existing["id"]), None)
                elif reused_key:
                    final_key = reused_key
                    self._unreadable_disk_secrets.pop(("ch_key", existing["id"]), None)
                else:
                    final_key = existing.get("api_key", "")
                if clean_proxy or data.get("clear_proxy_url"):
                    self._unreadable_disk_secrets.pop(("ch_proxy", existing["id"]), None)
                for hk in extra_headers:
                    self._unreadable_disk_secrets.pop(("ch_hdr", existing["id"], hk), None)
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

            try:
                self._save_config_atomic(self.config_path, self.config)
            except OSError:
                self.config = orig_config
                self.channel_stats = orig_stats
                self._unreadable_disk_secrets = orig_unreadable
                self._sync_dpapi_warning_flags()
                return False, "配置加密保存失败，已取消写入以避免明文落盘"

            self._sync_dpapi_warning_flags()
            self.add_log("info", action_label, channel_name=name, model=model, detail=f"优先级 P{priority}")
            return True, saved_id

    def batch_import_google_bundle(self, api_key: str, account_tag: str = "", reuse_key_from_channel_id: str = "") -> tuple:
        """一键导入 Google AI Studio 7 个免费文本模型（支持多账号标签并存，绝不误覆盖其他账号 Key）"""
        clean_key = str(api_key or "").replace("\r", "").replace("\n", "").strip()
        tag = str(account_tag or "").strip()
        if _has_control_chars(tag):
            return False, "账号标签不能包含控制字符或换行符"
        if clean_key.startswith(DPAPI_ENC_PREFIX):
            return False, f"API Key 不能直接填入 DPAPI 加密密文（{DPAPI_ENC_PREFIX}...），请粘贴原始明文密钥"

        google_base = "https://generativelanguage.googleapis.com/v1beta/openai"
        created = 0
        updated = 0
        with self.lock:
            orig_config = copy.deepcopy(self.config)
            orig_stats = copy.deepcopy(self.channel_stats)
            orig_unreadable = dict(self._unreadable_disk_secrets)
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
                    if ch_key == clean_key or (not ch_key and not tag and ("ch_key", ch.get("id", "")) not in self._unreadable_disk_secrets) or (tag and f"[{tag}]" in ch.get("name", "")):
                        matched = ch
                        break

                if matched is not None:
                    matched["name"] = display_name
                    matched["api_key"] = clean_key
                    matched["priority"] = prio
                    matched["daily_limit"] = daily_lim
                    matched["rpm_limit"] = rpm_lim
                    matched["enabled"] = True
                    self._unreadable_disk_secrets.pop(("ch_key", matched.get("id", "")), None)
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

            try:
                self._save_config_atomic(self.config_path, self.config)
            except OSError:
                self.config = orig_config
                self.channel_stats = orig_stats
                self._unreadable_disk_secrets = orig_unreadable
                self._sync_dpapi_warning_flags()
                return False, "配置加密保存失败，已取消写入以避免明文落盘"

            self._sync_dpapi_warning_flags()
            tag_msg = f"[{tag}] " if tag else ""
            self.add_log("success", f"一键导入 Google 7 模型 {tag_msg}", detail=f"新增 {created} 条，更新 {updated} 条（P1 1,080 次/天 + P3 20 次/天）")
            return True, f"导入成功！{tag_msg}新增 {created} 条、更新 {updated} 条 Google 免费模型（P1 主力含两个 500 次共 1,080 次/天 + P3 兜底 20 次/天）"

    def batch_import_nvidia_bundle(self, api_key: str, account_tag: str = "", reuse_key_from_channel_id: str = "") -> tuple:
        """一键导入 NVIDIA NIM 精选 3 个实测高速欧美长上下文大模型（每模型独立 ~40 RPM，支持多账号标签并存）"""
        clean_key = str(api_key or "").replace("\r", "").replace("\n", "").strip()
        tag = str(account_tag or "").strip()
        if _has_control_chars(tag):
            return False, "账号标签不能包含控制字符或换行符"
        if clean_key.startswith(DPAPI_ENC_PREFIX):
            return False, f"API Key 不能直接填入 DPAPI 加密密文（{DPAPI_ENC_PREFIX}...），请粘贴原始明文密钥"

        nvidia_base = "https://integrate.api.nvidia.com/v1"
        created = 0
        updated = 0
        with self.lock:
            orig_config = copy.deepcopy(self.config)
            orig_stats = copy.deepcopy(self.channel_stats)
            orig_unreadable = dict(self._unreadable_disk_secrets)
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
                    if ch_key == clean_key or (not ch_key and not tag and ("ch_key", ch.get("id", "")) not in self._unreadable_disk_secrets) or (tag and f"[{tag}]" in ch.get("name", "")):
                        matched = ch
                        break

                if matched is not None:
                    matched["name"] = display_name
                    matched["api_key"] = clean_key
                    matched["priority"] = prio
                    matched["daily_limit"] = daily_lim
                    matched["rpm_limit"] = rpm_lim
                    matched["enabled"] = True
                    self._unreadable_disk_secrets.pop(("ch_key", matched.get("id", "")), None)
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

            try:
                self._save_config_atomic(self.config_path, self.config)
            except OSError:
                self.config = orig_config
                self.channel_stats = orig_stats
                self._unreadable_disk_secrets = orig_unreadable
                self._sync_dpapi_warning_flags()
                return False, "配置加密保存失败，已取消写入以避免明文落盘"

            self._sync_dpapi_warning_flags()
            tag_msg = f"[{tag}] " if tag else ""
            bundle_cnt = len(NVIDIA_FREE_BUNDLE)
            self.add_log("success", f"一键导入 NVIDIA 精选 {bundle_cnt} 模型 {tag_msg}", detail=f"新增 {created} 条，更新 {updated} 条（全 P2 接力谷歌，每模型独立 ~40 RPM）")
            return True, f"导入成功！{tag_msg}新增 {created} 条、更新 {updated} 条 NVIDIA 精选高速模型（全设为 P2 接力 P1 谷歌，已剔除超时模型并自动关闭深度思考，每模型独立 ~40 RPM）"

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
                "request_timeout": int(self.config.get("request_timeout", 30)),
                "routing_mode": self.config.get("routing_mode", "priority"),
                "auto_retest_cooldown": bool(self.config.get("auto_retest_cooldown", True)),
                "encrypt_keys_dpapi": bool(self.config.get("encrypt_keys_dpapi", True)),
                "max_history_messages": int(self.config.get("max_history_messages", 0)),
                "max_temperature": round(float(self.config.get("max_temperature", 0.5)), 2),
                "enable_context_guard": bool(self.config.get("enable_context_guard", True)),
                "strip_reasoning_effort": bool(self.config.get("strip_reasoning_effort", True)),
                "disable_thinking": bool(self.config.get("disable_thinking", True)),
                "prevent_bilingual_leak": bool(self.config.get("prevent_bilingual_leak", True)),
                "enable_local_log_file": bool(self.config.get("enable_local_log_file", True)),
                "log_retention_days": int(self.config.get("log_retention_days", 7) or 0),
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

        def _resolve_imported_secret(raw_val, field_desc: str) -> tuple:
            s = str(raw_val or "").replace("\r", "").replace("\n", "").strip()
            if not s.startswith(DPAPI_ENC_PREFIX):
                return True, s
            plain, ok = dpapi_decrypt_secret(s)
            if ok and plain and not plain.startswith(DPAPI_ENC_PREFIX):
                return True, plain.replace("\r", "").replace("\n", "").strip()
            return False, (
                f"{field_desc} 包含本机无法解密的 DPAPI 密文（{DPAPI_ENC_PREFIX}...），"
                "请在原电脑管理后台使用「导入/导出配置 -> 导出含明文 Key」后再导入"
            )

        with self.lock:
            # 1. 先校验全局代理与设置（若启用 import_settings）
            eff_default_proxy = str(self.config.get("default_proxy", "")).strip()
            validated_settings = {}
            if import_settings and isinstance(raw_settings, dict):
                if "default_proxy" in raw_settings:
                    ok_sec, resolved_dp = _resolve_imported_secret(raw_settings.get("default_proxy", ""), "全局代理")
                    if not ok_sec:
                        return False, resolved_dp
                    ok_dp, clean_dp = validate_proxy_url(resolved_dp)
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
                if "disable_thinking" in raw_settings:
                    validated_settings["disable_thinking"] = bool(raw_settings["disable_thinking"])
                if "prevent_bilingual_leak" in raw_settings:
                    validated_settings["prevent_bilingual_leak"] = bool(raw_settings["prevent_bilingual_leak"])
                if "enable_local_log_file" in raw_settings:
                    validated_settings["enable_local_log_file"] = bool(raw_settings["enable_local_log_file"])
                if "routing_mode" in raw_settings:
                    rm = str(raw_settings["routing_mode"]).strip().lower()
                    if rm in ("priority", "balanced"):
                        validated_settings["routing_mode"] = rm
                if "auto_retest_cooldown" in raw_settings:
                    validated_settings["auto_retest_cooldown"] = bool(raw_settings["auto_retest_cooldown"])
                if "encrypt_keys_dpapi" in raw_settings:
                    validated_settings["encrypt_keys_dpapi"] = bool(raw_settings["encrypt_keys_dpapi"])
                if "max_temperature" in raw_settings:
                    try:
                        mt = float(raw_settings["max_temperature"])
                    except (TypeError, ValueError):
                        mt = float(self.config.get("max_temperature", 0.5))
                    validated_settings["max_temperature"] = round(max(0.0, min(2.0, mt)), 2)
                for key, lo, hi in (
                    ("request_timeout", 10, 300),
                    ("max_history_messages", 0, 200),
                    ("log_retention_days", 0, 365),
                    ("cooldown_429_seconds", 5, 3600),
                    ("cooldown_auth_seconds", 30, 86400),
                    ("cooldown_error_seconds", 5, 3600),
                    ("max_retries_per_request", 1, 20),
                ):
                    if key in raw_settings:
                        validated_settings[key] = clamp_int(raw_settings[key], self.config.get(key, lo), lo, hi)

                if import_gateway_key and raw_settings.get("gateway_api_key"):
                    ok_sec, cand_gk = _resolve_imported_secret(raw_settings["gateway_api_key"], "Gateway API Key")
                    if not ok_sec:
                        return False, cand_gk
                    if len(cand_gk) < 12:
                        return False, "导入的 Gateway API Key 长度过短（至少 12 位）"
                    validated_settings["gateway_api_key"] = cand_gk

            # 2. 逐条严格校验全部渠道（任意一条触发 SSRF/协议违规或不可解密密文即拒绝整次导入）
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

                ok_sec_p, resolved_cp = _resolve_imported_secret(item.get("proxy_url", ""), f"第 {idx} 条渠道 ({name}) 代理地址")
                if not ok_sec_p:
                    return False, resolved_cp
                ok_cp, clean_cp = validate_proxy_url(resolved_cp)
                if not ok_cp:
                    return False, f"第 {idx} 条渠道 ({name}) 代理格式无效: {clean_cp}"

                use_proxy = bool(item.get("use_proxy", True))
                ok_sec_k, api_key_clean = _resolve_imported_secret(item.get("api_key") or "", f"第 {idx} 条渠道 ({name}) API Key")
                if not ok_sec_k:
                    return False, api_key_clean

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

                raw_eh = item.get("extra_headers")
                resolved_eh = {}
                if isinstance(raw_eh, dict):
                    for hk, hv in raw_eh.items():
                        ok_sec_h, dec_hv = _resolve_imported_secret(hv, f"第 {idx} 条渠道 ({name}) 自定义头 {hk}")
                        if not ok_sec_h:
                            return False, dec_hv
                        resolved_eh[hk] = dec_hv
                extra_headers = _sanitize_extra_headers(resolved_eh)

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
                self._save_config_atomic(self.config_path + ".bak", self.config)
            except OSError:
                return False, "旧配置备份失败，导入已取消，现有渠道与密钥未更改"

            original_config = self.config
            original_stats = copy.deepcopy(self.channel_stats)
            original_unreadable = dict(self._unreadable_disk_secrets)
            self.config = copy.deepcopy(self.config)

            # 4. 应用全局设置（严禁改写 host / admin_token）
            if validated_settings:
                self.config.update(validated_settings)
                self.config["host"] = LOOPBACK_HOST
                if validated_settings.get("gateway_api_key"):
                    self._unreadable_disk_secrets.pop(("top", "gateway_api_key"), None)
                if validated_settings.get("default_proxy"):
                    self._unreadable_disk_secrets.pop(("top", "default_proxy"), None)

            # 5. 应用渠道列表
            added = 0
            updated = 0
            if mode == "replace":
                self.config["channels"] = cleaned_channels
                self.channel_stats = {}
                for k_tuple in [k for k in self._unreadable_disk_secrets if len(k) >= 2 and k[0] in ("ch_key", "ch_proxy", "ch_hdr")]:
                    self._unreadable_disk_secrets.pop(k_tuple, None)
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
                        if new_ch["api_key"]:
                            self._unreadable_disk_secrets.pop(("ch_key", matched["id"]), None)
                        if new_ch["proxy_url"]:
                            self._unreadable_disk_secrets.pop(("ch_proxy", matched["id"]), None)
                        for hk in new_ch["extra_headers"]:
                            self._unreadable_disk_secrets.pop(("ch_hdr", matched["id"], hk), None)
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
                self._save_config_atomic(self.config_path, self.config)
            except OSError:
                self.config = original_config
                self.channel_stats = original_stats
                self._unreadable_disk_secrets = original_unreadable
                self._sync_dpapi_warning_flags()
                return False, "配置保存失败，已保留原有渠道与密钥"
            self._sync_dpapi_warning_flags()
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
            orig_config = copy.deepcopy(self.config)
            orig_stats = copy.deepcopy(self.channel_stats)
            orig_unreadable = dict(self._unreadable_disk_secrets)
            self.config["channels"] = new_list
            self.channel_stats.pop(ch_id, None)
            self._clear_channel_unreadable_secrets(ch_id)
            try:
                self._save_config_atomic(self.config_path, self.config)
            except OSError:
                self.config = orig_config
                self.channel_stats = orig_stats
                self._unreadable_disk_secrets = orig_unreadable
                self._sync_dpapi_warning_flags()
                return False, "配置加密保存失败，已取消删除操作"
            self.add_log("warning", "删除渠道", channel_name=removed_name)
            return True, "渠道已删除"

    def toggle_channel(self, ch_id: str, enabled: bool) -> tuple:
        with self.lock:
            for ch in self.config.get("channels", []):
                if ch.get("id") == ch_id:
                    orig_config = copy.deepcopy(self.config)
                    orig_stats = copy.deepcopy(self.channel_stats)
                    ch["enabled"] = bool(enabled)
                    if enabled:
                        st = self._ensure_stat(ch_id)
                        st["cooldown_until"] = 0.0
                        st["cooldown_reason"] = ""
                        st["retest_needed"] = False
                    try:
                        self._save_config_atomic(self.config_path, self.config)
                    except OSError:
                        self.config = orig_config
                        self.channel_stats = orig_stats
                        return False, "配置加密保存失败，已取消状态修改"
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
                st["retest_needed"] = False
                self.add_log("info", "重置单渠道冷却", channel_name=ch_id)
            else:
                for st in self.channel_stats.values():
                    st["cooldown_until"] = 0.0
                    st["cooldown_reason"] = ""
                    st["consecutive_failures"] = 0
                    st["retest_needed"] = False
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

    def _channel_avg_latency_ms(self, ch_id: str) -> int:
        st = self._ensure_stat(ch_id)
        cnt = int(st.get("latency_count") or 0)
        if cnt > 0:
            return int(st.get("latency_sum_ms", 0) / cnt)
        return int(st.get("last_latency_ms") or 0)

    def _channel_balanced_weight(self, ch: dict) -> float:
        """智能均衡权重 = 优先级基权 × 剩余额度系数 × 健康度系数 × 慢渠道延迟惩罚。"""
        cid = ch["id"]
        prio = int(ch.get("priority", 1))
        base_map = {1: 100.0, 2: 45.0, 3: 20.0}
        base = base_map.get(prio, 10.0)

        quota_factor = 1.0
        daily_lim = int(ch.get("daily_limit") or 0)
        if daily_lim > 0:
            used = self._daily_dispatch_count(cid)
            quota_factor = min(quota_factor, max(0.08, (daily_lim - used) / float(daily_lim)))

        base_url = ch.get("base_url", "")
        if _host_matches_domain(base_url, "api.cohere.ai", allow_subdomains=True) or _host_matches_domain(base_url, "api.cohere.com", allow_subdomains=True):
            m_entry = self._get_month_entry(cid)
            m_used = max(int(m_entry.get("requests", 0)), int(m_entry.get("dispatch_requests", 0)))
            quota_factor = min(quota_factor, max(0.05, (COHERE_MONTHLY_FREE_LIMIT - m_used) / float(COHERE_MONTHLY_FREE_LIMIT)))
        elif _host_matches_domain(base_url, "api.cloudflare.com"):
            t_entry = self._get_today_entry(cid)
            used_n = float(t_entry.get("neurons", 0.0))
            quota_factor = min(quota_factor, max(0.05, (CLOUDFLARE_DAILY_NEURON_LIMIT - used_n) / float(CLOUDFLARE_DAILY_NEURON_LIMIT)))

        st = self._ensure_stat(cid)
        health = 1.0
        consec = int(st.get("consecutive_failures") or 0)
        if consec >= 2:
            health *= 0.25
        elif consec == 1:
            health *= 0.55

        avg_ms = self._channel_avg_latency_ms(cid)
        if avg_ms > 45000:
            health *= 0.15
        elif avg_ms > 25000:
            health *= 0.35
        elif avg_ms > 15000:
            health *= 0.60

        return max(0.05, base * quota_factor * health)

    def _order_priority_group(self, prio: int, group: list) -> list:
        """同优先级内部排序：优先把健康且响应快 (<=15s) 的渠道排在前面轮询，慢渠道/刚失败过的自动沉底。"""
        fast_healthy = []
        degraded = []
        for ch in group:
            cid = ch["id"]
            st = self._ensure_stat(cid)
            avg_ms = self._channel_avg_latency_ms(cid)
            if int(st.get("consecutive_failures") or 0) > 0 or avg_ms > 15000:
                degraded.append((int(st.get("consecutive_failures") or 0), avg_ms, ch))
            else:
                fast_healthy.append(ch)
        ordered_group = []
        if fast_healthy:
            n = len(fast_healthy)
            idx = self.rr_counters[prio] % n
            self.rr_counters[prio] = (self.rr_counters[prio] + 1) % max(n, 1)
            ordered_group.extend(fast_healthy[idx:] + fast_healthy[:idx])
        if degraded:
            degraded.sort(key=lambda x: (x[0], x[1]))
            ordered_group.extend(x[2] for x in degraded)
        return ordered_group

    def pick_candidate_channels(self, requested_model: str = "") -> tuple:
        """
        构造本次请求的候选渠道尝试列表，返回 (candidates: list, meta: dict)：
        1. 若客户端显式指定某单一渠道（ch:<渠道名> 或某渠道 ID），严格只返回该渠道，
           失败/冷却/达限时绝不跨平台切换到其他渠道，防止提示词发往非指定平台；
        2. 普通轮询模式下：严格排除冷却中、已达每日限额 (daily_limit) 或已达每分钟限额 (rpm_limit) 的渠道；
        3. routing_mode='priority'：按 priority 升序分组，同级内健康快渠道轮询、慢/异常渠道自动沉底；
           routing_mode='balanced'：平滑加权轮询（SWRR），按优先级基权 × 剩余额度 × 健康度 × 延迟惩罚均衡分摊；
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
            all_ready = []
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
                all_ready.append(ch)

            if not all_ready:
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

            routing_mode = str(self.config.get("routing_mode", "priority")).strip().lower()
            if routing_mode == "balanced":
                total_w = 0.0
                weights = {}
                picked = None
                picked_score = float("-inf")
                for ch in all_ready:
                    cid = ch["id"]
                    w = self._channel_balanced_weight(ch)
                    weights[cid] = w
                    total_w += w
                    cur = float(self.balanced_weights.get(cid, 0.0)) + w
                    self.balanced_weights[cid] = cur
                    if cur > picked_score:
                        picked_score = cur
                        picked = ch
                if picked is not None:
                    self.balanced_weights[picked["id"]] = float(self.balanced_weights.get(picked["id"], 0.0)) - total_w
                    rest = [ch for ch in all_ready if ch["id"] != picked["id"]]
                    rest.sort(key=lambda c: (-weights.get(c["id"], 0.0), int(c.get("priority", 1))))
                    return [picked] + rest, {"pinned": False, "routing_mode": "balanced"}

            ordered = []
            for prio in sorted(normal_ready.keys()):
                ordered.extend(self._order_priority_group(prio, normal_ready[prio]))

            return ordered, {"pinned": False, "routing_mode": "priority"}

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
            m_entry = self._get_month_entry(ch_id)
            previous = entry.get("dispatch_requests")
            prev_month = m_entry.get("dispatch_requests")
            entry["dispatch_requests"] = today_req + 1
            m_entry["dispatch_requests"] = max(int(m_entry.get("requests", 0)), int(m_entry.get("dispatch_requests", 0))) + 1
            try:
                self._save_json_atomic(self.usage_path, self.daily_usage)
            except OSError:
                if previous is None:
                    entry.pop("dispatch_requests", None)
                else:
                    entry["dispatch_requests"] = previous
                if prev_month is None:
                    m_entry.pop("dispatch_requests", None)
                else:
                    m_entry["dispatch_requests"] = prev_month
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
            st["retest_needed"] = False
            st["last_status"] = 200
            st["last_error"] = ""
            st["last_latency_ms"] = latency_ms
            if latency_ms > 0:
                st["latency_sum_ms"] = int(st.get("latency_sum_ms", 0)) + int(latency_ms)
                st["latency_count"] = int(st.get("latency_count", 0)) + 1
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

            ch_obj = None
            for item in self.config.get("channels", []):
                if item.get("id") == ch_id:
                    ch_obj = item
                    break
            neurons_add = 0.0
            if ch_obj and _host_matches_domain(ch_obj.get("base_url", ""), "api.cloudflare.com"):
                neurons_add = estimate_cloudflare_neurons(model, p_tok, c_tok)
                if neurons_add > 0:
                    today_entry["neurons"] = round(float(today_entry.get("neurons", 0.0)) + neurons_add, 2)

            m_entry = self._get_month_entry(ch_id)
            m_entry["requests"] = int(m_entry.get("requests", 0)) + 1
            m_entry["prompt_tokens"] = int(m_entry.get("prompt_tokens", 0)) + p_tok
            m_entry["completion_tokens"] = int(m_entry.get("completion_tokens", 0)) + c_tok
            self._record_history_day(ok=True, prompt_tokens=p_tok, completion_tokens=c_tok)

            try:
                self._save_json_atomic(self.usage_path, self.daily_usage)
            except Exception:
                pass

            detail_parts = []
            if p_tok or c_tok:
                detail_parts.append(f"tokens={p_tok}+{c_tok}")
            if neurons_add > 0:
                detail_parts.append(f"≈{neurons_add:.1f} Neurons")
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
            err_low = clean_msg.lower()
            is_timeout = (
                status_code in (408, 504)
                or "timed out" in err_low
                or "timeout" in err_low
            )

            if status_code == 429:
                cd_sec = max(cd_429, min(retry_after_sec, 600)) if retry_after_sec > 0 else cd_429
                reason = f"429 限流/配额耗尽 ({cd_sec}s)"
                st["retest_needed"] = True
            elif status_code in (401, 402, 403, 404):
                cd_sec = cd_auth
                reason = f"HTTP {status_code} 鉴权/结算/模型不可用 ({cd_sec // 60}m)"
                st["retest_needed"] = False
            elif is_timeout:
                # 读超时阶梯重惩罚冷却：第 1 次 120s -> 第 2 次 300s -> 连续 >=3 次自动冷却 30 分钟，防止慢模型反复拖死消息
                cf = int(st["consecutive_failures"])
                if cf >= 3:
                    cd_sec = 1800
                    reason = "连续超时自动长冷却 (30m)"
                elif cf == 2:
                    cd_sec = 300
                    reason = "再次读超时加重冷却 (5m)"
                else:
                    cd_sec = 120
                    reason = "读超时自动冷却 (120s)"
                st["retest_needed"] = True
            else:
                cd_sec = min(cd_err * min(st["consecutive_failures"], 4), 600)
                reason = f"HTTP {status_code or 'NET'} 异常 ({cd_sec}s)"
                st["retest_needed"] = status_code in (0, 500, 502, 503)

            st["cooldown_until"] = now + cd_sec
            st["cooldown_reason"] = reason
            self._record_history_day(ok=False)
            try:
                self._save_json_atomic(self.usage_path, self.daily_usage)
            except Exception:
                pass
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
    if api_key.startswith(DPAPI_ENC_PREFIX):
        return 0, {}, "安全拦截：拒绝将未解密的 DPAPI 密文作为上游 API Key 外发", 0
    if proxy_url.startswith(DPAPI_ENC_PREFIX):
        return 0, {}, "安全拦截：代理地址包含未解密的 DPAPI 密文，已拒绝请求", 0
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    if _host_matches_domain(clean_base, "openrouter.ai", allow_subdomains=True):
        headers.setdefault("X-Title", "Free AI Local Gateway")

    for k_str, v_str in _sanitize_extra_headers(channel.get("extra_headers")).items():
        if v_str.startswith(DPAPI_ENC_PREFIX):
            return 0, {}, f"安全拦截：自定义请求头 {k_str} 包含未解密的 DPAPI 密文，已拒绝请求", 0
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
    if api_key.startswith(DPAPI_ENC_PREFIX):
        return {"ok": False, "models": [], "message": "安全拦截：API Key 包含未解密的 DPAPI 密文，请填写原始明文 Key"}
    if proxy_url.startswith(DPAPI_ENC_PREFIX):
        return {"ok": False, "models": [], "message": "安全拦截：代理地址包含未解密的 DPAPI 密文，请重新配置代理"}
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
        if api_key.startswith(DPAPI_ENC_PREFIX):
            return {"ok": False, "message": "安全拦截：API Key 包含未解密的 DPAPI 密文，请重新填写明文 Key"}
        with state.lock:
            default_proxy = state.config.get("default_proxy", "")
        proxy_url, bypass_env = resolve_channel_proxy(ch, default_proxy)
        if proxy_url.startswith(DPAPI_ENC_PREFIX):
            return {"ok": False, "message": "安全拦截：代理地址包含未解密的 DPAPI 密文"}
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


_CF_ACCOUNT_ID_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
_AUTO_IMPORT_HEADER_TOKENS = frozenset({"name", "label", "remark", "note", "key", "apikey", "api_key", "token", "secret", "account", "accountid", "account_id", "备注", "名称", "密钥", "平台"})


def _extract_cf_account_id(text: str) -> str:
    m = _CF_ACCOUNT_ID_RE.search(str(text or ""))
    return m.group(0).lower() if m else ""


_STICKY_CN_KEY_RE = re.compile(
    r"^([\u4e00-\u9fff][\u4e00-\u9fff0-9A-Za-z_\-\s]{0,24}?)"
    r"(AIza\S+|AQ\.\S+|nvapi-\S+|gsk_\S+|sk-or-\S+|cfut_\S+)$"
)
_CELL_QUOTES = "\"'\u201c\u201d\u2018\u2019"
_COMMA_LIKE_SEPS = (",", "，", "、", ";", "；")


def _strip_cell(value: str) -> str:
    return str(value or "").strip().strip(_CELL_QUOTES).strip()


def parse_local_key_lines(raw_text: str) -> list:
    """
    解析本地单框粘贴或 Excel/CSV 多行粘贴的 Key 列表（完全本地处理，不请求公网表格）：
    支持格式（全面兼容中英文逗号、顿号、分号、冒号、竖线、等号、空格与 Tab，无需切换输入法）：
    - 单行纯 Key: nvapi-xxxx / AIza... / AQ....
    - 两列: 备注，Key / 备注, Key / 备注：Key / 备注 Key
    - 三列(Cloudflare 推荐): 备注，32位AccountID，Token
    """
    text = (
        str(raw_text or "")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
        .replace("\u3000", " ")
        .replace("\ufeff", "")
        .replace("\u200b", "")
    )
    items = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue

        cells = []
        if "\t" in line:
            cells = [_strip_cell(c) for c in line.split("\t")]
        elif "|" in line or "｜" in line:
            cells = [_strip_cell(c) for c in line.replace("｜", "|").split("|")]
        elif any(sep in line for sep in _COMMA_LIKE_SEPS):
            norm_line = (
                line.replace("，", ",")
                .replace("、", ",")
                .replace("；", ",")
                .replace(";", ",")
            )
            try:
                parsed_row = next(csv.reader([norm_line]))
                cells = [_strip_cell(c) for c in parsed_row]
            except Exception:
                cells = [_strip_cell(c) for c in norm_line.split(",")]
        elif ("：" in line) or (":" in line and not line.startswith(("http://", "https://", DPAPI_ENC_PREFIX))):
            parts_colon = re.split(r"[:：]", line, maxsplit=1)
            l_clean = _strip_cell(parts_colon[0])
            r_clean = _strip_cell(parts_colon[1]) if len(parts_colon) > 1 else ""
            if 1 <= len(l_clean) <= 40 and len(r_clean) >= 12 and not any(ch.isspace() for ch in r_clean):
                cells = [l_clean, r_clean]
            else:
                cells = [_strip_cell(line)]
        elif ("=" in line or "＝" in line) and not line.startswith(("AQ.", "AIza", "nvapi-", "gsk_", "sk-or-", "cfut_", DPAPI_ENC_PREFIX)):
            parts_eq = re.split(r"[=＝]", line, maxsplit=1)
            cells = [_strip_cell(parts_eq[0]), _strip_cell(parts_eq[1])]
        else:
            parts = line.split()
            if len(parts) >= 3 and _extract_cf_account_id(parts[-2]) and len(parts[-1]) >= 12:
                cells = [_strip_cell(" ".join(parts[:-2])), _strip_cell(parts[-2]), _strip_cell(parts[-1])]
            elif len(parts) >= 2 and len(parts[-1]) >= 12 and not parts[-1].startswith(("http://", "https://")):
                cells = [_strip_cell(" ".join(parts[:-1])), _strip_cell(parts[-1])]
            else:
                m_stick = _STICKY_CN_KEY_RE.match(line)
                if m_stick:
                    cells = [_strip_cell(m_stick.group(1)), _strip_cell(m_stick.group(2))]
                else:
                    cells = [_strip_cell(line)]

        cells = [c for c in cells if c]
        if not cells:
            continue

        # 自动跳过 CSV 表头行
        if len(cells) >= 2 and all(re.sub(r"[^a-zA-Z0-9_\u4e00-\u9fff]", "", c).lower() in _AUTO_IMPORT_HEADER_TOKENS for c in cells[:3]):
            continue

        label = ""
        account_id = ""
        key_val = ""
        if len(cells) == 1:
            key_val = cells[0]
        elif len(cells) == 2:
            c0, c1 = cells[0], cells[1]
            # 若第一列是 32 位 Cloudflare Account ID，则 c0=account_id, c1=key
            if re.fullmatch(r"[0-9a-fA-F]{32}", c0):
                account_id = c0.lower()
                key_val = c1
            else:
                label = c0
                account_id = _extract_cf_account_id(c0)
                key_val = c1
        else:
            label = cells[0]
            acc_mid = _extract_cf_account_id(cells[1])
            if acc_mid:
                account_id = acc_mid
                key_val = cells[2]
            else:
                account_id = _extract_cf_account_id(" ".join(cells[:-1]))
                key_val = cells[-1]

        key_clean = str(key_val or "").replace("\r", "").replace("\n", "").strip()
        if not key_clean:
            continue
        items.append({
            "line_no": line_no,
            "label": label[:40],
            "account_id": account_id,
            "key": key_clean,
        })
    return items


def _find_saved_cloudflare_account_id(state: GatewayState) -> str:
    with state.lock:
        found = set()
        for ch in state.config.get("channels", []):
            bu = str(ch.get("base_url") or "")
            m = re.search(r"/accounts/([0-9a-fA-F]{32})/ai/", bu, re.IGNORECASE)
            if m:
                found.add(m.group(1).lower())
        return next(iter(found)) if len(found) == 1 else ""


def detect_provider_for_key(
    state: GatewayState,
    raw_key: str,
    label: str = "",
    account_id: str = "",
    allow_network_probe: bool = False,
    probe_timeout: float = AUTO_IMPORT_PROBE_TIMEOUT,
    deadline: float = 0.0,
) -> dict:
    """按 Key 前缀与备注本机识别所属欧美/加拿大免费 AI 平台；默认 100% 离线，绝不向第三方外发未知密钥。"""
    key = str(raw_key or "").replace("\r", "").replace("\n", "").strip()
    if key.startswith(DPAPI_ENC_PREFIX):
        return {"ok": False, "probed": False, "error": f"检测到未解密的 DPAPI 密文（{DPAPI_ENC_PREFIX}...），请粘贴原始明文 API Key"}
    if _has_control_chars(key) or any(ch.isspace() for ch in key):
        return {"ok": False, "probed": False, "error": "密钥包含非法空白或控制字符，请检查粘贴内容"}
    if len(key) < 12:
        return {"ok": False, "probed": False, "error": "密钥长度过短，请检查是否完整粘贴"}

    acc_id = (account_id or _extract_cf_account_id(label) or "").lower()

    if key.lower().startswith("nvapi-"):
        return {"ok": True, "probed": False, "provider": "nvidia_nim", "platform_name": "NVIDIA NIM"}
    if key.startswith("AIza"):
        return {"ok": True, "probed": False, "provider": "google_ai_studio", "platform_name": "Google AI Studio"}
    if key.startswith("AQ."):
        return {"ok": True, "probed": False, "provider": "google_ai_studio", "platform_name": "Google AI Studio (新版 AQ)"}
    if key.lower().startswith("sk-or-"):
        return {"ok": True, "probed": False, "provider": "openrouter", "platform_name": "OpenRouter"}
    if key.startswith("gsk_"):
        return {"ok": True, "probed": False, "provider": "groq", "platform_name": "Groq Cloud"}
    if key.startswith("cfut_"):
        final_acc = acc_id or _find_saved_cloudflare_account_id(state)
        if not final_acc:
            return {"ok": False, "probed": False, "error": "识别为 Cloudflare Token，请在同行附上 32 位 Account ID（格式：备注, AccountID, Token）"}
        return {"ok": True, "probed": False, "provider": "cloudflare", "platform_name": "Cloudflare Workers AI", "account_id": final_acc}

    if acc_id:
        return {"ok": True, "probed": False, "provider": "cloudflare", "platform_name": "Cloudflare Workers AI", "account_id": acc_id}

    label_low = str(label or "").strip().lower()
    if "cohere" in label_low:
        return {"ok": True, "probed": False, "provider": "cohere", "platform_name": "Cohere (加拿大 · 备注识别)"}

    if allow_network_probe:
        def _rem_timeout() -> float:
            t_cap = max(1.0, float(probe_timeout or AUTO_IMPORT_PROBE_TIMEOUT))
            if deadline > 0:
                rem = deadline - time.monotonic()
                if rem <= 0.5:
                    return 0.0
                return min(t_cap, rem)
            return t_cap

        t_cohere = _rem_timeout()
        if t_cohere <= 0.0:
            return {"ok": False, "probed": False, "error": "批量主动探活已达 30 秒时间上限，剩余未知前缀 Key 已跳过"}

        with state.lock:
            default_proxy = state.config.get("default_proxy", "")
        if default_proxy.startswith(DPAPI_ENC_PREFIX):
            return {"ok": False, "probed": False, "error": "全局代理包含未解密的 DPAPI 密文，无法执行联网探活"}
        opener = build_opener(proxy_url=default_proxy.strip(), bypass_env_proxy=False)

        # 1. 仅在用户显式勾选后，探活加拿大 Cohere OpenAI 兼容接口
        try:
            ok_u, _ = validate_upstream_url("https://api.cohere.ai/compatibility/v1", resolve_dns=True, using_proxy=bool(default_proxy))
            if ok_u:
                req = urllib.request.Request(
                    "https://api.cohere.ai/compatibility/v1/models",
                    headers={"Authorization": f"Bearer {key}", "Accept": "application/json", "User-Agent": f"FreeAIGateway/{APP_VERSION}"},
                    method="GET",
                )
                with opener.open(req, timeout=t_cohere) as resp:
                    if getattr(resp, "status", 200) == 200:
                        return {"ok": True, "probed": True, "provider": "cohere", "platform_name": "Cohere (加拿大)"}
        except Exception:
            pass

        # 2. 探活 Cloudflare API Token 验证接口
        t_cf = _rem_timeout()
        if t_cf <= 0.0:
            return {"ok": False, "probed": True, "error": "批量主动探活已达 30 秒时间上限，请使用备注格式离线导入"}
        try:
            ok_u, _ = validate_upstream_url("https://api.cloudflare.com/client/v4", resolve_dns=True, using_proxy=bool(default_proxy))
            if ok_u:
                req = urllib.request.Request(
                    "https://api.cloudflare.com/client/v4/user/tokens/verify",
                    headers={"Authorization": f"Bearer {key}", "Accept": "application/json", "User-Agent": f"FreeAIGateway/{APP_VERSION}"},
                    method="GET",
                )
                with opener.open(req, timeout=t_cf) as resp:
                    raw = resp.read(16384).decode("utf-8", errors="replace")
                    obj = json.loads(raw)
                    if isinstance(obj, dict) and obj.get("success") is True:
                        final_acc = _find_saved_cloudflare_account_id(state)
                        if not final_acc:
                            return {"ok": False, "probed": True, "error": "识别为 Cloudflare Token，请在同行附上 32 位 Account ID（格式：备注, AccountID, Token）"}
                        return {"ok": True, "probed": True, "provider": "cloudflare", "platform_name": "Cloudflare Workers AI", "account_id": final_acc}
        except Exception:
            pass
        return {"ok": False, "probed": True, "error": "未识别出该 Key 所属平台（联网探活 Cohere/Cloudflare 均未命中）"}

    return {
        "ok": False,
        "probed": False,
        "error": "未按前缀识别出平台（默认 100% 本机离线识别，不外发未知密钥；Cohere 请写「cohere, 你的Key」，Cloudflare 请附 32 位 AccountID，或手动勾选联网探活）",
    }


def auto_import_keys_batch(
    state: GatewayState,
    raw_text: str,
    expand_bundles: bool = True,
    allow_network_probe: bool = False,
) -> dict:
    """单框粘贴 Key 自动识别平台，支持本地多行/Excel两列粘贴批量导入（默认 100% 本机处理，不外发探测请求）。"""
    parsed_items = parse_local_key_lines(raw_text)
    if not parsed_items:
        return {"ok": False, "message": "未检测到有效 Key，请粘贴至少 1 把 API Key（支持多行或「备注, Key」两列格式）", "results": []}
    if len(parsed_items) > 100:
        return {"ok": False, "message": "单次批量导入最多支持 100 行 Key", "results": []}

    imported_keys = 0
    created_channels = 0
    skipped = 0
    probes_used = 0
    deadline = (time.monotonic() + MAX_AUTO_IMPORT_SECONDS) if allow_network_probe else 0.0
    results = []

    for item in parsed_items:
        key_val = item["key"]
        label = item["label"]
        masked = mask_secret(key_val)

        # 去重：如果完全相同的 Key 已经存在于渠道中则跳过，避免重复建槽
        with state.lock:
            existing_match = next((ch for ch in state.config.get("channels", []) if ch.get("api_key") == key_val), None)
        if existing_match is not None:
            skipped += 1
            results.append({
                "line": item["line_no"],
                "key_masked": masked,
                "status": "skipped",
                "platform": existing_match.get("provider", ""),
                "message": f"该 Key 已存在于渠道 [{existing_match.get('name', '')}]，已自动跳过",
            })
            continue

        can_probe_item = bool(
            allow_network_probe
            and probes_used < MAX_AUTO_IMPORT_PROBES
            and (deadline <= 0.0 or time.monotonic() < deadline - 0.5)
        )
        det = detect_provider_for_key(
            state,
            key_val,
            label=label,
            account_id=item["account_id"],
            allow_network_probe=can_probe_item,
            probe_timeout=AUTO_IMPORT_PROBE_TIMEOUT,
            deadline=deadline if can_probe_item else 0.0,
        )
        if det.get("probed"):
            probes_used += 1
        if not det.get("ok"):
            skipped += 1
            err_msg = det.get("error", "识别失败")
            if allow_network_probe and not can_probe_item and not det.get("probed") and "未按前缀识别" in err_msg:
                err_msg = f"已达单次主动联网探活上限（最多 {MAX_AUTO_IMPORT_PROBES} 条或 {int(MAX_AUTO_IMPORT_SECONDS)} 秒），该未知前缀 Key 已跳过；Cohere 请改用「cohere, Key」离线识别"
            results.append({
                "line": item["line_no"],
                "key_masked": masked,
                "status": "error",
                "platform": "",
                "message": err_msg,
            })
            continue

        prov = det["provider"]
        plat_name = det["platform_name"]
        tag_clean = re.sub(r"\b[0-9a-fA-F]{32}\b", "", label).strip(" -_:,;：，、；()[]（）【】")
        tag_clean = "".join(c for c in tag_clean if ord(c) >= 32 and ord(c) != 127)

        if prov == "google_ai_studio" and expand_bundles:
            with state.lock:
                before_n = len(state.config.get("channels", []))
            ok_b, msg_b = state.batch_import_google_bundle(key_val, account_tag=tag_clean)
            if ok_b:
                imported_keys += 1
                with state.lock:
                    after_n = len(state.config.get("channels", []))
                added_n = max(1, after_n - before_n)
                created_channels += added_n
                results.append({"line": item["line_no"], "key_masked": masked, "status": "ok", "platform": plat_name, "message": msg_b})
            else:
                skipped += 1
                results.append({"line": item["line_no"], "key_masked": masked, "status": "error", "platform": plat_name, "message": msg_b})
            continue

        if prov == "nvidia_nim" and expand_bundles:
            with state.lock:
                before_n = len(state.config.get("channels", []))
            ok_b, msg_b = state.batch_import_nvidia_bundle(key_val, account_tag=tag_clean)
            if ok_b:
                imported_keys += 1
                with state.lock:
                    after_n = len(state.config.get("channels", []))
                added_n = max(1, after_n - before_n)
                created_channels += added_n
                results.append({"line": item["line_no"], "key_masked": masked, "status": "ok", "platform": plat_name, "message": msg_b})
            else:
                skipped += 1
                results.append({"line": item["line_no"], "key_masked": masked, "status": "error", "platform": plat_name, "message": msg_b})
            continue

        # 单渠道模板添加（Cohere / Cloudflare / Groq / OpenRouter / 或关闭组合展开时的 Google/NVIDIA）
        tag_prefix = f"[{tag_clean}] " if tag_clean else ""
        if prov == "google_ai_studio":
            spec = {
                "name": f"Google {tag_prefix}- Gemini 3.5 Flash Lite (P1 500次/天)",
                "provider": "google_35_flash_lite",
                "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
                "model": "gemini-3.5-flash-lite",
                "priority": 1,
                "daily_limit": 500,
                "rpm_limit": 15,
                "enabled": True,
                "use_proxy": True,
            }
        elif prov == "nvidia_nim":
            spec = {
                "name": f"NVIDIA {tag_prefix}- Nemotron 3 Ultra 550B (P2)",
                "provider": "nvidia_nim_nemotron_ultra",
                "base_url": "https://integrate.api.nvidia.com/v1",
                "model": "nvidia/nemotron-3-ultra-550b-a55b",
                "priority": 2,
                "daily_limit": 0,
                "rpm_limit": 40,
                "enabled": True,
                "use_proxy": True,
            }
        elif prov == "cohere":
            spec = {
                "name": f"Cohere {tag_prefix}- Command A+ (P2 月限1000)",
                "provider": "cohere_command_a_plus",
                "base_url": "https://api.cohere.ai/compatibility/v1",
                "model": "command-a-plus-05-2026",
                "priority": 2,
                "daily_limit": 30,
                "rpm_limit": 20,
                "enabled": True,
                "use_proxy": True,
            }
        elif prov == "cloudflare":
            acc_id = det["account_id"]
            spec = {
                "name": f"Cloudflare {tag_prefix}- Llama 3.3 70B (P3)",
                "provider": "cloudflare_llama70b",
                "base_url": f"https://api.cloudflare.com/client/v4/accounts/{acc_id}/ai/v1",
                "model": "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
                "priority": 3,
                "daily_limit": 200,
                "rpm_limit": 60,
                "enabled": True,
                "use_proxy": True,
            }
        elif prov == "groq":
            spec = {
                "name": f"Groq {tag_prefix}- Llama 3.3 70B (P3)",
                "provider": "groq_llama",
                "base_url": "https://api.groq.com/openai/v1",
                "model": "llama-3.3-70b-versatile",
                "priority": 3,
                "daily_limit": 1000,
                "rpm_limit": 30,
                "enabled": True,
                "use_proxy": True,
            }
        else:
            spec = {
                "name": f"OpenRouter {tag_prefix}- 聚合转发（默认停用）",
                "provider": "openrouter_free",
                "base_url": "https://openrouter.ai/api/v1",
                "model": "openrouter/free",
                "priority": 4,
                "daily_limit": 50,
                "rpm_limit": 20,
                "enabled": False,
                "use_proxy": True,
            }

        spec["api_key"] = key_val
        # 如果未带标签且有同平台空 Key 默认模板槽位，直接填入更新它，避免出现两条重复模板
        with state.lock:
            empty_slot = None
            if not tag_clean:
                for ch in state.config.get("channels", []):
                    if (
                        not ch.get("api_key")
                        and ("ch_key", ch.get("id", "")) not in state._unreadable_disk_secrets
                        and ch.get("model") == spec["model"]
                        and (
                            ch.get("base_url", "").rstrip("/") == spec["base_url"].rstrip("/")
                            or (prov == "cloudflare" and "YOUR_ACCOUNT_ID" in ch.get("base_url", ""))
                        )
                    ):
                        empty_slot = ch
                        break
            if empty_slot is not None:
                spec["id"] = empty_slot["id"]
                spec["name"] = empty_slot["name"]
                spec["priority"] = empty_slot.get("priority", spec["priority"])
                spec["daily_limit"] = empty_slot.get("daily_limit", spec["daily_limit"])
                spec["rpm_limit"] = empty_slot.get("rpm_limit", spec["rpm_limit"])

        # 校验合法公网 HTTPS 并写入（使用 upsert_channel 统一做 SSRF/CRLF/DPAPI 落盘）
        ok_u, res_u = state.upsert_channel(spec)
        if ok_u:
            imported_keys += 1
            created_channels += 1
            extra_warn = "（OpenRouter 默认停用，确认隐私设置后手动启用）" if prov == "openrouter" else ""
            results.append({
                "line": item["line_no"],
                "key_masked": masked,
                "status": "ok",
                "platform": plat_name,
                "message": f"识别为 {plat_name} 并已导入{extra_warn}",
            })
        else:
            skipped += 1
            results.append({
                "line": item["line_no"],
                "key_masked": masked,
                "status": "error",
                "platform": plat_name,
                "message": res_u,
            })

    summary = f"智能识别导入完成：成功导入 {imported_keys} 把 Key（新增/更新 {created_channels} 条渠道），跳过/未识别 {skipped} 行"
    state.add_log("success" if imported_keys > 0 else "warning", "智能识别批量导入 Key", detail=summary)
    return {
        "ok": imported_keys > 0,
        "imported_keys": imported_keys,
        "created_channels": created_channels,
        "skipped": skipped,
        "message": summary,
        "results": results,
    }


def run_due_cooldown_retests(state: GatewayState, max_per_tick: int = 3) -> int:
    """
    巡检冷却刚到期的渠道并执行后台轻量探活复测：
    - 复测成功：自动恢复就绪并记入日志，让正常用户消息不用踩冷启动坑；
    - 复测仍 429 / 超时 / 5xx：自动顺延冷却，保护前台聊天零卡顿。
    返回本次执行的复测次数。
    """
    with state.lock:
        if not state.config.get("auto_retest_cooldown", True):
            return 0
        now = time.time()
        due_ids = []
        for ch in state.config.get("channels", []):
            cid = ch.get("id", "")
            if not cid or not ch.get("enabled", True):
                continue
            bu = str(ch.get("base_url") or "")
            if "YOUR_ACCOUNT_ID" in bu:
                continue
            parsed = urllib.parse.urlparse(bu)
            if not ch.get("api_key") and not is_loopback_hostname(parsed.hostname or ""):
                continue
            st = state._ensure_stat(cid)
            if not st.get("retest_needed"):
                continue
            cd_until = float(st.get("cooldown_until") or 0.0)
            if cd_until <= 0.0 or now < cd_until:
                continue
            if now - float(st.get("retest_last_at") or 0.0) < 60.0:
                continue
            daily_lim = int(ch.get("daily_limit") or 0)
            if daily_lim > 0 and state._daily_dispatch_count(cid) >= daily_lim:
                st["retest_needed"] = False
                continue
            st["retest_needed"] = False
            st["retest_last_at"] = now
            due_ids.append(cid)
            if len(due_ids) >= max_per_tick:
                break

    tested = 0
    for cid in due_ids:
        tested += 1
        ch = state.get_channel_by_id(cid)
        if not ch:
            continue
        try:
            res = test_single_channel(state, cid)
        except Exception as e:
            state.record_failure(cid, ch["name"], ch["model"], 0, f"后台复测异常: {e}", 0)
            continue
        if res.get("ok"):
            state.add_log("success", "冷却到期自动复测恢复", channel_name=ch["name"], model=ch["model"], status=200, latency_ms=int(res.get("latency_ms") or 0), detail="渠道已恢复就绪")
        else:
            st_code = int(res.get("status") or 0)
            if st_code in (0, 401, 402, 403, 404, 408, 429, 500, 502, 503, 504):
                state.record_failure(cid, ch["name"], ch["model"], st_code, f"后台复测仍不可用: {res.get('message', '')}", int(res.get("latency_ms") or 0))
    return tested


def start_background_retest_worker(state: GatewayState, interval_sec: float = 30.0):
    """启动冷却到期自动后台复测守护线程（可被 stop_background_retest_worker 立即停止）。"""
    with state.lock:
        if state._retest_thread is not None and state._retest_thread.is_alive():
            return
        state._retest_stop_event.clear()

        def _loop():
            while not state._retest_stop_event.wait(interval_sec):
                try:
                    run_due_cooldown_retests(state)
                except Exception:
                    pass

        t = threading.Thread(target=_loop, name="GatewayCooldownRetestThread", daemon=True)
        state._retest_thread = t
        t.start()


def stop_background_retest_worker(state: GatewayState):
    state._retest_stop_event.set()


def test_single_channel(state: GatewayState, ch_id: str) -> dict:
    """管理后台一键测试指定渠道连通性（同时捕获上游实时 x-ratelimit 响应头）"""
    ch = state.get_channel_by_id(ch_id)
    if not ch:
        return {"ok": False, "status": 404, "latency_ms": 0, "message": "未找到该渠道"}

    with state.lock:
        timeout = min(30, int(state.config.get("request_timeout", 30)))
        default_proxy = state.config.get("default_proxy", "")
        disable_thinking = bool(state.config.get("disable_thinking", True))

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
    ch_key = str(ch.get("api_key") or "").strip()
    if ch_key.startswith(DPAPI_ENC_PREFIX):
        return {"ok": False, "status": 400, "latency_ms": 0, "message": "安全拦截：该渠道 API Key 为无法解密的 DPAPI 密文，请重新填入明文 Key"}
    if not ch_key and not is_loopback_hostname(parsed.hostname or ""):
        return {"ok": False, "status": 400, "latency_ms": 0, "message": "请先填写 API Key 并保存后再测试"}

    payload = {
        "model": ch["model"],
        "messages": [{"role": "user", "content": "Reply with OK only."}],
        "max_tokens": 32,
        "stream": False,
    }
    if disable_thinking and should_inject_disable_thinking(clean_or_err, ch["model"]):
        payload["chat_template_kwargs"] = {"enable_thinking": False}

    slot_ok, slot_reason = state.try_reserve_dispatch_slot(ch_id)
    if not slot_ok:
        return {"ok": False, "status": 429, "message": slot_reason}
    request_secrets = state.collect_all_secrets(
        [ch.get("api_key", "")] + list((ch.get("extra_headers") or {}).values())
    )
    t0 = time.monotonic()
    status, resp_headers, resp_or_err, _ = open_upstream_request(ch, payload, timeout, default_proxy)
    if status in (400, 422) and "chat_template_kwargs" in payload and isinstance(resp_or_err, str) and (
        "chat_template_kwargs" in resp_or_err.lower()
        or "enable_thinking" in resp_or_err.lower()
        or "unprocessable entity" in resp_or_err.lower()
        or "extra_forbidden" in resp_or_err.lower()
        or "unknown" in resp_or_err.lower()
    ):
        retry_ok, retry_reason = state.try_reserve_dispatch_slot(ch_id)
        if not retry_ok:
            return {"ok": False, "status": 429, "latency_ms": int((time.monotonic() - t0) * 1000), "message": retry_reason}
        retry_payload = dict(payload)
        retry_payload.pop("chat_template_kwargs", None)
        status, resp_headers, resp_or_err, _ = open_upstream_request(ch, retry_payload, timeout, default_proxy)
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
            had_only_reasoning = False
            if choices and isinstance(choices[0], dict):
                msg_obj = choices[0].get("message") or {}
                raw_content = msg_obj.get("content") or ""
                if disable_thinking:
                    cleaned_c, _ = strip_thinking_from_text(str(raw_content))
                    reply = cleaned_c.strip()
                    if not reply and str(msg_obj.get("reasoning_content") or msg_obj.get("reasoning") or "").strip():
                        had_only_reasoning = True
                else:
                    reply = (str(raw_content) or str(msg_obj.get("reasoning_content") or "")).strip()
            if had_only_reasoning:
                msg = "模型仅返回内部思考过程、未输出正式正文（不适合直接聊天，建议停用或换非推理模型）"
                state.add_log("warning", "测试预警", channel_name=ch["name"], model=ch["model"], status=200, latency_ms=latency_ms, detail=msg)
                return {"ok": False, "status": 200, "latency_ms": latency_ms, "message": msg}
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

            if path == "/api/admin/logs/export":
                if not self._check_admin_auth():
                    return
                log_text = state.read_persisted_logs_text()
                stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                self._send_bytes(
                    200,
                    "application/x-ndjson; charset=utf-8",
                    log_text.encode("utf-8"),
                    extra_headers={
                        "Cache-Control": "no-store",
                        "Content-Disposition": f'attachment; filename="free_ai_gateway_logs_{stamp}.jsonl"',
                    },
                )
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

                if path == "/api/admin/channels/auto-import":
                    res = auto_import_keys_batch(
                        state,
                        body.get("text", ""),
                        expand_bundles=bool(body.get("expand_bundles", True)),
                        allow_network_probe=bool(body.get("allow_network_probe", False)),
                    )
                    self._send_json(200 if res.get("ok") else 400, res)
                    return

                if path == "/api/admin/channels/toggle":
                    ok, msg = state.toggle_channel(str(body.get("id", "")), bool(body.get("enabled", True)))
                    code = 200 if ok else (404 if "未找到" in msg else 500)
                    self._send_json(code, {"ok": ok, "message": msg})
                    return

                if path == "/api/admin/channels/delete":
                    ok, msg = state.delete_channel(str(body.get("id", "")))
                    code = 200 if ok else (404 if "未找到" in msg else 500)
                    self._send_json(code, {"ok": ok, "message": msg})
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

                if path == "/api/admin/logs/clear":
                    ok, msg = state.clear_logs(clear_file=bool(body.get("clear_file", True)))
                    self._send_json(200 if ok else 500, {"ok": ok, "message": msg})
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
                timeout = int(state.config.get("request_timeout", 30))
                max_history = int(state.config.get("max_history_messages", 0))
                max_temperature = float(state.config.get("max_temperature", 0.5))
                enable_context_guard = bool(state.config.get("enable_context_guard", True))
                strip_reasoning_effort = bool(state.config.get("strip_reasoning_effort", True))
                disable_thinking = bool(state.config.get("disable_thinking", True))
                prevent_bilingual_leak = bool(state.config.get("prevent_bilingual_leak", True))
                default_proxy = state.config.get("default_proxy", "")
                max_retries = int(state.config.get("max_retries_per_request", 8))

            requested_model = str(payload.get("model", "auto"))
            is_stream = bool(payload.get("stream", False))
            orig_messages = payload.get("messages") if isinstance(payload.get("messages"), list) else []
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
            bilingual_fallback = None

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
                    prevent_bilingual_leak=prevent_bilingual_leak,
                    disable_thinking=disable_thinking,
                    channel_base_url=ch.get("base_url", ""),
                )
                # Retain this request's credentials even if the channel is edited while waiting upstream.
                request_secrets = state.collect_all_secrets(
                    [ch.get("api_key", "")] + list((ch.get("extra_headers") or {}).values()))
                all_request_secrets.extend(request_secrets)
                t0 = time.monotonic()
                status, resp_headers, resp_or_err, retry_after = open_upstream_request(ch, fwd_payload, timeout, default_proxy)

                if status in (400, 422) and "chat_template_kwargs" in fwd_payload and isinstance(resp_or_err, str) and (
                    "chat_template_kwargs" in resp_or_err.lower()
                    or "enable_thinking" in resp_or_err.lower()
                    or "unprocessable entity" in resp_or_err.lower()
                    or "extra_forbidden" in resp_or_err.lower()
                    or "unknown" in resp_or_err.lower()
                ):
                    retry_ok, retry_reason = state.try_reserve_dispatch_slot(ch_id)
                    if not retry_ok:
                        last_status, last_error_summary = 429, retry_reason
                        continue
                    cleaned_retry = dict(fwd_payload)
                    cleaned_retry.pop("chat_template_kwargs", None)
                    fwd_payload = cleaned_retry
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
                        headers_sent = False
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

                            def _send_sse_headers():
                                nonlocal headers_sent
                                if headers_sent:
                                    return
                                headers_sent = True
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

                            if disable_thinking:
                                sse_filter = SSEThinkingStreamFilter()
                                pending_out = sse_filter.feed(first_chunk)
                                if pending_out:
                                    _send_sse_headers()
                                    for out_b in pending_out:
                                        self.wfile.write(out_b)
                                    self.wfile.flush()
                                while True:
                                    chunk = resp_or_err.read(4096)
                                    if not chunk:
                                        break
                                    emitted = sse_filter.feed(chunk)
                                    if emitted:
                                        _send_sse_headers()
                                        for out_b in emitted:
                                            self.wfile.write(out_b)
                                        self.wfile.flush()
                                final_out = sse_filter.finish()
                                if final_out:
                                    _send_sse_headers()
                                    for out_b in final_out:
                                        self.wfile.write(out_b)
                                    self.wfile.flush()
                                resp_or_err.close()
                                if not headers_sent:
                                    fail_msg = "流式响应仅返回思考过程未输出正文，已拦截并切换渠道" if sse_filter.saw_thinking else "流式响应未产出有效正文"
                                    state.record_failure(ch_id, ch_name, ch_model, 502, fail_msg, latency_ms, resp_headers=resp_headers)
                                    last_status, last_error_summary = 502, f"[{ch_name}] {fail_msg}"
                                    continue
                            else:
                                _send_sse_headers()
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
                            if not headers_sent:
                                last_status, last_error_summary = 502, f"[{ch_name}] 流式读取中断: {safe_stream_err}"
                                continue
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

                    san = sanitize_nonstream_chat_response(
                        parsed_resp,
                        orig_messages,
                        disable_thinking=disable_thinking,
                        prevent_bilingual_leak=prevent_bilingual_leak,
                    )
                    if san["action"] == "failover":
                        state.record_failure(ch_id, ch_name, ch_model, 502, san["reason"], latency_ms, resp_headers=resp_headers)
                        last_status, last_error_summary = 502, f"[{ch_name}] {san['reason']}"
                        continue
                    if san["action"] == "bilingual_failover":
                        fb_resp = san.get("fallback_resp")
                        if fb_resp is not None and bilingual_fallback is None:
                            bilingual_fallback = (ch_id, ch_name, ch_model, fb_resp, latency_ms, resp_headers, trimmed_count)
                        if is_pinned and fb_resp is not None:
                            parsed_resp = fb_resp
                            state.add_log("warning", "清洗混发中文", channel_name=ch_name, model=ch_model, status=200, latency_ms=latency_ms, detail="指定渠道混入中文附注，已自动剥离后下发纯净外文")
                        else:
                            state.record_failure(ch_id, ch_name, ch_model, 502, san["reason"], latency_ms, resp_headers=resp_headers)
                            last_status, last_error_summary = 502, f"[{ch_name}] {san['reason']}"
                            continue
                    else:
                        parsed_resp = san["resp"]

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

            if bilingual_fallback is not None:
                fb_id, fb_name, fb_model, fb_resp, fb_lat, fb_hdrs, fb_trim = bilingual_fallback
                with state.lock:
                    state.total_success += 1
                state.add_log("warning", "清洗中文兜底", channel_name=fb_name, model=fb_model, status=200, latency_ms=fb_lat, detail="其他候选渠道均未产出更纯净回复，已剥离中文附注回传纯净目标语言")
                state.record_success(
                    fb_id,
                    fb_name,
                    fb_model,
                    fb_lat,
                    usage=fb_resp.get("usage"),
                    trimmed_count=fb_trim,
                    resp_headers=fb_hdrs,
                )
                extra_hdrs = self._localhost_cors_headers()
                extra_hdrs["X-Gateway-Channel"] = urllib.parse.quote(fb_name)
                extra_hdrs["X-Gateway-Model"] = urllib.parse.quote(fb_model, safe="/:@.-_")
                self._send_json(200, fb_resp, extra_headers=extra_hdrs)
                return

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

    start_background_retest_worker(state)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止 Free AI Gateway...")
    finally:
        stop_background_retest_worker(state)
        server.server_close()


if __name__ == "__main__":
    main()
