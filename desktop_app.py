# -*- coding: utf-8 -*-
"""
Free AI Gateway Desktop App - 原生桌面窗口 + 系统托盘常驻启动器
特点：
- 无黑框窗口运行（支持 --windowed 打包与 pythonw.exe 运行）
- Windows 下优先使用 pywebview (Edge WebView2) 内嵌原生桌面窗口；若源码运行未安装 pywebview，自动回退到独立 App 窗口 / 浏览器
- 纯 Python 标准库 ctypes 调用 Windows 原生系统托盘（零 pystray/Pillow 额外依赖），自带蓝青闪电图标
- 点击窗口右上角 × 自动最小化隐藏到右下角系统托盘，网关继续在后台稳定提供服务；只有右键托盘点「退出」并确认后才停止服务
- 单实例保护：已在后台运行时再次双击程序，自动唤出已有窗口并置顶，不报端口占用
- 完整保留 --no-browser / --headless / --port 命令行模式，兼容自动化测试与无界面运行
"""

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser

# 兼容 Windows 嵌入式 Python（._pth 隔离模式下不自动将脚本目录加入 sys.path）
_APP_DIR = os.path.dirname(os.path.abspath(__file__))
if _APP_DIR and _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import gateway


def _ensure_safe_stdio():
    """在 --windowed / pythonw.exe 无控制台环境下，防止 None stdout/stderr 导致写入异常。"""
    for attr in ("stdout", "stderr"):
        if getattr(sys, attr, None) is None:
            try:
                setattr(sys, attr, open(os.devnull, "w", encoding="utf-8"))
            except Exception:
                pass


def _parse_cli_args(argv: list) -> tuple:
    headless = ("--no-browser" in argv) or ("--headless" in argv)
    start_hidden = "--minimized" in argv or "--tray" in argv
    port_override = None
    for i, arg in enumerate(argv):
        if arg == "--port" and i + 1 < len(argv):
            try:
                cand = int(argv[i + 1])
                if 1 <= cand <= 65535:
                    port_override = cand
            except ValueError:
                pass
    return headless, start_hidden, port_override


def resolve_app_icon_path() -> str:
    """定位 app.ico 图标文件路径；若源码目录缺失，自动由内置 FAVICON_ICO 写入用户私有目录兜底。"""
    candidates = [
        os.path.join(gateway.BASE_DIR, "app.ico"),
        os.path.join(gateway.RESOURCE_DIR, "app.ico"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.ico"),
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    private_dir = os.path.join(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir(), "FreeAIGateway")
    fallback = os.path.join(private_dir, "app.ico")
    try:
        os.makedirs(private_dir, exist_ok=True)
        existing_ok = False
        if os.path.isfile(fallback):
            with open(fallback, "rb") as rf:
                existing_ok = rf.read() == gateway.FAVICON_ICO
        if not existing_ok:
            fd, tmp_ico = tempfile.mkstemp(prefix=".app.", suffix=".ico.tmp", dir=private_dir)
            try:
                with os.fdopen(fd, "wb") as wf:
                    wf.write(gateway.FAVICON_ICO)
                os.replace(tmp_ico, fallback)
            except BaseException:
                try:
                    os.unlink(tmp_ico)
                except OSError:
                    pass
                raise
        return fallback
    except Exception:
        return ""


def get_webview_storage_dir() -> str:
    """为 WebView2 分配独立用户数据目录，避免污染程序/配置目录。"""
    local_app = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    path = os.path.join(local_app, "FreeAIGateway", "webview2")
    os.makedirs(path, exist_ok=True)
    return path


def _is_pid_running(pid: int) -> bool:
    """检测指定 PID 是否仍存活（用于安全回收已退出实例遗留的 WebView2 session_<pid> 目录）。"""
    if pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return kernel32.GetLastError() == ERROR_ACCESS_DENIED
        try:
            exit_code = wintypes.DWORD(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return True
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _remove_dir_best_effort(path: str, retries: int = 3, delay_sec: float = 0.15) -> bool:
    """尽力清理指定 WebView2 会话目录（等待子进程释放文件句柄）。"""
    if not path or not os.path.isdir(path):
        return False
    for attempt in range(max(1, int(retries))):
        shutil.rmtree(path, ignore_errors=True)
        if not os.path.exists(path):
            return True
        if attempt + 1 < retries:
            time.sleep(delay_sec)
    return not os.path.exists(path)


def cleanup_stale_webview_sessions(base_dir: str = "", current_pid: int = 0) -> int:
    """启动或退出时清理非存活进程的 session_<pid> 临时目录，避免 WebView2 缓存目录无限累积。"""
    root = base_dir or get_webview_storage_dir()
    if not os.path.isdir(root):
        return 0
    keep_pid = int(current_pid or os.getpid())
    cleaned = 0
    try:
        entries = list(os.scandir(root))
    except OSError:
        return 0
    for entry in entries:
        if not entry.is_dir(follow_symlinks=False):
            continue
        name = entry.name
        if not name.startswith("session_"):
            continue
        pid_part = name[len("session_"):]
        if not pid_part.isdigit():
            continue
        pid_val = int(pid_part)
        if pid_val == keep_pid:
            continue
        if not _is_pid_running(pid_val):
            if _remove_dir_best_effort(entry.path, retries=1, delay_sec=0.0):
                cleaned += 1
    return cleaned


def _find_edge_or_chrome_exe() -> str:
    """供未安装 pywebview 时回退使用 --app 独立窗口模式。"""
    candidates = [
        os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "Application", "chrome.exe"),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return shutil.which("msedge") or shutil.which("chrome") or ""


def open_standalone_fallback_window(url: str):
    """未安装 pywebview 时，优先以 Edge/Chrome 无标签独立 App 窗口打开，其次回退系统默认浏览器。"""
    exe = _find_edge_or_chrome_exe()
    if exe and os.name == "nt":
        try:
            profile_dir = os.path.join(
                os.environ.get("LOCALAPPDATA") or tempfile.gettempdir(),
                "FreeAIGateway",
                "app_browser_profile",
            )
            os.makedirs(profile_dir, exist_ok=True)
            subprocess.Popen(
                [exe, f"--app={url}", f"--user-data-dir={profile_dir}", "--window-size=1220,820"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except Exception:
            pass
    webbrowser.open(url)


# ==============================================================================
# Windows 原生 Win32 辅助工具（纯标准库 ctypes，64 位安全）：
# 单实例互斥锁 / 剪贴板 / 弹窗 / 系统托盘图标与右键菜单
# ==============================================================================
if os.name == "nt":
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32")
    kernel32 = ctypes.WinDLL("kernel32")
    shell32 = ctypes.WinDLL("shell32")

    LRESULT = ctypes.c_ssize_t
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

    WM_DESTROY = 0x0002
    WM_NULL = 0x0000
    WM_APP = 0x8000
    WM_TRAYICON = WM_APP + 20
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205
    WM_CONTEXTMENU = 0x007B

    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002

    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004
    NIF_INFO = 0x00000010
    NIIF_INFO = 0x00000001

    IMAGE_ICON = 1
    LR_LOADFROMFILE = 0x00000010
    LR_DEFAULTSIZE = 0x00000040
    IDI_APPLICATION = 32512

    MF_STRING = 0x00000000
    MF_SEPARATOR = 0x00000800
    TPM_RIGHTBUTTON = 0x0002
    TPM_NONOTIFY = 0x0080
    TPM_RETURNCMD = 0x0100

    MB_OK = 0x00000000
    MB_YESNO = 0x00000004
    MB_ICONERROR = 0x00000010
    MB_ICONQUESTION = 0x00000020
    MB_ICONINFORMATION = 0x00000040
    MB_TOPMOST = 0x00040000
    IDYES = 6

    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002
    ERROR_ALREADY_EXISTS = 183

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HANDLE),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
        ]

    # 显式声明 64 位安全签名
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetLastError.argtypes = []
    kernel32.GetLastError.restype = wintypes.DWORD
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.restype = wintypes.HGLOBAL

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    user32.RegisterClassExW.restype = wintypes.ATOM
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, ctypes.c_void_p,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterWindowMessageW.restype = wintypes.UINT
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
    user32.LoadIconW.restype = wintypes.HICON
    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU
    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL
    user32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
    user32.SetMenuDefaultItem.restype = wintypes.BOOL
    user32.TrackPopupMenuEx.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.HWND, ctypes.c_void_p]
    user32.TrackPopupMenuEx.restype = wintypes.BOOL
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL
    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.GetCursorPos.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
    user32.MessageBoxW.restype = ctypes.c_int
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL


def win32_copy_clipboard(text: str) -> bool:
    """将文本写入 Windows 系统剪贴板（纯 ctypes，支持中文与长密钥）。"""
    if os.name != "nt":
        return False
    encoded = (str(text) + "\x00").encode("utf-16-le")
    if not user32.OpenClipboard(None):
        return False
    hmem = None
    try:
        user32.EmptyClipboard()
        hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not hmem:
            return False
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            return False
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            kernel32.GlobalUnlock(hmem)
        if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
            kernel32.GlobalFree(hmem)
            return False
        hmem = None  # 系统已接管内存所有权
        return True
    finally:
        user32.CloseClipboard()


def win32_message_box(title: str, text: str, flags: int = 0) -> int:
    if os.name != "nt":
        return 0
    return int(user32.MessageBoxW(None, text, title, flags))


class SingleInstanceLock:
    """按端口隔离的 Windows 单实例互斥锁；重复启动时自动唤醒已有实例的主窗口。"""

    def __init__(self, port: int):
        self.port = int(port)
        self.mutex_name = f"Local\\FreeAIGateway_Port_{self.port}"
        self.wnd_class = f"FreeAIGateway_TrayWnd_{self.port}"
        self.wakeup_msg_name = f"FreeAIGateway_Wakeup_{self.port}"
        self._handle = None

    def acquire_or_wakeup(self) -> bool:
        """返回 True 表示获取成功（本进程为主实例）；False 表示已有实例在运行并已发送唤醒消息。"""
        if os.name != "nt":
            return True
        handle = kernel32.CreateMutexW(None, False, self.mutex_name)
        last_err = kernel32.GetLastError()
        if handle and last_err == ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            self._signal_existing()
            return False
        self._handle = handle
        return True

    def _signal_existing(self):
        try:
            msg_id = user32.RegisterWindowMessageW(self.wakeup_msg_name)
            hwnd = user32.FindWindowW(self.wnd_class, None)
            if hwnd and msg_id:
                user32.PostMessageW(hwnd, msg_id, 0, 0)
        except Exception:
            pass

    def release(self):
        if os.name == "nt" and self._handle:
            try:
                kernel32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


class Win32TrayIcon:
    """纯 Python 标准库 ctypes 实现的 Windows 系统托盘图标与右键菜单（独立后台消息线程）。"""

    ID_SHOW = 1001
    ID_OPEN_BROWSER = 1002
    ID_COPY_URL = 1003
    ID_COPY_KEY = 1004
    ID_RESET_CD = 1005
    ID_OPEN_DIR = 1006
    ID_QUIT = 1099

    def __init__(
        self,
        wnd_class: str,
        wakeup_msg_name: str,
        tooltip: str,
        icon_path: str,
        on_show,
        on_open_browser,
        on_copy_url,
        on_copy_key,
        on_reset_cooldowns,
        on_open_dir,
        on_quit,
    ):
        self.wnd_class = wnd_class
        self.wakeup_msg_name = wakeup_msg_name
        self.tooltip = tooltip[:127]
        self.icon_path = icon_path
        self.on_show = on_show
        self.on_open_browser = on_open_browser
        self.on_copy_url = on_copy_url
        self.on_copy_key = on_copy_key
        self.on_reset_cooldowns = on_reset_cooldowns
        self.on_open_dir = on_open_dir
        self.on_quit = on_quit

        self._hwnd = None
        self._hicon = None
        self._own_icon = False
        self._wndproc_ref = None
        self._wm_taskbar_created = 0
        self._wm_wakeup = 0
        self._ready = threading.Event()
        self._thread = None

    def start(self):
        if os.name != "nt":
            return
        self._thread = threading.Thread(target=self._run_loop, name="Win32TrayThread", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3.0)

    def _load_hicon(self):
        if self.icon_path and os.path.isfile(self.icon_path):
            h = user32.LoadImageW(None, self.icon_path, IMAGE_ICON, 32, 32, LR_LOADFROMFILE | LR_DEFAULTSIZE)
            if h:
                self._own_icon = True
                return h
        self._own_icon = False
        return user32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))

    def _make_nid(self, flags: int, tip: str = "", info_title: str = "", info_text: str = "") -> "NOTIFYICONDATAW":
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = flags
        nid.uCallbackMessage = WM_TRAYICON
        nid.hIcon = self._hicon
        if tip:
            nid.szTip = tip[:127]
        if info_text:
            nid.szInfoTitle = info_title[:63]
            nid.szInfo = info_text[:255]
            nid.dwInfoFlags = NIIF_INFO
        return nid

    def _add_icon(self):
        if not self._hwnd:
            return
        nid = self._make_nid(NIF_MESSAGE | NIF_ICON | NIF_TIP, tip=self.tooltip)
        shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))

    def show_balloon(self, title: str, message: str):
        if os.name != "nt" or not self._hwnd:
            return
        try:
            nid = self._make_nid(NIF_INFO, info_title=title, info_text=message)
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
        except Exception:
            pass

    def _show_context_menu(self):
        hmenu = user32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            user32.AppendMenuW(hmenu, MF_STRING, self.ID_SHOW, "显示 Free AI Gateway 主窗口")
            user32.AppendMenuW(hmenu, MF_STRING, self.ID_OPEN_BROWSER, "在外部浏览器中打开管理页")
            user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, MF_STRING, self.ID_COPY_URL, "复制 API 地址 (Base URL)")
            user32.AppendMenuW(hmenu, MF_STRING, self.ID_COPY_KEY, "复制 Gateway API Key")
            user32.AppendMenuW(hmenu, MF_STRING, self.ID_RESET_CD, "重置全部渠道冷却")
            user32.AppendMenuW(hmenu, MF_STRING, self.ID_OPEN_DIR, "打开配置文件夹")
            user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, MF_STRING, self.ID_QUIT, "退出 Free AI Gateway")
            user32.SetMenuDefaultItem(hmenu, self.ID_SHOW, 0)

            pt = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(self._hwnd)
            cmd = user32.TrackPopupMenuEx(
                hmenu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                pt.x,
                pt.y,
                self._hwnd,
                None,
            )
            user32.PostMessageW(self._hwnd, WM_NULL, 0, 0)
        finally:
            user32.DestroyMenu(hmenu)

        if cmd == self.ID_SHOW:
            self._safe_async(self.on_show)
        elif cmd == self.ID_OPEN_BROWSER:
            self._safe_async(self.on_open_browser)
        elif cmd == self.ID_COPY_URL:
            self._safe_async(self.on_copy_url)
        elif cmd == self.ID_COPY_KEY:
            self._safe_async(self.on_copy_key)
        elif cmd == self.ID_RESET_CD:
            self._safe_async(self.on_reset_cooldowns)
        elif cmd == self.ID_OPEN_DIR:
            self._safe_async(self.on_open_dir)
        elif cmd == self.ID_QUIT:
            self._safe_async(self.on_quit)

    @staticmethod
    def _safe_async(fn):
        if fn:
            threading.Thread(target=fn, daemon=True).start()

    def _wnd_proc(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAYICON:
            ev = lparam & 0xFFFF
            if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                self._safe_async(self.on_show)
                return 0
            if ev in (WM_RBUTTONUP, WM_CONTEXTMENU):
                self._show_context_menu()
                return 0
        elif self._wm_wakeup and msg == self._wm_wakeup:
            self._safe_async(self.on_show)
            return 0
        elif self._wm_taskbar_created and msg == self._wm_taskbar_created:
            self._add_icon()
            return 0
        elif msg == WM_DESTROY:
            try:
                nid = self._make_nid(0)
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            except Exception:
                pass
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _run_loop(self):
        hinst = kernel32.GetModuleHandleW(None)
        self._wm_taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")
        self._wm_wakeup = user32.RegisterWindowMessageW(self.wakeup_msg_name)
        self._wndproc_ref = WNDPROC(self._wnd_proc)
        self._hicon = self._load_hicon()

        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.hIcon = self._hicon
        wc.hIconSm = self._hicon
        wc.lpszClassName = self.wnd_class
        user32.RegisterClassExW(ctypes.byref(wc))

        self._hwnd = user32.CreateWindowExW(
            0, self.wnd_class, "FreeAIGatewayTray", 0,
            0, 0, 0, 0, None, None, hinst, None,
        )
        if self._hwnd:
            self._add_icon()
        self._ready.set()

        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        if self._own_icon and self._hicon:
            try:
                user32.DestroyIcon(self._hicon)
            except Exception:
                pass
            self._hicon = None

    def stop(self):
        if os.name != "nt":
            return
        hwnd = self._hwnd
        if hwnd:
            try:
                nid = self._make_nid(0)
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            except Exception:
                pass
            try:
                user32.PostMessageW(hwnd, WM_DESTROY, 0, 0)
            except Exception:
                pass
            self._hwnd = None


class DesktopAppController:
    """协调网关 HTTP 服务、原生 WebView2 窗口与系统托盘生命周期。"""

    def __init__(self, state: gateway.GatewayState, server: gateway.ThreadingHTTPServer, port: int, single_lock: SingleInstanceLock):
        self.state = state
        self.server = server
        self.port = port
        self.single_lock = single_lock
        self.base_admin_url = f"http://{gateway.LOOPBACK_HOST}:{port}/"
        self.api_base_url = f"http://{gateway.LOOPBACK_HOST}:{port}/v1"
        self.icon_path = resolve_app_icon_path()
        self.window = None
        self.tray = None
        self.quitting = threading.Event()
        self._notified_hide = False
        self._quit_dialog_open = threading.Lock()

    def build_launch_url(self) -> str:
        """每次打开窗口或浏览器时签发一次性短时引导码，绝不把永久 admin_token 暴露在命令行或浏览器历史中。"""
        code = self.state.issue_admin_bootstrap_code()
        return f"{self.base_admin_url}#bootstrap={code}"

    def show_main_window(self):
        if self.quitting.is_set():
            return
        if self.window is not None:
            try:
                self.window.show()
                self.window.restore()
                try:
                    self.window.on_top = True
                    self.window.on_top = False
                except Exception:
                    pass
                try:
                    self.window.focus()
                except Exception:
                    pass
            except Exception:
                pass
        else:
            open_standalone_fallback_window(self.build_launch_url())

    def open_in_external_browser(self):
        webbrowser.open(self.build_launch_url())

    def copy_api_url(self):
        if win32_copy_clipboard(self.api_base_url) and self.tray:
            self.tray.show_balloon("Free AI Gateway", f"已复制 API 地址：{self.api_base_url}")

    def copy_gateway_key(self):
        with self.state.lock:
            gw_key = self.state.config.get("gateway_api_key", "")
        if gw_key and win32_copy_clipboard(gw_key) and self.tray:
            self.tray.show_balloon("Free AI Gateway", "已复制 Gateway API Key 到剪贴板")

    def reset_all_cooldowns(self):
        self.state.reset_cooldowns("")
        if self.tray:
            self.tray.show_balloon("Free AI Gateway", "已重置全部渠道冷却状态")

    def open_config_dir(self):
        try:
            if os.name == "nt":
                os.startfile(gateway.BASE_DIR)
        except Exception:
            pass

    def request_quit(self):
        if self.quitting.is_set():
            return
        if not self._quit_dialog_open.acquire(blocking=False):
            return
        try:
            if os.name == "nt":
                ans = win32_message_box(
                    "退出 Free AI Gateway",
                    "确定要彻底退出 Free AI Gateway 吗？\n\n退出后本机 AI 网关将停止运行，聊天软件将无法继续调用。",
                    MB_YESNO | MB_ICONQUESTION | MB_TOPMOST,
                )
                if ans != IDYES:
                    return
            self.shutdown_now()
        finally:
            self._quit_dialog_open.release()

    def shutdown_now(self):
        if self.quitting.is_set():
            return
        try:
            self.state.add_log("info", "网关正常退出", detail="收到退出或更新重启指令，正在安全停止本地服务")
        except Exception:
            pass
        self.quitting.set()
        if self.tray:
            self.tray.stop()
        if self.window is not None:
            try:
                self.window.destroy()
            except Exception:
                pass
        try:
            self.server.shutdown()
        except Exception:
            pass

    def on_window_closing(self):
        """拦截右上角关闭按钮：默认最小化隐藏到系统托盘，只有用户确认退出才关闭。"""
        if self.quitting.is_set():
            return True
        if self.window is not None:
            # 异步调度隐藏，避免在 WinForms FormClosing 同步回调里重入 Invoke
            threading.Timer(0.05, self._hide_window_safe).start()
        if not self._notified_hide and self.tray:
            self._notified_hide = True
            self.tray.show_balloon(
                "Free AI Gateway 已在后台继续运行",
                "程序已收起至右下角系统托盘，点击图标可随时重新打开管理界面。",
            )
        return False

    def _hide_window_safe(self):
        if not self.quitting.is_set() and self.window is not None:
            try:
                self.window.hide()
            except Exception:
                pass


def _is_windows_dark_mode() -> bool:
    """检测 Windows 系统应用浅色/深色主题设置（AppsUseLightTheme == 0 表示深色模式）。"""
    if os.name != "nt":
        return False
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return int(val) == 0
    except Exception:
        return False


def _apply_win32_dark_titlebar_if_needed(window_title: str):
    """在 Windows 10/11 深色模式下为原生窗口标题栏启用沉浸式深色边框（失败静默跳过，绝不影响运行）。"""
    if os.name != "nt" or not _is_windows_dark_mode():
        return
    try:
        hwnd = ctypes.windll.user32.FindWindowW(None, str(window_title or ""))
        if not hwnd:
            return
        dwmapi = ctypes.windll.dwmapi
        val = ctypes.c_int(1)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win11/Win10 20H1+ & 1903+)
            res = dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd),
                ctypes.c_uint(attr),
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
            if res == 0:
                break
    except Exception:
        pass


def _serve_http_supervised(server: gateway.ThreadingHTTPServer, state: gateway.GatewayState, quitting_event: threading.Event):
    """守护 HTTP 网关监听循环：意外异常时脱敏记录日志并按指数退避恢复，底层监听已关闭时安全退出避免日志刷屏。"""
    backoff_sec = 1.0
    while not quitting_event.is_set():
        try:
            server.serve_forever()
            break
        except Exception as e:
            if quitting_event.is_set():
                break
            sock_closed = False
            try:
                if hasattr(server, "fileno") and server.fileno() < 0:
                    sock_closed = True
            except Exception:
                sock_closed = True
            safe_err = gateway.sanitize_error_text(gateway.redact_host_paths(str(e)), 180)
            try:
                if sock_closed:
                    state.add_log("error", "网关监听异常", detail=f"底层监听套接字已关闭，停止监听循环: {safe_err}")
                else:
                    state.add_log("error", "网关监听异常", detail=f"HTTP 服务线程捕获异常并将在 {int(backoff_sec)} 秒后自动恢复: {safe_err}")
            except Exception:
                pass
            if sock_closed:
                break
            quitting_event.wait(backoff_sec)
            backoff_sec = min(15.0, backoff_sec * 2.0)


def _run_desktop_ui_loop(
    ctrl: DesktopAppController,
    state: gateway.GatewayState,
    tray,
    start_hidden: bool,
    webview_mod=None,
    webview_import_err: str = "",
) -> str:
    """
    运行原生桌面窗口并在任何非主动退出情况下保持右下角系统托盘 7x24 保活：
    - 若 WebView2 初始化失败（缺少运行库 / 被安全软件拦截）：写入清晰诊断日志并切换独立浏览器窗口 + 托盘保活；
    - 若 WebView2 运行中途因 Edge/WebView2 自动更新或渲染器崩溃而意外退出：绝不顺带关闭 HTTP 网关，
      立即写入诊断日志并自动转入右下角托盘继续 7x24 提供服务！
    返回本次创建的 session_storage 路径以便退出清理。
    """
    session_storage = ""
    started_native = False
    fallback_reason = ""

    if webview_mod is None and webview_import_err:
        safe_imp = gateway.sanitize_error_text(gateway.redact_host_paths(str(webview_import_err)), 180)
        fallback_reason = f"pywebview 模块加载失败: {safe_imp}"
    elif webview_mod is not None:
        try:
            webview_root = get_webview_storage_dir()
            cleanup_stale_webview_sessions(webview_root)
            session_storage = os.path.join(webview_root, f"session_{os.getpid()}")
            webview_mod.settings["ALLOW_DOWNLOADS"] = True
            webview_mod.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
            win_title = f"Free AI Gateway v{gateway.APP_VERSION}"
            bg_color = "#0f172a" if _is_windows_dark_mode() else "#f4f6fb"
            win = webview_mod.create_window(
                title=win_title,
                url=ctrl.build_launch_url(),
                width=1240,
                height=840,
                min_size=(920, 620),
                hidden=start_hidden,
                text_select=True,
                background_color=bg_color,
            )
            ctrl.window = win
            win.events.closing += ctrl.on_window_closing
            if hasattr(win.events, "shown"):
                try:
                    win.events.shown += lambda: threading.Timer(
                        0.15, lambda: _apply_win32_dark_titlebar_if_needed(win_title)
                    ).start()
                except Exception:
                    pass
            started_native = True
            webview_mod.start(
                gui="edgechromium",
                debug=False,
                private_mode=True,
                storage_path=session_storage,
                icon=ctrl.icon_path or None,
            )
        except Exception as e:
            ctrl.window = None
            started_native = False
            safe_e = gateway.sanitize_error_text(gateway.redact_host_paths(str(e)), 180)
            fallback_reason = f"WebView2 桌面窗口启动失败: {safe_e}"

    if not ctrl.quitting.is_set():
        ctrl.window = None
        if started_native:
            # 关键修复：WebView2 在用户未点「退出」时意外返回（例如微软 Edge/WebView2 后台静默更新），
            # 绝不连带关闭 HTTP 网关，自动转入系统托盘继续 7x24 保活！
            state.add_log(
                "warning",
                "桌面窗口意外退出",
                detail="内嵌桌面窗口已关闭或被系统更新重启，网关已自动转入右下角托盘继续 7x24 运行（点击托盘图标可重新打开管理页）",
            )
            if tray is not None:
                tray.show_balloon(
                    f"Free AI Gateway v{gateway.APP_VERSION} 仍在后台运行",
                    "桌面窗口因系统更新或异常关闭，AI 网关已自动在右下角托盘继续保活。",
                )
        else:
            if fallback_reason:
                state.add_log(
                    "warning",
                    "桌面窗口初始化回退",
                    detail=f"{fallback_reason}；已切换为独立浏览器窗口并在系统托盘持续保活",
                )
            if not start_hidden:
                open_standalone_fallback_window(ctrl.build_launch_url())
            if tray is not None:
                tray.show_balloon(
                    f"Free AI Gateway v{gateway.APP_VERSION} 已在托盘运行",
                    "点击右下角图标可随时打开管理界面；程序将在后台持续提供服务。",
                )
        while not ctrl.quitting.is_set():
            ctrl.quitting.wait(0.3)

    return session_storage


def run_desktop_app(argv=None):
    _ensure_safe_stdio()
    gateway.configure_console_output()
    args = list(sys.argv[1:] if argv is None else argv)
    headless, start_hidden, port_override = _parse_cli_args(args)

    state = gateway.GatewayState(gateway.CONFIG_PATH, gateway.USAGE_PATH)
    port = port_override or gateway._validate_port(state.config.get("port", 18080), 18080)

    # 无头 / 自动化测试模式：完全跳过单实例弹窗、托盘与 WebView，直接提供纯 HTTP 网关服务
    if headless or os.name != "nt":
        handler_cls = gateway.make_handler_class(state)
        try:
            server = gateway.ThreadingHTTPServer((gateway.LOOPBACK_HOST, port), handler_cls)
        except OSError as e:
            print(f"[错误] 无法监听 {gateway.LOOPBACK_HOST}:{port}: {e}", file=sys.stderr)
            sys.exit(1)
        state.register_shutdown_callback(lambda: threading.Thread(target=server.shutdown, daemon=True).start())
        gateway.start_background_retest_worker(state)
        gateway.start_background_update_check(state)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            gateway.stop_background_retest_worker(state)
            server.server_close()
        return

    # 桌面模式：单实例检测，已运行时直接把旧窗口置顶
    single_lock = SingleInstanceLock(port)
    if not single_lock.acquire_or_wakeup():
        return

    handler_cls = gateway.make_handler_class(state)
    try:
        server = gateway.ThreadingHTTPServer((gateway.LOOPBACK_HOST, port), handler_cls)
    except OSError as e:
        single_lock.release()
        win32_message_box(
            "Free AI Gateway 启动失败",
            f"无法监听本机端口 {gateway.LOOPBACK_HOST}:{port}（端口可能已被其他程序占用）。\n\n错误详情：{e}",
            MB_OK | MB_ICONERROR | MB_TOPMOST,
        )
        sys.exit(1)

    ctrl = DesktopAppController(state, server, port, single_lock)
    state.register_shutdown_callback(ctrl.shutdown_now)
    server_thread = threading.Thread(
        target=_serve_http_supervised,
        args=(server, state, ctrl.quitting),
        name="GatewayHTTPThread",
        daemon=True,
    )
    server_thread.start()
    gateway.start_background_retest_worker(state)
    gateway.start_background_update_check(state)

    tray = Win32TrayIcon(
        wnd_class=single_lock.wnd_class,
        wakeup_msg_name=single_lock.wakeup_msg_name,
        tooltip=f"Free AI Gateway v{gateway.APP_VERSION} · {gateway.LOOPBACK_HOST}:{port}",
        icon_path=ctrl.icon_path,
        on_show=ctrl.show_main_window,
        on_open_browser=ctrl.open_in_external_browser,
        on_copy_url=ctrl.copy_api_url,
        on_copy_key=ctrl.copy_gateway_key,
        on_reset_cooldowns=ctrl.reset_all_cooldowns,
        on_open_dir=ctrl.open_config_dir,
        on_quit=ctrl.request_quit,
    )
    ctrl.tray = tray
    tray.start()

    session_storage = ""
    try:
        webview_mod = None
        webview_import_err = ""
        try:
            import webview as _webview
            webview_mod = _webview
        except Exception as e:
            webview_mod = None
            webview_import_err = str(e)

        session_storage = _run_desktop_ui_loop(
            ctrl,
            state,
            tray,
            start_hidden=start_hidden,
            webview_mod=webview_mod,
            webview_import_err=webview_import_err,
        )
    finally:
        ctrl.quitting.set()
        gateway.stop_background_retest_worker(state)
        tray.stop()
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
        if session_storage:
            _remove_dir_best_effort(session_storage, retries=4, delay_sec=0.15)
        single_lock.release()


if __name__ == "__main__":
    run_desktop_app()
