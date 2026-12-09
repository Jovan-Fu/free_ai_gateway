"""Offline unit tests for desktop_app.py (runs without requiring pywebview or an interactive display)."""
import ctypes
import importlib.util
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location("tested_desktop_app", ROOT / "desktop_app.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


class DesktopAppTests(unittest.TestCase):
    def test_parse_cli_args(self):
        self.assertEqual(d._parse_cli_args([]), (False, False, None))
        self.assertEqual(d._parse_cli_args(["--no-browser", "--port", "18189"]), (True, False, 18189))
        self.assertEqual(d._parse_cli_args(["--headless", "--minimized", "--port", "bad"]), (True, True, None))
        self.assertEqual(d._parse_cli_args(["--port", "0"]), (False, False, None))
        self.assertEqual(d._parse_cli_args(["--port", "70000"]), (False, False, None))
        self.assertEqual(d._parse_cli_args(["--tray"]), (False, True, None))

    def test_launch_url_uses_one_time_bootstrap_not_permanent_token(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            state = d.gateway.GatewayState(str(p / "config.json"), str(p / "usage.json"))
            ctrl = d.DesktopAppController(state, mock.Mock(), 19992, d.SingleInstanceLock(19992))
            u1 = ctrl.build_launch_url()
            u2 = ctrl.build_launch_url()
            self.assertNotIn(state.config["admin_token"], u1)
            self.assertIn("#bootstrap=bst-", u1)
            self.assertNotEqual(u1, u2)
            code1 = u1.split("#bootstrap=", 1)[1]
            self.assertEqual(state.exchange_admin_bootstrap_code(code1), state.config["admin_token"])
            self.assertEqual(state.exchange_admin_bootstrap_code(code1), "")

    def test_resolve_app_icon_path_returns_valid_ico(self):
        ico_path = d.resolve_app_icon_path()
        self.assertTrue(os.path.isfile(ico_path))
        data = pathlib.Path(ico_path).read_bytes()
        self.assertTrue(data.startswith(b"\x00\x00\x01\x00"))

    def test_closing_hides_to_tray_until_quitting(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            state = d.gateway.GatewayState(str(p / "config.json"), str(p / "usage.json"))
            fake_server = mock.Mock()
            fake_lock = d.SingleInstanceLock(19991)
            ctrl = d.DesktopAppController(state, fake_server, 19991, fake_lock)
            ctrl.window = mock.Mock()
            ctrl.tray = mock.Mock()

            # Clicking X cancels close and schedules hide + one-time balloon
            with mock.patch.object(d.threading, "Timer") as timer_cls:
                self.assertFalse(ctrl.on_window_closing())
                timer_cls.assert_called_once()
                timer_cls.return_value.start.assert_called_once()
            ctrl.tray.show_balloon.assert_called_once()

            # Second close click does not spam balloon again
            with mock.patch.object(d.threading, "Timer"):
                self.assertFalse(ctrl.on_window_closing())
            self.assertEqual(ctrl.tray.show_balloon.call_count, 1)

            # Once shutdown_now() runs, closing returns True so window destroys cleanly
            ctrl.shutdown_now()
            self.assertTrue(ctrl.on_window_closing())
            ctrl.tray.stop.assert_called_once()
            ctrl.window.destroy.assert_called_once()
            fake_server.shutdown.assert_called_once()

    def test_import_succeeds_on_non_windows_without_wintypes(self):
        real_import = __import__
        def block_wintypes(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "ctypes.wintypes" or (name == "ctypes" and "wintypes" in (fromlist or ())):
                raise ValueError("_type_ 'v' not supported")
            return real_import(name, globals, locals, fromlist, level)

        posix_spec = importlib.util.spec_from_file_location("tested_desktop_app_posix", ROOT / "desktop_app.py")
        posix_mod = importlib.util.module_from_spec(posix_spec)
        with mock.patch.object(os, "name", "posix"), mock.patch("builtins.__import__", side_effect=block_wintypes):
            posix_spec.loader.exec_module(posix_mod)
            self.assertEqual(posix_mod._parse_cli_args(["--headless"]), (True, False, None))
            self.assertTrue(posix_mod.SingleInstanceLock(19999).acquire_or_wakeup())
            self.assertFalse(posix_mod.win32_copy_clipboard("test"))

    @unittest.skipUnless(os.name == "nt", "Windows-only Win32 tray and mutex checks")
    def test_win32_single_instance_mutex_and_structs(self):
        self.assertGreater(ctypes.sizeof(d.NOTIFYICONDATAW), 400)
        self.assertGreater(ctypes.sizeof(d.WNDCLASSEXW), 40)
        lock1 = d.SingleInstanceLock(59123)
        lock2 = d.SingleInstanceLock(59123)
        try:
            self.assertTrue(lock1.acquire_or_wakeup())
            with mock.patch.object(lock2, "_signal_existing") as sig:
                self.assertFalse(lock2.acquire_or_wakeup())
                sig.assert_called_once()
        finally:
            lock1.release()
            lock2.release()
        # After releasing lock1, acquiring again succeeds
        lock3 = d.SingleInstanceLock(59123)
        try:
            self.assertTrue(lock3.acquire_or_wakeup())
        finally:
            lock3.release()

    def test_cleanup_stale_webview_sessions_removes_dead_pids_only(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cur_pid = os.getpid()
            live_dir = root / f"session_{cur_pid}"
            stale_dir = root / "session_999991"
            other_dir = root / "EBWebView"
            for folder in (live_dir, stale_dir, other_dir):
                folder.mkdir()
                (folder / "dummy.dat").write_text("x", encoding="utf-8")

            with mock.patch.object(d, "_is_pid_running", side_effect=lambda p: p == cur_pid):
                removed = d.cleanup_stale_webview_sessions(str(root), current_pid=cur_pid)

            self.assertEqual(removed, 1)
            self.assertTrue(live_dir.is_dir())
            self.assertFalse(stale_dir.exists())
            self.assertTrue(other_dir.is_dir())


if __name__ == "__main__":
    unittest.main(verbosity=2)
