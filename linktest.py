"""LinkTest - a friendly window around iperf3.

Run `python linktest.py`. It starts a tiny local web server on 127.0.0.1 and
shows the UI in its own native window (pywebview: WebView2 on Windows, Qt on
Linux). The app exits when the last window closes. `--browser` opens a normal
browser tab instead (no third-party packages needed), `--no-open` just serves.
All the iperf3 work is in iperf_runner.py; the bundled iperf3 lives in bin/.
"""
from __future__ import annotations

import argparse
import base64
import json
import mimetypes
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import iperf_runner as ir
import nettools as nt
import pcaptool as pc
import wifiscan as ws

APP_NAME = "LinkTest"
VERSION = "0.16.2"
IS_WIN = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")
IS_MAC = sys.platform == "darwin"
WINDOW_SIZE = (1160, 940)
WINDOW_MIN = (820, 600)
HEARTBEAT_GRACE = 90  # browser mode only: seconds without a heartbeat before closing
UPDATE_CHECK_EVERY = 30 * 60   # while running, so the Update now button shows up
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_BUILD_INFO: dict | None = None


def resource_dir() -> str:
    """Where ui/ and assets/ live (PyInstaller unpacks data files under sys._MEIPASS)."""
    return ir.resource_dir()


def state_dir() -> str:
    if IS_WIN:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        d = os.path.join(base, APP_NAME)
    elif sys.platform == "darwin":
        d = os.path.expanduser(f"~/Library/Application Support/{APP_NAME}")
    else:
        d = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
                         APP_NAME.lower())
    os.makedirs(d, exist_ok=True)
    return d


def _git(cwd: str, *args: str) -> str:
    try:
        r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=15,
                           creationflags=NO_WINDOW)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def build_info() -> dict:
    """Which commit this LinkTest is and where its source and build Python are (for updates).

    A built executable carries build_info.json (written by build.py); from source it is read from git."""
    global _BUILD_INFO
    if _BUILD_INFO is None:
        if getattr(sys, "frozen", False):
            info = read_json(os.path.join(resource_dir(), "build_info.json"), {})
            info = info if isinstance(info, dict) else {}
            info["frozen"] = True
        else:
            here = os.path.dirname(os.path.abspath(__file__))
            info = {"commit": _git(here, "rev-parse", "HEAD"), "branch": _git(here, "rev-parse", "--abbrev-ref", "HEAD"),
                    "source": here, "python": sys.executable, "frozen": False}
        _BUILD_INFO = info
    return _BUILD_INFO


def read_clipboard() -> str:
    """Text on the system clipboard, for the right-click Paste in text fields (the web view's own
    menu is off outside debug mode, and a page cannot read the clipboard without a prompt)."""
    if IS_WIN:
        import ctypes
        from ctypes import wintypes
        u32, k32 = ctypes.windll.user32, ctypes.windll.kernel32
        u32.GetClipboardData.restype = wintypes.HANDLE
        k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        k32.GlobalLock.restype = wintypes.LPVOID
        k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        for _ in range(10):               # another program may hold it for a moment
            if u32.OpenClipboard(None):
                break
            time.sleep(0.03)
        else:
            return ""
        try:
            h = u32.GetClipboardData(13)  # CF_UNICODETEXT
            if not h:
                return ""
            ptr = k32.GlobalLock(h)
            try:
                return ctypes.wstring_at(ptr) if ptr else ""
            finally:
                k32.GlobalUnlock(h)
        finally:
            u32.CloseClipboard()
    cmds = [["pbpaste"]] if IS_MAC else [["wl-paste", "--no-newline"], ["xclip", "-o", "-selection", "clipboard"],
                                         ["xsel", "-ob"]]
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=3)
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0:
            return r.stdout.decode("utf-8", errors="replace")
    return ""


def clean_env() -> dict:
    """os.environ without what the PyInstaller bootloader added, for programs we start.

    A frozen LinkTest's _PYI_* variables and LD_LIBRARY_PATH point at its own unpack folder,
    which is deleted when it exits; another LinkTest started with them refuses to run."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("_PYI") and k != "_MEIPASS2"}
    for var in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
        orig = env.pop(var + "_ORIG", None)
        if orig is not None:
            env[var] = orig
        elif getattr(sys, "frozen", False):
            env.pop(var, None)
    return env


def downloads_dir() -> str:
    d = os.path.join(os.path.expanduser("~"), "Downloads")
    return d if os.path.isdir(d) else os.path.expanduser("~")


def read_json(path: str, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path: str, data) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


# ----------------------------------------------------------------------------
# Application state shared by all request handlers
# ----------------------------------------------------------------------------
class App:
    def __init__(self, windowed: bool):
        self.state_dir = state_dir()
        self.settings_path = os.path.join(self.state_dir, "settings.json")
        self.history_path = os.path.join(self.state_dir, "history.json")
        self.settings = read_json(self.settings_path, {})
        self.history = read_json(self.history_path, [])
        if not isinstance(self.history, list):
            self.history = []
        self.lock = threading.Lock()
        self.runner = ir.Runner()
        self.runner.on_result = self._on_result
        self.windowed = windowed
        self.windows: list = []          # live pywebview windows
        self.hidden: list = []           # windows hidden to the tray
        self.win_state: dict = {}        # window -> its geometry state ({"maximized": bool, ...})
        self.tray = None
        self._quitting = False
        self.update_info: dict | None = None
        self.update_progress: dict | None = None   # in-app (release) update: phase, done, total, error
        self.update_prompted = False     # the launch prompt was answered (once per launch, all windows)
        self._update_lock = threading.Lock()
        self.url = ""
        self.last_heartbeat = None
        self.server: ThreadingHTTPServer | None = None
        self.started = time.time()
        self._shutting_down = False
        self._iperf_cache = None
        self._iperf_cache_key = None
        self._firewall = None
        self._firewall_checked = False
        # Network tools
        self.pinger = nt.make_pinger()
        self.netinfo = nt.NetInfo()
        self.vendors = nt.MacVendors()
        self.dns = nt.DnsClient(self.netinfo)
        self.scanner = nt.Scanner(self.pinger, self.netinfo, self.dns, self.vendors)
        self.monitor = nt.PingMonitor(self.pinger, os.path.join(self.state_dir, "pings"),
                                      self.settings, self.save_settings, dns=self.dns)
        self.capture = pc.CaptureSession(self.state_dir, VERSION, self.settings, self.save_settings, self.netinfo,
                                         os.path.abspath(__file__))
        self.wifi = ws.WifiScanner(self.vendors)

    # -- iperf3 discovery ----------------------------------------------------
    def iperf_info(self, refresh: bool = False) -> dict:
        custom = self.settings.get("iperfPath") or None
        path = ir.find_iperf(self.state_dir, custom)
        key = (path, os.path.getmtime(path) if path else None)
        if not refresh and self._iperf_cache and self._iperf_cache_key == key:
            return self._iperf_cache
        info = {"found": False, "path": path, "version": None, "features": {},
                "searched": ir.candidate_paths(self.state_dir, custom), "customPath": custom,
                "bundled": ir.bundled_iperf_path()}
        if path:
            problem = ir.companions_ok(path)
            ver = None if problem else ir.iperf_version(path)
            if ver:
                info.update(found=True, version=ver[0], features=ir.features_for(ver[1]))
            else:
                info["error"] = problem or "iperf3 was found but would not start."
        self._iperf_cache, self._iperf_cache_key = info, key
        return info

    def firewall_backend(self) -> str | None:
        if not self._firewall_checked:
            self._firewall = ir.firewall_backend()
            self._firewall_checked = True
        return self._firewall

    # -- persistence ---------------------------------------------------------
    def save_settings(self):
        write_json(self.settings_path, self.settings)

    def save_history(self):
        write_json(self.history_path, self.history[-300:])

    def _on_result(self, summary: dict):
        """Runner callback: store a finished test in history."""
        intervals = []
        for e in reversed(self.runner.since(0)):
            if e["type"] == "start":
                break
            if e["type"] == "interval" and not e.get("omitted"):
                intervals.append({k: e.get(k) for k in
                                  ("t0", "t1", "bps", "bytes", "retransmits", "jitter_ms",
                                   "lost_packets", "packets", "lost_percent", "reverse")
                                  if e.get(k) is not None})
        intervals.reverse()
        entry = {
            "id": uuid.uuid4().hex[:12], "ts": time.time(),
            "mode": self.runner.mode, "opts": self.runner.opts, "cmd": self.runner.cmd,
            "summary": summary, "intervals": intervals,
            "iperfVersion": (self._iperf_cache or {}).get("version"),
            "host": socket.gethostname(),
        }
        with self.lock:
            self.history.append(entry)
            self.save_history()

    # -- native window helpers -------------------------------------------------
    def on_window_closed(self, win):
        try:
            self.windows.remove(win)
        except ValueError:
            pass
        if win in self.hidden:
            self.hidden.remove(win)
        self.win_state.pop(win, None)
        # The last visible window was closed while others sit in the tray: closing means quit
        # unless "keep running in the tray" is on.
        if (self.windows and not self._quitting and all(w in self.hidden for w in self.windows)
                and not (self.tray_ok() and self.settings.get("trayClose"))):
            threading.Thread(target=self.quit, daemon=True).start()

    def request_new_window(self) -> bool:
        if not self.windowed or not self.url:
            return False
        if self.hidden:   # started again while in the tray: bring the window back
            self.show_windows()
            return True
        open_native_window(self, self.url)
        return True

    # -- tray ------------------------------------------------------------------
    def tray_ok(self) -> bool:
        return bool(self.tray and self.tray.ok)

    def start_tray(self) -> None:
        try:
            import tray as tr
        except Exception:
            if self.hidden:   # started with --tray but there is no tray: show the window
                self.show_windows()
            return
        png = os.path.join(resource_dir(), "assets", "linktest.ico" if IS_WIN else "linktest.png")
        import autostart
        toggles = [("Start with Windows" if IS_WIN else "Start at login", autostart.enabled, self.set_autostart,
                    autostart.supported),
                   ("Close to tray", lambda: bool(self.settings.get("trayClose")), self.set_tray_close, lambda: True)]
        t = tr.Tray(png if os.path.isfile(png) else None, self.show_windows, self.start_update, self.quit,
                    self.tray_update_label, toggles)
        self.tray = t
        if t.start():
            t.set_title(f"{APP_NAME} {VERSION}")
        elif self.hidden:
            self.show_windows()

    def set_autostart(self, on: bool) -> None:
        import autostart
        autostart.set_enabled(on)
        if self.tray:
            self.tray.refresh()

    def set_tray_close(self, on: bool) -> None:
        self.settings["trayClose"] = bool(on)
        self.save_settings()
        if self.tray:
            self.tray.refresh()

    def tray_update_label(self) -> str | None:
        if self.update_mode()[0] is None:
            return None
        info = self.update_info or {}
        if info.get("available"):
            return f"Update LinkTest ({info.get('latestVersion') or 'new version'} available)"
        return "Update LinkTest"

    def hide_window(self, win) -> None:
        try:
            win.hide()
        except Exception:
            return
        if win not in self.hidden:
            self.hidden.append(win)
        if not self.settings.get("trayHintShown") and self.tray:
            self.tray.notify("LinkTest is still running here. Click the icon to open it again"
                             + ("; right-click for Update and Quit." if self.tray.has_menu else "."))
            self.settings["trayHintShown"] = True
            self.save_settings()

    def show_windows(self) -> None:
        if not self.windowed:
            webbrowser.open(self.url)
            return
        wins = list(self.hidden) or self.windows[-1:]
        self.hidden = []
        if not wins and self.url:
            open_native_window(self, self.url)
            return
        for w in wins:
            try:
                w.show()
                # Back the way it went into the tray: restore() would turn a maximized window into
                # a normal one (and that would then be saved for the next launch).
                if self.win_state.get(w, {}).get("maximized"):
                    w.maximize()
                else:
                    w.restore()
            except Exception:
                pass

    def on_minimized(self, win) -> None:
        if self.tray_ok() and self.settings.get("trayMinimize", True):
            self.hide_window(win)

    def on_closing(self, win):
        """Close to the tray (if chosen) when this is the last visible window."""
        if self._quitting or not self.tray_ok() or not self.settings.get("trayClose"):
            return None
        visible = [w for w in self.windows if w not in self.hidden]
        if visible != [win]:
            return None
        threading.Thread(target=self.hide_window, args=(win,), daemon=True).start()
        return False

    def quit(self) -> None:
        """Quit for real (tray menu, Settings)."""
        self._quitting = True
        if self.windowed and self.windows:
            for w in list(self.windows):
                try:
                    w.destroy()
                except Exception:
                    pass
            threading.Timer(15.0, lambda: os._exit(0)).start()   # never hang an update on a stuck window
        else:
            self.shutdown()

    # -- updates -----------------------------------------------------------------
    def update_mode(self) -> tuple[str | None, str]:
        """("release", "") for every built copy: updates are the ready-made GitHub releases,
        downloaded and swapped in by LinkTest itself (selfupdate.py). Running from source has no
        exe to swap: (None, why)."""
        if getattr(sys, "frozen", False):
            return "release", ""
        return None, "LinkTest is running from source (python linktest.py): update it with git pull."

    def check_update(self, force: bool = False) -> dict:
        mode, why = self.update_mode()
        if mode is None:
            return {"error": why}
        with self._update_lock:
            info = self.update_info
            if info and not force and time.time() - info.get("checkedAt", 0) < 600:
                return info
            import selfupdate
            info = selfupdate.check(VERSION, ir.plat_tag())
            info["checkedAt"] = time.time()
            self.update_info = info
        if self.tray:
            self.tray.refresh()
        return info

    def start_update(self) -> dict:
        mode, why = self.update_mode()
        if mode is None:
            if self.tray:
                self.tray.notify(why)
            return {"error": why}
        return self.start_release_update()

    def start_release_update(self) -> dict:
        """Download the GitHub release, swap the executable and restart, all inside LinkTest."""
        if (self.update_progress or {}).get("phase") in ("download", "install", "restart"):
            return {"ok": True, "inApp": True}
        info = self.update_info or {}
        if not info.get("asset") or info.get("error"):
            info = self.check_update(force=True)
        if info.get("error"):
            return {"error": info["error"]}
        if not info.get("available"):
            return {"error": "LinkTest is already the latest version."}
        if info.get("problem"):
            return {"error": f"Cannot update: {info['problem']}."}
        self.update_progress = {"phase": "download", "done": 0, "total": (info.get("asset") or {}).get("size", 0),
                                "version": info.get("latestVersion")}
        threading.Thread(target=self._release_update, args=(info,), name="self-update", daemon=True).start()
        return {"ok": True, "inApp": True}

    def _release_update(self, info: dict) -> None:
        import selfupdate
        exe = sys.executable
        try:
            def progress(done, total):
                self.update_progress.update(done=done, total=total)
            new = selfupdate.download(info, exe, progress)
            self.update_progress = {"phase": "install", "version": info.get("latestVersion")}
            selfupdate.install(exe, new)
            self.update_progress = {"phase": "restart", "version": info.get("latestVersion")}
            env = clean_env()
            env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
            cmd = [exe, "--after-update", str(os.getpid())]
            if IS_WIN:
                subprocess.Popen(cmd, env=env, cwd=os.path.dirname(exe), creationflags=0x00000008 | 0x00000200,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                subprocess.Popen(cmd, env=env, cwd=os.path.dirname(exe), start_new_session=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.5)   # the page shows "Restarting…" before this window goes
            self.quit()
        except Exception as e:
            msg = str(e) if isinstance(e, selfupdate.UpdateError) else f"{type(e).__name__}: {e}"
            self.update_progress = {"phase": "error", "error": msg}
            if self.tray:
                self.tray.notify(f"LinkTest update failed: {msg}")

    def update_loop(self) -> None:
        """Check GitHub right after launch (the UI then offers Update now / Skip for now) and twice
        every 30 minutes after that (the header's Update now button). Settings > Updates can turn it off."""
        time.sleep(3)
        while not self._shutting_down:
            if self.settings.get("updateCheck", True) and self.update_mode()[0]:
                self.check_update(force=True)
            time.sleep(UPDATE_CHECK_EVERY)

    def _save_dialog(self, name: str) -> str | None:
        import webview  # available whenever windowed
        win = self.windows[-1] if self.windows else None
        if win is None:
            raise RuntimeError("No window is open.")
        ext = os.path.splitext(name)[1].lower()
        types = {".csv": ("CSV files (*.csv)", "All files (*.*)"),
                 ".json": ("JSON files (*.json)", "All files (*.*)"),
                 ".txt": ("Text files (*.txt)", "All files (*.*)"),
                 ".pcapng": ("Capture files (*.pcapng)", "All files (*.*)"),
                 ".log": ("Zeek logs (*.log)", "All files (*.*)"),
                 ".zip": ("Zip archives (*.zip)", "All files (*.*)")}.get(ext, ("All files (*.*)",))
        res = win.create_file_dialog(webview.FileDialog.SAVE, directory=downloads_dir(),
                                     save_filename=name, file_types=types)
        if not res:
            return None
        path = res[0] if isinstance(res, (list, tuple)) else str(res)
        return path or None

    def export_file(self, name: str, text: str) -> str | None:
        """Native Save dialog on the newest window; returns the written path or None."""
        path = self._save_dialog(name)
        if not path:
            return None
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        return path

    def export_path(self, name: str, src: str) -> str | None:
        """Native Save dialog, then copy an existing file there."""
        import shutil
        path = self._save_dialog(name)
        if not path:
            return None
        shutil.copyfile(src, path)
        return path

    def open_dialog(self, file_types: tuple) -> str | None:
        import webview
        win = self.windows[-1] if self.windows else None
        if win is None:
            raise RuntimeError("No window is open.")
        res = win.create_file_dialog(webview.FileDialog.OPEN, directory=downloads_dir(), allow_multiple=False,
                                     file_types=file_types)
        if not res:
            return None
        path = res[0] if isinstance(res, (list, tuple)) else str(res)
        return path or None

    # -- lifecycle -----------------------------------------------------------
    def heartbeat(self):
        self.last_heartbeat = time.time()

    def shutdown(self):
        if self._shutting_down:
            return
        self._shutting_down = True
        self.stop_tools()
        srv = self.server
        if srv:
            threading.Thread(target=srv.shutdown, daemon=True).start()
        threading.Timer(2.0, lambda: os._exit(0)).start()

    def stop_tools(self):
        for fn in (self.runner.stop, self.scanner.stop, self.capture.stop, self.wifi.stop, self.monitor.stop_all):
            try:
                fn()
            except Exception:
                pass

    def watch(self):
        """Browser mode only: close the app when the tab has gone away for a while."""
        while not self._shutting_down:
            time.sleep(2)
            if self.runner.running():
                continue
            if self.last_heartbeat and time.time() - self.last_heartbeat > HEARTBEAT_GRACE:
                self.shutdown()
                return


# ----------------------------------------------------------------------------
# HTTP handler
# ----------------------------------------------------------------------------
_NAME_RE = re.compile(r"[A-Za-z0-9._ -]{1,120}")


class Handler(BaseHTTPRequestHandler):
    app: App = None  # type: ignore[assignment]
    server_version = f"{APP_NAME}/{VERSION}"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet unless --verbose
        if getattr(self.server, "verbose", False):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # -- helpers -------------------------------------------------------------
    def _json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return {}
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8"))
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _static(self, rel: str):
        root = os.path.join(resource_dir(), "ui")
        path = os.path.normpath(os.path.join(root, rel.lstrip("/")))
        if not path.startswith(os.path.normpath(root)) or not os.path.isfile(path):
            self.send_error(404)
            return
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        with open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _same_origin(self) -> bool:
        """Browsers send Origin on cross-site requests; only LinkTest's own page may call the API."""
        origin = self.headers.get("Origin")
        if not origin:
            return True
        port = self.server.server_address[1]
        return origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _api_allowed(self) -> bool:
        """Every /api/ request must come from LinkTest's own page (or a local program such as a
        second LinkTest asking for a window). Without this any website open in a browser on this
        PC could drive LinkTest: the server parses a JSON body whatever its Content-Type, so a
        cross-site form-style POST needs no CORS preflight.

        - Host must be this server (stops DNS rebinding, where a foreign name points at 127.0.0.1)
        - Origin, when sent, must be this server (browsers send it on cross-site POSTs and fetches)
        - Sec-Fetch-Site, when sent, must not be cross-site (covers <img>/<script> style GETs)
        """
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        if host not in ("127.0.0.1", "localhost", "::1"):
            return False
        if not self._same_origin():
            return False
        return (self.headers.get("Sec-Fetch-Site") or "").lower() != "cross-site"

    def _refuse(self):
        return self._json({"error": "Refused: this request did not come from LinkTest itself."}, 403)

    def _update_status(self) -> dict:
        app = self.app
        b = build_info()
        mode, why = app.update_mode()
        py = mode is not None
        return {"version": VERSION, "commit": (b.get("commit") or "")[:7], "branch": b.get("branch") or "",
                "frozen": bool(b.get("frozen")), "built": b.get("built"), "source": b.get("source") or "",
                "canUpdate": py, "mode": mode, "why": why, "info": app.update_info,
                "progress": app.update_progress,
                "tray": app.tray_ok(), "trayMenu": bool(app.tray and app.tray.has_menu), "windowed": app.windowed,
                "trayMinimize": app.settings.get("trayMinimize", True), "trayClose": bool(app.settings.get("trayClose")),
                "autostart": _autostart_state(), "isWindows": IS_WIN,
                "updateCheck": app.settings.get("updateCheck", True),
                # Ask once per launch, in one window, when the launch check found an update
                "prompt": bool(py and not app.update_prompted and app.settings.get("updateCheck", True)
                               and (app.update_info or {}).get("available") and not (app.update_info or {}).get("problem"))}

    def _status(self) -> dict:
        app = self.app
        return {
            "app": {"name": APP_NAME, "version": VERSION, "platform": platform.system(),
                    "stateDir": app.state_dir, "windowed": app.windowed, "isWindows": IS_WIN,
                    "isLinux": IS_LINUX, "isMac": IS_MAC, "firewall": app.firewall_backend()},
            "iperf": app.iperf_info(),
            "net": ir.local_addresses(),
            "runner": app.runner.state(),
            "tools": {"pinger": getattr(app.pinger, "name", None), "scanRunning": app.scanner.running(),
                      "pingTargets": len(app.monitor.targets), "hopWorkers": app.monitor.hop_workers,
                      "vendors": app.vendors.available, "captureRunning": app.capture.running()},
        }

    # -- routes --------------------------------------------------------------
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        app = self.app
        if p.startswith("/api/") and not self._api_allowed():
            return self._refuse()
        if p == "/" or p == "/index.html":
            return self._static("index.html")
        if p.startswith("/ui/"):
            return self._static(p[4:])
        if p == "/api/ping":
            return self._json({"app": APP_NAME, "version": VERSION})
        if p == "/api/status":
            return self._json(self._status())
        if p == "/api/events":
            try:
                since = int(q.get("since", ["0"])[0])
            except ValueError:
                since = 0
            return self._json({"events": app.runner.since(since), "seq": app.runner.seq,
                               "running": app.runner.running()})
        if p == "/api/settings":
            return self._json({"settings": app.settings})
        if p == "/api/update/status":
            return self._json(self._update_status())
        if p == "/api/history":
            with app.lock:
                hist = list(reversed(app.history))
            return self._json({"history": hist})
        # -- network tools --
        try:
            if p == "/api/net/info":
                if q.get("refresh"):
                    app.netinfo.refresh()
                return self._json({"interfaces": app.netinfo.interfaces(), "dnsServers": app.netinfo.dns_servers(),
                                   "default": app.netinfo.default_scan_range(),
                                   "pinger": getattr(app.pinger, "name", None),
                                   "defaultPorts": [{"port": k, "name": v} for k, v in nt.DEFAULT_PORTS.items()],
                                   "portPresets": nt.port_presets(),
                                   "portNames": nt.PORT_NAMES})
            if p == "/api/scan/events":
                since = int(q.get("since", ["0"])[0] or 0)
                return self._json({"events": app.scanner.log.since(since), "seq": app.scanner.log.seq,
                                   "running": app.scanner.running()})
            if p == "/api/scan/state":
                return self._json(app.scanner.state())
            if p == "/api/scan/csv":
                return self._json({"name": f"LinkTest-scan-{time.strftime('%Y-%m-%d-%H-%M')}.csv", "text": app.scanner.csv()})
            if p == "/api/pings/targets":
                n = int(q.get("recent", ["2000"])[0] or 2000)
                return self._json({"targets": [{**t.stats(hop_samples=True), "recent": t.recent(n)} for t in
                                               app.monitor.sorted_targets()],
                                   "seq": app.monitor.log.seq, "outageThreshold": app.monitor.outage_threshold,
                                   "retentionDays": app.monitor.retention_days})
            if p == "/api/pings/samples":
                since = int(q.get("since", ["0"])[0] or 0)
                return self._json({"events": app.monitor.log.since(since), "seq": app.monitor.log.seq,
                                   "stats": app.monitor.snapshot()})
            if p == "/api/pings/history":
                return self._json(app.monitor.history(q.get("id", [""])[0], float(q.get("hours", ["1"])[0])))
            if p == "/api/pings/csv":
                tid = q.get("id", [""])[0]
                days = int(q.get("days", ["1"])[0] or 1)
                t = app.monitor.get(tid)
                safe = re.sub(r"[^A-Za-z0-9._-]+", "-", t.label or t.host)[:40]
                return self._json({"name": f"LinkTest-ping-{safe}-{time.strftime('%Y-%m-%d')}.csv",
                                   "text": app.monitor.csv_export(tid, days)})
            if p == "/api/dns/servers":
                return self._json({**app.dns.servers(), "custom": app.settings.get("dnsCustomServers") or []})
            if p == "/api/arp":
                with app.scanner.lock:
                    hosts = dict(app.scanner.hosts)
                rep = nt.arp_report(app.netinfo, app.vendors, hosts)
                rep["commands"] = nt.arp_command_templates()
                rep["isAdmin"] = nt._is_admin()
                return self._json(rep)
            # -- wi-fi --
            if p == "/api/wifi/state":
                if q.get("start"):
                    app.wifi.start()
                return self._json(app.wifi.state())
            if p == "/api/wifi/history":
                ids = [b.strip().lower() for b in q.get("bssid", [""])[0].split(",") if b.strip()][:12]
                return self._json({"history": app.wifi.history_for(ids)})
            if p == "/api/wifi/csv":
                return self._json({"name": f"LinkTest-wifi-{time.strftime('%Y-%m-%d-%H-%M')}.csv", "text": app.wifi.csv()})
            if p == "/api/changelog":
                path = os.path.join(resource_dir(), "CHANGELOG.md")
                try:
                    with open(path, encoding="utf-8") as f:
                        text = f.read()
                except OSError:
                    text = "Release notes are not available in this build."
                return self._json({"version": VERSION, "markdown": text})
            # -- packet capture --
            if p == "/api/pcap/interfaces":
                return self._json({"interfaces": app.capture.interfaces(), "engines": app.capture.engine_info(),
                                   "last": app.settings.get("captureOpts") or {}})
            if p == "/api/pcap/status":
                since = int(q.get("since", ["0"])[0] or 0)
                return self._json({"events": app.capture.log.since(since), "state": app.capture.state()})
            if p == "/api/pcap/list":
                return self._json({"captures": app.capture.list(), "wireshark": bool(pc.find_wireshark())})
            if p == "/api/pcap/stats":
                return self._json(app.capture.stats(q.get("id", [""])[0]))
            if p == "/api/pcap/packets":
                g = lambda k, d="": q.get(k, [d])[0]
                return self._json(app.capture.packets(g("id"), proto=g("proto"), host=g("host"), port=g("port") or None, q=g("q"),
                                                      conn=g("conn"), offset=max(0, int(g("offset", "0") or 0)),
                                                      limit=max(1, min(500, int(g("limit", "500") or 500)))))
            if p == "/api/pcap/analysis":
                return self._json(app.capture.analysis(q.get("id", [""])[0]))
            if p == "/api/pcap/log":
                g = lambda k, d="": q.get(k, [d])[0]
                return self._json(app.capture.log_rows(g("id"), g("log", "conn"), q=g("q"), uid=g("uid"), sort=g("sort"),
                                                       desc=g("desc") == "1", offset=max(0, int(g("offset", "0") or 0)),
                                                       limit=max(1, min(1000, int(g("limit", "200") or 200)))))
            if p == "/api/pcap/log-text":
                g = lambda k, d="": q.get(k, [d])[0]
                cid, log, fmt = g("id"), g("log", "conn"), g("fmt", "zeek")
                e = app.capture.entry(cid)
                safe = re.sub(r"[^A-Za-z0-9._-]+", "-", e.get("name") or cid)[:50]
                ext = "json" if fmt == "json" else "log"
                return self._json({"name": f"{safe}-{log}.{ext}", "text": app.capture.log_text(cid, log, fmt)})
            if p == "/api/pcap/packet":
                return self._json(app.capture.packet(q.get("id", [""])[0], int(q.get("n", ["0"])[0] or 0)))
            if p == "/api/pcap/csv":
                g = lambda k, d="": q.get(k, [d])[0]
                cid = g("id")
                e = app.capture.entry(cid)
                safe = re.sub(r"[^A-Za-z0-9._-]+", "-", e.get("name") or cid)[:50]
                return self._json({"name": f"{safe}.csv", "text": app.capture.csv(cid, proto=g("proto"), host=g("host"), port=g("port") or None,
                                                                                  q=g("q"), conn=g("conn"))})
        except ValueError as e:
            return self._json({"error": str(e)}, 400)
        except Exception as e:
            return self._json({"error": f"Unexpected problem: {e}"}, 500)
        self.send_error(404)

    def do_POST(self):
        p = urlparse(self.path).path
        app = self.app
        body = self._body()
        if not self._api_allowed():
            return self._refuse()
        try:
            if p == "/api/heartbeat":
                app.heartbeat()
                return self._json({"ok": True})
            if p == "/api/start":
                info = app.iperf_info()
                if not info["found"]:
                    return self._json({"error": "iperf3 could not be started. See the setup box at the top."}, 400)
                opts = body.get("opts") or {}
                app.runner.start(info["path"], opts, info["features"], retry=body.get("retry"))
                app.settings["lastOpts"] = opts
                host = str(opts.get("host", "")).strip()
                if opts.get("mode", "client") == "client" and host and not body.get("skipRecent"):
                    # skipRecent: the UI sets it for the built-in public servers so they stay out of the Recent chips
                    recent = [h for h in (app.settings.get("recentHosts") or []) if h.lower() != host.lower()]
                    app.settings["recentHosts"] = ([host] + recent)[:5]
                app.save_settings()
                return self._json({"ok": True, "cmd": app.runner.cmd})
            if p == "/api/stop":
                return self._json({"ok": True, "stopped": app.runner.stop()})
            if p == "/api/preview":
                info = app.iperf_info()
                exe = info["path"] or ir.EXE
                try:
                    args = ir.build_args(body.get("opts") or {}, info.get("features") or
                                         ir.features_for((3, 17, 0)))
                except ValueError as e:
                    return self._json({"error": str(e)})
                return self._json({"cmd": ir.quote_cmd([os.path.basename(exe)] + args)})
            if p == "/api/settings":
                patch = body.get("patch") or {}
                app.settings.update(patch)
                app.save_settings()
                if app.tray and ("trayClose" in patch or "trayMinimize" in patch):
                    app.tray.refresh()   # the tray menu's check marks follow Settings
                return self._json({"settings": app.settings})
            if p == "/api/history/delete":
                hid = body.get("id")
                with app.lock:
                    app.history = [h for h in app.history if h.get("id") != hid]
                    app.save_history()
                return self._json({"ok": True})
            if p == "/api/history/rename":
                hid = body.get("id")
                label = str(body.get("label") or "").strip()[:80]
                with app.lock:
                    for h in app.history:
                        if h.get("id") == hid:
                            if label:
                                h["label"] = label
                            else:
                                h.pop("label", None)
                            break
                    else:
                        return self._json({"error": "That test no longer exists."}, 404)
                    app.save_history()
                return self._json({"ok": True, "label": label})
            if p == "/api/history/clear":
                with app.lock:
                    app.history = []
                    app.save_history()
                return self._json({"ok": True})
            if p == "/api/iperf/path":
                path = str(body.get("path") or "").strip().strip('"')
                if path and os.path.isdir(path):
                    path = os.path.join(path, ir.EXE)
                if not path or not os.path.isfile(path):
                    return self._json({"error": "That file does not exist."}, 400)
                if not ir.iperf_version(path):
                    return self._json({"error": "That file does not look like a working iperf3."}, 400)
                app.settings["iperfPath"] = path
                app.save_settings()
                return self._json({"ok": True, "iperf": app.iperf_info(refresh=True)})
            if p == "/api/iperf/forget":
                app.settings.pop("iperfPath", None)
                app.save_settings()
                return self._json({"ok": True, "iperf": app.iperf_info(refresh=True)})
            if p == "/api/firewall":
                try:
                    port = int(body.get("port") or 5201)
                except ValueError:
                    port = 5201
                return self._json({"ok": True, "result": ir.add_firewall_rules(port)})
            if p == "/api/window":
                return self._json({"ok": app.request_new_window()})
            if p == "/api/update/check":
                info = app.check_update(force=True)
                return self._json({**self._update_status(), "error": info.get("error")})
            if p == "/api/clipboard":
                # Only LinkTest's own page: the custom header forces a CORS preflight from any other
                # site, and the Host check stops DNS rebinding.
                host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
                if (not self._same_origin() or self.headers.get("X-LinkTest") != "1"
                        or host not in ("127.0.0.1", "localhost")):
                    return self._json({"error": "Refused."}, 403)
                return self._json({"text": read_clipboard()[:100_000]})
            if p == "/api/autostart":
                try:
                    app.set_autostart(bool(body.get("on")))
                except Exception as e:
                    return self._json({"error": f"Could not change it: {e}"})
                return self._json(self._update_status())
            if p == "/api/update/prompted":
                app.update_prompted = True
                return self._json({"ok": True})
            if p in ("/api/update/start", "/api/quit"):
                if not self._same_origin():
                    return self._json({"error": "Refused: not from LinkTest itself."}, 403)
                if p == "/api/quit":
                    threading.Timer(0.3, app.quit).start()
                    return self._json({"ok": True})
                return self._json(app.start_update())
            if p == "/api/export":
                name = str(body.get("name") or "").strip()
                text = body.get("text")
                if not _NAME_RE.fullmatch(name) or not isinstance(text, str):
                    return self._json({"error": "Bad export request."}, 400)
                if len(text) > 50_000_000:
                    return self._json({"error": "That report is too large to save."}, 400)
                if not app.windowed:
                    return self._json({"error": "not-windowed"}, 400)
                path = app.export_file(name, text)
                if path is None:
                    return self._json({"ok": False, "cancelled": True})
                return self._json({"ok": True, "path": path})
            # -- network tools --
            if p == "/api/scan/start":
                res = app.scanner.start(body)
                app.settings.update(scanRange=body.get("range", ""), scanPorts=app.scanner.opts["ports"],
                                    scanOpts={k: app.scanner.opts[k] for k in ("timeoutMs", "retries", "resolveNames", "portsOnSilent",
                                                                               "remoteMacs", "snmpCommunity", "snmpRouters")})
                app.save_settings()
                return self._json({"ok": True, **res})
            if p == "/api/scan/stop":
                return self._json({"ok": True, "stopped": app.scanner.stop()})
            if p == "/api/pings/add":
                return self._json({"ok": True, "target": app.monitor.add(body)})
            if p == "/api/pings/remove":
                app.monitor.remove(str(body.get("id", "")), delete_files=bool(body.get("deleteFiles", True)))
                return self._json({"ok": True})
            if p == "/api/pings/pause":
                return self._json({"ok": True, "target": app.monitor.pause(str(body.get("id", "")), bool(body.get("paused", True)))})
            if p == "/api/pings/update":
                return self._json({"ok": True, "target": app.monitor.update(str(body.get("id", "")), body)})
            if p == "/api/pings/clear":
                return self._json({"ok": True, "target": app.monitor.clear(str(body.get("id", "")))})
            if p == "/api/pings/reorder":
                ids = body.get("ids")
                if not isinstance(ids, list):
                    return self._json({"error": "Bad reorder request."}, 400)
                return self._json({"ok": True, "targets": app.monitor.reorder(ids)})
            if p == "/api/arp/cmd":
                return self._json(nt.arp_command(str(body.get("action", "")), body.get("ip"), body.get("mac"), app.netinfo))
            if p == "/api/arp/lookup":
                with app.scanner.lock:
                    hosts = dict(app.scanner.hosts)
                return self._json({"ok": True, **nt.arp_lookup(str(body.get("q", "")), app.netinfo, app.vendors, app.pinger, app.dns, hosts,
                                                                    community=(app.settings.get("scanOpts") or {}).get("snmpCommunity", "public"),
                                                                    routers=(app.settings.get("scanOpts") or {}).get("snmpRouters") or [])})
            # -- wi-fi --
            if p == "/api/wifi/start":
                app.wifi.start()
                return self._json({"ok": True, "running": app.wifi.running(), "error": app.wifi.error or app.wifi.backend_error})
            if p == "/api/wifi/stop":
                app.wifi.stop()
                return self._json({"ok": True})
            if p == "/api/wifi/rescan":
                app.wifi.rescan()
                return self._json({"ok": True})
            # -- packet capture --
            if p == "/api/pcap/start":
                return self._json({"ok": True, **app.capture.start(body)})
            if p == "/api/pcap/stop":
                return self._json({"ok": True, "stopped": app.capture.stop()})
            if p == "/api/pcap/open":
                if body.get("path"):
                    e = app.capture.open_external(str(body["path"]))
                else:
                    e = app.capture.entry(str(body.get("id", "")))
                return self._json({"ok": True, "capture": app.capture.stats(e["id"])})
            if p == "/api/pcap/rename":
                return self._json({"ok": True, "capture": app.capture.rename(str(body.get("id", "")), str(body.get("name", "")))})
            if p == "/api/pcap/delete":
                app.capture.delete(str(body.get("id", "")))
                return self._json({"ok": True})
            if p == "/api/pcap/wireshark":
                return self._json({"ok": app.capture.open_in_wireshark(str(body.get("id", "")))})
            if p == "/api/pcap/import":
                if not app.windowed:
                    return self._json({"error": "not-windowed"}, 400)
                path = app.open_dialog(("Capture files (*.pcapng;*.pcap;*.cap)", "All files (*.*)"))
                if not path:
                    return self._json({"ok": False, "cancelled": True})
                e = app.capture.open_external(path)
                return self._json({"ok": True, "capture": app.capture.stats(e["id"])})
            if p == "/api/pcap/export":
                cid = str(body.get("id", ""))
                e = app.capture.entry(cid)
                if not app.windowed:
                    return self._json({"error": "not-windowed", "path": app.capture.path_for(cid)}, 400)
                safe = re.sub(r"[^A-Za-z0-9._ -]+", "-", e.get("name") or cid)[:60]
                path = app.export_path(safe + ".pcapng", app.capture.path_for(cid))
                if path is None:
                    return self._json({"ok": False, "cancelled": True})
                return self._json({"ok": True, "path": path})
            if p == "/api/pcap/analyze":
                return self._json({"ok": True, **app.capture.analyze(str(body.get("id", "")), bool(body.get("force")))})
            if p == "/api/pcap/logs-export":
                cid = str(body.get("id", ""))
                fmt = "json" if body.get("format") == "json" else "zeek"
                e = app.capture.entry(cid)
                zpath = app.capture.logs_zip(cid, fmt)
                safe = re.sub(r"[^A-Za-z0-9._ -]+", "-", e.get("name") or cid)[:60]
                name = f"{safe}-{'zeek' if fmt == 'zeek' else 'json'}-logs.zip"
                if not app.windowed:
                    with open(zpath, "rb") as f:
                        data = base64.b64encode(f.read()).decode()
                    return self._json({"ok": True, "name": name, "b64": data, "path": zpath})
                path = app.export_path(name, zpath)
                if path is None:
                    return self._json({"ok": False, "cancelled": True})
                return self._json({"ok": True, "path": path})
            if p == "/api/pings/collapse":
                return self._json({"ok": True, "targets": app.monitor.set_collapsed_all(bool(body.get("collapsed", True)))})
            if p == "/api/dns/lookup":
                servers = body.get("servers")
                if servers is not None and not isinstance(servers, list):
                    servers = None
                if servers:
                    servers = [str(s).strip() for s in servers if str(s).strip()][:6]
                res = app.dns.lookup(str(body.get("name", "")), str(body.get("type") or "A"), servers or None)
                app.settings["dnsLastType"] = str(body.get("type") or "A")
                custom = body.get("custom")
                if isinstance(custom, list):
                    app.settings["dnsCustomServers"] = [str(s).strip() for s in custom if str(s).strip()][:10]
                app.save_settings()
                return self._json({"ok": True, **res})
            if p == "/api/quit":
                self._json({"ok": True})
                app.shutdown()
                return
        except ValueError as e:
            return self._json({"error": str(e)}, 400)
        except RuntimeError as e:
            return self._json({"error": str(e)}, 400)
        except Exception as e:  # keep the UI informed rather than dropping the socket
            return self._json({"error": f"Unexpected problem: {e}"}, 500)
        self.send_error(404)


class QuietServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that does not print a traceback when a client aborts a request."""
    daemon_threads = True
    verbose = False

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


# ----------------------------------------------------------------------------
# Native window (pywebview)
# ----------------------------------------------------------------------------
def gui_backend() -> str | None:
    if IS_WIN:
        return "edgechromium"
    if IS_LINUX:
        return "qt"
    if IS_MAC:
        return "cocoa"
    return None


def webview_storage_dir(sd: str) -> str:
    d = os.path.join(sd, "webview")
    os.makedirs(d, exist_ok=True)
    return d


def icon_path() -> str | None:
    name = "linktest.ico" if IS_WIN else "linktest.png"
    p = os.path.join(resource_dir(), "assets", name)
    return p if os.path.isfile(p) else None


def _saved_geometry(app: App) -> dict:
    """Validated {width, height, x, y, maximized} from settings, or the defaults."""
    g = app.settings.get("window") if isinstance(app.settings.get("window"), dict) else {}
    out = {"width": WINDOW_SIZE[0], "height": WINDOW_SIZE[1], "x": None, "y": None,
           "maximized": bool(g.get("maximized"))}
    try:
        w, h = int(g.get("width") or 0), int(g.get("height") or 0)
        if WINDOW_MIN[0] <= w <= 6000 and WINDOW_MIN[1] <= h <= 6000:
            out["width"], out["height"] = w, h
        if g.get("x") is not None and g.get("y") is not None:
            x, y = int(g["x"]), int(g["y"])
            if -20000 < x < 20000 and -20000 < y < 20000:
                out["x"], out["y"] = x, y
    except (TypeError, ValueError):
        pass
    return out


def _wire_geometry_saving(app: App, win):
    """Remember size/position/maximised state so the next launch reopens the same way."""
    state = {"timer": None, "maximized": False}

    def save_now():
        try:
            g = dict(app.settings.get("window") or {})
            if not state["maximized"]:
                w, h, x, y = win.width, win.height, win.x, win.y
                # Windows parks a minimized window at -32000,-32000: not a place to reopen at
                if w >= WINDOW_MIN[0] // 2 and h >= WINDOW_MIN[1] // 2 and x > -30000 and y > -30000:
                    g.update({"width": int(w), "height": int(h), "x": int(x), "y": int(y)})
            g["maximized"] = state["maximized"]
            app.settings["window"] = g
            app.save_settings()
        except Exception:
            pass

    def schedule(*_a):
        t = state["timer"]
        if t:
            t.cancel()
        state["timer"] = threading.Timer(0.5, save_now)
        state["timer"].daemon = True
        state["timer"].start()

    def on_max():
        state["maximized"] = True
        schedule()

    def on_restore():
        state["maximized"] = False
        schedule()

    def on_closing():
        t = state["timer"]
        if t:
            t.cancel()
        save_now()

    win.events.resized += schedule
    win.events.moved += schedule
    win.events.maximized += on_max
    win.events.restored += on_restore
    win.events.closing += on_closing
    return state


def open_native_window(app: App, url: str, hidden: bool = False):
    import webview
    geo = _saved_geometry(app)
    extra = bool(app.windows)  # a second window: offset so it does not hide the first
    kw = dict(width=geo["width"], height=geo["height"])
    if geo["x"] is not None:
        kw["x"] = geo["x"] + (40 if extra else 0)
        kw["y"] = geo["y"] + (40 if extra else 0)
    win = webview.create_window(APP_NAME, url, min_size=WINDOW_MIN, text_select=True, zoomable=False,
                                background_color="#f3f5f9", hidden=hidden, **kw)
    if hidden:
        app.hidden.append(win)   # started in the tray (--tray, e.g. at sign-in)
    win.events.closed += lambda: app.on_window_closed(win)
    win.events.closing += lambda: app.on_closing(win)      # runs first: may keep it in the tray
    win.events.minimized += lambda: app.on_minimized(win)
    state = _wire_geometry_saving(app, win)
    app.win_state[win] = state

    def on_shown():
        # Pull the window back if the saved spot is on a monitor that is no longer there.
        try:
            x, y = win.x, win.y
            if IS_WIN:
                import ctypes
                import ctypes.wintypes as wt
                # MONITOR_DEFAULTTONULL: 0 when the point is on no monitor
                on_screen = bool(ctypes.windll.user32.MonitorFromPoint(wt.POINT(x + 40, y + 40), 0))
                if not on_screen:
                    win.move(60, 60)
            else:
                # webview.screens is a proxy that always looks callable; iterating it gives the list
                screens = list(webview.screens)
                if screens and not any(s.x - 10 <= x + 40 <= s.x + s.width and s.y - 10 <= y + 40 <= s.y + s.height for s in screens):
                    p = screens[0]
                    win.move(p.x + 60, p.y + 60)
        except Exception as e:
            if sys.stderr:
                print(f"window position check failed: {e!r}", file=sys.stderr)
        if geo["maximized"] and not extra:
            try:
                state["maximized"] = True
                win.maximize()
            except Exception:
                pass
    win.events.shown += on_shown
    app.windows.append(win)
    return win


def run_windowed(app: App, url: str, sd: str, verbose: bool, in_tray: bool = False) -> bool:
    """Show the UI in a native window; returns False if pywebview is unavailable.

    Blocks until the last window is closed.
    """
    try:
        import webview
    except ImportError:
        return False
    if IS_LINUX and hasattr(os, "geteuid") and os.geteuid() == 0:
        # Chromium refuses to sandbox as root (e.g. a WSL shell); QtWebEngine needs this.
        os.environ.setdefault("QTWEBENGINE_DISABLE_SANDBOX", "1")
    webview.settings["ALLOW_DOWNLOADS"] = False        # exports go through /api/export
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    open_native_window(app, url, hidden=in_tray)
    threading.Thread(target=app.start_tray, name="tray-start", daemon=True).start()
    webview.start(gui=gui_backend(), private_mode=False, storage_path=webview_storage_dir(sd),
                  icon=icon_path(), debug=verbose)
    return True


def _pid_alive(pid: int) -> bool:
    if IS_WIN:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x00100000 | 0x1000, False, pid)   # SYNCHRONIZE | QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            return k32.WaitForSingleObject(h, 0) == 0x102       # WAIT_TIMEOUT: still running
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _refresh_shell_icon(path: str) -> None:
    """After an update replaced the exe at the same path, tell Explorer and the taskbar so they
    redraw its icon instead of showing the cached old one."""
    try:
        import ctypes
        shell32 = ctypes.windll.shell32
        shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        shell32.SHChangeNotify(0x00002000, 0x0005 | 0x1000, ctypes.c_wchar_p(path), None)  # UPDATEITEM, PATHW|FLUSH
        shell32.SHChangeNotify(0x08000000, 0x0000 | 0x1000, None, None)  # ASSOCCHANGED: refresh cached icons
    except Exception:
        pass


def _autostart_state() -> dict:
    try:
        import autostart
        return {"supported": autostart.supported(), "on": autostart.enabled()}
    except Exception:
        return {"supported": False, "on": False}


def _cleanup_after_update() -> None:
    """Delete LinkTest.exe.old once the old process has let go of it."""
    import selfupdate
    for _ in range(30):
        selfupdate.cleanup(sys.executable)
        if not os.path.exists(sys.executable + ".old"):
            return
        time.sleep(2)


def request_window(port: int) -> bool:
    """Ask an already-running LinkTest to open another window."""
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/window", data=b"{}",
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=3) as r:
            return bool(json.loads(r.read().decode()).get("ok"))
    except Exception:
        return False


def existing_instance(sd: str) -> int | None:
    info = read_json(os.path.join(sd, "instance.json"), None)
    if not isinstance(info, dict) or not info.get("port"):
        return None
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{info['port']}/api/ping", timeout=1.5) as r:
            if json.loads(r.read().decode()).get("app") == APP_NAME:
                return int(info["port"])
    except Exception:
        return None
    return None


# ----------------------------------------------------------------------------
def main(argv=None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if "--capture-helper" in raw:
        # Packet-capture helper mode (may be running elevated). No UI, no server.
        return pc.capture_helper_main(raw)
    if raw and raw[0] == "--zeek-logs":
        # Command line: write Zeek-style logs for a capture file and exit.
        import pcaplogs
        return pcaplogs.cli_main(raw[1:])
    ap = argparse.ArgumentParser(description="LinkTest - friendly iperf3")
    ap.add_argument("--port", type=int, default=0, help="local UI port (default: pick a free one)")
    ap.add_argument("--browser", action="store_true",
                    help="open in the default browser instead of a native window")
    ap.add_argument("--no-open", action="store_true", help="just run the server; print the URL")
    ap.add_argument("--verbose", action="store_true", help="log HTTP requests / enable devtools")
    ap.add_argument("--after-update", type=int, default=0, help=argparse.SUPPRESS)
    ap.add_argument("--tray", action="store_true", help="start in the system tray without a window (start with Windows)")
    ns = ap.parse_args(argv)
    if ns.after_update:
        # Started by an in-app update: let the old LinkTest finish closing before the
        # single-instance check, or this one would just ask the old one for a window and exit.
        for _ in range(60):
            if not _pid_alive(ns.after_update):
                break
            time.sleep(0.5)
    if getattr(sys, "frozen", False):
        threading.Thread(target=_cleanup_after_update, daemon=True).start()
        import autostart
        threading.Thread(target=autostart.refresh, daemon=True).start()   # follow the exe if it moved
        if ns.after_update and IS_WIN:
            threading.Thread(target=_refresh_shell_icon, args=(sys.executable,), daemon=True).start()

    sd = state_dir()
    if not ns.no_open:
        port = existing_instance(sd)
        if port:
            # Already running: show another window on the same instance.
            url = f"http://127.0.0.1:{port}/"
            if ns.browser or not request_window(port):
                webbrowser.open(url)
            return 0

    windowed = not (ns.browser or ns.no_open)
    app = App(windowed=windowed)
    Handler.app = app
    server = QuietServer(("127.0.0.1", ns.port), Handler)
    server.verbose = ns.verbose
    app.server = server
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    app.url = url
    instance_file = os.path.join(sd, "instance.json")
    write_json(instance_file, {"port": port, "pid": os.getpid()})
    print(f"{APP_NAME} {VERSION} at {url}  (state: {sd})")

    threading.Thread(target=app.update_loop, name="update-check", daemon=True).start()

    def cleanup():
        if app.tray:
            app.tray.stop()
        app.stop_tools()
        try:
            os.remove(instance_file)
        except OSError:
            pass

    if not windowed:
        if ns.browser:
            webbrowser.open(url)
            threading.Thread(target=app.watch, daemon=True).start()
        try:
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            cleanup()
        return 0

    # Native window: the HTTP server runs on a thread, pywebview owns the main thread.
    st = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True)
    st.start()
    try:
        if not run_windowed(app, url, sd, ns.verbose, in_tray=ns.tray):
            print("pywebview is not installed; opening the default browser instead "
                  "(pip install -r requirements.txt for the native window).")
            app.windowed = False
            webbrowser.open(url)
            threading.Thread(target=app.watch, daemon=True).start()
            while st.is_alive():
                st.join(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        cleanup()
        try:
            server.shutdown()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
