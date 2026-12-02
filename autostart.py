"""Start LinkTest when the user signs in (tray menu and Settings > Window).

Windows: a value in HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (per user, no admin).
Linux: ~/.config/autostart/linktest.desktop. Both start the executable with --tray, so LinkTest
comes up in the tray without a window (or with one when there is no tray).

Only a built LinkTest can do this (running from source has no single program to start). The
registry / desktop file is the only record, so the switch always shows what really happens, and
`refresh()` rewrites the entry at each start so it follows the exe if it was moved.
"""
from __future__ import annotations

import os
import sys

NAME = "LinkTest"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def supported() -> bool:
    return bool(getattr(sys, "frozen", False)) and (sys.platform == "win32" or sys.platform.startswith("linux"))


def command() -> str:
    return f'"{sys.executable}" --tray'


def _desktop_file() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "autostart", "linktest.desktop")


def enabled() -> bool:
    if not supported():
        return False
    if sys.platform == "win32":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
                winreg.QueryValueEx(k, NAME)
            return True
        except OSError:
            return False
    return os.path.isfile(_desktop_file())


def set_enabled(on: bool) -> None:
    if not supported():
        raise RuntimeError("Starting with Windows needs the LinkTest program (not running from source).")
    if sys.platform == "win32":
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            if on:
                winreg.SetValueEx(k, NAME, 0, winreg.REG_SZ, command())
            else:
                try:
                    winreg.DeleteValue(k, NAME)
                except FileNotFoundError:
                    pass
        return
    path = _desktop_file()
    if on:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("[Desktop Entry]\nType=Application\nName=LinkTest\n"
                    f"Exec={command()}\nX-GNOME-Autostart-enabled=true\nTerminal=false\n")
    else:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass


def refresh() -> None:
    """Point an existing entry at this exe (it may have been moved since it was turned on)."""
    try:
        if enabled():
            set_enabled(True)
    except Exception:
        pass
