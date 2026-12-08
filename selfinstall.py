"""Keep one LinkTest on this PC (Settings > This PC).

The problem: LinkTest is a single exe people download, so it ends up lost in Downloads or as
several copies of different versions. "Keep LinkTest on this PC" copies the running exe to

    %LOCALAPPDATA%\\Programs\\LinkTest\\LinkTest.exe      (per user, no administrator rights)

adds a Start menu shortcut (Desktop is optional) and an entry in Windows' Installed apps, and
restarts from there. From then on any other copy that is opened hands over to the installed
one (updating it first when the other copy is newer) and the app offers to delete the extra
file. Nothing here changes how updates work: the installed exe updates itself like any copy.

`version.txt` next to the installed exe says which version it is; the installed copy rewrites it
at every start, so it stays right after a self-update.

Windows only. Setting LINKTEST_HOME_DIR makes a built Linux copy behave the same way (minus
shortcuts and the Installed apps entry) so the hand-over can be tried without Windows.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time

NAME = "LinkTest"
IS_WIN = sys.platform == "win32"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\LinkTest"
NO_WINDOW = 0x08000000 if IS_WIN else 0

# Offer "Keep LinkTest on this PC?" by itself the first time a loose copy is opened. Off for
# now: the feature is reached from Settings until it has been tried on real Windows PCs.
OFFER_BY_DEFAULT = False


class InstallError(RuntimeError):
    pass


def frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def supported() -> bool:
    return frozen() and (IS_WIN or bool(os.environ.get("LINKTEST_HOME_DIR")))


def home_dir() -> str:
    over = os.environ.get("LINKTEST_HOME_DIR")
    if over:
        return over
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "Programs", NAME)


def home_exe() -> str:
    return os.path.join(home_dir(), NAME + (".exe" if IS_WIN else ""))


def same_file(a: str, b: str) -> bool:
    def norm(p):
        return os.path.normcase(os.path.realpath(p))
    return norm(a) == norm(b)


def is_home(exe: str | None = None) -> bool:
    return same_file(exe or sys.executable, home_exe())


def installed() -> bool:
    return os.path.isfile(home_exe())


def installed_version() -> str:
    """Version of the installed copy ("" when unknown or nothing is installed)."""
    try:
        with open(os.path.join(home_dir(), "version.txt"), encoding="utf-8") as f:
            return f.read().strip()[:40]
    except OSError:
        return ""


def vtuple(v: str) -> tuple:
    out = []
    for part in str(v or "").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out)


def decide(*, usable: bool, at_home: bool, home_exists: bool, mine: str, theirs: str,
           portable: bool = False) -> str:
    """What a copy of LinkTest that was just opened should do.

    "run"      carry on as a loose copy (nothing installed, not supported, or --portable)
    "home"     this is the installed copy
    "redirect" another copy is installed and is the same or newer: open that one
    "upgrade"  another copy is installed but older: replace it with this one, then open it
    """
    if not usable or portable:
        return "run"
    if at_home:
        return "home"
    if not home_exists:
        return "run"
    return "upgrade" if vtuple(mine) > vtuple(theirs) else "redirect"


def copy_to_home(src: str, version: str, tries: int = 1) -> None:
    """Put `src` in place as the installed exe. `tries` > 1 waits for a LinkTest that is still
    closing to let go of the old file (one second between tries)."""
    dst = home_exe()
    os.makedirs(home_dir(), exist_ok=True)
    part = dst + ".new.part"
    shutil.copy2(src, part)
    err: Exception | None = None
    for i in range(max(1, tries)):
        try:
            os.replace(part, dst)
            err = None
            break
        except OSError as e:
            err = e
            if i + 1 < tries:
                time.sleep(1.0)
    if err is not None:
        try:
            os.remove(part)
        except OSError:
            pass
        raise InstallError(f"The installed LinkTest could not be replaced ({err}). Is it still running?")
    if not IS_WIN:
        os.chmod(dst, 0o755)
    write_version(version)


def write_version(version: str) -> None:
    """Record the installed version (file next to the exe + the Installed apps entry)."""
    try:
        with open(os.path.join(home_dir(), "version.txt"), "w", encoding="utf-8") as f:
            f.write(version + "\n")
    except OSError:
        pass
    if IS_WIN:
        try:
            _register_uninstall(version)
        except OSError:
            pass


# -- Windows: shortcuts and the Installed apps entry ----------------------------------------------
def _powershell(script: str, env_extra: dict, timeout: float = 30) -> subprocess.CompletedProcess:
    """Run a PowerShell snippet. Paths go in as environment variables, never into the script
    text, so a quote or an ampersand in a folder name cannot change what runs."""
    env = dict(os.environ)
    env.update(env_extra)
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                           "-Command", script], env=env, capture_output=True, text=True, timeout=timeout,
                          creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)


_SHORTCUT_PS = r"""
$ErrorActionPreference = 'Stop'
$dir = [Environment]::GetFolderPath($env:LT_FOLDER)
$lnk = Join-Path $dir 'LinkTest.lnk'
if ($env:LT_REMOVE -eq '1') { if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force }; exit 0 }
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
$s.TargetPath = $env:LT_EXE
$s.WorkingDirectory = Split-Path -Parent $env:LT_EXE
$s.IconLocation = $env:LT_EXE + ',0'
$s.Description = 'LinkTest network toolbox'
$s.Save()
"""


def _shortcut(folder: str, remove: bool = False) -> str:
    """Create or remove LinkTest.lnk in a known folder ("Programs" = Start menu, "DesktopDirectory").
    Returns "" or what went wrong."""
    if not IS_WIN:
        return ""
    try:
        r = _powershell(_SHORTCUT_PS, {"LT_FOLDER": folder, "LT_EXE": home_exe(), "LT_REMOVE": "1" if remove else "0"})
        if r.returncode != 0:
            return (r.stderr or r.stdout or "PowerShell failed").strip().splitlines()[0][:200]
        return ""
    except Exception as e:
        return f"{type(e).__name__}: {e}"


def _register_uninstall(version: str) -> None:
    import winreg
    exe = home_exe()
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as k:
        for name, val in (("DisplayName", NAME), ("DisplayVersion", version), ("Publisher", "OccuviteASI"),
                          ("DisplayIcon", exe), ("InstallLocation", home_dir()),
                          ("UninstallString", f'"{exe}" --uninstall')):
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, val)
        for name, val in (("NoModify", 1), ("NoRepair", 1)):
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, val)
        try:
            winreg.SetValueEx(k, "EstimatedSize", 0, winreg.REG_DWORD, os.path.getsize(exe) // 1024)
        except OSError:
            pass


def _unregister_uninstall() -> None:
    import winreg
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
    except OSError:
        pass


# -- install / uninstall ---------------------------------------------------------------------------
def install(version: str, desktop: bool = False, src: str | None = None) -> dict:
    """Copy this exe to its home folder and add the shortcuts. Returns {"exe", "warnings": [...]}.
    The caller restarts LinkTest from the returned exe."""
    if not supported():
        raise InstallError("Only the LinkTest program for Windows can be kept on this PC this way.")
    src = src or sys.executable
    if is_home(src):
        raise InstallError("LinkTest is already kept on this PC.")
    copy_to_home(src, version)
    warnings = []
    for folder, wanted, label in (("Programs", True, "Start menu"), ("DesktopDirectory", desktop, "Desktop")):
        if wanted:
            why = _shortcut(folder)
            if why:
                warnings.append(f"The {label} shortcut could not be made ({why}).")
    return {"exe": home_exe(), "warnings": warnings}


_REMOVE_PS = r"""
for ($i = 0; $i -lt 120; $i++) {
  Start-Sleep -Seconds 1
  Remove-Item -LiteralPath $env:LT_RM -Recurse -Force -ErrorAction SilentlyContinue
  if (-not (Test-Path -LiteralPath $env:LT_RM)) { break }
}
if ($env:LT_RM2) { Remove-Item -LiteralPath $env:LT_RM2 -Recurse -Force -ErrorAction SilentlyContinue }
"""


def uninstall(state_dir: str | None = None) -> None:
    """Remove the shortcuts, the start-with-Windows entry and the Installed apps entry, then
    delete the home folder once this process has gone (a running exe cannot delete itself).
    `state_dir`: also delete the settings folder. The caller quits right after this returns."""
    if not installed():
        raise InstallError("LinkTest is not kept on this PC.")
    home = home_dir()
    if IS_WIN:
        _shortcut("Programs", remove=True)
        _shortcut("DesktopDirectory", remove=True)
        try:
            import autostart
            if autostart.enabled():
                autostart.set_enabled(False)
        except Exception:
            pass
        _unregister_uninstall()
        env = dict(os.environ)
        env["LT_RM"] = home
        env["LT_RM2"] = state_dir or ""
        subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                          "-Command", _REMOVE_PS], env=env, cwd=os.environ.get("TEMP") or os.path.expanduser("~"),
                         creationflags=0x00000008 | 0x00000200 | NO_WINDOW,   # detached, own group, no window
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:   # the Linux stand-in: a running program's file can simply be deleted
        shutil.rmtree(home, ignore_errors=True)
        if state_dir:
            shutil.rmtree(state_dir, ignore_errors=True)


# -- the extra copy that was opened ----------------------------------------------------------------
def stray_deletable(path: str) -> bool:
    """Only ever offer to delete a file that looks like a loose LinkTest program: it exists, is
    not the installed one, is called *linktest* and (on Windows) ends in .exe."""
    try:
        if not path or not os.path.isfile(path) or os.path.islink(path) or is_home(path):
            return False
        name = os.path.basename(path).lower()
        if "linktest" not in name or (IS_WIN and not name.endswith(".exe")):
            return False
        return os.path.getsize(path) > 1_000_000
    except OSError:
        return False


def delete_stray(path: str) -> None:
    if not stray_deletable(path):
        raise InstallError("That file is not a spare copy of LinkTest, so it was left alone.")
    err: Exception | None = None
    for _ in range(10):   # the copy that handed over may still be closing
        try:
            os.remove(path)
            return
        except FileNotFoundError:
            return
        except OSError as e:
            err = e
            time.sleep(0.5)
    raise InstallError(f"The file could not be deleted ({err}). You can delete it yourself: {path}")
