"""Native desktop app-mode browser discovery & desktop session helpers for Roshi's Chase Bank MCP."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any


def find_app_mode_browser() -> tuple[str | None, str | None]:
    """Return `(executable_path, browser_name)` for a Chromium browser supporting `--app=`."""
    candidates: list[tuple[str, list[str]]] = [
        (
            "chrome",
            [
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                str(Path.home() / r"AppData\Local\Google\Chrome\Application\chrome.exe"),
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/usr/bin/google-chrome",
                "/usr/bin/google-chrome-stable",
            ],
        ),
        (
            "msedge",
            [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "/usr/bin/microsoft-edge",
            ],
        ),
        (
            "brave",
            [
                r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                "/usr/bin/brave-browser",
            ],
        ),
    ]
    for name, paths in candidates:
        for p in paths:
            if Path(p).exists():
                return p, name
    for cmd, name in (("google-chrome", "chrome"), ("chrome", "chrome"), ("msedge", "msedge"), ("brave-browser", "brave")):
        found = shutil.which(cmd)
        if found:
            return found, name
    return None, None


def get_desktop_session_info() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"platform": "windows", "interactive_desktop": True}
    if sys.platform == "darwin":
        return {"platform": "macos", "interactive_desktop": True}
    return {"platform": "linux", "interactive_desktop": bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))}
