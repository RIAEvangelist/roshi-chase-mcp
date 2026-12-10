"""Roshi Live-Browser Profile Sign-In, Auto-Spawn Chrome, Persistent Single-Approval CDP Broker & Agent Tab Indicator.

Implements the global Roshi Live-Browser Standard (`roshi-google-web-signin`) for Chase Bank:
  - Chrome-first system browser discovery across Windows/macOS/Linux + persisted `preferred_browser`.
  - Official `DevToolsActivePort` detection with TCP socket liveness verification (NEVER exposes `ws_url`).
  - Auto-spawns the user's real Chrome window directly onto Chase Online (zero custom flags, never `about:blank`).
  - Persistent single-approval keep-alive CDP worker thread (`PersistentChaseBridge`) inside the local
    daemon so repeated MCP/CLI calls reuse ONE WebSocket with zero repeat Chrome 144+ "Allow?" prompts.
  - Strips `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` before `sync_playwright().start()` so loopback CDP never hangs.
  - Automatic `403 Forbidden` recovery: surfaces Chrome and opens `chrome://inspect/#remote-debugging`
    (`edge://inspect/#remote-debugging` for Edge) with `force_open=True`.
  - Global "Under Agent Control" visual tab indicator (Shadow DOM perimeter frame + branded corner pill
    + custom Chase logo favicon swap + `<meta name="theme-color">` tint + `[Roshi Chase] ` title prefix).
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import SERVICE_ID
from .config import ensure_private_dir, get_default_config_dir

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

BROWSER_PRIORITY = ("chrome", "brave", "msedge", "vivaldi", "opera", "chromium")

_BROWSER_META: dict[str, dict[str, Any]] = {
    "chrome": {
        "name": "Google Chrome",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "process_names": ("chrome.exe", "google-chrome", "Google Chrome"),
        "win_paths": (
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
        ),
        "win_user_data": r"%LOCALAPPDATA%\Google\Chrome\User Data",
        "mac_app": "Google Chrome",
        "mac_user_data": "~/Library/Application Support/Google/Chrome",
        "linux_cmds": ("google-chrome", "google-chrome-stable", "chrome"),
        "linux_user_data": "~/.config/google-chrome",
    },
    "brave": {
        "name": "Brave Browser",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "process_names": ("brave.exe", "brave-browser", "Brave Browser"),
        "win_paths": (
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
        ),
        "win_user_data": r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data",
        "mac_app": "Brave Browser",
        "mac_user_data": "~/Library/Application Support/BraveSoftware/Brave-Browser",
        "linux_cmds": ("brave-browser", "brave"),
        "linux_user_data": "~/.config/BraveSoftware/Brave-Browser",
    },
    "msedge": {
        "name": "Microsoft Edge",
        "inspect_url": "edge://inspect/#remote-debugging",
        "process_names": ("msedge.exe", "microsoft-edge", "Microsoft Edge"),
        "win_paths": (
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe",
        ),
        "win_user_data": r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
        "mac_app": "Microsoft Edge",
        "mac_user_data": "~/Library/Application Support/Microsoft Edge",
        "linux_cmds": ("microsoft-edge", "microsoft-edge-stable", "msedge"),
        "linux_user_data": "~/.config/microsoft-edge",
    },
    "vivaldi": {
        "name": "Vivaldi",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "process_names": ("vivaldi.exe", "vivaldi", "Vivaldi"),
        "win_paths": (r"%LOCALAPPDATA%\Vivaldi\Application\vivaldi.exe",),
        "win_user_data": r"%LOCALAPPDATA%\Vivaldi\User Data",
        "mac_app": "Vivaldi",
        "mac_user_data": "~/Library/Application Support/Vivaldi",
        "linux_cmds": ("vivaldi", "vivaldi-stable"),
        "linux_user_data": "~/.config/vivaldi",
    },
    "chromium": {
        "name": "Chromium",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "process_names": ("chromium.exe", "chromium", "chromium-browser"),
        "win_paths": (r"%LOCALAPPDATA%\Chromium\Application\chrome.exe",),
        "win_user_data": r"%LOCALAPPDATA%\Chromium\User Data",
        "mac_app": "Chromium",
        "mac_user_data": "~/Library/Application Support/Chromium",
        "linux_cmds": ("chromium", "chromium-browser"),
        "linux_user_data": "~/.config/chromium",
    },
}


def _expand(p: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(p)))


def _auth_prefs_path(config_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(config_dir or get_default_config_dir()))
    return base / "auth_preferences.json"


def load_preferred_browser(config_dir: Path | None = None) -> str:
    p = _auth_prefs_path(config_dir)
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            val = str(data.get("preferred_browser") or "").strip().lower()
            if val in _BROWSER_META:
                return val
        except Exception:
            pass
    return "chrome"


def save_preferred_browser(browser_id: str, config_dir: Path | None = None) -> str:
    bid = (browser_id or "chrome").strip().lower()
    if bid not in _BROWSER_META:
        raise ValueError(f"Unsupported browser {browser_id!r}; expected one of {list(_BROWSER_META)}")
    p = _auth_prefs_path(config_dir)
    p.write_text(json.dumps({"preferred_browser": bid}, indent=2) + "\n", encoding="utf-8")
    return bid


def get_remote_debugging_url(browser_id: str) -> str:
    meta = _BROWSER_META.get((browser_id or "chrome").lower(), _BROWSER_META["chrome"])
    return str(meta["inspect_url"])


def _find_browser_executable(browser_id: str) -> str | None:
    meta = _BROWSER_META.get(browser_id)
    if not meta:
        return None
    if sys.platform == "win32":
        for raw in meta.get("win_paths", ()):
            cand = _expand(raw)
            if cand.is_file():
                return str(cand)
        return shutil.which(browser_id)
    if sys.platform == "darwin":
        app = meta.get("mac_app")
        if app:
            mac_bin = Path(f"/Applications/{app}.app/Contents/MacOS/{app}")
            if mac_bin.is_file():
                return str(mac_bin)
        return shutil.which(browser_id)
    for cmd in meta.get("linux_cmds", ()):
        found = shutil.which(cmd)
        if found:
            return found
    return None


def _browser_user_data_dir(browser_id: str) -> Path | None:
    meta = _BROWSER_META.get(browser_id)
    if not meta:
        return None
    if sys.platform == "win32":
        raw = meta.get("win_user_data")
    elif sys.platform == "darwin":
        raw = meta.get("mac_user_data")
    else:
        raw = meta.get("linux_user_data")
    return _expand(raw) if raw else None


def detect_live_browser_cdp(browser_id: str = "chrome") -> dict[str, Any] | None:
    """Detect an actively listening Chromium `DevToolsActivePort` via live TCP socket probe.

    SECURITY: Internal only — callers MUST NEVER expose `ws_url` or `ws_path` in APIs/logs.
    """
    ud = _browser_user_data_dir(browser_id)
    if not ud:
        return None
    dap = ud / "DevToolsActivePort"
    if not dap.is_file():
        return None
    try:
        lines = [ln.strip() for ln in dap.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
        if len(lines) < 2:
            return None
        port = int(lines[0])
        ws_path = lines[1]
        if port <= 0 or port > 65535 or not ws_path.startswith("/"):
            return None
    except Exception:
        return None

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.35):
            pass
    except OSError:
        return None

    return {
        "browser_id": browser_id,
        "port": port,
        "ws_path": ws_path,
        "ws_url": f"ws://127.0.0.1:{port}{ws_path}",
        "user_data_dir": str(ud),
    }


def is_browser_running(browser_id: str = "chrome") -> bool:
    meta = _BROWSER_META.get((browser_id or "chrome").lower(), _BROWSER_META["chrome"])
    names = [n.lower() for n in meta.get("process_names", ())]
    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            ).lower()
            return any(f'"{n}"' in out for n in names)
        except Exception:
            return False
    try:
        out = subprocess.check_output(["ps", "-A", "-o", "comm="], text=True, stderr=subprocess.DEVNULL, timeout=3).lower()
        return any(n in out for n in names)
    except Exception:
        return False


def discover_system_browsers(config_dir: Path | None = None) -> dict[str, Any]:
    """Discover installed Chromium browsers Chrome-first (strictly secret-free — NEVER includes ws_url)."""
    preferred = load_preferred_browser(config_dir)
    browsers: list[dict[str, Any]] = []
    for bid in BROWSER_PRIORITY:
        exe = _find_browser_executable(bid)
        if not exe:
            continue
        live = detect_live_browser_cdp(bid) is not None
        running = is_browser_running(bid)
        ud = _browser_user_data_dir(bid)
        browsers.append(
            {
                "id": bid,
                "name": _BROWSER_META[bid]["name"],
                "installed": True,
                "running": running,
                "live_attach_ready": live,
                "remote_debugging_url": get_remote_debugging_url(bid),
                "has_devtools_file": bool(ud and (ud / "DevToolsActivePort").is_file()),
                "is_preferred": bid == preferred,
            }
        )
    effective = preferred if any(b["id"] == preferred for b in browsers) else (browsers[0]["id"] if browsers else "chrome")
    return {
        "preferred_browser": preferred,
        "effective_browser": effective,
        "browsers": browsers,
    }


def bring_browser_window_to_front(browser_id: str = "chrome") -> bool:
    if sys.platform != "win32":
        return False
    meta = _BROWSER_META.get((browser_id or "chrome").lower(), _BROWSER_META["chrome"])
    hints = ("chrome",) if browser_id == "chrome" else (meta["name"].lower().split()[0],)
    try:
        user32 = ctypes.windll.user32
        found_hwnds: list[int] = []

        @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value.lower()
            if any(h in title for h in hints):
                found_hwnds.append(hwnd)
            return True

        user32.EnumWindows(_enum_cb, 0)
        if found_hwnds:
            hwnd = found_hwnds[0]
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE
            user32.SetForegroundWindow(hwnd)
            return True
    except Exception:
        pass
    return False


def open_url_in_user_browser(
    url: str,
    *,
    browser_id: str = "chrome",
    profile_directory: str | None = None,
    account_hint: str | None = None,
    mcp_id: str = SERVICE_ID,
) -> dict[str, Any]:
    """Launch or open a URL directly in the resolved `--profile-directory` of the user's REAL browser (NEVER about:blank)."""
    from .browser_profiles import (
        is_isolated_windows_desktop,
        resolve_profile_for_account,
        try_delegate_open_via_server_manager,
    )

    if not url or url.strip().lower() == "about:blank":
        raise ValueError("Target URL must be a real page URL, never about:blank.")

    resolved = resolve_profile_for_account(
        account_hint=account_hint,
        profile_directory=profile_directory,
        browser_id=browser_id,
        mcp_id=mcp_id,
    )
    target_profile = resolved.get("profile_directory")
    browser_id = str(resolved.get("browser") or browser_id)

    if is_isolated_windows_desktop():
        delegated = try_delegate_open_via_server_manager(
            url,
            browser_id=browser_id,
            profile_directory=target_profile,
            account_hint=account_hint,
            mcp_id=mcp_id,
        )
        if delegated is not None:
            return {
                "launched": True,
                "browser_id": browser_id,
                "profile_directory": target_profile,
                "url": url,
                "delegated": True,
            }

    exe = _find_browser_executable(browser_id)
    if not exe:
        for cand in BROWSER_PRIORITY:
            exe = _find_browser_executable(cand)
            if exe:
                browser_id = cand
                break
    if not exe:
        return {"launched": False, "browser_id": browser_id, "error": "No supported Chromium browser installed."}

    kwargs: dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
    else:
        kwargs["start_new_session"] = True

    cmd = [exe]
    if target_profile:
        cmd.append(f"--profile-directory={target_profile}")
    cmd.append(url)
    subprocess.Popen(cmd, **kwargs)
    return {"launched": True, "browser_id": browser_id, "profile_directory": target_profile, "url": url}


def open_remote_debugging_setup(browser_id: str = "chrome", *, force_open: bool = False) -> dict[str, Any]:
    inspect_url = get_remote_debugging_url(browser_id)
    if not force_open and detect_live_browser_cdp(browser_id) is not None:
        bring_browser_window_to_front(browser_id)
        return {
            "opened": False,
            "already_ready": True,
            "browser_id": browser_id,
            "remote_debugging_url": inspect_url,
        }
    res = open_url_in_user_browser(inspect_url, browser_id=browser_id)
    time.sleep(0.5)
    bring_browser_window_to_front(browser_id)
    return {
        "opened": bool(res.get("launched")),
        "browser_id": res.get("browser_id", browser_id),
        "remote_debugging_url": inspect_url,
        "error": res.get("error", ""),
    }


def ensure_browser_ready_for_cdp(
    *,
    browser_id: str = "chrome",
    target_url: str,
    wait_seconds: float = 8.0,
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> dict[str, Any]:
    live = detect_live_browser_cdp(browser_id)
    if live is not None:
        return {"live_cdp": live, "browser_spawned": False, "needs_remote_debugging_toggle": False}

    was_running = is_browser_running(browser_id)
    spawned = False
    if not was_running:
        open_kwargs: dict[str, Any] = {"browser_id": browser_id}
        if profile_directory:
            open_kwargs["profile_directory"] = profile_directory
        if account_hint:
            open_kwargs["account_hint"] = account_hint
        launch_res = open_url_in_user_browser(target_url, **open_kwargs)
        if not launch_res.get("launched"):
            return {
                "live_cdp": None,
                "browser_spawned": False,
                "needs_remote_debugging_toggle": True,
                "error": launch_res.get("error") or f"Could not spawn {browser_id}.",
            }
        spawned = True
        deadline = time.monotonic() + max(2.0, float(wait_seconds))
        while time.monotonic() < deadline:
            live = detect_live_browser_cdp(browser_id)
            if live is not None:
                return {"live_cdp": live, "browser_spawned": True, "needs_remote_debugging_toggle": False}
            time.sleep(0.4)

    open_remote_debugging_setup(browser_id, force_open=True)
    return {
        "live_cdp": None,
        "browser_spawned": spawned,
        "needs_remote_debugging_toggle": True,
        "remote_debugging_url": get_remote_debugging_url(browser_id),
    }


# --- Visual "Under Agent Control" Tab Indicator (Shadow DOM + Favicon + Theme Tint + Title) ---

_LOGO_DATA_URI_CACHE: str | None = None


def _logo_data_uri() -> str:
    global _LOGO_DATA_URI_CACHE
    if _LOGO_DATA_URI_CACHE is not None:
        return _LOGO_DATA_URI_CACHE
    p = ASSETS_DIR / "logo.png"
    if p.is_file():
        try:
            b64 = base64.b64encode(p.read_bytes()).decode("ascii")
            _LOGO_DATA_URI_CACHE = f"data:image/png;base64,{b64}"
            return _LOGO_DATA_URI_CACHE
        except Exception:
            pass
    _LOGO_DATA_URI_CACHE = ""
    return ""


_INDICATOR_APPLY_JS = """
({ serviceName, statusText, accent = "#d4a853", secondary = "#38bdf8", themeColor = "#0b2545",
   faviconDataUri = "", mode = "active", titlePrefix = "[Roshi Chase] " }) => {
  const HOST_ID = "roshi-agent-control-host";
  const ringColor = mode === "watching" ? secondary : accent;
  if (typeof window.__roshiOrigTitle !== "string") {
    window.__roshiOrigTitle = document.title || "";
  }
  if (mode === "active" && titlePrefix && !document.title.startsWith(titlePrefix)) {
    document.title = titlePrefix + window.__roshiOrigTitle;
  } else if (mode === "watching" && window.__roshiOrigTitle) {
    document.title = window.__roshiOrigTitle;
  }
  if (!window.__roshiOrigFavicons) {
    window.__roshiOrigFavicons = Array.from(
      document.querySelectorAll('link[rel~="icon"], link[rel="shortcut icon"]')
    ).map((el) => ({ el, href: el.getAttribute("href") || "", rel: el.getAttribute("rel") || "icon" }));
  }
  const svgBadge = `data:image/svg+xml,${encodeURIComponent(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">` +
    `<circle cx="32" cy="32" r="30" fill="#08101c" stroke="${ringColor}" stroke-width="5"/>` +
    `<rect x="18" y="18" width="28" height="28" rx="6" fill="none" stroke="${secondary}" stroke-width="4"/>` +
    `</svg>`
  )}`;
  const targetIcon = faviconDataUri || svgBadge;
  let iconEl = document.getElementById("roshi-agent-favicon");
  if (!iconEl) {
    window.__roshiOrigFavicons.forEach((f) => f.el.remove());
    iconEl = document.createElement("link");
    iconEl.id = "roshi-agent-favicon";
    iconEl.rel = "icon";
    (document.head || document.documentElement).appendChild(iconEl);
  }
  iconEl.href = targetIcon;
  let themeEl = document.querySelector('meta[name="theme-color"]');
  if (typeof window.__roshiOrigThemeColor === "undefined") {
    window.__roshiOrigThemeColor = themeEl ? (themeEl.getAttribute("content") || "") : null;
  }
  if (!themeEl) {
    themeEl = document.createElement("meta");
    themeEl.name = "theme-color";
    themeEl.id = "roshi-agent-theme-color";
    (document.head || document.documentElement).appendChild(themeEl);
  }
  themeEl.setAttribute("content", mode === "watching" ? "#0b2545" : themeColor);
  let host = document.getElementById(HOST_ID);
  if (!host) {
    host = document.createElement("div");
    host.id = HOST_ID;
    host.style.cssText = "position:fixed;inset:0;pointer-events:none;z-index:2147483647;";
    (document.documentElement || document.body).appendChild(host);
  }
  const shadow = host.shadowRoot || host.attachShadow({ mode: "open" });
  const borderOp = mode === "watching" ? "0.45" : "0.92";
  const logoHtml = faviconDataUri ? `<img class="logo" src="${faviconDataUri}" alt="" />` : "";
  shadow.innerHTML = `
    <style>
      .frame { position:fixed; inset:0; pointer-events:none;
        box-shadow: inset 0 0 0 3px ${ringColor}, inset 0 0 18px ${ringColor};
        opacity: ${borderOp}; transition: opacity 0.25s ease; }
      .pill { position:fixed; top:10px; right:14px; pointer-events:none;
        display:inline-flex; align-items:center; gap:8px; padding:6px 12px;
        border-radius:999px; font:600 12px/1.2 system-ui,-apple-system,Segoe UI,sans-serif;
        color:#e8eef7; background:rgba(8,16,28,0.92);
        border:1px solid ${ringColor}; box-shadow:0 8px 24px rgba(0,0,0,0.45); }
      .logo { width:16px; height:16px; object-fit:contain; border-radius:4px; }
      .dot { width:8px; height:8px; border-radius:50%; background:${ringColor};
        box-shadow:0 0 10px ${ringColor}; animation:pulse 1.4s ease-in-out infinite; }
      @keyframes pulse { 0%,100%{opacity:1;transform:scale(1);} 50%{opacity:0.45;transform:scale(0.82);} }
      .ro { font-size:10px; padding:2px 6px; border-radius:999px; background:rgba(56,189,248,0.18); color:#38bdf8; border:1px solid rgba(56,189,248,0.4); }
      .sub { color:#93a4bd; font-weight:500; }
    </style>
    <div class="frame"></div>
    <div class="pill" role="status" aria-live="polite">
      <span class="dot"></span>${logoHtml}
      <span>${serviceName}</span>
      <span class="ro">READ-ONLY</span>
      <span class="sub">· ${statusText}</span>
    </div>`;
}
"""

_INDICATOR_CLEAR_JS = """
() => {
  const host = document.getElementById("roshi-agent-control-host");
  if (host) host.remove();
  const iconEl = document.getElementById("roshi-agent-favicon");
  if (iconEl) iconEl.remove();
  if (Array.isArray(window.__roshiOrigFavicons)) {
    window.__roshiOrigFavicons.forEach((f) => {
      try {
        f.el.setAttribute("href", f.href);
        (document.head || document.documentElement).appendChild(f.el);
      } catch (_) {}
    });
    delete window.__roshiOrigFavicons;
  }
  const themeEl = document.querySelector('meta[name="theme-color"]');
  if (typeof window.__roshiOrigThemeColor !== "undefined") {
    if (window.__roshiOrigThemeColor === null) {
      if (themeEl && themeEl.id === "roshi-agent-theme-color") themeEl.remove();
    } else if (themeEl) {
      themeEl.setAttribute("content", window.__roshiOrigThemeColor);
    }
    delete window.__roshiOrigThemeColor;
  }
  if (typeof window.__roshiOrigTitle === "string") {
    document.title = window.__roshiOrigTitle;
    delete window.__roshiOrigTitle;
  }
}
"""


def apply_agent_tab_indicator(page: Any, status_text: str, *, mode: str = "active") -> None:
    if callable(getattr(type(page), "set_indicator", None)):
        try:
            page.set_indicator(status_text, mode=mode, service_name="Roshi Chase")
            return
        except Exception:
            pass
    try:
        page.evaluate(
            _INDICATOR_APPLY_JS,
            {
                "serviceName": "Roshi Chase",
                "statusText": status_text,
                "accent": "#d4a853",
                "secondary": "#38bdf8",
                "themeColor": "#0b2545",
                "faviconDataUri": _logo_data_uri(),
                "mode": mode,
                "titlePrefix": "[Roshi Chase] ",
            },
        )
    except Exception:
        pass


def clear_agent_tab_indicator(page: Any) -> None:
    if callable(getattr(type(page), "clear_indicator", None)):
        try:
            page.clear_indicator()
            return
        except Exception:
            pass
    try:
        page.evaluate(_INDICATOR_CLEAR_JS)
    except Exception:
        pass


class PersistentChaseBridge:
    """Holds a short-lived keep-alive CDP connection with continuous pipe pumping and idle auto-detach."""

    def __init__(self) -> None:
        self._jobs: queue.Queue[tuple[Callable[[Any], Any] | None, threading.Event, dict[str, Any]]] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._pw: Any = None
        self._browser: Any = None
        self._browser_id: str = ""
        self._ws_url: str = ""
        self._last_used_at: float = 0.0
        self._idle_detach_sec: float = float(os.environ.get("ROSHI_CDP_IDLE_DETACH_SEC", "20"))

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._thread = threading.Thread(target=self._run_loop, name="roshi-chase-cdp-bridge", daemon=True)
            self._thread.start()

    def _pump_playwright(self) -> None:
        if self._pw is None:
            return
        sync_fn = getattr(self._pw, "_sync", None)
        if callable(sync_fn):
            try:
                sync_fn(asyncio.sleep(0.05))
                return
            except Exception:
                pass
        time.sleep(0.05)

    def _teardown_cdp(self) -> None:
        if self._browser is not None:
            try:
                self._browser.close()
            except Exception:
                pass
            self._browser = None
            self._browser_id = ""
            self._ws_url = ""
        if self._pw is not None:
            try:
                self._pw.stop()
            except Exception:
                pass
            self._pw = None

    def _run_loop(self) -> None:
        while True:
            if self._browser is not None:
                try:
                    fn, done, box = self._jobs.get(timeout=0.05)
                except queue.Empty:
                    if self._idle_detach_sec > 0 and (time.time() - (self._last_used_at or time.time())) >= self._idle_detach_sec:
                        self._teardown_cdp()
                    else:
                        self._pump_playwright()
                    continue
            else:
                fn, done, box = self._jobs.get()
            if fn is None:
                self._teardown_cdp()
                done.set()
                return
            try:
                box["result"] = fn(self)
                box["ok"] = True
            except Exception as exc:
                box["error"] = exc
                box["ok"] = False
            finally:
                if self._browser is not None:
                    self._last_used_at = time.time()
                done.set()

    def _start_playwright_clean(self) -> Any:
        from playwright.sync_api import sync_playwright

        # Strip proxy env vars so loopback CDP websocket connections never stall on corporate/system proxies
        saved: dict[str, str] = {}
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            if var in os.environ:
                saved[var] = os.environ.pop(var)
        try:
            return sync_playwright().start()
        finally:
            os.environ.update(saved)

    def get_cdp_browser(
        self,
        *,
        browser_id: str,
        target_url: str,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[Any, dict[str, Any]]:
        if self._browser is not None and self._browser_id == browser_id:
            try:
                if self._browser.is_connected():
                    return self._browser, {"reused_session": True}
            except Exception:
                self._browser = None

        prep = ensure_browser_ready_for_cdp(
            browser_id=browser_id,
            target_url=target_url,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        live = prep.get("live_cdp")
        if not live:
            raise ConnectionError(
                json.dumps(
                    {
                        "code": "needs_remote_debugging_toggle",
                        "browser_id": browser_id,
                        "browser_spawned": bool(prep.get("browser_spawned")),
                        "remote_debugging_url": get_remote_debugging_url(browser_id),
                        "message": (
                            f"Enable Remote Debugging in {_BROWSER_META.get(browser_id, {}).get('name', browser_id)} at "
                            f"{get_remote_debugging_url(browser_id)} and click Allow so Roshi can attach to your signed-in Chase profile."
                        ),
                    }
                )
            )

        if self._pw is None:
            self._pw = self._start_playwright_clean()

        bring_browser_window_to_front(browser_id)
        try:
            self._browser = self._pw.chromium.connect_over_cdp(live["ws_url"], timeout=60_000)
            self._browser_id = browser_id
            self._ws_url = live["ws_url"]
            return self._browser, {"reused_session": False, "browser_spawned": bool(prep.get("browser_spawned"))}
        except Exception as exc:
            err_l = str(exc).lower()
            if any(k in err_l for k in ("403", "forbidden", "websocket", "refused", "timeout")):
                open_remote_debugging_setup(browser_id, force_open=True)
            raise ConnectionError(
                json.dumps(
                    {
                        "code": "cdp_rejected_or_403",
                        "browser_id": browser_id,
                        "remote_debugging_url": get_remote_debugging_url(browser_id),
                        "message": (
                            f"{_BROWSER_META.get(browser_id, {}).get('name', browser_id)} rejected or timed out remote debugging attach "
                            f"({exc}). Opened {get_remote_debugging_url(browser_id)} — click Allow and retry."
                        ),
                    }
                )
            ) from exc

    def execute(self, fn: Callable[[Any], Any], *, timeout: float = 300.0) -> Any:
        self._ensure_worker()
        done = threading.Event()
        box: dict[str, Any] = {}
        self._jobs.put((fn, done, box))
        if not done.wait(timeout=timeout):
            raise TimeoutError("Timed out waiting for persistent Chase live-browser CDP bridge.")
        if not box.get("ok"):
            raise box["error"]
        return box["result"]


_BRIDGE_SINGLETON: PersistentChaseBridge | None = None


def get_chase_cdp_bridge() -> PersistentChaseBridge:
    global _BRIDGE_SINGLETON
    if _BRIDGE_SINGLETON is None:
        _BRIDGE_SINGLETON = PersistentChaseBridge()
    return _BRIDGE_SINGLETON
