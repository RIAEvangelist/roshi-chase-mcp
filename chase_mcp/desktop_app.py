"""Native chromeless desktop app launcher, PWA manifest/SW, and local app installer for Roshi's Chase Bank MCP.

Follows Roshi Ecosystem Rule 12:
  - Always targets canonical HTTPS URL `https://roshi.chase.local/` (NEVER raw `127.0.0.1`).
  - Runs pre-open viability check (`ensure_canonical_hostname_viable`) before launching.
  - Serves `/manifest.webmanifest` and passthrough `/sw.js`.
  - Launches standalone chromeless `--app=https://roshi.chase.local/` window (1120x840) on desktop.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME
from .config import ensure_private_dir, get_default_config_dir
from .roshi_ecosystem import ensure_canonical_hostname_viable
from .setup_window import find_app_mode_browser

APP_NAME = "Roshi's Chase Bank"
APP_SHORT_NAME = "Roshi Chase"
APP_DESCRIPTION = "Local-First Read-Only Chase Bank Archive, Zelle Receipts, Statements, Checks & FTS5 Vault."

SERVICE_WORKER_JS = """/* Roshi's Chase Bank MCP — Local PWA Service Worker */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  event.respondWith(fetch(event.request));
});
"""


def build_web_manifest() -> dict[str, Any]:
    return {
        "name": APP_NAME,
        "short_name": APP_SHORT_NAME,
        "description": APP_DESCRIPTION,
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#08101c",
        "theme_color": "#08101c",
        "icons": [
            {"src": "/assets/logo.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
        ],
    }


def _install_state_path(state_dir: Path | None = None) -> Path:
    return ensure_private_dir(Path(state_dir or get_default_config_dir())) / "app_install.json"


def get_app_install_status(state_dir: Path | None = None) -> dict[str, Any]:
    p = _install_state_path(state_dir)
    if p.is_file():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except Exception:
            pass
    return {"installed": False, "dismissed": False, "canonical_url": f"{CANONICAL_URL}/"}


def mark_app_install_state(
    *,
    installed: bool | None = None,
    dismissed: bool | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    cur = get_app_install_status(state_dir)
    if installed is not None:
        cur["installed"] = bool(installed)
    if dismissed is not None:
        cur["dismissed"] = bool(dismissed)
    cur["canonical_url"] = f"{CANONICAL_URL}/"
    cur["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    _install_state_path(state_dir).write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
    return cur


def open_dashboard_window(
    *,
    port: int = DEFAULT_DASHBOARD_PORT,
    url_path: str = "/",
) -> dict[str, Any]:
    """Open `https://roshi.chase.local/` in a chromeless desktop app window after viability check."""
    viability = ensure_canonical_hostname_viable(hostname=CANONICAL_HOSTNAME, port=port)
    if not viability.get("viable"):
        return {
            "status": "hostname_not_viable",
            "canonical_url": f"{CANONICAL_URL}/",
            "diagnostics": viability,
            "message": (
                f"Canonical HTTPS hostname https://{CANONICAL_HOSTNAME}/ is not resolving or responding yet. "
                "Start the Chase dashboard daemon and ensure `roshi-server-manager-mcp` has synced hostnames & HTTPS."
            ),
        }

    target_url = f"{CANONICAL_URL}/{url_path.lstrip('/')}" if url_path != "/" else f"{CANONICAL_URL}/"
    exe, bname = find_app_mode_browser()
    if not exe:
        return {"status": "no_browser", "canonical_url": target_url, "error": "No Chromium app-mode browser found."}

    kwargs: dict[str, Any] = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
    else:
        kwargs["start_new_session"] = True

    subprocess.Popen([exe, f"--app={target_url}", "--window-size=1220,860"], **kwargs)
    return {
        "status": "opened",
        "browser": bname,
        "canonical_url": target_url,
        "service_id": SERVICE_ID,
        "service_name": SERVICE_NAME,
    }
