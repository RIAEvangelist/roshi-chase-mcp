"""Configuration, unified OS-native TWiN/Roshi storage paths, and read-only Chase safety invariants.

Storage Standard (`TWiN/Roshi-MCP`):
  - Windows: `%LOCALAPPDATA%\\TWiN\\Roshi-MCP\\chase\\` (`state/`, `vault/`, `exports/`, `logs/`)
  - macOS:   `~/Library/Application Support/TWiN/Roshi-MCP/chase/`
  - Linux:   `${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/chase/`
  - Shared:  `<root>/shared/` (`auth_preferences.json`, `privacy_patterns.json`)
  - Overridable via `TWIN_ROSHI_HOME` or `ROSHI_CHASE_HOME` (and per-dir overrides).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT

CHASE_ORIGIN = "https://secure.chase.com"
CHASE_HOME_URL = "https://secure.chase.com/web/auth/dashboard"
CHASE_LOGIN_URL = "https://secure.chase.com/web/auth/#/logon/logon/chaseOnline"
CHASE_STATEMENTS_URL = "https://secure.chase.com/web/auth/dashboard#/dashboard/documents/myDocs/index"
CHASE_ZELLE_ACTIVITY_URL = "https://secure.chase.com/web/auth/dashboard#/dashboard/oi-payments/quickpay/activity"

# Strict v1 Read-Only Guardrail: URL fragments / paths that are NEVER navigated to automatically
FORBIDDEN_WRITE_URL_TOKENS: tuple[str, ...] = (
    "/transfer/initiate",
    "/transfer/confirm",
    "/transfer/submit",
    "/quickpay/send",
    "/quickpay/request",
    "/zelle/send",
    "/billpay/pay",
    "/billpay/submit",
    "/wire/send",
    "/wire/submit",
    "/payments/submit",
    "/payments/confirm",
    "/externaltransfer/submit",
)

FORBIDDEN_WRITE_ACTION_KEYWORDS: tuple[str, ...] = (
    "send money",
    "send zelle",
    "submit payment",
    "confirm transfer",
    "confirm payment",
    "schedule payment",
    "send wire",
    "initiate wire",
    "pay bill",
    "transfer money now",
)


def get_twin_roshi_root() -> Path:
    """Return the unified OS-native TWiN/Roshi-MCP shared storage root."""
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(local_app) / "TWiN" / "Roshi-MCP").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP").resolve()
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(xdg) / "TWiN" / "Roshi-MCP").resolve()


def get_shared_dir() -> Path:
    """Return `<TWiN/Roshi-MCP>/shared/` for cross-MCP user configs and patterns."""
    return get_twin_roshi_root() / "shared"


def get_service_root() -> Path:
    """Return the isolated Chase service root under `<TWiN/Roshi-MCP>/chase/`."""
    override = os.environ.get("ROSHI_CHASE_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_twin_roshi_root() / "chase"


def get_default_config_dir() -> Path:
    override = os.environ.get("CHASE_MCP_CONFIG_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "state"


def get_default_vault_dir() -> Path:
    override = os.environ.get("CHASE_MCP_VAULT_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "vault"


def get_default_exports_dir() -> Path:
    override = os.environ.get("CHASE_MCP_EXPORTS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "exports"


def get_default_logs_dir() -> Path:
    override = os.environ.get("CHASE_MCP_LOGS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "logs"


DEFAULT_CONFIG_DIR = get_default_config_dir()
DEFAULT_VAULT_DIR = get_default_vault_dir()
DEFAULT_EXPORTS_DIR = get_default_exports_dir()
DEFAULT_LOGS_DIR = get_default_logs_dir()
DEFAULT_PORT = int(os.environ.get("CHASE_MCP_PORT") or DEFAULT_DASHBOARD_PORT)
DEFAULT_HOSTNAME = CANONICAL_HOSTNAME


def ensure_private_dir(path: Path) -> Path:
    """Create directory if needed and tighten permissions on POSIX (0700)."""
    resolved = Path(path).expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(resolved, 0o700)
        except OSError:
            pass
    return resolved


def tighten_file_permissions(path: Path) -> None:
    """Restrict file permissions to owner-only (0600) on POSIX."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def is_forbidden_write_url(url: str) -> bool:
    """Return True if a Chase URL matches a money-movement or payment-submission flow."""
    low = (url or "").strip().lower()
    return any(tok in low for tok in FORBIDDEN_WRITE_URL_TOKENS)


def is_forbidden_write_action(label: str) -> bool:
    """Return True if an interactive label suggests sending/submitting money."""
    low = " ".join((label or "").strip().lower().split())
    return any(kw in low for kw in FORBIDDEN_WRITE_ACTION_KEYWORDS)


def mask_account_number(raw: str | None) -> str:
    """Mask an account or card number down to its last 4 digits (e.g. `••••1234`)."""
    digits = "".join(ch for ch in str(raw or "") if ch.isdigit())
    if not digits:
        return ""
    if len(digits) <= 4:
        return f"••••{digits}"
    return f"••••{digits[-4:]}"
