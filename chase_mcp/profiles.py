"""Multi-Account Chase Login Profile Registry for Roshi's Chase Bank MCP.

Supports managing multiple Chase logins (e.g., Personal, Business, Joint, Family),
each mapped cleanly to its own browser + Chrome `--profile-directory` (discovered safely
from Chromium `Local State`), without ever storing Chase passwords or cookies here.

Stored strictly outside source repositories at `<TWiN/Roshi-MCP>/chase/state/profiles.json`.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import threading
from pathlib import Path
from typing import Any

from .browser_profiles import discover_browser_profiles
from .config import ensure_private_dir, get_default_config_dir, tighten_file_permissions

_LOCK = threading.Lock()


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def slugify_profile_id(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "_", (raw or "").strip().lower()).strip("_-")
    return slug[:48] or "default"


def profiles_path(config_dir: Path | str | None = None) -> Path:
    base = Path(config_dir).expanduser().resolve() if config_dir else get_default_config_dir()
    return base / "profiles.json"


def _default_profiles_doc() -> dict[str, Any]:
    return {
        "version": 1,
        "default_profile": "default",
        "profiles": {
            "default": {
                "profile_id": "default",
                "label": "Primary Chase Account",
                "account_scope": "personal",
                "browser": "chrome",
                "profile_directory": "",
                "account_hint": "",
                "notes": "",
                "created_at": _now_iso(),
                "updated_at": _now_iso(),
                "last_synced_at": "",
            }
        },
    }


def _atomic_write(path: Path, data: dict[str, Any]) -> None:
    ensure_private_dir(path.parent)
    tmp = path.with_suffix(f".json.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    os.replace(tmp, path)
    tighten_file_permissions(path)


class ChaseProfileStore:
    """Thread-safe local registry of Chase login profiles (zero passwords/secrets)."""

    def __init__(self, config_dir: Path | str | None = None) -> None:
        self.config_dir = Path(config_dir).expanduser().resolve() if config_dir else get_default_config_dir()
        self.path = profiles_path(self.config_dir)

    def _load_doc(self) -> dict[str, Any]:
        with _LOCK:
            if not self.path.is_file():
                return _default_profiles_doc()
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("profiles"), dict) and raw["profiles"]:
                    return raw
            except Exception:
                pass
            return _default_profiles_doc()

    def _save_doc(self, doc: dict[str, Any]) -> None:
        with _LOCK:
            _atomic_write(self.path, doc)

    def list_profiles(self) -> list[dict[str, Any]]:
        doc = self._load_doc()
        default_id = str(doc.get("default_profile") or "")
        out: list[dict[str, Any]] = []
        for pid, entry in doc["profiles"].items():
            if not isinstance(entry, dict):
                continue
            item = dict(entry)
            item["profile_id"] = pid
            item["is_default"] = pid == default_id
            out.append(item)
        out.sort(key=lambda x: (not x.get("is_default", False), str(x.get("label") or x["profile_id"]).lower()))
        return out

    def get_profile(self, profile_id: str = "") -> dict[str, Any]:
        doc = self._load_doc()
        profiles = doc["profiles"]
        default_id = str(doc.get("default_profile") or next(iter(profiles)))
        pid = slugify_profile_id(profile_id) if (profile_id or "").strip() else default_id
        if pid in profiles:
            item = dict(profiles[pid])
            item["profile_id"] = pid
            item["is_default"] = pid == default_id
            return item
        # Match by label substring if caller passed display label
        low = (profile_id or "").strip().lower()
        for k, v in profiles.items():
            if isinstance(v, dict) and str(v.get("label") or "").strip().lower() == low:
                item = dict(v)
                item["profile_id"] = k
                item["is_default"] = k == default_id
                return item
        raise KeyError(f"Chase profile not found: {profile_id!r}")

    def upsert_profile(
        self,
        *,
        profile_id: str = "",
        label: str,
        account_scope: str = "personal",
        browser: str = "chrome",
        profile_directory: str = "",
        account_hint: str = "",
        notes: str = "",
        set_default: bool = False,
    ) -> dict[str, Any]:
        doc = self._load_doc()
        pid = slugify_profile_id(profile_id or label)
        now = _now_iso()
        existing = doc["profiles"].get(pid) if isinstance(doc["profiles"].get(pid), dict) else {}
        scope_norm = (account_scope or "personal").strip().lower()
        if scope_norm not in ("personal", "business", "joint", "trust", "other"):
            scope_norm = "personal"

        entry = {
            "profile_id": pid,
            "label": (label or existing.get("label") or pid).strip(),
            "account_scope": scope_norm,
            "browser": (browser or existing.get("browser") or "chrome").strip().lower(),
            "profile_directory": (profile_directory if profile_directory is not None else existing.get("profile_directory", "")).strip(),
            "account_hint": (account_hint if account_hint is not None else existing.get("account_hint", "")).strip(),
            "notes": (notes if notes is not None else existing.get("notes", "")).strip(),
            "created_at": str(existing.get("created_at") or now),
            "updated_at": now,
            "last_synced_at": str(existing.get("last_synced_at") or ""),
        }
        doc["profiles"][pid] = entry
        if set_default or not doc.get("default_profile") or doc["default_profile"] not in doc["profiles"]:
            doc["default_profile"] = pid
        self._save_doc(doc)
        res = dict(entry)
        res["is_default"] = doc["default_profile"] == pid
        return res

    def set_default(self, profile_id: str) -> dict[str, Any]:
        doc = self._load_doc()
        pid = slugify_profile_id(profile_id)
        if pid not in doc["profiles"]:
            raise KeyError(f"Chase profile not found: {profile_id!r}")
        doc["default_profile"] = pid
        self._save_doc(doc)
        return self.get_profile(pid)

    def remove_profile(self, profile_id: str) -> dict[str, Any]:
        doc = self._load_doc()
        pid = slugify_profile_id(profile_id)
        if pid not in doc["profiles"]:
            raise KeyError(f"Chase profile not found: {profile_id!r}")
        if len(doc["profiles"]) <= 1:
            raise ValueError("Cannot remove the last remaining Chase profile. Add another profile first.")
        removed = doc["profiles"].pop(pid)
        if doc.get("default_profile") == pid:
            doc["default_profile"] = next(iter(doc["profiles"]))
        self._save_doc(doc)
        return {"removed": removed, "default_profile": doc["default_profile"]}

    def mark_synced(self, profile_id: str) -> None:
        doc = self._load_doc()
        pid = slugify_profile_id(profile_id)
        if pid in doc["profiles"] and isinstance(doc["profiles"][pid], dict):
            doc["profiles"][pid]["last_synced_at"] = _now_iso()
            doc["profiles"][pid]["updated_at"] = _now_iso()
            self._save_doc(doc)

    def discover_chrome_profiles(self, browser: str = "chrome") -> list[dict[str, Any]]:
        """Safely list available Chromium profiles (`Default`, `Profile 1`, etc.) from `Local State`."""
        try:
            return discover_browser_profiles(browser_id=browser)
        except Exception:
            return []
