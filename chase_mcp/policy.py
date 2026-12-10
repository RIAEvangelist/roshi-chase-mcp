"""CLI-lockable financial safety, read-only guardrail, account ignore lists, and redaction policy.

Stored outside source repositories under `<TWiN/Roshi-MCP>/chase/state/policy.json`.
In v1, `read_only_mode` is strictly enforced (`True`) — no money movement, transfers,
bill payments, wires, or Zelle sends are ever permitted.
When locked from the CLI (`roshi-chase-cli policy lock`), no AI agent can weaken
ignore lists, redaction rules, or masking settings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import (
    ensure_private_dir,
    get_default_config_dir,
    get_shared_dir,
    mask_account_number,
    tighten_file_permissions,
)


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to modify a CLI-locked Chase policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation is blocked by the local Chase safety or privacy policy."""


def _load_shared_privacy_patterns() -> list[dict[str, str]]:
    """Load optional cross-MCP user redaction patterns from `<TWiN/Roshi-MCP>/shared/privacy_patterns.json`."""
    path = get_shared_dir() / "privacy_patterns.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [r for r in raw if isinstance(r, dict) and r.get("pattern")]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [r for r in raw["patterns"] if isinstance(r, dict) and r.get("pattern")]
    except Exception:
        pass
    return []


DEFAULT_REDACTION_PATTERNS: list[dict[str, str]] = [
    {"name": "ssn", "pattern": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[REDACTED-SSN]"},
    {"name": "card_number", "pattern": r"\b(?:\d[ -]*?){13,16}\b", "replacement": "[REDACTED-CARD]"},
]


@dataclass
class ChasePolicy:
    locked: bool = False
    read_only_mode: bool = True
    mask_account_numbers: bool = True
    ignored_accounts: list[str] = field(default_factory=list)
    ignored_account_masks: list[str] = field(default_factory=list)
    ignored_categories: list[str] = field(default_factory=list)
    ignored_payees: list[str] = field(default_factory=list)
    redaction_patterns: list[dict[str, str]] = field(
        default_factory=lambda: [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locked": bool(self.locked),
            "read_only_mode": True,  # Strictly read-only in v1
            "mask_account_numbers": bool(self.mask_account_numbers),
            "ignored_accounts": list(self.ignored_accounts),
            "ignored_account_masks": list(self.ignored_account_masks),
            "ignored_categories": list(self.ignored_categories),
            "ignored_payees": list(self.ignored_payees),
            "redaction_patterns": list(self.redaction_patterns),
        }

    def is_ignored(
        self,
        *,
        account_key: str = "",
        account_mask: str = "",
        category: str = "",
        payee: str = "",
    ) -> bool:
        if account_key and account_key.strip().lower() in {a.strip().lower() for a in self.ignored_accounts}:
            return True
        if account_mask:
            clean_mask = "".join(ch for ch in str(account_mask) if ch.isdigit())[-4:]
            ignored_masks = {
                "".join(ch for ch in str(m) if ch.isdigit())[-4:] for m in self.ignored_account_masks if m
            }
            if clean_mask and clean_mask in ignored_masks:
                return True
        if category and category.strip().lower() in {c.strip().lower() for c in self.ignored_categories}:
            return True
        if payee:
            low_payee = payee.strip().lower()
            for pat in self.ignored_payees:
                clean = pat.strip().lower()
                if clean and clean in low_payee:
                    return True
        return False

    def assert_allowed(
        self,
        *,
        account_key: str = "",
        account_mask: str = "",
        category: str = "",
        payee: str = "",
    ) -> None:
        if self.is_ignored(
            account_key=account_key,
            account_mask=account_mask,
            category=category,
            payee=payee,
        ):
            raise PolicyViolationError(
                "Access blocked by local Roshi Chase Bank privacy/ignore policy."
            )

    def assert_read_only_safe(self, operation: str = "write") -> None:
        raise PolicyViolationError(
            f"Operation {operation!r} is disabled: Roshi's Chase Bank MCP operates strictly in "
            "read-only archive & local search mode (`read_only_mode=True`)."
        )

    def format_account_mask(self, raw_mask: str | None) -> str:
        if not raw_mask:
            return ""
        if self.mask_account_numbers:
            return mask_account_number(raw_mask)
        return str(raw_mask)

    def redact_text(self, text: str) -> str:
        out = str(text or "")
        if not out:
            return out
        patterns = list(self.redaction_patterns) + _load_shared_privacy_patterns()
        for rule in patterns:
            pat = str(rule.get("pattern") or "")
            rep = str(rule.get("replacement") or "[REDACTED]")
            if not pat:
                continue
            try:
                out = re.sub(pat, rep, out)
            except re.error:
                continue
        return out


def policy_path(config_dir: Path | None = None) -> Path:
    base = Path(config_dir or get_default_config_dir()).expanduser().resolve()
    return base / "policy.json"


def load_policy(config_dir: Path | None = None) -> ChasePolicy:
    path = policy_path(config_dir)
    if not path.is_file():
        return ChasePolicy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return ChasePolicy()
        return ChasePolicy(
            locked=bool(raw.get("locked", False)),
            read_only_mode=True,
            mask_account_numbers=bool(raw.get("mask_account_numbers", True)),
            ignored_accounts=[str(x) for x in raw.get("ignored_accounts", []) if str(x).strip()],
            ignored_account_masks=[str(x) for x in raw.get("ignored_account_masks", []) if str(x).strip()],
            ignored_categories=[str(x) for x in raw.get("ignored_categories", []) if str(x).strip()],
            ignored_payees=[str(x) for x in raw.get("ignored_payees", []) if str(x).strip()],
            redaction_patterns=(
                [r for r in raw.get("redaction_patterns", []) if isinstance(r, dict) and r.get("pattern")]
                or [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
            ),
        )
    except Exception:
        return ChasePolicy()


def save_policy(policy: ChasePolicy, config_dir: Path | None = None, *, from_cli: bool = False) -> ChasePolicy:
    current = load_policy(config_dir)
    if current.locked and not from_cli:
        raise PolicyLockedError(
            "Chase privacy policy is locked via CLI. Unlock it explicitly from `roshi-chase-cli policy unlock`."
        )
    path = policy_path(config_dir)
    ensure_private_dir(path.parent)
    data = policy.to_dict()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return load_policy(config_dir)
