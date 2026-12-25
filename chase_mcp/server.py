"""FastMCP server for Roshi's Chase Bank MCP (stdio + Streamable HTTP).

100% Local, Strictly Read-Only Multi-Account Archive & Search Server:
  - Multiple Chase Login Profiles (Personal, Business, Joint, etc. across Chrome profiles)
  - Live Chrome / TWiN's Bridge read-only pull from `secure.chase.com` (all-time or specific date ranges)
  - Offline Chase CSV, QFX/OFX, official PDF statements, check images, and Zelle receipt importer
  - Local SQLite + FTS5 full-text search across transactions, Zelle activity, and PDF statement text
  - SHA-256 verified export bundles (Markdown, CSV, JSON, archived PDFs/checks/receipts, MANIFEST_SHA256.json)
"""

from __future__ import annotations

import json
import sys
from typing import Any

from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .chase_cdp import VALID_SYNC_SCOPES, connect_chase_browser, get_sync_job_manager, sync_chase_live
from .connectors import list_connectors
from .dashboard import ensure_dashboard_running
from .desktop_app import open_dashboard_window
from .forensics import analyze_financial_forensics, export_forensic_dossier, verify_vault_integrity
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_path
from .live_browser import discover_system_browsers
from .policy import PolicyLockedError, load_policy, save_policy
from .process_identity import apply_current_process_identity
from .profiles import ChaseProfileStore
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import ChaseVault

mcp = FastMCP(SERVICE_ID)


def _j(payload: Any) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _vault() -> ChaseVault:
    return ChaseVault()


@mcp.tool()
def chase_doctor() -> str:
    """Diagnose Roshi's Chase Bank MCP health, multi-account profiles, storage paths, Chrome readiness, vault counts, and ecosystem status."""
    v = _vault()
    policy = load_policy(v.config_dir)
    pstore = ChaseProfileStore(v.config_dir)
    return _j(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "read_only_enforced": True,
            "vault": v.get_stats(),
            "profiles": pstore.list_profiles(),
            "policy": policy.to_dict(),
            "browsers": discover_system_browsers(v.config_dir),
            "hosting": get_hosting_status(v.config_dir, port=DEFAULT_DASHBOARD_PORT),
            "connectors": list_connectors(),
            "ecosystem": get_ecosystem_status(),
        }
    )


@mcp.tool()
def list_chase_profiles() -> str:
    """List all registered Chase login profiles (Personal, Business, Joint, etc.) and safely discovered Chrome profiles."""
    v = _vault()
    store = ChaseProfileStore(v.config_dir)
    return _j(
        {
            "profiles": store.list_profiles(),
            "chrome_profiles": store.discover_chrome_profiles("chrome"),
        }
    )


@mcp.tool()
def add_chase_profile(
    label: str,
    profile_id: str = "",
    account_scope: str = "personal",
    browser: str = "chrome",
    profile_directory: str = "",
    account_hint: str = "",
    notes: str = "",
    set_default: bool = False,
) -> str:
    """Add or update a named Chase login profile (e.g., Personal Chase, Business Chase) mapped to a Chrome `--profile-directory`. Never stores passwords."""
    store = ChaseProfileStore(_vault().config_dir)
    saved = store.upsert_profile(
        profile_id=profile_id,
        label=label,
        account_scope=account_scope,
        browser=browser,
        profile_directory=profile_directory,
        account_hint=account_hint,
        notes=notes,
        set_default=set_default,
    )
    return _j({"status": "saved", "profile": saved})


@mcp.tool()
def remove_chase_profile(profile_id: str) -> str:
    """Remove a Chase login profile registration (preserves all vaulted transactions and documents non-destructively)."""
    store = ChaseProfileStore(_vault().config_dir)
    return _j({"status": "removed", **store.remove_profile(profile_id)})


@mcp.tool()
def set_default_chase_profile(profile_id: str) -> str:
    """Set the default Chase login profile used when `profile` is omitted."""
    store = ChaseProfileStore(_vault().config_dir)
    return _j({"status": "updated", "default_profile": store.set_default(profile_id)})


@mcp.tool()
def connect_chase_browser_session(
    profile: str = "",
    browser: str = "",
    profile_directory: str = "",
    account_hint: str = "",
) -> str:
    """Attach read-only to your real signed-in Chrome profile on Chase Online (`secure.chase.com`)."""
    res = connect_chase_browser(
        profile_id=profile,
        browser_id=browser,
        profile_directory=profile_directory or None,
        account_hint=account_hint or None,
        vault=_vault(),
    )
    return _j(res)


@mcp.tool()
def sync_chase(
    profile: str = "",
    start_date: str = "",
    end_date: str = "",
    scopes: list[str] | None = None,
    account_filter: str = "",
    download_statements: bool = True,
    download_checks: bool = True,
    max_statements: int = 84,
    browser: str = "",
    profile_directory: str = "",
) -> str:
    """Pull Chase accounts, transactions, Zelle activity, PDF statements, check images & tax docs into the local SHA-256 vault (100% read-only).

    - Pass `profile="all"` to sync every registered Chase login profile, or pass a specific `profile` ID (blank = default profile).
    - Leave `start_date` and `end_date` empty for **all-time** archival, or pass ISO `YYYY-MM-DD` dates for a custom range.
    """
    res = sync_chase_live(
        _vault(),
        profile_id=profile,
        scopes=scopes or list(VALID_SYNC_SCOPES),
        start_date=start_date,
        end_date=end_date,
        account_filter=account_filter,
        download_statements=download_statements,
        download_checks=download_checks,
        max_statements=max_statements,
        browser_id=browser,
        profile_directory=profile_directory or None,
    )
    return _j(res)


@mcp.tool()
def get_sync_progress() -> str:
    """Inspect live background Chase sync job status, stage, counters, and timestamped activity log."""
    return _j(get_sync_job_manager().snapshot())


@mcp.tool()
def import_chase_files(
    path: str,
    profile: str = "default",
    account_key: str = "",
    account_name: str = "",
    doc_type_override: str = "",
    recursive: bool = True,
) -> str:
    """Offline import of Chase CSV, QFX/OFX, official PDF statements, cleared check images, or Zelle receipts (single file or directory)."""
    res = import_path(
        _vault(),
        path,
        profile_label=profile or "default",
        account_key=account_key,
        account_name=account_name,
        doc_type_override=doc_type_override,
        recursive=recursive,
    )
    return _j(res)


@mcp.tool()
def list_accounts(profile: str = "") -> str:
    """List vaulted Chase sub-accounts (checking, savings, credit cards, loans, investments) with masked account numbers and balances."""
    v = _vault()
    return _j({"accounts": v.list_accounts(profile_label=profile), "read_only": True})


@mcp.tool()
def search_transactions(
    query: str = "",
    profile: str = "",
    account_key: str = "",
    start_date: str = "",
    end_date: str = "",
    min_amount: float | None = None,
    max_amount: float | None = None,
    tx_type: str = "",
    direction: str = "",
    counterparty: str = "",
    category: str = "",
    check_number: str = "",
    status: str = "",
    include_documents: bool = False,
    limit: int = 100,
    offset: int = 0,
) -> str:
    """Full-text FTS5 and structured search across all vaulted Chase transactions (and optionally PDF statement text)."""
    return _j(
        _vault().search_transactions(
            query=query,
            profile_label=profile,
            account_key=account_key,
            start_date=start_date,
            end_date=end_date,
            min_amount=min_amount,
            max_amount=max_amount,
            tx_type=tx_type,
            direction=direction,
            counterparty=counterparty,
            category=category,
            check_number=check_number,
            status=status,
            include_documents=include_documents,
            limit=limit,
            offset=offset,
        )
    )


@mcp.tool()
def list_zelle_activity(
    profile: str = "",
    start_date: str = "",
    end_date: str = "",
    counterparty: str = "",
    direction: str = "",
    status: str = "",
    min_amount: float | None = None,
    max_amount: float | None = None,
    confirmation_number: str = "",
    query: str = "",
    account_key: str = "",
    limit: int = 200,
    offset: int = 0,
) -> str:
    """Search and total Chase Zelle activity (sent, received, requested) by date range, counterparty, memo, or confirmation number."""
    return _j(
        _vault().list_zelle_activity(
            profile_label=profile,
            start_date=start_date,
            end_date=end_date,
            counterparty=counterparty,
            direction=direction,
            status=status,
            min_amount=min_amount,
            max_amount=max_amount,
            confirmation_number=confirmation_number,
            query=query,
            account_key=account_key,
            limit=limit,
            offset=offset,
        )
    )


@mcp.tool()
def list_documents(
    profile: str = "",
    doc_type: str = "",
    account_key: str = "",
    start_date: str = "",
    end_date: str = "",
    check_number: str = "",
    tax_year: str = "",
    query: str = "",
    limit: int = 200,
) -> str:
    """List archived Chase PDF statements, cleared check images (front/back), Zelle receipts, tax forms, and CSV/OFX snapshots with SHA-256 hashes."""
    return _j(
        _vault().list_documents(
            profile_label=profile,
            doc_type=doc_type,
            account_key=account_key,
            start_date=start_date,
            end_date=end_date,
            check_number=check_number,
            tax_year=tax_year,
            query=query,
            limit=limit,
        )
    )


@mcp.tool()
def get_document_details(doc_uid: str, include_text: bool = True, max_text_chars: int = 20000) -> str:
    """Inspect a specific vaulted Chase document's metadata, local path, SHA-256 hash, and extracted searchable text."""
    doc = _vault().get_document(doc_uid, include_text=include_text, max_text_chars=max_text_chars)
    if not doc:
        return _j({"error": f"Document not found: {doc_uid}"})
    return _j(doc)


@mcp.tool()
def summarize_cashflow(
    profile: str = "",
    start_date: str = "",
    end_date: str = "",
    account_key: str = "",
    group_by: str = "month",
) -> str:
    """Summarize Chase inflows, outflows, net cashflow, and Zelle totals grouped by `month`, `category`, `counterparty`, or `tx_type`."""
    return _j(
        _vault().summarize_cashflow(
            profile_label=profile,
            start_date=start_date,
            end_date=end_date,
            account_key=account_key,
            group_by=group_by,
        )
    )


@mcp.tool()
def export_chase_archive(
    scope_label: str = "chase_archive",
    profile: str = "",
    start_date: str = "",
    end_date: str = "",
    account_key: str = "",
    query: str = "",
    counterparty: str = "",
    tx_type: str = "",
    include_documents: bool = True,
    output_dir: str = "",
) -> str:
    """Export an all-time, specific date-range, or filtered local archive bundle (SUMMARY.md, CSV, JSON, matching PDFs/checks/receipts & MANIFEST_SHA256.json)."""
    return _j(
        _vault().export_archive_bundle(
            scope_label=scope_label,
            profile_label=profile,
            start_date=start_date,
            end_date=end_date,
            account_key=account_key,
            query=query,
            counterparty=counterparty,
            tx_type=tx_type,
            include_documents=include_documents,
            output_dir=output_dir or None,
        )
    )


@mcp.tool()
def analyze_account_forensics(
    profile: str = "",
    account_key: str = "",
    start_date: str = "",
    end_date: str = "",
    large_tx_threshold: float = 500.0,
) -> str:
    """Analyze vaulted multi-bank ledgers for rapid drains, balance drops, Zelle/transfer concentration, missing check images, statement gaps, and SHA-256 chain integrity."""
    return _j(
        analyze_financial_forensics(
            _vault(),
            profile_label=profile,
            account_key=account_key,
            start_date=start_date,
            end_date=end_date,
            large_tx_threshold=large_tx_threshold,
        )
    )


@mcp.tool()
def verify_chain_of_custody(check_disk_files: bool = True) -> str:
    """Verify that every policy-allowed vaulted PDF statement, check image, Zelle receipt, and import file exists on disk with its recorded SHA-256 digest intact."""
    return _j(verify_vault_integrity(_vault(), check_disk_files=check_disk_files))


@mcp.tool()
def export_forensic_dossier_bundle(
    scope_label: str = "forensic_dossier",
    profile: str = "",
    account_key: str = "",
    start_date: str = "",
    end_date: str = "",
    large_tx_threshold: float = 500.0,
    include_documents: bool = True,
    output_dir: str = "",
) -> str:
    """Export a court-ready, SHA-256-sealed archive bundle with FORENSIC_REPORT.md, FORENSIC_FINDINGS.json, SUMMARY.md, CSV/JSON ledgers, and MANIFEST_SHA256.json."""
    return _j(
        export_forensic_dossier(
            _vault(),
            scope_label=scope_label,
            profile_label=profile,
            account_key=account_key,
            start_date=start_date,
            end_date=end_date,
            large_tx_threshold=large_tx_threshold,
            include_documents=include_documents,
            output_dir=output_dir or None,
        )
    )


@mcp.tool()
def manage_policy(
    action: str = "status",
    ignored_accounts: list[str] | None = None,
    ignored_account_masks: list[str] | None = None,
    ignored_categories: list[str] | None = None,
    ignored_payees: list[str] | None = None,
    mask_account_numbers: bool | None = None,
) -> str:
    """Inspect or update local Chase privacy/ignore/masking policy (respects CLI `locked` state; `read_only_mode` is always enforced)."""
    v = _vault()
    pol = load_policy(v.config_dir)
    if action == "status":
        return _j(pol.to_dict())
    if action == "update":
        if ignored_accounts is not None:
            pol.ignored_accounts = ignored_accounts
        if ignored_account_masks is not None:
            pol.ignored_account_masks = ignored_account_masks
        if ignored_categories is not None:
            pol.ignored_categories = ignored_categories
        if ignored_payees is not None:
            pol.ignored_payees = ignored_payees
        if mask_account_numbers is not None:
            pol.mask_account_numbers = bool(mask_account_numbers)
        try:
            saved = save_policy(pol, v.config_dir, from_cli=False)
            return _j({"status": "updated", "policy": saved.to_dict()})
        except PolicyLockedError as exc:
            return _j({"status": "policy_locked", "error": str(exc)})
    return _j({"error": f"Unsupported action {action!r}; use 'status' or 'update'."})


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True) -> str:
    """Manage local-only / authenticated Intranet (LAN) hosting for Roshi's Chase Bank Studio (`https://roshi.chase.local/`)."""
    v = _vault()
    act = (action or "status").strip().lower()
    if act == "status":
        return _j(get_hosting_status(v.config_dir, port=DEFAULT_DASHBOARD_PORT))
    if act == "start":
        res = ensure_dashboard_running(port=DEFAULT_DASHBOARD_PORT)
        return _j({**res, "hosting": get_hosting_status(v.config_dir, port=DEFAULT_DASHBOARD_PORT)})
    if act == "enable_intranet":
        return _j(enable_intranet(v.config_dir, require_auth=require_auth, port=DEFAULT_DASHBOARD_PORT))
    if act == "disable_intranet":
        return _j(disable_intranet(v.config_dir, port=DEFAULT_DASHBOARD_PORT))
    if act == "rotate_token":
        return _j(rotate_token(v.config_dir, port=DEFAULT_DASHBOARD_PORT))
    return _j({"error": f"Unsupported hosting action {action!r}"})


@mcp.tool()
def open_dashboard() -> str:
    """Start the local Chase Studio daemon on demand if needed and open `https://roshi.chase.local/` as a standalone native desktop app."""
    ensure_dashboard_running(port=DEFAULT_DASHBOARD_PORT)
    register_with_server_manager(port=DEFAULT_DASHBOARD_PORT)
    return _j(open_dashboard_window(port=DEFAULT_DASHBOARD_PORT))


def main() -> int:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    if "--http" in sys.argv:
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
