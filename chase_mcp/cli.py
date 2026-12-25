"""Standalone CLI for Roshi's Chase Bank MCP (`roshi-chase-cli`).

First-class support for Hermes, OpenClaw, goose, Cline, scripts, multi-account Chase profiles,
and CLI-locked privacy policy administration.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .chase_cdp import connect_chase_browser, sync_chase_live
from .connectors import list_connectors
from .dashboard import ensure_dashboard_running, serve_dashboard
from .desktop_app import open_dashboard_window
from .forensics import analyze_financial_forensics, export_forensic_dossier, verify_vault_integrity
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_path
from .live_browser import discover_system_browsers
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .profiles import ChaseProfileStore
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import ChaseVault


def _print(payload: Any) -> int:
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="roshi-chase-cli",
        description="Roshi's Chase Bank MCP — Local-First Read-Only Multi-Account Archive, Zelle, Statements & FTS5 Vault CLI",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Inspect health, profiles, vault stats, Chrome readiness, and ecosystem status")

    c_prof = sub.add_parser("profiles", help="Manage multiple Chase login profiles (Personal, Business, Joint, etc.)")
    psub = c_prof.add_subparsers(dest="prof_cmd", required=True)
    psub.add_parser("list", help="List registered Chase login profiles and Chrome profiles")
    p_add = psub.add_parser("add", help="Add or update a Chase login profile")
    p_add.add_argument("label", help="Display label (e.g. 'Business Chase')")
    p_add.add_argument("--profile-id", default="")
    p_add.add_argument("--scope", default="personal", choices=["personal", "business", "joint", "trust", "other"])
    p_add.add_argument("--browser", default="chrome")
    p_add.add_argument("--chrome-profile", default="", help="Chrome --profile-directory (e.g. 'Default', 'Profile 1')")
    p_add.add_argument("--hint", default="", help="Optional account/email hint")
    p_add.add_argument("--default", action="store_true", help="Set as default profile")
    p_def = psub.add_parser("set-default", help="Set default Chase login profile")
    p_def.add_argument("profile_id")
    p_rm = psub.add_parser("remove", help="Remove a Chase login profile registration")
    p_rm.add_argument("profile_id")

    c_conn = sub.add_parser("connect", help="Attach read-only to signed-in Chrome profile on Chase Online")
    c_conn.add_argument("--profile", default="")
    c_conn.add_argument("--browser", default="")
    c_conn.add_argument("--profile-directory", default="")

    c_sync = sub.add_parser("sync", help="Pull Chase accounts, transactions, Zelle, statements & checks (read-only)")
    c_sync.add_argument("--profile", default="", help="Chase profile ID or 'all' to sync every registered login")
    c_sync.add_argument("--start-date", default="", help="Start date YYYY-MM-DD (blank = all-time)")
    c_sync.add_argument("--end-date", default="", help="End date YYYY-MM-DD (blank = present)")
    c_sync.add_argument("--scopes", default="", help="Comma-separated scopes (accounts,transactions,zelle,statements,checks,tax_docs)")
    c_sync.add_argument("--account-filter", default="")
    c_sync.add_argument("--browser", default="")

    c_imp = sub.add_parser("import", help="Offline import of Chase CSV, QFX/OFX, PDF statements, check images, or folder")
    c_imp.add_argument("path", help="File or directory path")
    c_imp.add_argument("--profile", default="default")
    c_imp.add_argument("--account-key", default="")
    c_imp.add_argument("--account-name", default="")

    c_acct = sub.add_parser("accounts", help="List vaulted Chase sub-accounts (masked)")
    c_acct.add_argument("--profile", default="")

    c_search = sub.add_parser("search", help="Search vaulted Chase transactions & documents")
    c_search.add_argument("query", nargs="?", default="")
    c_search.add_argument("--profile", default="")
    c_search.add_argument("--account-key", default="")
    c_search.add_argument("--start-date", default="")
    c_search.add_argument("--end-date", default="")
    c_search.add_argument("--tx-type", default="")
    c_search.add_argument("--counterparty", default="")
    c_search.add_argument("--limit", type=int, default=100)

    c_zelle = sub.add_parser("zelle", help="Search & total Chase Zelle activity")
    c_zelle.add_argument("--profile", default="")
    c_zelle.add_argument("--start-date", default="")
    c_zelle.add_argument("--end-date", default="")
    c_zelle.add_argument("--counterparty", default="")
    c_zelle.add_argument("--direction", default="")
    c_zelle.add_argument("--query", default="")

    c_docs = sub.add_parser("docs", help="List archived PDF statements, check images, Zelle receipts & tax docs")
    c_docs.add_argument("--profile", default="")
    c_docs.add_argument("--doc-type", default="")
    c_docs.add_argument("--start-date", default="")
    c_docs.add_argument("--end-date", default="")
    c_docs.add_argument("--query", default="")

    c_cf = sub.add_parser("cashflow", help="Summarize cashflow & Zelle totals")
    c_cf.add_argument("--profile", default="")
    c_cf.add_argument("--start-date", default="")
    c_cf.add_argument("--end-date", default="")
    c_cf.add_argument("--group-by", default="month", choices=["month", "category", "counterparty", "tx_type"])

    c_exp = sub.add_parser("export", help="Export all-time or date-range SHA-256 local archive bundle")
    c_exp.add_argument("--label", default="chase_archive")
    c_exp.add_argument("--profile", default="")
    c_exp.add_argument("--start-date", default="")
    c_exp.add_argument("--end-date", default="")
    c_exp.add_argument("--account-key", default="")
    c_exp.add_argument("--counterparty", default="")
    c_exp.add_argument("--query", default="")
    c_exp.add_argument("--tx-type", default="")
    c_exp.add_argument("--output-dir", default="")

    c_for = sub.add_parser("forensics", help="Run pre-lockout financial forensics, SHA-256 verification, or export court dossier")
    fsub = c_for.add_subparsers(dest="forensics_cmd", required=True)
    f_ana = fsub.add_parser("analyze", help="Analyze rapid drains, Zelle/transfer outflows, missing check images, and statement gaps")
    f_ana.add_argument("--profile", default="")
    f_ana.add_argument("--account-key", default="")
    f_ana.add_argument("--start-date", default="")
    f_ana.add_argument("--end-date", default="")
    f_ana.add_argument("--threshold", type=float, default=500.0)
    fsub.add_parser("verify", help="Verify SHA-256 custody integrity for all vaulted files on disk")
    f_exp = fsub.add_parser("export", help="Export SHA-256-sealed FORENSIC_REPORT.md + FORENSIC_FINDINGS.json dossier")
    f_exp.add_argument("--label", default="forensic_dossier")
    f_exp.add_argument("--profile", default="")
    f_exp.add_argument("--account-key", default="")
    f_exp.add_argument("--start-date", default="")
    f_exp.add_argument("--end-date", default="")
    f_exp.add_argument("--threshold", type=float, default=500.0)
    f_exp.add_argument("--output-dir", default="")

    c_pol = sub.add_parser("policy", help="Inspect or lock/unlock Chase privacy policy")
    c_pol.add_argument("action", choices=["status", "lock", "unlock"])

    c_host = sub.add_parser("hosting", help="Manage Local-Only / Intranet hosting")
    c_host.add_argument(
        "action",
        choices=["status", "enable-intranet", "disable-intranet", "start", "rotate-token", "open-dashboard"],
    )
    c_host.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)

    c_dash = sub.add_parser("dashboard", help="Run the Chase Studio dashboard server in foreground")
    c_dash.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)

    return p


def main(argv: list[str] | None = None) -> int:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    args = build_parser().parse_args(argv)
    v = ChaseVault()
    pstore = ChaseProfileStore(v.config_dir)

    if args.cmd == "doctor":
        return _print(
            {
                "service_id": SERVICE_ID,
                "version": __version__,
                "canonical_url": f"{CANONICAL_URL}/",
                "read_only_enforced": True,
                "vault": v.get_stats(),
                "profiles": pstore.list_profiles(),
                "policy": load_policy(v.config_dir).to_dict(),
                "browsers": discover_system_browsers(v.config_dir),
                "hosting": get_hosting_status(v.config_dir),
                "connectors": list_connectors(),
                "ecosystem": get_ecosystem_status(),
            }
        )
    if args.cmd == "profiles":
        if args.prof_cmd == "list":
            return _print({"profiles": pstore.list_profiles(), "chrome_profiles": pstore.discover_chrome_profiles("chrome")})
        if args.prof_cmd == "add":
            return _print(
                pstore.upsert_profile(
                    profile_id=args.profile_id,
                    label=args.label,
                    account_scope=args.scope,
                    browser=args.browser,
                    profile_directory=args.chrome_profile,
                    account_hint=args.hint,
                    set_default=bool(args.default),
                )
            )
        if args.prof_cmd == "set-default":
            return _print(pstore.set_default(args.profile_id))
        if args.prof_cmd == "remove":
            return _print(pstore.remove_profile(args.profile_id))
    if args.cmd == "connect":
        return _print(
            connect_chase_browser(
                profile_id=args.profile,
                browser_id=args.browser,
                profile_directory=args.profile_directory or None,
                vault=v,
            )
        )
    if args.cmd == "sync":
        scopes = [s.strip() for s in args.scopes.split(",") if s.strip()] if args.scopes else None
        return _print(
            sync_chase_live(
                v,
                profile_id=args.profile,
                scopes=scopes,
                start_date=args.start_date,
                end_date=args.end_date,
                account_filter=args.account_filter,
                browser_id=args.browser,
            )
        )
    if args.cmd == "import":
        return _print(
            import_path(
                v,
                args.path,
                profile_label=args.profile,
                account_key=args.account_key,
                account_name=args.account_name,
            )
        )
    if args.cmd == "accounts":
        return _print({"accounts": v.list_accounts(profile_label=args.profile)})
    if args.cmd == "search":
        return _print(
            v.search_transactions(
                query=args.query,
                profile_label=args.profile,
                account_key=args.account_key,
                start_date=args.start_date,
                end_date=args.end_date,
                tx_type=args.tx_type,
                counterparty=args.counterparty,
                limit=args.limit,
            )
        )
    if args.cmd == "zelle":
        return _print(
            v.list_zelle_activity(
                profile_label=args.profile,
                start_date=args.start_date,
                end_date=args.end_date,
                counterparty=args.counterparty,
                direction=args.direction,
                query=args.query,
            )
        )
    if args.cmd == "docs":
        return _print(
            v.list_documents(
                profile_label=args.profile,
                doc_type=args.doc_type,
                start_date=args.start_date,
                end_date=args.end_date,
                query=args.query,
            )
        )
    if args.cmd == "cashflow":
        return _print(
            v.summarize_cashflow(
                profile_label=args.profile,
                start_date=args.start_date,
                end_date=args.end_date,
                group_by=args.group_by,
            )
        )
    if args.cmd == "export":
        return _print(
            v.export_archive_bundle(
                scope_label=args.label,
                profile_label=args.profile,
                start_date=args.start_date,
                end_date=args.end_date,
                account_key=args.account_key,
                counterparty=args.counterparty,
                query=args.query,
                tx_type=args.tx_type,
                output_dir=args.output_dir or None,
            )
        )
    if args.cmd == "forensics":
        if args.forensics_cmd == "analyze":
            return _print(
                analyze_financial_forensics(
                    v,
                    profile_label=args.profile,
                    account_key=args.account_key,
                    start_date=args.start_date,
                    end_date=args.end_date,
                    large_tx_threshold=args.threshold,
                )
            )
        if args.forensics_cmd == "verify":
            return _print(verify_vault_integrity(v, check_disk_files=True))
        if args.forensics_cmd == "export":
            return _print(
                export_forensic_dossier(
                    v,
                    scope_label=args.label,
                    profile_label=args.profile,
                    account_key=args.account_key,
                    start_date=args.start_date,
                    end_date=args.end_date,
                    large_tx_threshold=args.threshold,
                    output_dir=args.output_dir or None,
                )
            )
    if args.cmd == "policy":
        pol = load_policy(v.config_dir)
        if args.action == "lock":
            pol.locked = True
            save_policy(pol, v.config_dir, from_cli=True)
        elif args.action == "unlock":
            pol.locked = False
            save_policy(pol, v.config_dir, from_cli=True)
        return _print(load_policy(v.config_dir).to_dict())
    if args.cmd == "hosting":
        if args.action == "status":
            return _print(get_hosting_status(v.config_dir, port=args.port))
        if args.action == "enable-intranet":
            return _print(enable_intranet(v.config_dir, port=args.port))
        if args.action == "disable-intranet":
            return _print(disable_intranet(v.config_dir, port=args.port))
        if args.action == "rotate-token":
            return _print(rotate_token(v.config_dir, port=args.port))
        if args.action == "start":
            return _print(ensure_dashboard_running(port=args.port))
        if args.action == "open-dashboard":
            ensure_dashboard_running(port=args.port)
            register_with_server_manager(port=args.port)
            return _print(open_dashboard_window(port=args.port))
    if args.cmd == "dashboard":
        serve_dashboard(port=args.port, vault=v)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
