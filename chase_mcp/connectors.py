"""Connector registry for Roshi's Chase Bank MCP.

v1 ships with:
  1. `live_chrome_cdp` — Read-only Live Chrome Profile CDP sync against `secure.chase.com`
     (accounts, balances, transactions, Zelle activity & receipts, official PDF statements,
     cleared check images, tax docs, all-time or custom date ranges).
  2. `offline_import` — Local CSV, QFX/OFX, PDF statement, check image & Zelle receipt importer.

Future pluggable connectors (planned v2 slots):
  3. `plaid_oauth` — Official Chase FDX / OAuth connector via Plaid (zero-alert background sync).
  4. `simplefin_bridge` — Lightweight read-only transaction bridge via SimpleFIN.
"""

from __future__ import annotations

from typing import Any


CONNECTOR_CATALOG: list[dict[str, Any]] = [
    {
        "id": "live_chrome_cdp",
        "name": "Live Chrome Profile CDP (secure.chase.com)",
        "status": "active",
        "read_only": True,
        "cost": "$0",
        "capabilities": [
            "accounts_and_balances",
            "transactions_all_time_and_date_range",
            "zelle_activity_and_receipts",
            "official_pdf_statements",
            "cleared_check_images",
            "tax_documents",
            "rewards_and_credit_card_details",
        ],
        "notes": "Attaches to your real signed-in Google Chrome profile via persistent single-approval CDP; never bypasses 2FA and never touches send/transfer/payment flows.",
    },
    {
        "id": "offline_import",
        "name": "Offline File & Folder Importer (CSV / QFX / OFX / PDF / Checks)",
        "status": "active",
        "read_only": True,
        "cost": "$0",
        "capabilities": [
            "chase_checking_savings_csv",
            "chase_credit_card_csv",
            "quicken_qfx_ofx",
            "official_pdf_statements_and_tax_docs",
            "cleared_check_images",
            "zelle_receipts",
        ],
        "notes": "100% offline ingestion with SHA-256 chain-of-custody verification, FTS5 indexing, and automatic Zelle extraction.",
    },
    {
        "id": "plaid_oauth",
        "name": "Plaid Official Chase OAuth Connector",
        "status": "planned_v2",
        "read_only": True,
        "cost": "$0 (Plaid Free Trial up to 10 items)",
        "capabilities": [
            "accounts_and_balances",
            "transactions_sync_24m",
            "recurring_transactions",
            "liabilities",
            "investments",
        ],
        "notes": "Reserved modular slot for silent background sync via Chase's official FDX/OAuth flow.",
    },
    {
        "id": "simplefin_bridge",
        "name": "SimpleFIN Bridge Connector",
        "status": "planned_v2",
        "read_only": True,
        "cost": "~$1.50/mo",
        "capabilities": [
            "accounts_and_balances",
            "transactions_daily_feed",
        ],
        "notes": "Reserved modular slot for Setup-Token read-only aggregation.",
    },
]


def list_connectors() -> list[dict[str, Any]]:
    return [dict(c) for c in CONNECTOR_CATALOG]
