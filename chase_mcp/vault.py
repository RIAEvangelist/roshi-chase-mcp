"""Local SQLite + FTS5 Chain-of-Custody Financial Vault for Roshi's Chase Bank MCP.

Stores accounts, transactions, Zelle activity, official PDF statements, cleared check
front/back images, tax documents, notices, and sync audit runs strictly outside source
repositories under `<TWiN/Roshi-MCP>/chase/vault/`.

Invariants:
- Non-destructive chain-of-custody: documents are stored with SHA-256 digests and never
  silently overwritten or deleted.
- Deterministic deduplication across Live Chrome CDP syncs, CSV/QFX imports, PDF
  statements, and future Plaid/SimpleFIN connectors.
- Policy enforcement on reads and exports: respects ignored accounts/masks/categories/payees
  and masks account numbers by default.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import mimetypes
import re
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from .config import (
    ensure_private_dir,
    get_default_config_dir,
    get_default_exports_dir,
    get_default_vault_dir,
    mask_account_number,
)
from .policy import ChasePolicy, load_policy

DOC_SUBDIRS: dict[str, str] = {
    "statement_pdf": "statements",
    "check_front": "checks",
    "check_back": "checks",
    "check_bundle": "checks",
    "zelle_receipt": "zelle_receipts",
    "tax_doc": "tax_docs",
    "notice": "notices",
    "csv_export": "imports",
    "ofx_export": "imports",
    "other": "other",
}

_ZELLE_DESC_RE = re.compile(
    r"zelle\s+(?:payment|transfer|instant\s+payment)?\s*(to|from)\s+(.+?)(?:\s+(?:conf(?:irmation)?#?\s*|ref#?\s*|#)?([A-Za-z0-9]{6,20}))?$",
    re.IGNORECASE,
)


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_iso_date(raw: str | None) -> str:
    """Normalize Chase dates (`MM/DD/YYYY`, `YYYY-MM-DD`, `YYYYMMDD`, ISO timestamps) to `YYYY-MM-DD`."""
    text = str(raw or "").strip()
    if not text:
        return ""
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", text)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})", text)
    if m:
        return f"{int(m.group(3)):04d}-{int(m.group(1)):02d}-{int(m.group(2)):02d}"
    m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{2})$", text)
    if m:
        yr = int(m.group(3))
        yr += 2000 if yr < 70 else 1900
        return f"{yr:04d}-{int(m.group(1)):02d}-{int(m.group(2)):02d}"
    m = re.match(r"^(\d{4})(\d{2})(\d{2})", text)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    for fmt in ("%b %d, %Y", "%B %d, %Y", "%b %d %Y", "%B %d %Y"):
        try:
            return dt.datetime.strptime(text, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return text


def parse_amount(raw: Any) -> float:
    if isinstance(raw, (int, float)):
        return round(float(raw), 2)
    text = str(raw or "").strip()
    if not text:
        return 0.0
    neg = False
    if text.startswith("(") and text.endswith(")"):
        neg = True
        text = text[1:-1]
    text = text.replace("$", "").replace(",", "").replace(" ", "")
    if text.startswith("-"):
        neg = True
        text = text[1:]
    elif text.startswith("+"):
        text = text[1:]
    try:
        val = float(text)
    except ValueError:
        return 0.0
    return round(-abs(val) if neg else val, 2)


def classify_transaction(
    description: str,
    raw_type: str = "",
    amount: float = 0.0,
    check_number: str = "",
) -> tuple[str, str, str, str]:
    """Infer `(tx_type, clean_merchant, counterparty, confirmation_number)` from Chase text."""
    desc = " ".join(str(description or "").split())
    low = desc.lower()
    low_type = str(raw_type or "").strip().lower()

    # Zelle detection
    if "zelle" in low or "quickpay" in low or "quickpay" in low_type:
        m = _ZELLE_DESC_RE.search(desc)
        counterparty = ""
        conf = ""
        if m:
            counterparty = m.group(2).strip(" -:;,#")
            conf = (m.group(3) or "").strip()
            # Sometimes trailing numeric ID is glued into counterparty
            tail = re.search(r"\s+([0-9]{8,16})$", counterparty)
            if tail and not conf:
                conf = tail.group(1)
                counterparty = counterparty[: tail.start()].strip()
        return ("zelle", f"Zelle — {counterparty}" if counterparty else "Zelle", counterparty, conf)

    if check_number or "check" in low_type or re.search(r"\bcheck\s*#?\s*\d+", low):
        chk = check_number
        if not chk:
            cm = re.search(r"\bcheck\s*#?\s*(\d{2,10})", low)
            if cm:
                chk = cm.group(1)
        return ("check", f"Check #{chk}" if chk else "Check", "", chk)

    if "wire" in low or "fedwire" in low or "wire" in low_type:
        return ("wire", desc[:80], desc[:80], "")
    if "atm" in low or "atm" in low_type:
        return ("atm", desc[:80], "ATM", "")
    if "bill pay" in low or "billpay" in low or "bill_pay" in low_type:
        return ("bill_pay", desc[:80], desc[:80], "")
    if "ach" in low or "orig co name" in low or "direct dep" in low or "ach" in low_type:
        cm = re.search(r"orig co name:\s*([^;\n]+?)(?:\s+orig id:|\s+desc date:|$)", desc, re.IGNORECASE)
        cp = cm.group(1).strip() if cm else desc[:80]
        return ("ach", cp, cp, "")
    if "online transfer" in low or "transfer to" in low or "transfer from" in low or "acct_xfer" in low_type:
        return ("transfer", desc[:80], desc[:80], "")
    if "fee" in low_type or "service fee" in low or "overdraft fee" in low or "late fee" in low:
        return ("fee", desc[:80], "Chase Fee", "")
    if "interest" in low and ("payment" in low or "earned" in low or "credit" in low):
        return ("interest", desc[:80], "Chase Interest", "")
    if "refund" in low or "return" in low_type or "credit adjustment" in low:
        return ("refund", desc[:80], desc[:80], "")
    if "debit card" in low or "card purchase" in low or "debit_card" in low_type:
        cleaned = re.sub(r"^(?:card purchase(?: with pin)?\s+\d{2}/\d{2}\s+)", "", desc, flags=re.IGNORECASE)
        return ("debit_card", cleaned[:80], cleaned[:80], "")
    if "sale" in low_type or "credit_card" in low_type:
        return ("credit_card", desc[:80], desc[:80], "")
    if amount > 0 and ("deposit" in low or "payroll" in low):
        return ("deposit", desc[:80], desc[:80], "")
    return ("other", desc[:80], desc[:80], "")


def make_tx_uid(
    *,
    account_key: str,
    posting_date: str,
    amount: float,
    description: str,
    reference_id: str = "",
    check_number: str = "",
    running_balance: float | None = None,
) -> str:
    """Build a deterministic SHA-256 deduplication key for a transaction."""
    norm_desc = re.sub(r"\s+", " ", (description or "").strip().lower())
    parts = [
        account_key.strip().lower(),
        normalize_iso_date(posting_date),
        f"{round(float(amount), 2):.2f}",
        norm_desc,
        str(reference_id or "").strip().lower(),
        str(check_number or "").strip(),
        f"{running_balance:.2f}" if running_balance is not None else "",
    ]
    return "tx_" + hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:24]


def make_zelle_uid(
    *,
    account_key: str,
    activity_date: str,
    amount: float,
    direction: str,
    counterparty_name: str,
    confirmation_number: str = "",
) -> str:
    parts = [
        account_key.strip().lower(),
        normalize_iso_date(activity_date),
        f"{abs(round(float(amount), 2)):.2f}",
        direction.strip().lower(),
        re.sub(r"\s+", " ", (counterparty_name or "").strip().lower()),
        str(confirmation_number or "").strip().lower(),
    ]
    return "zel_" + hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:24]


class ChaseVault:
    """SQLite + FTS5 local financial archive & SHA-256 document store for Chase accounts."""

    def __init__(
        self,
        vault_dir: Path | str | None = None,
        config_dir: Path | str | None = None,
    ) -> None:
        self.vault_dir = ensure_private_dir(Path(vault_dir) if vault_dir else get_default_vault_dir())
        self.config_dir = Path(config_dir).expanduser().resolve() if config_dir else get_default_config_dir()
        self.db_path = self.vault_dir / "vault.db"
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_key TEXT PRIMARY KEY,
                    profile_label TEXT NOT NULL DEFAULT 'default',
                    chase_account_id TEXT NOT NULL DEFAULT '',
                    account_name TEXT NOT NULL,
                    account_type TEXT NOT NULL DEFAULT 'checking',
                    mask TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active',
                    current_balance REAL,
                    available_balance REAL,
                    credit_limit REAL,
                    statement_balance REAL,
                    minimum_payment REAL,
                    payment_due_date TEXT NOT NULL DEFAULT '',
                    apr REAL,
                    rewards_points REAL,
                    currency TEXT NOT NULL DEFAULT 'USD',
                    source TEXT NOT NULL DEFAULT 'local',
                    raw_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS transactions (
                    tx_uid TEXT PRIMARY KEY,
                    account_key TEXT NOT NULL,
                    posting_date TEXT NOT NULL,
                    transaction_date TEXT NOT NULL DEFAULT '',
                    amount REAL NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'USD',
                    description TEXT NOT NULL,
                    clean_merchant TEXT NOT NULL DEFAULT '',
                    tx_type TEXT NOT NULL DEFAULT 'other',
                    direction TEXT NOT NULL DEFAULT 'debit',
                    status TEXT NOT NULL DEFAULT 'posted',
                    category TEXT NOT NULL DEFAULT '',
                    subcategory TEXT NOT NULL DEFAULT '',
                    memo TEXT NOT NULL DEFAULT '',
                    check_number TEXT NOT NULL DEFAULT '',
                    running_balance REAL,
                    reference_id TEXT NOT NULL DEFAULT '',
                    counterparty TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'local',
                    source_file_sha256 TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    raw_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tx_account_date ON transactions(account_key, posting_date DESC);
                CREATE INDEX IF NOT EXISTS idx_tx_date ON transactions(posting_date DESC);
                CREATE INDEX IF NOT EXISTS idx_tx_type ON transactions(tx_type);
                CREATE INDEX IF NOT EXISTS idx_tx_counterparty ON transactions(counterparty);
                CREATE INDEX IF NOT EXISTS idx_tx_check ON transactions(check_number);

                CREATE TABLE IF NOT EXISTS zelle_activity (
                    zelle_uid TEXT PRIMARY KEY,
                    account_key TEXT NOT NULL,
                    tx_uid TEXT NOT NULL DEFAULT '',
                    activity_date TEXT NOT NULL,
                    amount REAL NOT NULL,
                    direction TEXT NOT NULL DEFAULT 'sent',
                    status TEXT NOT NULL DEFAULT 'completed',
                    counterparty_name TEXT NOT NULL DEFAULT '',
                    counterparty_handle TEXT NOT NULL DEFAULT '',
                    memo TEXT NOT NULL DEFAULT '',
                    confirmation_number TEXT NOT NULL DEFAULT '',
                    receipt_doc_uid TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'local',
                    raw_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_zelle_date ON zelle_activity(activity_date DESC);
                CREATE INDEX IF NOT EXISTS idx_zelle_counterparty ON zelle_activity(counterparty_name);
                CREATE INDEX IF NOT EXISTS idx_zelle_conf ON zelle_activity(confirmation_number);

                CREATE TABLE IF NOT EXISTS documents (
                    doc_uid TEXT PRIMARY KEY,
                    account_key TEXT NOT NULL DEFAULT '',
                    doc_type TEXT NOT NULL DEFAULT 'other',
                    title TEXT NOT NULL,
                    doc_date TEXT NOT NULL DEFAULT '',
                    period_start TEXT NOT NULL DEFAULT '',
                    period_end TEXT NOT NULL DEFAULT '',
                    check_number TEXT NOT NULL DEFAULT '',
                    amount REAL,
                    tax_form_type TEXT NOT NULL DEFAULT '',
                    tax_year TEXT NOT NULL DEFAULT '',
                    local_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    byte_size INTEGER NOT NULL DEFAULT 0,
                    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
                    extracted_text TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'local',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_doc_type_date ON documents(doc_type, doc_date DESC);
                CREATE INDEX IF NOT EXISTS idx_doc_sha ON documents(sha256);
                CREATE INDEX IF NOT EXISTS idx_doc_account ON documents(account_key);

                CREATE TABLE IF NOT EXISTS sync_runs (
                    run_id TEXT PRIMARY KEY,
                    connector TEXT NOT NULL,
                    scope_label TEXT NOT NULL DEFAULT 'all_time',
                    start_date TEXT NOT NULL DEFAULT '',
                    end_date TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'running',
                    accounts_synced INTEGER NOT NULL DEFAULT 0,
                    transactions_added INTEGER NOT NULL DEFAULT 0,
                    transactions_updated INTEGER NOT NULL DEFAULT 0,
                    zelle_synced INTEGER NOT NULL DEFAULT 0,
                    documents_archived INTEGER NOT NULL DEFAULT 0,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL DEFAULT ''
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    record_type,
                    record_uid UNINDEXED,
                    account_key UNINDEXED,
                    record_date UNINDEXED,
                    title,
                    body,
                    tokenize='unicode61'
                );
                """
            )

    def _policy(self) -> ChasePolicy:
        return load_policy(self.config_dir)

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        record_type: str,
        record_uid: str,
        account_key: str,
        record_date: str,
        title: str,
        body: str,
    ) -> None:
        conn.execute(
            "DELETE FROM vault_fts WHERE record_type = ? AND record_uid = ?",
            (record_type, record_uid),
        )
        conn.execute(
            "INSERT INTO vault_fts(record_type, record_uid, account_key, record_date, title, body) VALUES (?, ?, ?, ?, ?, ?)",
            (record_type, record_uid, account_key, record_date, title, body),
        )

    # ------------------------------------------------------------------
    # Write / Upsert methods (local vault archival only)
    # ------------------------------------------------------------------

    def upsert_account(
        self,
        *,
        account_key: str,
        account_name: str,
        account_type: str = "checking",
        mask: str = "",
        profile_label: str = "default",
        chase_account_id: str = "",
        status: str = "active",
        current_balance: float | None = None,
        available_balance: float | None = None,
        credit_limit: float | None = None,
        statement_balance: float | None = None,
        minimum_payment: float | None = None,
        payment_due_date: str = "",
        apr: float | None = None,
        rewards_points: float | None = None,
        currency: str = "USD",
        source: str = "local",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = now_iso()
        clean_mask = "".join(ch for ch in str(mask or "") if ch.isdigit())[-4:]
        key = account_key.strip() or f"chase_{account_type}_{clean_mask or 'default'}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO accounts (
                    account_key, profile_label, chase_account_id, account_name, account_type,
                    mask, status, current_balance, available_balance, credit_limit,
                    statement_balance, minimum_payment, payment_due_date, apr, rewards_points,
                    currency, source, raw_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_key) DO UPDATE SET
                    profile_label=COALESCE(NULLIF(excluded.profile_label, ''), accounts.profile_label),
                    chase_account_id=COALESCE(NULLIF(excluded.chase_account_id, ''), accounts.chase_account_id),
                    account_name=COALESCE(NULLIF(excluded.account_name, ''), accounts.account_name),
                    account_type=COALESCE(NULLIF(excluded.account_type, ''), accounts.account_type),
                    mask=COALESCE(NULLIF(excluded.mask, ''), accounts.mask),
                    status=excluded.status,
                    current_balance=COALESCE(excluded.current_balance, accounts.current_balance),
                    available_balance=COALESCE(excluded.available_balance, accounts.available_balance),
                    credit_limit=COALESCE(excluded.credit_limit, accounts.credit_limit),
                    statement_balance=COALESCE(excluded.statement_balance, accounts.statement_balance),
                    minimum_payment=COALESCE(excluded.minimum_payment, accounts.minimum_payment),
                    payment_due_date=COALESCE(NULLIF(excluded.payment_due_date, ''), accounts.payment_due_date),
                    apr=COALESCE(excluded.apr, accounts.apr),
                    rewards_points=COALESCE(excluded.rewards_points, accounts.rewards_points),
                    currency=excluded.currency,
                    source=excluded.source,
                    raw_json=excluded.raw_json,
                    updated_at=excluded.updated_at
                """,
                (
                    key,
                    profile_label,
                    chase_account_id,
                    account_name,
                    account_type,
                    clean_mask,
                    status,
                    current_balance,
                    available_balance,
                    credit_limit,
                    statement_balance,
                    minimum_payment,
                    normalize_iso_date(payment_due_date),
                    apr,
                    rewards_points,
                    currency,
                    source,
                    json.dumps(raw or {}, ensure_ascii=False),
                    ts,
                ),
            )
        return {"account_key": key, "account_name": account_name, "mask": mask_account_number(clean_mask)}

    def upsert_transaction(
        self,
        *,
        account_key: str,
        posting_date: str,
        amount: float,
        description: str,
        transaction_date: str = "",
        raw_type: str = "",
        tx_type: str = "",
        status: str = "posted",
        category: str = "",
        subcategory: str = "",
        memo: str = "",
        check_number: str = "",
        running_balance: float | None = None,
        reference_id: str = "",
        counterparty: str = "",
        currency: str = "USD",
        source: str = "local",
        source_file_sha256: str = "",
        tags: list[str] | None = None,
        raw: dict[str, Any] | None = None,
        tx_uid: str = "",
        auto_extract_zelle: bool = True,
    ) -> tuple[str, bool]:
        """Insert or update a transaction; returns `(tx_uid, is_new)`."""
        iso_post = normalize_iso_date(posting_date)
        iso_tx = normalize_iso_date(transaction_date) or iso_post
        amt = parse_amount(amount)
        inferred_type, clean_merchant, inferred_cp, inferred_conf = classify_transaction(
            description=description,
            raw_type=raw_type,
            amount=amt,
            check_number=check_number,
        )
        final_type = tx_type.strip().lower() or inferred_type
        final_cp = counterparty.strip() or inferred_cp
        final_ref = reference_id.strip() or inferred_conf
        direction = "credit" if amt >= 0 else "debit"

        uid = tx_uid.strip() or make_tx_uid(
            account_key=account_key,
            posting_date=iso_post,
            amount=amt,
            description=description,
            reference_id=final_ref,
            check_number=check_number,
            running_balance=running_balance,
        )
        ts = now_iso()
        tags_json = json.dumps(sorted(set(tags or [])), ensure_ascii=False)
        raw_json = json.dumps(raw or {}, ensure_ascii=False)

        with self._connect() as conn:
            existing = conn.execute("SELECT tx_uid FROM transactions WHERE tx_uid = ?", (uid,)).fetchone()
            is_new = existing is None
            conn.execute(
                """
                INSERT INTO transactions (
                    tx_uid, account_key, posting_date, transaction_date, amount, currency,
                    description, clean_merchant, tx_type, direction, status, category, subcategory,
                    memo, check_number, running_balance, reference_id, counterparty, source,
                    source_file_sha256, tags_json, raw_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tx_uid) DO UPDATE SET
                    transaction_date=COALESCE(NULLIF(excluded.transaction_date, ''), transactions.transaction_date),
                    clean_merchant=COALESCE(NULLIF(excluded.clean_merchant, ''), transactions.clean_merchant),
                    tx_type=COALESCE(NULLIF(excluded.tx_type, 'other'), transactions.tx_type),
                    status=excluded.status,
                    category=COALESCE(NULLIF(excluded.category, ''), transactions.category),
                    subcategory=COALESCE(NULLIF(excluded.subcategory, ''), transactions.subcategory),
                    memo=COALESCE(NULLIF(excluded.memo, ''), transactions.memo),
                    check_number=COALESCE(NULLIF(excluded.check_number, ''), transactions.check_number),
                    running_balance=COALESCE(excluded.running_balance, transactions.running_balance),
                    reference_id=COALESCE(NULLIF(excluded.reference_id, ''), transactions.reference_id),
                    counterparty=COALESCE(NULLIF(excluded.counterparty, ''), transactions.counterparty),
                    source_file_sha256=COALESCE(NULLIF(excluded.source_file_sha256, ''), transactions.source_file_sha256),
                    updated_at=excluded.updated_at
                """,
                (
                    uid,
                    account_key,
                    iso_post,
                    iso_tx,
                    amt,
                    currency,
                    description,
                    clean_merchant,
                    final_type,
                    direction,
                    status,
                    category,
                    subcategory,
                    memo,
                    check_number,
                    running_balance,
                    final_ref,
                    final_cp,
                    source,
                    source_file_sha256,
                    tags_json,
                    raw_json,
                    ts,
                    ts,
                ),
            )
            fts_body = " ".join(
                part
                for part in (
                    description,
                    clean_merchant,
                    final_cp,
                    category,
                    subcategory,
                    memo,
                    final_type,
                    f"check {check_number}" if check_number else "",
                    final_ref,
                    f"{amt:.2f}",
                )
                if part
            )
            self._upsert_fts(
                conn,
                record_type="transaction",
                record_uid=uid,
                account_key=account_key,
                record_date=iso_post,
                title=clean_merchant or description[:100],
                body=fts_body,
            )

        if auto_extract_zelle and final_type == "zelle":
            z_dir = "received" if amt > 0 else "sent"
            self.upsert_zelle_activity(
                account_key=account_key,
                tx_uid=uid,
                activity_date=iso_post,
                amount=abs(amt),
                direction=z_dir,
                status="completed" if status == "posted" else status,
                counterparty_name=final_cp or clean_merchant,
                memo=memo or description,
                confirmation_number=final_ref,
                source=source,
                raw=raw,
            )

        return uid, is_new

    def upsert_zelle_activity(
        self,
        *,
        account_key: str,
        activity_date: str,
        amount: float,
        direction: str = "sent",
        status: str = "completed",
        counterparty_name: str = "",
        counterparty_handle: str = "",
        memo: str = "",
        confirmation_number: str = "",
        tx_uid: str = "",
        receipt_doc_uid: str = "",
        source: str = "local",
        raw: dict[str, Any] | None = None,
        zelle_uid: str = "",
    ) -> tuple[str, bool]:
        iso_date = normalize_iso_date(activity_date)
        amt = abs(parse_amount(amount))
        dir_norm = (direction or "sent").strip().lower()
        if dir_norm not in ("sent", "received", "requested"):
            dir_norm = "sent"
        uid = zelle_uid.strip() or make_zelle_uid(
            account_key=account_key,
            activity_date=iso_date,
            amount=amt,
            direction=dir_norm,
            counterparty_name=counterparty_name,
            confirmation_number=confirmation_number,
        )
        ts = now_iso()
        with self._connect() as conn:
            existing = conn.execute("SELECT zelle_uid FROM zelle_activity WHERE zelle_uid = ?", (uid,)).fetchone()
            is_new = existing is None
            conn.execute(
                """
                INSERT INTO zelle_activity (
                    zelle_uid, account_key, tx_uid, activity_date, amount, direction, status,
                    counterparty_name, counterparty_handle, memo, confirmation_number,
                    receipt_doc_uid, source, raw_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(zelle_uid) DO UPDATE SET
                    tx_uid=COALESCE(NULLIF(excluded.tx_uid, ''), zelle_activity.tx_uid),
                    status=excluded.status,
                    counterparty_name=COALESCE(NULLIF(excluded.counterparty_name, ''), zelle_activity.counterparty_name),
                    counterparty_handle=COALESCE(NULLIF(excluded.counterparty_handle, ''), zelle_activity.counterparty_handle),
                    memo=COALESCE(NULLIF(excluded.memo, ''), zelle_activity.memo),
                    confirmation_number=COALESCE(NULLIF(excluded.confirmation_number, ''), zelle_activity.confirmation_number),
                    receipt_doc_uid=COALESCE(NULLIF(excluded.receipt_doc_uid, ''), zelle_activity.receipt_doc_uid),
                    updated_at=excluded.updated_at
                """,
                (
                    uid,
                    account_key,
                    tx_uid,
                    iso_date,
                    amt,
                    dir_norm,
                    status,
                    counterparty_name,
                    counterparty_handle,
                    memo,
                    confirmation_number,
                    receipt_doc_uid,
                    source,
                    json.dumps(raw or {}, ensure_ascii=False),
                    ts,
                    ts,
                ),
            )
            self._upsert_fts(
                conn,
                record_type="zelle",
                record_uid=uid,
                account_key=account_key,
                record_date=iso_date,
                title=f"Zelle {dir_norm} — {counterparty_name or counterparty_handle}",
                body=" ".join(
                    p
                    for p in (
                        "zelle",
                        dir_norm,
                        status,
                        counterparty_name,
                        counterparty_handle,
                        memo,
                        confirmation_number,
                        f"{amt:.2f}",
                    )
                    if p
                ),
            )
        return uid, is_new

    def archive_document_bytes(
        self,
        *,
        data: bytes,
        filename: str,
        doc_type: str = "other",
        title: str = "",
        account_key: str = "",
        doc_date: str = "",
        period_start: str = "",
        period_end: str = "",
        check_number: str = "",
        amount: float | None = None,
        tax_form_type: str = "",
        tax_year: str = "",
        mime_type: str = "",
        extracted_text: str = "",
        source: str = "local",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Archive raw document bytes non-destructively with SHA-256 chain-of-custody."""
        digest = sha256_bytes(data)
        dtype = doc_type if doc_type in DOC_SUBDIRS else "other"
        subdir = ensure_private_dir(self.vault_dir / DOC_SUBDIRS[dtype])

        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(filename).name).strip("._") or f"{dtype}.bin"
        ext = Path(safe_name).suffix or (".pdf" if dtype in ("statement_pdf", "tax_doc", "zelle_receipt") else ".bin")
        stem = Path(safe_name).stem[:64]
        date_prefix = normalize_iso_date(doc_date) or "undated"
        stored_name = f"{date_prefix}_{stem}_{digest[:10]}{ext}"
        dest = subdir / stored_name
        if not dest.exists():
            dest.write_bytes(data)

        guessed_mime = mime_type or mimetypes.guess_type(stored_name)[0] or "application/octet-stream"
        doc_uid = f"doc_{digest[:24]}"
        iso_doc_date = normalize_iso_date(doc_date)
        iso_start = normalize_iso_date(period_start)
        iso_end = normalize_iso_date(period_end)
        final_title = title.strip() or safe_name
        ts = now_iso()

        with self._connect() as conn:
            existing = conn.execute("SELECT doc_uid FROM documents WHERE doc_uid = ?", (doc_uid,)).fetchone()
            is_new = existing is None
            conn.execute(
                """
                INSERT INTO documents (
                    doc_uid, account_key, doc_type, title, doc_date, period_start, period_end,
                    check_number, amount, tax_form_type, tax_year, local_path, sha256,
                    byte_size, mime_type, extracted_text, source, metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_uid) DO UPDATE SET
                    account_key=COALESCE(NULLIF(excluded.account_key, ''), documents.account_key),
                    title=COALESCE(NULLIF(excluded.title, ''), documents.title),
                    doc_date=COALESCE(NULLIF(excluded.doc_date, ''), documents.doc_date),
                    period_start=COALESCE(NULLIF(excluded.period_start, ''), documents.period_start),
                    period_end=COALESCE(NULLIF(excluded.period_end, ''), documents.period_end),
                    check_number=COALESCE(NULLIF(excluded.check_number, ''), documents.check_number),
                    amount=COALESCE(excluded.amount, documents.amount),
                    tax_form_type=COALESCE(NULLIF(excluded.tax_form_type, ''), documents.tax_form_type),
                    tax_year=COALESCE(NULLIF(excluded.tax_year, ''), documents.tax_year),
                    extracted_text=COALESCE(NULLIF(excluded.extracted_text, ''), documents.extracted_text),
                    updated_at=excluded.updated_at
                """,
                (
                    doc_uid,
                    account_key,
                    dtype,
                    final_title,
                    iso_doc_date,
                    iso_start,
                    iso_end,
                    check_number,
                    amount,
                    tax_form_type,
                    tax_year,
                    str(dest),
                    digest,
                    len(data),
                    guessed_mime,
                    extracted_text,
                    source,
                    json.dumps(metadata or {}, ensure_ascii=False),
                    ts,
                    ts,
                ),
            )
            self._upsert_fts(
                conn,
                record_type="document",
                record_uid=doc_uid,
                account_key=account_key,
                record_date=iso_doc_date,
                title=final_title,
                body=" ".join(
                    p
                    for p in (
                        dtype,
                        final_title,
                        tax_form_type,
                        tax_year,
                        f"check {check_number}" if check_number else "",
                        extracted_text[:60000],
                    )
                    if p
                ),
            )

        return (
            {
                "doc_uid": doc_uid,
                "doc_type": dtype,
                "title": final_title,
                "doc_date": iso_doc_date,
                "local_path": str(dest),
                "sha256": digest,
                "byte_size": len(data),
                "mime_type": guessed_mime,
            },
            is_new,
        )

    def start_sync_run(
        self,
        *,
        connector: str,
        scope_label: str = "all_time",
        start_date: str = "",
        end_date: str = "",
    ) -> str:
        run_id = "run_" + hashlib.sha256(f"{connector}|{now_iso()}".encode("utf-8")).hexdigest()[:16]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sync_runs (
                    run_id, connector, scope_label, start_date, end_date, status, started_at
                ) VALUES (?, ?, ?, ?, ?, 'running', ?)
                """,
                (run_id, connector, scope_label, normalize_iso_date(start_date), normalize_iso_date(end_date), now_iso()),
            )
        return run_id

    def finish_sync_run(
        self,
        run_id: str,
        *,
        status: str = "completed",
        accounts_synced: int = 0,
        transactions_added: int = 0,
        transactions_updated: int = 0,
        zelle_synced: int = 0,
        documents_archived: int = 0,
        details: dict[str, Any] | None = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE sync_runs SET
                    status = ?,
                    accounts_synced = ?,
                    transactions_added = ?,
                    transactions_updated = ?,
                    zelle_synced = ?,
                    documents_archived = ?,
                    details_json = ?,
                    finished_at = ?
                WHERE run_id = ?
                """,
                (
                    status,
                    accounts_synced,
                    transactions_added,
                    transactions_updated,
                    zelle_synced,
                    documents_archived,
                    json.dumps(details or {}, ensure_ascii=False),
                    now_iso(),
                    run_id,
                ),
            )

    # ------------------------------------------------------------------
    # Read / Search / Analytics methods (policy-enforced)
    # ------------------------------------------------------------------

    def get_stats(self) -> dict[str, Any]:
        policy = self._policy()
        with self._connect() as conn:
            acct_rows = conn.execute("SELECT account_key, mask FROM accounts").fetchall()
            visible_accts = [
                r["account_key"]
                for r in acct_rows
                if not policy.is_ignored(account_key=r["account_key"], account_mask=r["mask"])
            ]
            tx_count = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
            zelle_count = conn.execute("SELECT COUNT(*) FROM zelle_activity").fetchone()[0]
            doc_count = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
            date_bounds = conn.execute(
                "SELECT MIN(posting_date) AS min_d, MAX(posting_date) AS max_d FROM transactions WHERE posting_date != ''"
            ).fetchone()
            doc_types = {
                r["doc_type"]: r["cnt"]
                for r in conn.execute("SELECT doc_type, COUNT(*) AS cnt FROM documents GROUP BY doc_type").fetchall()
            }
            last_run = conn.execute(
                "SELECT * FROM sync_runs ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        return {
            "vault_dir": str(self.vault_dir),
            "db_path": str(self.db_path),
            "accounts_count": len(visible_accts),
            "transactions_count": int(tx_count),
            "zelle_count": int(zelle_count),
            "documents_count": int(doc_count),
            "documents_by_type": doc_types,
            "earliest_transaction_date": date_bounds["min_d"] if date_bounds and date_bounds["min_d"] else "",
            "latest_transaction_date": date_bounds["max_d"] if date_bounds and date_bounds["max_d"] else "",
            "last_sync_run": dict(last_run) if last_run else None,
        }

    def list_accounts(self, *, profile_label: str = "") -> list[dict[str, Any]]:
        policy = self._policy()
        with self._connect() as conn:
            if (profile_label or "").strip():
                rows = conn.execute(
                    "SELECT * FROM accounts WHERE LOWER(profile_label) = ? ORDER BY account_type, account_name",
                    (profile_label.strip().lower(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM accounts ORDER BY profile_label, account_type, account_name"
                ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            if policy.is_ignored(account_key=d["account_key"], account_mask=d["mask"]):
                continue
            d["mask_display"] = policy.format_account_mask(d["mask"])
            d["account_name"] = policy.redact_text(d["account_name"])
            d.pop("raw_json", None)
            out.append(d)
        return out

    def _allowed_account_masks(self, conn: sqlite3.Connection) -> dict[str, str]:
        return {r["account_key"]: r["mask"] for r in conn.execute("SELECT account_key, mask FROM accounts").fetchall()}

    def _account_profile_map(self, conn: sqlite3.Connection) -> dict[str, str]:
        return {r["account_key"]: r["profile_label"] for r in conn.execute("SELECT account_key, profile_label FROM accounts").fetchall()}

    def search_transactions(
        self,
        *,
        query: str = "",
        account_key: str = "",
        profile_label: str = "",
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
    ) -> dict[str, Any]:
        policy = self._policy()
        s_date = normalize_iso_date(start_date)
        e_date = normalize_iso_date(end_date)
        lim = max(1, min(int(limit or 100), 1000))
        off = max(0, int(offset or 0))
        prof_filter = (profile_label or "").strip().lower()

        clauses: list[str] = ["1=1"]
        params: list[Any] = []

        if account_key:
            clauses.append("t.account_key = ?")
            params.append(account_key.strip())
        if prof_filter:
            clauses.append("t.account_key IN (SELECT account_key FROM accounts WHERE LOWER(profile_label) = ?)")
            params.append(prof_filter)
        if s_date:
            clauses.append("t.posting_date >= ?")
            params.append(s_date)
        if e_date:
            clauses.append("t.posting_date <= ?")
            params.append(e_date)
        if min_amount is not None:
            clauses.append("ABS(t.amount) >= ?")
            params.append(abs(float(min_amount)))
        if max_amount is not None:
            clauses.append("ABS(t.amount) <= ?")
            params.append(abs(float(max_amount)))
        if tx_type:
            clauses.append("LOWER(t.tx_type) = ?")
            params.append(tx_type.strip().lower())
        if direction:
            clauses.append("LOWER(t.direction) = ?")
            params.append(direction.strip().lower())
        if counterparty:
            clauses.append("(LOWER(t.counterparty) LIKE ? OR LOWER(t.description) LIKE ?)")
            pat = f"%{counterparty.strip().lower()}%"
            params.extend([pat, pat])
        if category:
            clauses.append("LOWER(t.category) LIKE ?")
            params.append(f"%{category.strip().lower()}%")
        if check_number:
            clauses.append("t.check_number = ?")
            params.append(check_number.strip())
        if status:
            clauses.append("LOWER(t.status) = ?")
            params.append(status.strip().lower())

        q_clean = query.strip()
        fts_uids: list[str] | None = None
        doc_hits: list[dict[str, Any]] = []

        with self._connect() as conn:
            acct_masks = self._allowed_account_masks(conn)
            if q_clean:
                # Try FTS5 query first; fall back to safe LIKE substring match on syntax issues
                try:
                    fts_q = " ".join(f'"{tok}"' for tok in re.findall(r"[A-Za-z0-9@._#-]+", q_clean))
                    if fts_q:
                        hits = conn.execute(
                            "SELECT record_type, record_uid FROM vault_fts WHERE vault_fts MATCH ? LIMIT 2000",
                            (fts_q,),
                        ).fetchall()
                        fts_uids = [h["record_uid"] for h in hits if h["record_type"] == "transaction"]
                        if include_documents:
                            doc_uids = [h["record_uid"] for h in hits if h["record_type"] == "document"]
                            if doc_uids:
                                ph = ",".join("?" for _ in doc_uids[:50])
                                d_rows = conn.execute(
                                    f"SELECT doc_uid, account_key, doc_type, title, doc_date, local_path, sha256, byte_size FROM documents WHERE doc_uid IN ({ph})",
                                    doc_uids[:50],
                                ).fetchall()
                                for dr in d_rows:
                                    dd = dict(dr)
                                    if not policy.is_ignored(
                                        account_key=dd["account_key"],
                                        account_mask=acct_masks.get(dd["account_key"], ""),
                                    ):
                                        doc_hits.append(dd)
                except sqlite3.OperationalError:
                    fts_uids = None

                if fts_uids:
                    ph = ",".join("?" for _ in fts_uids)
                    clauses.append(f"t.tx_uid IN ({ph})")
                    params.extend(fts_uids)
                else:
                    pat = f"%{q_clean.lower()}%"
                    clauses.append(
                        "(LOWER(t.description) LIKE ? OR LOWER(t.counterparty) LIKE ? OR LOWER(t.memo) LIKE ? OR LOWER(t.reference_id) LIKE ? OR LOWER(t.category) LIKE ?)"
                    )
                    params.extend([pat, pat, pat, pat, pat])

            where_sql = " AND ".join(clauses)
            rows = conn.execute(
                f"SELECT t.* FROM transactions t WHERE {where_sql} ORDER BY t.posting_date DESC, t.tx_uid DESC",
                params,
            ).fetchall()

        filtered: list[dict[str, Any]] = []
        total_inflow = 0.0
        total_outflow = 0.0
        for r in rows:
            d = dict(r)
            mask = acct_masks.get(d["account_key"], "")
            if policy.is_ignored(
                account_key=d["account_key"],
                account_mask=mask,
                category=d["category"],
                payee=d["counterparty"] or d["description"],
            ):
                continue
            d["description"] = policy.redact_text(d["description"])
            d["memo"] = policy.redact_text(d["memo"])
            d["account_mask"] = policy.format_account_mask(mask)
            d.pop("raw_json", None)
            if d["amount"] >= 0:
                total_inflow += float(d["amount"])
            else:
                total_outflow += abs(float(d["amount"]))
            filtered.append(d)

        total_count = len(filtered)
        page_rows = filtered[off : off + lim]
        result: dict[str, Any] = {
            "total_matches": total_count,
            "returned": len(page_rows),
            "offset": off,
            "limit": lim,
            "totals": {
                "inflow_usd": round(total_inflow, 2),
                "outflow_usd": round(total_outflow, 2),
                "net_usd": round(total_inflow - total_outflow, 2),
            },
            "transactions": page_rows,
        }
        if include_documents:
            result["matching_documents"] = doc_hits
        return result

    def list_zelle_activity(
        self,
        *,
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
        profile_label: str = "",
        limit: int = 200,
        offset: int = 0,
    ) -> dict[str, Any]:
        policy = self._policy()
        s_date = normalize_iso_date(start_date)
        e_date = normalize_iso_date(end_date)
        clauses: list[str] = ["1=1"]
        params: list[Any] = []

        if account_key:
            clauses.append("account_key = ?")
            params.append(account_key.strip())
        if (profile_label or "").strip():
            clauses.append("account_key IN (SELECT account_key FROM accounts WHERE LOWER(profile_label) = ?)")
            params.append(profile_label.strip().lower())
        if s_date:
            clauses.append("activity_date >= ?")
            params.append(s_date)
        if e_date:
            clauses.append("activity_date <= ?")
            params.append(e_date)
        if counterparty:
            pat = f"%{counterparty.strip().lower()}%"
            clauses.append("(LOWER(counterparty_name) LIKE ? OR LOWER(counterparty_handle) LIKE ?)")
            params.extend([pat, pat])
        if direction:
            clauses.append("LOWER(direction) = ?")
            params.append(direction.strip().lower())
        if status:
            clauses.append("LOWER(status) = ?")
            params.append(status.strip().lower())
        if min_amount is not None:
            clauses.append("amount >= ?")
            params.append(abs(float(min_amount)))
        if max_amount is not None:
            clauses.append("amount <= ?")
            params.append(abs(float(max_amount)))
        if confirmation_number:
            clauses.append("LOWER(confirmation_number) LIKE ?")
            params.append(f"%{confirmation_number.strip().lower()}%")
        if query:
            pat = f"%{query.strip().lower()}%"
            clauses.append(
                "(LOWER(counterparty_name) LIKE ? OR LOWER(counterparty_handle) LIKE ? OR LOWER(memo) LIKE ? OR LOWER(confirmation_number) LIKE ?)"
            )
            params.extend([pat, pat, pat, pat])

        with self._connect() as conn:
            acct_masks = self._allowed_account_masks(conn)
            rows = conn.execute(
                f"SELECT * FROM zelle_activity WHERE {' AND '.join(clauses)} ORDER BY activity_date DESC, zelle_uid DESC",
                params,
            ).fetchall()

        filtered: list[dict[str, Any]] = []
        sent_total = 0.0
        received_total = 0.0
        for r in rows:
            d = dict(r)
            mask = acct_masks.get(d["account_key"], "")
            if policy.is_ignored(
                account_key=d["account_key"],
                account_mask=mask,
                payee=d["counterparty_name"] or d["counterparty_handle"],
            ):
                continue
            d["memo"] = policy.redact_text(d["memo"])
            d["account_mask"] = policy.format_account_mask(mask)
            d.pop("raw_json", None)
            if d["direction"] == "sent":
                sent_total += float(d["amount"])
            elif d["direction"] == "received":
                received_total += float(d["amount"])
            filtered.append(d)

        lim = max(1, min(int(limit or 200), 1000))
        off = max(0, int(offset or 0))
        return {
            "total_matches": len(filtered),
            "returned": len(filtered[off : off + lim]),
            "totals": {
                "sent_usd": round(sent_total, 2),
                "received_usd": round(received_total, 2),
                "net_usd": round(received_total - sent_total, 2),
            },
            "zelle_activity": filtered[off : off + lim],
        }

    def list_documents(
        self,
        *,
        doc_type: str = "",
        account_key: str = "",
        profile_label: str = "",
        start_date: str = "",
        end_date: str = "",
        check_number: str = "",
        tax_year: str = "",
        query: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        policy = self._policy()
        s_date = normalize_iso_date(start_date)
        e_date = normalize_iso_date(end_date)
        clauses: list[str] = ["1=1"]
        params: list[Any] = []
        if doc_type:
            clauses.append("doc_type = ?")
            params.append(doc_type.strip().lower())
        if account_key:
            clauses.append("account_key = ?")
            params.append(account_key.strip())
        if (profile_label or "").strip():
            clauses.append("account_key IN (SELECT account_key FROM accounts WHERE LOWER(profile_label) = ?)")
            params.append(profile_label.strip().lower())
        if s_date:
            clauses.append("(doc_date >= ? OR period_end >= ?)")
            params.extend([s_date, s_date])
        if e_date:
            clauses.append("(doc_date <= ? OR (period_start != '' AND period_start <= ?))")
            params.extend([e_date, e_date])
        if check_number:
            clauses.append("check_number = ?")
            params.append(check_number.strip())
        if tax_year:
            clauses.append("tax_year = ?")
            params.append(str(tax_year).strip())
        if query:
            pat = f"%{query.strip().lower()}%"
            clauses.append("(LOWER(title) LIKE ? OR LOWER(extracted_text) LIKE ? OR LOWER(tax_form_type) LIKE ?)")
            params.extend([pat, pat, pat])

        with self._connect() as conn:
            acct_masks = self._allowed_account_masks(conn)
            rows = conn.execute(
                f"SELECT doc_uid, account_key, doc_type, title, doc_date, period_start, period_end, check_number, amount, tax_form_type, tax_year, local_path, sha256, byte_size, mime_type, source, created_at FROM documents WHERE {' AND '.join(clauses)} ORDER BY doc_date DESC, created_at DESC LIMIT ?",
                (*params, max(1, min(int(limit or 200), 1000))),
            ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            mask = acct_masks.get(d["account_key"], "")
            if policy.is_ignored(account_key=d["account_key"], account_mask=mask):
                continue
            d["account_mask"] = policy.format_account_mask(mask)
            out.append(d)
        return {"total_matches": len(out), "documents": out}

    def get_document(self, doc_uid: str, *, include_text: bool = True, max_text_chars: int = 20000) -> dict[str, Any] | None:
        policy = self._policy()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM documents WHERE doc_uid = ?", (doc_uid.strip(),)).fetchone()
            if not row:
                return None
            acct_masks = self._allowed_account_masks(conn)
        d = dict(row)
        mask = acct_masks.get(d["account_key"], "")
        policy.assert_allowed(account_key=d["account_key"], account_mask=mask)
        d["account_mask"] = policy.format_account_mask(mask)
        if include_text:
            d["extracted_text"] = policy.redact_text(d.get("extracted_text") or "")[:max_text_chars]
        else:
            d.pop("extracted_text", None)
        return d

    def summarize_cashflow(
        self,
        *,
        start_date: str = "",
        end_date: str = "",
        account_key: str = "",
        profile_label: str = "",
        group_by: str = "month",
    ) -> dict[str, Any]:
        res = self.search_transactions(
            account_key=account_key,
            profile_label=profile_label,
            start_date=start_date,
            end_date=end_date,
            limit=1000,
            offset=0,
        )
        txs = res["transactions"]
        buckets: dict[str, dict[str, Any]] = {}
        gb = (group_by or "month").strip().lower()
        for t in txs:
            if gb == "category":
                key = t.get("category") or "Uncategorized"
            elif gb == "counterparty":
                key = t.get("counterparty") or t.get("clean_merchant") or "Unknown"
            elif gb == "tx_type":
                key = t.get("tx_type") or "other"
            else:
                key = (t.get("posting_date") or "unknown")[:7]
            b = buckets.setdefault(key, {"group": key, "count": 0, "inflow_usd": 0.0, "outflow_usd": 0.0, "net_usd": 0.0})
            amt = float(t["amount"])
            b["count"] += 1
            if amt >= 0:
                b["inflow_usd"] = round(b["inflow_usd"] + amt, 2)
            else:
                b["outflow_usd"] = round(b["outflow_usd"] + abs(amt), 2)
            b["net_usd"] = round(b["inflow_usd"] - b["outflow_usd"], 2)

        ordered = sorted(
            buckets.values(),
            key=lambda x: (x["group"] if gb == "month" else -abs(x["outflow_usd"] + x["inflow_usd"])),
        )
        zelle = self.list_zelle_activity(
            start_date=start_date,
            end_date=end_date,
            account_key=account_key,
            profile_label=profile_label,
            limit=1000,
        )
        return {
            "scope": {
                "start_date": normalize_iso_date(start_date) or "all_time",
                "end_date": normalize_iso_date(end_date) or "present",
                "account_key": account_key or "all_accounts",
                "profile_label": profile_label or "all_profiles",
                "group_by": gb,
            },
            "totals": res["totals"],
            "transaction_count": res["total_matches"],
            "zelle_totals": zelle["totals"],
            "zelle_count": zelle["total_matches"],
            "groups": ordered,
        }

    def export_archive_bundle(
        self,
        *,
        scope_label: str = "",
        start_date: str = "",
        end_date: str = "",
        account_key: str = "",
        profile_label: str = "",
        query: str = "",
        counterparty: str = "",
        tx_type: str = "",
        include_documents: bool = True,
        output_dir: Path | str | None = None,
    ) -> dict[str, Any]:
        """Export an all-time, date-range, or filtered local archive bundle with SHA-256 manifest."""
        s_date = normalize_iso_date(start_date)
        e_date = normalize_iso_date(end_date)
        ts_slug = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
        range_slug = f"{s_date or 'alltime'}_to_{e_date or 'present'}"
        clean_label = re.sub(r"[^A-Za-z0-9_-]+", "_", scope_label.strip()).strip("_") or "chase_archive"
        base_exports = ensure_private_dir(Path(output_dir) if output_dir else get_default_exports_dir())
        bundle_dir = ensure_private_dir(base_exports / f"{clean_label}_{range_slug}_{ts_slug}")

        accounts = self.list_accounts(profile_label=profile_label)
        if account_key:
            accounts = [a for a in accounts if a["account_key"] == account_key]

        tx_res = self.search_transactions(
            query=query,
            account_key=account_key,
            profile_label=profile_label,
            start_date=s_date,
            end_date=e_date,
            tx_type=tx_type,
            counterparty=counterparty,
            limit=1000,
        )
        zelle_res = self.list_zelle_activity(
            account_key=account_key,
            profile_label=profile_label,
            start_date=s_date,
            end_date=e_date,
            counterparty=counterparty,
            query=query,
            limit=1000,
        )
        docs_res = (
            self.list_documents(
                account_key=account_key,
                profile_label=profile_label,
                start_date=s_date,
                end_date=e_date,
                query=query,
                limit=1000,
            )
            if include_documents
            else {"total_matches": 0, "documents": []}
        )

        # Write JSON + CSV artifacts
        (bundle_dir / "accounts.json").write_text(json.dumps(accounts, indent=2) + "\n", encoding="utf-8")
        (bundle_dir / "transactions.json").write_text(
            json.dumps(tx_res["transactions"], indent=2) + "\n", encoding="utf-8"
        )
        (bundle_dir / "zelle_activity.json").write_text(
            json.dumps(zelle_res["zelle_activity"], indent=2) + "\n", encoding="utf-8"
        )

        tx_fields = [
            "posting_date",
            "transaction_date",
            "account_key",
            "account_mask",
            "tx_type",
            "direction",
            "amount",
            "currency",
            "status",
            "counterparty",
            "description",
            "category",
            "check_number",
            "reference_id",
            "memo",
            "running_balance",
            "source",
            "tx_uid",
        ]
        with (bundle_dir / "transactions.csv").open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=tx_fields, extrasaction="ignore")
            writer.writeheader()
            for row in tx_res["transactions"]:
                writer.writerow(row)

        zelle_fields = [
            "activity_date",
            "account_key",
            "account_mask",
            "direction",
            "amount",
            "status",
            "counterparty_name",
            "counterparty_handle",
            "memo",
            "confirmation_number",
            "source",
            "zelle_uid",
        ]
        with (bundle_dir / "zelle_activity.csv").open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=zelle_fields, extrasaction="ignore")
            writer.writeheader()
            for row in zelle_res["zelle_activity"]:
                writer.writerow(row)

        copied_docs: list[dict[str, Any]] = []
        if include_documents and docs_res["documents"]:
            docs_out = ensure_private_dir(bundle_dir / "documents")
            for doc in docs_res["documents"]:
                src_p = Path(doc["local_path"])
                if src_p.is_file():
                    dst_p = docs_out / src_p.name
                    shutil.copy2(src_p, dst_p)
                    copied_docs.append(
                        {
                            "doc_uid": doc["doc_uid"],
                            "doc_type": doc["doc_type"],
                            "doc_date": doc["doc_date"],
                            "title": doc["title"],
                            "filename": dst_p.name,
                            "sha256": doc["sha256"],
                            "byte_size": doc["byte_size"],
                        }
                    )

        # Build human-readable Markdown summary
        md_lines = [
            f"# Chase Bank Local Archive — {clean_label}",
            "",
            f"- **Generated (UTC)**: `{now_iso()}`",
            f"- **Date Range**: `{s_date or 'All-Time'}` → `{e_date or 'Present'}`",
            f"- **Account Filter**: `{account_key or 'All Accounts'}`",
            f"- **Counterparty / Query**: `{counterparty or query or 'None'}`",
            f"- **Transactions Exported**: `{tx_res['total_matches']}` "
            f"(Inflow: `${tx_res['totals']['inflow_usd']:,.2f}` · Outflow: `${tx_res['totals']['outflow_usd']:,.2f}` · Net: `${tx_res['totals']['net_usd']:,.2f}`)",
            f"- **Zelle Activity Exported**: `{zelle_res['total_matches']}` "
            f"(Sent: `${zelle_res['totals']['sent_usd']:,.2f}` · Received: `${zelle_res['totals']['received_usd']:,.2f}` · Net: `${zelle_res['totals']['net_usd']:,.2f}`)",
            f"- **Documents Bundled**: `{len(copied_docs)}`",
            "",
            "## Accounts Included",
            "",
            "| Account | Type | Mask | Current Balance | Available |",
            "|---|---|---|---:|---:|",
        ]
        for a in accounts:
            cb = f"${a['current_balance']:,.2f}" if a.get("current_balance") is not None else "—"
            ab = f"${a['available_balance']:,.2f}" if a.get("available_balance") is not None else "—"
            md_lines.append(
                f"| {a['account_name']} | {a['account_type']} | {a.get('mask_display') or '—'} | {cb} | {ab} |"
            )

        if zelle_res["zelle_activity"]:
            md_lines.extend(
                [
                    "",
                    "## Zelle Activity Summary",
                    "",
                    "| Date | Direction | Counterparty | Amount | Confirmation # | Memo |",
                    "|---|---|---|---:|---|---|",
                ]
            )
            for z in zelle_res["zelle_activity"][:250]:
                memo_cell = str(z.get("memo") or "").replace("|", "/").replace("\n", " ")[:80]
                md_lines.append(
                    f"| {z['activity_date']} | {z['direction']} | {z['counterparty_name']} | ${z['amount']:,.2f} | `{z['confirmation_number'] or '—'}` | {memo_cell} |"
                )

        if copied_docs:
            md_lines.extend(
                [
                    "",
                    "## Archived Documents (SHA-256 Chain-of-Custody)",
                    "",
                    "| Date | Type | File | SHA-256 |",
                    "|---|---|---|---|",
                ]
            )
            for d in copied_docs:
                md_lines.append(f"| {d['doc_date'] or '—'} | {d['doc_type']} | `{d['filename']}` | `{d['sha256']}` |")

        (bundle_dir / "SUMMARY.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        # Write SHA-256 manifest of every exported file
        manifest_files: list[dict[str, Any]] = []
        for p in sorted(bundle_dir.rglob("*")):
            if p.is_file() and p.name != "MANIFEST_SHA256.json":
                manifest_files.append(
                    {
                        "relative_path": str(p.relative_to(bundle_dir)).replace("\\", "/"),
                        "byte_size": p.stat().st_size,
                        "sha256": sha256_file(p),
                    }
                )
        manifest = {
            "generated_at": now_iso(),
            "service": "roshi-chase-mcp",
            "scope": {
                "label": clean_label,
                "start_date": s_date or "all_time",
                "end_date": e_date or "present",
                "account_key": account_key or "all_accounts",
                "counterparty": counterparty,
                "query": query,
                "tx_type": tx_type,
            },
            "counts": {
                "accounts": len(accounts),
                "transactions": tx_res["total_matches"],
                "zelle_activity": zelle_res["total_matches"],
                "documents": len(copied_docs),
            },
            "files": manifest_files,
        }
        manifest_path = bundle_dir / "MANIFEST_SHA256.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        return {
            "status": "exported",
            "bundle_dir": str(bundle_dir),
            "summary_path": str(bundle_dir / "SUMMARY.md"),
            "manifest_path": str(manifest_path),
            "counts": manifest["counts"],
            "totals": tx_res["totals"],
            "zelle_totals": zelle_res["totals"],
        }
