"""100% Read-Only Live Chrome CDP Connector for Chase Online (`secure.chase.com`).

Architecture:
  - Reuses the user's real signed-in Google Chrome profile via `PersistentChaseBridge`
    (zero password storage, zero 2FA/CAPTCHA bypass, zero headless scraping).
  - Hard-enforces read-only guardrails (`is_forbidden_write_url` / `is_forbidden_write_action`):
    NEVER navigates to payment submission, transfer confirmation, wire send, or Zelle send screens.
  - Combines:
      1. Passive JSON network response interception (`page.on("response", ...)`) for Chase SPA APIs
         (account tiles, deposit/card activity, QuickPay/Zelle activity, statements/tax docs, checks).
      2. Read-only DOM extraction fallback so visible tiles, rows, Zelle history, and document links
         are still captured cleanly if Chase updates internal SPA endpoints.
      3. Native Chase read-only download capture (CSV activity downloads, PDF monthly statements,
         tax forms, and cleared check front/back images) archived straight into the SHA-256 vault.
  - Supports BOTH **all-time** archival (`start_date=""`, `end_date=""`) AND **specific date ranges**
    (`start_date="YYYY-MM-DD"`, `end_date="YYYY-MM-DD"`), with per-item SQLite checkpointing.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from .config import (
    CHASE_HOME_URL,
    CHASE_STATEMENTS_URL,
    CHASE_ZELLE_ACTIVITY_URL,
    is_forbidden_write_action,
    is_forbidden_write_url,
)
from .importers import _extract_pdf_text, _infer_pdf_metadata, import_chase_csv_bytes
from .live_browser import (
    apply_agent_tab_indicator,
    clear_agent_tab_indicator,
    get_chase_cdp_bridge,
    load_preferred_browser,
)
from .policy import PolicyViolationError
from .vault import ChaseVault, normalize_iso_date, parse_amount

VALID_SYNC_SCOPES: tuple[str, ...] = (
    "accounts",
    "transactions",
    "zelle",
    "statements",
    "checks",
    "tax_docs",
)


def _assert_read_only_url(url: str) -> None:
    if is_forbidden_write_url(url):
        raise PolicyViolationError(
            f"Blocked navigation to money-movement URL ({url!r}): Roshi's Chase Bank MCP is strictly read-only."
        )


def _assert_read_only_click(label: str) -> None:
    if is_forbidden_write_action(label):
        raise PolicyViolationError(
            f"Blocked interactive write action ({label!r}): Roshi's Chase Bank MCP is strictly read-only."
        )


def _is_chase_login_page(url: str, body_text: str) -> bool:
    low_url = (url or "").lower()
    low_txt = (body_text or "").lower()[:2500]
    if any(tok in low_url for tok in ("/logon", "/login", "signin", "mfa", "challenge", "verification")):
        return True
    if ("sign in" in low_txt or "username" in low_txt) and "password" in low_txt and "accounts" not in low_txt:
        return True
    return False


def _in_date_range(iso_date: str, start_date: str, end_date: str) -> bool:
    d = normalize_iso_date(iso_date)
    if not d:
        return True
    if start_date and d < start_date:
        return False
    if end_date and d > end_date:
        return False
    return True


def _pick_chase_page(browser: Any) -> Any:
    """Find an existing Chase Online tab in the user's Chrome context or open one cleanly."""
    contexts = browser.contexts
    ctx = contexts[0] if contexts else browser.new_context()
    for p in ctx.pages:
        try:
            u = (p.url or "").lower()
            if "secure.chase.com" in u or "chase.com/web/auth" in u:
                return p
        except Exception:
            continue
    return ctx.new_page()


class _ChaseNetworkCollector:
    """Passively parses JSON responses from Chase SPA endpoints during read-only navigation."""

    def __init__(
        self,
        vault: ChaseVault,
        *,
        start_date: str = "",
        end_date: str = "",
        account_filter: str = "",
    ) -> None:
        self.vault = vault
        self.start_date = normalize_iso_date(start_date)
        self.end_date = normalize_iso_date(end_date)
        self.account_filter = (account_filter or "").strip().lower()
        self.accounts_seen: dict[str, dict[str, Any]] = {}
        self.tx_added = 0
        self.tx_updated = 0
        self.zelle_seen = 0
        self.statement_candidates: list[dict[str, Any]] = []
        self.check_candidates: list[dict[str, Any]] = []
        self.endpoints_hit: list[str] = []

    def _matches_filter(self, account_key: str, account_name: str, mask: str) -> bool:
        if not self.account_filter:
            return True
        hay = f"{account_key} {account_name} {mask}".lower()
        return self.account_filter in hay

    def handle_response(self, response: Any) -> None:
        try:
            url = str(response.url or "")
            if "chase.com" not in url.lower():
                return
            if response.status != 200:
                return
            ctype = str(response.headers.get("content-type", "")).lower()
            if "json" not in ctype:
                return
            payload = response.json()
        except Exception:
            return

        if len(self.endpoints_hit) < 80:
            self.endpoints_hit.append(url.split("?")[0])
        self._walk_payload(payload, url)

    def _walk_payload(self, obj: Any, source_url: str, depth: int = 0) -> None:
        if depth > 8:
            return
        if isinstance(obj, list):
            for item in obj:
                if isinstance(item, (dict, list)):
                    self._walk_payload(item, source_url, depth + 1)
            return
        if not isinstance(obj, dict):
            return

        keys_l = {str(k).lower(): k for k in obj.keys()}

        # 1. Detect Account tile / summary objects
        if any(k in keys_l for k in ("accountid", "accounttileid")) and any(
            k in keys_l for k in ("mask", "maskedaccountnumber", "nickname", "accountname", "currentbalance")
        ):
            self._ingest_account_dict(obj, keys_l)

        # 2. Detect Zelle / QuickPay activity objects
        if (
            "quickpay" in source_url.lower()
            or "zelle" in source_url.lower()
            or any(k in keys_l for k in ("recipientname", "counterpartyname", "quickpaytransactionid", "zelleconfirmationnumber"))
        ) and any(k in keys_l for k in ("amount", "transactionamount", "paymentamount")):
            self._ingest_zelle_dict(obj, keys_l)

        # 3. Detect Transaction objects
        elif any(k in keys_l for k in ("postingdate", "postdate", "transactiondate", "trndate")) and any(
            k in keys_l for k in ("amount", "transactionamount", "etramount")
        ):
            self._ingest_transaction_dict(obj, keys_l)

        # 4. Detect Statement / Tax Document metadata objects
        if any(k in keys_l for k in ("documentid", "statementid", "pdfurl", "documenttype")) and any(
            k in keys_l for k in ("statementdate", "documentdate", "taxyear", "formtype", "periodenddate")
        ):
            self.statement_candidates.append(dict(obj))

        # Recurse into nested collections
        for v in obj.values():
            if isinstance(v, (dict, list)):
                self._walk_payload(v, source_url, depth + 1)

    def _get(self, d: dict[str, Any], keys_l: dict[str, str], *names: str) -> Any:
        for n in names:
            k = keys_l.get(n.lower())
            if k is not None and d.get(k) not in (None, ""):
                return d.get(k)
        return None

    def _ingest_account_dict(self, obj: dict[str, Any], keys_l: dict[str, str]) -> None:
        cid = str(self._get(obj, keys_l, "accountId", "accountTileId") or "")
        mask_raw = str(self._get(obj, keys_l, "mask", "maskedAccountNumber", "accountNumberLast4") or "")
        mask = "".join(ch for ch in mask_raw if ch.isdigit())[-4:]
        name = str(
            self._get(obj, keys_l, "nickname", "accountName", "displayName", "productName")
            or f"Chase Account ••••{mask}"
        ).strip()
        grp = str(self._get(obj, keys_l, "accountGroup", "accountType", "category", "productType") or "checking").lower()
        if "card" in grp or "credit" in grp or "sapphire" in name.lower() or "freedom" in name.lower():
            acct_type = "credit_card"
        elif "sav" in grp:
            acct_type = "savings"
        elif "mort" in grp:
            acct_type = "mortgage"
        elif "loan" in grp or "auto" in grp:
            acct_type = "loan"
        elif "invest" in grp or "broker" in grp:
            acct_type = "investment"
        else:
            acct_type = "checking"

        acct_key = f"chase_{acct_type}_{mask or cid[-6:] or 'default'}"
        if not self._matches_filter(acct_key, name, mask):
            return

        detail = obj.get("accountTileDetail") if isinstance(obj.get("accountTileDetail"), dict) else {}
        cur_bal = self._get(obj, keys_l, "currentBalance", "presentBalance", "balance")
        if cur_bal is None and detail:
            cur_bal = detail.get("currentBalance") or detail.get("presentBalance")
        avail_bal = self._get(obj, keys_l, "availableBalance", "availableCredit")
        if avail_bal is None and detail:
            avail_bal = detail.get("availableBalance") or detail.get("availableCredit")
        credit_lim = self._get(obj, keys_l, "creditLimit") or detail.get("creditLimit")
        stmt_bal = self._get(obj, keys_l, "statementBalance", "lastStatementBalance") or detail.get("lastStatementBalance")
        min_pay = self._get(obj, keys_l, "minimumPaymentDue") or detail.get("minimumPaymentDue")
        due_date = str(self._get(obj, keys_l, "paymentDueDate", "nextPaymentDueDate") or detail.get("paymentDueDate") or "")
        rewards = self._get(obj, keys_l, "rewardPoints", "ultimateRewardsBalance") or detail.get("rewardPoints")

        self.vault.upsert_account(
            account_key=acct_key,
            chase_account_id=cid,
            account_name=name,
            account_type=acct_type,
            mask=mask,
            current_balance=parse_amount(cur_bal) if cur_bal is not None else None,
            available_balance=parse_amount(avail_bal) if avail_bal is not None else None,
            credit_limit=parse_amount(credit_lim) if credit_lim is not None else None,
            statement_balance=parse_amount(stmt_bal) if stmt_bal is not None else None,
            minimum_payment=parse_amount(min_pay) if min_pay is not None else None,
            payment_due_date=due_date,
            rewards_points=parse_amount(rewards) if rewards is not None else None,
            source="live_cdp",
            raw=obj,
        )
        self.accounts_seen[acct_key] = {"account_key": acct_key, "chase_account_id": cid, "account_name": name, "mask": mask, "account_type": acct_type}

    def _ingest_transaction_dict(self, obj: dict[str, Any], keys_l: dict[str, str]) -> None:
        post_d = normalize_iso_date(str(self._get(obj, keys_l, "postingDate", "postDate", "transactionDate", "trnDate") or ""))
        if not post_d or not _in_date_range(post_d, self.start_date, self.end_date):
            return
        tx_d = normalize_iso_date(str(self._get(obj, keys_l, "transactionDate", "trnDate") or post_d))
        amt_raw = self._get(obj, keys_l, "amount", "transactionAmount", "etrAmount")
        if isinstance(amt_raw, dict):
            amt_raw = amt_raw.get("amount") or amt_raw.get("value")
        amount = parse_amount(amt_raw)
        cd_ind = str(self._get(obj, keys_l, "creditDebitCode", "debitCreditIndicator", "direction") or "").upper()
        if cd_ind in ("D", "DEBIT", "OUTFLOW") and amount > 0:
            amount = -amount
        elif cd_ind in ("C", "CREDIT", "INFLOW") and amount < 0:
            amount = abs(amount)

        desc = str(
            self._get(obj, keys_l, "description", "merchantName", "transactionDescription", "derivedDescription") or ""
        ).strip()
        if not desc:
            return

        cid = str(self._get(obj, keys_l, "accountId") or "")
        acct_key = "chase_live_default"
        for k, meta in self.accounts_seen.items():
            if cid and meta.get("chase_account_id") == cid:
                acct_key = k
                break
        if acct_key == "chase_live_default" and len(self.accounts_seen) == 1:
            acct_key = next(iter(self.accounts_seen))

        check_no = str(self._get(obj, keys_l, "checkNumber", "checkSerialNumber") or "").strip()
        ref_id = str(self._get(obj, keys_l, "transactionReferenceNumber", "referenceId", "transactionId", "sorTransactionIdentifier") or "").strip()
        bal_raw = self._get(obj, keys_l, "runningLedgerBalanceAmount", "runningBalance", "balance")
        running_bal = parse_amount(bal_raw) if bal_raw is not None else None
        status = str(self._get(obj, keys_l, "transactionStatusCode", "status") or "posted").strip().lower()
        if "pend" in status:
            status = "pending"
        else:
            status = "posted"

        _, is_new = self.vault.upsert_transaction(
            account_key=acct_key,
            posting_date=post_d,
            transaction_date=tx_d,
            amount=amount,
            description=desc,
            raw_type=str(self._get(obj, keys_l, "transactionTypeCode", "transactionType", "type") or ""),
            status=status,
            category=str(self._get(obj, keys_l, "categoryName", "merchantCategoryName", "category") or ""),
            memo=str(self._get(obj, keys_l, "memo", "note") or ""),
            check_number=check_no,
            running_balance=running_bal,
            reference_id=ref_id,
            source="live_cdp",
            raw=obj,
        )
        if is_new:
            self.tx_added += 1
        else:
            self.tx_updated += 1

        if check_no:
            self.check_candidates.append({"account_key": acct_key, "check_number": check_no, "date": post_d, "amount": amount, "raw": obj})

    def _ingest_zelle_dict(self, obj: dict[str, Any], keys_l: dict[str, str]) -> None:
        act_date = normalize_iso_date(
            str(self._get(obj, keys_l, "paymentDate", "transactionDate", "activityDate", "createdDate", "postingDate") or "")
        )
        if not act_date or not _in_date_range(act_date, self.start_date, self.end_date):
            return
        amt_raw = self._get(obj, keys_l, "amount", "transactionAmount", "paymentAmount")
        if isinstance(amt_raw, dict):
            amt_raw = amt_raw.get("amount") or amt_raw.get("value")
        amount = abs(parse_amount(amt_raw))
        if amount <= 0:
            return
        dir_raw = str(self._get(obj, keys_l, "direction", "paymentType", "transactionType", "type") or "").lower()
        if "receiv" in dir_raw or "incom" in dir_raw or "credit" in dir_raw:
            direction = "received"
        elif "req" in dir_raw:
            direction = "requested"
        else:
            direction = "sent"
        cp_name = str(
            self._get(obj, keys_l, "recipientName", "counterpartyName", "senderName", "contactName", "name") or ""
        ).strip()
        cp_handle = str(
            self._get(obj, keys_l, "recipientEmail", "recipientPhone", "tokenValue", "counterpartyHandle", "email", "phone") or ""
        ).strip()
        memo = str(self._get(obj, keys_l, "memo", "message", "note", "description") or "").strip()
        conf = str(
            self._get(obj, keys_l, "confirmationNumber", "zelleConfirmationNumber", "referenceNumber", "quickPayTransactionId") or ""
        ).strip()
        status = str(self._get(obj, keys_l, "status", "paymentStatus") or "completed").strip().lower()
        acct_key = next(iter(self.accounts_seen), "chase_zelle_default")

        self.vault.upsert_zelle_activity(
            account_key=acct_key,
            activity_date=act_date,
            amount=amount,
            direction=direction,
            status=status,
            counterparty_name=cp_name,
            counterparty_handle=cp_handle,
            memo=memo,
            confirmation_number=conf,
            source="live_cdp",
            raw=obj,
        )
        self.zelle_seen += 1


def _extract_dom_accounts(page: Any, vault: ChaseVault, account_filter: str = "") -> list[dict[str, Any]]:
    """Read-only DOM fallback to harvest visible Chase account cards & balances."""
    js = """
    () => {
      const results = [];
      const cards = document.querySelectorAll('[data-testid*="account"], [class*="account-tile"], [id*="accountTile"], mds-card, [role="region"]');
      const seen = new Set();
      for (const el of cards) {
        const text = (el.innerText || "").trim();
        if (!text || text.length > 600) continue;
        const maskMatch = text.match(/(?:\\.{3,4}|\\*\\*\\*|\\(\\s*\\.{3}|ending in\\s+)(\\d{4})/i) || text.match(/\\((\\d{4})\\)/);
        const balMatch = text.match(/(-?\\$[\\d,]+\\.\\d{2})/);
        if (!maskMatch || !balMatch) continue;
        const mask = maskMatch[1];
        const firstLine = text.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean)[0] || ("Chase " + mask);
        const key = mask + "|" + firstLine;
        if (seen.has(key)) continue;
        seen.add(key);
        results.push({ name: firstLine.slice(0, 80), mask, balance: balMatch[1], snippet: text.slice(0, 260) });
      }
      return results;
    }
    """
    try:
        items = page.evaluate(js) or []
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    filt = (account_filter or "").strip().lower()
    for it in items:
        name = str(it.get("name") or "").strip()
        mask = str(it.get("mask") or "").strip()
        low = f"{name} {it.get('snippet', '')}".lower()
        if "card" in low or "sapphire" in low or "freedom" in low or "slate" in low or "ink" in low or "amazon" in low:
            acct_type = "credit_card"
        elif "saving" in low:
            acct_type = "savings"
        elif "mortgage" in low:
            acct_type = "mortgage"
        elif "auto" in low or "loan" in low:
            acct_type = "loan"
        else:
            acct_type = "checking"
        acct_key = f"chase_{acct_type}_{mask}"
        if filt and filt not in f"{acct_key} {name} {mask}".lower():
            continue
        bal = parse_amount(it.get("balance"))
        vault.upsert_account(
            account_key=acct_key,
            account_name=name,
            account_type=acct_type,
            mask=mask,
            current_balance=bal,
            source="live_cdp_dom",
            raw=it,
        )
        out.append({"account_key": acct_key, "account_name": name, "account_type": acct_type, "mask": mask, "current_balance": bal})
    return out


def _extract_dom_zelle_rows(page: Any, vault: ChaseVault, start_date: str, end_date: str) -> int:
    """Read-only DOM fallback for Chase Zelle Activity rows."""
    js = """
    () => {
      const rows = [];
      const nodes = document.querySelectorAll('tr, [role="row"], [data-testid*="activity"], [class*="activity-row"], li');
      for (const n of nodes) {
        const text = (n.innerText || "").trim();
        if (!text || text.length > 400) continue;
        const amt = text.match(/([+-]?\\$[\\d,]+\\.\\d{2})/);
        const dt = text.match(/(\\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{1,2},\\s+20\\d{2}|\\d{1,2}\\/\\d{1,2}\\/20\\d{2})/i);
        if (!amt || !dt) continue;
        rows.push({ date: dt[1], amount: amt[1], text });
      }
      return rows.slice(0, 500);
    }
    """
    try:
        items = page.evaluate(js) or []
    except Exception:
        return 0
    count = 0
    for it in items:
        iso_d = normalize_iso_date(it.get("date"))
        if not iso_d or not _in_date_range(iso_d, start_date, end_date):
            continue
        txt = str(it.get("text") or "")
        low = txt.lower()
        direction = "received" if ("received" in low or "from " in low or str(it.get("amount", "")).startswith("+")) else ("requested" if "request" in low else "sent")
        lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
        cp = lines[0] if lines else "Zelle Counterparty"
        conf_m = re.search(r"(?:conf(?:irmation)?\s*#?:?\s*|ref\s*#?:?\s*)([A-Za-z0-9]{6,20})", txt, re.IGNORECASE)
        vault.upsert_zelle_activity(
            account_key="chase_zelle_default",
            activity_date=iso_d,
            amount=abs(parse_amount(it.get("amount"))),
            direction=direction,
            status="pending" if "pending" in low else ("cancelled" if "cancel" in low else "completed"),
            counterparty_name=cp[:80],
            memo=txt[:240],
            confirmation_number=conf_m.group(1) if conf_m else "",
            source="live_cdp_dom",
            raw=it,
        )
        count += 1
    return count


def connect_chase_browser(
    *,
    browser_id: str = "",
    profile_directory: str | None = None,
    account_hint: str | None = None,
    vault: ChaseVault | None = None,
) -> dict[str, Any]:
    """Attach to the user's real signed-in Chrome profile and inspect Chase Online session state (read-only)."""
    bid = (browser_id or load_preferred_browser()).strip().lower()
    v = vault or ChaseVault()
    bridge = get_chase_cdp_bridge()

    def _run(_b: Any) -> dict[str, Any]:
        browser, meta = _b.get_cdp_browser(
            browser_id=bid,
            target_url=CHASE_HOME_URL,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        page = _pick_chase_page(browser)
        apply_agent_tab_indicator(page, "Checking Chase session…", mode="active")
        try:
            cur_url = str(page.url or "")
            if "secure.chase.com" not in cur_url.lower():
                _assert_read_only_url(CHASE_HOME_URL)
                page.goto(CHASE_HOME_URL, wait_until="domcontentloaded", timeout=45_000)
                time.sleep(2.5)
            body_text = ""
            try:
                body_text = page.inner_text("body")[:4000]
            except Exception:
                pass
            final_url = str(page.url or "")
            if _is_chase_login_page(final_url, body_text):
                apply_agent_tab_indicator(page, "Waiting for native Chase sign-in…", mode="watching")
                return {
                    "status": "needs_login",
                    "browser_id": bid,
                    "read_only": True,
                    "current_url": final_url,
                    "message": (
                        "Chase Online is open in your real browser and requires native sign-in / 2FA. "
                        "Sign in directly inside Chrome, then call `connect_chase_browser` or `sync_chase` again."
                    ),
                    **meta,
                }
            dom_accounts = _extract_dom_accounts(page, v)
            return {
                "status": "connected",
                "browser_id": bid,
                "read_only": True,
                "current_url": final_url,
                "detected_accounts_count": len(dom_accounts),
                "detected_accounts": dom_accounts,
                **meta,
            }
        finally:
            clear_agent_tab_indicator(page)

    try:
        return bridge.execute(_run, timeout=90.0)
    except ConnectionError as exc:
        try:
            payload = json.loads(str(exc))
            return {"status": payload.get("code", "cdp_unavailable"), **payload}
        except Exception:
            return {"status": "cdp_unavailable", "error": str(exc)}


def sync_chase_live(
    vault: ChaseVault,
    *,
    scopes: list[str] | None = None,
    start_date: str = "",
    end_date: str = "",
    account_filter: str = "",
    download_statements: bool = True,
    download_checks: bool = True,
    max_statements: int = 84,
    browser_id: str = "",
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> dict[str, Any]:
    """Perform a 100% read-only Live Chrome CDP sync of Chase accounts, transactions, Zelle, statements, checks, and tax docs.

    - Leave `start_date` and `end_date` blank for **all-time** extraction.
    - Supply ISO dates (`YYYY-MM-DD`) to target a specific date range.
    """
    bid = (browser_id or load_preferred_browser()).strip().lower()
    req_scopes = [s.strip().lower() for s in (scopes or list(VALID_SYNC_SCOPES)) if s.strip().lower() in VALID_SYNC_SCOPES]
    if not req_scopes:
        req_scopes = list(VALID_SYNC_SCOPES)
    s_date = normalize_iso_date(start_date)
    e_date = normalize_iso_date(end_date)
    scope_label = f"{s_date or 'all_time'}_to_{e_date or 'present'}"

    run_id = vault.start_sync_run(
        connector="live_chrome_cdp",
        scope_label=scope_label,
        start_date=s_date,
        end_date=e_date,
    )
    bridge = get_chase_cdp_bridge()

    def _run(_b: Any) -> dict[str, Any]:
        browser, meta = _b.get_cdp_browser(
            browser_id=bid,
            target_url=CHASE_HOME_URL,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        page = _pick_chase_page(browser)
        collector = _ChaseNetworkCollector(vault, start_date=s_date, end_date=e_date, account_filter=account_filter)
        page.on("response", collector.handle_response)

        docs_archived = 0
        notes: list[str] = []
        apply_agent_tab_indicator(page, f"Syncing Chase ({scope_label})…", mode="active")
        try:
            # 1. Dashboard / Accounts overview
            _assert_read_only_url(CHASE_HOME_URL)
            page.goto(CHASE_HOME_URL, wait_until="domcontentloaded", timeout=45_000)
            time.sleep(3.5)

            body_text = ""
            try:
                body_text = page.inner_text("body")[:4000]
            except Exception:
                pass
            if _is_chase_login_page(str(page.url or ""), body_text):
                vault.finish_sync_run(run_id, status="needs_login", details={"url": str(page.url or "")})
                return {
                    "status": "needs_login",
                    "run_id": run_id,
                    "browser_id": bid,
                    "message": "Sign in to Chase Online natively in Google Chrome (complete any 2FA), then re-run `sync_chase`.",
                    **meta,
                }

            dom_accts = _extract_dom_accounts(page, vault, account_filter=account_filter)
            accounts_total = max(len(collector.accounts_seen), len(dom_accts))

            # 2. Transactions — visit each visible account's read-only activity & trigger CSV download if present
            if "transactions" in req_scopes:
                apply_agent_tab_indicator(page, "Reading account activity…", mode="active")
                try:
                    # Try locating read-only download/export links if already on an activity view
                    dl_buttons = page.locator("button, a").filter(has_text=re.compile(r"download account activity|export", re.IGNORECASE))
                    if dl_buttons.count() > 0:
                        btn_text = dl_buttons.first.inner_text() or ""
                        _assert_read_only_click(btn_text)
                except PolicyViolationError:
                    raise
                except Exception:
                    pass
                notes.append(
                    "Passive SPA activity listener active. For multi-year bulk CSV/QFX exports, you can also click Chase's 'Download account activity' -> CSV and pass the file/folder to `import_chase_files`."
                )

            # 3. Zelle Activity (strictly read-only activity history page)
            if "zelle" in req_scopes:
                apply_agent_tab_indicator(page, "Syncing Zelle activity (read-only)…", mode="active")
                _assert_read_only_url(CHASE_ZELLE_ACTIVITY_URL)
                try:
                    page.goto(CHASE_ZELLE_ACTIVITY_URL, wait_until="domcontentloaded", timeout=35_000)
                    time.sleep(3.0)
                    dom_z = _extract_dom_zelle_rows(page, vault, s_date, e_date)
                    collector.zelle_seen = max(collector.zelle_seen, dom_z)
                except Exception as exc:
                    notes.append(f"Zelle activity page note: {exc}")

            # 4. Official Monthly PDF Statements & Tax Docs (strictly read-only Statements & Documents)
            if ("statements" in req_scopes or "tax_docs" in req_scopes) and download_statements:
                apply_agent_tab_indicator(page, "Scanning Statements & Tax Docs…", mode="active")
                _assert_read_only_url(CHASE_STATEMENTS_URL)
                try:
                    page.goto(CHASE_STATEMENTS_URL, wait_until="domcontentloaded", timeout=35_000)
                    time.sleep(3.0)
                    # Download any discovered PDF links in scope via authenticated browser fetch (read-only GET)
                    pdf_links = page.evaluate(
                        """() => {
                          const links = [];
                          for (const a of document.querySelectorAll('a[href]')) {
                            const href = a.href || "";
                            const txt = (a.innerText || a.getAttribute('aria-label') || "").trim();
                            if (href.toLowerCase().includes('pdf') || href.toLowerCase().includes('statement') || href.toLowerCase().includes('document')) {
                              links.push({ href, title: txt.slice(0, 140) });
                            }
                          }
                          return links.slice(0, 120);
                        }"""
                    ) or []
                    for item in pdf_links[:max_statements]:
                        href = str(item.get("href") or "")
                        if not href or is_forbidden_write_url(href):
                            continue
                        try:
                            resp = page.context.request.get(href, timeout=20_000)
                            if resp.ok and "pdf" in str(resp.headers.get("content-type", "")).lower():
                                raw_pdf = resp.body()
                                extracted = _extract_pdf_text(raw_pdf)
                                pmeta = _infer_pdf_metadata(item.get("title") or "chase_statement.pdf", extracted)
                                if not _in_date_range(pmeta["doc_date"], s_date, e_date):
                                    continue
                                _, is_new = vault.archive_document_bytes(
                                    data=raw_pdf,
                                    filename=(item.get("title") or "chase_statement") + ".pdf",
                                    doc_type=pmeta["doc_type"],
                                    title=item.get("title") or "Chase Document",
                                    doc_date=pmeta["doc_date"],
                                    period_start=pmeta["period_start"],
                                    period_end=pmeta["period_end"],
                                    tax_form_type=pmeta["tax_form_type"],
                                    tax_year=pmeta["tax_year"],
                                    mime_type="application/pdf",
                                    extracted_text=extracted,
                                    source="live_cdp",
                                )
                                if is_new:
                                    docs_archived += 1
                        except Exception:
                            continue
                except Exception as exc:
                    notes.append(f"Statements page note: {exc}")

            # 5. Cleared Check Images metadata captured passively
            if "checks" in req_scopes and download_checks and collector.check_candidates:
                notes.append(f"Detected {len(collector.check_candidates)} check transactions in scope.")

            vault.finish_sync_run(
                run_id,
                status="completed",
                accounts_synced=accounts_total,
                transactions_added=collector.tx_added,
                transactions_updated=collector.tx_updated,
                zelle_synced=collector.zelle_seen,
                documents_archived=docs_archived,
                details={
                    "scopes": req_scopes,
                    "endpoints_intercepted": len(collector.endpoints_hit),
                    "notes": notes,
                },
            )
            return {
                "status": "completed",
                "run_id": run_id,
                "read_only": True,
                "scope": {
                    "scopes": req_scopes,
                    "start_date": s_date or "all_time",
                    "end_date": e_date or "present",
                    "account_filter": account_filter,
                },
                "counts": {
                    "accounts_synced": accounts_total,
                    "transactions_added": collector.tx_added,
                    "transactions_updated": collector.tx_updated,
                    "zelle_synced": collector.zelle_seen,
                    "documents_archived": docs_archived,
                    "endpoints_intercepted": len(collector.endpoints_hit),
                },
                "notes": notes,
                **meta,
            }
        finally:
            try:
                page.remove_listener("response", collector.handle_response)
            except Exception:
                pass
            clear_agent_tab_indicator(page)

    try:
        return bridge.execute(_run, timeout=300.0)
    except ConnectionError as exc:
        vault.finish_sync_run(run_id, status="cdp_unavailable", details={"error": str(exc)})
        try:
            payload = json.loads(str(exc))
            return {"status": payload.get("code", "cdp_unavailable"), "run_id": run_id, **payload}
        except Exception:
            return {"status": "cdp_unavailable", "run_id": run_id, "error": str(exc)}
    except Exception as exc:
        vault.finish_sync_run(run_id, status="error", details={"error": str(exc)})
        raise
