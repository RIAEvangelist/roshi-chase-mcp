"""100% Read-Only, Non-Freezing Live Chrome & Multi-Account Sync Engine for Chase Online (`secure.chase.com`).

Key architecture upgrades:
  - **Multi-Account Support**: Supports multiple Chase login profiles (`ChaseProfileStore`, e.g.,
    Personal + Business across Chrome profiles) AND iterates every sub-account (Checking, Savings,
    Credit Cards, Loans, Mortgages, Investments) inside each signed-in Chase login.
  - **Zero-Freeze Behavior**:
      * Reuses an already-open `secure.chase.com` tab without force-reloading it.
      * Uses gentle SPA hash navigation / click traversal with pacing & cancel checks instead of
        hammering full-page reloads while a debugger is attached.
      * Filters CDP passive network responses strictly to Chase data API paths (`/svc/rr/accounts/`,
        `/svc/rr/payments/`, `/svc/rr/documents/`, `/svc/wr/`) so analytics/telemetry never choke Chrome.
  - **Shadow-DOM Piercing**: Chase's Manhattan Design System (`<mds-card>`, `<mds-table>`, etc.)
    renders account cards, masks, balances, transactions, Zelle rows, and statement links inside
    Shadow Roots. All DOM extractors traverse open Shadow Roots deeply.
  - **Honest Status & Live Progress**: Never reports `completed` when 0 accounts and 0 transactions
    were captured; detects logged-out Chase marketing/login/2FA screens accurately and streams
    step-by-step progress events + live counters via `SyncJobManager`.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import re
import threading
import time
import uuid
from typing import Any, Callable

from .config import (
    CHASE_HOME_URL,
    CHASE_STATEMENTS_URL,
    CHASE_ZELLE_ACTIVITY_URL,
    is_forbidden_write_action,
    is_forbidden_write_url,
)
from .importers import _extract_pdf_text, _infer_pdf_metadata
from .live_browser import (
    apply_agent_tab_indicator,
    clear_agent_tab_indicator,
    get_chase_cdp_bridge,
    load_preferred_browser,
)
from .policy import PolicyViolationError
from .profiles import ChaseProfileStore, slugify_profile_id
from .vault import ChaseVault, normalize_iso_date, parse_amount

VALID_SYNC_SCOPES: tuple[str, ...] = (
    "accounts",
    "transactions",
    "zelle",
    "statements",
    "checks",
    "tax_docs",
)

# Strictly allow-list Chase data API path fragments for passive CDP JSON interception
_CHASE_DATA_API_HINTS: tuple[str, ...] = (
    "/svc/rr/accounts/",
    "/svc/rr/payments/",
    "/svc/rr/documents/",
    "/svc/rr/profile/",
    "/svc/wr/oao/",
    "/svc/rr/cards/",
    "quickpay",
    "zelle",
    "transactions",
    "activity",
    "statements",
)


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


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
    """Detect Chase login, 2FA/MFA challenge, session-expired, or logged-out marketing homepage."""
    low_url = (url or "").strip().lower()
    low_txt = (body_text or "").lower()[:3500]
    if not low_url or "chase.com" not in low_url:
        return True
    # Logged-out Chase marketing site (www.chase.com without /web/auth/dashboard)
    if "www.chase.com" in low_url and "/web/auth/dashboard" not in low_url:
        return True
    if any(tok in low_url for tok in ("/logon", "/login", "signin", "mfa", "challenge", "verification", "logoff", "timeout")):
        return True
    if any(
        phrase in low_txt
        for phrase in (
            "for your security, we need to verify",
            "enter the code we sent",
            "we've logged you out",
            "your session has timed out",
            "sign in to chase",
        )
    ):
        return True
    if ("sign in" in low_txt or "username" in low_txt) and "password" in low_txt and "bank accounts" not in low_txt and "credit cards" not in low_txt:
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


# ---------------------------------------------------------------------------
# Shadow-DOM-Piercing Read-Only JavaScript Extractors for Chase MDS Components
# ---------------------------------------------------------------------------

_DEEP_READ_BODY_JS = """
() => {
  const parts = [];
  let chars = 0;
  function walk(root) {
    if (!root || chars >= 6000) return;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode()) && chars < 6000) {
      if (node.nodeType === Node.TEXT_NODE) {
        const t = (node.nodeValue || "").trim();
        if (t && t.length < 300) {
          parts.push(t);
          chars += t.length + 1;
        }
      } else if (node.shadowRoot) {
        walk(node.shadowRoot);
      }
    }
  }
  walk(document.body || document.documentElement);
  return {
    url: window.location.href || "",
    title: document.title || "",
    text: parts.join("\\n").slice(0, 6000)
  };
}
"""

_DEEP_ACCOUNTS_JS = """
() => {
  const results = [];
  const seen = new Set();

  function deepText(el) {
    const out = [];
    function walk(node) {
      if (!node) return;
      if (node.nodeType === Node.TEXT_NODE) {
        const t = (node.nodeValue || "").trim();
        if (t) out.push(t);
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      const tag = (node.tagName || "").toLowerCase();
      if (tag === "script" || tag === "style" || tag === "svg") return;
      if (node.shadowRoot) {
        for (const c of node.shadowRoot.childNodes) walk(c);
      }
      for (const c of node.childNodes) walk(c);
    }
    walk(el);
    return out.join("\\n");
  }

  function scanRoot(root, depth) {
    if (!root || depth > 8) return;
    const els = root.querySelectorAll(
      '[data-testid*="account"], [data-testid*="tile"], [id*="accountTile"], [class*="account-tile"], ' +
      'mds-card, mds-tile, [role="region"], section, article, li'
    );
    for (const el of els) {
      const txt = deepText(el).trim();
      if (txt && txt.length >= 12 && txt.length <= 750) {
        const maskMatch =
          txt.match(/(?:\\.{3,4}|\\u2026|\\*\\*\\*|\\(\\s*\\.{2,4}|ending\\s+in\\s+|account\\s+ending\\s+in\\s+)(\\d{4})/i) ||
          txt.match(/\\(\\s*(\\d{4})\\s*\\)/);
        const balMatch = txt.match(/(-?\\$[\\d,]+\\.\\d{2})/);
        if (maskMatch && balMatch) {
          const mask = maskMatch[1];
          const lines = txt.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);
          const nameLine = lines.find(l => !/^[-+$\\d,.]+$/.test(l) && l.length > 2) || ("Chase " + mask);
          const key = mask + "|" + nameLine.toLowerCase();
          if (!seen.has(key)) {
            seen.add(key);
            // Capture clickable href or id for gentle sub-account navigation
            let href = "";
            const link = el.querySelector && el.querySelector('a[href]');
            if (link && link.href) href = link.href;
            results.push({
              name: nameLine.slice(0, 90),
              mask,
              balance: balMatch[1],
              href,
              test_id: el.getAttribute ? (el.getAttribute("data-testid") || el.id || "") : "",
              snippet: txt.slice(0, 320)
            });
          }
        }
      }
      if (el.shadowRoot) scanRoot(el.shadowRoot, depth + 1);
    }
    // Also descend into any custom elements with shadowRoot
    for (const host of root.querySelectorAll("*")) {
      if (host.shadowRoot) scanRoot(host.shadowRoot, depth + 1);
    }
  }
  scanRoot(document, 0);
  return results;
}
"""

_DEEP_TRANSACTIONS_JS = """
() => {
  const rows = [];
  const seen = new Set();

  function deepText(el) {
    const out = [];
    function walk(node) {
      if (!node) return;
      if (node.nodeType === Node.TEXT_NODE) {
        const t = (node.nodeValue || "").trim();
        if (t) out.push(t);
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      const tag = (node.tagName || "").toLowerCase();
      if (tag === "script" || tag === "style" || tag === "svg") return;
      if (node.shadowRoot) for (const c of node.shadowRoot.childNodes) walk(c);
      for (const c of node.childNodes) walk(c);
    }
    walk(el);
    return out.join(" | ");
  }

  function scan(root, depth) {
    if (!root || depth > 8 || rows.length >= 600) return;
    const candidates = root.querySelectorAll('tr, [role="row"], mds-table-row, [data-testid*="transaction"], [class*="transaction-row"]');
    for (const el of candidates) {
      const txt = deepText(el).trim();
      if (!txt || txt.length < 10 || txt.length > 500) continue;
      const dateMatch = txt.match(/(\\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{1,2},\\s+20\\d{2}|\\b\\d{1,2}\\/\\d{1,2}\\/20\\d{2}\\b)/i);
      const amtMatches = txt.match(/([+-]?\\$[\\d,]+\\.\\d{2})/g);
      if (!dateMatch || !amtMatches || !amtMatches.length) continue;
      const key = dateMatch[1] + "|" + amtMatches[0] + "|" + txt.slice(0, 80);
      if (seen.has(key)) continue;
      seen.add(key);
      rows.push({
        date: dateMatch[1],
        amount: amtMatches[0],
        balance: amtMatches.length >= 2 ? amtMatches[amtMatches.length - 1] : "",
        text: txt
      });
    }
    for (const host of root.querySelectorAll("*")) {
      if (host.shadowRoot) scan(host.shadowRoot, depth + 1);
    }
  }
  scan(document, 0);
  return rows;
}
"""

_DEEP_ZELLE_JS = """
() => {
  const rows = [];
  const seen = new Set();

  function deepText(el) {
    const out = [];
    function walk(node) {
      if (!node) return;
      if (node.nodeType === Node.TEXT_NODE) {
        const t = (node.nodeValue || "").trim();
        if (t) out.push(t);
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      const tag = (node.tagName || "").toLowerCase();
      if (tag === "script" || tag === "style" || tag === "svg") return;
      if (node.shadowRoot) for (const c of node.shadowRoot.childNodes) walk(c);
      for (const c of node.childNodes) walk(c);
    }
    walk(el);
    return out.join("\\n");
  }

  function scan(root, depth) {
    if (!root || depth > 8 || rows.length >= 500) return;
    const nodes = root.querySelectorAll('tr, [role="row"], mds-list-item, [data-testid*="activity"], [class*="activity-row"], li');
    for (const n of nodes) {
      const text = deepText(n).trim();
      if (!text || text.length < 10 || text.length > 450) continue;
      const amt = text.match(/([+-]?\\$[\\d,]+\\.\\d{2})/);
      const dt = text.match(/(\\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{1,2},\\s+20\\d{2}|\\b\\d{1,2}\\/\\d{1,2}\\/20\\d{2}\\b)/i);
      if (!amt || !dt) continue;
      const key = dt[1] + "|" + amt[1] + "|" + text.slice(0, 60);
      if (seen.has(key)) continue;
      seen.add(key);
      rows.push({ date: dt[1], amount: amt[1], text });
    }
    for (const host of root.querySelectorAll("*")) {
      if (host.shadowRoot) scan(host.shadowRoot, depth + 1);
    }
  }
  scan(document, 0);
  return rows;
}
"""

_DEEP_PDF_LINKS_JS = """
() => {
  const links = [];
  const seen = new Set();
  function scan(root, depth) {
    if (!root || depth > 8 || links.length >= 150) return;
    for (const a of root.querySelectorAll('a[href], mds-link[href]')) {
      const href = a.href || a.getAttribute('href') || "";
      const txt = (a.innerText || a.textContent || a.getAttribute('aria-label') || "").trim();
      const low = (href + " " + txt).toLowerCase();
      if (!href || seen.has(href)) continue;
      if (low.includes('pdf') || low.includes('statement') || low.includes('document') || low.includes('1099') || low.includes('1098')) {
        seen.add(href);
        links.push({ href, title: txt.slice(0, 140) });
      }
    }
    for (const host of root.querySelectorAll("*")) {
      if (host.shadowRoot) scan(host.shadowRoot, depth + 1);
    }
  }
  scan(document, 0);
  return links;
}
"""

_CLICK_ACCOUNT_BY_MASK_JS = """
(mask) => {
  function deepText(el) {
    const out = [];
    function walk(node) {
      if (!node) return;
      if (node.nodeType === Node.TEXT_NODE) { const t = (node.nodeValue || "").trim(); if (t) out.push(t); return; }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      if (node.shadowRoot) for (const c of node.shadowRoot.childNodes) walk(c);
      for (const c of node.childNodes) walk(c);
    }
    walk(el);
    return out.join(" ");
  }
  function findAndClick(root, depth) {
    if (!root || depth > 8) return false;
    const clickables = root.querySelectorAll('a, button, [role="button"], [role="link"], mds-link, mds-button');
    for (const el of clickables) {
      const t = deepText(el);
      if (t && t.includes(mask) && t.length < 160) {
        const low = t.toLowerCase();
        if (low.includes("send") || low.includes("transfer") || low.includes("pay bill") || low.includes("wire")) continue;
        el.click();
        return true;
      }
    }
    for (const host of root.querySelectorAll("*")) {
      if (host.shadowRoot && findAndClick(host.shadowRoot, depth + 1)) return true;
    }
    return false;
  }
  return findAndClick(document, 0);
}
"""


class _ChaseNetworkCollector:
    """Passively parses JSON responses ONLY from Chase data API endpoints (never telemetry/analytics)."""

    def __init__(
        self,
        vault: ChaseVault,
        *,
        profile_label: str = "default",
        start_date: str = "",
        end_date: str = "",
        account_filter: str = "",
    ) -> None:
        self.vault = vault
        self.profile_label = profile_label or "default"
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

    def _key_prefix(self) -> str:
        return f"{self.profile_label}_" if self.profile_label and self.profile_label != "default" else ""

    def handle_response(self, response: Any) -> None:
        try:
            url = str(response.url or "")
            low_url = url.lower()
            if "chase.com" not in low_url:
                return
            if response.status != 200:
                return
            # Strictly filter to Chase data APIs so telemetry/bundles NEVER stall Chrome
            if not any(hint in low_url for hint in _CHASE_DATA_API_HINTS):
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

        if any(k in keys_l for k in ("accountid", "accounttileid")) and any(
            k in keys_l for k in ("mask", "maskedaccountnumber", "nickname", "accountname", "currentbalance")
        ):
            self._ingest_account_dict(obj, keys_l)

        if (
            "quickpay" in source_url.lower()
            or "zelle" in source_url.lower()
            or any(k in keys_l for k in ("recipientname", "counterpartyname", "quickpaytransactionid", "zelleconfirmationnumber"))
        ) and any(k in keys_l for k in ("amount", "transactionamount", "paymentamount")):
            self._ingest_zelle_dict(obj, keys_l)

        elif any(k in keys_l for k in ("postingdate", "postdate", "transactiondate", "trndate")) and any(
            k in keys_l for k in ("amount", "transactionamount", "etramount")
        ):
            self._ingest_transaction_dict(obj, keys_l)

        if any(k in keys_l for k in ("documentid", "statementid", "pdfurl", "documenttype")) and any(
            k in keys_l for k in ("statementdate", "documentdate", "taxyear", "formtype", "periodenddate")
        ):
            self.statement_candidates.append(dict(obj))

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
        if "card" in grp or "credit" in grp or "sapphire" in name.lower() or "freedom" in name.lower() or "ink" in name.lower():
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

        acct_key = f"{self._key_prefix()}chase_{acct_type}_{mask or cid[-6:] or 'default'}"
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
            profile_label=self.profile_label,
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
        self.accounts_seen[acct_key] = {
            "account_key": acct_key,
            "profile_label": self.profile_label,
            "chase_account_id": cid,
            "account_name": name,
            "mask": mask,
            "account_type": acct_type,
        }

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
        acct_key = f"{self._key_prefix()}chase_live_default"
        for k, meta in self.accounts_seen.items():
            if cid and meta.get("chase_account_id") == cid:
                acct_key = k
                break
        if acct_key.endswith("chase_live_default") and len(self.accounts_seen) == 1:
            acct_key = next(iter(self.accounts_seen))

        check_no = str(self._get(obj, keys_l, "checkNumber", "checkSerialNumber") or "").strip()
        ref_id = str(
            self._get(obj, keys_l, "transactionReferenceNumber", "referenceId", "transactionId", "sorTransactionIdentifier") or ""
        ).strip()
        bal_raw = self._get(obj, keys_l, "runningLedgerBalanceAmount", "runningBalance", "balance")
        running_bal = parse_amount(bal_raw) if bal_raw is not None else None
        status = str(self._get(obj, keys_l, "transactionStatusCode", "status") or "posted").strip().lower()
        status = "pending" if "pend" in status else "posted"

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
            self.check_candidates.append(
                {"account_key": acct_key, "check_number": check_no, "date": post_d, "amount": amount, "raw": obj}
            )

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
        acct_key = next(iter(self.accounts_seen), f"{self._key_prefix()}chase_zelle_default")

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


def _read_page_snapshot(page: Any) -> dict[str, str]:
    """Read URL, title, and Shadow-DOM-pierced text cleanly without blocking."""
    try:
        res = page.evaluate(_DEEP_READ_BODY_JS)
        if isinstance(res, dict):
            return {
                "url": str(res.get("url") or getattr(page, "url", "") or ""),
                "title": str(res.get("title") or ""),
                "text": str(res.get("text") or "")[:6000],
            }
    except Exception:
        pass
    try:
        u = str(page.url or "")
    except Exception:
        u = ""
    return {"url": u, "title": "", "text": ""}


def _wait_for_chase_ready(page: Any, *, timeout_seconds: float = 12.0, cancel_event: threading.Event | None = None) -> dict[str, str]:
    """Poll gently until Chase's SPA renders either a login screen or real account content."""
    deadline = time.monotonic() + max(2.0, timeout_seconds)
    last_snap = {"url": "", "title": "", "text": ""}
    while time.monotonic() < deadline:
        if cancel_event and cancel_event.is_set():
            return last_snap
        last_snap = _read_page_snapshot(page)
        txt = last_snap.get("text", "")
        url = last_snap.get("url", "")
        if _is_chase_login_page(url, txt):
            return last_snap
        if "$" in txt and len(txt) > 120:
            return last_snap
        time.sleep(0.75)
    return last_snap


def _extract_dom_accounts(
    page: Any,
    vault: ChaseVault,
    *,
    profile_label: str = "default",
    account_filter: str = "",
) -> list[dict[str, Any]]:
    """Shadow-DOM-piercing extractor for Chase account cards & balances."""
    try:
        items = page.evaluate(_DEEP_ACCOUNTS_JS) or []
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    filt = (account_filter or "").strip().lower()
    pref = f"{profile_label}_" if profile_label and profile_label != "default" else ""
    for it in items:
        name = str(it.get("name") or "").strip()
        mask = str(it.get("mask") or "").strip()
        low = f"{name} {it.get('snippet', '')}".lower()
        if any(k in low for k in ("card", "sapphire", "freedom", "slate", "ink", "amazon", "united", "southwest", "marriott", "credit")):
            acct_type = "credit_card"
        elif "saving" in low:
            acct_type = "savings"
        elif "mortgage" in low:
            acct_type = "mortgage"
        elif "auto" in low or "loan" in low:
            acct_type = "loan"
        elif "invest" in low or "j.p. morgan" in low:
            acct_type = "investment"
        else:
            acct_type = "checking"
        acct_key = f"{pref}chase_{acct_type}_{mask}"
        if filt and filt not in f"{acct_key} {name} {mask}".lower():
            continue
        bal = parse_amount(it.get("balance"))
        vault.upsert_account(
            account_key=acct_key,
            profile_label=profile_label or "default",
            account_name=name,
            account_type=acct_type,
            mask=mask,
            current_balance=bal,
            source="live_dom",
            raw=it,
        )
        out.append(
            {
                "account_key": acct_key,
                "profile_label": profile_label or "default",
                "account_name": name,
                "account_type": acct_type,
                "mask": mask,
                "current_balance": bal,
                "href": str(it.get("href") or ""),
            }
        )
    return out


def _extract_dom_transactions(
    page: Any,
    vault: ChaseVault,
    *,
    account_key: str,
    start_date: str,
    end_date: str,
    source: str = "live_dom",
) -> tuple[int, int]:
    """Shadow-DOM-piercing extractor for Chase transaction tables (posted & pending)."""
    try:
        items = page.evaluate(_DEEP_TRANSACTIONS_JS) or []
    except Exception:
        return 0, 0
    added = 0
    updated = 0
    for it in items:
        iso_d = normalize_iso_date(it.get("date"))
        if not iso_d or not _in_date_range(iso_d, start_date, end_date):
            continue
        amt = parse_amount(it.get("amount"))
        bal_str = str(it.get("balance") or "").strip()
        bal = parse_amount(bal_str) if bal_str and bal_str != str(it.get("amount") or "").strip() else None
        raw_txt = str(it.get("text") or "").strip()
        # Strip the date and trailing dollar amounts to get clean description
        desc = raw_txt
        if it.get("date"):
            desc = desc.replace(str(it["date"]), "", 1)
        if it.get("amount"):
            desc = desc.replace(str(it["amount"]), "", 1)
        if bal_str:
            desc = desc.replace(bal_str, "", 1)
        desc = re.sub(r"\s*\|\s*", " ", desc).strip(" |-") or raw_txt[:120]
        status = "pending" if "pending" in raw_txt.lower() else "posted"

        _, is_new = vault.upsert_transaction(
            account_key=account_key,
            posting_date=iso_d,
            amount=amt,
            description=desc[:240],
            status=status,
            running_balance=bal,
            source=source,
            raw=it,
        )
        if is_new:
            added += 1
        else:
            updated += 1
    return added, updated


def _extract_dom_zelle_rows(
    page: Any,
    vault: ChaseVault,
    *,
    account_key: str,
    start_date: str,
    end_date: str,
    source: str = "live_dom",
) -> int:
    """Shadow-DOM-piercing extractor for Chase Zelle Activity rows."""
    try:
        items = page.evaluate(_DEEP_ZELLE_JS) or []
    except Exception:
        return 0
    count = 0
    for it in items:
        iso_d = normalize_iso_date(it.get("date"))
        if not iso_d or not _in_date_range(iso_d, start_date, end_date):
            continue
        txt = str(it.get("text") or "")
        low = txt.lower()
        direction = (
            "received"
            if ("received" in low or "from " in low or str(it.get("amount", "")).startswith("+"))
            else ("requested" if "request" in low else "sent")
        )
        lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
        cp = lines[0] if lines else "Zelle Counterparty"
        conf_m = re.search(r"(?:conf(?:irmation)?\s*#?:?\s*|ref\s*#?:?\s*)([A-Za-z0-9]{6,20})", txt, re.IGNORECASE)
        vault.upsert_zelle_activity(
            account_key=account_key,
            activity_date=iso_d,
            amount=abs(parse_amount(it.get("amount"))),
            direction=direction,
            status="pending" if "pending" in low else ("cancelled" if "cancel" in low else "completed"),
            counterparty_name=cp[:80],
            memo=txt[:240],
            confirmation_number=conf_m.group(1) if conf_m else "",
            source=source,
            raw=it,
        )
        count += 1
    return count


def _navigate_spa_gentle(page: Any, target_url: str) -> None:
    """Navigate gently via SPA hash change when already on `secure.chase.com`, avoiding full reloads that freeze Chase."""
    _assert_read_only_url(target_url)
    cur = ""
    try:
        cur = str(page.url or "")
    except Exception:
        pass
    if "secure.chase.com" in cur.lower() and "#" in target_url and "secure.chase.com" in target_url.lower():
        target_hash = "#" + target_url.split("#", 1)[1]
        try:
            page.evaluate("(h) => { window.location.hash = h; }", target_hash)
            return
        except Exception:
            pass
    page.goto(target_url, wait_until="domcontentloaded", timeout=40_000)


def _fetch_read_only_pdf_bytes(page: Any, href: str) -> bytes | None:
    if is_forbidden_write_url(href):
        return None
    if callable(getattr(type(page), "scripting_action", None)):
        try:
            res = page.scripting_action("fetch_blob_b64", {"url": href, "max_bytes": 25 * 1024 * 1024})
            if isinstance(res, dict) and res.get("b64") and "pdf" in str(res.get("ct") or "").lower():
                return base64.b64decode(str(res["b64"]))
        except Exception:
            return None
        return None
    try:
        resp = page.context.request.get(href, timeout=20_000)
        if resp.ok and "pdf" in str(resp.headers.get("content-type", "")).lower():
            return bytes(resp.body())
    except Exception:
        return None
    return None


def _run_read_only_page_sync(
    page: Any,
    vault: ChaseVault,
    *,
    profile_id: str,
    req_scopes: list[str],
    s_date: str,
    e_date: str,
    account_filter: str,
    download_statements: bool,
    max_statements: int,
    transport: str,
    collector: _ChaseNetworkCollector | None = None,
    emit: Callable[[str, str, dict[str, Any] | None], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Unified, non-freezing read-only sync routine shared by TWiN's Bridge AND direct Chrome CDP."""

    def _log(stage: str, msg: str, counts: dict[str, Any] | None = None) -> None:
        if emit:
            emit(stage, msg, counts)

    def _cancelled() -> bool:
        return bool(cancel_event and cancel_event.is_set())

    tx_added = 0
    tx_updated = 0
    zelle_seen = 0
    docs_archived = 0
    notes: list[str] = []

    # 1. Reuse already-open Chase dashboard without force-reloading!
    cur_snap = _read_page_snapshot(page)
    cur_url = cur_snap["url"]
    if "secure.chase.com/web/auth/dashboard" not in cur_url.lower():
        _log("connecting", f"Opening Chase Online dashboard ({profile_id})…", None)
        _navigate_spa_gentle(page, CHASE_HOME_URL)
    else:
        _log("connecting", f"Reusing live signed-in Chase tab ({profile_id})…", None)

    snap = _wait_for_chase_ready(page, timeout_seconds=12.0, cancel_event=cancel_event)
    if _cancelled():
        return {"status": "cancelled", "notes": ["Sync cancelled by user."], "counts": {}}

    if _is_chase_login_page(snap["url"], snap["text"]):
        apply_agent_tab_indicator(page, "Waiting for native Chase sign-in…", mode="watching")
        _log("needs_login", "Chase requires native sign-in / 2FA inside Chrome before syncing.", None)
        return {
            "status": "needs_login",
            "current_url": snap["url"],
            "page_title": snap["title"],
            "message": (
                f"Chase Online ({profile_id}) is not signed in yet (currently on {snap['url'] or 'Chase login'}). "
                "Sign in natively inside Google Chrome, complete any 2FA verification, and click Retry Sync."
            ),
            "counts": {
                "accounts_synced": 0,
                "transactions_added": 0,
                "transactions_updated": 0,
                "zelle_synced": 0,
                "documents_archived": 0,
            },
            "notes": notes,
        }

    # 2. Discover ALL Chase sub-accounts (Shadow DOM + passive JSON)
    _log("scanning_accounts", f"Scanning Chase accounts under profile '{profile_id}'…", None)
    apply_agent_tab_indicator(page, f"Scanning Chase accounts ({profile_id})…", mode="active")
    dom_accts = _extract_dom_accounts(page, vault, profile_label=profile_id, account_filter=account_filter)
    # Merge any accounts discovered by passive network collector
    all_accts: dict[str, dict[str, Any]] = {a["account_key"]: a for a in dom_accts}
    if collector:
        for k, meta in collector.accounts_seen.items():
            all_accts.setdefault(k, meta)

    accounts_total = len(all_accts)
    _log(
        "scanning_accounts",
        f"Discovered {accounts_total} Chase account(s) under '{profile_id}'.",
        {"accounts_synced": accounts_total, "transactions_added": 0, "zelle_synced": 0, "documents_archived": 0},
    )

    # 3. Iterate EACH sub-account gently to pull transactions (posted + pending)
    if "transactions" in req_scopes and not _cancelled():
        if all_accts:
            for idx, (acct_key, acct_meta) in enumerate(all_accts.items(), start=1):
                if _cancelled():
                    break
                mask = str(acct_meta.get("mask") or "")
                aname = str(acct_meta.get("account_name") or acct_key)
                _log(
                    "syncing_account",
                    f"[{idx}/{accounts_total}] Reading activity for {aname} (••••{mask})…",
                    {"accounts_synced": accounts_total, "transactions_added": tx_added + (collector.tx_added if collector else 0), "zelle_synced": zelle_seen, "documents_archived": docs_archived},
                )
                apply_agent_tab_indicator(page, f"Reading {aname} ({idx}/{accounts_total})…", mode="active")
                navigated = False
                href = str(acct_meta.get("href") or "")
                if href and "chase.com" in href.lower() and not is_forbidden_write_url(href):
                    try:
                        _navigate_spa_gentle(page, href)
                        navigated = True
                    except Exception:
                        navigated = False
                elif mask:
                    try:
                        navigated = bool(page.evaluate(_CLICK_ACCOUNT_BY_MASK_JS, mask))
                    except Exception:
                        navigated = False

                if navigated:
                    time.sleep(2.2)
                    a_add, a_upd = _extract_dom_transactions(
                        page,
                        vault,
                        account_key=acct_key,
                        start_date=s_date,
                        end_date=e_date,
                        source=transport,
                    )
                    tx_added += a_add
                    tx_updated += a_upd
                    # Return gently to overview before next account
                    if idx < accounts_total:
                        try:
                            _navigate_spa_gentle(page, CHASE_HOME_URL)
                            time.sleep(1.5)
                        except Exception:
                            pass
        else:
            # Even if tile parser didn't match a card (e.g. user is ALREADY on an account activity page!), harvest visible transactions!
            fallback_key = f"{profile_id}_chase_live_default" if profile_id != "default" else "chase_live_default"
            a_add, a_upd = _extract_dom_transactions(
                page,
                vault,
                account_key=fallback_key,
                start_date=s_date,
                end_date=e_date,
                source=transport,
            )
            tx_added += a_add
            tx_updated += a_upd

    # 4. Zelle Activity (strictly read-only SPA hash transition)
    if "zelle" in req_scopes and not _cancelled():
        _log("syncing_zelle", "Reading Chase Zelle activity (read-only)…", None)
        apply_agent_tab_indicator(page, "Syncing Zelle activity (read-only)…", mode="active")
        try:
            _navigate_spa_gentle(page, CHASE_ZELLE_ACTIVITY_URL)
            time.sleep(2.2)
            z_key = next(iter(all_accts), f"{profile_id}_chase_zelle_default" if profile_id != "default" else "chase_zelle_default")
            dom_z = _extract_dom_zelle_rows(
                page,
                vault,
                account_key=z_key,
                start_date=s_date,
                end_date=e_date,
                source=transport,
            )
            zelle_seen = max(dom_z, collector.zelle_seen if collector else 0)
        except Exception as exc:
            notes.append(f"Zelle activity note: {exc}")

    # 5. Official PDF Statements & Tax Docs (read-only SPA hash transition)
    if ("statements" in req_scopes or "tax_docs" in req_scopes) and download_statements and not _cancelled():
        _log("syncing_statements", "Scanning official PDF statements & tax documents…", None)
        apply_agent_tab_indicator(page, "Scanning Statements & Tax Docs…", mode="active")
        try:
            _navigate_spa_gentle(page, CHASE_STATEMENTS_URL)
            time.sleep(2.2)
            pdf_links = page.evaluate(_DEEP_PDF_LINKS_JS) or []
            for item in pdf_links[:max_statements]:
                if _cancelled():
                    break
                href = str(item.get("href") or "")
                if not href or is_forbidden_write_url(href):
                    continue
                raw_pdf = _fetch_read_only_pdf_bytes(page, href)
                if not raw_pdf:
                    continue
                extracted = _extract_pdf_text(raw_pdf)
                pmeta = _infer_pdf_metadata(item.get("title") or "chase_statement.pdf", extracted)
                if not _in_date_range(pmeta["doc_date"], s_date, e_date):
                    continue
                doc_acct = next(iter(all_accts), "")
                _, is_new = vault.archive_document_bytes(
                    data=raw_pdf,
                    filename=(item.get("title") or "chase_statement") + ".pdf",
                    doc_type=pmeta["doc_type"],
                    title=item.get("title") or "Chase Document",
                    account_key=doc_acct,
                    doc_date=pmeta["doc_date"],
                    period_start=pmeta["period_start"],
                    period_end=pmeta["period_end"],
                    tax_form_type=pmeta["tax_form_type"],
                    tax_year=pmeta["tax_year"],
                    mime_type="application/pdf",
                    extracted_text=extracted,
                    source=transport,
                )
                if is_new:
                    docs_archived += 1
        except Exception as exc:
            notes.append(f"Statements scan note: {exc}")

    total_tx_added = tx_added + (collector.tx_added if collector else 0)
    total_tx_updated = tx_updated + (collector.tx_updated if collector else 0)
    total_zelle = max(zelle_seen, collector.zelle_seen if collector else 0)
    counts = {
        "accounts_synced": accounts_total,
        "transactions_added": total_tx_added,
        "transactions_updated": total_tx_updated,
        "zelle_synced": total_zelle,
        "documents_archived": docs_archived,
        "endpoints_intercepted": len(collector.endpoints_hit) if collector else 0,
    }

    if _cancelled():
        return {"status": "cancelled", "counts": counts, "notes": notes, "current_url": snap["url"]}

    if accounts_total == 0 and total_tx_added == 0 and total_tx_updated == 0 and total_zelle == 0 and docs_archived == 0:
        final_snap = _read_page_snapshot(page)
        notes.append(
            "No Chase accounts or transactions were detected on the active tab. Make sure Chase Online is fully signed in on the dashboard, "
            "or download Chase CSV/QFX/PDF files and drop them into the Import tab for instant 100% offline ingestion."
        )
        return {
            "status": "no_data_captured",
            "current_url": final_snap["url"],
            "page_title": final_snap["title"],
            "counts": counts,
            "notes": notes,
            "message": (
                f"Connected to Chrome ({transport}) but found 0 Chase accounts/transactions on {final_snap['url'] or 'current tab'}. "
                "Verify Chase is signed in on the Accounts Dashboard (not logged out or blocked by 2FA), or drag-and-drop a Chase CSV/QFX/PDF export."
            ),
        }

    return {
        "status": "completed",
        "counts": counts,
        "notes": notes,
        "current_url": snap["url"],
        "message": (
            f"Synced {accounts_total} account(s), {total_tx_added} new transaction(s) ({total_tx_updated} updated), "
            f"{total_zelle} Zelle record(s), and {docs_archived} document(s) for profile '{profile_id}'."
        ),
    }


def _resolve_profile_target(
    vault: ChaseVault,
    *,
    profile_id: str = "",
    browser_id: str = "",
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> dict[str, Any]:
    store = ChaseProfileStore(vault.config_dir)
    prof: dict[str, Any]
    try:
        prof = store.get_profile(profile_id)
    except KeyError:
        prof = {
            "profile_id": slugify_profile_id(profile_id or "default"),
            "label": profile_id or "Primary Chase Account",
            "browser": browser_id or load_preferred_browser(vault.config_dir),
            "profile_directory": profile_directory or "",
            "account_hint": account_hint or "",
        }
    return {
        "profile_id": str(prof.get("profile_id") or "default"),
        "label": str(prof.get("label") or prof.get("profile_id") or "Primary Chase Account"),
        "browser_id": (browser_id or str(prof.get("browser") or "") or load_preferred_browser(vault.config_dir)).strip().lower(),
        "profile_directory": (profile_directory if profile_directory is not None else str(prof.get("profile_directory") or "")).strip() or None,
        "account_hint": (account_hint if account_hint is not None else str(prof.get("account_hint") or "")).strip() or None,
    }


def connect_chase_browser(
    *,
    profile_id: str = "",
    browser_id: str = "",
    profile_directory: str | None = None,
    account_hint: str | None = None,
    vault: ChaseVault | None = None,
) -> dict[str, Any]:
    """Attach read-only to the resolved Chrome profile and inspect Chase Online session state."""
    v = vault or ChaseVault()
    target = _resolve_profile_target(
        v,
        profile_id=profile_id,
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    )
    bid = target["browser_id"]
    pdir = target["profile_directory"]
    ahint = target["account_hint"]
    pid = target["profile_id"]

    # Primary path: TWiN's Bridge MV3 extension
    try:
        from .twin_bridge_client import (
            TwinBridgeClient,
            TwinBridgeInstalledButUnavailableError,
            ensure_twin_bridge_session,
        )

        tb_sess = ensure_twin_bridge_session(
            CHASE_HOME_URL,
            browser_id=bid,
            profile_directory=pdir,
            account_hint=ahint,
            mcp_id="roshi-chase-mcp",
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if tb_sess is not None:
            tb_client = TwinBridgeClient(
                mcp_id="roshi-chase-mcp",
                session_id=str(tb_sess.get("session_id") or ""),
                browser_id=str(tb_sess.get("browser") or tb_sess.get("browser_id") or bid),
                profile_directory=str(tb_sess.get("profile_directory") or pdir or ""),
                account_hint=ahint or "",
            )
            _assert_read_only_url(CHASE_HOME_URL)
            _tb_ctx, tb_page, _opened = tb_client.open_context_and_page(
                CHASE_HOME_URL,
                match_prefixes=["https://secure.chase.com", "https://www.chase.com/web/auth"],
                activate=True,
                service_name="Roshi Chase",
                status_text=f"Checking Chase ({pid})…",
            )
            try:
                snap = _wait_for_chase_ready(tb_page, timeout_seconds=8.0)
                tb_meta = {
                    "transport": "twin_bridge",
                    "profile_id": pid,
                    "profile_label": target["label"],
                    "profile_directory": str(tb_sess.get("profile_directory") or pdir or ""),
                }
                if _is_chase_login_page(snap["url"], snap["text"]):
                    apply_agent_tab_indicator(tb_page, "Waiting for native Chase sign-in…", mode="watching")
                    return {
                        "status": "needs_login",
                        "browser_id": str(tb_sess.get("browser_id") or bid),
                        "read_only": True,
                        "current_url": snap["url"],
                        "page_title": snap["title"],
                        "message": (
                            f"Chase Online ({target['label']}) needs native sign-in / 2FA inside Chrome. "
                            "Sign in directly in Chrome, then click Sync Chase."
                        ),
                        **tb_meta,
                    }
                dom_accounts = _extract_dom_accounts(tb_page, v, profile_label=pid)
                return {
                    "status": "connected",
                    "browser_id": str(tb_sess.get("browser_id") or bid),
                    "read_only": True,
                    "current_url": snap["url"],
                    "detected_accounts_count": len(dom_accounts),
                    "detected_accounts": dom_accounts,
                    **tb_meta,
                }
            finally:
                clear_agent_tab_indicator(tb_page)
    except (PolicyViolationError, TwinBridgeInstalledButUnavailableError):
        raise
    except Exception:
        pass

    # Fallback path: Direct persistent Chrome CDP
    bridge = get_chase_cdp_bridge()

    def _run(_b: Any) -> dict[str, Any]:
        browser, meta = _b.get_cdp_browser(
            browser_id=bid,
            target_url=CHASE_HOME_URL,
            profile_directory=pdir,
            account_hint=ahint,
        )
        page = _pick_chase_page(browser)
        apply_agent_tab_indicator(page, f"Checking Chase ({pid})…", mode="active")
        try:
            cur_url = str(page.url or "")
            if "secure.chase.com" not in cur_url.lower():
                _navigate_spa_gentle(page, CHASE_HOME_URL)
            snap = _wait_for_chase_ready(page, timeout_seconds=8.0)
            if _is_chase_login_page(snap["url"], snap["text"]):
                apply_agent_tab_indicator(page, "Waiting for native Chase sign-in…", mode="watching")
                return {
                    "status": "needs_login",
                    "browser_id": bid,
                    "profile_id": pid,
                    "profile_label": target["label"],
                    "read_only": True,
                    "current_url": snap["url"],
                    "message": (
                        f"Chase Online ({target['label']}) is open in Chrome and requires native sign-in / 2FA. "
                        "Sign in directly inside Chrome, then click Sync Chase."
                    ),
                    **meta,
                }
            dom_accounts = _extract_dom_accounts(page, v, profile_label=pid)
            return {
                "status": "connected",
                "browser_id": bid,
                "profile_id": pid,
                "profile_label": target["label"],
                "read_only": True,
                "current_url": snap["url"],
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
            return {"status": payload.get("code", "cdp_unavailable"), "profile_id": pid, **payload}
        except Exception:
            return {"status": "cdp_unavailable", "profile_id": pid, "error": str(exc)}


def _sync_single_profile(
    vault: ChaseVault,
    *,
    profile_id: str = "",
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
    emit: Callable[[str, str, dict[str, Any] | None], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    target = _resolve_profile_target(
        vault,
        profile_id=profile_id,
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    )
    pid = target["profile_id"]
    bid = target["browser_id"]
    pdir = target["profile_directory"]
    ahint = target["account_hint"]

    req_scopes = [s.strip().lower() for s in (scopes or list(VALID_SYNC_SCOPES)) if s.strip().lower() in VALID_SYNC_SCOPES]
    if not req_scopes:
        req_scopes = list(VALID_SYNC_SCOPES)
    s_date = normalize_iso_date(start_date)
    e_date = normalize_iso_date(end_date)
    scope_label = f"{pid}:{s_date or 'all_time'}_to_{e_date or 'present'}"

    run_id = vault.start_sync_run(
        connector="live_chrome_cdp",
        scope_label=scope_label,
        start_date=s_date,
        end_date=e_date,
    )

    # Primary path: TWiN's Bridge MV3 extension
    try:
        from .twin_bridge_client import (
            TwinBridgeClient,
            TwinBridgeInstalledButUnavailableError,
            ensure_twin_bridge_session,
        )

        if emit:
            emit("connecting", f"Connecting to Chrome via TWiN's Bridge ({target['label']})…", None)
        tb_sess = ensure_twin_bridge_session(
            CHASE_HOME_URL,
            browser_id=bid,
            profile_directory=pdir,
            account_hint=ahint,
            mcp_id="roshi-chase-mcp",
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if tb_sess is not None:
            tb_client = TwinBridgeClient(
                mcp_id="roshi-chase-mcp",
                session_id=str(tb_sess.get("session_id") or ""),
                browser_id=str(tb_sess.get("browser") or tb_sess.get("browser_id") or bid),
                profile_directory=str(tb_sess.get("profile_directory") or pdir or ""),
                account_hint=ahint or "",
            )
            _assert_read_only_url(CHASE_HOME_URL)
            _tb_ctx, tb_page, _opened = tb_client.open_context_and_page(
                CHASE_HOME_URL,
                match_prefixes=["https://secure.chase.com", "https://www.chase.com/web/auth"],
                activate=True,
                service_name="Roshi Chase",
                status_text=f"Syncing {target['label']}…",
            )
            try:
                outcome = _run_read_only_page_sync(
                    tb_page,
                    vault,
                    profile_id=pid,
                    req_scopes=req_scopes,
                    s_date=s_date,
                    e_date=e_date,
                    account_filter=account_filter,
                    download_statements=download_statements,
                    max_statements=max_statements,
                    transport="twin_bridge",
                    emit=emit,
                    cancel_event=cancel_event,
                )
            finally:
                clear_agent_tab_indicator(tb_page)

            counts = outcome.get("counts") or {}
            status = str(outcome.get("status") or "completed")
            vault.finish_sync_run(
                run_id,
                status=status,
                accounts_synced=int(counts.get("accounts_synced") or 0),
                transactions_added=int(counts.get("transactions_added") or 0),
                transactions_updated=int(counts.get("transactions_updated") or 0),
                zelle_synced=int(counts.get("zelle_synced") or 0),
                documents_archived=int(counts.get("documents_archived") or 0),
                details={
                    "profile_id": pid,
                    "scopes": req_scopes,
                    "transport": "twin_bridge",
                    "current_url": outcome.get("current_url", ""),
                    "notes": outcome.get("notes") or [],
                },
            )
            if status == "completed":
                ChaseProfileStore(vault.config_dir).mark_synced(pid)
            return {
                "status": status,
                "run_id": run_id,
                "profile_id": pid,
                "profile_label": target["label"],
                "read_only": True,
                "transport": "twin_bridge",
                "profile_directory": str(tb_sess.get("profile_directory") or pdir or ""),
                "scope": {
                    "scopes": req_scopes,
                    "start_date": s_date or "all_time",
                    "end_date": e_date or "present",
                    "account_filter": account_filter,
                },
                "counts": counts,
                "current_url": outcome.get("current_url", ""),
                "message": outcome.get("message", ""),
                "notes": outcome.get("notes") or [],
            }
    except PolicyViolationError:
        vault.finish_sync_run(run_id, status="blocked_read_only", details={"profile_id": pid, "transport": "twin_bridge"})
        raise
    except TwinBridgeInstalledButUnavailableError as exc:
        vault.finish_sync_run(run_id, status="failed", details={"profile_id": pid, "transport": "twin_bridge", "error": str(exc)})
        raise
    except Exception as exc:
        if emit:
            emit("connecting", f"TWiN's Bridge unavailable ({exc}); switching to direct Chrome CDP…", None)

    # Fallback path: Direct persistent Chrome CDP with filtered Chase data API listener
    bridge = get_chase_cdp_bridge()

    def _run(_b: Any) -> dict[str, Any]:
        browser, meta = _b.get_cdp_browser(
            browser_id=bid,
            target_url=CHASE_HOME_URL,
            profile_directory=pdir,
            account_hint=ahint,
        )
        page = _pick_chase_page(browser)
        collector = _ChaseNetworkCollector(
            vault,
            profile_label=pid,
            start_date=s_date,
            end_date=e_date,
            account_filter=account_filter,
        )
        page.on("response", collector.handle_response)
        apply_agent_tab_indicator(page, f"Syncing {target['label']}…", mode="active")
        try:
            outcome = _run_read_only_page_sync(
                page,
                vault,
                profile_id=pid,
                req_scopes=req_scopes,
                s_date=s_date,
                e_date=e_date,
                account_filter=account_filter,
                download_statements=download_statements,
                max_statements=max_statements,
                transport="live_cdp",
                collector=collector,
                emit=emit,
                cancel_event=cancel_event,
            )
            counts = outcome.get("counts") or {}
            status = str(outcome.get("status") or "completed")
            vault.finish_sync_run(
                run_id,
                status=status,
                accounts_synced=int(counts.get("accounts_synced") or 0),
                transactions_added=int(counts.get("transactions_added") or 0),
                transactions_updated=int(counts.get("transactions_updated") or 0),
                zelle_synced=int(counts.get("zelle_synced") or 0),
                documents_archived=int(counts.get("documents_archived") or 0),
                details={
                    "profile_id": pid,
                    "scopes": req_scopes,
                    "transport": "live_cdp",
                    "endpoints_intercepted": len(collector.endpoints_hit),
                    "current_url": outcome.get("current_url", ""),
                    "notes": outcome.get("notes") or [],
                },
            )
            if status == "completed":
                ChaseProfileStore(vault.config_dir).mark_synced(pid)
            return {
                "status": status,
                "run_id": run_id,
                "profile_id": pid,
                "profile_label": target["label"],
                "read_only": True,
                "transport": "live_cdp",
                "scope": {
                    "scopes": req_scopes,
                    "start_date": s_date or "all_time",
                    "end_date": e_date or "present",
                    "account_filter": account_filter,
                },
                "counts": counts,
                "current_url": outcome.get("current_url", ""),
                "message": outcome.get("message", ""),
                "notes": outcome.get("notes") or [],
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
        vault.finish_sync_run(run_id, status="cdp_unavailable", details={"profile_id": pid, "error": str(exc)})
        try:
            payload = json.loads(str(exc))
            return {"status": payload.get("code", "cdp_unavailable"), "run_id": run_id, "profile_id": pid, **payload}
        except Exception:
            return {"status": "cdp_unavailable", "run_id": run_id, "profile_id": pid, "error": str(exc)}
    except Exception as exc:
        vault.finish_sync_run(run_id, status="error", details={"profile_id": pid, "error": str(exc)})
        raise


def sync_chase_live(
    vault: ChaseVault,
    *,
    profile_id: str = "",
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
    emit: Callable[[str, str, dict[str, Any] | None], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Read-only Chase sync for ONE Chase login profile (`profile_id`) or ALL registered profiles (`profile_id="all"`)."""
    if (profile_id or "").strip().lower() == "all":
        store = ChaseProfileStore(vault.config_dir)
        profiles = store.list_profiles()
        results: list[dict[str, Any]] = []
        totals = {"accounts_synced": 0, "transactions_added": 0, "transactions_updated": 0, "zelle_synced": 0, "documents_archived": 0}
        for idx, prof in enumerate(profiles, start=1):
            if cancel_event and cancel_event.is_set():
                break
            if emit:
                emit("profile_switch", f"Syncing Chase login [{idx}/{len(profiles)}]: {prof['label']}…", totals)
            res = _sync_single_profile(
                vault,
                profile_id=prof["profile_id"],
                scopes=scopes,
                start_date=start_date,
                end_date=end_date,
                account_filter=account_filter,
                download_statements=download_statements,
                download_checks=download_checks,
                max_statements=max_statements,
                emit=emit,
                cancel_event=cancel_event,
            )
            results.append(res)
            c = res.get("counts") or {}
            for k in totals:
                totals[k] += int(c.get(k) or 0)
        any_ok = any(r.get("status") == "completed" for r in results)
        any_login = any(r.get("status") == "needs_login" for r in results)
        overall = "completed" if any_ok else ("needs_login" if any_login else (results[0].get("status", "no_data_captured") if results else "no_data_captured"))
        return {
            "status": overall,
            "profile_id": "all",
            "profiles_synced": len(results),
            "counts": totals,
            "results": results,
            "message": f"Multi-account sync finished across {len(results)} Chase profile(s): {totals['accounts_synced']} account(s), {totals['transactions_added']} new tx, {totals['zelle_synced']} Zelle, {totals['documents_archived']} doc(s).",
        }

    return _sync_single_profile(
        vault,
        profile_id=profile_id,
        scopes=scopes,
        start_date=start_date,
        end_date=end_date,
        account_filter=account_filter,
        download_statements=download_statements,
        download_checks=download_checks,
        max_statements=max_statements,
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
        emit=emit,
        cancel_event=cancel_event,
    )


# ---------------------------------------------------------------------------
# Background Live-Progress Sync Job Manager (powers responsive Studio UX)
# ---------------------------------------------------------------------------


class SyncJobManager:
    """Runs live Chase syncs in a background thread with real-time stage logs, live counters, and cancellation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._state: dict[str, Any] = {
            "job_id": "",
            "running": False,
            "status": "idle",
            "stage": "idle",
            "profile_id": "",
            "message": "",
            "started_at": "",
            "finished_at": "",
            "counts": {
                "accounts_synced": 0,
                "transactions_added": 0,
                "transactions_updated": 0,
                "zelle_synced": 0,
                "documents_archived": 0,
            },
            "events": [],
            "result": None,
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state))

    def cancel(self) -> dict[str, Any]:
        with self._lock:
            if not self._state["running"]:
                return self.snapshot()
            self._cancel.set()
            self._append_event_locked("cancelling", "Cancellation requested — releasing browser tab cleanly…")
        return self.snapshot()

    def _append_event_locked(self, stage: str, message: str) -> None:
        self._state["stage"] = stage
        self._state["message"] = message
        self._state["events"].append({"ts": _now_iso(), "stage": stage, "message": message})
        if len(self._state["events"]) > 60:
            self._state["events"] = self._state["events"][-60:]

    def start(self, vault: ChaseVault, **kwargs: Any) -> dict[str, Any]:
        with self._lock:
            if self._state["running"]:
                return json.loads(json.dumps(self._state))
            self._cancel.clear()
            jid = "job_" + uuid.uuid4().hex[:12]
            self._state = {
                "job_id": jid,
                "running": True,
                "status": "running",
                "stage": "starting",
                "profile_id": str(kwargs.get("profile_id") or "default"),
                "message": "Starting read-only Chase sync…",
                "started_at": _now_iso(),
                "finished_at": "",
                "counts": {
                    "accounts_synced": 0,
                    "transactions_added": 0,
                    "transactions_updated": 0,
                    "zelle_synced": 0,
                    "documents_archived": 0,
                },
                "events": [{"ts": _now_iso(), "stage": "starting", "message": "Starting read-only Chase sync…"}],
                "result": None,
            }

        def _emit(stage: str, msg: str, counts: dict[str, Any] | None = None) -> None:
            with self._lock:
                self._append_event_locked(stage, msg)
                if isinstance(counts, dict):
                    self._state["counts"].update(counts)

        def _worker() -> None:
            try:
                res = sync_chase_live(vault, emit=_emit, cancel_event=self._cancel, **kwargs)
                with self._lock:
                    self._state["running"] = False
                    self._state["status"] = str(res.get("status") or "completed")
                    self._state["finished_at"] = _now_iso()
                    self._state["result"] = res
                    if isinstance(res.get("counts"), dict):
                        self._state["counts"].update(res["counts"])
                    self._append_event_locked(
                        self._state["status"],
                        str(res.get("message") or f"Sync finished with status: {self._state['status']}"),
                    )
            except Exception as exc:
                with self._lock:
                    self._state["running"] = False
                    self._state["status"] = "error"
                    self._state["finished_at"] = _now_iso()
                    self._state["result"] = {"status": "error", "error": str(exc)}
                    self._append_event_locked("error", f"Sync error: {exc}")

        threading.Thread(target=_worker, name="roshi-chase-sync-job", daemon=True).start()
        return self.snapshot()


_SYNC_JOB_MANAGER = SyncJobManager()


def get_sync_job_manager() -> SyncJobManager:
    return _SYNC_JOB_MANAGER
