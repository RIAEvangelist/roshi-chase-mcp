"""Roshi's Chase Bank Sanctuary Studio — Local HTTP/REST API & Multi-Column Web Dashboard.

Canonical URL: `https://roshi.chase.local/` (loopback port `8802`, on-demand `auto_start=False`).
Features:
  - Resizable & independently collapsible left and right side rails (`localStorage` persisted).
  - Theater Mode (`T`) and Immersive Fullscreen Mode (`F`) with `Esc` exit.
  - Animated Zen Mokugyo & Mallet loader (`mokugyo.png` + `mokugyo-mallet.png`).
  - Instant FTS5 search, All-Time & Custom Date-Range Sync / Export, Zelle Activity Ledger,
    SHA-256 Document/Check Vault, Offline File Importer, Chrome-first Live CDP Setup,
    and Local-Only / Intranet Hosting controls.
"""

from __future__ import annotations

import json
import mimetypes
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .chase_cdp import connect_chase_browser, sync_chase_live
from .connectors import list_connectors
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .hosting import (
    authorize_request,
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    rotate_token,
)
from .importers import import_path
from .live_browser import (
    bring_browser_window_to_front,
    discover_system_browsers,
    open_remote_debugging_setup,
    save_preferred_browser,
)
from .policy import load_policy
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import ChaseVault

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="theme-color" content="#08101c" />
<title>Roshi's Chase Bank MCP — Local Financial Sanctuary</title>
<link rel="icon" type="image/png" href="/assets/logo.png" />
<link rel="manifest" href="/manifest.webmanifest" />
<style>
  :root {
    --bg: #08101c;
    --panel: #0d1728;
    --panel-2: #122036;
    --border: rgba(212, 168, 83, 0.22);
    --border-soft: rgba(148, 163, 184, 0.16);
    --gold: #d4a853;
    --cyan: #38bdf8;
    --sapphire: #117aca;
    --green: #34d399;
    --red: #f87171;
    --text: #e8eef7;
    --muted: #93a4bd;
    --left-w: 264px;
    --right-w: 340px;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; height: 100%; overflow: hidden;
    background: var(--bg); color: var(--text);
    font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  .app-shell {
    display: flex; flex-direction: column; height: 100vh; width: 100vw;
  }
  .topbar {
    height: 54px; flex: 0 0 54px; display: flex; align-items: center; justify-content: space-between;
    padding: 0 14px; background: linear-gradient(90deg, #091323, #0d1a30);
    border-bottom: 1px solid var(--border); gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .brand img { width: 30px; height: 30px; object-fit: contain; }
  .brand h1 { font-size: 15px; margin: 0; font-weight: 700; letter-spacing: 0.2px; white-space: nowrap; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 600; border: 1px solid var(--border); background: rgba(212,168,83,0.1); color: var(--gold);
  }
  .pill.ro { border-color: rgba(56,189,248,0.45); background: rgba(56,189,248,0.12); color: var(--cyan); }
  .pill.ok { border-color: rgba(52,211,153,0.45); background: rgba(52,211,153,0.12); color: var(--green); }
  .toolbar { display: flex; align-items: center; gap: 6px; flex-wrap: nowrap; }
  button, .btn {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border-soft);
    border-radius: 8px; padding: 6px 11px; font: 600 12px/1.2 inherit; cursor: pointer;
    transition: border-color 0.15s, background 0.15s, transform 0.1s;
  }
  button:hover { border-color: var(--gold); background: #172944; }
  button.primary { background: linear-gradient(135deg, #117aca, #0d5da0); border-color: rgba(56,189,248,0.5); color: #fff; }
  button.gold { background: rgba(212,168,83,0.18); border-color: var(--gold); color: var(--gold); }
  button.active { border-color: var(--cyan); color: var(--cyan); background: rgba(56,189,248,0.14); }
  .workspace {
    flex: 1 1 auto; display: flex; min-height: 0; overflow: hidden;
  }
  .rail {
    background: var(--panel); display: flex; flex-direction: column; min-height: 0; overflow: hidden;
    transition: width 0.15s ease;
  }
  .rail.left { width: var(--left-w); border-right: 1px solid var(--border-soft); flex: 0 0 auto; }
  .rail.right { width: var(--right-w); border-left: 1px solid var(--border-soft); flex: 0 0 auto; }
  .rail.collapsed { width: 0 !important; border: none !important; overflow: hidden; }
  .splitter {
    width: 5px; cursor: col-resize; background: transparent; flex: 0 0 5px;
    transition: background 0.15s;
  }
  .splitter:hover, .splitter.dragging { background: rgba(212,168,83,0.45); }
  .splitter.hidden { display: none; }
  .rail-scroll { flex: 1 1 auto; overflow-y: auto; padding: 12px; }
  .main-pane {
    flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; overflow: hidden;
    background: radial-gradient(circle at top right, rgba(17,122,202,0.08), transparent 45%), var(--bg);
  }
  .main-scroll { flex: 1 1 auto; overflow-y: auto; padding: 16px 20px; }
  .nav-group-title {
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted);
    margin: 12px 6px 6px; font-weight: 700;
  }
  .nav-item {
    display: flex; align-items: center; justify-content: space-between; width: 100%;
    text-align: left; padding: 8px 10px; border-radius: 8px; border: 1px solid transparent;
    background: transparent; color: var(--text); margin-bottom: 3px; font-weight: 500;
  }
  .nav-item:hover { background: rgba(255,255,255,0.04); border-color: var(--border-soft); }
  .nav-item.active { background: rgba(17,122,202,0.22); border-color: rgba(56,189,248,0.45); color: #fff; font-weight: 600; }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .card {
    background: var(--panel); border: 1px solid var(--border-soft); border-radius: 12px; padding: 14px;
  }
  .card h3 { margin: 0 0 8px; font-size: 13px; color: var(--gold); text-transform: uppercase; letter-spacing: 0.5px; }
  .kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .filter-bar {
    display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px;
    background: var(--panel); padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border-soft);
  }
  input, select {
    background: #08111f; color: var(--text); border: 1px solid var(--border-soft);
    border-radius: 7px; padding: 6px 10px; font: 13px/1.3 inherit;
  }
  input:focus, select:focus { outline: none; border-color: var(--cyan); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px;
    color: var(--muted); padding: 8px 10px; border-bottom: 1px solid var(--border); position: sticky; top: 0; background: var(--panel);
  }
  td { padding: 8px 10px; border-bottom: 1px solid rgba(148,163,184,0.08); vertical-align: top; }
  tr.clickable:hover { background: rgba(56,189,248,0.08); cursor: pointer; }
  .amt-pos { color: var(--green); font-weight: 600; font-variant-numeric: tabular-nums; }
  .amt-neg { color: var(--text); font-weight: 600; font-variant-numeric: tabular-nums; }
  .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 11px; background: rgba(148,163,184,0.14); color: var(--text); }
  .badge.zelle { background: rgba(168,85,247,0.2); color: #d8b4fe; }
  .badge.check { background: rgba(212,168,83,0.2); color: var(--gold); }
  .badge.statement { background: rgba(56,189,248,0.18); color: var(--cyan); }
  .browser-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; border: none; padding: 0; margin: 10px 0; }
  .browser-card {
    display: flex; flex-direction: column; gap: 4px; padding: 12px; border-radius: 10px;
    border: 1px solid var(--border-soft); background: var(--panel-2); cursor: pointer;
  }
  .browser-card.selected { border-color: var(--gold); box-shadow: 0 0 0 1px var(--gold); }
  /* Zen Mokugyo Loader */
  .mokugyo-overlay {
    position: fixed; inset: 0; background: rgba(8,16,28,0.78); backdrop-filter: blur(4px);
    display: none; align-items: center; justify-content: center; z-index: 9999;
  }
  .mokugyo-overlay.show { display: flex; }
  .mokugyo-card {
    background: var(--panel); border: 1px solid var(--gold); border-radius: 16px; padding: 24px 32px;
    text-align: center; box-shadow: 0 20px 50px rgba(0,0,0,0.6); min-width: 280px;
  }
  .mokugyo-stage { position: relative; width: 110px; height: 96px; margin: 0 auto 12px; }
  .mokugyo-body { width: 84px; position: absolute; bottom: 4px; left: 13px; animation: mokuBounce 1.1s ease-in-out infinite; }
  .mokugyo-mallet {
    width: 64px; position: absolute; top: 0; right: 2px; transform-origin: 85% 80%;
    animation: malletTap 1.1s ease-in-out infinite;
  }
  @keyframes malletTap { 0%,100%{transform:rotate(-18deg);} 42%{transform:rotate(14deg);} 58%{transform:rotate(-8deg);} }
  @keyframes mokuBounce { 0%,40%,100%{transform:scale(1);} 45%{transform:scale(1.04,0.96);} }
  .theater .rail.left, .theater .rail.right, .theater .splitter { display: none !important; }
  .exit-fs-btn { display: none; }
  .is-fullscreen .exit-fs-btn { display: inline-flex; }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(8,16,28,0.75); display: none; align-items: center; justify-content: center; z-index: 9000;
  }
  .modal-backdrop.show { display: flex; }
</style>
</head>
<body>
<div class="app-shell" id="appShell">
  <header class="topbar">
    <div class="brand">
      <img src="/assets/logo.png" alt="Roshi Chase" />
      <h1>Roshi's Chase Bank MCP</h1>
      <span class="pill ro">READ-ONLY VAULT</span>
      <span class="pill" id="hostModePill">LOCAL ONLY</span>
    </div>
    <div class="toolbar">
      <button id="btnToggleLeft" title="Toggle Left Rail">◧</button>
      <button id="btnToggleRight" title="Toggle Inspector Rail">◨</button>
      <button id="btnTheater" title="Theater Mode (T)">Theater</button>
      <button id="btnFullscreen" title="Fullscreen Mode (F)">Fullscreen</button>
      <button id="btnExitFs" class="gold exit-fs-btn">Exit Fullscreen (Esc)</button>
      <button id="btnInstallApp" class="gold" style="display:none;">Install App</button>
      <button id="btnQuickSync" class="primary">Sync Chase (Live Chrome)</button>
    </div>
  </header>

  <div class="workspace">
    <aside class="rail left" id="leftRail">
      <div class="rail-scroll">
        <div class="nav-group-title">Workspace</div>
        <button class="nav-item active" data-tab="overview"><span>Overview & Vault</span></button>
        <button class="nav-item" data-tab="transactions"><span>Transactions & Search</span><span class="badge" id="navTxCount">0</span></button>
        <button class="nav-item" data-tab="zelle"><span>Zelle Activity</span><span class="badge zelle" id="navZelleCount">0</span></button>
        <button class="nav-item" data-tab="documents"><span>Statements & Checks</span><span class="badge statement" id="navDocCount">0</span></button>
        <button class="nav-item" data-tab="io"><span>Import & Export Bundles</span></button>
        <button class="nav-item" data-tab="setup"><span>Live Chrome & Hosting</span></button>

        <div class="nav-group-title">Chase Accounts</div>
        <div id="sidebarAccounts"><div class="kpi-sub" style="padding:6px;">No accounts synced yet.</div></div>
      </div>
    </aside>
    <div class="splitter" id="leftSplitter" title="Drag to resize · Double-click to reset"></div>

    <main class="main-pane">
      <div class="main-scroll" id="mainContent"></div>
    </main>

    <div class="splitter" id="rightSplitter" title="Drag to resize · Double-click to reset"></div>
    <aside class="rail right" id="rightRail">
      <div class="rail-scroll" id="inspectorPane">
        <div class="card">
          <h3>Inspector</h3>
          <p class="kpi-sub">Click any transaction, Zelle payment, or archived PDF/check to inspect full details and SHA-256 chain-of-custody hashes.</p>
        </div>
      </div>
    </aside>
  </div>
</div>

<div class="mokugyo-overlay" id="mokugyoLoader">
  <div class="mokugyo-card">
    <div class="mokugyo-stage">
      <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen Mokugyo" />
      <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
    </div>
    <div style="font-weight:700;color:var(--gold);" id="loaderTitle">Working…</div>
    <div class="kpi-sub" id="loaderSub">Updating local Chase archive</div>
  </div>
</div>

<div class="modal-backdrop" id="pwaModal">
  <div class="card" style="max-width:420px;border-color:var(--gold);">
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:10px;">
      <img src="/assets/logo.png" width="44" height="44" alt="" />
      <div>
        <div style="font-weight:700;font-size:16px;">Install Roshi's Chase Bank</div>
        <div class="kpi-sub">Native standalone local desktop app</div>
      </div>
    </div>
    <p class="kpi-sub" style="margin:0 0 14px;">Launch your local read-only Chase archive, Zelle ledger, and statement vault directly from your desktop at <strong>https://roshi.chase.local/</strong>.</p>
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button id="pwaDismiss">Not now</button>
      <button id="pwaConfirm" class="primary">Install Local App</button>
    </div>
  </div>
</div>

<script>
const STATE = {
  tab: "overview",
  accountFilter: "",
  stats: null,
  accounts: [],
  transactions: [],
  zelle: [],
  documents: [],
  browsers: null,
  hosting: null,
  policy: null,
  txQuery: "",
  startDate: "",
  endDate: "",
  txType: "",
  deferredPrompt: null
};

const isCanonicalOrigin = () =>
  window.location.protocol === "https:" && window.location.hostname.toLowerCase() === "roshi.chase.local";

function showLoader(title, sub = "") {
  document.getElementById("loaderTitle").textContent = title;
  document.getElementById("loaderSub").textContent = sub;
  document.getElementById("mokugyoLoader").classList.add("show");
}
function hideLoader() {
  document.getElementById("mokugyoLoader").classList.remove("show");
}
async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts
  });
  return res.json();
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, m => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[m]));
}
function fmtMoney(v) {
  if (v === null || v === undefined || v === "") return "—";
  const n = Number(v);
  return (n < 0 ? "-$" : "$") + Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

// --- Studio Panel Resize, Collapse, Theater & Fullscreen Controls ---
function setupPanels() {
  const left = document.getElementById("leftRail");
  const right = document.getElementById("rightRail");
  const lSplit = document.getElementById("leftSplitter");
  const rSplit = document.getElementById("rightSplitter");
  const shell = document.getElementById("appShell");

  const savedLW = localStorage.getItem("roshi_chase_lw");
  const savedRW = localStorage.getItem("roshi_chase_rw");
  if (savedLW) document.documentElement.style.setProperty("--left-w", savedLW + "px");
  if (savedRW) document.documentElement.style.setProperty("--right-w", savedRW + "px");
  if (localStorage.getItem("roshi_chase_lc") === "1") { left.classList.add("collapsed"); lSplit.classList.add("hidden"); }
  if (localStorage.getItem("roshi_chase_rc") === "1") { right.classList.add("collapsed"); rSplit.classList.add("hidden"); }

  function bindSplitter(splitter, side) {
    splitter.addEventListener("dblclick", () => {
      const def = side === "left" ? 264 : 340;
      document.documentElement.style.setProperty(side === "left" ? "--left-w" : "--right-w", def + "px");
      localStorage.setItem(side === "left" ? "roshi_chase_lw" : "roshi_chase_rw", String(def));
    });
    splitter.addEventListener("mousedown", (e) => {
      e.preventDefault();
      splitter.classList.add("dragging");
      const onMove = (ev) => {
        const w = side === "left"
          ? Math.max(180, Math.min(440, ev.clientX))
          : Math.max(240, Math.min(540, window.innerWidth - ev.clientX));
        document.documentElement.style.setProperty(side === "left" ? "--left-w" : "--right-w", w + "px");
        localStorage.setItem(side === "left" ? "roshi_chase_lw" : "roshi_chase_rw", String(w));
      };
      const onUp = () => {
        splitter.classList.remove("dragging");
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    });
  }
  bindSplitter(lSplit, "left");
  bindSplitter(rSplit, "right");

  document.getElementById("btnToggleLeft").onclick = () => {
    left.classList.toggle("collapsed");
    lSplit.classList.toggle("hidden", left.classList.contains("collapsed"));
    localStorage.setItem("roshi_chase_lc", left.classList.contains("collapsed") ? "1" : "0");
  };
  document.getElementById("btnToggleRight").onclick = () => {
    right.classList.toggle("collapsed");
    rSplit.classList.toggle("hidden", right.classList.contains("collapsed"));
    localStorage.setItem("roshi_chase_rc", right.classList.contains("collapsed") ? "1" : "0");
  };
  const toggleTheater = () => {
    shell.classList.toggle("theater");
    document.getElementById("btnTheater").classList.toggle("active", shell.classList.contains("theater"));
  };
  document.getElementById("btnTheater").onclick = toggleTheater;

  const toggleFullscreen = async () => {
    if (!document.fullscreenElement) {
      await document.documentElement.requestFullscreen().catch(() => {});
      shell.classList.add("theater", "is-fullscreen");
    } else {
      await document.exitFullscreen().catch(() => {});
    }
  };
  document.getElementById("btnFullscreen").onclick = toggleFullscreen;
  document.getElementById("btnExitFs").onclick = () => document.exitFullscreen().catch(() => {});
  document.addEventListener("fullscreenchange", () => {
    const active = !!document.fullscreenElement;
    shell.classList.toggle("is-fullscreen", active);
    if (!active) shell.classList.remove("theater");
  });

  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select" || e.target?.isContentEditable) return;
    if (e.key === "t" || e.key === "T") toggleTheater();
    if (e.key === "f" || e.key === "F") toggleFullscreen();
  });
}

async function refreshAll() {
  const [st, ac, br, ho, po] = await Promise.all([
    api("/api/v1/status"),
    api("/api/v1/accounts"),
    api("/api/v1/auth/browsers"),
    api("/api/v1/hosting"),
    api("/api/v1/policy")
  ]);
  STATE.stats = st;
  STATE.accounts = ac.accounts || [];
  STATE.browsers = br;
  STATE.hosting = ho;
  STATE.policy = po;

  document.getElementById("navTxCount").textContent = st.vault?.transactions_count ?? 0;
  document.getElementById("navZelleCount").textContent = st.vault?.zelle_count ?? 0;
  document.getElementById("navDocCount").textContent = st.vault?.documents_count ?? 0;
  const pill = document.getElementById("hostModePill");
  pill.textContent = (ho.mode === "intranet") ? "INTRANET (LAN)" : "LOCAL ONLY";
  pill.className = "pill " + (ho.mode === "intranet" ? "ok" : "");

  renderSidebarAccounts();
  await loadTabData();
}

function renderSidebarAccounts() {
  const host = document.getElementById("sidebarAccounts");
  if (!STATE.accounts.length) {
    host.innerHTML = `<div class="kpi-sub" style="padding:6px;">No accounts archived yet. Sync Chrome or import a Chase CSV/QFX.</div>`;
    return;
  }
  const allActive = !STATE.accountFilter ? "active" : "";
  let html = `<button class="nav-item ${allActive}" onclick="setAccountFilter('')"><span>All Accounts</span><span class="badge">${STATE.accounts.length}</span></button>`;
  for (const a of STATE.accounts) {
    const act = STATE.accountFilter === a.account_key ? "active" : "";
    html += `<button class="nav-item ${act}" onclick="setAccountFilter('${esc(a.account_key)}')">
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(a.account_name)}<br><small style="color:var(--muted);">${esc(a.mask_display || a.account_type)}</small></span>
      <span class="mono" style="color:var(--gold);">${fmtMoney(a.current_balance)}</span>
    </button>`;
  }
  host.innerHTML = html;
}

window.setAccountFilter = async (k) => {
  STATE.accountFilter = k;
  renderSidebarAccounts();
  await loadTabData();
};

async function loadTabData() {
  const qs = new URLSearchParams();
  if (STATE.accountFilter) qs.set("account_key", STATE.accountFilter);
  if (STATE.startDate) qs.set("start_date", STATE.startDate);
  if (STATE.endDate) qs.set("end_date", STATE.endDate);
  if (STATE.txQuery) qs.set("query", STATE.txQuery);
  if (STATE.txType) qs.set("tx_type", STATE.txType);

  if (STATE.tab === "transactions" || STATE.tab === "overview") {
    const tx = await api("/api/v1/transactions?" + qs.toString());
    STATE.transactions = tx.transactions || [];
    STATE.txTotals = tx.totals || {};
  }
  if (STATE.tab === "zelle" || STATE.tab === "overview") {
    const zl = await api("/api/v1/zelle?" + qs.toString());
    STATE.zelle = zl.zelle_activity || [];
    STATE.zelleTotals = zl.totals || {};
  }
  if (STATE.tab === "documents" || STATE.tab === "overview") {
    const dc = await api("/api/v1/documents?" + qs.toString());
    STATE.documents = dc.documents || [];
  }
  renderMain();
}

function inspectItem(title, obj) {
  const pane = document.getElementById("inspectorPane");
  const rows = Object.entries(obj || {}).map(([k, v]) => `
    <div style="margin-bottom:8px;">
      <div style="font-size:11px;color:var(--muted);text-transform:uppercase;">${esc(k)}</div>
      <div class="mono" style="word-break:break-word;">${esc(typeof v === "object" ? JSON.stringify(v) : v)}</div>
    </div>`).join("");
  pane.innerHTML = `<div class="card"><h3>${esc(title)}</h3>${rows}</div>`;
}

function renderMain() {
  const el = document.getElementById("mainContent");
  const v = STATE.stats?.vault || {};
  if (STATE.tab === "overview") {
    el.innerHTML = `
      <div class="grid-kpi">
        <div class="card"><h3>Accounts</h3><div class="kpi-val">${v.accounts_count ?? 0}</div><div class="kpi-sub">Masked & Policy Protected</div></div>
        <div class="card"><h3>Transactions</h3><div class="kpi-val">${v.transactions_count ?? 0}</div><div class="kpi-sub">${esc(v.earliest_transaction_date || "—")} → ${esc(v.latest_transaction_date || "—")}</div></div>
        <div class="card"><h3>Zelle Activity</h3><div class="kpi-val">${v.zelle_count ?? 0}</div><div class="kpi-sub">Sent ${fmtMoney(STATE.zelleTotals?.sent_usd)} · Recv ${fmtMoney(STATE.zelleTotals?.received_usd)}</div></div>
        <div class="card"><h3>Archived Docs</h3><div class="kpi-val">${v.documents_count ?? 0}</div><div class="kpi-sub">SHA-256 PDFs, Checks & Receipts</div></div>
      </div>
      <div class="card" style="margin-bottom:14px;">
        <h3>All-Time or Custom Date-Range Sync & Archive</h3>
        <div class="filter-bar" style="margin:8px 0 0;border:none;padding:0;background:transparent;">
          <label>Start: <input type="date" id="ovStart" value="${esc(STATE.startDate)}" /></label>
          <label>End: <input type="date" id="ovEnd" value="${esc(STATE.endDate)}" /></label>
          <button class="primary" onclick="runLiveSync(false)">Sync Selected Range</button>
          <button class="gold" onclick="runLiveSync(true)">Sync All-Time (Live Chrome)</button>
          <button onclick="runExportBundle()">Export Archive Bundle</button>
        </div>
        <p class="kpi-sub" style="margin-top:10px;">Strictly <strong>read-only</strong>: captures accounts, transactions, Zelle history, official PDF statements, check images & tax forms into <span class="mono">${esc(v.vault_dir || "")}</span>.</p>
      </div>
      <div class="card">
        <h3>Recent Vault Activity</h3>
        ${renderTxTable(STATE.transactions.slice(0, 15))}
      </div>`;
    return;
  }

  if (STATE.tab === "transactions") {
    el.innerHTML = `
      <div class="filter-bar">
        <input id="fQuery" placeholder="FTS5 search (payee, Zelle, check #, memo…)" value="${esc(STATE.txQuery)}" style="flex:1 1 220px;" />
        <input type="date" id="fStart" value="${esc(STATE.startDate)}" />
        <input type="date" id="fEnd" value="${esc(STATE.endDate)}" />
        <select id="fType">
          <option value="">All Types</option>
          ${["zelle","check","ach","wire","debit_card","credit_card","bill_pay","transfer","deposit","fee","other"].map(t => `<option value="${t}" ${STATE.txType===t?"selected":""}>${t}</option>`).join("")}
        </select>
        <button class="primary" onclick="applyFilters()">Search</button>
        <button class="gold" onclick="runExportBundle()">Export Filtered</button>
      </div>
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
          <h3 style="margin:0;">Transactions (${STATE.transactions.length})</h3>
          <div class="kpi-sub">Inflow: <strong class="amt-pos">${fmtMoney(STATE.txTotals?.inflow_usd)}</strong> · Outflow: <strong>${fmtMoney(STATE.txTotals?.outflow_usd)}</strong> · Net: <strong>${fmtMoney(STATE.txTotals?.net_usd)}</strong></div>
        </div>
        ${renderTxTable(STATE.transactions)}
      </div>`;
    return;
  }

  if (STATE.tab === "zelle") {
    el.innerHTML = `
      <div class="filter-bar">
        <input id="fQuery" placeholder="Search Zelle counterparty, memo, or confirmation #…" value="${esc(STATE.txQuery)}" style="flex:1 1 240px;" />
        <input type="date" id="fStart" value="${esc(STATE.startDate)}" />
        <input type="date" id="fEnd" value="${esc(STATE.endDate)}" />
        <button class="primary" onclick="applyFilters()">Filter Zelle</button>
        <button class="gold" onclick="runExportBundle('zelle')">Export Zelle Proof Pack</button>
      </div>
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
          <h3 style="margin:0;">Zelle Activity Ledger (${STATE.zelle.length})</h3>
          <div class="kpi-sub">Sent: <strong>${fmtMoney(STATE.zelleTotals?.sent_usd)}</strong> · Received: <strong class="amt-pos">${fmtMoney(STATE.zelleTotals?.received_usd)}</strong></div>
        </div>
        <table>
          <thead><tr><th>Date</th><th>Direction</th><th>Counterparty</th><th>Memo</th><th>Confirmation #</th><th style="text-align:right;">Amount</th></tr></thead>
          <tbody>
            ${STATE.zelle.length ? STATE.zelle.map((z, idx) => `
              <tr class="clickable" onclick="inspectZelle(${idx})">
                <td class="mono">${esc(z.activity_date)}</td>
                <td><span class="badge zelle">${esc(z.direction)}</span></td>
                <td><strong>${esc(z.counterparty_name || z.counterparty_handle || "—")}</strong></td>
                <td>${esc((z.memo || "").slice(0, 70))}</td>
                <td class="mono">${esc(z.confirmation_number || "—")}</td>
                <td style="text-align:right;" class="${z.direction==='received'?'amt-pos':'amt-neg'}">${fmtMoney(z.amount)}</td>
              </tr>`).join("") : `<tr><td colspan="6" class="kpi-sub">No Zelle activity found for this filter.</td></tr>`}
          </tbody>
        </table>
      </div>`;
    return;
  }

  if (STATE.tab === "documents") {
    el.innerHTML = `
      <div class="card">
        <h3>SHA-256 Document, Statement & Check Vault (${STATE.documents.length})</h3>
        <table>
          <thead><tr><th>Date</th><th>Type</th><th>Title</th><th>Size</th><th>SHA-256</th></tr></thead>
          <tbody>
            ${STATE.documents.length ? STATE.documents.map((d, idx) => `
              <tr class="clickable" onclick="inspectDoc(${idx})">
                <td class="mono">${esc(d.doc_date || "—")}</td>
                <td><span class="badge statement">${esc(d.doc_type)}</span></td>
                <td>${esc(d.title)}</td>
                <td class="mono">${Math.round((d.byte_size||0)/1024)} KB</td>
                <td class="mono">${esc((d.sha256||"").slice(0, 14))}…</td>
              </tr>`).join("") : `<tr><td colspan="5" class="kpi-sub">No archived PDFs, checks, or exports yet.</td></tr>`}
          </tbody>
        </table>
      </div>`;
    return;
  }

  if (STATE.tab === "io") {
    el.innerHTML = `
      <div class="card" style="margin-bottom:14px;">
        <h3>Offline File / Folder Importer (CSV, QFX/OFX, PDF Statements, Checks)</h3>
        <div class="filter-bar" style="border:none;padding:0;background:transparent;margin-top:8px;">
          <input id="impPath" placeholder="Local path to Chase CSV, QFX, PDF, or folder…" style="flex:1 1 320px;" />
          <button class="primary" onclick="runOfflineImport()">Import into Vault</button>
        </div>
        <div id="impResult" class="kpi-sub" style="margin-top:8px;"></div>
      </div>
      <div class="card">
        <h3>Export Local Archive & Payment-Proof Bundle</h3>
        <div class="filter-bar" style="border:none;padding:0;background:transparent;margin-top:8px;">
          <input id="expLabel" placeholder="Bundle label (e.g. 2025_all_chase)" value="chase_archive" />
          <input type="date" id="expStart" value="${esc(STATE.startDate)}" />
          <input type="date" id="expEnd" value="${esc(STATE.endDate)}" />
          <input id="expCp" placeholder="Counterparty / Zelle recipient (optional)" />
          <button class="gold" onclick="runCustomExport()">Build SHA-256 Bundle</button>
        </div>
        <p class="kpi-sub">Generates <span class="mono">SUMMARY.md</span>, <span class="mono">transactions.csv/json</span>, <span class="mono">zelle_activity.csv/json</span>, copied PDFs/checks, and <span class="mono">MANIFEST_SHA256.json</span>.</p>
        <div id="expResult" class="kpi-sub" style="margin-top:8px;"></div>
      </div>`;
    return;
  }

  if (STATE.tab === "setup") {
    const browsers = STATE.browsers?.browsers || [];
    const pref = STATE.browsers?.preferred_browser || "chrome";
    el.innerHTML = `
      <div class="card" style="margin-bottom:14px;">
        <h3>Live Signed-In Browser Profile (Chrome-First CDP)</h3>
        <fieldset class="browser-grid">
          ${browsers.map(b => `
            <div class="browser-card ${b.id===pref?'selected':''}" onclick="selectBrowser('${esc(b.id)}')">
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <strong>${esc(b.name)}</strong>
                ${b.live_attach_ready ? '<span class="pill ok">Live Profile Ready</span>' : '<span class="pill">Setup Needed</span>'}
              </div>
              <div class="kpi-sub">${b.running ? 'Running' : 'Will auto-launch onto Chase'}</div>
            </div>`).join("")}
        </fieldset>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;">
          <button class="primary" onclick="testLiveConnect()">Connect via Live ${esc((browsers.find(x=>x.id===pref)?.name)||"Chrome")}</button>
          <button onclick="openRemoteDebug()">Open Remote Debugging Page</button>
        </div>
        <div id="setupMsg" class="kpi-sub" style="margin-top:8px;"></div>
      </div>
      <div class="card">
        <h3>Hosting & Local-First Security</h3>
        <p class="kpi-sub">Canonical URL: <strong>${esc(STATE.hosting?.canonical_url || "https://roshi.chase.local/")}</strong> · Mode: <strong>${esc(STATE.hosting?.mode || "local_only")}</strong> · Read-Only Lock: <strong>ENFORCED</strong></p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button onclick="toggleIntranet(false)">Local Only (127.0.0.1)</button>
          <button class="gold" onclick="toggleIntranet(true)">Enable Authenticated Intranet (LAN)</button>
        </div>
      </div>`;
  }
}

function renderTxTable(list) {
  if (!list.length) return `<div class="kpi-sub">No transactions in vault yet.</div>`;
  return `<table>
    <thead><tr><th>Date</th><th>Type</th><th>Description / Counterparty</th><th>Account</th><th>Check #</th><th style="text-align:right;">Amount</th></tr></thead>
    <tbody>
      ${list.map((t, idx) => `
        <tr class="clickable" onclick="inspectTx(${idx})">
          <td class="mono">${esc(t.posting_date)}</td>
          <td><span class="badge ${t.tx_type==='zelle'?'zelle':(t.tx_type==='check'?'check':'')}">${esc(t.tx_type)}</span></td>
          <td><strong>${esc(t.clean_merchant || t.description)}</strong><br><small style="color:var(--muted);">${esc((t.description||"").slice(0,90))}</small></td>
          <td class="mono">${esc(t.account_mask || t.account_key)}</td>
          <td class="mono">${esc(t.check_number || "—")}</td>
          <td style="text-align:right;" class="${Number(t.amount)>=0?'amt-pos':'amt-neg'}">${fmtMoney(t.amount)}</td>
        </tr>`).join("")}
    </tbody>
  </table>`;
}

window.inspectTx = (i) => inspectItem("Transaction Details", STATE.transactions[i]);
window.inspectZelle = (i) => inspectItem("Zelle Activity Record", STATE.zelle[i]);
window.inspectDoc = async (i) => {
  const d = STATE.documents[i];
  const full = await api("/api/v1/documents/" + encodeURIComponent(d.doc_uid));
  inspectItem("Archived Document (SHA-256)", full);
};
window.applyFilters = async () => {
  STATE.txQuery = document.getElementById("fQuery")?.value || "";
  STATE.startDate = document.getElementById("fStart")?.value || "";
  STATE.endDate = document.getElementById("fEnd")?.value || "";
  STATE.txType = document.getElementById("fType")?.value || "";
  await loadTabData();
};
window.runLiveSync = async (allTime) => {
  const s = allTime ? "" : (document.getElementById("ovStart")?.value || STATE.startDate);
  const e = allTime ? "" : (document.getElementById("ovEnd")?.value || STATE.endDate);
  showLoader("Syncing Chase Online (Read-Only)…", allTime ? "Pulling all-time archive from Live Chrome" : `Range ${s || "start"} → ${e || "present"}`);
  try {
    const res = await api("/api/v1/sync", { method: "POST", body: JSON.stringify({ start_date: s, end_date: e, account_filter: STATE.accountFilter }) });
    inspectItem("Live Sync Result", res);
    await refreshAll();
  } finally { hideLoader(); }
};
window.runOfflineImport = async () => {
  const p = document.getElementById("impPath").value.trim();
  if (!p) return;
  showLoader("Importing Chase Files…", p);
  try {
    const res = await api("/api/v1/import", { method: "POST", body: JSON.stringify({ path: p }) });
    document.getElementById("impResult").textContent = `Imported ${res.transactions_added || 0} new tx, ${res.documents_archived || 0} docs.`;
    inspectItem("Import Result", res);
    await refreshAll();
  } finally { hideLoader(); }
};
window.runExportBundle = async (txType = "") => {
  showLoader("Building SHA-256 Export Bundle…", "Packaging CSV, JSON, Markdown & archived documents");
  try {
    const res = await api("/api/v1/export", {
      method: "POST",
      body: JSON.stringify({
        scope_label: txType ? `chase_${txType}` : "chase_archive",
        start_date: STATE.startDate,
        end_date: STATE.endDate,
        account_key: STATE.accountFilter,
        query: STATE.txQuery,
        tx_type: txType
      })
    });
    inspectItem("Exported Archive Bundle", res);
  } finally { hideLoader(); }
};
window.runCustomExport = async () => {
  showLoader("Building SHA-256 Export Bundle…", "Packaging filtered Chase archive");
  try {
    const res = await api("/api/v1/export", {
      method: "POST",
      body: JSON.stringify({
        scope_label: document.getElementById("expLabel").value || "chase_archive",
        start_date: document.getElementById("expStart").value,
        end_date: document.getElementById("expEnd").value,
        counterparty: document.getElementById("expCp").value,
        account_key: STATE.accountFilter
      })
    });
    document.getElementById("expResult").textContent = `Exported to: ${res.bundle_dir || ""}`;
    inspectItem("Exported Archive Bundle", res);
  } finally { hideLoader(); }
};
window.selectBrowser = async (id) => {
  if (STATE.browsers) STATE.browsers.preferred_browser = id;
  renderMain();
  await api("/api/v1/auth/browser", { method: "POST", body: JSON.stringify({ browser: id }) });
};
window.testLiveConnect = async () => {
  showLoader("Attaching to Live Browser…", "Checking signed-in Chase Online session");
  try {
    const res = await api("/api/v1/auth/connect", { method: "POST", body: JSON.stringify({}) });
    document.getElementById("setupMsg").textContent = res.message || `Status: ${res.status}`;
    inspectItem("Live Chrome Connection", res);
    await refreshAll();
  } finally { hideLoader(); }
};
window.openRemoteDebug = async () => {
  const res = await api("/api/v1/auth/open-remote-debugging", { method: "POST", body: JSON.stringify({ force_open: true }) });
  document.getElementById("setupMsg").textContent = `Opened ${res.remote_debugging_url || "remote debugging"}`;
};
window.toggleIntranet = async (on) => {
  await api("/api/v1/hosting", { method: "POST", body: JSON.stringify({ action: on ? "enable_intranet" : "disable_intranet" }) });
  await refreshAll();
};

document.querySelectorAll(".nav-item[data-tab]").forEach(btn => {
  btn.onclick = async () => {
    document.querySelectorAll(".nav-item[data-tab]").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    STATE.tab = btn.dataset.tab;
    await loadTabData();
  };
});
document.getElementById("btnQuickSync").onclick = () => runLiveSync(true);

if ("serviceWorker" in navigator && isCanonicalOrigin()) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}
window.addEventListener("beforeinstallprompt", (e) => {
  if (!isCanonicalOrigin()) return;
  e.preventDefault();
  STATE.deferredPrompt = e;
  document.getElementById("btnInstallApp").style.display = "inline-flex";
});
document.getElementById("btnInstallApp").onclick = () => {
  if (isCanonicalOrigin()) document.getElementById("pwaModal").classList.add("show");
};
document.getElementById("pwaDismiss").onclick = async () => {
  document.getElementById("pwaModal").classList.remove("show");
  await api("/api/v1/app/dismiss-install", { method: "POST", body: "{}" });
};
document.getElementById("pwaConfirm").onclick = async () => {
  document.getElementById("pwaModal").classList.remove("show");
  if (STATE.deferredPrompt) {
    STATE.deferredPrompt.prompt();
    await STATE.deferredPrompt.userChoice.catch(() => {});
  }
  await api("/api/v1/app/install", { method: "POST", body: "{}" });
};

setupPanels();
refreshAll();
</script>
</body>
</html>
"""


def _is_port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=0.3):
            return True
    except OSError:
        return False


def ensure_dashboard_running(port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    """Ensure the local Chase dashboard daemon is running on loopback port `port`."""
    if _is_port_open(port):
        register_with_server_manager(port=port)
        return {"started": False, "already_running": True, "port": port, "canonical_url": f"{CANONICAL_URL}/"}

    kwargs: dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
    else:
        kwargs["start_new_session"] = True

    subprocess.Popen([sys.executable, "-m", "chase_mcp.cli", "dashboard", "--port", str(int(port))], **kwargs)
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if _is_port_open(port):
            register_with_server_manager(port=port)
            return {"started": True, "already_running": False, "port": port, "canonical_url": f"{CANONICAL_URL}/"}
        time.sleep(0.25)
    return {"started": False, "already_running": False, "port": port, "error": "Dashboard did not open port in time."}


def _make_handler(vault: ChaseVault, port: int):
    class ChaseDashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, code: int, data: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000))
            try:
                val = json.loads(raw.decode("utf-8"))
                return val if isinstance(val, dict) else {}
            except Exception:
                return {}

        def _check_auth(self) -> bool:
            ok, reason = authorize_request(self.client_address[0], self.headers, state_dir=vault.config_dir)
            if not ok:
                self._send_json(403, {"error": reason})
            return ok

        def _require_loopback(self) -> bool:
            if not is_loopback_request(self.client_address[0], self.headers):
                self._send_json(403, {"error": "Endpoint restricted to loopback (127.0.0.1)."})
                return False
            return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            def q(name: str, default: str = "") -> str:
                return (qs.get(name) or [default])[0]

            if path == "/api/v1/health":
                return self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "read_only": True,
                        "canonical_hostname": CANONICAL_HOSTNAME,
                        "canonical_url": f"{CANONICAL_URL}/",
                    },
                )
            if not self._check_auth():
                return

            if path in ("/", "/setup"):
                return self._send_bytes(200, DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
            if path == "/manifest.webmanifest":
                return self._send_json(200, build_web_manifest())
            if path == "/sw.js":
                return self._send_bytes(200, SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
            if path.startswith("/assets/"):
                rel = Path(path[len("/assets/") :]).name
                asset = ASSETS_DIR / rel
                if asset.is_file():
                    mime = mimetypes.guess_type(asset.name)[0] or "application/octet-stream"
                    return self._send_bytes(200, asset.read_bytes(), mime)
                return self._send_json(404, {"error": "Asset not found"})
            if path == "/api/v1/status":
                return self._send_json(
                    200,
                    {
                        "service_id": SERVICE_ID,
                        "version": __version__,
                        "read_only": True,
                        "canonical_url": f"{CANONICAL_URL}/",
                        "vault": vault.get_stats(),
                        "connectors": list_connectors(),
                        "ecosystem": get_ecosystem_status(),
                    },
                )
            if path == "/api/v1/accounts":
                return self._send_json(200, {"accounts": vault.list_accounts()})
            if path == "/api/v1/transactions":
                return self._send_json(
                    200,
                    vault.search_transactions(
                        query=q("query"),
                        account_key=q("account_key"),
                        start_date=q("start_date"),
                        end_date=q("end_date"),
                        tx_type=q("tx_type"),
                        direction=q("direction"),
                        counterparty=q("counterparty"),
                        limit=int(q("limit", "200") or 200),
                    ),
                )
            if path == "/api/v1/zelle":
                return self._send_json(
                    200,
                    vault.list_zelle_activity(
                        account_key=q("account_key"),
                        start_date=q("start_date"),
                        end_date=q("end_date"),
                        counterparty=q("counterparty"),
                        direction=q("direction"),
                        query=q("query"),
                        limit=int(q("limit", "200") or 200),
                    ),
                )
            if path == "/api/v1/documents":
                return self._send_json(
                    200,
                    vault.list_documents(
                        doc_type=q("doc_type"),
                        account_key=q("account_key"),
                        start_date=q("start_date"),
                        end_date=q("end_date"),
                        query=q("query"),
                    ),
                )
            if path.startswith("/api/v1/documents/"):
                uid = urllib.parse.unquote(path[len("/api/v1/documents/") :])
                doc = vault.get_document(uid)
                if not doc:
                    return self._send_json(404, {"error": "Document not found"})
                return self._send_json(200, doc)
            if path == "/api/v1/cashflow":
                return self._send_json(
                    200,
                    vault.summarize_cashflow(
                        start_date=q("start_date"),
                        end_date=q("end_date"),
                        account_key=q("account_key"),
                        group_by=q("group_by", "month"),
                    ),
                )
            if path == "/api/v1/policy":
                return self._send_json(200, load_policy(vault.config_dir).to_dict())
            if path == "/api/v1/hosting":
                return self._send_json(200, get_hosting_status(vault.config_dir, port=port))
            if path == "/api/v1/auth/browsers":
                return self._send_json(200, discover_system_browsers(vault.config_dir))
            if path == "/api/v1/app/status":
                return self._send_json(200, get_app_install_status(vault.config_dir))
            return self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._check_auth():
                return
            body = self._read_json()

            if path == "/api/v1/sync":
                if not self._require_loopback():
                    return
                res = sync_chase_live(
                    vault,
                    scopes=body.get("scopes"),
                    start_date=str(body.get("start_date") or ""),
                    end_date=str(body.get("end_date") or ""),
                    account_filter=str(body.get("account_filter") or ""),
                    browser_id=str(body.get("browser") or ""),
                )
                return self._send_json(200, res)
            if path == "/api/v1/import":
                if not self._require_loopback():
                    return
                res = import_path(
                    vault,
                    str(body.get("path") or ""),
                    account_key=str(body.get("account_key") or ""),
                    account_name=str(body.get("account_name") or ""),
                )
                return self._send_json(200, res)
            if path == "/api/v1/export":
                res = vault.export_archive_bundle(
                    scope_label=str(body.get("scope_label") or "chase_archive"),
                    start_date=str(body.get("start_date") or ""),
                    end_date=str(body.get("end_date") or ""),
                    account_key=str(body.get("account_key") or ""),
                    query=str(body.get("query") or ""),
                    counterparty=str(body.get("counterparty") or ""),
                    tx_type=str(body.get("tx_type") or ""),
                )
                return self._send_json(200, res)
            if path == "/api/v1/auth/browser":
                if not self._require_loopback():
                    return
                saved = save_preferred_browser(str(body.get("browser") or "chrome"), vault.config_dir)
                return self._send_json(200, {"preferred_browser": saved})
            if path == "/api/v1/auth/connect":
                if not self._require_loopback():
                    return
                res = connect_chase_browser(browser_id=str(body.get("browser") or ""), vault=vault)
                return self._send_json(200, res)
            if path == "/api/v1/auth/open-remote-debugging":
                if not self._require_loopback():
                    return
                res = open_remote_debugging_setup(
                    str(body.get("browser") or "chrome"),
                    force_open=bool(body.get("force_open", True)),
                )
                return self._send_json(200, res)
            if path == "/api/v1/auth/focus-browser":
                if not self._require_loopback():
                    return
                ok = bring_browser_window_to_front(str(body.get("browser") or "chrome"))
                return self._send_json(200, {"focused": ok})
            if path == "/api/v1/hosting":
                if not self._require_loopback():
                    return
                act = str(body.get("action") or "status").lower()
                if act == "enable_intranet":
                    return self._send_json(200, enable_intranet(vault.config_dir, port=port))
                if act == "disable_intranet":
                    return self._send_json(200, disable_intranet(vault.config_dir, port=port))
                if act == "rotate_token":
                    return self._send_json(200, rotate_token(vault.config_dir, port=port))
                return self._send_json(200, get_hosting_status(vault.config_dir, port=port))
            if path == "/api/v1/app/install":
                if not self._require_loopback():
                    return
                return self._send_json(200, mark_app_install_state(installed=True, state_dir=vault.config_dir))
            if path == "/api/v1/app/dismiss-install":
                if not self._require_loopback():
                    return
                return self._send_json(200, mark_app_install_state(dismissed=True, state_dir=vault.config_dir))
            if path == "/api/v1/app/open":
                if not self._require_loopback():
                    return
                return self._send_json(200, open_dashboard_window(port=port))
            return self._send_json(404, {"error": "Not found"})

    return ChaseDashboardHandler


def serve_dashboard(
    *,
    port: int = DEFAULT_DASHBOARD_PORT,
    vault: ChaseVault | None = None,
    register_server_manager: bool = True,
) -> None:
    """Run the Roshi Chase Bank Studio HTTP server (foreground)."""
    v = vault or ChaseVault()
    hosting = get_hosting_status(v.config_dir, port=port)
    bind_host = hosting["bind_host"]
    from .hosting import LOCAL_HOSTNAME as _LAN_CANON_HOST, load_hosting_config
    from .lan_share import bind_http_server_with_fallback, wrap_handler_with_lan_share

    def _lan_state(_h: Any) -> dict[str, Any]:
        hc = load_hosting_config(v.config_dir)
        return {
            "intranet_enabled": str(hc.get("mode") or "local_only") == "intranet" or bind_host in ("0.0.0.0", "::"),
            "require_auth": bool(hc.get("require_auth", True)),
            "bearer_token": str(hc.get("bearer_token") or "").strip(),
            "port": int(port),
        }

    wrapped_handler = wrap_handler_with_lan_share(
        _make_handler(v, port),
        service_name="Roshi's Chase Bank Studio",
        local_hostname=_LAN_CANON_HOST,
        get_state_fn=_lan_state,
    )
    httpd, actual_port, _fell_back = bind_http_server_with_fallback(
        ThreadingHTTPServer, bind_host, int(port), wrapped_handler
    )
    if register_server_manager:
        threading.Thread(
            target=register_with_server_manager,
            kwargs={"port": actual_port, "expected_exposure": hosting["mode"]},
            daemon=True,
        ).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
