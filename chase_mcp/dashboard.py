"""Roshi's Chase Bank Sanctuary Studio — Local HTTP/REST API & Multi-Column Web Dashboard.

Canonical URL: `https://roshi.chase.local/` (loopback port `8802`, on-demand `auto_start=False`).
Features:
  - Always-visible Live Sync Progress Banner with real-time stage feed, live counters, Cancel button,
    and actionable guidance whenever Chase needs native sign-in/2FA or returns 0 records.
  - Multi-Account Chase Login Profiles Manager (Personal, Business, Joint, etc.) mapped to real
    Chrome `--profile-directory` profiles, with per-profile & all-profiles sync and grouped sidebar.
  - Drag-and-Drop + File Picker Offline Uploader for Chase CSV, QFX/OFX, PDF statements & check images.
  - Resizable & independently collapsible left and right side rails (`localStorage` persisted),
    Theater Mode (`T`), Immersive Fullscreen Mode (`F`), and animated Zen Mokugyo loader.
"""

from __future__ import annotations

import base64
import json
import mimetypes
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .chase_cdp import connect_chase_browser, get_sync_job_manager
from .config import CHASE_HOME_URL
from .connectors import list_connectors
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .forensics import analyze_financial_forensics, export_forensic_dossier, verify_vault_integrity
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
    open_url_in_user_browser,
    save_preferred_browser,
)
from .policy import load_policy
from .profiles import ChaseProfileStore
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
    --border: rgba(212, 168, 83, 0.24);
    --border-soft: rgba(148, 163, 184, 0.16);
    --gold: #d4a853;
    --cyan: #38bdf8;
    --sapphire: #117aca;
    --green: #34d399;
    --amber: #fbbf24;
    --red: #f87171;
    --text: #e8eef7;
    --muted: #93a4bd;
    --left-w: 274px;
    --right-w: 344px;
  }
  * { box-sizing: border-box; }
  .sr-only {
    position: absolute; width: 1px; height: 1px; overflow: hidden;
    clip-path: inset(50%); white-space: nowrap; border: 0; padding: 0; margin: -1px;
  }
  .skip-link {
    position: fixed; inset-block-start: -120px; inset-inline-start: 14px; z-index: 9500;
    padding: 8px 14px; border-radius: 8px; background: var(--cyan); color: #06101c;
    font-weight: 700; font-size: 13px; text-decoration: none;
  }
  .skip-link:focus, .skip-link:focus-visible { inset-block-start: 14px; }
  a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, [tabindex]:focus-visible {
    outline: 2px solid var(--cyan); outline-offset: 2px;
  }
  html, body {
    margin: 0; padding: 0; height: 100%; overflow: hidden;
    background: var(--bg); color: var(--text);
    font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  .app-shell { display: flex; flex-direction: column; height: 100vh; width: 100%; max-inline-size: 100%; }
  .topbar {
    height: 56px; flex: 0 0 56px; display: flex; align-items: center; justify-content: space-between;
    padding: 0 14px; background: linear-gradient(90deg, #091323, #0d1a30);
    border-bottom: 1px solid var(--border); gap: 10px;
  }
  .brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .brand img { width: 30px; height: 30px; object-fit: contain; }
  .brand h1 { font-size: 15px; margin: 0; font-weight: 700; white-space: nowrap; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 600; border: 1px solid var(--border); background: rgba(212,168,83,0.1); color: var(--gold);
    white-space: nowrap;
  }
  .pill.ro { border-color: rgba(56,189,248,0.45); background: rgba(56,189,248,0.12); color: var(--cyan); }
  .pill.ok { border-color: rgba(52,211,153,0.45); background: rgba(52,211,153,0.12); color: var(--green); }
  .pill.warn { border-color: rgba(251,191,36,0.5); background: rgba(251,191,36,0.14); color: var(--amber); }
  .pill.err { border-color: rgba(248,113,113,0.5); background: rgba(248,113,113,0.14); color: var(--red); }
  .toolbar { display: flex; align-items: center; gap: 6px; flex-wrap: nowrap; }
  button, .btn {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border-soft);
    border-radius: 8px; padding: 6px 11px; font: 600 12px/1.2 inherit; cursor: pointer;
    transition: border-color 0.15s, background 0.15s;
  }
  button:hover { border-color: var(--gold); background: #172944; }
  button.primary { background: linear-gradient(135deg, #117aca, #0d5da0); border-color: rgba(56,189,248,0.55); color: #fff; }
  button.gold { background: rgba(212,168,83,0.18); border-color: var(--gold); color: var(--gold); }
  button.danger { background: rgba(248,113,113,0.15); border-color: rgba(248,113,113,0.45); color: #fecaca; }
  button.active { border-color: var(--cyan); color: var(--cyan); background: rgba(56,189,248,0.14); }
  .workspace { flex: 1 1 auto; display: flex; min-height: 0; overflow: hidden; }
  .rail { background: var(--panel); display: flex; flex-direction: column; min-height: 0; overflow: hidden; }
  .rail.left { width: var(--left-w); border-right: 1px solid var(--border-soft); flex: 0 0 auto; }
  .rail.right { width: var(--right-w); border-left: 1px solid var(--border-soft); flex: 0 0 auto; }
  .rail.collapsed { width: 0 !important; border: none !important; overflow: hidden; }
  .splitter { width: 5px; cursor: col-resize; background: transparent; flex: 0 0 5px; }
  .splitter:hover, .splitter.dragging { background: rgba(212,168,83,0.45); }
  .splitter.hidden { display: none; }
  .rail-scroll { flex: 1 1 auto; overflow-y: auto; padding: 12px; }
  .main-pane {
    flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; overflow: hidden;
    background: radial-gradient(circle at top right, rgba(17,122,202,0.08), transparent 45%), var(--bg);
  }
  .live-banner {
    display: none; flex: 0 0 auto; padding: 10px 18px; border-bottom: 1px solid var(--border);
    background: linear-gradient(90deg, rgba(17,122,202,0.16), rgba(13,23,40,0.96));
  }
  .live-banner.show { display: block; }
  .live-banner.warn { background: linear-gradient(90deg, rgba(251,191,36,0.14), rgba(13,23,40,0.96)); border-bottom-color: rgba(251,191,36,0.45); }
  .live-banner.err { background: linear-gradient(90deg, rgba(248,113,113,0.15), rgba(13,23,40,0.96)); border-bottom-color: rgba(248,113,113,0.45); }
  .live-banner.ok { background: linear-gradient(90deg, rgba(52,211,153,0.14), rgba(13,23,40,0.96)); border-bottom-color: rgba(52,211,153,0.4); }
  .live-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .live-left { display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1 1 320px; }
  .moku-mini { position: relative; width: 34px; height: 30px; flex: 0 0 34px; }
  .moku-mini .mb { width: 26px; position: absolute; bottom: 0; left: 4px; }
  .moku-mini .mm { width: 20px; position: absolute; top: 0; right: 0; transform-origin: 85% 80%; animation: malletTap 0.9s ease-in-out infinite; }
  @keyframes malletTap { 0%,100%{transform:rotate(-18deg);} 42%{transform:rotate(14deg);} 58%{transform:rotate(-8deg);} }
  .live-log {
    margin-top: 8px; max-height: 110px; overflow-y: auto; padding: 8px 10px; border-radius: 8px;
    background: rgba(6,12,22,0.75); border: 1px solid var(--border-soft); font: 12px/1.45 ui-monospace, Consolas, monospace; color: var(--muted);
  }
  .main-scroll { flex: 1 1 auto; overflow-y: auto; padding: 16px 20px; }
  .nav-group-title {
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted);
    margin: 12px 6px 6px; font-weight: 700; display: flex; justify-content: space-between; align-items: center;
  }
  .nav-item {
    display: flex; align-items: center; justify-content: space-between; width: 100%;
    text-align: left; padding: 8px 10px; border-radius: 8px; border: 1px solid transparent;
    background: transparent; color: var(--text); margin-bottom: 3px; font-weight: 500;
  }
  .nav-item:hover { background: rgba(255,255,255,0.04); border-color: var(--border-soft); }
  .nav-item.active { background: rgba(17,122,202,0.22); border-color: rgba(56,189,248,0.45); color: #fff; font-weight: 600; }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .card { background: var(--panel); border: 1px solid var(--border-soft); border-radius: 12px; padding: 14px; }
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
  .browser-grid, .profile-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 10px; border: none; padding: 0; margin: 10px 0; }
  .browser-card, .profile-card {
    display: flex; flex-direction: column; gap: 6px; padding: 12px; border-radius: 10px;
    border: 1px solid var(--border-soft); background: var(--panel-2);
  }
  .browser-card { cursor: pointer; }
  .browser-card.selected, .profile-card.selected { border-color: var(--gold); box-shadow: 0 0 0 1px var(--gold); }
  .dropzone {
    border: 2px dashed rgba(212,168,83,0.45); border-radius: 12px; padding: 24px 16px; text-align: center;
    background: rgba(17,122,202,0.06); cursor: pointer; transition: border-color 0.15s, background 0.15s;
  }
  .dropzone.dragover { border-color: var(--cyan); background: rgba(56,189,248,0.14); }
  .theater .rail.left, .theater .rail.right, .theater .splitter { display: none !important; }
  .exit-fs-btn { display: none; }
  .is-fullscreen .exit-fs-btn { display: inline-flex; }
  .modal-backdrop { position: fixed; inset: 0; background: rgba(8,16,28,0.75); display: none; align-items: center; justify-content: center; z-index: 9000; }
  .modal-backdrop.show { display: flex; }
  .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0; }
  @media (max-width: 820px) {
    html, body { height: auto; min-height: 100%; overflow-y: auto; overflow-x: hidden; }
    .app-shell { width: 100%; height: auto; min-height: 100dvh; }
    .topbar { height: auto; flex-wrap: wrap; padding: 10px 12px; gap: 8px; }
    .toolbar { flex-wrap: wrap; width: 100%; max-inline-size: 100%; }
    .toolbar select { max-width: 100%; flex: 1 1 140px; }
    .workspace { flex-direction: column; overflow: visible; }
    .splitter { display: none !important; }
    .rail.left, .rail.right { width: 100% !important; max-inline-size: 100%; border: none; border-bottom: 1px solid var(--border-soft); overflow: visible; }
    .main-pane, .main-scroll { overflow: visible; padding: 12px; max-inline-size: 100%; }
    table { display: block; overflow-x: auto; max-width: 100%; }
  }
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="app-shell" id="appShell">
  <header class="topbar">
    <div class="brand">
      <img src="/assets/logo.png" alt="Roshi Chase" />
      <h1>Roshi's Chase Bank MCP</h1>
      <span class="pill ro">READ-ONLY</span>
      <span class="pill" id="hostModePill">LOCAL ONLY</span>
    </div>
    <div class="toolbar">
      <label class="sr-only" for="profileSelect">Active Chase Login Profile</label>
      <select id="profileSelect" title="Active Chase Login Profile"></select>
      <button id="btnQuickSync" class="primary">Sync Selected</button>
      <button id="btnSyncAll" class="gold">Sync All Logins</button>
      <button id="btnToggleLeft" title="Toggle Left Rail">◧</button>
      <button id="btnToggleRight" title="Toggle Inspector Rail">◨</button>
      <button id="btnTheater" title="Theater Mode (T)">Theater</button>
      <button id="btnFullscreen" title="Fullscreen Mode (F)">Fullscreen</button>
      <button id="btnExitFs" class="gold exit-fs-btn">Exit Fullscreen (Esc)</button>
      <button id="btnInstallApp" class="gold" style="display:none;">Install App</button>
    </div>
  </header>

  <div class="workspace">
    <aside class="rail left" id="leftRail">
      <div class="rail-scroll">
        <div class="nav-group-title">Workspace</div>
        <button class="nav-item active" data-tab="overview"><span>Overview &amp; Vault</span></button>
        <button class="nav-item" data-tab="transactions"><span>Transactions &amp; Search</span><span class="badge" id="navTxCount">0</span></button>
        <button class="nav-item" data-tab="zelle"><span>Zelle Activity</span><span class="badge zelle" id="navZelleCount">0</span></button>
        <button class="nav-item" data-tab="documents"><span>Statements &amp; Checks</span><span class="badge statement" id="navDocCount">0</span></button>
        <button class="nav-item" data-tab="forensics"><span>Pre-Lockout Forensics</span><span class="badge warn" id="navForensicsCount">0</span></button>
        <button class="nav-item" data-tab="io"><span>Import &amp; Export Bundles</span></button>
        <button class="nav-item" data-tab="setup"><span>Accounts, Chrome &amp; Hosting</span><span class="badge" id="navProfCount">1</span></button>

        <div class="nav-group-title"><span>Chase Accounts</span><button style="padding:2px 6px;font-size:11px;" onclick="switchTab('setup')">+ Add</button></div>
        <div id="sidebarAccounts"><div class="kpi-sub" style="padding:6px;">No accounts synced yet.</div></div>
      </div>
    </aside>
    <div class="splitter" id="leftSplitter" title="Drag to resize · Double-click to reset"></div>

    <main class="main-pane" id="main-content" tabindex="-1">
      <div id="a11yStatus" class="sr-only" role="status" aria-live="polite"></div>
      <div class="live-banner" id="liveBanner" role="status" aria-live="polite"></div>
      <div class="main-scroll" id="mainContent"></div>
    </main>

    <div class="splitter" id="rightSplitter" title="Drag to resize · Double-click to reset"></div>
    <aside class="rail right" id="rightRail">
      <div class="rail-scroll" id="inspectorPane">
        <div class="card">
          <h3>Inspector</h3>
          <p class="kpi-sub">Click any transaction, Zelle payment, or archived PDF/check to inspect full metadata and SHA-256 chain-of-custody hashes.</p>
        </div>
      </div>
    </aside>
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
  profileFilter: "", // "" = All Chase Logins, or specific profile_id
  accountFilter: "",
  stats: null,
  profiles: [],
  chromeProfiles: [],
  accounts: [],
  transactions: [],
  zelle: [],
  documents: [],
  browsers: null,
  hosting: null,
  policy: null,
  syncJob: null,
  showSyncLog: true,
  pollTimer: null,
  txQuery: "",
  startDate: "",
  endDate: "",
  txType: "",
  deferredPrompt: null
};

const isCanonicalOrigin = () =>
  window.location.protocol === "https:" && window.location.hostname.toLowerCase() === "roshi.chase.local";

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
      const def = side === "left" ? 274 : 344;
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

function renderLiveBanner() {
  const box = document.getElementById("liveBanner");
  const job = STATE.syncJob;
  if (!job || job.status === "idle") {
    box.className = "live-banner";
    box.innerHTML = "";
    return;
  }
  const running = !!job.running;
  const st = job.status || "idle";
  let cls = "live-banner show";
  let pillCls = "pill ro";
  if (st === "completed") { cls += " ok"; pillCls = "pill ok"; }
  else if (st === "needs_login" || st === "no_data_captured" || st === "cancelled") { cls += " warn"; pillCls = "pill warn"; }
  else if (st === "error" || st === "cdp_unavailable" || st === "cdp_rejected_or_403") { cls += " err"; pillCls = "pill err"; }
  box.className = cls;

  const c = job.counts || {};
  const countsHtml = `<span class="mono" style="color:var(--muted);">Accts: <strong style="color:var(--text);">${c.accounts_synced ?? 0}</strong> · Tx: <strong style="color:var(--text);">${c.transactions_added ?? 0}</strong> · Zelle: <strong style="color:var(--text);">${c.zelle_synced ?? 0}</strong> · Docs: <strong style="color:var(--text);">${c.documents_archived ?? 0}</strong></span>`;
  const moku = running
    ? `<div class="moku-mini"><img class="mb" src="/assets/mokugyo.png" alt="" /><img class="mm" src="/assets/mokugyo-mallet.png" alt="" /></div>`
    : "";

  let actions = "";
  if (running) {
    actions = `<button class="danger" onclick="cancelLiveSync()">Cancel Sync</button>`;
  } else {
    if (st === "needs_login" || st === "no_data_captured") {
      actions += `<button class="primary" onclick="openChaseInChrome()">Open Chase in Chrome</button>`;
      actions += `<button class="gold" onclick="runLiveSync(true)">Retry Sync</button>`;
      actions += `<button onclick="switchTab('io')">Import CSV/PDF Instead</button>`;
    } else if (st === "needs_remote_debugging_toggle" || st === "cdp_rejected_or_403" || st === "cdp_unavailable") {
      actions += `<button class="primary" onclick="openRemoteDebug()">Open Remote Debugging</button>`;
      actions += `<button class="gold" onclick="runLiveSync(true)">Retry Sync</button>`;
    }
    actions += `<button onclick="dismissLiveBanner()">Dismiss</button>`;
  }

  const events = job.events || [];
  const logHtml = STATE.showSyncLog && events.length
    ? `<div class="live-log">${events.map(ev => `<div><span style="color:var(--gold);">[${esc((ev.ts||"").slice(11,19))}]</span> <span style="color:var(--cyan);">${esc(ev.stage)}</span> — ${esc(ev.message)}</div>`).join("")}</div>`
    : "";

  box.innerHTML = `
    <div class="live-row">
      <div class="live-left">
        ${moku}
        <span class="${pillCls}">${esc(st.toUpperCase().replace(/_/g, " "))}</span>
        <div style="min-width:0;">
          <div style="font-weight:600;">${esc(job.message || "Working…")}</div>
          ${countsHtml}
        </div>
      </div>
      <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
        <button onclick="toggleSyncLog()">${STATE.showSyncLog ? "Hide Log" : "Show Log (" + events.length + ")"}</button>
        ${actions}
      </div>
    </div>
    ${logHtml}`;
}

window.toggleSyncLog = () => { STATE.showSyncLog = !STATE.showSyncLog; renderLiveBanner(); };
window.dismissLiveBanner = () => { STATE.syncJob = null; renderLiveBanner(); };

function startSyncPolling() {
  if (STATE.pollTimer) clearInterval(STATE.pollTimer);
  STATE.pollTimer = setInterval(async () => {
    const snap = await api("/api/v1/sync/status");
    STATE.syncJob = snap;
    renderLiveBanner();
    if (!snap.running) {
      clearInterval(STATE.pollTimer);
      STATE.pollTimer = null;
      if (snap.result) inspectItem("Last Sync Result", snap.result);
      await refreshAll();
    }
  }, 750);
}

async function refreshAll() {
  const profQs = STATE.profileFilter ? ("?profile_label=" + encodeURIComponent(STATE.profileFilter)) : "";
  const [st, pr, ac, br, ho, po, sj] = await Promise.all([
    api("/api/v1/status"),
    api("/api/v1/profiles"),
    api("/api/v1/accounts" + profQs),
    api("/api/v1/auth/browsers"),
    api("/api/v1/hosting"),
    api("/api/v1/policy"),
    api("/api/v1/sync/status")
  ]);
  STATE.stats = st;
  STATE.profiles = pr.profiles || [];
  STATE.chromeProfiles = pr.chrome_profiles || [];
  STATE.accounts = ac.accounts || [];
  STATE.browsers = br;
  STATE.hosting = ho;
  STATE.policy = po;
  if (sj && sj.status && sj.status !== "idle") {
    STATE.syncJob = sj;
    if (sj.running && !STATE.pollTimer) startSyncPolling();
  }

  document.getElementById("navTxCount").textContent = st.vault?.transactions_count ?? 0;
  document.getElementById("navZelleCount").textContent = st.vault?.zelle_count ?? 0;
  document.getElementById("navDocCount").textContent = st.vault?.documents_count ?? 0;
  document.getElementById("navProfCount").textContent = STATE.profiles.length;
  const pill = document.getElementById("hostModePill");
  pill.textContent = (ho.mode === "intranet") ? "INTRANET (LAN)" : "LOCAL ONLY";
  pill.className = "pill " + (ho.mode === "intranet" ? "ok" : "");

  renderProfileSelector();
  renderSidebarAccounts();
  renderLiveBanner();
  await loadTabData();
}

function renderProfileSelector() {
  const sel = document.getElementById("profileSelect");
  let opts = `<option value="">All Chase Logins (${STATE.profiles.length})</option>`;
  for (const p of STATE.profiles) {
    const selected = STATE.profileFilter === p.profile_id ? "selected" : "";
    opts += `<option value="${esc(p.profile_id)}" ${selected}>${esc(p.label)} (${esc(p.account_scope)})${p.is_default ? " ★" : ""}</option>`;
  }
  sel.innerHTML = opts;
  sel.onchange = async () => {
    STATE.profileFilter = sel.value;
    STATE.accountFilter = "";
    await refreshAll();
  };
}

function renderSidebarAccounts() {
  const host = document.getElementById("sidebarAccounts");
  if (!STATE.accounts.length) {
    host.innerHTML = `<div class="kpi-sub" style="padding:6px;">No accounts archived yet. Sign into Chase in Chrome and click <strong>Sync</strong>, or drop a Chase CSV/QFX/PDF in <strong>Import</strong>.</div>`;
    return;
  }
  const allActive = !STATE.accountFilter ? "active" : "";
  let html = `<button class="nav-item ${allActive}" onclick="setAccountFilter('')"><span>All Accounts</span><span class="badge">${STATE.accounts.length}</span></button>`;
  const grouped = {};
  for (const a of STATE.accounts) {
    const grp = a.profile_label || "default";
    (grouped[grp] = grouped[grp] || []).push(a);
  }
  for (const [grp, list] of Object.entries(grouped)) {
    const pObj = STATE.profiles.find(x => x.profile_id === grp);
    html += `<div style="font-size:11px;color:var(--gold);padding:6px 6px 2px;font-weight:700;">${esc(pObj ? pObj.label : grp)}</div>`;
    for (const a of list) {
      const act = STATE.accountFilter === a.account_key ? "active" : "";
      html += `<button class="nav-item ${act}" onclick="setAccountFilter('${esc(a.account_key)}')">
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(a.account_name)}<br><small style="color:var(--muted);">${esc(a.mask_display || a.account_type)}</small></span>
        <span class="mono" style="color:var(--gold);">${fmtMoney(a.current_balance)}</span>
      </button>`;
    }
  }
  host.innerHTML = html;
}

window.switchTab = async (tabName) => {
  STATE.tab = tabName;
  document.querySelectorAll(".nav-item[data-tab]").forEach(b => b.classList.toggle("active", b.dataset.tab === tabName));
  await loadTabData();
};

window.setAccountFilter = async (k) => {
  STATE.accountFilter = k;
  renderSidebarAccounts();
  await loadTabData();
};

async function loadTabData() {
  const qs = new URLSearchParams();
  if (STATE.profileFilter) qs.set("profile_label", STATE.profileFilter);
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
  if (STATE.tab === "forensics" || STATE.tab === "overview") {
    STATE.forensics = await api("/api/v1/forensics/summary?" + qs.toString());
    const navFc = document.getElementById("navForensicsCount");
    if (navFc && STATE.forensics?.summary) {
      const fCount = (STATE.forensics.summary.rapid_drain_flags || 0) + (STATE.forensics.summary.missing_check_images_count || 0) + (STATE.forensics.summary.statement_gap_months_total || 0);
      navFc.textContent = String(fCount);
    }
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
        <div class="card"><h3>Accounts</h3><div class="kpi-val">${STATE.accounts.length}</div><div class="kpi-sub">${STATE.profiles.length} Chase login profile(s)</div></div>
        <div class="card"><h3>Transactions</h3><div class="kpi-val">${v.transactions_count ?? 0}</div><div class="kpi-sub">${esc(v.earliest_transaction_date || "—")} → ${esc(v.latest_transaction_date || "—")}</div></div>
        <div class="card"><h3>Zelle Activity</h3><div class="kpi-val">${v.zelle_count ?? 0}</div><div class="kpi-sub">Sent ${fmtMoney(STATE.zelleTotals?.sent_usd)} · Recv ${fmtMoney(STATE.zelleTotals?.received_usd)}</div></div>
        <div class="card"><h3>Archived Docs</h3><div class="kpi-val">${v.documents_count ?? 0}</div><div class="kpi-sub">SHA-256 PDFs, Checks &amp; Receipts</div></div>
      </div>
      <div class="card" style="margin-bottom:14px;">
        <h3>All-Time or Custom Date-Range Sync &amp; Archive</h3>
        <div class="filter-bar" style="margin:8px 0 0;border:none;padding:0;background:transparent;">
          <label>Start: <input type="date" id="ovStart" value="${esc(STATE.startDate)}" /></label>
          <label>End: <input type="date" id="ovEnd" value="${esc(STATE.endDate)}" /></label>
          <button class="primary" onclick="runLiveSync(false)">Sync Selected Range</button>
          <button class="gold" onclick="runLiveSync(true)">Sync All-Time (Live Chrome)</button>
          <button onclick="openChaseInChrome()">Open Chase in Chrome</button>
          <button onclick="switchTab('io')">Drag &amp; Drop CSV / PDF</button>
          <button onclick="runExportBundle()">Export Archive Bundle</button>
        </div>
        <p class="kpi-sub" style="margin-top:10px;">Strictly <strong>read-only</strong>: syncs live progress in the top bar without blocking the UI. Vault: <span class="mono">${esc(v.vault_dir || "")}</span></p>
      </div>
      <div class="card">
        <h3>Recent Vault Activity</h3>
        ${renderTxTable(STATE.transactions.slice(0, 20))}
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
        <h3>SHA-256 Document, Statement &amp; Check Vault (${STATE.documents.length})</h3>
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

  if (STATE.tab === "forensics") {
    const fr = STATE.forensics || {};
    const fs = fr.summary || {};
    const drains = fr.rapid_drains || [];
    const missChecks = fr.missing_check_images || [];
    const stmtGaps = fr.statement_gaps || [];
    const checklist = fr.pre_lockout_checklist || [];
    el.innerHTML = `
      <div class="grid-kpi">
        <div class="card"><h3>Rapid Drains</h3><div class="kpi-val">${fs.rapid_drain_flags ?? 0}</div><div class="kpi-sub">Flags >= $${esc(fr.scope?.large_tx_threshold_usd ?? 500)} or >=35% drop</div></div>
        <div class="card"><h3>Missing Checks</h3><div class="kpi-val">${fs.missing_check_images_count ?? 0}</div><div class="kpi-sub">Check rows without check images</div></div>
        <div class="card"><h3>Statement Gaps</h3><div class="kpi-val">${fs.statement_gap_months_total ?? 0}</div><div class="kpi-sub">Ledger months without PDF statements</div></div>
        <div class="card"><h3>SHA-256 Chain</h3><div class="kpi-val">${fs.chain_valid === false ? "ALERT" : "VALID"}</div><div class="kpi-sub">${fr.integrity?.verified_count ?? 0}/${fr.integrity?.total_documents ?? 0} files verified</div></div>
      </div>
      <div class="card" style="margin-bottom:14px;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
          <h3 style="margin:0;">Pre-Lockout Preservation Checklist</h3>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button onclick="runIntegrityVerify()">Verify SHA-256 Integrity</button>
            <button class="gold" onclick="runForensicDossierExport()">Export Forensic Dossier</button>
          </div>
        </div>
        ${checklist.map(c => `<div style="padding:5px 0;border-bottom:1px solid rgba(148,163,184,0.08);"><span class="pill ${c.ok?'ok':'warn'}">${c.ok?'OK':'ACTION NEEDED'}</span> <strong>${esc(c.label)}</strong> <span class="kpi-sub">${esc(c.detail)}</span></div>`).join("")}
        <div id="forensicsMsg" class="kpi-sub" style="margin-top:8px;"></div>
      </div>
      <div class="card" style="margin-bottom:14px;">
        <h3>Flagged Rapid Drains &amp; Large Outflows (${drains.length})</h3>
        <table>
          <thead><tr><th>Date</th><th>Account</th><th>Type</th><th>Description</th><th>Flags</th><th style="text-align:right;">Amount</th></tr></thead>
          <tbody>
            ${drains.length ? drains.slice(0, 50).map(r => `<tr><td class="mono">${esc(r.posting_date)}</td><td class="mono">${esc(r.account_key)}</td><td><span class="badge">${esc(r.tx_type)}</span></td><td>${esc((r.description||"").slice(0,65))}</td><td class="mono">${esc((r.reasons||[]).join(", "))}</td><td style="text-align:right;">${fmtMoney(r.amount)}</td></tr>`).join("") : `<tr><td colspan="6" class="kpi-sub">No rapid drains flagged for this filter.</td></tr>`}
          </tbody>
        </table>
      </div>
      <div class="card">
        <h3>Missing Check Images (${missChecks.length}) &amp; Statement Month Gaps (${stmtGaps.length})</h3>
        <table>
          <thead><tr><th>Account</th><th>Issue Type</th><th>Period / Check #</th><th>Detail</th></tr></thead>
          <tbody>
            ${(missChecks.length || stmtGaps.length) ? [
              ...missChecks.map(c => `<tr><td class="mono">${esc(c.account_key)}</td><td><span class="badge check">missing_check_img</span></td><td class="mono">#${esc(c.check_number)} (${esc(c.posting_date)})</td><td>${esc(c.description || "")} (${fmtMoney(c.amount)})</td></tr>`),
              ...stmtGaps.map(g => `<tr><td class="mono">${esc(g.account_key)}</td><td><span class="badge statement">missing_pdf_months</span></td><td class="mono">${esc(g.ledger_start)} -> ${esc(g.ledger_end)}</td><td class="mono">${esc((g.missing_statement_months||[]).join(", "))}</td></tr>`)
            ].join("") : `<tr><td colspan="4" class="kpi-sub">No missing check images or statement month gaps detected.</td></tr>`}
          </tbody>
        </table>
      </div>`;
    return;
  }

  if (STATE.tab === "io") {
    el.innerHTML = `
      <div class="card" style="margin-bottom:14px;">
        <h3>Drag &amp; Drop Multi-Bank Files (Chase, BofA, Wells Fargo, Citi, Capital One, Venmo CSV/QFX/OFX, PDFs, Check Scans)</h3>
        <div class="dropzone" id="dropZone" onclick="document.getElementById('filePicker').click()">
          <div style="font-size:15px;font-weight:700;color:var(--gold);">Drop Multi-Bank CSV, QFX/OFX, PDF Statements, or Check Images Here</div>
          <div class="kpi-sub" style="margin-top:4px;">Or click to browse files · Imports straight into profile: <strong>${esc(STATE.profileFilter || "default")}</strong></div>
          <input type="file" id="filePicker" multiple accept=".csv,.qfx,.ofx,.pdf,.png,.jpg,.jpeg,.webp" style="display:none;" />
        </div>
        <div class="filter-bar" style="border:none;padding:0;background:transparent;margin-top:12px;">
          <input id="impPath" placeholder="Or paste a local folder/file path (e.g. C:\\Users\\...\\Downloads\\Chase)" style="flex:1 1 320px;" />
          <button class="primary" onclick="runOfflineImport()">Import Local Path</button>
        </div>
        <div id="impResult" class="kpi-sub" style="margin-top:8px;"></div>
      </div>
      <div class="card">
        <h3>Export Local Archive &amp; Payment-Proof Bundle</h3>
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
    bindDropzone();
    return;
  }

  if (STATE.tab === "setup") {
    const browsers = STATE.browsers?.browsers || [];
    const pref = STATE.browsers?.preferred_browser || "chrome";
    el.innerHTML = `
      <div class="card" style="margin-bottom:14px;">
        <h3>Multi-Account Chase Login Profiles (${STATE.profiles.length})</h3>
        <p class="kpi-sub">Manage multiple Chase logins (Personal, Business, Joint) mapped to separate Chrome profiles. Passwords are NEVER stored.</p>
        <div class="profile-grid">
          ${STATE.profiles.map(p => `
            <div class="profile-card ${p.is_default ? 'selected' : ''}">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
                <strong>${esc(p.label)}</strong>
                ${p.is_default ? '<span class="pill ok">Default</span>' : `<span class="badge">${esc(p.account_scope)}</span>`}
              </div>
              <div class="kpi-sub mono">id: ${esc(p.profile_id)} · browser: ${esc(p.browser)}</div>
              <div class="kpi-sub">Chrome Profile: <strong>${esc(p.profile_directory || "Active / Default")}</strong>${p.account_hint ? ` · ${esc(p.account_hint)}` : ""}</div>
              <div class="kpi-sub">Last synced: ${esc(p.last_synced_at ? p.last_synced_at.slice(0,19).replace("T"," ") : "Never")}</div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;">
                <button class="primary" onclick="runProfileSync('${esc(p.profile_id)}')">Sync</button>
                <button onclick="openChaseInChrome('${esc(p.profile_id)}')">Open Chase</button>
                ${!p.is_default ? `<button onclick="setDefaultProfile('${esc(p.profile_id)}')">Set Default</button>` : ""}
                ${STATE.profiles.length > 1 ? `<button class="danger" onclick="removeProfile('${esc(p.profile_id)}')">Remove</button>` : ""}
              </div>
            </div>`).join("")}
        </div>
        <div class="filter-bar" style="margin-top:12px;margin-bottom:0;">
          <input id="newProfLabel" placeholder="Profile Name (e.g. Business Chase)" style="flex:1 1 180px;" />
          <select id="newProfScope">
            <option value="personal">Personal</option>
            <option value="business">Business</option>
            <option value="joint">Joint</option>
            <option value="trust">Trust</option>
          </select>
          <select id="newProfChromeDir">
            <option value="">Auto / Active Chrome Profile</option>
            ${STATE.chromeProfiles.map(cp => `<option value="${esc(cp.profile_directory)}">${esc(cp.display_name || cp.profile_directory)}${cp.email ? ' (' + esc(cp.email) + ')' : ''}</option>`).join("")}
          </select>
          <input id="newProfHint" placeholder="Optional email/hint" style="width:170px;" />
          <button class="gold" onclick="addChaseProfile()">+ Add Chase Login</button>
        </div>
      </div>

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
          <button class="primary" onclick="testLiveConnect()">Test Live ${esc((browsers.find(x=>x.id===pref)?.name)||"Chrome")} Connection</button>
          <button onclick="openRemoteDebug()">Open Remote Debugging Page</button>
        </div>
        <div id="setupMsg" class="kpi-sub" style="margin-top:8px;"></div>
      </div>

      <div class="card">
        <h3>Hosting &amp; Local-First Security</h3>
        <p class="kpi-sub">Canonical URL: <strong>${esc(STATE.hosting?.canonical_url || "https://roshi.chase.local/")}</strong> · Mode: <strong>${esc(STATE.hosting?.mode || "local_only")}</strong> · Read-Only Lock: <strong>ENFORCED</strong></p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button onclick="toggleIntranet(false)">Local Only (127.0.0.1)</button>
          <button class="gold" onclick="toggleIntranet(true)">Enable Authenticated Intranet (LAN)</button>
        </div>
      </div>`;
  }
}

function bindDropzone() {
  const dz = document.getElementById("dropZone");
  const fp = document.getElementById("filePicker");
  if (!dz || !fp) return;
  dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("dragover"); };
  dz.ondragleave = () => dz.classList.remove("dragover");
  dz.ondrop = async (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer?.files?.length) await uploadDroppedFiles(e.dataTransfer.files);
  };
  fp.onchange = async () => {
    if (fp.files?.length) await uploadDroppedFiles(fp.files);
    fp.value = "";
  };
}

async function uploadDroppedFiles(fileList) {
  const out = document.getElementById("impResult");
  const filesPayload = [];
  if (out) out.textContent = `Reading ${fileList.length} file(s)…`;
  for (const f of Array.from(fileList)) {
    const buf = await f.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    filesPayload.push({ filename: f.name, content_b64: btoa(bin) });
  }
  const res = await api("/api/v1/import/upload", {
    method: "POST",
    body: JSON.stringify({ profile_label: STATE.profileFilter || "default", files: filesPayload })
  });
  STATE.syncJob = {
    running: false,
    status: res.errors?.length ? "completed_with_errors" : "completed",
    message: `Imported ${res.files_scanned || 0} file(s): ${res.transactions_added || 0} new transaction(s), ${res.transactions_updated || 0} updated, ${res.documents_archived || 0} doc(s) archived.`,
    counts: {
      accounts_synced: STATE.accounts.length,
      transactions_added: res.transactions_added || 0,
      zelle_synced: 0,
      documents_archived: res.documents_archived || 0
    },
    events: []
  };
  if (out) out.textContent = STATE.syncJob.message;
  inspectItem("Offline Upload Result", res);
  renderLiveBanner();
  await refreshAll();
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

window.runLiveSync = async (allTime, overrideProfile = null) => {
  const s = allTime ? "" : (document.getElementById("ovStart")?.value || STATE.startDate);
  const e = allTime ? "" : (document.getElementById("ovEnd")?.value || STATE.endDate);
  const pid = overrideProfile !== null ? overrideProfile : (STATE.profileFilter || "");
  STATE.showSyncLog = true;
  const snap = await api("/api/v1/sync", {
    method: "POST",
    body: JSON.stringify({ profile_id: pid, start_date: s, end_date: e, account_filter: STATE.accountFilter })
  });
  STATE.syncJob = snap;
  renderLiveBanner();
  if (snap.running) startSyncPolling();
};
window.runProfileSync = (pid) => runLiveSync(true, pid);
window.cancelLiveSync = async () => {
  STATE.syncJob = await api("/api/v1/sync/cancel", { method: "POST", body: "{}" });
  renderLiveBanner();
};
window.openChaseInChrome = async (pid = "") => {
  const res = await api("/api/v1/auth/open-chase", { method: "POST", body: JSON.stringify({ profile_id: pid || STATE.profileFilter }) });
  STATE.syncJob = {
    running: false,
    status: "needs_login",
    message: `Opened Chase Online in ${res.browser_id || "Chrome"}${res.profile_directory ? " (" + res.profile_directory + ")" : ""}. Sign in natively, then click Retry Sync.`,
    counts: {},
    events: []
  };
  renderLiveBanner();
};

window.addChaseProfile = async () => {
  const label = (document.getElementById("newProfLabel")?.value || "").trim();
  if (!label) return;
  await api("/api/v1/profiles", {
    method: "POST",
    body: JSON.stringify({
      action: "upsert",
      label,
      account_scope: document.getElementById("newProfScope")?.value || "personal",
      profile_directory: document.getElementById("newProfChromeDir")?.value || "",
      account_hint: (document.getElementById("newProfHint")?.value || "").trim()
    })
  });
  await refreshAll();
};
window.setDefaultProfile = async (pid) => {
  await api("/api/v1/profiles", { method: "POST", body: JSON.stringify({ action: "set_default", profile_id: pid }) });
  await refreshAll();
};
window.removeProfile = async (pid) => {
  await api("/api/v1/profiles", { method: "POST", body: JSON.stringify({ action: "remove", profile_id: pid }) });
  if (STATE.profileFilter === pid) STATE.profileFilter = "";
  await refreshAll();
};

window.runForensicDossierExport = async () => {
  const res = await api("/api/v1/forensics/export", {
    method: "POST",
    body: JSON.stringify({
      scope_label: "forensic_dossier",
      profile_label: STATE.profileFilter,
      account_key: STATE.accountFilter,
      start_date: STATE.startDate,
      end_date: STATE.endDate
    })
  });
  const msg = res.error ? ("Error: " + res.error) : ("Forensic dossier exported: " + res.forensic_report_path);
  const el = document.getElementById("forensicsMsg");
  if (el) el.textContent = msg;
  const st = document.getElementById("a11yStatus");
  if (st) st.textContent = msg;
  inspectItem("Forensic Dossier Exported", res);
};
window.runIntegrityVerify = async () => {
  const res = await api("/api/v1/forensics/verify");
  const msg = res.chain_valid
    ? ("SHA-256 Chain VALID: " + res.verified_count + "/" + res.total_documents + " archived files verified.")
    : ("Integrity ALERT: missing=" + (res.missing_files||[]).length + ", mismatched=" + (res.mismatched_hashes||[]).length);
  const el = document.getElementById("forensicsMsg");
  if (el) el.textContent = msg;
  const st = document.getElementById("a11yStatus");
  if (st) st.textContent = msg;
  inspectItem("SHA-256 Chain-of-Custody Audit", res);
};
window.runOfflineImport = async () => {
  const p = document.getElementById("impPath").value.trim();
  if (!p) return;
  const res = await api("/api/v1/import", {
    method: "POST",
    body: JSON.stringify({ path: p, profile_label: STATE.profileFilter || "default" })
  });
  const msg = res.error
    ? `Import error: ${res.error}`
    : `Imported ${res.files_scanned || 0} file(s): ${res.transactions_added || 0} new tx, ${res.documents_archived || 0} docs.`;
  document.getElementById("impResult").textContent = msg;
  STATE.syncJob = { running: false, status: res.error ? "error" : "completed", message: msg, counts: { transactions_added: res.transactions_added || 0, documents_archived: res.documents_archived || 0 }, events: [] };
  renderLiveBanner();
  inspectItem("Import Result", res);
  await refreshAll();
};

window.runExportBundle = async (txType = "") => {
  const res = await api("/api/v1/export", {
    method: "POST",
    body: JSON.stringify({
      scope_label: txType ? `chase_${txType}` : "chase_archive",
      profile_label: STATE.profileFilter,
      start_date: STATE.startDate,
      end_date: STATE.endDate,
      account_key: STATE.accountFilter,
      query: STATE.txQuery,
      tx_type: txType
    })
  });
  STATE.syncJob = { running: false, status: "completed", message: `Exported SHA-256 archive bundle to ${res.bundle_dir || ""}`, counts: res.counts || {}, events: [] };
  renderLiveBanner();
  inspectItem("Exported Archive Bundle", res);
};

window.runCustomExport = async () => {
  const res = await api("/api/v1/export", {
    method: "POST",
    body: JSON.stringify({
      scope_label: document.getElementById("expLabel").value || "chase_archive",
      profile_label: STATE.profileFilter,
      start_date: document.getElementById("expStart").value,
      end_date: document.getElementById("expEnd").value,
      counterparty: document.getElementById("expCp").value,
      account_key: STATE.accountFilter
    })
  });
  document.getElementById("expResult").textContent = `Exported to: ${res.bundle_dir || ""}`;
  inspectItem("Exported Archive Bundle", res);
};

window.selectBrowser = async (id) => {
  if (STATE.browsers) STATE.browsers.preferred_browser = id;
  renderMain();
  await api("/api/v1/auth/browser", { method: "POST", body: JSON.stringify({ browser: id }) });
};
window.testLiveConnect = async () => {
  const res = await api("/api/v1/auth/connect", { method: "POST", body: JSON.stringify({ profile_id: STATE.profileFilter }) });
  const msgEl = document.getElementById("setupMsg");
  if (msgEl) msgEl.textContent = res.message || `Status: ${res.status}`;
  STATE.syncJob = { running: false, status: res.status || "connected", message: res.message || `Connection status: ${res.status}`, counts: { accounts_synced: res.detected_accounts_count || 0 }, events: [] };
  renderLiveBanner();
  inspectItem("Live Chrome Connection", res);
  await refreshAll();
};
window.openRemoteDebug = async () => {
  const res = await api("/api/v1/auth/open-remote-debugging", { method: "POST", body: JSON.stringify({ force_open: true }) });
  const msgEl = document.getElementById("setupMsg");
  if (msgEl) msgEl.textContent = `Opened ${res.remote_debugging_url || "remote debugging"}`;
};
window.toggleIntranet = async (on) => {
  await api("/api/v1/hosting", { method: "POST", body: JSON.stringify({ action: on ? "enable_intranet" : "disable_intranet" }) });
  await refreshAll();
};

document.querySelectorAll(".nav-item[data-tab]").forEach(btn => {
  btn.onclick = () => switchTab(btn.dataset.tab);
});
document.getElementById("btnQuickSync").onclick = () => runLiveSync(true);
document.getElementById("btnSyncAll").onclick = () => runLiveSync(true, "all");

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

function syncChaseDashboardLocale() {
  try {
    const sp = new URLSearchParams(window.location.search).get("lang");
    const raw = sp || (navigator.languages && navigator.languages[0]) || navigator.language || "en";
    const loc = (typeof Intl !== "undefined" && Intl.Locale) ? new Intl.Locale(raw) : null;
    const base = loc ? loc.language : String(raw).split("-")[0].toLowerCase();
    document.documentElement.lang = sp ? raw : (base || "en");
    document.documentElement.dir = ["ar", "he", "fa", "ur"].includes(base) ? "rtl" : "ltr";
  } catch (_) {}
}

syncChaseDashboardLocale();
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
    profiles_store = ChaseProfileStore(vault.config_dir)
    job_mgr = get_sync_job_manager()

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

        def _read_json(self, max_bytes: int = 35_000_000) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, max_bytes))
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
                        "profiles_count": len(profiles_store.list_profiles()),
                        "connectors": list_connectors(),
                        "ecosystem": get_ecosystem_status(),
                    },
                )
            if path == "/api/v1/profiles":
                return self._send_json(
                    200,
                    {
                        "profiles": profiles_store.list_profiles(),
                        "chrome_profiles": profiles_store.discover_chrome_profiles("chrome"),
                    },
                )
            if path == "/api/v1/sync/status":
                return self._send_json(200, job_mgr.snapshot())
            if path == "/api/v1/accounts":
                return self._send_json(200, {"accounts": vault.list_accounts(profile_label=q("profile_label"))})
            if path == "/api/v1/transactions":
                return self._send_json(
                    200,
                    vault.search_transactions(
                        query=q("query"),
                        account_key=q("account_key"),
                        profile_label=q("profile_label"),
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
                        profile_label=q("profile_label"),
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
                        profile_label=q("profile_label"),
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
                        profile_label=q("profile_label"),
                        group_by=q("group_by", "month"),
                    ),
                )
            if path == "/api/v1/forensics/summary":
                thresh_raw = q("large_tx_threshold", "500") or "500"
                try:
                    thresh = float(thresh_raw)
                except ValueError:
                    thresh = 500.0
                return self._send_json(
                    200,
                    analyze_financial_forensics(
                        vault,
                        profile_label=q("profile_label"),
                        account_key=q("account_key"),
                        start_date=q("start_date"),
                        end_date=q("end_date"),
                        large_tx_threshold=thresh,
                    ),
                )
            if path == "/api/v1/forensics/verify":
                return self._send_json(200, verify_vault_integrity(vault, check_disk_files=True))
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

            if path == "/api/v1/profiles":
                if not self._require_loopback():
                    return
                act = str(body.get("action") or "upsert").strip().lower()
                try:
                    if act == "set_default":
                        return self._send_json(200, profiles_store.set_default(str(body.get("profile_id") or "")))
                    if act == "remove":
                        return self._send_json(200, profiles_store.remove_profile(str(body.get("profile_id") or "")))
                    return self._send_json(
                        200,
                        profiles_store.upsert_profile(
                            profile_id=str(body.get("profile_id") or ""),
                            label=str(body.get("label") or ""),
                            account_scope=str(body.get("account_scope") or "personal"),
                            browser=str(body.get("browser") or "chrome"),
                            profile_directory=str(body.get("profile_directory") or ""),
                            account_hint=str(body.get("account_hint") or ""),
                            notes=str(body.get("notes") or ""),
                            set_default=bool(body.get("set_default", False)),
                        ),
                    )
                except Exception as exc:
                    return self._send_json(400, {"error": str(exc)})

            if path == "/api/v1/sync":
                if not self._require_loopback():
                    return
                snap = job_mgr.start(
                    vault,
                    profile_id=str(body.get("profile_id") or ""),
                    scopes=body.get("scopes"),
                    start_date=str(body.get("start_date") or ""),
                    end_date=str(body.get("end_date") or ""),
                    account_filter=str(body.get("account_filter") or ""),
                    browser_id=str(body.get("browser") or ""),
                )
                return self._send_json(202, snap)
            if path == "/api/v1/sync/cancel":
                if not self._require_loopback():
                    return
                return self._send_json(200, job_mgr.cancel())
            if path == "/api/v1/import":
                if not self._require_loopback():
                    return
                try:
                    res = import_path(
                        vault,
                        str(body.get("path") or ""),
                        account_key=str(body.get("account_key") or ""),
                        account_name=str(body.get("account_name") or ""),
                        profile_label=str(body.get("profile_label") or "default"),
                    )
                    return self._send_json(200, res)
                except Exception as exc:
                    return self._send_json(400, {"error": str(exc)})
            if path == "/api/v1/import/upload":
                if not self._require_loopback():
                    return
                files_in = body.get("files") or []
                if not isinstance(files_in, list) or not files_in:
                    return self._send_json(400, {"error": "No files provided."})
                prof = str(body.get("profile_label") or "default")
                with tempfile.TemporaryDirectory(prefix="roshi_chase_upload_") as tmpd:
                    tmp_root = Path(tmpd)
                    for item in files_in[:50]:
                        if not isinstance(item, dict):
                            continue
                        fname = Path(str(item.get("filename") or "upload.bin")).name
                        b64 = str(item.get("content_b64") or "")
                        if not fname or not b64:
                            continue
                        try:
                            (tmp_root / fname).write_bytes(base64.b64decode(b64))
                        except Exception:
                            continue
                    res = import_path(vault, tmp_root, profile_label=prof)
                return self._send_json(200, res)
            if path == "/api/v1/export":
                res = vault.export_archive_bundle(
                    scope_label=str(body.get("scope_label") or "chase_archive"),
                    profile_label=str(body.get("profile_label") or ""),
                    start_date=str(body.get("start_date") or ""),
                    end_date=str(body.get("end_date") or ""),
                    account_key=str(body.get("account_key") or ""),
                    query=str(body.get("query") or ""),
                    counterparty=str(body.get("counterparty") or ""),
                    tx_type=str(body.get("tx_type") or ""),
                )
                return self._send_json(200, res)
            if path == "/api/v1/forensics/export":
                try:
                    thresh = float(body.get("large_tx_threshold") or 500.0)
                except (TypeError, ValueError):
                    thresh = 500.0
                res = export_forensic_dossier(
                    vault,
                    scope_label=str(body.get("scope_label") or "forensic_dossier"),
                    profile_label=str(body.get("profile_label") or ""),
                    account_key=str(body.get("account_key") or ""),
                    start_date=str(body.get("start_date") or ""),
                    end_date=str(body.get("end_date") or ""),
                    large_tx_threshold=thresh,
                )
                return self._send_json(200, res)
            if path == "/api/v1/auth/browser":
                if not self._require_loopback():
                    return
                saved = save_preferred_browser(str(body.get("browser") or "chrome"), vault.config_dir)
                return self._send_json(200, {"preferred_browser": saved})
            if path == "/api/v1/auth/open-chase":
                if not self._require_loopback():
                    return
                pid = str(body.get("profile_id") or "")
                try:
                    prof = profiles_store.get_profile(pid)
                except Exception:
                    prof = {"browser": "chrome", "profile_directory": "", "account_hint": ""}
                res = open_url_in_user_browser(
                    CHASE_HOME_URL,
                    browser_id=str(prof.get("browser") or "chrome"),
                    profile_directory=str(prof.get("profile_directory") or "") or None,
                    account_hint=str(prof.get("account_hint") or "") or None,
                )
                return self._send_json(200, res)
            if path == "/api/v1/auth/connect":
                if not self._require_loopback():
                    return
                res = connect_chase_browser(
                    profile_id=str(body.get("profile_id") or ""),
                    browser_id=str(body.get("browser") or ""),
                    vault=vault,
                )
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
