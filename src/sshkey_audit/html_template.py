"""Single-file Glass UI report page. No network requests: system fonts, inline CSS and JS."""

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SSH Key Audit</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c; --brass: #b98b3e;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .42);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f8a66; --good-bg: rgba(31, 154, 114, .14); --bad: #b93d25; --bad-bg: rgba(226, 88, 58, .14); --warn: #94590b; --warn-bg: rgba(200, 130, 20, .16);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: ui-monospace, "Cascadia Mono", "SF Mono", Menlo, Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --brass: #c9a052;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .45);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --brass: #c9a052;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .45);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num, code { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.01em }
code { font-size: 12px }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
.room .window { right: 9%; top: 11%; width: 24%; height: 34%; border-radius: 4px; background: linear-gradient(160deg, var(--glow), var(--wall-2)); opacity: .9 }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }
/* Subject object: a key rack on the wall */
.room .rack { left: 16%; top: 30%; width: 150px; height: 16px; border-radius: 8px; background: linear-gradient(180deg, var(--wood-2), var(--wood)) }
.room .key { top: calc(30% + 14px); width: 22px; height: 64px; background: radial-gradient(circle at 50% 11px, transparent 5px, var(--brass) 6px, var(--brass) 11px, transparent 12px), linear-gradient(90deg, transparent 8px, var(--brass) 8px, var(--brass) 14px, transparent 14px) 0 20px / 100% 44px no-repeat; opacity: .9 }
.room .k1 { left: calc(16% + 18px) } .room .k2 { left: calc(16% + 62px); transform: rotate(6deg) } .room .k3 { left: calc(16% + 106px); transform: rotate(-4deg) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px;
  padding-block: 18px 110px; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)) }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.theme { font: inherit; font-size: 12px; border: 0; cursor: pointer; padding: 6px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg) }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em; text-wrap: balance }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .55 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .78 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.high, .pill.bad { background: var(--bad-bg); color: var(--bad) }
.pill.medium, .pill.warn { background: var(--warn-bg); color: var(--warn) }
.pill.low { background: var(--card-hi); color: var(--ink) }
.pill.info, .pill.flat { background: var(--card); color: var(--ink-2) }
.pill.good { background: var(--good-bg); color: var(--good) }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 8px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 70ch }
.panel-card p:last-child { margin-bottom: 0 }
.row-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 14px }
.row-head h2 { margin: 0 }

.fc { display: grid; grid-template-columns: minmax(120px, 240px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 4px; align-items: center }
.fc .row { display: contents }
.fc .name { font-size: 13px; padding: 4px 0; min-width: 0 }
.fc .name small { display: block; font-size: 11px; color: var(--ink-3) }
.ftrack { position: relative; height: 24px; border-radius: 6px }
.ftrack::before { content: ""; position: absolute; inset: 10px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 6px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c); min-width: 3px }
.fc .val { font-size: 12px; white-space: nowrap; text-align: right }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
td.n, th.n { text-align: right; white-space: nowrap }
.scroll { overflow-x: auto }
.scroll table { min-width: 560px }
td .ev { color: var(--ink-2); font-size: 12.5px }
td .fix { color: var(--ink-3); font-size: 12px }
.fp { font-family: var(--f-num); font-size: 11.5px; word-break: break-all }

.controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px }
.seg { display: inline-flex; flex-wrap: wrap; gap: 2px; padding: 3px; border-radius: var(--r-pill); background: var(--card) }
.seg button { font: inherit; font-size: 12.5px; border: 0; background: transparent; color: var(--ink-2); padding: 6px 12px; border-radius: var(--r-pill); cursor: pointer }
.seg button[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg) }
.search { font: inherit; font-size: 13px; flex: 1; min-width: 180px; max-width: 360px; padding: 8px 14px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card-hi); color: var(--ink) }
.count { font-size: 12px; color: var(--ink-2) }

.matrix td, .matrix th { padding: 5px 6px; text-align: center }
.matrix th.k, .matrix td.k { text-align: left; min-width: 230px }
.matrix th.h { writing-mode: vertical-rl; transform: rotate(180deg); font-size: 11px; padding: 6px 2px; height: 88px; vertical-align: bottom }
.cell { display: inline-grid; place-items: center; min-width: 22px; height: 22px; border-radius: 6px; font-size: 11px; font-family: var(--f-num); background: var(--good-bg); color: var(--good) }
.cell.left { background: var(--bad-bg); color: var(--bad) }
.cell.unknown { background: var(--warn-bg); color: var(--warn) }
.legend { display: flex; gap: 14px; font-size: 12px; color: var(--ink-2); flex-wrap: wrap }
.legend span { display: inline-flex; align-items: center; gap: 6px }
.hint { font-size: 12px; color: var(--ink-3); margin: 10px 0 0 }
.steps { margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 6px; max-width: 72ch }

[data-tip] { cursor: help }
.i { flex: none; display: inline-grid; place-items: center; width: 15px; height: 15px; border-radius: 50%; font-size: 10px; font-weight: 700; line-height: 1; border: 1px solid currentColor; opacity: .7 }
.tip { position: fixed; z-index: 30; left: 0; top: 0; max-width: min(320px, calc(100vw - 24px)); padding: 11px 13px; border-radius: 14px;
  background: var(--solid); color: var(--solid-fg); font-size: 12.5px; line-height: 1.5; box-shadow: 0 14px 34px -10px var(--shadow);
  pointer-events: none; opacity: 0; transform: translateY(4px); transition: opacity .15s, transform .15s }
.tip.on { opacity: 1; transform: none }
.tip .t { display: block; font-weight: 600; margin-bottom: 3px }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: calc(16px + env(safe-area-inset-bottom, 0px));
  display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; transition: background .2s, color .2s; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible, input:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view { animation: none } .card, .tip, .dock button { transition: none } .card.lift:hover { transform: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } }
@media (max-width: 520px) { .who span { display: none } .fc { grid-template-columns: minmax(0, 1fr) auto } .fc .name { grid-column: 1 / -1 } .tile .big { font-size: 24px } .dock button { padding: 9px 10px; font-size: 12.5px } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="window"></i><i class="lamp"></i><i class="rack"></i><i class="key k1"></i><i class="key k2"></i><i class="key k3"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who" data-tip="who" tabindex="0"><b>SK</b><span>sshkey-audit</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="midline"></span></div>
    <span class="chip" data-tip="data" tabindex="0" id="chip"></span>
    <button class="theme" type="button" id="theme" aria-label="Switch light or dark theme">Theme</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="inventory">Key inventory</button>
  <button type="button" data-view="owners">Owners</button>
  <button type="button" data-view="certificates">Certificates</button>
</nav>
<div class="tip" id="tip" role="tooltip"></div>
<script id="data" type="application/json">__DATA__</script>
<script>
"use strict";
const D = JSON.parse(document.getElementById("data").textContent);
const SEV = ["high", "medium", "low", "info"];
const TIPS = {
  who: `<span class="t">sshkey-audit</span>Offline review of collected authorized_keys files, public keys and certificates. Nothing here touches a live host.`,
  data: `<span class="t">Where this comes from</span>Files under the scan root, read as of the date shown. Certificate signatures are parsed, not verified.`,
  sev: `<span class="t">Severity</span>High: act now (leavers, weak keys, unrestricted root, any-principal certs). Medium: fix soon. Low and info: hygiene and context.`,
  matrix: `<span class="t">Key by host</span>Each cell counts the accounts on that host that trust the key. Green: owner active. Amber: no roster owner. Red: owner has left.`,
  ca: `<span class="t">Trusted CAs</span>Lines with cert-authority let any certificate signed by that CA log in, limited only by principals= and from=.`,
  age: `<span class="t">Age</span>Days since the roster's added date for the key, when the roster has one.`
};
const stage = document.getElementById("stage"), tip = document.getElementById("tip");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const info = k => `<span class="i" data-tip="${k}" tabindex="0" aria-label="What does this mean?">?</span>`;
const short = fp => fp ? esc(fp.slice(0, 19)) + "&hellip;" : "";
const counts = D.counts;
document.getElementById("midline").textContent = `${D.stats.unique_keys} keys, ${D.stats.accounts} accounts, ${D.findings.length} findings`;
document.getElementById("chip").textContent = `${D.root}, as of ${D.as_of}`;

function bars(rows) {
  const max = Math.max(1, ...rows.map(r => r.v));
  return `<div class="fc">${rows.map(r => `<div class="row"><div class="name">${esc(r.n)}<small>${esc(r.s || "")}</small></div>
    <div class="ftrack"><i class="fill" style="width:${(r.v / max) * 100}%;--c:${r.c}"></i></div><div class="val num">${r.v}</div></div>`).join("")}</div>`;
}
const sevColor = s => s === "high" ? "var(--bad)" : s === "medium" ? "var(--warn)" : s === "low" ? "var(--ink-2)" : "var(--ink-3)";

function overview() {
  const byId = {};
  D.findings.forEach(f => { byId[f.id] = byId[f.id] || {n: f.id, s: f.title, v: 0, sev: f.severity}; byId[f.id].v++ });
  const top = Object.values(byId).filter(r => r.sev !== "info").sort((a, b) => b.v - a.v || SEV.indexOf(a.sev) - SEV.indexOf(b.sev) || a.n.localeCompare(b.n)).slice(0, 10).map(r => ({...r, c: sevColor(r.sev)}));
  const types = {};
  D.keys.forEach(k => { const t = k.label + (k.bits && k.label.startsWith("RSA") ? " " + k.bits : ""); types[t] = (types[t] || 0) + 1 });
  const weak = t => /^(DSA|RSA (\d{3}|1\d{3}|20\d\d))$/.test(t);
  const typeRows = Object.entries(types).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([n, v]) => ({n, v, c: weak(n) ? "var(--bad)" : "var(--good)"}));
  const left = D.keys.filter(k => k.status === "left").length, unknown = D.keys.filter(k => k.status === "unknown").length;
  return `<div class="head"><div><h1>SSH key audit</h1>
    <p class="sub">${D.stats.files} files and ${D.stats.lines} key lines across ${D.stats.hosts} hosts. ${counts.high} high findings, ${left} keys owned by people who have left, ${unknown} keys with no known owner.</p></div>
    <span class="tag">as of ${esc(D.as_of)}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">High findings</span><span class="big num">${counts.high}</span><span class="note">${counts.medium} medium, ${counts.low} low, ${counts.info} info</span></div>
    <div class="card lift tile"><span class="lbl">Unique keys</span><span class="big num">${D.stats.unique_keys}</span><span class="pill flat">${D.stats.accounts} accounts</span></div>
    <div class="card lift tile"><span class="lbl">Leaver keys</span><span class="big num">${left}</span><span class="pill ${left ? "bad" : "good"}">${left ? "remove these" : "none"}</span></div>
    <div class="card lift tile"><span class="lbl">Certificates / CAs</span><span class="big num">${D.stats.certificates}<small> / ${D.stats.trusted_cas}</small></span><span class="pill flat">signatures not verified</span></div>
  </div>
  <div class="grid2">
    <section class="card panel-card"><div class="row-head"><h2>Findings by severity ${info("sev")}</h2></div>
      ${bars(SEV.map(s => ({n: s, v: counts[s], c: sevColor(s)})))}
      <div class="row-head" style="margin-top:22px"><h2>Keys by type</h2><div class="legend"><span><i class="cell">&nbsp;</i>fine</span><span><i class="cell left">&nbsp;</i>weak</span></div></div>${bars(typeRows)}</section>
    <section class="card panel-card"><div class="row-head"><h2>Most common checks</h2><span class="note">high to low, info hidden</span></div>${bars(top)}</section>
  </div>
  <section class="card panel-card solid-read"><h2>What this covers</h2><ol class="steps">
    <li>authorized_keys grammar, key blobs, ssh-keygen style fingerprints, OpenSSH certificates.</li>
    <li>Weak key types, broken lines, sprawl, shared keys, leavers, unrestricted admin and service keys, stale expiry-time, trusted CAs, certificate validity.</li>
    <li>Offline only: no host is contacted, no signature is verified, sshd_config is out of scope.</li></ol></section>`;
}

let fSev = "all", fQ = "";
function findingRows() {
  const q = fQ.trim().toLowerCase();
  const rows = D.findings.filter(f => (fSev === "all" || f.severity === fSev) &&
    (!q || [f.id, f.title, f.host, f.user, f.evidence, f.fingerprint, f.source].join(" ").toLowerCase().includes(q)));
  document.getElementById("fcount").textContent = `${rows.length} of ${D.findings.length}`;
  document.getElementById("fbody").innerHTML = rows.map(f => `<tr>
    <td><span class="pill ${f.severity}">${f.severity}</span></td><td class="num">${esc(f.id)}</td>
    <td>${f.host === "*" ? "fleet-wide" : `${esc(f.host)}/${esc(f.user)}`}${f.line ? `<span class="num">:${f.line}</span>` : ""}</td>
    <td><b>${esc(f.title)}</b><div class="ev">${esc(f.evidence)}</div><div class="fix">Fix: ${esc(f.fix)}</div></td>
    <td class="fp" title="${esc(f.fingerprint)}">${short(f.fingerprint)}</td></tr>`).join("") || `<tr><td colspan="5">No findings match.</td></tr>`;
}
function findings() {
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Every check result with the line it came from and how to fix it.</p></div><span class="tag">${D.findings.length} total</span></div>
  <section class="card panel-card solid-read"><div class="controls">
    <div class="seg" role="group" aria-label="Severity filter">${["all", ...SEV].map(s => `<button type="button" data-sev="${s}" aria-pressed="${s === fSev}">${s}${s === "all" ? "" : ` <span class="num">${counts[s]}</span>`}</button>`).join("")}</div>
    <input class="search" id="fq" type="search" placeholder="Search host, user, check, fingerprint" aria-label="Search findings" value="${esc(fQ)}">
    <span class="count" id="fcount"></span></div>
  <div class="scroll"><table><thead><tr><th>Severity</th><th>Check</th><th>Where</th><th>What</th><th>Fingerprint</th></tr></thead><tbody id="fbody"></tbody></table></div></section>`;
}
function wireFindings() {
  findingRows();
  stage.querySelectorAll("[data-sev]").forEach(b => b.addEventListener("click", () => {
    fSev = b.dataset.sev; stage.querySelectorAll("[data-sev]").forEach(x => x.setAttribute("aria-pressed", x === b)); findingRows() }));
  document.getElementById("fq").addEventListener("input", e => { fQ = e.target.value; findingRows() });
}

let iQ = "";
function inventory() {
  const hosts = [...new Set(D.keys.flatMap(k => k.hosts))].sort();
  return `<div class="head"><div><h1>Key inventory</h1><p class="sub">One row per distinct key, one column per host. A key on many hosts or with no owner is where to start.</p></div><span class="tag">${D.keys.length} keys</span></div>
  <section class="card panel-card solid-read"><div class="row-head"><h2>Key by host ${info("matrix")}</h2>
    <div class="legend"><span><i class="cell">1</i>owner active</span><span><i class="cell unknown">1</i>no owner</span><span><i class="cell left">1</i>owner left</span></div></div>
    <div class="controls"><input class="search" id="iq" type="search" placeholder="Filter by owner, type, comment" aria-label="Filter keys" value="${esc(iQ)}"><span class="count" id="icount"></span></div>
    <div class="scroll"><table class="matrix"><thead><tr><th class="k">Key</th><th>Age ${info("age")}</th>${hosts.map(h => `<th class="h">${esc(h)}</th>`).join("")}</tr></thead><tbody id="ibody"></tbody></table></div></section>`;
}
function inventoryRows() {
  const hosts = [...new Set(D.keys.flatMap(k => k.hosts))].sort(), q = iQ.trim().toLowerCase();
  const rank = {left: 0, unknown: 1, active: 2};
  const rows = D.keys.filter(k => !q || [k.sha256, k.label, k.owners.join(" "), k.comments.join(" "), k.status].join(" ").toLowerCase().includes(q))
    .sort((a, b) => b.deployments.length - a.deployments.length || rank[a.status] - rank[b.status] || a.sha256.localeCompare(b.sha256));
  document.getElementById("icount").textContent = `${rows.length} of ${D.keys.length}`;
  document.getElementById("ibody").innerHTML = rows.map(k => {
    const by = {}; k.deployments.forEach(d => (by[d.host] = by[d.host] || []).push(d.user));
    const who = k.owners.length ? k.owners.join(", ") : "no owner";
    return `<tr><td class="k"><b>${esc(who)}</b> <span class="pill ${k.status === "left" ? "bad" : k.status === "unknown" ? "warn" : "flat"}">${esc(k.label)} ${k.bits || ""}</span>${k.is_ca ? ' <span class="pill flat">CA</span>' : ""}
      <div class="fp">${esc(k.sha256)}</div><div class="note">${esc(k.comments.join("; ") || "(no comment)")}</div></td>
      <td class="num">${k.age_days == null ? "" : k.age_days + "d"}</td>
      ${hosts.map(h => by[h] ? `<td><span class="cell ${k.status === "left" ? "left" : k.status === "unknown" ? "unknown" : ""}" title="${esc(by[h].join(", "))}">${by[h].length}</span></td>` : "<td></td>").join("")}</tr>`;
  }).join("");
}
function wireInventory() { inventoryRows(); document.getElementById("iq").addEventListener("input", e => { iQ = e.target.value; inventoryRows() }) }

function owners() {
  return `<div class="head"><div><h1>Owners</h1><p class="sub">Keys grouped by the roster owner they match. Owners with status left or a past end date are flagged.</p></div><span class="tag">${D.owners.length} owners</span></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Owner</th><th>Team</th><th>Status</th><th class="n">Keys</th><th class="n">Deployments</th><th>Hosts</th></tr></thead><tbody>
  ${D.owners.map(o => `<tr><td><b>${esc(o.owner)}</b></td><td>${esc(o.team)}</td><td><span class="pill ${o.status === "left" ? "bad" : o.status === "active" ? "good" : "warn"}">${esc(o.status)}</span></td>
    <td class="n num">${o.keys.length}</td><td class="n num">${o.deployments}</td><td class="note">${esc(o.hosts.join(", "))}</td></tr>`).join("")}</tbody></table></div>
  ${D.roster ? "" : `<p class="hint">No roster was given, so owners are unknown.</p>`}</section>`;
}

function certificates() {
  const cas = Object.entries(D.trusted_cas);
  return `<div class="head"><div><h1>Certificates</h1><p class="sub">Parsed OpenSSH certificates and the CAs that authorized_keys files trust. Signatures are not verified.</p></div><span class="tag">${D.certificates.length} certs</span></div>
  <section class="card panel-card solid-read"><h2>Certificates</h2><div class="scroll"><table><thead><tr><th>Where</th><th>Key id</th><th>Role</th><th>Principals</th><th>Valid</th><th>Signed by</th></tr></thead><tbody>
  ${D.certificates.map(c => `<tr><td>${esc(c.host)}/${esc(c.user)}</td><td><b>${esc(c.key_id)}</b><div class="note num">serial ${c.serial}</div></td><td>${esc(c.role)}</td>
    <td>${c.principals.length ? esc(c.principals.join(", ")) : '<span class="pill high">any</span>'}</td>
    <td class="num">${esc(c.valid_after)}<br>${esc(c.valid_before)}</td><td class="fp">${short(c.ca_sha256)}<div class="note">${esc(c.ca_type)}</div></td></tr>`).join("") || `<tr><td colspan="6">No certificates found.</td></tr>`}</tbody></table></div></section>
  <section class="card panel-card solid-read"><h2>Trusted CAs by host ${info("ca")}</h2><div class="scroll"><table><thead><tr><th>Host</th><th>Account</th><th>CA key</th><th>principals=</th></tr></thead><tbody>
  ${cas.flatMap(([h, list]) => list.map(c => `<tr><td>${esc(h)}</td><td>${esc(c.user)}</td><td class="fp">${esc(c.sha256)}<div class="note">${esc(c.type)}, ${esc(c.comment)}</div></td>
    <td>${c.principals ? esc(c.principals) : '<span class="pill warn">none</span>'}</td></tr>`)).join("") || `<tr><td colspan="4">No cert-authority lines.</td></tr>`}</tbody></table></div></section>`;
}

const SEL = "[data-tip]";
let tipFor = null;
function showTip(el) {
  const html = TIPS[el.dataset.tip]; if (!html) return hideTip();
  tipFor = el; tip.innerHTML = html; tip.classList.add("on");
  const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
  const left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10; if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hideTip() { tipFor = null; tip.classList.remove("on") }
document.addEventListener("pointerover", e => { if (e.pointerType !== "mouse") return; const el = e.target.closest(SEL); if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip() });
document.addEventListener("click", e => { const el = e.target.closest(SEL); if (el) { el === tipFor && e.pointerType !== "mouse" ? hideTip() : showTip(el) } else hideTip() });
document.addEventListener("focusin", e => { const el = e.target.closest(SEL); if (el && e.target === el) showTip(el) });
document.addEventListener("focusout", hideTip);
document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip() });
addEventListener("scroll", hideTip, {passive: true});

function setTheme(t) { if (t) document.documentElement.setAttribute("data-theme", t); else document.documentElement.removeAttribute("data-theme") }
document.getElementById("theme").addEventListener("click", () => {
  const cur = document.documentElement.getAttribute("data-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const next = cur === "dark" ? "light" : "dark"; setTheme(next);
  try { localStorage.setItem("sshkey-audit-theme", next) } catch (_) {}
});
try { const saved = localStorage.getItem("sshkey-audit-theme"); if (saved) setTheme(saved) } catch (_) {}

const VIEWS = {overview, findings, inventory, owners, certificates};
const WIRE = {findings: wireFindings, inventory: wireInventory};
function parseHash() { const [v, q] = location.hash.slice(1).split("?"); const p = new URLSearchParams(q || ""); return {v, theme: p.get("theme")} }
function show(name, keepHash) {
  hideTip();
  const cur = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[cur]()}</div>`;
  if (WIRE[cur]) WIRE[cur]();
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === cur ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", "#" + cur) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(parseHash().v, true));
const h0 = parseHash(); if (h0.theme === "dark" || h0.theme === "light") setTheme(h0.theme);
show(h0.v, true);
</script>
</body>
</html>
"""
