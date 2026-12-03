/*
 * app.js - dashboard logic.
 *
 * RULE: this file never detects anything. It asks the C program for data
 * (GET /api/state once per second), shows it, and sends button clicks to the
 * C program (POST /api/...). Search and filter on the Live page only choose
 * which of the C program's rows to show.
 */
"use strict";

let state = null;           // last /api/state answer from C
let currentPage = "overview";
let settingsLoaded = false; // fill the settings form once, not on every poll

/* ---------------- helpers ---------------- */

const $ = (id) => document.getElementById(id);

// Text from the server (usernames from a CSV file!) is always escaped.
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const fmt = (n) => Number(n || 0).toLocaleString("en-US");
const pct = (x) => (x === null || x === undefined ? "–" : (x * 100).toFixed(1) + "%");
const shortTime = (t) => (t ? t.slice(11) : "");

function duration(seconds) {
  if (seconds === null || seconds === undefined) return "–";
  seconds = Math.round(seconds);
  if (seconds < 60) return seconds + " s";
  const m = Math.floor(seconds / 60), s = seconds % 60;
  if (m < 60) return m + " min " + (s ? s + " s" : "");
  return Math.floor(m / 60) + " h " + (m % 60) + " min";
}

let toastTimer = null;
function toast(message, isError) {
  const el = $("toast");
  el.textContent = message;
  el.className = "toast show" + (isError ? " error" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.className = "toast"), 3200);
}

// POST form data to the C server; returns the parsed JSON answer.
async function post(path, data, rawBody, quietStatuses) {
  const options = { method: "POST" };
  if (rawBody !== undefined) {
    options.body = rawBody;
    options.headers = { "Content-Type": "text/plain" };
  } else if (data) {
    options.body = new URLSearchParams(data).toString();
    options.headers = { "Content-Type": "application/x-www-form-urlencoded" };
  }
  try {
    const response = await fetch(path, options);
    const json = await response.json();
    const isQuiet = quietStatuses && quietStatuses.includes(response.status);
    if ((!response.ok && !isQuiet) || json.ok === false) toast(json.error || "Request failed", true);
    else if (json.message && !isQuiet) toast(json.message);
    refresh();
    return json;
  } catch (err) {
    toast("Cannot reach detector.exe", true);
    return null;
  }
}

/* ---------------- navigation ---------------- */

function showPage(page) {
  if (!document.getElementById("page-" + page)) page = "overview";
  currentPage = page;
  document.querySelectorAll(".page").forEach((p) => (p.hidden = p.id !== "page-" + page));
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === page));
  if (page === "settings") settingsLoaded = false;   // refill with current values
  render();
}
window.addEventListener("hashchange", () => showPage(location.hash.slice(1)));

/* ---------------- polling ---------------- */

async function refresh() {
  try {
    const response = await fetch("/api/state", { cache: "no-store" });
    state = await response.json();
    $("offline").hidden = true;
    render();
  } catch (err) {
    $("offline").hidden = false;
    $("mode-pill").textContent = "Offline";
    $("mode-pill").className = "pill";
  }
}

function render() {
  if (!state) return;
  renderTopbar();
  const renderers = {
    overview: renderOverview, live: renderLive, intel: renderIntel, blocked: renderBlocked,
    login: renderLoginPage, simulator: renderSimulator, performance: renderPerformance, settings: renderSettings,
  };
  renderers[currentPage]();
}

/* ---------------- top bar ---------------- */

function renderTopbar() {
  const pill = $("mode-pill");
  const names = { running: "Running", paused: "Paused", finished: "Replay finished", idle: "Idle" };
  pill.textContent = names[state.mode] || state.mode;
  pill.className = "pill " + state.mode;
  if ($("sim-time")) $("sim-time").style.display = "none";
  let source = esc(state.source);
  if (state.source.includes("sample_auth.log")) source += '<span class="tag">sample data</span>';
  else if (state.source.startsWith("Simulation")) source += '<span class="tag">simulated</span>';
  $("source-text").innerHTML = source;
  const p = state.progress;
  $("progress-bar").style.width = p.total ? (100 * p.processed / p.total).toFixed(1) + "%" : "0";
  const speedSelect = $("speed-select");
  if (document.activeElement !== speedSelect) speedSelect.value = String(state.speed);
  const navBlocked = $("nav-blocked");
  navBlocked.textContent = state.counters.blocked_ips;
  navBlocked.classList.toggle("on", state.counters.blocked_ips > 0);
}

/* ---------------- shared pieces ---------------- */

function severityBadge(severity) {
  const label = severity.charAt(0).toUpperCase() + severity.slice(1);
  return `<span class="badge ${esc(severity)}">${esc(label)}</span>`;
}

// The three-window meter: one small bar per deque, filled to count/threshold.
function windowMeter(ip) {
  const s = state.settings;
  const parts = [
    [ip.short, s.short_threshold],
    [ip.medium, s.medium_threshold],
    [ip.long, s.long_threshold],
  ];
  return '<div class="windows">' + parts.map(([count, threshold]) => {
    const ratio = Math.min(1, count / threshold);
    const level = ratio >= 1 ? "full" : ratio >= 0.6 ? "mid" : "";
    return `<div class="win" title="${count} of ${threshold}"><div class="win-bar"><div class="win-fill ${level}" style="width:${(ratio * 100).toFixed(0)}%"></div></div><span class="win-text">${count}/${threshold}</span></div>`;
  }).join("") + "</div>";
}

function statusCell(status) {
  return status === "SUCCESS" ? '<span class="ok">Success</span>' : '<span class="bad">Failed</span>';
}

function labelCell(event) {
  if (event.blocked) return '<span class="badge blocked">Blocked</span>';
  if (event.label === "Blocked now") return '<span class="badge critical">Blocked now</span>';
  if (event.label === "Normal" || event.label === "Failed login") return `<span class="dim">${esc(event.label)}</span>`;
  return `<span class="badge cat">${esc(event.label)}</span>`;
}

function alertItems(alerts, max) {
  if (!alerts.length) return '<li class="empty">No alerts yet.</li>';
  return alerts.slice(0, max).map((a) => `
    <li class="${esc(a.severity)}">
      <div class="alert-top"><b>${esc(a.category)}${a.ip ? '<span class="mono">' + esc(a.ip) + "</span>" : ""}</b><span class="alert-time">${esc(shortTime(a.time))}</span></div>
      <div class="alert-msg">${esc(a.message)}</div>
    </li>`).join("");
}

/* ---------------- Overview ---------------- */

function renderOverview() {
  const c = state.counters;
  $("s-total").textContent = fmt(c.total_attempts);
  $("s-failed").textContent = fmt(c.failed);
  $("s-threats").textContent = fmt(c.active_threats);
  $("s-blocked").textContent = fmt(c.blocked_ips);

  const banner = $("status-banner");
  if (c.blocked_ips > 0) {
    banner.className = "status-banner crit";
    banner.textContent = `Protected — ${c.blocked_ips} IP${c.blocked_ips === 1 ? "" : "s"} Blocked`;
  } else if (c.active_threats > 0) {
    banner.className = "status-banner warn";
    banner.textContent = `Monitoring — ${c.active_threats} Active Threat${c.active_threats === 1 ? "" : "s"}`;
  } else {
    banner.className = "status-banner ok";
    banner.textContent = "System Normal — 0 IPs Blocked";
  }

  drawLineChart($("chart-timeline"), state.timeline.labels, [
    { values: state.timeline.attempts, color: "#64748B" },
    { values: state.timeline.failed, color: "#F59E0B" },
    { values: state.timeline.suspicious, color: "#EF4444" },
  ]);

  const max = Math.max(1, ...state.categories.map((x) => x.ips));
  $("category-bars").innerHTML = state.categories.map((cat) => `
    <div class="hbar-row"><span>${esc(cat.name)}</span><span class="count">${cat.ips} IP${cat.ips === 1 ? "" : "s"}</span>
    <div class="hbar-track"><div class="hbar-fill" style="width:${(100 * cat.ips / max).toFixed(0)}%"></div></div></div>`).join("");
  $("dist-users").textContent = state.distributed_usernames
    ? `${state.distributed_usernames} username(s) targeted by many IPs at once.` : "";

  const top = state.top.slice(0, 5);
  $("top5").innerHTML = top.length ? `<table class="table compact"><thead><tr><th>IP address</th><th class="num">Score</th><th>Attack type</th><th>Windows</th></tr></thead><tbody>` +
    top.map((ip) => `<tr><td class="mono">${esc(ip.ip)}</td><td class="num">${ip.score.toFixed(1)}</td><td>${ip.category === "None" ? '<span class="dim">Not classified</span>' : esc(ip.category)}</td><td>${windowMeter(ip)}</td></tr>`).join("") +
    "</tbody></table>" : '<p class="empty">No IP has a threat score yet.</p>';

  $("alerts-overview").innerHTML = alertItems(state.alerts, 12);
}

/* ---------------- Live monitoring ---------------- */

function eventMatches(e, filter, search) {
  if (search && !e.ip.includes(search) && !e.username.toLowerCase().includes(search)) return false;
  switch (filter) {
    case "all": return true;
    case "failed": return e.status === "FAILED";
    case "success": return e.status === "SUCCESS";
    case "blocked": return e.blocked;
    case "suspicious": return e.blocked || !["Normal", "Failed login"].includes(e.label);
    default: return e.label === filter;
  }
}

function eventRows(events, withScore) {
  return events.map((e) => `<tr><td class="mono dim">${esc(e.time)}</td><td class="mono">${esc(e.ip)}</td><td>${esc(e.username)}</td><td>${statusCell(e.status)}</td><td>${labelCell(e)}</td>${withScore ? `<td class="num">${e.score.toFixed(1)}</td>` : ""}</tr>`).join("");
}

function renderLive() {
  const search = $("live-search").value.trim().toLowerCase();
  const filter = $("live-filter").value;
  const shown = state.events.filter((e) => eventMatches(e, filter, search));
  $("live-body").innerHTML = eventRows(shown.slice(0, 200), true);
  $("live-empty").hidden = shown.length > 0;
  $("live-empty").textContent = state.events.length ? "No events match the search or filter." :
    "No events yet. Start a run on the Attack simulator page or load the sample log.";
  $("live-count").textContent = state.events.length
    ? `Showing ${Math.min(shown.length, 200)} of the ${state.events.length} most recent events (newest first).` : "";
}

/* ---------------- Threat intelligence ---------------- */

function renderIntel() {
  $("intel-body").innerHTML = state.top.map((ip, i) => `<tr>
    <td class="dim">${i + 1}</td><td class="mono">${esc(ip.ip)}</td><td class="num">${ip.score.toFixed(1)}</td>
    <td>${severityBadge(ip.severity)}</td>
    <td>${ip.categories.length ? ip.categories.map(esc).join(", ") : '<span class="dim">Not classified</span>'}</td>
    <td>${windowMeter(ip)}</td><td class="num">${ip.failed}</td><td class="num">${ip.distinct_usernames}</td>
    <td>${ip.banned ? '<span class="badge blocked">Blocked</span>' : '<span class="dim">Watching</span>'}</td></tr>`).join("");
  $("intel-empty").hidden = state.top.length > 0;
}

/* ---------------- Blocked IPs ---------------- */

function renderBlocked() {
  $("blocked-body").innerHTML = state.blocked.map((b) => `<tr>
    <td class="mono">${esc(b.ip)}</td><td>${esc(b.reason)}</td><td class="num">${b.score.toFixed(1)}</td>
    <td class="mono dim">${esc(b.blocked_at)}</td><td class="mono dim">${esc(b.expires_at)}</td>
    <td>${duration(b.remaining)}</td>
    <td><button class="btn btn-danger" data-unblock="${esc(b.ip)}">Unblock</button></td></tr>`).join("");
  $("blocked-empty").hidden = state.blocked.length > 0;
}

/* ---------------- Login & OCR tester ---------------- */

function renderLoginPage() {
  $("login-feed").innerHTML = eventRows(state.events.slice(0, 12), false);
  $("login-empty").hidden = state.events.length > 0;
}

function showVerdict(container, data, isOcrOnly) {
  container.hidden = false;
  if (!data) {
    container.className = "verdict crit";
    container.innerHTML = `<div class="verdict-title"><span>Offline</span></div><div class="verdict-msg">Cannot reach detector.exe.</div>`;
    return;
  }
  let tone = "ok";
  let title = "Normal";
  if (isOcrOnly) {
    tone = data.detected ? "crit" : "ok";
    title = data.detected ? "OCR / Homoglyph Spoof Detected" : "No Spoofing Detected";
  } else if (data.blocked || data.newly_banned) {
    tone = "crit";
    title = data.blocked ? "Blocked (Simulated)" : "IP Banned (Simulated)";
  } else if (data.spoof_detected) {
    tone = "crit";
    title = "OCR / Homoglyph Attack Detected";
  } else if (!data.authenticated) {
    tone = "warn";
    title = "Failed Login Logged";
  } else {
    tone = "ok";
    title = "Authenticated";
  }

  const rows = [];
  if (isOcrOnly) {
    rows.push(["Input", data.input]);
    rows.push(["Visual skeleton", data.skeleton || "–"]);
    if (data.detected) {
      rows.push(["Offending token", data.token]);
      rows.push(["Mimics brand", data.matched_brand]);
      rows.push(["Detection rule", data.technique]);
    }
    const msg = data.detected
      ? `'${data.token}' visually mimics '${data.matched_brand}' (${data.technique}).`
      : `'${data.input}' does not mimic any protected brand.`;
    container.className = `verdict ${tone}`;
    container.innerHTML = `
      <div class="verdict-title"><span>${esc(title)}</span></div>
      <div class="verdict-msg">${esc(msg)}</div>
      <dl class="verdict-grid">${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>`;
    return;
  }

  if (data.spoof_detected) {
    rows.push(["Offending token", data.token]);
    rows.push(["Mimics brand", data.matched_brand]);
    rows.push(["Visual skeleton", data.skeleton]);
    rows.push(["Technique", data.technique]);
  }
  if (data.session_token) {
    rows.push(["Session token", data.session_token.slice(0, 16) + "…"]);
  }
  rows.push(["Client IP", data.ip]);
  rows.push(["Reason", data.label]);
  rows.push(["Threat score", Number(data.score || 0).toFixed(1)]);

  const extraNote = (data.blocked || data.newly_banned)
    ? `<div class="fine" style="margin-top:8px">To test again: change <b>Simulated Client IP</b> (e.g. <code>${esc(nextIp(data.ip))}</code>) or click <b>Open Monitoring Dashboard &rarr; Blocked IPs</b> to unblock. <button type="button" class="link-btn" data-use-ip="${esc(nextIp(data.ip))}">Use ${esc(nextIp(data.ip))}</button></div>`
    : "";

  container.className = `verdict ${tone}`;
  container.innerHTML = `
    <div class="verdict-title"><span>${esc(title)}</span><span class="mono">${esc(data.ip)}</span></div>
    <div class="verdict-msg">${esc(data.message)}</div>
    <dl class="verdict-grid">${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>${extraNote}`;
}

function nextIp(ip) {
  const parts = String(ip || "192.168.1.50").split(".");
  if (parts.length !== 4) return "192.168.1.51";
  const last = (Number(parts[3]) || 50) + 1;
  parts[3] = String(last > 250 ? 2 : last);
  return parts.join(".");
}

function setSignedIn(signedIn) {
  if (signedIn) sessionStorage.setItem("lg_signed_in", "1");
  else sessionStorage.removeItem("lg_signed_in");
  $("login-screen").hidden = !!signedIn;
  $("app-layout").hidden = !signedIn;
  if (signedIn) render();
}

/* ---------------- Attack simulator ---------------- */

function renderSimulator() {
  const c = state.counters, p = state.progress;
  $("m-events").textContent = fmt(p.processed);
  $("m-alerts").textContent = fmt(c.alerts);
  $("m-bans").textContent = fmt(c.total_bans);
  $("m-blockedev").textContent = fmt(c.blocked_events);
  $("sim-progress").textContent = p.total ? `${fmt(p.processed)} / ${fmt(p.total)} events` : "";
  $("sim-feed").innerHTML = eventRows(state.events.slice(0, 40), false);
  $("sim-empty").hidden = state.events.length > 0;
  const ps = state.parse;
  $("parse-info").textContent = ps.is_csv
    ? `Last file: ${ps.events} events read, ${ps.malformed} malformed line(s) skipped${ps.first_bad_line ? " (first at line " + ps.first_bad_line + ")" : ""}, ${ps.ignored} blank/comment line(s).`
    : "";
}

/* ---------------- Performance ---------------- */

function renderPerformance() {
  const ev = state.evaluation;
  $("eval-results").hidden = !ev;
  $("eval-empty").hidden = !!ev;
  if (!ev) return;
  drawBarChart($("chart-eval"), ev.types.map((t) => t.name),
    [{ values: ev.types.map((t) => t.proposed_detect), color: "#38BDF8" },
     { values: ev.types.map((t) => t.baseline_detect), color: "#64748B" }]);
  $("eval-body").innerHTML = ev.types.map((t) => `<tr><td>${esc(t.name)}</td><td class="num">${t.ips}</td>
    <td class="num">${pct(t.proposed_detect)}</td><td class="num">${pct(t.proposed_correct)}</td><td class="num">${pct(t.proposed_blocked)}</td>
    <td class="num">${pct(t.baseline_detect)}</td><td class="num">${duration(t.proposed_delay)}</td>
    <td class="num">${t.baseline_delay === null ? '<span class="dim">never</span>' : duration(t.baseline_delay)}</td></tr>`).join("");
  $("eval-facts").innerHTML = `
    <dt>Normal IPs checked</dt><dd>${fmt(ev.normal_ips)}</dd>
    <dt>False alarms, multi-window</dt><dd>${pct(ev.proposed_fp)}</dd>
    <dt>Wrongly blocked, multi-window</dt><dd>${pct(ev.proposed_fp_blocked)}</dd>
    <dt>False alarms, baseline</dt><dd>${pct(ev.baseline_fp)}</dd>
    <dd class="sep"></dd>
    <dt>Speed, multi-window</dt><dd>${fmt(Math.round(ev.proposed_eps))} events/s</dd>
    <dt>Speed, baseline</dt><dd>${fmt(Math.round(ev.baseline_eps))} events/s</dd>
    <dt>Events in speed test</dt><dd>${fmt(ev.throughput_events)}</dd>`;
  $("eval-note").textContent = `${ev.runs} simulated runs, ${fmt(ev.events)} events, ban score ${ev.score_threshold}. ` +
    "The baseline is faster because it does much less work per event (one window, no username tables, no ranking).";
}

/* ---------------- Settings ---------------- */

function renderSettings() {
  $("btn-undo").textContent = state.undo_available ? `Undo last change (${state.undo_available})` : "Undo last change";
  $("btn-undo").disabled = !state.undo_available;
  const f = state.settings.fixed;
  $("fixed-rules").textContent = `Fixed rules: credential stuffing needs ${f.stuffing_usernames} different usernames and ${f.stuffing_min_failures} failures in 1 h; ` +
    `a distributed attack needs ${f.distributed_ips} different IPs failing on one username in 1 h, each failing at least ${f.distributed_min_failures} times.`;
  if (settingsLoaded) return;
  const s = state.settings, form = $("settings-form");
  form.short.value = s.short_threshold; form.medium.value = s.medium_threshold; form.long.value = s.long_threshold;
  form.score.value = s.score_threshold; form.ban.value = s.ban_duration;
  for (const key of ["short", "medium", "long", "username", "target", "recent", "homoglyph"]) form["w_" + key].value = s.weights[key];
  settingsLoaded = true;
}

/* ---------------- charts (hand-drawn on <canvas>) ---------------- */

function prepareCanvas(canvas) {
  if (!canvas) return null;
  const ratio = window.devicePixelRatio || 1;
  const width = Math.floor(canvas.getBoundingClientRect().width) || canvas.clientWidth || 600;
  const height = Number(canvas.getAttribute("height")) || 220;
  if (canvas.width !== Math.floor(width * ratio) || canvas.height !== Math.floor(height * ratio)) {
    canvas.width = Math.floor(width * ratio);
    canvas.height = Math.floor(height * ratio);
  }
  canvas.style.height = height + "px";
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  const bgGrad = ctx.createLinearGradient(0, 0, width, height);
  bgGrad.addColorStop(0, "#0F172A");
  bgGrad.addColorStop(1, "#0A0F1D");
  ctx.fillStyle = bgGrad;
  ctx.fillRect(0, 0, width, height);
  ctx.font = "11px " + (getComputedStyle(document.body).fontFamily || "sans-serif");
  return { ctx, width, height };
}

// Top of the y axis: 4 x a "round" step (1, 2, 5, 10, 20, 50 ...), so all
// four grid labels are whole, evenly spaced numbers.
function niceMax(value) {
  const rough = Math.max(1, value / 4);
  const power = Math.pow(10, Math.floor(Math.log10(rough)));
  for (const m of [1, 2, 5, 10]) if (m * power >= rough) return 4 * m * power;
  return 4 * rough;
}

function drawLineChart(target, labels, series) {
  if (!target) return;
  if (target.tagName && target.tagName.toLowerCase() === "svg") {
    drawSvgTimeline(target, labels, series);
  }
}

function drawSvgTimeline(svg, labels, series) {
  const W = 600, H = 220;
  const left = 40, right = 16, top = 20, bottom = 26;
  const plotW = W - left - right;
  const plotH = H - top - bottom;

  const allZero = series.every((s) => s.values.every((v) => v === 0));
  const rawMax = Math.max(1, ...series.flatMap((s) => s.values));
  const max = allZero ? 10 : niceMax(rawMax);
  const count = labels.length || 1;
  const step = plotW / Math.max(1, count - 1);

  let out = `
    <defs>
      <linearGradient id="grad-attempts" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.35"/>
        <stop offset="100%" stop-color="#38BDF8" stop-opacity="0.0"/>
      </linearGradient>
      <linearGradient id="grad-failed" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#F59E0B" stop-opacity="0.30"/>
        <stop offset="100%" stop-color="#F59E0B" stop-opacity="0.0"/>
      </linearGradient>
      <linearGradient id="grad-suspicious" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#EF4444" stop-opacity="0.45"/>
        <stop offset="100%" stop-color="#EF4444" stop-opacity="0.0"/>
      </linearGradient>
      <filter id="glow-red" x="-20%" y="-20%" width="140%" height="140%">
        <feDropShadow dx="0" dy="0" stdDeviation="3" flood-color="#EF4444" flood-opacity="0.8"/>
      </filter>
      <filter id="glow-blue" x="-20%" y="-20%" width="140%" height="140%">
        <feDropShadow dx="0" dy="0" stdDeviation="2" flood-color="#38BDF8" flood-opacity="0.6"/>
      </filter>
    </defs>
    <rect width="${W}" height="${H}" fill="#0B1120" rx="8"/>
  `;

  for (let i = 0; i <= 4; i++) {
    const y = top + plotH - (plotH * i) / 4;
    out += `<line x1="${left}" y1="${y}" x2="${W - right}" y2="${y}" stroke="${i === 0 ? "#334155" : "rgba(51, 65, 85, 0.45)"}" stroke-width="1"/>`;
    out += `<text x="${left - 8}" y="${y + 4}" fill="#64748B" font-size="10" font-family="'Cascadia Mono', monospace" text-anchor="end">${Math.round((max * i) / 4)}</text>`;
  }

  labels.forEach((label, i) => {
    if (i % 5 !== 0 && i !== count - 1) return;
    const x = left + i * step;
    const anchor = i === count - 1 ? "end" : i === 0 ? "start" : "middle";
    out += `<text x="${x}" y="${H - 8}" fill="#64748B" font-size="10" font-family="'Segoe UI', sans-serif" text-anchor="${anchor}">${esc(label)}</text>`;
  });

  if (allZero) {
    out += `<line x1="${left}" y1="${top + plotH}" x2="${W - right}" y2="${top + plotH}" stroke="rgba(56, 189, 248, 0.2)" stroke-dasharray="4,4" stroke-width="1.5"/>`;
    const bw = 320, bh = 46, bx = left + (plotW - bw) / 2, by = top + (plotH - bh) / 2;
    out += `
      <rect x="${bx}" y="${by}" width="${bw}" height="${bh}" rx="8" fill="rgba(15, 23, 42, 0.92)" stroke="#1E293B" stroke-width="1.5"/>
      <circle cx="${bx + 20}" cy="${by + 23}" r="4" fill="#22C55E"/>
      <text x="${bx + 34}" y="${by + 20}" fill="#F8FAFC" font-size="12" font-weight="600" font-family="'Segoe UI', sans-serif">Real-Time Ingestion Active</text>
      <text x="${bx + 34}" y="${by + 36}" fill="#94A3B8" font-size="10.5" font-family="'Segoe UI', sans-serif">Run an Attack Simulation or test Login Portal</text>
    `;
    svg.innerHTML = out;
    return;
  }

  const gradMap = { "#64748B": "url(#grad-attempts)", "#F59E0B": "url(#grad-failed)", "#EF4444": "url(#grad-suspicious)", "#38BDF8": "url(#grad-attempts)" };
  series.forEach((s) => {
    if (!s.values || s.values.length === 0) return;
    let dLine = "", dArea = "";
    s.values.forEach((v, i) => {
      const x = left + i * step;
      const y = top + plotH - (plotH * Math.min(max, Math.max(0, v))) / max;
      if (i === 0) {
        dLine += `M ${x.toFixed(1)} ${y.toFixed(1)}`;
        dArea += `M ${x.toFixed(1)} ${(top + plotH).toFixed(1)} L ${x.toFixed(1)} ${y.toFixed(1)}`;
      } else {
        dLine += ` L ${x.toFixed(1)} ${y.toFixed(1)}`;
        dArea += ` L ${x.toFixed(1)} ${y.toFixed(1)}`;
      }
    });
    const lastX = (left + (s.values.length - 1) * step).toFixed(1);
    dArea += ` L ${lastX} ${(top + plotH).toFixed(1)} Z`;
    const color = s.color.includes("64748B") ? "#38BDF8" : s.color;
    const grad = gradMap[s.color] || gradMap["#38BDF8"];
    out += `<path d="${dArea}" fill="${grad}"/>`;
    const filter = color === "#EF4444" ? 'filter="url(#glow-red)"' : color === "#38BDF8" ? 'filter="url(#glow-blue)"' : "";
    out += `<path d="${dLine}" fill="none" stroke="${color}" stroke-width="${color === "#EF4444" ? "2.5" : "2"}" ${filter}/>`;
    if (color === "#EF4444") {
      s.values.forEach((v, i) => {
        if (v > 0) {
          const x = left + i * step;
          const y = top + plotH - (plotH * Math.min(max, v)) / max;
          out += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.5" fill="#EF4444" stroke="#0B1120" stroke-width="1"/>`;
        }
      });
    }
  });
  svg.innerHTML = out;
}

function drawBarChart(canvas, labels, series) {
  const prep = prepareCanvas(canvas);
  if (!prep) return;
  const { ctx, width, height } = prep;
  const left = 40, right = 8, top = 10, bottom = 26;
  const plotW = width - left - right, plotH = height - top - bottom;
  ctx.strokeStyle = "#273449"; ctx.fillStyle = "#64748B";
  for (let i = 0; i <= 4; i++) {
    const y = top + plotH - (plotH * i) / 4;
    ctx.beginPath(); ctx.moveTo(left, y + 0.5); ctx.lineTo(width - right, y + 0.5); ctx.stroke();
    ctx.textAlign = "right"; ctx.fillText(i * 25 + "%", left - 6, y + 4);
  }
  const group = plotW / labels.length, barW = Math.min(34, (group - 18) / series.length);
  labels.forEach((label, g) => {
    const x0 = left + g * group + (group - barW * series.length) / 2;
    series.forEach((s, k) => {
      const v = s.values[g] || 0, h = plotH * v;
      ctx.fillStyle = s.color;
      ctx.fillRect(x0 + k * barW + 1, top + plotH - h, barW - 2, Math.max(h, v > 0 ? 1 : 0));
    });
    ctx.fillStyle = "#94A3B8"; ctx.textAlign = "center";
    ctx.fillText(label, left + g * group + group / 2, height - 8);
  });
}

/* ---------------- event wiring ---------------- */

function wire() {
  const actions = {
    start: () => post("/api/start"),
    pause: () => post("/api/pause"),
    reset: () => post("/api/reset"),
    clear: () => post("/api/clear"),
  };
  document.addEventListener("click", (e) => {
    const action = e.target.closest("[data-action]");
    if (action) actions[action.dataset.action]();
    const unblock = e.target.closest("[data-unblock]");
    if (unblock) post("/api/unblock", { ip: unblock.dataset.unblock });
  });
  $("btn-start").addEventListener("click", actions.start);
  $("btn-pause").addEventListener("click", actions.pause);
  $("speed-select").addEventListener("change", (e) => post("/api/speed", { speed: e.target.value }));
  $("live-search").addEventListener("input", renderLive);
  $("live-filter").addEventListener("change", renderLive);

  $("sim-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target).entries());
    const answer = await post("/api/simulate", data);
    if (answer && answer.ok) toast(`Simulation started: ${fmt(answer.events)} events generated by C`);
  });
  $("btn-sample").addEventListener("click", async () => {
    const answer = await post("/api/load_sample");
    if (answer && answer.ok) toast(`Sample log loaded: ${answer.events} events, ${answer.malformed} malformed line(s) skipped`);
  });
  $("csv-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) { toast("File is larger than 4 MB", true); return; }
    const text = await file.text();            // raw text goes to C, which parses it
    const answer = await post("/api/upload?name=" + encodeURIComponent(file.name), null, text);
    if (answer && answer.ok) toast(`${file.name}: ${answer.events} events, ${answer.malformed} malformed line(s) skipped`);
    e.target.value = "";
  });

  $("btn-eval").addEventListener("click", async () => {
    const button = $("btn-eval");
    button.disabled = true;
    $("eval-status").textContent = "Running both detectors in C…";
    const started = performance.now();
    const answer = await post("/api/evaluate", { seeds: $("eval-seeds").value, events: $("eval-events").value });
    button.disabled = false;
    $("eval-status").textContent = answer && answer.ok ? `Finished in ${((performance.now() - started) / 1000).toFixed(1)} s` : "";
  });

  $("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await post("/api/settings", Object.fromEntries(new FormData(e.target).entries()));
    settingsLoaded = false;
  });
  $("btn-undo").addEventListener("click", async () => { await post("/api/settings/undo"); settingsLoaded = false; });
  $("btn-defaults").addEventListener("click", async () => { await post("/api/settings/defaults"); settingsLoaded = false; });
  window.addEventListener("resize", render);

  const presets = {
    valid:      ["admin@microsoft.com", "Guard@2026"],
    rnicrosoft: ["alice@rnicrosoft.com", "password123"],
    vvipro:     ["hr@vvipro.com", "password123"],
    g00gle:     ["admin@g00gle.com", "password123"],
    paypa1:     ["pay@paypa1.com", "password123"],
    vvindows:   ["admin@vvindows.com", "password123"],
    wrong:      ["admin@microsoft.com", "wrongpass1"],
  };
  document.addEventListener("click", (e) => {
    const p = e.target.closest("[data-preset]");
    if (p && presets[p.dataset.preset]) {
      $("gate-user").value = presets[p.dataset.preset][0];
      $("gate-pass").value = presets[p.dataset.preset][1];
    }
    const dp = e.target.closest("[data-dash-preset]");
    if (dp && presets[dp.dataset.dashPreset]) {
      $("dash-user").value = presets[dp.dataset.dashPreset][0];
      $("dash-pass").value = presets[dp.dataset.dashPreset][1];
    }
    const useIp = e.target.closest("[data-use-ip]");
    if (useIp) {
      if ($("gate-ip")) $("gate-ip").value = useIp.dataset.useIp;
      if ($("dash-ip")) $("dash-ip").value = useIp.dataset.useIp;
      toast("Client IP switched to " + useIp.dataset.useIp);
    }
  });

  let gateMode = "login";
  document.querySelectorAll("[data-auth-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      gateMode = btn.dataset.authMode;
      document.querySelectorAll("[data-auth-mode]").forEach((b) => b.classList.toggle("active", b === btn));
      const isReg = gateMode === "register";
      $("gate-ip-row").hidden = isReg;
      $("gate-presets").hidden = isReg;
      $("gate-submit-btn").textContent = isReg ? "Create Account" : "Sign In";
      $("gate-verdict").hidden = true;
      if (isReg && $("gate-user").value === "admin@microsoft.com") {
        $("gate-user").value = "";
        $("gate-pass").value = "";
        $("gate-user").placeholder = "Enter new username or email (e.g. rohan@wipro.com)";
      } else if (!isReg) {
        $("gate-user").placeholder = "e.g. admin@microsoft.com or alice@rnicrosoft.com";
      }
    });
  });

  $("gate-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target).entries());
    if (gateMode === "register") {
      const answer = await post("/api/auth/register", { username: data.username, password: data.password });
      if (answer && answer.ok) {
        $("gate-verdict").hidden = false;
        $("gate-verdict").className = "verdict ok";
        $("gate-verdict").innerHTML = `<div class="verdict-title"><span>Account Created</span></div><div class="verdict-msg">${esc(answer.message)}</div>`;
      }
      return;
    }
    const answer = await post("/api/auth/login", data, undefined, [401, 403]);
    if (answer && answer.ok) {
      showVerdict($("gate-verdict"), answer, false);
      if (answer.authenticated) {
        setTimeout(() => setSignedIn(true), 450);
      }
    }
  });

  $("btn-skip-login").addEventListener("click", () => setSignedIn(true));
  $("btn-logout").addEventListener("click", () => {
    $("gate-verdict").hidden = true;
    setSignedIn(false);
  });

  let dashMode = "login";
  document.querySelectorAll("[data-dash-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      dashMode = btn.dataset.dashMode;
      document.querySelectorAll("[data-dash-mode]").forEach((b) => b.classList.toggle("active", b === btn));
      const isReg = dashMode === "register";
      $("dash-ip-row").hidden = isReg;
      $("dash-presets").hidden = isReg;
      $("dash-auth-title").textContent = isReg ? "Create Account" : "Test Sign-In";
      $("dash-auth-btn").textContent = isReg ? "Register User" : "Submit Login";
      $("dash-verdict").hidden = true;
    });
  });

  $("dash-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target).entries());
    if (dashMode === "register") {
      const answer = await post("/api/auth/register", { username: data.username, password: data.password });
      if (answer && answer.ok) {
        $("dash-verdict").hidden = false;
        $("dash-verdict").className = "verdict ok";
        $("dash-verdict").innerHTML = `<div class="verdict-title"><span>Account Created</span></div><div class="verdict-msg">${esc(answer.message)}</div>`;
      }
      return;
    }
    const answer = await post("/api/auth/login", data, undefined, [401, 403]);
    if (answer && answer.ok) showVerdict($("dash-verdict"), answer, false);
  });

  $("ocr-check-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target).entries());
    const answer = await post("/api/ocr/check", data);
    if (answer && answer.ok) showVerdict($("ocr-result"), answer, true);
  });

  $("ocr-brand-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target).entries());
    const answer = await post("/api/ocr/brands", data);
    if (answer && answer.ok) $("brand-input").value = "";
  });
}

wire();
setSignedIn(sessionStorage.getItem("lg_signed_in") === "1");
showPage(location.hash.slice(1) || "overview");
if (location.protocol === "file:") {
  // Opened by double-clicking index.html: the browser cannot talk to the C
  // program this way, so explain the right way instead of polling.
  $("offline").hidden = false;
  $("offline").innerHTML = "You opened <code>index.html</code> as a file, so it cannot talk to the C program. " +
    "Run <code>.\\run.bat</code> in the project folder, then type <b>http://localhost:8080</b> into the address bar.";
  $("mode-pill").textContent = "Not connected";
} else {
  refresh();
  setInterval(refresh, 1000);
}
