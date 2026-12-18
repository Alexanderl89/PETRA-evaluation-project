// Shared helpers for the report pages: the embedded data, lookups, severity chips and bars, tooltip,
// tabs, side panel, sortable tables and the theme switch. Used by the main page and the model pages,
// after scoring.js (which has the severities and how ratings are combined).
"use strict";

// The page's data, written into the page by the report builder.
const REPORT = JSON.parse(document.getElementById("report-data").textContent);

const SEV_SHORT = { critical: "C", high: "H", medium: "M", low: "L", info: "I" };
const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
const STAGE_LABEL = { strip: "Strip", triage: "Triage", enrich: "Enrich", ranking: "Ranking" };

/** Escape text so it can be placed inside HTML or an attribute. */
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/** Format a number with thousands separators. */
function num(n) { return Number(n).toLocaleString("en-US"); }

/** Format seconds as a short duration such as "2h 05m", "4m 12s" or "38s". */
function dur(s) {
  if (s == null) return "–";
  s = Math.round(s);
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
  if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
  return m ? `${m}m ${String(x).padStart(2, "0")}s` : `${x}s`;
}

/** Format an average time: like dur(), but with decimals under a minute ("1.60s", "40.0s"). */
function avgDur(s) {
  if (s == null) return "–";
  return s < 10 ? `${s.toFixed(2)}s` : s < 59.95 ? `${s.toFixed(1)}s` : dur(s);
}

/** Format a share as a whole percentage. */
function pct(part, total) { return total ? `${Math.round((part / total) * 100)}%` : "–"; }

/** Count items per severity; `get` maps an item to its severity (or null to skip it). */
function countSev(items, get = (x) => x) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const x of items) { const s = get(x); if (s) c[s]++; }
  return c;
}

/** The highest severity with a non-zero count, preferring anything above info. */
function topSev(counts) { return SEV.find((s) => s !== "info" && counts[s]) || (counts.info ? "info" : null); }

// Which stage's severity the views use: "enrich" (the enrich result where a finding was enriched,
// else triage, since info findings are not enriched) or "triage" (the triage result only). Triage
// also uses what unfinished targets have saved; enrich uses finished targets only.
let STAGE = new URLSearchParams(location.search).get("stage") === "triage" ? "triage" : "enrich";
const STAGE_NAME = { enrich: "Enrich", triage: "Triage" };

/** Whether a target's result is used at the current stage. */
function usable(res) { return res.status === "done" || (STAGE === "triage" && res.triage.length > 0); }

/** Index all findings with their Nessus severity and each model's output at the current stage. */
function derive(M) {
  const findings = [], byId = {}, byHost = {};
  for (const t of M.targets) {
    byHost[t.host] = t;
    for (const v of t.vulns) { const f = { ...v, host: t.host, per: {} }; findings.push(f); byId[f.id] = f; }
  }
  const D = { findings, byId, byHost, models: M.models };
  setStage(D, STAGE);
  return D;
}

/** Switch to a stage: give every finding each model's usable output (`per`), with `sev` as that stage's
 *  severity ("enrich" falls back to triage for findings that were not enriched). */
function setStage(D, stage) {
  STAGE = stage;
  for (const f of D.findings) f.per = {};
  for (const m of D.models) {
    for (const res of Object.values(m.results)) {
      if (!usable(res)) continue;
      for (const d of res.triage) if (D.byId[d.id]) D.byId[d.id].per[m.name] = { triage: d };
      if (res.status !== "done") continue;
      for (const e of res.enriched) if (D.byId[e.id]) (D.byId[e.id].per[m.name] ??= {}).enriched = e;
    }
  }
  for (const f of D.findings) {
    for (const p of Object.values(f.per)) {
      p.sev = (stage === "triage" ? p.triage?.severity : (p.enriched?.severity ?? p.triage?.severity)) || null;
    }
  }
}

/** "40/120 triaged" for an unfinished target with saved triage (else empty). */
function triagedText(res) {
  return res.status !== "done" && res.triage.length ? `${num(res.triage.length)}/${num(res.findings)} triaged` : "";
}

/** Why a target is not finished, in words: where it failed, what is running, or that it is waiting (empty when done). */
function statusReason(res) {
  if (res.status === "failed") return `Failed at ${res.failed_stage}: ${res.failed_error}`;
  if (res.status === "running") return `Running: ${res.running_stage}`;
  if (res.status !== "waiting") return "";
  return res.triage.length || Object.keys(res.stage_times).length ? "Waiting, partly done" : "Not started yet";
}

/** Whether an unfinished target has saved triage that the Enrich view leaves out. */
function triageHidden(res) { return !usable(res) && res.triage.length > 0; }

/** The "Triage results available" hint with a button to switch to them; `names` are the models it is about. */
function triageHint(names = []) {
  return `<div class="card triage-hint"><span><b>Triage results available</b>${names.length ? ` for ${esc(names.join(", "))}` : ""}.
    <span class="muted">The Enrich view only uses finished targets.</span></span><button class="btn" data-show-triage>Show triage</button></div>`;
}

/** How many findings a model rated above info after enrich that its ranking was not made from. */
function missingFromRanking(m) {
  if (!m.ranking.length) return 0;
  const rated = Object.values(m.results).flatMap((r) => r.enriched).filter((e) => e.severity !== "info");
  // A ranking cut to its top findings leaves the others out on purpose, so only the number is compared.
  if (m.ranked_from > m.ranking.length) return Math.max(rated.length - m.ranked_from, 0);
  const ranked = new Set(m.ranking);
  return rated.filter((e) => !ranked.has(e.id)).length;
}

/** How much of its findings a model's ranking has, e.g. "top 50 of 383" or "12 ranked". */
function rankedCount(m) {
  return m.ranked_from > m.ranking.length ? `top ${num(m.ranking.length)} of ${num(m.ranked_from)}` : `${num(m.ranking.length)} ranked`;
}

/** The warning that a model's ranking is older than some of its results (empty when it is complete). */
function rankingWarning(m) {
  const n = missingFromRanking(m);
  return n ? `<div class="warn-note">This ranking is missing ${num(n)} finding${n === 1 ? "" : "s"} rated above info. It was probably made before every target had finished. Run all targets again with <span class="mono" style="white-space:nowrap">--rerank</span> to update it.</div>` : "";
}

/** A model's reason for its severity at the current stage (empty when there is none). */
function reasonOf(p) {
  if (!p) return "";
  const d = STAGE === "triage" ? p.triage : (p.enriched || p.triage);
  return d?.justification || "";
}

/** The Enrich / Triage switch; buttons carry data-stage. */
function stageSwitch() {
  return `<span class="stage-pick" data-tip="Which result the severities come from. Enrich uses finished targets, and triage for findings that were not enriched. Triage also includes unfinished targets.">Stage <span class="seg-ctl">${["enrich", "triage"].map((s) =>
    `<button data-stage="${s}" class="${STAGE === s ? "on" : ""}">${STAGE_NAME[s]}</button>`).join("")}</span></span>`;
}

/** Store the stage in the URL (enrich is the default, so it is left out). */
function saveStage() {
  const u = new URL(location.href);
  if (STAGE === "triage") u.searchParams.set("stage", "triage"); else u.searchParams.delete("stage");
  history.replaceState(null, "", u.href);
}

/** The finding id and Nessus plugin id as small tags; clicking one copies it. */
function idTags(f) {
  return `<span class="ids"><span class="idtag" data-copy="${esc(f.id)}" data-tip="Finding id · click to copy">${esc(f.id)}</span>` +
    `<span class="idtag" data-copy="${esc(f.plugin_id)}" data-tip="Nessus plugin id · click to copy"><b>plugin</b>${esc(f.plugin_id)}</span></span>`;
}

/** Copy the text of any clicked id tag to the clipboard without triggering the row click under it. */
function initCopy() {
  document.addEventListener("click", (e) => {
    const tag = e.target.closest("[data-copy]");
    if (!tag) return;
    e.stopPropagation();
    const text = tag.dataset.copy;
    const done = () => { tag.classList.add("copied"); setTimeout(() => tag.classList.remove("copied"), 900); };
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
    else fallbackCopy(text, done);
  }, true);
}

/** Copy text through a hidden text field, for browsers that block the clipboard API on local files. */
function fallbackCopy(text, done) {
  const ta = document.createElement("textarea");
  ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  try { document.execCommand("copy"); done(); } catch (e) { /* copy not available */ }
  ta.remove();
}

/** A severity chip with a letter (or the word when `full`), plus a tooltip. */
function chip(sev, full = false, tip = "") {
  if (!sev) return `<span class="sev sev-none" data-tip="${esc(tip || "Not analysed")}">–</span>`;
  const label = SEV_LABEL[sev];
  return `<span class="sev sev-${sev}${full ? " sev-full" : ""}" data-tip="${esc(tip ? `${label} · ${tip}` : label)}">${full ? label : SEV_SHORT[sev]}</span>`;
}

/** An arrow showing whether a model raised or lowered a severity compared with Nessus. */
function shiftMark(from, to) {
  if (!from || !to || from === to) return "";
  const up = SEV.indexOf(to) < SEV.indexOf(from);
  return `<span class="shift ${up ? "up" : "down"}" data-tip="${up ? "Raised" : "Lowered"} from Nessus ${SEV_LABEL[from]}">${up ? "▲" : "▼"}</span>`;
}

/** A pill describing how far apart the models are on one finding. */
function spreadPill(f) {
  if (f.rated < 2) return `<span class="faint">–</span>`;
  if (!f.spread) return `<span class="pill agree">agree</span>`;
  return `<span class="pill ${f.spread > 1 ? "d2" : "d1"}">${f.spread} level${f.spread > 1 ? "s" : ""} apart</span>`;
}

/** The severity colour legend. */
function sevLegend(withInfo = true) {
  return `<div class="legend">${SEV.filter((s) => withInfo || s !== "info").map((s) => `<span><i class="sev-bg-${s}"></i>${SEV_LABEL[s]}</span>`).join("")}</div>`;
}

/** A stacked severity bar; it fills `share` (0-1) of its track. */
function stackBar(counts, share, label = "", sevs = SEV) {
  const total = sevs.reduce((a, s) => a + counts[s], 0);
  const segs = sevs.filter((s) => counts[s]).map((s) =>
    `<span class="seg sev-bg-${s}" style="flex-grow:${counts[s]}" data-tip="${esc(label ? label + "\n" : "")}${SEV_LABEL[s]}: ${num(counts[s])} (${pct(counts[s], total)})"></span>`).join("");
  return `<div class="track"><div class="stack" style="width:${Math.max(share * 100, total ? 0.5 : 0)}%">${segs}</div></div>`;
}

/** A stacked bar of time per pipeline stage, coloured by stage order (light → dark). */
function stageBar(process, share, label = "") {
  const keys = Object.keys(STAGE_LABEL).filter((k) => process[k]);
  const total = keys.reduce((a, k) => a + process[k], 0);
  const segs = keys.map((k) => `<span class="seg stage-${Object.keys(STAGE_LABEL).indexOf(k) + 1}" style="flex-grow:${process[k]}" data-tip="${esc(label ? label + "\n" : "")}${STAGE_LABEL[k]}: ${dur(process[k])} (${pct(process[k], total)})"></span>`).join("");
  return `<div class="track"><div class="stack" style="width:${Math.max(share * 100, 0.5)}%">${segs}</div></div>`;
}

/** The stage colour legend for time charts. */
function stageLegend() {
  return `<div class="legend">${Object.entries(STAGE_LABEL).map(([k, l], i) => `<span><i class="stage-${i + 1}"></i>${l}</span>`).join("")}</div>`;
}

/** A 5×5 matrix of Nessus severity (rows) against a model's severity (columns), shaded by row share. */
function shiftMatrix(findings, modelName, title = "", link = "") {
  return pairMatrix(findings, (f) => f.nessus, (f) => f.per[modelName]?.sev, "Nessus", modelName, title, link);
}

/** A 5×5 matrix of source A's severity (rows) against source B's (columns), shaded by row share. */
function pairMatrix(findings, getA, getB, nameA, nameB, title = "", link = "") {
  const m = {}; let up = 0, down = 0, same = 0;
  for (const f of findings) {
    const a = getA(f), b = getB(f); if (!a || !b) continue;
    const k = a + ">" + b; m[k] = (m[k] || 0) + 1;
    const d = SEV.indexOf(b) - SEV.indexOf(a); if (d < 0) up++; else if (d > 0) down++; else if (b !== "info") same++;
  }
  const rated = up + down + same;
  let cells = `<div class="mh axis-note" data-tip="Rows: ${esc(nameA)} · columns: ${esc(nameB)}">A╲B</div>` + SEV.map((s) => `<div class="mh">${SEV_SHORT[s]}</div>`).join("");
  for (const r of SEV) {
    const rowTotal = SEV.reduce((a, c) => a + (m[r + ">" + c] || 0), 0);
    cells += `<div class="mh">${SEV_SHORT[r]}</div>`;
    for (const c of SEV) {
      const n = m[r + ">" + c] || 0, share = rowTotal ? n / rowTotal : 0;
      cells += `<div class="mc${r === c ? " diag" : ""}${share > 0.55 ? " dark" : ""}" style="background:color-mix(in oklab, var(--heat) ${Math.round(share * 90)}%, var(--surface-2))" data-tip="${esc(nameA)} ${SEV_LABEL[r]} → ${esc(nameB)} ${SEV_LABEL[c]}\n${num(n)} finding${n === 1 ? "" : "s"} (${pct(n, rowTotal)} of ${esc(nameA)} ${SEV_LABEL[r]})">${n || ""}</div>`;
    }
  }
  const head = title ? `<div class="matrix-title"><span>${link ? `<a href="${link}">${esc(title)}</a>` : esc(title)}</span></div>` : "";
  return `<div>${head}<div class="matrix" style="grid-template-columns:28px repeat(5,1fr)">${cells}</div>
    <div class="matrix-foot"><span class="shift up">▲</span> ${esc(nameB)} higher ${pct(up, rated)} · same ${pct(same, rated)} · <span class="shift down">▼</span> lower ${pct(down, rated)} <span class="faint">(info→info not counted)</span></div></div>`;
}

/** Show a floating tooltip for any element with a data-tip attribute. */
function initTooltip() {
  const tip = document.createElement("div");
  tip.className = "tip";
  document.body.appendChild(tip);
  document.addEventListener("mouseover", (e) => {
    const t = e.target.closest("[data-tip]");
    if (!t) { tip.style.display = "none"; return; }
    tip.textContent = t.dataset.tip;
    tip.style.display = "block";
  });
  document.addEventListener("mousemove", (e) => {
    if (tip.style.display !== "block") return;
    const x = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8);
    const y = e.clientY + 20 + tip.offsetHeight > innerHeight ? e.clientY - tip.offsetHeight - 12 : e.clientY + 20;
    tip.style.left = x + "px"; tip.style.top = y + "px";
  });
}

/** Read the saved theme choice (null when browser storage is blocked). */
function savedTheme() { try { return localStorage.getItem("report-theme"); } catch (e) { return null; } }

/** Save the theme choice, ignoring blocked storage. */
function saveTheme(v) { try { localStorage.setItem("report-theme", v); } catch (e) { /* not saved */ } }

/** Apply a theme choice (auto follows the system) to the page. */
function applyTheme(theme) {
  const root = document.documentElement;
  if (!theme || theme === "auto") delete root.dataset.theme; else root.dataset.theme = theme;
}

/** Wire the Auto / Light / Dark select in the header. */
function initTheme() {
  const sel = document.getElementById("theme");
  if (!sel) return;
  sel.value = savedTheme() || "auto";
  sel.onchange = () => { saveTheme(sel.value); applyTheme(sel.value); };
}

/** A link to an outside page, only for http(s) addresses; anything else is shown as plain text. */
function link(url, text, tip = "") {
  const t = tip ? ` data-tip="${esc(tip)}"` : "";
  return /^https?:\/\//i.test(url || "") ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer"${t}>${esc(text)}</a>` : `<span${t}>${esc(text)}</span>`;
}

/** Wire the tab buttons, remember the open tab in the URL hash, and call `onShow(id)` on change. */
function initTabs(onShow) {
  const btns = [...document.querySelectorAll(".tabs [data-tab]")];
  /** Show one tab panel and mark its button. */
  function show(id) {
    btns.forEach((b) => b.classList.toggle("on", b.dataset.tab === id));
    document.querySelectorAll(".panel").forEach((p) => { p.hidden = p.id !== "tab-" + id; });
    history.replaceState(null, "", location.pathname + location.search + "#" + id);
    onShow(id);
  }
  btns.forEach((b) => { b.onclick = () => show(b.dataset.tab); });
  const start = location.hash.slice(1);
  show(btns.some((b) => b.dataset.tab === start) ? start : btns[0].dataset.tab);
  return show;
}

/** A target's subtitle in the side panel: hostname and OS, then its open ports in a box that scrolls when there are many. */
function targetSub(t) {
  const facts = [t.hostname, t.os].filter(Boolean).map(esc).join(" · ");
  return facts + (t.ports.length ? `<div class="ports"><span>Open ports (${num(t.ports.length)})</span>
    <div class="ports-list" tabindex="0" role="region" aria-label="Open ports">${t.ports.map(esc).join(", ")}</div></div>` : "");
}

/** Open the side panel with a kind label ("Target", "Vulnerability"), a title, a subtitle line and body HTML. */
function openDrawer(kind, title, sub, body) {
  closeDrawer();
  const scrim = document.createElement("div"); scrim.className = "scrim"; scrim.onclick = closeDrawer;
  const d = document.createElement("aside"); d.className = "drawer"; d.setAttribute("role", "dialog"); d.setAttribute("aria-label", kind);
  d.innerHTML = `<div class="drawer-head"><div class="drawer-title"><span class="drawer-kind">${esc(kind)}</span><h2>${title}</h2><div class="sub">${sub}</div></div>
    <button class="x" aria-label="Close (Esc)" data-tip="Close (Esc)" data-close>×</button></div><div class="drawer-body">${body}</div>`;
  d.querySelector("[data-close]").onclick = closeDrawer;
  document.body.append(scrim, d);
  return d;
}

/** Close the side drawer if it is open. */
function closeDrawer() { document.querySelectorAll(".drawer, .scrim").forEach((n) => n.remove()); }
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

/** Sort rows by a column's sort value; `state` holds {key, asc}. */
function sortRows(rows, cols, state) {
  const col = cols.find((c) => c.key === state.key);
  if (!col || !col.sort) return rows;
  const dir = state.asc ? 1 : -1;
  return [...rows].sort((a, b) => { const x = col.sort(a), y = col.sort(b); return (x > y ? 1 : x < y ? -1 : 0) * dir; });
}

/** The header row of a sortable table; columns with `sort` get click-to-sort. */
function headRow(cols, state) {
  return "<tr>" + cols.map((c) => `<th class="${c.cls || ""}${state.key === c.key ? " sorted" + (state.asc ? " asc" : "") : ""}"${c.sort ? ` data-sort="${c.key}"` : ""}${c.tip ? ` data-tip="${esc(c.tip)}"` : ""}>${c.label}</th>`).join("") + "</tr>";
}

/** Make header clicks on a table change `state` and call `rerender`. */
function bindSort(table, state, rerender) {
  table.querySelector("thead").onclick = (e) => {
    const th = e.target.closest("[data-sort]"); if (!th) return;
    if (state.key === th.dataset.sort) state.asc = !state.asc; else { state.key = th.dataset.sort; state.asc = false; }
    rerender();
  };
}

/** A running model's time left as {value, note}, or null when the model is not running. */
function timeLeftText(m) {
  if (m.status !== "running") return null;
  const t = m.time_left;
  if (!t) return { value: "–", note: "shown once a target has finished" };
  return { value: "~" + dur(t.seconds), note: `done around ${t.finish} · ${t.remaining} target${t.remaining === 1 ? "" : "s"} left, ${t.slots} at a time · excluding ranking · as of ${t.as_of}` };
}

/** Sort key for an IPv4 address so 10.0.0.9 sorts before 10.0.0.10. */
function ipKey(host) { return host.split(".").map((p) => p.padStart(3, "0")).join("."); }

/** The time a model spent in total over all its stages. */
function processTotal(m) { return Object.values(m.process).reduce((a, b) => a + b, 0); }

applyTheme(savedTheme());
initCopy();
