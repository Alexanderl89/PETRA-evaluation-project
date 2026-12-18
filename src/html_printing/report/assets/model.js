"use strict";
const params = new URLSearchParams(location.search);
const M = REPORT.model;
const D = derive({ targets: REPORT.targets, models: [M] });
const W = [1e6, 1e4, 100, 1, 0];
const NAME = M.name;

/** A sort score for severity counts: any critical outweighs any number of highs, and so on. */
function score(c) { return c ? SEV.reduce((a, s, i) => a + c[s] * W[i], 0) : -1; }

/** This model's severity for a finding, or null when it has not rated it. */
function mine(f) { return f.per[NAME]?.sev || null; }

/** True when both Nessus and this model call a finding info, so it can be hidden by default. */
function isNoise(f) { return f.nessus === "info" && (mine(f) || "info") === "info"; }

/** Total seconds over a target's stages. */
function stageSum(res) { return Object.values(res.stage_times).reduce((a, b) => a + b, 0); }

let ROWS = [], BY_HOST = {}, MINE = [];

/** Recompute the per-target rows and this model's rated findings for the current stage. */
function recompute() {
  setStage(D, STAGE);
  ROWS = REPORT.targets.map((t) => {
    const res = M.results[t.host], vs = t.vulns.map((v) => D.byId[v.id]);
    const rated = vs.filter(mine);
    return { t, res, vs, c: usable(res) ? countSev(vs, mine) : null, nessus: countSev(vs, (f) => f.nessus),
      up: rated.filter((f) => SEV.indexOf(mine(f)) < SEV.indexOf(f.nessus)).length,
      down: rated.filter((f) => SEV.indexOf(mine(f)) > SEV.indexOf(f.nessus)).length,
      time: stageSum(res), noise: res.status === "done" && vs.every(isNoise) };
  });
  BY_HOST = Object.fromEntries(ROWS.map((r) => [r.t.host, r]));
  MINE = D.findings.filter(mine);
}
recompute();

// ---------------------------------------------------------------- header
document.title = `${NAME} · Recon report · ${REPORT.project}`;
document.getElementById("title").textContent = NAME;
const FAILED = Object.values(M.results).filter((r) => r.status === "failed").length;
const statusText = { complete: "Complete", running: "Running", incomplete: FAILED ? "Finished with failures" : "Not finished" }[M.status];
document.getElementById("sub").innerHTML = `<span class="status ${M.status}"><i></i>${statusText}</span> · updated ${REPORT.generated}`;
const sw = document.getElementById("switch");
sw.innerHTML = REPORT.models.map((m) => `<option value="${esc(m.name)}"${m.name === M.name ? " selected" : ""}>${esc(m.name)}</option>`).join("");
sw.onchange = () => { location.href = `../${encodeURIComponent(sw.value)}/model_report.html${location.hash}`; };

/** Switch the page to a stage and redraw everything that depends on it. */
function switchStage(stage) {
  STAGE = stage; saveStage(); recompute(); renderStageSwitch(); RENDER[currentTab]();
}

/** Render the Enrich / Triage switch in the header and redraw the open tab when it changes. */
function renderStageSwitch() {
  const el = document.getElementById("stage");
  el.innerHTML = stageSwitch();
  el.onclick = (e) => {
    const b = e.target.closest("[data-stage]");
    if (b && b.dataset.stage !== STAGE) switchStage(b.dataset.stage);
  };
}

// ---------------------------------------------------------------- overview

/** The tile with a running model's time left (empty when it is not running). */
function timeLeftTile() {
  const t = timeLeftText(M);
  return t ? `<div class="kpi"><div class="label">Time left ${helpMark("left")}</div><div class="value">${t.value}</div><div class="note">${t.note}</div></div>` : "";
}

/** The table of stage times on finished and unfinished targets, and the average times per target and
 *  per finding. The unfinished column is only shown when there is such time. */
function averagesTable() {
  const cell = (a, cls = "") => `<td class="num${cls}">${a ? `${avgDur(a.seconds)}<small>n=${num(a.n)}</small>` : "–"}</td>`;
  const split = M.averages.some((r) => r.unfinished > 0);
  const rows = M.averages.map((r) => `<tr class="${r.stage}"><td>${STAGE_LABEL[r.stage] || "Overall"}</td><td class="num">${dur(r.finished)}</td>
      ${split ? `<td class="num muted">${r.unfinished ? dur(r.unfinished) : "–"}</td>` : ""}
      ${cell(r.target_all, " sep")}${cell(r.target_used)}${cell(r.finding_all, " sep")}${cell(r.finding_handled)}</tr>`).join("");
  return `<div class="tbl-wrap"><table class="tbl avg-tbl"><thead>
      <tr><th></th><th class="c" colspan="${split ? 2 : 1}">Time on targets</th><th class="c sep" colspan="2">Average per target</th><th class="c sep" colspan="2">Average per finding</th></tr>
      <tr><th>Stage</th><th class="num" data-tip="Time on finished targets, which the averages use. The ranking is included here and in Overall.">Finished</th>
        ${split ? '<th class="num" data-tip="Time so far on failed, running and stopped targets. Not used in the averages.">Unfinished</th>' : ""}
        <th class="num sep" data-tip="Divided by every finished target. The stages add up to Overall.">All</th>
        <th class="num" data-tip="Divided by the finished targets that used the stage">When used</th>
        <th class="num sep" data-tip="Divided by every finding on the finished targets. The stages add up to Overall.">All</th>
        <th class="num" data-tip="Divided by the findings the stage handled">Handled</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

/** Render the Overview tab: headline numbers, Nessus vs this model, re-rating, stage times, problems and top priorities. */
function renderOverview() {
  const el = document.getElementById("tab-overview");
  const by = (s) => ROWS.filter((r) => r.res.status === s);
  const c = countSev(MINE, mine), n = countSev(D.findings, (f) => f.nessus);
  const sevs = SEV.slice(0, 4), tot = (x) => sevs.reduce((a, s) => a + x[s], 0), max = Math.max(tot(c), tot(n));
  const stages = Object.entries(M.process), maxS = Math.max(...stages.map(([, v]) => v));
  const unfinished = ROWS.filter((r) => r.c && r.res.status !== "done").length;
  const lost = Object.values(M.lost).reduce((a, b) => a + b, 0);
  const problems = ROWS.filter((r) => r.res.status !== "done");
  const top = M.ranking.slice(0, 5).map((id, i) => { const f = D.byId[id]; return `<div class="li" data-host="${esc(f.host)}" data-fid="${esc(id)}">
      <div><div class="t"><span class="faint">${i + 1}.</span> ${esc(f.name)}</div><div class="s"><span class="host">${esc(f.host)}</span> · ${esc(f.place)}</div></div>${chip(mine(f), true)}</div>`; }).join("");

  el.innerHTML = `
    <div class="kpis">
      <div class="kpi"><div class="label">Targets analysed</div><div class="value">${by("done").length}<span class="faint" style="font-size:.6em"> / ${ROWS.length}</span></div>
        <div class="note">${[["failed", by("failed").length], ["running", by("running").length], ["waiting", by("waiting").length]].filter(([, k]) => k).map(([l, k]) => `${k} ${l}`).join(" · ") || "all done"}</div></div>
      <div class="kpi"><div class="label">Critical</div><div class="value">${num(c.critical)}</div><div class="note">Nessus: ${num(n.critical)}</div></div>
      <div class="kpi"><div class="label">High</div><div class="value">${num(c.high)}</div><div class="note">Nessus: ${num(n.high)}</div></div>
      <div class="kpi"><div class="label">Enriched</div><div class="value">${num(ROWS.reduce((a, r) => a + r.res.enriched.length, 0))}</div><div class="note">findings looked up in CVE sources</div></div>
      <div class="kpi"><div class="label">Process time</div><div class="value">${dur(processTotal(M))}</div><div class="note">${dur(M.elapsed)} elapsed</div></div>
      ${timeLeftTile()}
      <div class="kpi"><div class="label">Ranking</div><div class="value">${M.ranking.length ? num(M.ranking.length) : "–"}</div><div class="note">${M.ranked_from > M.ranking.length ? rankedCount(M) : M.ranking.length ? "findings ranked" : "made when every target is done"}</div></div>
    </div>
    <div class="card"><div class="card-head"><h2>Severity: Nessus vs ${esc(NAME)}</h2><span class="hint">Info not shown (${num(n.info)} from Nessus, ${num(c.info)} from the model)${unfinished ? ` · includes triage from ${unfinished} unfinished target${unfinished === 1 ? "" : "s"}` : ""}</span>${helpMark("stages")}</div>
      ${sevLegend(false)}<div style="height:10px"></div>
      <div class="bars"><div class="name base">Nessus (scanner)</div>${stackBar(n, tot(n) / max, "Nessus", sevs)}<div class="total">${num(tot(n))}</div>
      <div class="name base">${esc(NAME)}</div>${stackBar(c, tot(c) / max, NAME, sevs)}<div class="total">${num(tot(c))}</div></div></div>
    <div class="grid-2">
      <div class="card"><div class="card-head"><h2>How it re-rated Nessus</h2><span class="hint">Rows: Nessus. Columns: this model.</span></div>
        <div style="max-width:360px">${shiftMatrix(D.findings, NAME)}</div></div>
      <div class="card"><div class="card-head"><h2>Time per stage</h2>${helpMark("times")}<span class="hint">Summed over targets${lost ? ` · ${dur(lost)} lost to dropped connections left out` : ""}</span></div>
        <div class="bars">${stages.map(([k, v]) => `<div class="name">${STAGE_LABEL[k]}</div><div class="track"><div class="bar1" style="width:${(v / maxS) * 100}%" data-tip="${STAGE_LABEL[k]}: ${dur(v)}"></div></div><div class="total">${dur(v)}</div>`).join("")}</div>
        <div style="height:12px"></div>${averagesTable()}
        <div class="matrix-foot">Averages use the Finished time only. n is what each average is divided by. Overall averages leave out the ranking.</div></div>
    </div>
    <div class="grid-2">
      ${problems.length ? `<div class="card"><div class="card-head"><h2>Not finished</h2><span class="hint">${problems.length} target${problems.length === 1 ? "" : "s"}</span></div><div class="list">${problems.map((r) => `
        <div class="li" data-host="${esc(r.t.host)}"><div><div class="t"><span class="host">${esc(r.t.host)}</span> <span class="faint">${esc(r.t.hostname)}</span></div>
        <div class="s">${esc([statusReason(r.res), triagedText(r.res)].filter(Boolean).join(" · "))}</div></div>
        <span class="status ${r.res.status}"><i></i>${r.res.status}</span></div>`).join("")}</div></div>` : ""}
      <div class="card"><div class="card-head"><h2>Top priorities</h2><span class="hint"><a href="#ranking" data-go="ranking">Full ranking →</a></span></div>
        <div class="list">${top || '<div class="empty">No ranking yet. It is made when every target is done.</div>'}</div></div>
    </div>`;
  el.querySelectorAll(".li").forEach((li) => { li.onclick = () => openTarget(li.dataset.host, li.dataset.fid); });
  el.querySelector("[data-go]").onclick = (e) => { e.preventDefault(); showTab("ranking"); };
}

// ---------------------------------------------------------------- targets
const TG = { q: "", status: "all", hideNoise: true, sort: { key: "sev", asc: false } };

/** Render the Targets tab: one row per target with its severity mix, change vs Nessus and time. */
function renderTargets() {
  const el = document.getElementById("tab-targets");
  const sevs = SEV.slice(0, 4);
  const max = Math.max(1, ...ROWS.map((r) => (r.c ? sevs.reduce((a, s) => a + r.c[s], 0) : 0)));
  const cols = [
    { key: "host", label: "Target", sort: (r) => ipKey(r.t.host) },
    { key: "os", label: "OS", sort: (r) => r.t.os },
    { key: "status", label: "Status", sort: (r) => r.res.status },
    { key: "sev", label: "Severity mix", tip: "Findings above info, bar length = count", sort: (r) => (r.c ? score(r.c) : 1e12) },
    ...sevs.map((s) => ({ key: s, label: SEV_SHORT[s], cls: "num", tip: SEV_LABEL[s], sort: (r) => r.c?.[s] ?? -1 })),
    { key: "shift", label: "vs Nessus", tip: "▲ raised · ▼ lowered", cls: "num", sort: (r) => r.up - r.down },
    { key: "time", label: "Time", cls: "num", sort: (r) => r.time },
  ];
  const q = TG.q.trim().toLowerCase();
  let rows = ROWS.filter((r) => (!q || (r.t.host + " " + r.t.hostname + " " + r.t.os).toLowerCase().includes(q))
    && (TG.status === "all" || r.res.status === TG.status) && (!TG.hideNoise || !r.noise));
  rows = sortRows(rows, cols, TG.sort);
  const body = rows.map((r) => {
    const st = r.res.status;
    const tip = [statusReason(r.res), triageHidden(r.res) ? "Triage results available: switch to Triage" : ""].filter(Boolean).join("\n");
    const statusCell = `<span class="status ${st}"${tip ? ` data-tip="${esc(tip)}"` : ""}><i></i>${st === "failed" ? `failed at ${r.res.failed_stage}` : st}</span>${triagedText(r.res) ? ` <span class="faint" style="font-size:12px">${triagedText(r.res)}</span>` : ""}`;
    const total = r.c ? sevs.reduce((a, s) => a + r.c[s], 0) : 0;
    return `<tr class="click" data-host="${esc(r.t.host)}"><td><span class="host">${esc(r.t.host)}</span> <span class="faint" style="font-size:12px">${esc(r.t.hostname)}</span></td>
      <td class="muted ellip" style="max-width:200px">${esc(r.t.os)}</td><td>${statusCell}</td>
      <td style="min-width:160px">${r.c ? (total ? `<div class="mini">${stackBar(r.c, total / max, r.t.host, sevs)}</div>` : '<span class="faint">info only</span>') : ""}</td>
      ${sevs.map((s) => `<td class="num">${r.c && r.c[s] ? r.c[s] : '<span class="faint">·</span>'}</td>`).join("")}
      <td class="num">${r.up ? `<span class="shift up">▲${r.up}</span>` : ""} ${r.down ? `<span class="shift down">▼${r.down}</span>` : ""}</td>
      <td class="num muted">${r.time ? dur(r.time) : ""}</td></tr>`;
  }).join("");
  const opt = (v, l) => `<option value="${v}"${TG.status === v ? " selected" : ""}>${l} (${v === "all" ? ROWS.length : ROWS.filter((r) => r.res.status === v).length})</option>`;

  el.innerHTML = `<div class="card" style="padding-bottom:12px"><div class="toolbar">
      <input type="search" placeholder="Search IP, hostname or OS" value="${esc(TG.q)}" data-f="q">
      <select data-f="status">${opt("all", "All")}${opt("done", "Done")}${opt("failed", "Failed")}${opt("running", "Running")}${opt("waiting", "Waiting")}</select>
      <label><input type="checkbox" data-f="hideNoise"${TG.hideNoise ? " checked" : ""}> Hide info-only targets (${ROWS.filter((r) => r.noise).length})</label>
      <span class="spacer"></span><span class="count">${rows.length} targets · click a row to open</span></div></div>
    <div class="tbl-wrap tall"><table class="tbl"><thead>${headRow(cols, TG.sort)}</thead><tbody>${body || `<tr><td colspan="${cols.length}" class="empty">No targets match.</td></tr>`}</tbody></table></div>`;
  bindSort(el.querySelector("table"), TG.sort, renderTargets);
  bindFilters(el, TG, renderTargets);
  el.querySelectorAll("tbody tr.click").forEach((tr) => { tr.onclick = () => openTarget(tr.dataset.host); });
}

/** Wire a toolbar's search box, selects and checkboxes to a filter state object, re-rendering on change. */
function bindFilters(el, state, rerender) {
  el.querySelectorAll("[data-f]").forEach((inp) => {
    const k = inp.dataset.f;
    if (inp.type === "checkbox") inp.onchange = () => { state[k] = inp.checked; state.limit = 150; rerender(); };
    else if (inp.tagName === "SELECT") inp.onchange = () => { state[k] = inp.value; state.limit = 150; rerender(); };
    else inp.oninput = () => {
      state[k] = inp.value; state.limit = 150; const pos = inp.selectionStart; rerender();
      const again = el.querySelector(`[data-f="${k}"]`); again.focus(); again.setSelectionRange(pos, pos);
    };
  });
}

// ---------------------------------------------------------------- findings
const FI = { q: "", changed: false, hideNoise: true, sev: "all", limit: 150, sort: { key: "sev", asc: false } };

/** Render the Findings tab: every finding with Nessus' and this model's severity and its sources. */
function renderFindings() {
  const el = document.getElementById("tab-findings");
  const cols = [
    { key: "id", label: "ID", sort: (f) => f.id },
    { key: "plugin", label: "Plugin", sort: (f) => +f.plugin_id },
    { key: "name", label: "Vulnerability", sort: (f) => f.name },
    { key: "host", label: "Host", sort: (f) => ipKey(f.host) },
    { key: "nessus", label: "Nessus", cls: "c sep", sort: (f) => -SEV.indexOf(f.nessus) },
    { key: "sev", label: "This model", cls: "c", sort: (f) => -SEV.indexOf(mine(f)) * 10 - SEV.indexOf(f.nessus) / 10 },
    { key: "src", label: "Sources", cls: "num sep", sort: (f) => f.per[NAME].enriched?.enrichments.length ?? -1 },
    { key: "poc", label: "PoC", cls: "c", sort: (f) => f.per[NAME].enriched?.poc_links.length ?? -1 },
  ];
  const q = FI.q.trim().toLowerCase();
  const list = MINE.filter((f) => (!FI.hideNoise || !isNoise(f)) && (!FI.changed || mine(f) !== f.nessus) && (FI.sev === "all" || mine(f) === FI.sev)
    && (!q || `${f.name} ${f.host} ${f.ports.join(" ")} ${f.id} ${f.plugin_id}`.toLowerCase().includes(q)));
  const rows = sortRows(list, cols, FI.sort), shown = Math.min(rows.length, FI.limit);
  const body = rows.slice(0, shown).map((f) => { const e = f.per[NAME].enriched; return `<tr class="click" data-host="${esc(f.host)}" data-fid="${esc(f.id)}">
      <td><span class="idtag" data-copy="${esc(f.id)}" data-tip="Finding id · click to copy">${esc(f.id)}</span></td>
      <td><span class="idtag" data-copy="${esc(f.plugin_id)}" data-tip="Nessus plugin id · click to copy">${esc(f.plugin_id)}</span></td>
      <td class="ellip">${esc(f.name)}</td><td><span class="host">${esc(f.host)}:${esc(f.port)}</span></td>
      <td class="c sep">${chip(f.nessus, false, "Nessus")}</td><td class="c">${chip(mine(f), false, NAME)}${shiftMark(f.nessus, mine(f))}</td>
      <td class="num sep">${e ? e.enrichments.length : '<span class="faint">–</span>'}</td><td class="c">${e && e.poc_links.length ? "✓" : ""}</td></tr>`; }).join("");
  const sevOpt = ["all", ...SEV].map((s) => `<option value="${s}"${FI.sev === s ? " selected" : ""}>${s === "all" ? "Any severity" : SEV_LABEL[s]}</option>`).join("");

  el.innerHTML = `<div class="card" style="padding-bottom:12px"><div class="toolbar">
      <input type="search" placeholder="Search name, host, port, finding id or plugin id" value="${esc(FI.q)}" data-f="q">
      <select data-f="sev">${sevOpt}</select>
      <label><input type="checkbox" data-f="changed"${FI.changed ? " checked" : ""}> Only where it differs from Nessus</label>
      <label><input type="checkbox" data-f="hideNoise"${FI.hideNoise ? " checked" : ""}> Hide info-only</label>
      <span class="spacer"></span><span class="count">${num(rows.length)} findings</span></div></div>
    <div class="tbl-wrap tall"><table class="tbl"><thead>${headRow(cols, FI.sort)}</thead><tbody>${body || `<tr><td colspan="${cols.length}" class="empty">No findings match.</td></tr>`}</tbody></table>
      ${shown < rows.length ? `<div class="more-row"><button class="btn" data-more>Show ${Math.min(150, rows.length - shown)} more</button> <span class="faint">${shown} of ${num(rows.length)}</span></div>` : ""}</div>`;
  bindSort(el.querySelector("table"), FI.sort, renderFindings);
  bindFilters(el, FI, renderFindings);
  const mb = el.querySelector("[data-more]"); if (mb) mb.onclick = () => { FI.limit += 150; renderFindings(); };
  el.querySelectorAll("tbody tr.click").forEach((tr) => { tr.onclick = () => openTarget(tr.dataset.host, tr.dataset.fid); });
}

// ---------------------------------------------------------------- ranking
const RK = { n: 10 };

/** Render the Ranking tab: this model's priority order, with Top 5 / 10 / 20 / all. */
function renderRanking() {
  const el = document.getElementById("tab-ranking");
  if (!M.ranking.length) {
    const failed = ROWS.filter((r) => r.res.status === "failed").length;
    el.innerHTML = `<div class="card empty">No ranking yet. A ranking is made when every target is done${failed ? `; ${failed} target${failed === 1 ? "" : "s"} failed and need a re-run` : M.status === "running" ? "; this model is still running" : ""}.</div>`;
    return;
  }
  const n = RK.n === 0 ? M.ranking.length : RK.n;
  const items = M.ranking.slice(0, n).map((id, i) => { const f = D.byId[id], e = f.per[NAME].enriched; return `<li data-host="${esc(f.host)}" data-fid="${esc(id)}">
      <span class="r">${i + 1}</span>${chip(mine(f), true)}<span class="t">${esc(f.name)} <span class="faint">${shiftMark(f.nessus, mine(f))}</span></span>
      <span class="host faint">${esc(f.host)}:${esc(f.port)} ${idTags(f)}</span><span class="k">${e && e.poc_links.length ? "PoC" : ""}</span></li>`; }).join("");
  el.innerHTML = `<div class="card" style="padding-bottom:12px"><div class="toolbar"><span>Show</span>
      <span class="seg-ctl">${[[5, "Top 5"], [10, "Top 10"], [20, "Top 20"], [0, `All (${M.ranking.length})`]].map(([v, l]) => `<button data-n="${v}" class="${RK.n === v ? "on" : ""}">${l}</button>`).join("")}</span>
      <span class="muted">${M.ranked_from > M.ranking.length ? `The ${rankedCount(M)} findings. ` : ""}Most important to fix first. Click one to see the target.</span></div></div>
    ${rankingWarning(M)}<div class="rank-col rank-list"><ol>${items}</ol></div>`;
  el.querySelectorAll("[data-n]").forEach((b) => { b.onclick = () => { RK.n = +b.dataset.n; renderRanking(); }; });
  el.querySelectorAll("li[data-fid]").forEach((li) => { li.onclick = () => openTarget(li.dataset.host, li.dataset.fid); });
}

// ---------------------------------------------------------------- drawer

/** The "Triage: Medium → Enrich: High" line with the other stage's reason, when enrich changed the severity (else empty). */
function stageChange(p) {
  const t = p.triage, e = p.enriched;
  if (!t || !e || t.severity === e.severity) return "";
  const other = STAGE === "triage" ? e : t;
  return `<div class="stage-chg"><span>Triage ${chip(t.severity)}</span><span class="faint">→</span><span>Enrich ${chip(e.severity)}</span>
    <span class="muted">${STAGE_NAME[STAGE === "triage" ? "enrich" : "triage"]} reason: ${esc(other.justification || "none saved")}</span></div>`;
}

/** A card for one finding at the current stage: severity, the change vs Nessus and vs the other stage, the reasoning and (enrich) the sources. */
function findingCard(f) {
  const p = f.per[NAME], e = p.enriched, d = (STAGE === "triage" ? p.triage : e || p.triage) || e, sev = p.sev;
  const src = e && STAGE === "enrich" ? e.enrichments.map((x) => `${link(x.references[0], x.title + (x.ids.length ? " (" + x.ids.join(", ") + ")" : ""), x.summary)}`).concat(e.poc_links.map((u) => link(u, "PoC / exploit", u))).join("") : "";
  return `<div class="fcard ${sev}" data-fid="${esc(f.id)}"><div class="fh">${chip(sev, true)}<b>${esc(d.title)}</b>${idTags(f)}</div>
    <div class="meta">${esc(f.place)} · Nessus ${f.nessus ? SEV_LABEL[f.nessus] : "unknown"}${shiftMark(f.nessus, sev)}</div>
    ${f.where.length ? `<details class="fold places"><summary>Found on ${num(f.where.length)} places</summary><div>${f.where.map((w) => `<span>${esc(w)}</span>`).join("")}</div></details>` : ""}
    ${stageChange(p)}<p>${esc(d.summary)}</p><p class="why">${esc(d.justification)}</p>${src ? `<div class="src">${src}</div>` : ""}</div>`;
}

/** Open the drawer for one target: status and times, Nessus vs this model, finding cards and the raw files. */
function openTarget(host, focusId) {
  const r = BY_HOST[host], t = r.t, res = r.res, sevs = SEV.slice(0, 4);
  const times = Object.entries(res.stage_times).map(([k, v]) => `${STAGE_LABEL[k]} <b>${dur(v)}</b>`).join(" · ");
  const order = (f) => SEV.indexOf(mine(f)) * 10 + SEV.indexOf(f.nessus);
  const rated = r.vs.filter(mine).sort((a, b) => order(a) - order(b));
  const main = rated.filter((f) => mine(f) !== "info"), info = rated.filter((f) => mine(f) === "info");
  const lowered = info.filter((f) => f.nessus !== "info");
  const tot = (x) => sevs.reduce((a, s) => a + x[s], 0), max = Math.max(tot(r.nessus), r.c ? tot(r.c) : 0, 1);
  const triaged = triagedText(res) ? ` <span class="muted">· ${triagedText(res)}</span>` : "";
  const statusBox = res.status === "failed" ? `<div class="card" style="border-color:var(--bad)"><b>Failed at ${res.failed_stage}.</b> <span class="muted">${esc(res.failed_error)}</span>${triaged}</div>`
    : res.status !== "done" ? `<div class="card"><span class="status ${res.status}"><i></i>${esc(statusReason(res))}</span>${triaged}</div>` : "";

  const d = openDrawer("Target", `<span class="host">${esc(host)}</span>`, targetSub(t), `
    <div class="facts"><span><span class="status ${res.status}"><i></i>${res.status}</span></span>${times ? `<span>${times}</span>` : ""}
      <span><a href="../Targetanalysis.html?host=${encodeURIComponent(host)}#targets">Compare all models on this target →</a></span></div>
    ${statusBox}${triageHidden(res) ? triageHint() : ""}
    <div class="card"><div class="bars"><div class="name base">Nessus</div>${stackBar(r.nessus, tot(r.nessus) / max, "Nessus", sevs)}<div class="total">${tot(r.nessus)}</div>
      ${r.c ? `<div class="name base">${esc(NAME)}</div>${stackBar(r.c, tot(r.c) / max, NAME, sevs)}<div class="total">${tot(r.c)}</div>` : ""}</div></div>
    ${main.length ? `<h3>Findings (${main.length})</h3><div class="stack-v">${main.map(findingCard).join("")}</div>` : r.c ? `<div class="empty">Nothing above info ${res.status === "done" ? "on this target" : "among the triaged findings"}.</div>` : ""}
    ${info.length ? `<details class="fold"><summary>${info.length} rated info${lowered.length ? ` · <b style="color:var(--ink)">${lowered.length} lowered from Nessus</b>` : ""}</summary><div>${info.map((f) =>
      `<div style="font-size:12.5px;display:flex;gap:8px;align-items:center;padding:2px 0">${f.nessus !== "info" ? chip(f.nessus, false, "Nessus") : '<span class="sev sev-none" style="visibility:hidden">–</span>'}${idTags(f)}<span><span class="${f.nessus === "info" ? "faint" : ""}">${esc(f.name)} · ${esc(f.place)}</span>${reasonOf(f.per[NAME]) ? `<br><span class="muted">${esc(reasonOf(f.per[NAME]))}</span>` : ""}</span></div>`).join("")}</div></details>` : ""}
    ${res.files.length ? `<details class="fold"><summary>Files: state files and run log</summary><div style="font-size:12.5px;display:flex;flex-wrap:wrap;gap:6px 14px">${res.files.map((name) => `<a href="${encodeURIComponent(res.dir)}/${encodeURIComponent(name)}" target="_blank" rel="noopener">${esc(name)}</a>`).join("")}</div></details>` : ""}`);
  const show = d.querySelector("[data-show-triage]");
  if (show) show.onclick = () => { switchStage("triage"); openTarget(host, focusId); };
  if (focusId) {
    const card = d.querySelector(`.fcard[data-fid="${CSS.escape(focusId)}"]`);
    if (card) { card.style.outline = "2px solid var(--accent)"; card.scrollIntoView({ block: "center" }); }
  }
}

// ---------------------------------------------------------------- triage → enrich
const SC = { q: "", changed: true, limit: 150, sort: { key: "change", asc: false } };

/** Render the Triage → Enrich tab (finished targets only): how enrich changed this model's triage severities, as numbers, a matrix and a table. */
function renderStages() {
  const el = document.getElementById("tab-stages");
  const finished = (f) => M.results[f.host].status === "done";
  const tri = (f) => (finished(f) ? f.per[NAME]?.triage?.severity : null), enr = (f) => f.per[NAME]?.enriched?.severity;
  const both = D.findings.filter((f) => tri(f) && enr(f));
  const gap = (f) => SEV.indexOf(tri(f)) - SEV.indexOf(enr(f));   // > 0: enrich rated it higher
  const raised = both.filter((f) => gap(f) > 0).length, lowered = both.filter((f) => gap(f) < 0).length;
  const skipped = D.findings.filter((f) => tri(f) && tri(f) !== "info" && !enr(f)).length;
  const q = SC.q.trim().toLowerCase();
  const list = both.filter((f) => (!SC.changed || gap(f)) && (!q || `${f.name} ${f.host} ${f.ports.join(" ")} ${f.id} ${f.plugin_id}`.toLowerCase().includes(q)));
  const cols = [
    { key: "id", label: "ID", sort: (f) => f.id }, { key: "plugin", label: "Plugin", sort: (f) => +f.plugin_id },
    { key: "name", label: "Vulnerability", sort: (f) => f.name }, { key: "host", label: "Host", sort: (f) => ipKey(f.host) },
    { key: "triage", label: "Triage", cls: "c sep", sort: (f) => -SEV.indexOf(tri(f)) },
    { key: "enrich", label: "Enrich", cls: "c", sort: (f) => -SEV.indexOf(enr(f)) },
    { key: "change", label: "Change", cls: "sep", sort: (f) => Math.abs(gap(f)) * 10 - SEV.indexOf(enr(f)) / 10 },
  ];
  const rows = sortRows(list, cols, SC.sort), shown = Math.min(rows.length, SC.limit);
  const body = rows.slice(0, shown).map((f) => { const g = gap(f), p = f.per[NAME]; return `<tr class="click" data-fid="${esc(f.id)}">
      <td><span class="idtag" data-copy="${esc(f.id)}" data-tip="Finding id · click to copy">${esc(f.id)}</span></td>
      <td><span class="idtag" data-copy="${esc(f.plugin_id)}" data-tip="Nessus plugin id · click to copy">${esc(f.plugin_id)}</span></td>
      <td class="ellip">${esc(f.name)}</td><td><span class="host">${esc(f.host)}:${esc(f.port)}</span></td>
      <td class="c sep">${chip(tri(f), false, "Triage")}</td><td class="c">${chip(enr(f), false, "Enrich")}</td>
      <td class="sep">${g ? `<span class="pill ${Math.abs(g) > 1 ? "d2" : "d1"}">${g > 0 ? "▲ raised" : "▼ lowered"} ${Math.abs(g)}</span>` : '<span class="pill agree">kept</span>'}</td></tr>
      <tr class="detail" data-for="${esc(f.id)}" hidden><td colspan="${cols.length}"><div class="just">
        <span>Triage</span>${chip(tri(f))}<span class="muted">${esc(p.triage.justification || "none saved")}</span>
        <span>Enrich</span>${chip(enr(f))}<span class="muted">${esc(p.enriched.justification || "none saved")}</span></div></td></tr>`; }).join("");

  el.innerHTML = `
    <div class="kpis">
      <div class="kpi"><div class="label">Enriched</div><div class="value">${num(both.length)}</div><div class="note">findings with both a triage and an enrich result</div></div>
      <div class="kpi"><div class="label">Kept</div><div class="value">${pct(both.length - raised - lowered, both.length)}</div><div class="note">${num(both.length - raised - lowered)} same severity after enrich</div></div>
      <div class="kpi"><div class="label">Raised by enrich</div><div class="value">${num(raised)}</div><div class="note">${pct(raised, both.length)} of enriched</div></div>
      <div class="kpi"><div class="label">Lowered by enrich</div><div class="value">${num(lowered)}</div><div class="note">${pct(lowered, both.length)} of enriched</div></div>
      <div class="kpi"><div class="label">Not enriched</div><div class="value">${num(skipped)}</div><div class="note">triage above info without an enrich result</div></div>
    </div>
    <div class="card"><div class="card-head"><h2>Triage against enrich</h2><span class="hint">Rows: the triage severity. Columns: the severity after enrich. The outlined diagonal means enrich kept it. Finished targets only.</span></div>
      <div style="max-width:380px">${pairMatrix(both, tri, enr, "Triage", "Enrich")}</div></div>
    <div class="card"><div class="toolbar">
      <input type="search" placeholder="Search name, host, port, finding id or plugin id" value="${esc(SC.q)}" data-f="q">
      <label><input type="checkbox" data-f="changed"${SC.changed ? " checked" : ""}> Only where enrich changed the severity</label>
      <span class="spacer"></span><span class="count">${num(rows.length)} findings · click a row for both reasons</span></div></div>
    <div class="tbl-wrap tall"><table class="tbl grid-tbl"><thead>${headRow(cols, SC.sort)}</thead><tbody>${body || `<tr><td colspan="${cols.length}" class="empty">${SC.changed ? "Enrich kept every severity." : "No enriched findings."}</td></tr>`}</tbody></table>
      ${shown < rows.length ? `<div class="more-row"><button class="btn" data-more>Show ${Math.min(150, rows.length - shown)} more</button></div>` : ""}</div>`;
  bindSort(el.querySelector("table"), SC.sort, renderStages);
  bindFilters(el, SC, renderStages);
  const mb = el.querySelector("[data-more]"); if (mb) mb.onclick = () => { SC.limit += 150; renderStages(); };
  el.querySelectorAll("tbody tr.click").forEach((tr) => {
    tr.onclick = () => { const det = el.querySelector(`tr.detail[data-for="${CSS.escape(tr.dataset.fid)}"]`); det.hidden = !det.hidden; };
  });
}

// ---------------------------------------------------------------- start
const RENDER = { overview: renderOverview, targets: renderTargets, findings: renderFindings, stages: renderStages, ranking: renderRanking };
let currentTab = "overview";
initTheme();
initTooltip();
initHelp();
renderStageSwitch();
const showTab = initTabs((id) => { currentTab = id; RENDER[id](); });
if (params.get("host") && BY_HOST[params.get("host")]) openTarget(params.get("host"));
