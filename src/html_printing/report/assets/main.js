"use strict";
const D = derive(REPORT);
const MODELS = REPORT.models;
const W = [1e6, 1e4, 100, 1, 0];
const params = new URLSearchParams(location.search);

/** Link to one model's own page (it sits in the model's folder); `extra` is a "?host=..." or "#tab" suffix. */
function modelUrl(name, extra = "") { return `${encodeURIComponent(name)}/model_report.html${extra}`; }

/** A model name without the quantisation suffix, for narrow columns. */
function short(name) { return name.replace(/-q\d+$/, ""); }

/** A sort score for severity counts: any critical outweighs any number of highs, and so on. */
function score(c) { return c ? SEV.reduce((a, s, i) => a + c[s] * W[i], 0) : -1; }

// ---------------------------------------------------------------- sources (which of Nessus / Consensus / models are shown)
const SEL = (() => {
  const src = params.get("src");
  const on = src ? new Set(src.split(",")) : null;
  return { nessus: !on || on.has("nessus"), consensus: !on || on.has("consensus"),
           models: new Set(MODELS.map((m) => m.name).filter((n) => !on || on.has(n))) };
})();
let VIS = [], RANKED = [], TARGETS = [], BY_HOST = {};

/** True when a finding is info for Nessus and for every chosen model, so it can be hidden by default. */
function isNoise(f) { return f.nessus === "info" && (f.s.worst || "info") === "info"; }

/** Recompute everything that depends on the chosen models and stage: severities, agreement, consensus and per-target counts. */
function recompute() {
  setStage(D, STAGE);
  VIS = MODELS.filter((m) => SEL.models.has(m.name));
  RANKED = VIS.filter((m) => m.ranking.length);
  const names = VIS.map((m) => m.name);
  for (const f of D.findings) f.s = agreement(names.map((n) => f.per[n]?.sev).filter(Boolean));
  TARGETS = REPORT.targets.map((t) => {
    const vs = t.vulns.map((v) => D.byId[v.id]);
    const per = {};
    for (const m of MODELS) {
      const res = m.results[t.host];
      per[m.name] = { res, counts: usable(res) ? countSev(vs, (f) => f.per[m.name]?.sev) : null };
    }
    return { t, vs, per, nessus: countSev(vs, (f) => f.nessus), consensus: countSev(vs, (f) => f.s.consensus),
             differ: vs.filter((f) => f.s.spread > 0 && !isNoise(f)).length, noise: vs.every(isNoise) };
  });
  BY_HOST = Object.fromEntries(TARGETS.map((r) => [r.t.host, r]));
}

/** Every chosen source as {key, name, get(f) → severity}, in display order: Nessus, Consensus, then models. */
function sources() {
  return [
    ...(SEL.nessus ? [{ key: "nessus", name: "Nessus", get: (f) => f.nessus }] : []),
    ...(SEL.consensus ? [{ key: "consensus", name: "Consensus", get: (f) => f.s.consensus }] : []),
    ...VIS.map((m) => ({ key: m.name, name: m.name, model: m, get: (f) => f.per[m.name]?.sev })),
  ];
}

/** The consensus of a finding in words: "avg 2.25 · 1 Critical, 1 High, 2 Low" (or why there is none). */
function consensusText(s) {
  if (!s.consensus) return s.rated ? "Only one shown model rated it" : "Not analysed";
  return `avg ${s.average.toFixed(2)} · ${Object.entries(s.votes).map(([sev, n]) => `${n} ${SEV_LABEL[sev]}`).join(", ")}`;
}

/** A source's severity chip for a finding; the consensus chip has its average and votes in the tooltip. */
function sourceChip(source, f) {
  return chip(source.get(f), false, source.key === "consensus" ? `Consensus\n${consensusText(f.s)}` : source.name);
}

/** Switch the page to a stage and redraw everything that depends on it. */
function switchStage(stage) {
  STAGE = stage; saveStage(); saveSources(); recompute(); renderSources(); RENDER[currentTab]();
}

/** Render the sources picker in the top bar and wire its chips and quick buttons. */
function renderSources() {
  const el = document.getElementById("sources");
  const chipBtn = (key, label, on, base) => `<button class="schip${on ? " on" : ""}${base ? " base" : ""}" data-src="${esc(key)}" aria-pressed="${on}">${esc(label)}</button>`;
  el.innerHTML = `<div class="wrap"><span class="lbl">Sources</span>
    ${chipBtn("nessus", "Nessus", SEL.nessus, true)}${chipBtn("consensus", "Consensus", SEL.consensus, true)}
    ${MODELS.map((m) => chipBtn(m.name, m.name, SEL.models.has(m.name))).join("")}
    <span class="quick">${stageSwitch()}<button class="btn" data-q="all">All</button><button class="btn" data-q="models">Models only</button></span></div>`;
  el.onclick = (e) => {
    const chipEl = e.target.closest("[data-src]"), q = e.target.closest("[data-q]"), st = e.target.closest("[data-stage]");
    if (st) {
      if (st.dataset.stage !== STAGE) switchStage(st.dataset.stage);
      return;
    } else if (chipEl) {
      const k = chipEl.dataset.src;
      if (k === "nessus") SEL.nessus = !SEL.nessus;
      else if (k === "consensus") SEL.consensus = !SEL.consensus;
      else if (SEL.models.has(k)) { if (SEL.models.size > 1) SEL.models.delete(k); } else SEL.models.add(k);
    } else if (q) {
      SEL.models = new Set(MODELS.map((m) => m.name));
      SEL.nessus = SEL.consensus = q.dataset.q === "all";
    } else return;
    saveSources(); recompute(); renderSources(); RENDER[currentTab]();
  };
}

/** Put the chosen sources (and the compare pair) in the URL so the view can be shared. */
function saveSources() {
  const u = new URL(location.href);
  const all = SEL.nessus && SEL.consensus && SEL.models.size === MODELS.length;
  if (all) u.searchParams.delete("src");
  else u.searchParams.set("src", [...(SEL.nessus ? ["nessus"] : []), ...(SEL.consensus ? ["consensus"] : []), ...SEL.models].join(","));
  if (CMP.a) { u.searchParams.set("a", CMP.a); u.searchParams.set("b", CMP.b); }
  history.replaceState(null, "", u.href);
}

// ---------------------------------------------------------------- header
document.getElementById("sub").textContent =
  `${num(REPORT.targets.length)} targets · ${MODELS.length} model${MODELS.length === 1 ? "" : "s"} · updated ${REPORT.generated}`;
const goto = document.getElementById("goto");
goto.innerHTML += MODELS.map((m) => `<option value="${esc(m.name)}">${esc(m.name)}</option>`).join("");
goto.onchange = () => { if (goto.value) location.href = modelUrl(goto.value); };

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

/** Text a finding can be found by in a search box: name, host, port, finding id and plugin id. */
function searchText(f) { return `${f.name} ${f.host} ${f.ports.join(" ")} ${f.id} ${f.plugin_id}`.toLowerCase(); }

// ---------------------------------------------------------------- overview
const OV = { info: false };

/** A round axis maximum at or above `v` (1, 2, 2.5 or 5 times a power of ten). */
function niceMax(v) {
  const p = 10 ** Math.floor(Math.log10(Math.max(v, 1)));
  return [1, 2, 2.5, 5, 10].map((m) => m * p).find((x) => x >= v);
}

/** Small multiples: one column chart per severity with a bar per source, and Nessus' count as a dashed reference line. */
function sevPanels(rows, sevs) {
  const W = 340, H = 210, pl = 34, pr = 8, pt = 16, pb = 70, iw = W - pl - pr, ih = H - pt - pb;
  return `<div class="sev-panels">${sevs.map((sv) => {
    const top = niceMax(Math.max(1, ...rows.map((r) => r.c[sv])));
    const y = (v) => pt + ih - (v / top) * ih;
    const step = iw / rows.length, bw = Math.min(24, step * 0.6);
    const nessus = rows.find((r) => r.name === "Nessus");
    let g = [0, top / 2, top].map((t) => `<line x1="${pl}" x2="${W - pr}" y1="${y(t)}" y2="${y(t)}" class="${t ? "grid" : "base"}"/>
      <text x="${pl - 6}" y="${y(t) + 3}" class="tick" text-anchor="end">${num(t)}</text>`).join("");
    rows.forEach((r, i) => {
      const v = r.c[sv], cx = pl + i * step + step / 2, x = cx - bw / 2, yt = y(v), h = pt + ih - yt;
      const rad = Math.min(3, h);
      const path = h > 0 ? `M${x},${pt + ih} V${yt + rad} Q${x},${yt} ${x + rad},${yt} H${x + bw - rad} Q${x + bw},${yt} ${x + bw},${yt + rad} V${pt + ih} Z` : "";
      const label = (r.model ? short(r.name) : r.name) + (r.note ? "*" : "");
      const diff = nessus && r !== nessus ? `\n${v >= nessus.c[sv] ? "+" : ""}${num(v - nessus.c[sv])} vs Nessus` : "";
      g += `${path ? `<path d="${path}" class="fill-${sv}${r.base ? " base-bar" : ""}"/>` : ""}
        <rect x="${cx - step / 2}" y="${pt}" width="${step}" height="${ih}" class="hit" data-tip="${esc(r.name)} · ${SEV_LABEL[sv]}: ${num(v)}${diff}${esc(r.note)}"/>
        <text transform="translate(${cx + 3},${pt + ih + 10}) rotate(-45)" text-anchor="end" class="xl${r.base ? " strong" : ""}">${esc(label)}</text>`;
    });
    if (nessus) {
      const ny = y(nessus.c[sv]);
      g += `<line x1="${pl}" x2="${W - pr}" y1="${ny}" y2="${ny}" class="ref"/><text x="${W - pr}" y="${ny - 4}" text-anchor="end" class="ref-l">Nessus ${num(nessus.c[sv])}</text>`;
    }
    return `<div class="sev-panel"><div class="sev-panel-h">${chip(sv, true)}</div>
      <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${SEV_LABEL[sv]} findings per source">${g}</svg></div>`;
  }).join("")}</div>`;
}

/** " · 18/20 targets, 2 of them partly" when a model's counts do not cover every target in full (else empty). */
function coverageNote(m) {
  const used = Object.values(m.results).filter(usable);
  const partly = used.filter((r) => r.status !== "done" && r.triage.length < r.findings).length;
  return used.length < REPORT.targets.length || partly ? ` · ${used.length}/${REPORT.targets.length} targets${partly ? `, ${partly} of them partly` : ""}` : "";
}

/** The table of each shown model's average time per finding handled in each stage, with the time and
 *  count behind each average. */
function handledTimesTable() {
  const stages = Object.keys(STAGE_LABEL);
  const cell = (r) => (r && r.finding_handled.n
    ? `<td class="num">${avgDur(r.finding_handled.seconds)}<small>${dur(r.finished)} ÷ ${num(r.finding_handled.n)}</small></td>` : '<td class="num">–</td>');
  const rows = VIS.map((m) => {
    const by = Object.fromEntries(m.averages.map((r) => [r.stage, r]));
    return `<tr><td><a href="${modelUrl(m.name)}">${esc(m.name)}</a></td><td class="num">${num(by.overall.target_all.n)}</td>${stages.map((s) => cell(by[s])).join("")}</tr>`;
  }).join("");
  return `<div class="sub-head"><b>Average time per finding handled</b> ${helpMark("times")}</div>
    <div class="tbl-wrap"><table class="tbl avg-tbl"><thead><tr><th>Model</th><th class="num" data-tip="Finished targets used for the averages">Targets</th>
      ${stages.map((s) => `<th class="num">${STAGE_LABEL[s]}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div>
    <div class="matrix-foot">Time ÷ findings the stage handled, on finished targets only. The bars above also include unfinished targets.</div>`;
}

/** Render the Overview tab: headline numbers, severity per source and the top disagreements. */
function renderOverview() {
  const el = document.getElementById("tab-overview");
  const n = countSev(D.findings, (f) => f.nessus);
  const compared = D.findings.filter((f) => f.s.rated > 1 && !isNoise(f));
  const agree = compared.filter((f) => !f.s.spread).length;
  const far = compared.filter((f) => f.s.spread > 1).length;
  const st = (s) => VIS.filter((m) => m.status === s).length;
  const quiet = TARGETS.filter((r) => topSev(r.nessus) === "info").length;

  const sevs = OV.info ? SEV : SEV.slice(0, 4);
  const rows = sources().map((s) => {
    return { name: s.name, base: !s.model, model: s.model, c: countSev(D.findings, s.get), note: s.model ? coverageNote(s.model) : "" };
  });
  const tot = (c) => sevs.reduce((a, s) => a + c[s], 0);
  const table = `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Source</th>${sevs.map((s) => `<th class="num">${SEV_LABEL[s]}</th>`).join("")}<th class="num">Total</th></tr></thead>
      <tbody>${rows.map((r) => `<tr><td>${esc(r.name)}</td>${sevs.map((s) => `<td class="num">${num(r.c[s])}</td>`).join("")}<td class="num">${num(tot(r.c))}</td></tr>`).join("")}</tbody></table></div>`;

  const top = [...compared].sort((a, b) => b.s.spread - a.s.spread || SEV.indexOf(a.s.worst) - SEV.indexOf(b.s.worst)).slice(0, 8);
  const dis = top.map((f) => `<div class="li" data-host="${esc(f.host)}" data-fid="${esc(f.id)}">
      <div><div class="t">${esc(f.name)}</div><div class="s"><span class="host">${esc(f.host)}:${esc(f.port)}</span>${idTags(f)}${SEL.consensus ? `<span>Consensus ${chip(f.s.consensus)} ${esc(consensusText(f.s))}</span>` : ""}</div></div>
      <div class="sev-row">${SEL.nessus ? chip(f.nessus, false, "Nessus") + '<span class="faint">│</span>' : ""}${VIS.map((m) => chip(f.per[m.name]?.sev, false, m.name)).join("")}</div></div>`).join("");

  el.innerHTML = `
    <div class="kpis">
      <div class="kpi"><div class="label">Targets</div><div class="value">${num(REPORT.targets.length)}</div><div class="note">${quiet} with nothing above info${REPORT.in_report > REPORT.targets.length ? ` · ${num(REPORT.in_report)} in the Nessus report` : ""}</div></div>
      <div class="kpi"><div class="label">Nessus findings</div><div class="value">${num(D.findings.length)}</div><div class="note sev-row">${chip("critical")} ${num(n.critical)} &nbsp;${chip("high")} ${num(n.high)}</div></div>
      <div class="kpi"><div class="label">Models shown</div><div class="value">${VIS.length}<span class="faint" style="font-size:.6em"> / ${MODELS.length}</span></div><div class="note">${st("complete")} complete · ${st("running")} running · ${st("incomplete")} not finished</div></div>
      <div class="kpi"><div class="label">All shown models agree</div><div class="value">${VIS.length > 1 ? pct(agree, compared.length) : "–"}</div><div class="note">${VIS.length > 1 ? `${pct(compared.length - far, compared.length)} within one level · ${num(compared.length)} findings above info` : "pick 2+ models to compare"}</div></div>
      <div class="kpi"><div class="label">2+ levels apart</div><div class="value">${num(far)}</div><div class="note"><a href="#findings" data-go="findings">See them in Findings →</a></div></div>
    </div>
    <div class="card">
      <div class="card-head"><h2>Severity per source · ${STAGE_NAME[STAGE]}</h2><span class="hint">One chart per severity, one bar per source on the same baseline.${SEL.nessus ? " The dashed line is Nessus' count, so bars above it rated more findings at that severity than the scanner." : ""} Consensus is the median of the shown models, for findings at least two of them rated; * = not every target is included in full.</span>${helpMark("severity")}
        <div class="right"><button class="btn${OV.info ? " on" : ""}" data-ov="info">Include info</button><button class="btn" data-ov="table">Table</button></div></div>
      <div id="ov-bars">${sevPanels(rows, sevs)}</div><div id="ov-table" hidden>${table}</div>
    </div>
    <div class="card"><div class="card-head"><h2>Biggest disagreements</h2>${helpMark("compare")}<span class="hint">${SEL.nessus ? "Nessus first, then " : ""}one chip per shown model</span></div><div class="list">${dis || '<div class="empty">No disagreements among the shown models.</div>'}</div></div>`;
  el.querySelector('[data-ov="info"]').onclick = () => { OV.info = !OV.info; renderOverview(); };
  el.querySelector('[data-ov="table"]').onclick = (e) => {
    const t = el.querySelector("#ov-table"); t.hidden = !t.hidden; el.querySelector("#ov-bars").hidden = !t.hidden; e.target.classList.toggle("on");
  };
  el.querySelectorAll(".li").forEach((li) => { li.onclick = () => openTarget(li.dataset.host, li.dataset.fid); });
  el.querySelector("[data-go]").onclick = (e) => { e.preventDefault(); FI.disagree = true; FI.view = "all"; showTab("findings"); };
}

// ---------------------------------------------------------------- targets grid
const TG = { q: "", disagree: false, hideNoise: true,
  sort: { key: MODELS.length === 1 ? "m:" + MODELS[0].name : "consensus", asc: false } };  // one model has no consensus

/** A heatmap cell for severity counts: the top severity's letter and how many there are. An unfinished
 *  target's cell also gets its status mark, and the reason in the tooltip. */
function countCell(name, c, res = null) {
  const top = topSev(c), mark = res && { failed: "✕", running: "◌", waiting: "·" }[res.status];
  if (!top) return `<span class="gc st-waiting">–</span>`;
  const tip = [name, ...(mark ? [statusReason(res), triagedText(res)] : []), ...SEV.filter((s) => c[s]).map((s) => `${SEV_LABEL[s]}: ${c[s]}`)].join("\n");
  return `<span class="gc sev-${top}${mark ? " unfinished" : ""}" data-tip="${esc(tip)}">${SEV_SHORT[top]}${top === "info" ? "" : " " + c[top]}${mark ? `<i class="${res.status}">${mark}</i>` : ""}</span>`;
}

/** A model's heatmap cell for a target: its counts when they are used at this stage, otherwise its run status. */
function gridCell(name, p) {
  const r = p.res;
  if (p.counts) return countCell(name, p.counts, r);
  const tip = [name, statusReason(r), ...(triageHidden(r) ? [`Triage results available (${triagedText(r)}): switch to Triage`] : [])].join("\n");
  return `<span class="gc st-${r.status}" data-tip="${esc(tip)}">${{ failed: "✕", running: "◌", waiting: "·" }[r.status]}${triageHidden(r) ? "<i>T</i>" : ""}</span>`;
}

/** Render the Targets tab: one row per target and one column per shown source. */
function renderTargets() {
  const el = document.getElementById("tab-targets");
  const maxDiffer = Math.max(1, ...TARGETS.map((r) => r.differ));
  const cols = [
    { key: "host", label: "Target", sort: (r) => ipKey(r.t.host) },
    ...(SEL.consensus ? [{ key: "consensus", label: "Consensus", cls: "c sep", tip: "Median of the shown models per finding, for findings at least two of them rated", sort: (r) => score(r.consensus) }] : []),
    ...(SEL.nessus ? [{ key: "nessus", label: "Nessus", cls: "c" + (SEL.consensus ? "" : " sep"), sort: (r) => score(r.nessus) }] : []),
    ...VIS.map((m, i) => ({ key: "m:" + m.name, label: esc(short(m.name)), cls: "c mcol" + (i === 0 ? " sep" : ""), tip: m.name, sort: (r) => score(r.per[m.name].counts) })),
    { key: "differ", label: "Models differ", cls: "sep", tip: "Findings above info where the shown models gave different severities", sort: (r) => r.differ },
  ];
  if (!cols.some((c) => c.key === TG.sort.key)) TG.sort.key = "differ";
  const q = TG.q.trim().toLowerCase();
  let rows = TARGETS.filter((r) => (!q || (r.t.host + " " + r.t.hostname + " " + r.t.os).toLowerCase().includes(q))
    && (!TG.disagree || r.differ) && (!TG.hideNoise || !r.noise));
  rows = sortRows(rows, cols, TG.sort);
  const body = rows.map((r) => `<tr class="click" data-host="${esc(r.t.host)}">
      <td><span class="host">${esc(r.t.host)}</span> <span class="faint" style="font-size:12px">${esc(r.t.hostname)}</span></td>
      ${SEL.consensus ? `<td class="cell sep">${countCell("Consensus", r.consensus)}</td>` : ""}
      ${SEL.nessus ? `<td class="cell${SEL.consensus ? "" : " sep"}">${countCell("Nessus", r.nessus)}</td>` : ""}
      ${VIS.map((m, i) => `<td class="cell${i === 0 ? " sep" : ""}">${gridCell(m.name, r.per[m.name])}</td>`).join("")}
      <td class="sep">${r.differ ? `<span class="spread"><i style="width:${Math.round((r.differ / maxDiffer) * 48) + 4}px"></i>${r.differ}</span>` : '<span class="faint">–</span>'}</td></tr>`).join("");

  el.innerHTML = `
    <div class="card"><div class="toolbar">
        <input type="search" placeholder="Search IP, hostname or OS" value="${esc(TG.q)}" data-f="q">
        <label><input type="checkbox" data-f="disagree"${TG.disagree ? " checked" : ""}> Only where models disagree</label>
        <label><input type="checkbox" data-f="hideNoise"${TG.hideNoise ? " checked" : ""}> Hide info-only targets (${TARGETS.filter((r) => r.noise).length})</label>
        <span class="spacer"></span><span class="count">${rows.length} of ${TARGETS.length} targets · click a column to sort, a row to open</span></div>
      <div style="height:10px"></div>
      <div class="legend">${SEV.slice(0, 4).map((s) => `<span><i class="sev-bg-${s}"></i>${SEV_LABEL[s]}</span>`).join("")}
        <span><span class="gc sev-info" style="width:22px;height:16px">I</span>info only</span>
        <span><span class="gc st-failed" style="width:22px;height:16px">✕</span>failed</span>
        <span><span class="gc st-running" style="width:22px;height:16px">◌</span>running</span>
        <span><span class="gc st-waiting" style="width:22px;height:16px">·</span>waiting</span>
        <span>A cell shows the highest severity on that target and how many findings have it. ${STAGE === "triage" ? "A mark in the corner means the target is not finished." : "A T in the corner means it has triage results: switch to Triage to see them."}</span>${helpMark("stages")}</div></div>
    <div class="tbl-wrap tall"><table class="tbl grid-tbl"><thead>${headRow(cols, TG.sort)}</thead><tbody>${body || `<tr><td colspan="${cols.length}" class="empty">No targets match.</td></tr>`}</tbody></table></div>`;
  bindSort(el.querySelector("table"), TG.sort, renderTargets);
  el.querySelectorAll("tbody tr.click").forEach((tr) => { tr.onclick = () => openTarget(tr.dataset.host); });
  bindFilters(el, TG, renderTargets);
}

// ---------------------------------------------------------------- findings
const FI = { view: "group", q: "", disagree: false, hideNoise: true, limit: 150, sortG: { key: "worst", asc: false }, sortA: { key: "spread", asc: false } };

/** The most common severity a model gave a group of findings, with a "+n" when it gave others too. */
function modeChip(name, items, get) {
  const c = countSev(items, get);
  const kinds = SEV.filter((s) => c[s]);
  if (!kinds.length) return chip(null, false, `${name}: no rating`);
  const mode = kinds.reduce((a, s) => (c[s] > c[a] ? s : a), kinds[0]);
  const tip = `${name}\n` + kinds.map((s) => `${SEV_LABEL[s]}: ${c[s]}`).join("\n");
  return `<span class="sev-row" data-tip="${esc(tip)}">${chip(mode, false, tip)}${kinds.length > 1 ? `<span class="faint" style="font-size:11px">+${kinds.length - 1}</span>` : ""}</span>`;
}

/** The severity columns for the chosen sources, for a findings table. */
function sourceCols(sortable) {
  return sources().map((s, i) => ({ key: "s:" + s.key, label: esc(s.model ? short(s.name) : s.name), cls: "c mcol" + (i === 0 ? " sep" : ""), tip: s.name,
    sort: sortable ? (f) => (s.get(f) ? -SEV.indexOf(s.get(f)) : -SEV.length) : null }));
}

/** Render the Findings tab, grouped by vulnerability or as every single finding. */
function renderFindings() {
  const el = document.getElementById("tab-findings");
  const q = FI.q.trim().toLowerCase();
  const src = sources();
  const base = D.findings.filter((f) => (!FI.hideNoise || !isNoise(f)) && (!FI.disagree || f.s.spread > 0) && (!q || searchText(f).includes(q)));
  let table, shown, total;
  if (FI.view === "group") {
    const groups = {};
    for (const f of base) (groups[f.plugin_id] ??= []).push(f);
    const list = Object.values(groups).map((items) => ({ name: items[0].name, plugin_id: items[0].plugin_id, items,
      spread: Math.max(...items.map((f) => f.s.spread)), worst: Math.min(...items.map((f) => SEV.indexOf(f.s.worst || "info"))) }));
    const cols = [
      { key: "plugin", label: "Plugin", sort: (g) => +g.plugin_id },
      { key: "name", label: "Vulnerability", sort: (g) => g.name },
      { key: "hosts", label: "Hosts", cls: "num", sort: (g) => g.items.length },
      ...src.map((s, i) => ({ key: "s:" + s.key, label: esc(s.model ? short(s.name) : s.name), cls: "c mcol" + (i === 0 ? " sep" : ""), tip: s.name })),
      { key: "spread", label: "Spread", cls: "sep", tip: "Largest gap between the shown models on any host", sort: (g) => g.spread },
    ];
    const rows = sortRows(list, cols.concat([{ key: "worst", sort: (g) => -g.worst * 1e4 + g.items.length }]), FI.sortG);
    total = rows.length; shown = Math.min(total, FI.limit);
    table = `<table class="tbl grid-tbl"><thead>${headRow(cols, FI.sortG)}</thead><tbody>${rows.slice(0, shown).map((g) => `
      <tr class="click" data-plugin="${esc(g.plugin_id)}"><td><span class="idtag" data-copy="${esc(g.plugin_id)}" data-tip="Nessus plugin id · click to copy">${esc(g.plugin_id)}</span></td>
      <td class="ellip">${esc(g.name)}</td><td class="num">${g.items.length}</td>
      ${src.map((s, i) => `<td class="c${i === 0 ? " sep" : ""}">${modeChip(s.name, g.items, s.get)}</td>`).join("")}
      <td class="sep">${spreadPill({ rated: 2, spread: g.spread })}</td></tr>`).join("")}</tbody></table>`;
  } else {
    const cols = [
      { key: "id", label: "ID", sort: (f) => f.id },
      { key: "plugin", label: "Plugin", sort: (f) => +f.plugin_id },
      { key: "name", label: "Vulnerability", sort: (f) => f.name },
      { key: "host", label: "Host", sort: (f) => ipKey(f.host) },
      ...sourceCols(true),
      { key: "spread", label: "Spread", cls: "sep", sort: (f) => f.s.spread * 10 - SEV.indexOf(f.s.worst || "info") },
    ];
    const rows = sortRows(base, cols, FI.sortA);
    total = rows.length; shown = Math.min(total, FI.limit);
    table = `<table class="tbl grid-tbl"><thead>${headRow(cols, FI.sortA)}</thead><tbody>${rows.slice(0, shown).map((f) => `
      <tr class="click" data-host="${esc(f.host)}" data-fid="${esc(f.id)}">
      <td><span class="idtag" data-copy="${esc(f.id)}" data-tip="Finding id · click to copy">${esc(f.id)}</span></td>
      <td><span class="idtag" data-copy="${esc(f.plugin_id)}" data-tip="Nessus plugin id · click to copy">${esc(f.plugin_id)}</span></td>
      <td class="ellip">${esc(f.name)}</td><td><span class="host">${esc(f.host)}:${esc(f.port)}</span></td>
      ${src.map((s, i) => `<td class="c${i === 0 ? " sep" : ""}">${sourceChip(s, f)}</td>`).join("")}
      <td class="sep">${spreadPill(f.s)}</td></tr>`).join("")}</tbody></table>`;
  }
  const more = shown < total ? `<div class="more-row"><button class="btn" data-more>Show ${Math.min(150, total - shown)} more</button> <span class="faint">${shown} of ${num(total)}</span></div>` : "";

  el.innerHTML = `
    <div class="card"><div class="toolbar">
      <span class="seg-ctl"><button data-view="group" class="${FI.view === "group" ? "on" : ""}">By vulnerability</button><button data-view="all" class="${FI.view === "all" ? "on" : ""}">Every finding</button></span>
      <input type="search" placeholder="Search name, host, port, finding id or plugin id" value="${esc(FI.q)}" data-f="q">
      <label><input type="checkbox" data-f="disagree"${FI.disagree ? " checked" : ""}> Only where models disagree</label>
      <label><input type="checkbox" data-f="hideNoise"${FI.hideNoise ? " checked" : ""}> Hide info-only findings</label>
      <span class="spacer"></span>${helpMark("severity")}<span class="count">${num(total)} ${FI.view === "group" ? "vulnerabilities" : "findings"}</span></div></div>
    <div class="tbl-wrap tall">${table}${more}</div>`;

  bindSort(el.querySelector("table"), FI.view === "group" ? FI.sortG : FI.sortA, renderFindings);
  bindFilters(el, FI, renderFindings);
  el.querySelectorAll("[data-view]").forEach((b) => { b.onclick = () => { FI.view = b.dataset.view; FI.limit = 150; renderFindings(); }; });
  const mb = el.querySelector("[data-more]"); if (mb) mb.onclick = () => { FI.limit += 150; renderFindings(); };
  el.querySelectorAll("tbody tr.click").forEach((tr) => {
    tr.onclick = () => (tr.dataset.plugin ? openVuln(tr.dataset.plugin) : openTarget(tr.dataset.host, tr.dataset.fid));
  });
}

// ---------------------------------------------------------------- compare
const CMP = { a: params.get("a"), b: params.get("b"), dir: "all", q: "", limit: 150, sort: { key: "gap", asc: false } };

const RT = { sort: { key: "agree", asc: false } };

/** Findings both sources rated, leaving out the ones both call info. */
function comparable(A, B) { return D.findings.filter((f) => { const a = A.get(f), b = B.get(f); return a && b && !(a === "info" && b === "info"); }); }

/** A shown model's rating numbers: how often it agrees with the other shown models, and the shares it rated higher and lower than Nessus. */
function ratingStats(m) {
  const others = VIS.filter((o) => o !== m);
  const matches = D.findings.filter((f) => !isNoise(f))
    .map((f) => agreesWithOthers(f.per[m.name]?.sev, others.map((o) => f.per[o.name]?.sev).filter(Boolean))).filter((x) => x !== null);
  const all = D.findings.filter((f) => f.per[m.name]?.sev);
  return { m, agree: matches.length ? matches.filter(Boolean).length / matches.length : null,
    up: all.filter((f) => SEV.indexOf(f.per[m.name].sev) < SEV.indexOf(f.nessus)).length / (all.length || 1),
    down: all.filter((f) => SEV.indexOf(f.per[m.name].sev) > SEV.indexOf(f.nessus)).length / (all.length || 1) };
}

/** The card with each shown model's rating numbers in a table, and how each model re-rated Nessus. */
function ratingsCard() {
  const stats = VIS.map(ratingStats);
  const bestAgree = Math.max(...stats.map((s) => s.agree ?? -1));
  const cols = [
    { key: "name", label: "Model", sort: (s) => s.m.name },
    { key: "agree", label: `Agrees with others ${helpMark("compare")}`, cls: "num", tip: "Share of findings where this model gave the median severity of the other shown models (even number: the more severe of the middle two)", sort: (s) => s.agree ?? -1 },
    { key: "up", label: "▲ vs Nessus", cls: "num", tip: "Share of findings rated higher than Nessus", sort: (s) => s.up },
    { key: "down", label: "▼ vs Nessus", cls: "num", tip: "Share of findings rated lower than Nessus", sort: (s) => s.down },
  ];
  const rows = sortRows(stats, cols, RT.sort).map((s) => `<tr><td><a href="${modelUrl(s.m.name)}">${esc(s.m.name)}</a></td>
      <td class="num${s.agree !== null && s.agree === bestAgree ? " best" : ""}">${s.agree === null ? "–" : pct(s.agree, 1)}</td>
      <td class="num">${pct(s.up, 1)}</td><td class="num">${pct(s.down, 1)}</td></tr>`).join("");
  const mats = VIS.map((m) => `<div>${shiftMatrix(D.findings, m.name, m.name, modelUrl(m.name))}</div>`).join("");
  return `<div class="card"><div class="card-head"><h2>Each model against the others and Nessus</h2>${helpMark("compare")}</div>
      <div class="tbl-wrap"><table class="tbl" data-t="ratings"><thead>${headRow(cols, RT.sort)}</thead><tbody>${rows}</tbody></table></div>
      <div class="sub-head"><b>How each model re-rated Nessus</b><span class="hint">Rows: Nessus severity. Columns: the model's severity. The outlined diagonal means "same as Nessus"; darker = more of that row.</span></div>
      <div class="matrices">${mats}</div></div>`;
}

/** Render the Compare tab: an agreement heatmap of every shown source, each model against the others and Nessus, then a pair view for the chosen two. */
function renderCompare() {
  const el = document.getElementById("tab-compare");
  const src = sources();
  if (src.length < 2) { el.innerHTML = `<div class="card empty">Pick at least two sources in the bar above to compare.</div>`; return; }
  if (!src.some((s) => s.key === CMP.a)) CMP.a = src[0].key;
  if (!src.some((s) => s.key === CMP.b) || CMP.b === CMP.a) CMP.b = src.find((s) => s.key !== CMP.a).key;
  const A = src.find((s) => s.key === CMP.a), B = src.find((s) => s.key === CMP.b);

  // Agreement heatmap: share of comparable findings where two sources give the same severity.
  let cells = `<div></div>` + src.map((s) => `<div class="mh" data-tip="${esc(s.name)}" style="font-size:10.5px;overflow:hidden;white-space:nowrap">${esc(s.model ? short(s.name) : s.name).slice(0, 10)}</div>`).join("");
  for (const r of src) {
    cells += `<div class="mh row" data-tip="${esc(r.name)}">${esc(r.name)}</div>`;
    for (const c of src) {
      if (r === c) { cells += `<div class="mc" style="aspect-ratio:auto;height:30px;background:var(--surface-2)">–</div>`; continue; }
      const list = comparable(r, c), same = list.filter((f) => r.get(f) === c.get(f)).length, share = list.length ? same / list.length : 0;
      const sel = (r.key === A.key && c.key === B.key) ? " sel" : "";
      cells += `<div class="mc pick${share > 0.62 ? " dark" : ""}${sel}" data-a="${esc(r.key)}" data-b="${esc(c.key)}" style="aspect-ratio:auto;height:30px;background:color-mix(in oklab, var(--heat) ${Math.round(Math.max(0, share - 0.3) / 0.7 * 95)}%, var(--surface-2))"
        data-tip="${esc(r.name)} vs ${esc(c.name)}\nSame severity on ${pct(same, list.length)} of ${num(list.length)} findings\nClick to compare these two">${pct(same, list.length)}</div>`;
    }
  }

  // Pair view.
  const list = comparable(A, B);
  const gap = (f) => SEV.indexOf(A.get(f)) - SEV.indexOf(B.get(f));   // > 0: B rates it higher
  const same = list.filter((f) => !gap(f)).length, near = list.filter((f) => Math.abs(gap(f)) <= 1).length;
  const bHigher = list.filter((f) => gap(f) > 0).length, aHigher = list.filter((f) => gap(f) < 0).length;
  const q = CMP.q.trim().toLowerCase();
  const diffs = list.filter((f) => gap(f) && (CMP.dir === "all" || (CMP.dir === "a" ? gap(f) < 0 : gap(f) > 0)) && (!q || searchText(f).includes(q)));
  const cols = [
    { key: "id", label: "ID", sort: (f) => f.id }, { key: "plugin", label: "Plugin", sort: (f) => +f.plugin_id },
    { key: "name", label: "Vulnerability", sort: (f) => f.name }, { key: "host", label: "Host", sort: (f) => ipKey(f.host) },
    { key: "a", label: esc(A.model ? short(A.name) : A.name), cls: "c sep", tip: "A: " + A.name, sort: (f) => -SEV.indexOf(A.get(f)) },
    { key: "b", label: esc(B.model ? short(B.name) : B.name), cls: "c", tip: "B: " + B.name, sort: (f) => -SEV.indexOf(B.get(f)) },
    { key: "gap", label: "Gap", cls: "sep", sort: (f) => Math.abs(gap(f)) * 10 - SEV.indexOf(A.get(f)) / 10 },
  ];
  const rows = sortRows(diffs, cols, CMP.sort), shown = Math.min(rows.length, CMP.limit);
  const body = rows.slice(0, shown).map((f) => { const g = gap(f); return `<tr class="click" data-host="${esc(f.host)}" data-fid="${esc(f.id)}">
      <td><span class="idtag" data-copy="${esc(f.id)}" data-tip="Finding id · click to copy">${esc(f.id)}</span></td>
      <td><span class="idtag" data-copy="${esc(f.plugin_id)}" data-tip="Nessus plugin id · click to copy">${esc(f.plugin_id)}</span></td>
      <td class="ellip">${esc(f.name)}</td><td><span class="host">${esc(f.host)}:${esc(f.port)}</span></td>
      <td class="c sep">${chip(A.get(f), false, A.name)}</td><td class="c">${chip(B.get(f), false, B.name)}</td>
      <td class="sep"><span class="pill ${Math.abs(g) > 1 ? "d2" : "d1"}">${g > 0 ? "B" : "A"} +${Math.abs(g)}</span></td></tr>`; }).join("");

  let rankBox = "";
  if (A.model?.ranking.length && B.model?.ranking.length) {
    const ta = A.model.ranking.slice(0, 10), tb = B.model.ranking.slice(0, 10), sb = new Set(tb), sa = new Set(ta);
    /** A short list of ranked findings for the ranking comparison box. */
    const mini = (ids, label) => `<div><div class="matrix-title">${label}</div>${ids.length ? ids.map((id) => { const f = D.byId[id]; return `<div class="li" data-host="${esc(f.host)}" data-fid="${esc(id)}"><div><div class="t">${esc(f.name)}</div><div class="s"><span class="host">${esc(f.host)}:${esc(f.port)}</span>${idTags(f)}</div></div></div>`; }).join("") : '<div class="faint">none</div>'}</div>`;
    rankBox = `<div class="card"><div class="card-head"><h2>Top 10 rankings</h2><span class="hint">${ta.filter((id) => sb.has(id)).length} of 10 shared</span></div>
      <div class="grid-2">${mini(ta.filter((id) => !sb.has(id)), "Only in A's top 10")}${mini(tb.filter((id) => !sa.has(id)), "Only in B's top 10")}</div></div>`;
  }
  const opts = (cur) => src.map((s) => `<option value="${esc(s.key)}"${s.key === cur ? " selected" : ""}>${esc(s.name)}</option>`).join("");

  el.innerHTML = `
    <div class="card"><div class="card-head"><h2>Agreement between sources</h2>${helpMark("compare")}<span class="hint">Same severity on findings both rated (both-info left out). Uses the sources picked above. Click a cell to compare that pair.</span></div>
      <div style="overflow-x:auto"><div class="matrix" style="grid-template-columns:150px repeat(${src.length}, minmax(52px,1fr));min-width:${150 + src.length * 56}px;max-width:${170 + src.length * 90}px">${cells}</div></div></div>
    ${ratingsCard()}
    <div class="card"><div class="pair-pick"><span class="lbl muted">Compare</span><span class="faint">A</span><select data-pair="a">${opts(A.key)}</select>
      <button class="btn" data-swap data-tip="Swap A and B">⇄</button><span class="faint">B</span><select data-pair="b">${opts(B.key)}</select>
      <span class="spacer" style="flex:1"></span><a href="#" data-copylink class="muted" style="font-size:12px">Copy link to this comparison</a></div></div>
    <div class="kpis">
      <div class="kpi"><div class="label">Compared</div><div class="value">${num(list.length)}</div><div class="note">findings both rated</div></div>
      <div class="kpi"><div class="label">Same severity</div><div class="value">${pct(same, list.length)}</div><div class="note">${num(same)} findings</div></div>
      <div class="kpi"><div class="label">Within one level</div><div class="value">${pct(near, list.length)}</div><div class="note">${num(list.length - near)} two or more apart</div></div>
      <div class="kpi"><div class="label">A higher</div><div class="value">${num(aHigher)}</div><div class="note">${esc(A.name)} rates higher</div></div>
      <div class="kpi"><div class="label">B higher</div><div class="value">${num(bHigher)}</div><div class="note">${esc(B.name)} rates higher</div></div>
    </div>
    <div class="grid-2">
      <div class="card"><div class="card-head"><h2>A against B</h2><span class="hint">Rows: ${esc(A.name)}. Columns: ${esc(B.name)}.</span></div><div style="max-width:380px">${pairMatrix(D.findings, A.get, B.get, A.name, B.name)}</div></div>
      ${rankBox || `<div class="card"><div class="card-head"><h2>Top 10 rankings</h2></div><div class="empty">Shown when both A and B are models with a ranking.</div></div>`}
    </div>
    <div class="card"><div class="toolbar">
      <select data-f="dir"><option value="all"${CMP.dir === "all" ? " selected" : ""}>All differences</option><option value="a"${CMP.dir === "a" ? " selected" : ""}>A rates higher</option><option value="b"${CMP.dir === "b" ? " selected" : ""}>B rates higher</option></select>
      <input type="search" placeholder="Search name, host, finding id or plugin id" value="${esc(CMP.q)}" data-f="q">
      <span class="spacer"></span><span class="count">${num(rows.length)} findings where A and B differ</span></div></div>
    <div class="tbl-wrap tall"><table class="tbl grid-tbl" data-t="diffs"><thead>${headRow(cols, CMP.sort)}</thead><tbody>${body || `<tr><td colspan="${cols.length}" class="empty">No differences.</td></tr>`}</tbody></table>
      ${shown < rows.length ? `<div class="more-row"><button class="btn" data-more>Show ${Math.min(150, rows.length - shown)} more</button></div>` : ""}</div>`;

  el.querySelectorAll(".mc.pick").forEach((c) => { c.onclick = () => { CMP.a = c.dataset.a; CMP.b = c.dataset.b; CMP.limit = 150; saveSources(); renderCompare(); }; });
  el.querySelectorAll("[data-pair]").forEach((s) => { s.onchange = () => { CMP[s.dataset.pair] = s.value; if (CMP.a === CMP.b) CMP[s.dataset.pair === "a" ? "b" : "a"] = null; saveSources(); renderCompare(); }; });
  el.querySelector("[data-swap]").onclick = () => { [CMP.a, CMP.b] = [CMP.b, CMP.a]; saveSources(); renderCompare(); };
  el.querySelector("[data-copylink]").onclick = (e) => { e.preventDefault(); saveSources(); fallbackCopy(location.href, () => { e.target.textContent = "Link copied"; }); };
  el.querySelectorAll("tbody tr.click, .li").forEach((tr) => { tr.onclick = () => openTarget(tr.dataset.host, tr.dataset.fid); });
  const mb = el.querySelector("[data-more]"); if (mb) mb.onclick = () => { CMP.limit += 150; renderCompare(); };
  bindSort(el.querySelector('[data-t="diffs"]'), CMP.sort, renderCompare);
  bindSort(el.querySelector('[data-t="ratings"]'), RT.sort, renderCompare);
  bindFilters(el, CMP, renderCompare);
}

/** Jump to the Compare tab with a given pair of sources. */
function compareWith(a, b) {
  if (a === "nessus") SEL.nessus = true;
  if (!["nessus", "consensus"].includes(b)) SEL.models.add(b);
  CMP.a = a; CMP.b = b; recompute(); renderSources(); saveSources(); showTab("compare");
}

// ---------------------------------------------------------------- ranking
const RK = { n: 10 };

/** The card showing how many of their top 10 findings each two ranked models share (empty with fewer than two). */
function rankingOverlap() {
  if (RANKED.length < 2) return "";
  const tops = RANKED.map((m) => new Set(m.ranking.slice(0, 10)));
  let cells = `<div></div>` + RANKED.map((m) => `<div class="mh" data-tip="${esc(m.name)}" style="font-size:10.5px;overflow:hidden;white-space:nowrap">${esc(short(m.name)).slice(0, 10)}</div>`).join("");
  RANKED.forEach((a, i) => {
    cells += `<div class="mh row">${esc(a.name)}</div>`;
    RANKED.forEach((b, j) => {
      const n = [...tops[i]].filter((id) => tops[j].has(id)).length;
      cells += i === j ? `<div class="mc" style="aspect-ratio:auto;height:30px;background:var(--surface-2)">–</div>`
        : `<div class="mc pick${n > 5 ? " dark" : ""}" data-a="${esc(a.name)}" data-b="${esc(b.name)}" style="aspect-ratio:auto;height:30px;background:color-mix(in oklab, var(--heat) ${n * 9}%, var(--surface-2))" data-tip="${esc(a.name)} and ${esc(b.name)}\n${n} of their top 10 are the same\nClick to compare these two">${n}</div>`;
    });
  });
  return `<div class="card"><div class="card-head"><h2>Ranking overlap</h2><span class="hint">How many of the top 10 findings two models share. Click a cell to compare them.</span></div>
      <div style="overflow-x:auto"><div class="matrix" style="grid-template-columns:150px repeat(${RANKED.length}, minmax(48px,1fr));max-width:${170 + RANKED.length * 70}px">${cells}</div></div></div>`;
}

/** Render the Ranking tab: a consensus column, then each shown model's top list side by side, and how much the top 10s overlap. */
function renderRanking() {
  const el = document.getElementById("tab-ranking");
  if (!RANKED.length) { el.innerHTML = `<div class="card empty">None of the shown models has a ranking yet. A ranking is made when a model has finished every target.</div>`; return; }
  const pos = RANKED.map((m) => new Map(m.ranking.map((id, i) => [id, i])));
  const inTop = (id) => pos.filter((p) => p.has(id) && p.get(id) < RK.n).length;
  /** One ranked finding line; `extra` is the right-hand note. */
  const item = (id, place, sev, extra) => { const f = D.byId[id]; return `<li data-fid="${esc(id)}" data-host="${esc(f.host)}" data-tip="${esc(f.name)}\n${esc(f.host)}:${esc(f.port)} · ${esc(f.id)} · plugin ${esc(f.plugin_id)}"><span class="r">${place}</span>${chip(sev)}<span class="t">${esc(f.name)}<small>${esc(f.host)}:${esc(f.port)} · ${esc(f.id)} · ${esc(f.plugin_id)}</small></span><span class="k">${extra}</span></li>`; };
  const cons = SEL.consensus && RANKED.length > 1 ? `<div class="rank-col consensus"><h3><span>Consensus ${helpMark("borda")}</span><span class="faint" style="font-weight:400">Borda points</span></h3><ol>${borda(RANKED.map((m) => m.ranking)).slice(0, RK.n).map((r) =>
    item(r.id, r.place, D.byId[r.id].s.consensus, `<b>${num(r.points)}</b> · ${inTop(r.id)}/${RANKED.length}`)).join("")}</ol></div>` : "";
  const cols = RANKED.map((m) => `<div class="rank-col"><h3><a href="${modelUrl(m.name, "#ranking")}">${esc(m.name)}</a><span class="faint" style="font-weight:400">${rankedCount(m)}</span></h3>${rankingWarning(m)}<ol>${m.ranking.slice(0, RK.n).map((id, i) =>
    item(id, i + 1, D.byId[id].per[m.name]?.sev, inTop(id) > 1 ? "" : `<span data-tip="Not in any other shown top ${RK.n}">only here</span>`)).join("")}</ol></div>`).join("");
  const missing = VIS.filter((m) => !m.ranking.length).map((m) => {
    const failed = Object.values(m.results).filter((r) => r.status === "failed").length;
    return `<div class="rank-col"><h3><a href="${modelUrl(m.name)}">${esc(m.name)}</a></h3><div class="none">No ranking yet: ${m.status === "running" ? "still running" : failed ? `${failed} target${failed === 1 ? "" : "s"} failed` : "not every target is done"}. A ranking is made when every target is done.</div></div>`;
  }).join("");

  el.innerHTML = `<div class="card"><div class="toolbar"><span>Show top</span>
      <span class="seg-ctl">${[5, 10, 20, 50].map((n) => `<button data-n="${n}" class="${RK.n === n ? "on" : ""}">${n}</button>`).join("")}</span>
      <span class="muted">Hover a finding to see where the other models placed it. In the consensus, the bold number is its Borda points and "3/6" = in the top ${RK.n} of 3 of 6 ranked models.</span></div></div>
    <div class="rank-cols">${cons}${cols}${missing}</div>${rankingOverlap()}`;
  el.querySelectorAll("[data-n]").forEach((b) => { b.onclick = () => { RK.n = +b.dataset.n; renderRanking(); }; });
  el.querySelectorAll(".mc.pick").forEach((c) => { c.onclick = () => compareWith(c.dataset.a, c.dataset.b); });
  const lis = [...el.querySelectorAll("li[data-fid]")];
  lis.forEach((li) => {
    li.onmouseenter = () => lis.forEach((x) => x.classList.toggle("hl", x.dataset.fid === li.dataset.fid));
    li.onmouseleave = () => lis.forEach((x) => x.classList.remove("hl"));
    li.onclick = () => openTarget(li.dataset.host, li.dataset.fid);
  });
}

// ---------------------------------------------------------------- models
const MD = { sort: { key: "", asc: false } };
const US = { sort: { key: "", asc: false } };

/** A model's time left for the Models table, with how it was worked out in the tooltip (a dash when it is not running). */
function timeLeftCell(m) {
  const t = timeLeftText(m);
  return t ? `<span data-tip="${esc(t.note)}">${t.value}</span>` : '<span class="faint">–</span>';
}

/** The smallest (or with `most`, largest) value of `get` among the complete shown models, or null when none has one. */
function bestOfComplete(get, most = false) {
  const values = VIS.filter((m) => m.status === "complete").map(get).filter((v) => v != null);
  return values.length ? (most ? Math.max(...values) : Math.min(...values)) : null;
}

/** One bar per shown model with its process time split by stage, and its elapsed time. */
function timeBars() {
  const maxT = Math.max(1, ...VIS.map(processTotal));
  return VIS.map((m) => `<div class="name"><a href="${modelUrl(m.name)}">${esc(m.name)}</a></div>
      ${stageBar(m.process, processTotal(m) / maxT, m.name)}
      <div class="total">${dur(processTotal(m))} <span class="faint">· ${dur(m.elapsed)} elapsed</span></div>`).join("");
}

/** The table of each shown model's process, inference and tool time, output tokens and tokens per second. */
function usageTable() {
  const u = (m) => m.usage || {};
  const cols = [
    { key: "name", label: "Model", sort: (m) => m.name },
    { key: "process", label: "Process", cls: "num", sort: (m) => processTotal(m) },
    { key: "inference", label: "Inference", cls: "num", tip: "Time the model was answering, including reading the request", sort: (m) => u(m).inference ?? -1 },
    { key: "tools", label: "Tools", cls: "num", tip: "Time spent waiting for tools", sort: (m) => u(m).tools ?? -1 },
    { key: "tokens", label: "Output tokens", cls: "num", tip: "Tokens the model wrote, reasoning included", sort: (m) => u(m).output_tokens ?? -1 },
    { key: "speed", label: "Tokens/s", cls: "num", tip: "Output tokens ÷ the time of the calls that reported them", sort: (m) => u(m).tokens_per_s ?? -1 },
  ];
  const best = { process: bestOfComplete(processTotal), inference: bestOfComplete((m) => u(m).inference),
                 speed: bestOfComplete((m) => u(m).tokens_per_s, true) };
  const mark = (value, top) => (value != null && value === top ? " best" : "");
  const rows = sortRows(VIS, cols, US.sort).map((m) => `<tr><td><a href="${modelUrl(m.name)}">${esc(m.name)}</a></td>
      <td class="num${mark(processTotal(m), best.process)}">${dur(processTotal(m))}</td>
      <td class="num${mark(u(m).inference, best.inference)}">${dur(u(m).inference)}</td>
      <td class="num">${dur(u(m).tools)}</td>
      <td class="num">${u(m).output_tokens == null ? "–" : num(u(m).output_tokens)}</td>
      <td class="num${mark(u(m).tokens_per_s, best.speed)}">${u(m).tokens_per_s == null ? "–" : num(Math.round(u(m).tokens_per_s))}</td></tr>`).join("");
  return `<div class="sub-head"><b>Time and tokens</b> ${helpMark("times")}</div>
    <div class="tbl-wrap"><table class="tbl" data-t="usage"><thead>${headRow(cols, US.sort)}</thead><tbody>${rows}</tbody></table></div>`;
}

/** Render the Models tab: each shown model's run (status, targets, times), then its time per stage, time and tokens, and time per finding. */
function renderModels() {
  const el = document.getElementById("tab-models");
  const stats = VIS.map((m) => {
    const res = Object.values(m.results);
    return { m, done: res.filter((r) => r.status === "done").length, failed: res.filter((r) => r.status === "failed").length,
      process: processTotal(m), elapsed: m.elapsed };
  });
  const best = { process: bestOfComplete(processTotal), elapsed: bestOfComplete((m) => m.elapsed) };
  const cols = [
    { key: "name", label: "Model", sort: (s) => s.m.name }, { key: "status", label: "Status", sort: (s) => s.m.status },
    { key: "done", label: "Targets", cls: "num", sort: (s) => s.done },
    { key: "process", label: `Process ${helpMark("times")}`, cls: "num sep", sort: (s) => s.process }, { key: "elapsed", label: "Elapsed", cls: "num", sort: (s) => s.elapsed },
    { key: "left", label: "Time left", cls: "num", tip: "For running models, from the time per finding and the findings left (ranking excluded)", sort: (s) => s.m.time_left?.seconds ?? -1 },
  ];
  const rows = sortRows(stats, cols, MD.sort).map((s) => `<tr>
      <td><a href="${modelUrl(s.m.name)}">${esc(s.m.name)}</a></td>
      <td><span class="status ${s.m.status}"><i></i>${s.m.status === "incomplete" ? (s.failed ? "failures" : "not finished") : s.m.status}</span></td>
      <td class="num">${s.done}/${REPORT.targets.length}${s.failed ? ` <span style="color:var(--bad)">· ${s.failed} failed</span>` : ""}</td>
      <td class="num sep${s.process === best.process ? " best" : ""}">${dur(s.process)}</td>
      <td class="num${s.elapsed === best.elapsed ? " best" : ""}">${dur(s.elapsed)}</td>
      <td class="num">${timeLeftCell(s.m)}</td></tr>`).join("");

  el.innerHTML = `
    <div class="tbl-wrap"><table class="tbl" data-t="models"><thead>${headRow(cols, MD.sort)}</thead><tbody>${rows}</tbody></table></div>
    <div class="card"><div class="card-head"><h2>Time per model</h2>${helpMark("times")}<span class="hint">Process = model work summed over targets; elapsed = wall clock</span></div>${stageLegend()}<div style="height:10px"></div><div class="bars">${timeBars()}</div>
      ${usageTable()}
      ${handledTimesTable()}</div>`;
  bindSort(el.querySelector('[data-t="models"]'), MD.sort, renderModels);
  bindSort(el.querySelector('[data-t="usage"]'), US.sort, renderModels);
}

// ---------------------------------------------------------------- side panels

/** Open the panel for one target: its facts, each model's status, and every finding side by side. */
function openTarget(host, focusId) {
  const r = BY_HOST[host], t = r.t, src = sources();
  const status = VIS.map((m) => {
    const res = m.results[host], time = Object.values(res.stage_times).reduce((a, b) => a + b, 0);
    return `<a class="mchip" href="${modelUrl(m.name, "?host=" + encodeURIComponent(host))}" data-tip="Open ${esc(m.name)}'s page for this target${res.status === "done" ? "" : "\n" + esc(statusReason(res))}">
      <span class="status ${res.status}"><i></i></span>${esc(short(m.name))} <span class="faint">${res.status === "done" ? dur(time) : [res.status, triagedText(res)].filter(Boolean).join(" · ")}</span></a>`;
  }).join("");
  const order = (f) => Math.min(SEV.indexOf(f.nessus), SEV.indexOf(f.s.worst || "info"));
  const sorted = [...r.vs].sort((a, b) => order(a) - order(b) || b.s.spread - a.s.spread);
  const main = sorted.filter((f) => !isNoise(f)), noise = sorted.filter(isNoise);
  const rowsHtml = main.map((f) => `<tr class="click" data-fid="${esc(f.id)}"><td class="wrap-text">${esc(f.name)}<div class="faint" style="font-size:11.5px;display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:2px">${esc(f.place)} ${idTags(f)}</div></td>
      ${src.map((s, i) => `<td class="c${i === 0 ? " sep" : ""}">${sourceChip(s, f)}</td>`).join("")}
      <td class="sep">${spreadPill(f.s)}</td></tr>
      <tr class="detail" data-for="${esc(f.id)}" hidden><td colspan="${src.length + 2}"><div class="just">${SEL.consensus ? `<span><b>Consensus</b></span>${chip(f.s.consensus)}<span>${esc(consensusText(f.s))}</span>` : ""}${VIS.map((m) => {
        const p = f.per[m.name]; const j = p ? (reasonOf(p) || "No reason saved for this finding.") : "Not analysed.";
        return `<span>${esc(m.name)}</span>${chip(p?.sev)}<span class="muted">${esc(j)}</span>`; }).join("")}</div></td></tr>`).join("");
  const hidden = VIS.filter((m) => triageHidden(m.results[host])).map((m) => m.name);
  const d = openDrawer("Target", `<span class="host">${esc(host)}</span>`, targetSub(t), `
    <div class="chips-line">${status}</div>
    ${hidden.length ? triageHint(hidden) : ""}
    <div class="tbl-wrap"><table class="tbl grid-tbl"><thead><tr><th>Finding <span class="faint" style="font-weight:400;text-transform:none;letter-spacing:0">(click for each model's reason)</span></th>
      ${src.map((s, i) => `<th class="c mcol${i === 0 ? " sep" : ""}" data-tip="${esc(s.name)}">${esc(s.model ? short(s.name) : s.name)}</th>`).join("")}<th class="sep">Spread</th></tr></thead>
      <tbody>${rowsHtml || `<tr><td colspan="${src.length + 2}" class="empty">Nothing above info.</td></tr>`}</tbody></table></div>
    ${noise.length ? `<details class="fold"><summary>${noise.length} info-only findings (Nessus and every shown model say info)</summary><div>${noise.map((f) => `<div class="faint" style="font-size:12.5px;display:flex;gap:8px;align-items:center;padding:2px 0">${idTags(f)} ${esc(f.name)} · ${esc(f.place)}</div>`).join("")}</div></details>` : ""}`);
  const show = d.querySelector("[data-show-triage]");
  if (show) show.onclick = () => { switchStage("triage"); openTarget(host, focusId); };
  d.querySelectorAll("tr.click").forEach((tr) => {
    tr.onclick = () => { const det = d.querySelector(`tr.detail[data-for="${CSS.escape(tr.dataset.fid)}"]`); det.hidden = !det.hidden; };
  });
  if (focusId) {
    const tr = d.querySelector(`tr.click[data-fid="${CSS.escape(focusId)}"]`);
    if (tr) { tr.click(); tr.style.outline = "2px solid var(--accent)"; tr.scrollIntoView({ block: "center" }); }
  }
}

/** Open the panel for one vulnerability (Nessus plugin): every host that has it, with each source's severity. */
function openVuln(pluginId) {
  const items = D.findings.filter((f) => f.plugin_id === pluginId).sort((a, b) => ipKey(a.host).localeCompare(ipKey(b.host)));
  const src = sources(), f0 = items[0];
  const rows = items.map((f) => `<tr class="click" data-host="${esc(f.host)}" data-fid="${esc(f.id)}">
      <td><span class="idtag" data-copy="${esc(f.id)}" data-tip="Finding id · click to copy">${esc(f.id)}</span></td>
      <td><span class="host">${esc(f.host)}:${esc(f.port)}</span> <span class="faint" style="font-size:12px">${esc(BY_HOST[f.host].t.hostname)}</span></td>
      ${src.map((s, i) => `<td class="c${i === 0 ? " sep" : ""}">${sourceChip(s, f)}</td>`).join("")}<td class="sep">${spreadPill(f.s)}</td></tr>`).join("");
  const d = openDrawer("Vulnerability", esc(f0.name), `<span class="idtag" data-copy="${esc(pluginId)}" data-tip="Nessus plugin id · click to copy"><b>plugin</b>${esc(pluginId)}</span> · ${items.length} host${items.length === 1 ? "" : "s"} · Nessus says ${f0.nessus ? SEV_LABEL[f0.nessus] : "unknown"}`, `
    <div class="card"><div class="card-head"><h2>How the models rated it</h2></div><div class="bars">${VIS.map((m) => {
      const c = countSev(items, (f) => f.per[m.name]?.sev), n = SEV.reduce((a, s) => a + c[s], 0);
      return `<div class="name">${esc(m.name)}</div>${stackBar(c, n / items.length, m.name)}<div class="total">${n}</div>`; }).join("")}</div></div>
    <div class="tbl-wrap"><table class="tbl grid-tbl"><thead><tr><th>ID</th><th>Host</th>${src.map((s, i) => `<th class="c mcol${i === 0 ? " sep" : ""}" data-tip="${esc(s.name)}">${esc(s.model ? short(s.name) : s.name)}</th>`).join("")}<th class="sep">Spread</th></tr></thead><tbody>${rows}</tbody></table></div>`);
  d.querySelectorAll("tr.click").forEach((tr) => { tr.onclick = () => openTarget(tr.dataset.host, tr.dataset.fid); });
}

// ---------------------------------------------------------------- start
const RENDER = { overview: renderOverview, targets: renderTargets, findings: renderFindings, compare: renderCompare, ranking: renderRanking, models: renderModels };
let currentTab = "overview";
recompute();
renderSources();
initTheme();
initTooltip();
initHelp();
const showTab = initTabs((id) => { currentTab = id; RENDER[id](); });
const startHost = params.get("host");
if (startHost && BY_HOST[startHost]) openTarget(startHost);
