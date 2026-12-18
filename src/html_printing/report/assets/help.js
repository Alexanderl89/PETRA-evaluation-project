// The help panel: how every number in the report is worked out. Used by the main page and the model
// pages. The examples are the ones the tests check (tests/test_report_scoring.py and
// tests/test_nessus_analysis.py), so keep the text, the code and the tests in step.
"use strict";

/** A small table for the help text; `numbers` is how many columns at the end are right-aligned. */
function helpTable(head, rows, numbers = 0) {
  const cls = (i) => (i >= head.length - numbers ? ' class="num"' : "");
  return `<div class="tbl-wrap"><table class="tbl"><thead><tr>${head.map((h, i) => `<th${cls(i)}>${h}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((r) => `<tr>${r.map((c, i) => `<td${cls(i)}>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}

// The sections in order: the id a ? mark opens, the title and the text.
const HELP = [
  { id: "borda", title: "Ranking consensus (Borda count)", html: `
    <p>The consensus in the main page's Ranking tab combines the rankings of the shown models. It needs at least two shown models with a ranking.</p>
    <ul>
      <li><b>N</b> is the number of findings that at least one of those models ranked.</li>
      <li>In each ranking, 1st place gets N−1 points, 2nd place N−2, and so on.</li>
      <li>The findings a model did not rank are tied for last, so they share that model's leftover points equally. If it ranked k findings, each of the others gets (N−k−1)/2 points. Every model therefore gives out the same total, however many findings it ranked.</li>
      <li>The points are added up and the highest total comes first. Findings with equal points share a place and are listed by finding id.</li>
    </ul>
    <p>Example: model 1 ranks A, B, C, D, E; model 2 ranks only D; model 3 ranks B, D. So N = 5.</p>
    ${helpTable(["Finding", "Model 1", "Model 2", "Model 3", "Points"], [
      ["B (1st)", "3", "1.5", "4", "<b>8.5</b>"], ["D (2nd)", "1", "4", "3", "<b>8</b>"], ["A (3rd)", "4", "1.5", "1", "<b>6.5</b>"],
      ["C (4th)", "2", "1.5", "1", "<b>4.5</b>"], ["E (5th)", "0", "1.5", "1", "<b>2.5</b>"]], 4)}
    <ul>
      <li>A model ranks the findings it rated above info after enrich and keeps its top 100 ("top 100 of 383"). A finding that is not in its ranking was rated info or is outside its top 100. Older rankings can have more than 100 findings. The report shows a warning when a ranking is missing findings, for example because it was made before every target had finished.</li>
      <li>Rankings are made from the enrich results. The Triage / Enrich switch does not change the order, only the severities shown next to the findings.</li>
      <li>Showing or hiding a model can change the points and the order.</li>
    </ul>` },
  { id: "severity", title: "Severity consensus (median, average and votes)", html: `
    <p>For each finding, the consensus combines the severities from the shown models that rated it, at the chosen stage (Triage or Enrich). Nessus is never part of it. It needs at least two ratings; otherwise it shows "–" and the finding is left out of the consensus counts.</p>
    <ul>
      <li><b>Severity:</b> the median, which is the middle rating when they are sorted. With an even number of ratings, it is the more severe of the middle two.</li>
      <li><b>Average (avg):</b> Critical 4, High 3, Medium 2, Low 1, Info 0, added up and divided by the number of ratings. It is extra information and never changes the severity.</li>
      <li><b>Votes:</b> how many models gave each severity.</li>
    </ul>
    ${helpTable(["Ratings", "Consensus", "Average"], [
      ["High, Medium, Low", "Medium", "2.00"], ["Critical, Low, Low", "Low", "2.00"], ["High, High, Info", "High", "2.00"],
      ["Critical, High, Low, Low", "High", "2.25"], ["Critical, Critical, Medium, Low, Low", "Medium", "2.40"],
      ["High, Medium", "High", "2.50"], ["High (one model)", "–", "–"]], 1)}
    <p>In tables, point at a consensus severity to see its average and votes. A target's consensus cell shows the highest consensus severity among its findings, and how many findings have it. In Findings, "By vulnerability" shows the most common severity across the hosts for each source, and +1, +2 and so on means there were other severities too.</p>
    <p>The consensus shows where the models agree with each other. It does not show which rating is correct.</p>` },
  { id: "compare", title: "Comparing models and Nessus", html: `
    <ul>
      <li><b>Info-only findings:</b> findings that Nessus and every shown model call info. They are left out of "Agrees with others", "Models differ" and the agreement numbers on the Overview.</li>
      <li><b>Agrees with others:</b> the share of a model's findings where its severity equals the median of the <i>other</i> shown models. Its own rating is not part of that median. One other rating is enough, so two models are compared directly. The tie rule is the same as for the consensus.</li>
      <li><b>Spread:</b> how many levels there are between the highest and lowest rating from the shown models. For example, High and Low are 2 levels apart. It needs two ratings. Grouped by vulnerability, it is the largest spread on any host.</li>
      <li><b>Models differ:</b> how many of a target's findings have a spread of at least one level.</li>
      <li><b>All shown models agree:</b> the share of findings with at least two ratings where all the ratings are the same.</li>
      <li><b>▲ and ▼ vs Nessus:</b> findings the model rated higher or lower than Nessus. In the Compare tab's table, they are a share of all the findings the model rated. Below a matrix, findings that both call info are not counted.</li>
      <li><b>Compare tab:</b> uses the findings both sources rated, without those both call info.</li>
      <li><b>Ranking overlap</b> (Ranking tab): how many findings two models both have in their top 10.</li>
    </ul>` },
  { id: "stages", title: "Triage, Enrich and unfinished targets", html: `
    <p>Triage gives every finding a severity. Enrich then looks up the findings that triage rated above info, and can change their severity. The switch at the top chooses which result the report uses.</p>
    <ul>
      <li><b>Enrich</b> uses finished targets only. Findings that were not enriched keep their triage severity.</li>
      <li><b>Triage</b> uses the triage result of every target that has one, including failed, running and stopped targets. It counts everywhere: totals, consensus, Compare and Models. "40/120 triaged" means only 40 of the target's 120 findings have a rating so far, and only those are used.</li>
      <li>The Triage → Enrich tab on a model page always uses finished targets only.</li>
    </ul>
    <p>A target is <b>done</b>, <b>running</b>, <b>failed</b> (its last run stopped on an error) or <b>waiting</b> (everything else that was selected in a model's latest run or that any model has started). A waiting target may be partly done if its run was stopped. With --force, a target keeps its old status until its turn.</p>` },
  { id: "times", title: "Times and averages", html: `
    <p>Times come from the trace files each run saves. They include model calls, tools, retries, failed attempts and waiting for a free server slot. The time between two runs is not counted.</p>
    <ul>
      <li><b>Process time</b> is added up over the targets, so targets that run in parallel each count in full. Running more targets at once can make each one slower, so compare models that ran the same number at a time.</li>
      <li><b>Elapsed time</b> counts time when several targets ran in parallel only once.</li>
      <li><b>Dropped connections</b> are left out of every time: both the request that failed and the wait for the server. If the server never came back, the whole call is left out. When several calls were running in the same target, the trace does not show which one failed, so only the wait is left out. Loading the model again after a server restart still counts, and so does slowness without a dropped connection, because the trace cannot separate them.</li>
    </ul>
    <p>The table on a model page has two kinds of average. Both use finished targets only (without any whose trace is missing). <b>Finished</b> is the time on those targets. <b>Unfinished</b> is the time so far on failed, running and stopped targets. It is not used in the averages, and is only shown when there is any. Together they add up to the process time.</p>
    <p><b>Time and tokens</b> in the Models tab splits each model's process time, added up over its targets and the ranking like the process time:</p>
    <ul>
      <li><b>Inference</b> is the time the model was answering: model calls, including reading the request, retries and the calls that shorten a request that is too large. <b>Tools</b> is the time spent waiting for tools. Together they make up the process time.</li>
      <li><b>Output tokens</b> are the tokens the model wrote, reasoning included, as the server reported them.</li>
      <li><b>Tokens/s</b> is the output tokens divided by the time of the calls that reported them. It includes reading the request, so it is lower than the server's own writing speed. A dash means no call reported its tokens.</li>
      <li>The shortest time and the highest Tokens/s are marked among the complete models.</li>
    </ul>
    <p><b>Average time per finding handled</b> in the Models tab compares the models on the Handled average: the Finished time divided by the findings the stage handled. If enrich took 20 s for 10 findings, the average is 2 s. If it took 60 s for 15, the average is 4 s. The line below each average shows the time and the number of findings. Models can have finished different targets, and an average of only a few findings can change a lot.</p>
    <ul>
      <li><b>All</b> divides by every finished target, or by every finding on them. It shows what a stage adds to an average target or finding, so strip, triage and enrich add up to Overall.</li>
      <li><b>When used</b> and <b>Handled</b> divide by only the targets that used the stage, or only the findings it handled: condensed by strip, triaged, enriched or ranked. They show what a stage costs when it runs, and do not add up to Overall.</li>
      <li>An average per finding is the total time divided by the total number of findings. It is not measured per finding, because findings can be sent to the model together.</li>
      <li>The ranking runs once per model. Its time is under Finished and counts in the Overall time, but not in the Overall averages. Its average divides by every finding it chose from, not only its top 100, and is only shown when the model has finished every target.</li>
    </ul>
    <p>Example: 4 finished targets with 100 findings. Strip ran on 2 targets and condensed 5 findings (200 s in total). Triage ran on all of them (160 s). Enrich ran on 3 targets and 24 findings (720 s).</p>
    ${helpTable(["Stage", "Per target: all", "When used", "Per finding: all", "Handled"], [
      ["Strip", "50 s", "100 s", "2.0 s", "40 s"], ["Triage", "40 s", "40 s", "1.6 s", "1.6 s"],
      ["Enrich", "180 s", "240 s", "7.2 s", "30 s"], ["<b>Overall</b>", "<b>270 s</b>", "–", "<b>10.8 s</b>", "–"]], 4)}
    <p><b>stage_times.csv</b> in the project folder has the unrounded seconds per model, target and stage, with the findings handled and the seconds left out for dropped connections. Seconds are empty when an analysed target has no saved times. Filter on status "done" to get the same targets as the averages.</p>` },
  { id: "left", title: "Time left", html: `
    <p>While a model is running, the report estimates how long its targets still need. This is a rough guide for following a run.</p>
    <ul>
      <li><b>Time per finding</b> is the process time of the model's finished targets divided by their findings. With --force, only targets finished in this run count.</li>
      <li><b>Work left</b> is, for each target left, its findings times the time per finding, minus the time already spent on it (never below 0). Targets that failed in this run are not included.</li>
      <li><b>Time left</b> is the work left divided by the number of targets that run at a time. It is never less than what the largest target left needs.</li>
    </ul>
    <p>Example: 4 of 20 targets are done, with 100 of 500 findings, in 1080 s. That is 10.8 s per finding. With 400 findings left and 2 targets at a time, 400 × 10.8 ÷ 2 = 2160 s, so about 36 minutes.</p>
    <p>The estimate changes each time a target finishes or fails, and counts from that moment. It does not include the ranking. Reload the page to see the latest one.</p>` },
];

/** A small ? button that opens the help panel at a section. */
function helpMark(id) {
  const title = HELP.find((s) => s.id === id).title;
  return `<button class="help-q" data-help="${id}" data-tip="How this is worked out" aria-label="Help: ${esc(title)}">?</button>`;
}

/** Open the help panel, at the section with this id when there is one. */
function openHelp(id) {
  const d = openDrawer("Help", "How the numbers are worked out", "", `
    <div class="help-nav">${HELP.map((s) => `<button class="btn" data-help="${s.id}">${esc(s.title)}</button>`).join("")}</div>
    ${HELP.map((s) => `<section class="card help-sec${s.id === id ? " target" : ""}" data-section="${s.id}"><h2>${esc(s.title)}</h2>${s.html}</section>`).join("")}`);
  if (id) d.querySelector(`[data-section="${id}"]`).scrollIntoView({ block: "start" });
}

/** Make the Help button and every ? mark open the help panel, without also triggering what is under them. */
function initHelp() {
  document.addEventListener("click", (e) => {
    const mark = e.target.closest("[data-help]");
    if (!mark) return;
    e.preventDefault();
    e.stopPropagation();
    openHelp(mark.dataset.help);
  }, true);
}
