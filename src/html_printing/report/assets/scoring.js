// How the models' ratings and rankings are combined. No page code in here, so the tests can run it
// with Node. The help panel (help.js) explains these rules to the reader: keep the two in step.
"use strict";

// From most to least severe.
const SEV = ["critical", "high", "medium", "low", "info"];

/** A severity as points for the average: critical 4, high 3, medium 2, low 1, info 0. */
function sevPoints(sev) { return SEV.length - 1 - SEV.indexOf(sev); }

/** The median of some severities (with an even number, the more severe of the middle two), or null when there are none. */
function medianSeverity(sevs) {
  const order = sevs.map((s) => SEV.indexOf(s)).sort((a, b) => a - b);
  return order.length ? SEV[order[Math.floor((order.length - 1) / 2)]] : null;
}

/** How one finding's ratings compare: how many there are, the spread in levels, the worst, the votes
 *  per severity, and (from two ratings) the consensus and the average points. */
function agreement(sevs) {
  const order = sevs.map((s) => SEV.indexOf(s)).sort((a, b) => a - b);
  const n = order.length, enough = n > 1;
  return {
    rated: n,
    spread: enough ? order[n - 1] - order[0] : 0,
    worst: n ? SEV[order[0]] : null,
    votes: Object.fromEntries(SEV.map((s) => [s, sevs.filter((x) => x === s).length]).filter(([, k]) => k)),
    consensus: enough ? medianSeverity(sevs) : null,
    average: enough ? sevs.reduce((a, s) => a + sevPoints(s), 0) / n : null,
  };
}

/** Whether a model's rating equals the median of the others' ratings (null when either is missing). */
function agreesWithOthers(own, others) {
  return own && others.length ? own === medianSeverity(others) : null;
}

/** The Borda count of some rankings (lists of finding ids, best first) as {id, points, place}, best
 *  first. With N findings ranked by anyone, place 1 gives N-1 points, place 2 N-2 and so on; the
 *  findings a ranking leaves out share its leftover points. Equal points share a place. */
function borda(rankings) {
  const ids = [...new Set(rankings.flat())], n = ids.length;
  const points = Object.fromEntries(ids.map((id) => [id, 0]));
  for (const ranking of rankings) {
    const place = new Map(ranking.map((id, i) => [id, i])), shared = (n - ranking.length - 1) / 2;
    for (const id of ids) points[id] += place.has(id) ? n - 1 - place.get(id) : shared;
  }
  const rows = ids.map((id) => ({ id, points: points[id] }))
    .sort((a, b) => b.points - a.points || a.id.localeCompare(b.id, "en", { numeric: true }));
  rows.forEach((row, i) => { row.place = i && rows[i - 1].points === row.points ? rows[i - 1].place : i + 1; });
  return rows;
}
