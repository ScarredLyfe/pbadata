// Copy of the PBA bot's lib/divPoints.js (used by bet.js to know each team's division). Keep in step with it.
// Division Points (a season format), the same math as the website (pba-league.js).
// Saved at seasons/<id>/divSystem = { on, count, size, win: [...], loss: [...], ff, pdPer, pdCap,
//   start: [team codes in spot order], series: { <series index>: { spots: [...], at } }, halve: {...} }.
//  • Every team is ranked in one list by total points; divisions are ranges of spots (1–size = D1, …).
//  • Each game: result points by the team's division that series (win / loss / forfeit), plus a
//    PD bonus = point differential ÷ pdPer, rounded, capped at ±pdCap (none on forfeits).
//  • After each series everyone is re-ranked by total points (ties: higher spot before the series).
//  • A disbanded team keeps half of the points it had (halve), applied in the series it happened in.
// Keep this in step with pba-league.js on the website.

const listOf = v => Array.isArray(v) ? v.slice() : Object.keys(v || {}).sort((a, b) => a - b).map(k => v[k]);

function divConfig(season) {
  const d = season && season.divSystem;
  if (!d || !d.on) return null;
  const nums = (v, def) => { const a = listOf(v).map(Number).filter(n => !isNaN(n)); return a.length ? a : def; };
  return {
    count: Math.max(1, +d.count || 4), size: Math.max(2, +d.size || 12),
    win: nums(d.win, [20, 15, 11, 8]), loss: nums(d.loss, [12, 9, 5, 3]),
    ff: d.ff != null && d.ff !== '' ? +d.ff : -10, pdPer: Math.max(1, +d.pdPer || 3),
    pdCap: d.pdCap != null && d.pdCap !== '' ? Math.max(0, +d.pdCap) : 5,
    start: listOf(d.start).filter(Boolean), snaps: d.series || {},
    halve: Object.keys(d.halve || {}).map(k => Object.assign({ id: k }, d.halve[k]))
      .filter(h => h && h.code).sort((a, b) => (a.at || 0) - (b.at || 0)),
  };
}
const roundHalfAway = x => (x < 0 ? -1 : 1) * Math.floor(Math.abs(x) + 0.5);
const pdBonus = (C, pd) => Math.max(-C.pdCap, Math.min(C.pdCap, roundHalfAway(pd / C.pdPer)));
const divVal = (arr, d) => arr[Math.min(d, arr.length - 1)];
const divNumber = (C, spot) => Math.min(C.count, Math.ceil(spot / C.size));

function seriesOf(season) {
  return listOf(season && season.seriesConfig).map(x => ({ label: (x && x.label) || 'Series', weeks: listOf(x && x.weeks).map(Number) }));
}

// The schedule as a list of games, with the same rules as the website's Standings page.
function flatten(schedule) {
  const out = [];
  const has = v => v !== null && v !== undefined && v !== '';
  for (const [wk, games] of Object.entries(schedule || {})) {
    const week = Number(wk);
    if (isNaN(week) || !games) continue;
    for (const [gid, g] of Object.entries(games)) {
      if (!g || !g.teamA || !g.teamB) continue;
      // Tie (marked by the super admin when nobody showed up): a loss for both teams.
      if (g.status === 'final' && g.tie) {
        out.push({ week, gid, teamA: g.teamA, teamB: g.teamB, scoreA: null, scoreB: null, final: false, forfeit: false, np: false, dff: false, tie: true, winner: null });
        continue;
      }
      const ff = !!g.forfeit && (g.winner === g.teamA || g.winner === g.teamB);
      const hasScore = !ff && has(g.scoreA) && has(g.scoreB);
      const final = g.status === 'final' && (ff || (hasScore && +g.scoreA !== +g.scoreB));
      const np = g.status === 'final' && !ff && hasScore && +g.scoreA === 0 && +g.scoreB === 0;
      out.push({ week, gid, teamA: g.teamA, teamB: g.teamB, scoreA: hasScore ? +g.scoreA : null, scoreB: hasScore ? +g.scoreB : null,
        final, forfeit: ff && final, np, dff: g.status === 'final' && !!g.forfeit && !ff,
        winner: !final ? null : ff ? g.winner : (+g.scoreA > +g.scoreB ? g.teamA : g.teamB) });
    }
  }
  return out.sort((a, b) => a.week - b.week || String(a.gid).localeCompare(String(b.gid)));
}

// codes: every team code (website team order). Returns null when it isn't a Division Points season.
//  { cfg, series: [{ label, weeks, before, after, results, done, complete, started }], order, totals, current }
function compute(season, codes, games) {
  const C = divConfig(season);
  if (!C) return null;
  const fix = list => {
    const out = list.filter((c, i) => codes.includes(c) && list.indexOf(c) === i);
    codes.forEach(c => { if (!out.includes(c)) out.push(c); });
    return out;
  };
  let current = fix(C.start), latest = -1;
  const total = {}, earned = {}, adjSoFar = {}, out = [];
  codes.forEach(c => { total[c] = 0; earned[c] = {}; adjSoFar[c] = []; });
  const serList = seriesOf(season);
  C.halve.forEach(h => {
    let idx = -1;
    Object.keys(C.snaps).forEach(k => { const sn = C.snaps[k]; if (sn && sn.at && h.at && sn.at <= h.at && +k > idx) idx = +k; });
    if (idx < 0) {
      let wk = 0;
      listOf(h.keys).forEach(key => { wk = Math.max(wk, +String(key).split('/')[0] || 0); });
      serList.forEach((sr, i) => { if (sr.weeks.includes(wk)) idx = i; });
    }
    h.series = Math.max(0, idx);
  });
  serList.forEach((sr, i) => {
    const snap = C.snaps[i] && listOf(C.snaps[i].spots);
    const before = snap && snap.length ? fix(snap) : current.slice();
    const spot = {};
    before.forEach((c, k) => { spot[c] = k + 1; });
    const res = {};
    codes.forEach(c => { res[c] = { w: 0, l: 0, ff: 0, pd: 0, pts: 0 }; });
    const gs = games.filter(g => sr.weeks.includes(g.week));
    let done = 0;
    for (const g of gs) {
      if (!(g.final || g.np || g.dff || g.tie)) continue;
      done++;
      if (g.np) continue;
      for (const [me, , us, them] of [[g.teamA, g.teamB, g.scoreA, g.scoreB], [g.teamB, g.teamA, g.scoreB, g.scoreA]]) {
        const r = res[me];
        if (!r) continue;
        const d = divNumber(C, spot[me] || before.length) - 1;
        let kind, rp, bn = 0;
        if (g.dff) { kind = 'FF'; rp = C.ff; }
        else if (g.tie) { kind = 'FF'; rp = C.ff; }   // tie: nobody showed up, so both get the forfeit points
        else if (g.forfeit) { if (g.winner === me) { kind = 'W'; rp = divVal(C.win, d); } else { kind = 'FF'; rp = C.ff; } }
        else {
          kind = g.winner === me ? 'W' : 'L';
          rp = kind === 'W' ? divVal(C.win, d) : divVal(C.loss, d);
          bn = pdBonus(C, us - them);
          r.pd += us - them;
        }
        if (kind === 'W') r.w++; else if (kind === 'L') r.l++; else r.ff++;
        r.pts += rp + bn;
        earned[me][g.week + '/' + g.gid] = rp + bn;
      }
    }
    codes.forEach(c => { total[c] += res[c].pts; });
    let adjusted = false;
    C.halve.forEach(h => {
      if (h.series !== i || !res[h.code]) return;
      let had = 0;
      listOf(h.keys).forEach(key => { had += earned[h.code][key] || 0; });
      adjSoFar[h.code].forEach(a => { had += a; });
      const delta = Math.round(had / 2) - had;
      adjSoFar[h.code].push(delta);
      total[h.code] += delta;
      adjusted = true;
    });
    const after = before.slice().sort((a, b) => (total[b] - total[a]) || (spot[a] - spot[b]));
    out.push({ label: sr.label, weeks: sr.weeks, index: i, before, after, results: res,
      games: gs.length, done, complete: gs.length > 0 && done === gs.length, started: done > 0 });
    if (done > 0 || adjusted) { current = after; latest = i; }
    else if (snap && snap.length) current = before;
  });
  return { cfg: C, series: out, order: current, totals: Object.assign({}, total), current: latest,
    divOf: code => { const k = current.indexOf(code); return k < 0 ? null : divNumber(C, k + 1); } };
}

module.exports = { divConfig, compute, flatten, seriesOf, divNumber };
