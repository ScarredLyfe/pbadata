// PBA Sportsbook (PBA only, not PBCA): coins-only betting on the current series (or playoff round).
// Everything that matters is worked out here on the data server, so nobody can change a line or a
// limit from the website:
//   • the board: every open game's lines (who wins, spread, total) and player props, with multipliers
//   • slips: checked against every rule, then the coins are taken and the multipliers are locked in
//   • settlement: every minute, slips on finished games are paid out (or refunded)
// Saved per league at <league>/betting/<season>/:
//   wallets/<robloxId> = { coins, lastRound, at }      slips/<id> = { id, rid, roundKey, legs, mult, stake, status, payout, at }
// Turned on per season with seasons/<id>/betting = true (Admin → Accolades → Sportsbook).
// Rules (see the "How It Works" tab): start 1,000 coins, +100 each new series / round, picks pay 1.10x–3.00x,
// up to 4 picks a slip, 3 slips a series, 25% of your coins on one slip, 5,000 max payout, 50% of your coins a
// series, bets close 1 hour before the game's time, forfeits / ties / not played / player didn't play = refund.
const divPoints = require('./divPoints');

const START = 1000, BONUS = 100, MAX_LEGS = 4, MAX_SLIPS = 3, SLIP_PCT = 0.25, ROUND_PCT = 0.5, MAX_PAYOUT = 5000;
const MIN_X = 1.10, MAX_X = 3.00, EDGE = 0.93, MIN_STAKE = 10, NEW_PLAYER_MAX = 100, CLOSE_BEFORE = 60 * 60 * 1000;
const K = 3;   // how many "games" the prior is worth when blending (about 5 games in, it's mostly this season)
const HOME = 1;   // home court, in points
const PROP_STATS = {
  PTS: { label: 'Points', parts: ['pts'], step: 2 },
  AST: { label: 'Assists', parts: ['ast'], step: 1 },
  REB: { label: 'Rebounds', parts: ['reb'], step: 1 },
  STL: { label: 'Steals', parts: ['stl'], step: 1, poisson: true },
  BLK: { label: 'Blocks', parts: ['blk'], step: 1, poisson: true },
  PR: { label: 'Pts + Reb', parts: ['pts', 'reb'], step: 2 },
  PA: { label: 'Pts + Ast', parts: ['pts', 'ast'], step: 2 },
  PRA: { label: 'Pts + Reb + Ast', parts: ['pts', 'reb', 'ast'], step: 3 },
  DD: { label: 'Double-Double', parts: ['pts', 'reb', 'ast', 'stl', 'blk'], yesNo: true },
};
const list = v => Array.isArray(v) ? v.slice() : Object.keys(v || {}).sort((a, b) => a - b).map(k => v[k]);
const has = v => v !== null && v !== undefined && v !== '';
const r2 = x => Math.round(x * 100) / 100;
const roman = n => { let s = ''; for (const [v, r] of [[10, 'X'], [9, 'IX'], [5, 'V'], [4, 'IV'], [1, 'I']]) while (n >= v) { s += r; n -= v; } return s; };

// Normal and Poisson chances.
function phi(x) {   // standard normal CDF
  const t = 1 / (1 + 0.2316419 * Math.abs(x));
  const d = 0.3989423 * Math.exp(-x * x / 2);
  const p = d * t * (0.3193815 + t * (-0.3565638 + t * (1.781478 + t * (-1.821256 + t * 1.330274))));
  return x > 0 ? 1 - p : p;
}
function poissonAtLeast(lambda, k) {   // P(X >= k)
  if (k <= 0) return 1;
  let term = Math.exp(-lambda), sum = term;
  for (let i = 1; i < k; i++) { term *= lambda / i; sum += term; }
  return Math.max(0, 1 - sum);
}
// Chance → multiplier. null = outside 1.10x–3.00x (that side isn't offered).
const priceOf = p => { if (!(p > 0)) return null; const x = EDGE / p; return x < MIN_X || x > MAX_X ? null : r2(x); };
const nearHalf = x => Math.round(x - 0.5) + 0.5;   // the closest .5: 26.3 → 26.5, 27.1 → 27.5

module.exports = function sportsbook({ get, set, sessionOf, send, readBody }) {
  const baseOf = lg => lg === 'pbca' ? ['leagues', 'pbca'] : [];

  // ── The season's games, as the website sees them ──
  function seasonInfo(B, sid) {
    const season = get([...B, 'seasons', sid]);
    if (!season) return null;
    const schedule = get([...B, 'schedule', sid]) || {};
    const series = divPoints.seriesOf(season);
    const cfgWeeks = series.flatMap(s => s.weeks);
    const reg = +season.regWeeks || (cfgWeeks.length ? Math.max(...cfgWeeks) : Infinity);
    const flat = divPoints.flatten(schedule);
    const raw = (w, gid) => (schedule[w] || {})[gid] || {};
    const isDone = g => { const r = raw(g.week, g.gid); return r.status === 'final'; };
    return { season, schedule, series, reg, flat, raw, isDone };
  }

  // What bets are open for.
  //  • Playoffs (the season's Playoffs switch is on and a round was posted with Post Round): every posted
  //    playoff game that isn't final, whatever round it's in. Slip limits and the +100 go by the earliest round
  //    that still has a game to play.
  //  • Regular season: the first series with a game that isn't final.
  function currentRound(S) {
    const pending = S.flat.filter(g => !S.isDone(g));
    // Only playoff weeks that were posted with Post Round (the bot saves bot/postedWeeks/<season>/<week>).
    // Old games left in later weeks (like after the season was shortened) aren't playoff games.
    // Real rounds: saved by Admin's Post Round (seasons/<id>/poPosted/<week>), or, for rounds posted before
    // that existed, posted to Discord no earlier than the first playoff week was.
    const posted = get([...S.B, 'bot', 'postedWeeks', S.sid]) || {}, po = S.season.poPosted || {}, first = posted[S.reg + 1];
    const isRound = w => !!po[w] || !!(first && posted[w] && posted[w] >= first);
    const poLeft = [...new Set(pending.filter(g => g.week > S.reg && isRound(g.week)).map(g => g.week))].sort((a, b) => a - b);
    if (S.season.playoffs && poLeft.length) {
      const names = {};
      poLeft.forEach(w => { names[w] = roundName(S, w - S.reg - 1); });
      return { key: 'R' + poLeft[0], weeks: poLeft, names, name: poLeft.length === 1 ? names[poLeft[0]] : 'Playoffs', playoff: true };
    }
    const regLeft = pending.filter(g => g.week <= S.reg).map(g => g.week);
    if (!regLeft.length) return null;
    const wk = Math.min(...regLeft);
    const i = S.series.findIndex(s => s.weeks.includes(wk));
    if (i >= 0) return { key: 'S' + i, index: i, weeks: S.series[i].weeks, name: `Series ${roman(i + 1)}`, playoff: false };
    return { key: 'W' + wk, weeks: [wk], name: `Week ${wk}`, playoff: false };
  }
  function roundName(S, r) {
    const bk = S._bk || get([...baseOfSeason(S), 'bracket', S.sid]) || {};
    // Play-In (Bracket Manager): round 0 is the play-in, then a bracket of clinched teams + play-in winners.
    const pi = bk.mode !== 'conference' && bk.mode !== 'grouping' && bk.playIn && +bk.playIn.count > 0 ? bk.playIn : null;
    if (pi) {
      const custom = list(bk.roundNames || [])[r];
      if (custom && String(custom).trim()) return String(custom).trim();
      if (r === 0) return 'Play-In';
      return roundName(Object.assign({}, S, { _bk: { mode: 'overall', teamCount: (+pi.clinch || 0) + Math.floor(+pi.count / 2), roundNames: list(bk.roundNames || []).slice(1) } }), r - 1);
    }
    const teams = bk.mode === 'conference' ? (+bk.perConf || 4) * 2 : (+bk.teamCount || 8);
    const rounds = Math.max(1, Math.ceil(Math.log2(Math.max(2, teams))));
    const auto = rounds <= 1 ? ['Finals'] : rounds === 2 ? ['Semifinals', 'Finals'] : rounds === 3 ? ['Quarterfinals', 'Semifinals', 'Finals']
      : rounds === 4 ? ['First Round', 'Quarterfinals', 'Semifinals', 'Finals'] : Array.from({ length: rounds }, (_, i) => i === rounds - 1 ? 'Finals' : i === rounds - 2 ? 'Semifinals' : i === rounds - 3 ? 'Quarterfinals' : 'Round ' + (i + 1));
    const custom = list(bk.roundNames || [])[r];
    return (custom && String(custom).trim()) || auto[r] || 'Round ' + (r + 1);
  }
  const baseOfSeason = S => S.B;

  // ── Team strength: point differential per game (pulled toward 0 for few games), points for / against ──
  function teamModel(S) {
    const T = {}, margins = [], totals = [];
    const t = c => T[c] || (T[c] = { n: 0, pd: 0, pf: 0, pa: 0 });
    for (const g of S.flat) {
      if (!g.final || g.forfeit || g.np || g.tie || g.dff || g.scoreA == null) continue;
      const a = t(g.teamA), b = t(g.teamB);
      a.n++; b.n++;
      a.pd += g.scoreA - g.scoreB; b.pd += g.scoreB - g.scoreA;
      a.pf += g.scoreA; a.pa += g.scoreB; b.pf += g.scoreB; b.pa += g.scoreA;
      margins.push(g.scoreB - g.scoreA); totals.push(g.scoreA + g.scoreB);
    }
    const sd = (xs, d) => xs.length >= 5 ? Math.max(6, Math.sqrt(xs.reduce((s, x) => s + x * x, 0) / xs.length)) : d;
    const mean = xs => xs.reduce((s, x) => s + x, 0) / (xs.length || 1);
    const avgTotal = totals.length ? mean(totals) : 120;
    const sdTotal = totals.length >= 5 ? Math.max(6, Math.sqrt(mean(totals.map(x => (x - avgTotal) ** 2)))) : 14;
    return { T, sdMargin: sd(margins, 15), avgTotal, sdTotal };
  }
  function gameLines(M, home, away) {
    const h = M.T[home] || { n: 0, pd: 0, pf: 0, pa: 0 }, a = M.T[away] || { n: 0, pd: 0, pf: 0, pa: 0 };
    const rH = h.pd / (h.n + K), rA = a.pd / (a.n + K);
    const m = (rH - rA) / 2 + HOME, s = M.sdMargin;
    const half = M.avgTotal / 2;
    const off = x => (x.pf + K * half) / (x.n + K), def = x => (x.pa + K * half) / (x.n + K);
    const total = (off(h) + def(a)) / 2 + (off(a) + def(h)) / 2;
    const pHome = phi(m / s);
    // Who wins. A favorite under 1.10x = too lopsided: no "who wins", only the spread.
    const rawH = EDGE / pHome, rawA = EDGE / (1 - pHome);
    const ml = rawH < MIN_X || rawA < MIN_X ? null : { home: r2(Math.min(MAX_X, rawH)), away: r2(Math.min(MAX_X, rawA)) };
    // Spread, from the home team's side: home covers when (home score − away score) + h > 0.
    const h0 = -nearHalf(m);
    const spread = [-2, -1, 0, 1, 2].map(k => {
      const hh = h0 + k * 2, p = phi((m + hh) / s);
      return { line: hh, main: k === 0, home: priceOf(p), away: priceOf(1 - p) };
    }).filter(x => x.home || x.away);
    const t0 = nearHalf(total);
    const tot = [-2, -1, 0, 1, 2].map(k => {
      const L = t0 + k * 4, p = 1 - phi((L - total) / M.sdTotal);
      return { line: L, main: k === 0, over: priceOf(p), under: priceOf(1 - p) };
    }).filter(x => x.line > 0 && (x.over || x.under));
    return { ml, spread, total: tot, expMargin: r2(m), expTotal: r2(total), pHome: r2(pHome) };
  }

  // ── Players: game-by-game numbers this season and before, position averages ──
  function playerModel(B, sid) {
    const pdb = get([...B, 'data', 'playerdb']) || {};
    const accounts = get(['accounts']) || {};
    const posByRid = {};
    for (const a of Object.values(accounts)) if (a && a.robloxId && a.position) posByRid[String(a.robloxId)] = a.position;
    const posOf = pid => { const p = pdb[pid]; return (p && p.robloxId && posByRid[String(p.robloxId)]) || null; };
    const seasons = get([...B, 'seasons']) || {};
    const lines = {};   // pid → { cur: [rows], past: [rows] }
    // Box scores of a season. Past seasons weigh less the older they are (last season 1, the one before 0.6, …).
    // PBA also uses each player's PBCA games (matched by Roblox account) as history.
    const byRid = {};
    for (const [pid, p] of Object.entries(pdb)) if (p && p.robloxId) byRid[String(p.robloxId)] = pid;
    const addBox = (base, s, cur, wt, mapPid) => {
      const box = get([...base, 'boxscores', s]) || {}, sched = get([...base, 'schedule', s]) || {};
      for (const [wk, games] of Object.entries(box)) for (const [gid, sides] of Object.entries(games || {})) {
        const g = (sched[wk] || {})[gid] || {};
        if (g.status !== 'final' || g.forfeit || g.tie) continue;
        for (const side of ['teamA', 'teamB']) for (const [rawPid, r] of Object.entries((sides || {})[side] || {})) {
          const pid = mapPid ? mapPid(rawPid) : rawPid;
          if (!r || !pid) continue;
          const row = { pts: +r.pts || 0, reb: +r.reb || 0, ast: +r.ast || 0, stl: +r.stl || 0, blk: +r.blk || 0, w: wt };
          const L = lines[pid] || (lines[pid] = { cur: [], past: [] });
          (cur ? L.cur : L.past).push(row);
        }
      }
    };
    addBox(B, sid, true, 1);
    const pastIds = Object.keys(seasons).filter(x => x !== sid).sort((a, b) => ((seasons[a] || {}).createdAt || 0) - ((seasons[b] || {}).createdAt || 0));
    pastIds.forEach((x, i) => addBox(B, x, false, Math.pow(0.6, pastIds.length - 1 - i)));
    if (!B.length) {
      const PB = ['leagues', 'pbca'], cdb = get([...PB, 'data', 'playerdb']) || {};
      const map = pid => { const p = cdb[pid]; return p && p.robloxId ? byRid[String(p.robloxId)] || null : null; };
      const cs = Object.keys(get([...PB, 'seasons']) || {});
      cs.forEach((x, i) => addBox(PB, x, false, Math.pow(0.6, cs.length - 1 - i), map));
    }
    // League numbers by position (this season, players with 3+ games), for players with little history.
    const valOf = (row, st) => st === 'DD' ? ([row.pts, row.reb, row.ast, row.stl, row.blk].filter(v => v >= 10).length >= 2 ? 1 : 0) : PROP_STATS[st].parts.reduce((s, k) => s + row[k], 0);
    const pool = {};
    for (const [pid, L] of Object.entries(lines)) {
      if (L.cur.length < 3) continue;
      for (const key of [posOf(pid) || 'ALL', 'ALL']) for (const st of Object.keys(PROP_STATS)) {
        const P = (pool[key] = pool[key] || {})[st] || (pool[key][st] = { n: 0, s: 0, ss: 0 });
        for (const row of L.cur) { const v = valOf(row, st); P.n++; P.s += v; P.ss += v * v; }
      }
    }
    const prior = (pos, st) => {
      const P = (pool[pos] || {})[st] && pool[pos][st].n >= 10 ? pool[pos][st] : (pool.ALL || {})[st];
      if (!P || !P.n) return { mean: st === 'DD' ? 0.15 : st === 'PTS' ? 20 : 4, sd: 5 };
      const mean = P.s / P.n;
      return { mean, sd: Math.sqrt(Math.max(0.25, P.ss / P.n - mean * mean)) };
    };
    return { pdb, lines, posOf, prior, valOf };
  }
  function propsFor(PM, pid) {
    const L = PM.lines[pid];
    if (!L || L.cur.length < 3) return null;   // no props until 3 games this season
    const n = L.cur.length, pos = PM.posOf(pid);
    const out = {};
    for (const [st, def] of Object.entries(PROP_STATS)) {
      const cur = L.cur.map(r => PM.valOf(r, st)), past = L.past.map(r => PM.valOf(r, st));
      const lg = PM.prior(pos || 'ALL', st);
      // The prior: past seasons if there are 5+ games, otherwise the position average.
      const pw = L.past.reduce((s, r) => s + r.w, 0);
      const pm = L.past.length >= 5 ? L.past.reduce((s, r, i) => s + past[i] * r.w, 0) / pw : lg.mean;
      const mean = (cur.reduce((s, v) => s + v, 0) + K * pm) / (n + K);
      if (def.yesNo) {
        const p = Math.min(0.95, Math.max(0.05, mean));
        const yes = priceOf(p), no = priceOf(1 - p);
        if (yes || no) out[st] = { yes, no, rate: r2(mean) };
        continue;
      }
      const cm = cur.reduce((s, v) => s + v, 0) / n;
      const cv = cur.reduce((s, v) => s + (v - cm) ** 2, 0) / Math.max(1, n - 1);
      const sd = Math.max(1, Math.sqrt((n * cv + K * lg.sd * lg.sd) / (n + K))) * (1 + 0.5 / n);
      const main = Math.max(0.5, nearHalf(mean));
      const ladder = [-2, -1, 0, 1, 2].map(k => {
        const line = main + k * def.step;
        if (line <= 0) return null;
        const p = def.poisson ? poissonAtLeast(Math.max(0.05, mean), Math.ceil(line)) : 1 - phi((line - mean) / sd);
        const over = priceOf(p), under = priceOf(1 - p);
        return over || under ? { line, main: k === 0, over, under } : null;
      }).filter(Boolean);
      if (ladder.length) out[st] = { avg: r2(mean), lines: ladder };
    }
    return { games: n, limited: n < 5, stats: out };
  }

  // ── Game state: open / closes at ──
  function closingOf(B, sid, S, g) {
    const raw = S.raw(g.week, g.gid);
    const bookings = Object.values(get([...B, 'bot', 'games']) || {});
    const b = bookings.find(x => x && x.status === 'accepted' && x.sid === sid && +x.week === +g.week && String(x.gid) === String(g.gid));
    const time = b && +b.at ? +b.at : null;
    const closesAt = time ? time - CLOSE_BEFORE : null;
    const hasBox = !!get([...B, 'boxscores', sid, String(g.week), String(g.gid)]);
    let open = true, why = null;
    // (a statistician claiming the game doesn't close it: they just can't bet on it themselves)
    if (S.isDone(g) || raw.status === 'final') { open = false; why = 'Final'; }
    else if (hasBox) { open = false; why = 'Stats are in'; }
    else if (closesAt && Date.now() >= closesAt) { open = false; why = 'Closed'; }
    return { time, closesAt, open, why, claim: raw.claim || null };
  }

  // Division Points season: only Division 1 and 2 games (the divisions the series started with).
  function divFilter(B, sid, S, round) {
    if (!S.season.divSystem || !S.season.divSystem.on || round.playoff) return null;
    const teams = get([...B, 'teams', sid]) || get([...B, 'data', 'teams']) || {};
    const codes = Object.keys(teams).sort((a, b) => ((teams[a].order ?? 999) - (teams[b].order ?? 999)) || a.localeCompare(b));
    const dp = divPoints.compute(S.season, codes, S.flat.filter(g => g.week <= S.reg));
    if (!dp) return null;
    const sr = dp.series.find(x => x.weeks.some(w => round.weeks.includes(w)));
    const before = sr ? sr.before : dp.order;
    const divOf = c => { const k = before.indexOf(c); return k < 0 ? null : divPoints.divNumber(dp.cfg, k + 1); };
    const rank = c => { const k = dp.order.indexOf(c); return k < 0 ? null : k + 1; };
    return { divOf, rank };
  }

  // ── Pick tags for the Discord post: 🟢 Safe, 🟡 Value, 🔴 Risky, each with a short reason ──
  function teamForm(S) {
    const F = {};
    for (const g of S.flat) {
      if (!g.final || g.forfeit || g.scoreA == null) continue;
      for (const [me, us, them] of [[g.teamA, g.scoreA, g.scoreB], [g.teamB, g.scoreB, g.scoreA]]) {
        const f = F[me] || (F[me] = { w: 0, l: 0, pd: 0, n: 0, last: [] });
        f.n++; f.pd += us - them; if (us > them) f.w++; else f.l++;
        f.last.push(us > them ? 'W' : 'L');
      }
    }
    return F;
  }
  const sign = x => (x > 0 ? '+' : '') + x;
  function gameTip(g, F) {
    const fav = g.expMargin >= 0 ? 'home' : 'away', dog = fav === 'home' ? 'away' : 'home';
    const name = side => side === 'home' ? g.home : g.away;
    const f = F[name(fav)] || { w: 0, l: 0, pd: 0, n: 0, last: [] }, fd = F[name(dog)] || { w: 0, l: 0, pd: 0, n: 0, last: [] };
    const rec = x => `${x.w}-${x.l}`, avg = x => x.n ? Math.round(x.pd / x.n * 10) / 10 : 0;
    const last5 = x => x.last.slice(-5).filter(r => r === 'W').length;
    const main = g.spread.find(x => x.main);
    const favMl = g.ml ? g.ml[fav] : null;
    if (favMl && favMl <= 1.45) return { tag: 'Safe', team: name(fav), pick: { kind: 'ml', side: fav }, mult: favMl,
      reason: `${rec(f)}, ${sign(avg(f))} a game` };
    if (main && main[fav] && Math.abs(g.expMargin) >= 2) {
      const ln = fav === 'home' ? main.line : -main.line;
      return { tag: 'Value', team: name(fav), pick: { kind: 'spread', side: fav, line: main.line }, line: ln, mult: main[fav],
        reason: `won ${last5(f)} of the last ${Math.min(5, f.last.length)}, ${sign(avg(f))} a game` };
    }
    if (g.ml && g.ml[dog] >= 1.9) return { tag: 'Risky', team: name(dog), pick: { kind: 'ml', side: dog }, mult: g.ml[dog],
      reason: `${rec(fd)}, about a coin flip` };
    return null;
  }
  // Top props for a group of games: the best Safe (a low line they almost always clear), Value (the main line
  // they've beaten most often) and Risky (a high line they've hit at least once), 5 of each.
  function pickProps(games, PM, per = 5) {
    const cand = [];
    for (const g of games) for (const p of g.props) {
      const rows = (PM.lines[p.pid] || {}).cur || [];
      for (const [st, x] of Object.entries(p.stats)) {
        if (!x.lines) continue;
        const vals = rows.map(r => PM.valOf(r, st));
        for (const L of x.lines) {
          if (!L.over) continue;
          const hits = vals.filter(v => v > L.line).length;
          cand.push({ week: g.week, gid: g.gid, pid: p.pid, name: p.name, code: p.code, stat: st, label: PROP_STATS[st].label, line: L.line, main: L.main,
            side: 'over', mult: L.over, hits, games: vals.length, limited: p.limited });
        }
      }
    }
    // Up to `per` picks for each tag (Safe / Value / Risky), a player at most once per tag.
    const out = [];
    const take = (tag, list, reason) => {
      const used = new Set();
      for (const c of list) {
        if (out.filter(x => x.tag === tag).length >= per) break;
        if (used.has(c.pid)) continue;
        used.add(c.pid);
        out.push(Object.assign({ tag, reason: reason(c), rate: Math.round(rate(c) * 1000) / 1000 }, c));
      }
    };
    const rate = c => c.hits / Math.max(1, c.games);
    take('Safe', cand.filter(c => !c.limited && c.mult >= 1.2 && c.mult <= 1.55 && rate(c) >= 0.8).sort((a, b) => rate(b) - rate(a) || b.mult - a.mult),
      c => `over in ${c.hits} of ${c.games} games`);
    take('Value', cand.filter(c => !c.limited && c.main && rate(c) >= 0.6).sort((a, b) => rate(b) * b.mult - rate(a) * a.mult),
      c => `over in ${c.hits} of ${c.games} games`);
    take('Risky', cand.filter(c => c.mult >= 2.3 && c.hits >= 1).sort((a, b) => b.mult - a.mult),
      c => c.limited ? `only ${c.games} games so far` : `hit it ${c.hits} time${c.hits === 1 ? '' : 's'} this season`);
    return out;
  }

  // ── The board ──
  const cache = {};
  function board(lg, sid, fresh) {
    const ck = lg + '|' + sid;
    if (!fresh && cache[ck] && Date.now() - cache[ck].at < 20000) return cache[ck].v;
    const B = baseOf(lg);
    const S = seasonInfo(B, sid);
    if (!S) return { on: false };
    S.B = B; S.sid = sid;
    const on = lg === 'pba';   // the Sportsbook is always on in PBA (no per-season switch)
    const round = currentRound(S);
    if (!round) { const v = { on, round: null, games: [] }; cache[ck] = { at: Date.now(), v }; return v; }
    const M = teamModel(S), PM = playerModel(B, sid);
    const DV = divFilter(B, sid, S, round);
    const siteTeams = get([...B, 'teams', sid]) || get([...B, 'data', 'teams']) || {};
    const roster = code => Object.entries(PM.pdb).filter(([, p]) => p && p.code === code).map(([pid]) => pid);
    const games = [];
    for (const g of S.flat.filter(x => round.weeks.includes(x.week))) {
      const div = DV ? DV.divOf(g.teamA) : null;
      if (DV && !(div === 1 || div === 2)) continue;
      const st = closingOf(B, sid, S, g);
      const home = g.teamB, away = g.teamA;
      const lines = gameLines(M, home, away);
      const props = [];
      for (const code of [away, home]) for (const pid of roster(code)) {
        const pr = propsFor(PM, pid);
        if (pr && Object.keys(pr.stats).length) props.push(Object.assign({ pid, name: (PM.pdb[pid] || {}).name || pid, code, pos: PM.posOf(pid) }, pr));
      }
      // Game number in a playoff series (its games in id order).
      const same = S.flat.filter(x => x.week === g.week && [x.teamA, x.teamB].sort().join() === [g.teamA, g.teamB].sort().join())
        .sort((a, b) => String(a.gid).localeCompare(String(b.gid), undefined, { numeric: true }));
      games.push({ week: g.week, gid: g.gid, home, away, homeName: (siteTeams[home] || {}).name || home, awayName: (siteTeams[away] || {}).name || away,
        div, rankHome: DV ? DV.rank(home) : null, rankAway: DV ? DV.rank(away) : null, gameNo: round.playoff ? same.indexOf(g) + 1 : null,
        time: st.time, closesAt: st.closesAt, open: st.open, why: st.why, final: S.isDone(g),
        ml: lines.ml, spread: lines.spread, total: lines.total, expMargin: lines.expMargin, expTotal: lines.expTotal, pHome: lines.pHome, props });
    }
    const form = teamForm(S);
    for (const g of games) { g.tip = g.open ? gameTip(g, form) : null; g.topProps = g.open ? pickProps([g], PM) : []; }   // (the bot merges these per post)
    const topProps = {};
    for (const wk of round.weeks) for (const d of DV ? [1, 2] : [null]) {
      const tp = pickProps(games.filter(g => g.open && g.week === wk && g.div === d), PM);
      if (tp.length) topProps[wk + (d ? '-' + d : '')] = tp;
    }
    const v = { on, sid, league: lg, round: { key: round.key, name: round.name, weeks: round.weeks, names: round.names || null, playoff: round.playoff }, seasonName: S.season.label || S.season.name || sid, games, topProps };
    cache[ck] = { at: Date.now(), v };
    return v;
  }

  // ── Wallets ──
  function wallet(B, sid, rid, roundKey) {
    const path = [...B, 'betting', sid, 'wallets', rid];
    let w = get(path);
    if (!w) { w = { coins: START, lastRound: roundKey || null, at: Date.now() }; set(path, w); return w; }
    if (roundKey && w.lastRound !== roundKey) {   // a new series / round: +100
      w = Object.assign({}, w, { coins: (+w.coins || 0) + (w.lastRound ? BONUS : 0), lastRound: roundKey });
      set(path, w);
    }
    return w;
  }
  const slipsOf = (B, sid) => Object.values(get([...B, 'betting', sid, 'slips']) || {}).filter(Boolean).map(s => Object.assign({}, s, { legs: list(s.legs) }));

  // ── Settling: legs on finished games → won / lost / void; slips paid ──
  function legResult(B, sid, S, leg) {
    const g = S.flat.find(x => x.week === +leg.week && String(x.gid) === String(leg.gid));
    if (!g) return 'void';   // the game was removed
    if (!S.isDone(g)) return 'open';
    if (g.tie || g.dff || g.np || g.forfeit) return 'void';
    if (!g.final || g.scoreA == null) return 'void';
    const marginHome = g.scoreB - g.scoreA, total = g.scoreA + g.scoreB;
    if (leg.kind === 'ml') return (leg.side === 'home' ? g.teamB : g.teamA) === g.winner ? 'won' : 'lost';
    if (leg.kind === 'spread') { const homeCovers = marginHome + leg.line > 0; return (leg.side === 'home') === homeCovers ? 'won' : 'lost'; }
    if (leg.kind === 'total') return (leg.side === 'over') === (total > leg.line) ? 'won' : 'lost';
    if (leg.kind === 'prop') {
      const sides = get([...B, 'boxscores', sid, String(g.week), String(g.gid)]) || {};
      const r = (sides.teamA || {})[leg.pid] || (sides.teamB || {})[leg.pid];
      if (!r) return 'void';   // didn't play
      const row = { pts: +r.pts || 0, reb: +r.reb || 0, ast: +r.ast || 0, stl: +r.stl || 0, blk: +r.blk || 0 };
      if (leg.stat === 'DD') { const dd = [row.pts, row.reb, row.ast, row.stl, row.blk].filter(v => v >= 10).length >= 2; return (leg.side === 'yes') === dd ? 'won' : 'lost'; }
      const v = PROP_STATS[leg.stat].parts.reduce((s, k) => s + row[k], 0);
      return (leg.side === 'over') === (v > leg.line) ? 'won' : 'lost';
    }
    return 'void';
  }
  // Every slip is worked out again from the games as they are now, so a fix on the website carries over:
  // a game that's reset (wrong stats) puts its picks back to open and takes back what was paid, and the
  // corrected score pays out again. The difference is added to (or taken from) the wallet.
  function settle(lg) {
    const B = baseOf(lg);
    const all = get([...B, 'betting']) || {};
    let changed = 0;
    for (const sid of Object.keys(all)) {
      const S = seasonInfo(B, sid);
      if (!S) continue;
      for (const slip of slipsOf(B, sid)) {
        const legs = list(slip.legs).map(l => Object.assign({}, l, { status: legResult(B, sid, S, l) }));
        let status = 'open', payout = 0;
        if (legs.some(l => l.status === 'lost')) status = 'lost';
        else if (legs.every(l => l.status !== 'open')) {
          const won = legs.filter(l => l.status === 'won');
          if (!won.length) { status = 'refunded'; payout = slip.stake; }
          // A void pick (forfeit, tie, not played, player didn't play) comes off the slip and the payout is
          // worked out from the picks left, like FanDuel / DraftKings. All picks void = the bet comes back.
          else { status = 'won'; payout = Math.min(MAX_PAYOUT, Math.floor(slip.stake * won.reduce((m, l) => m * l.mult, 1))); }
        }
        const oldPay = slip.status === 'won' || slip.status === 'refunded' ? (+slip.payout || 0) : 0;
        if (status === slip.status && payout === oldPay && JSON.stringify(legs) === JSON.stringify(list(slip.legs))) continue;
        set([...B, 'betting', sid, 'slips', slip.id], Object.assign({}, slip, { legs, status, payout, settledAt: status !== 'open' ? Date.now() : null }));
        if (payout !== oldPay) {
          const wp = [...B, 'betting', sid, 'wallets', slip.rid];
          const w = get(wp) || { coins: 0 };
          set(wp, Object.assign({}, w, { coins: (+w.coins || 0) + payout - oldPay }));
        }
        changed++;
      }
    }
    return changed;
  }

  // The round the slip limits count for (in the playoffs, the earliest round still being played).
  const limitName = bd => (bd.round.names && bd.round.names[bd.round.weeks[0]]) || bd.round.name;

  // ── Placing a slip ──
  const legKey = l => [l.week, l.gid, l.kind, l.side, l.line ?? '', l.pid || '', l.stat || ''].join('|');
  const overlaps = (a, b) => PROP_STATS[a].parts.some(p => PROP_STATS[b].parts.includes(p));
  function place(lg, sid, rid, body) {
    const B = baseOf(lg);
    const acct = get(['accounts', rid]);
    if (!acct) return [401, 'Sign in first.'];
    const bd = board(lg, sid, true);
    if (!bd.on) return [403, 'The Sportsbook is closed right now.'];
    if (!bd.round) return [403, 'There are no games to bet on right now.'];
    const legsIn = list(body.legs).slice(0, MAX_LEGS + 1);
    if (!legsIn.length) return [400, 'Add a pick to your slip.'];
    if (legsIn.length > MAX_LEGS) return [400, `A slip can have up to ${MAX_LEGS} picks.`];
    // Your team (your player profile in this league) and your Discord (for games you claimed).
    const pdb = get([...B, 'data', 'playerdb']) || {};
    const me = Object.entries(pdb).find(([, p]) => p && String(p.robloxId) === String(rid));
    const myTeam = me ? me[1].code || null : null;
    const legs = [];
    let mult = 1, limited = false;
    for (const x of legsIn) {
      const g = bd.games.find(y => +y.week === +x.week && String(y.gid) === String(x.gid));
      if (!g) return [400, 'One of your picks isn\'t on the board anymore.'];
      if (!g.open) return [400, `Betting on ${g.awayName} @ ${g.homeName} is closed.`];
      const raw = get([...B, 'schedule', sid, String(g.week), String(g.gid)]) || {};
      if (raw.claim && acct.discordId && String(raw.claim.id) === String(acct.discordId)) return [400, 'You can\'t bet on a game you\'re doing stats for.'];
      const mine = myTeam && (g.home === myTeam || g.away === myTeam);
      const leg = { week: g.week, gid: g.gid, kind: String(x.kind), side: String(x.side) };
      let m = null, label = '';
      if (leg.kind === 'ml') {
        if (!g.ml) return [400, 'Who wins isn\'t offered for that game.'];
        m = g.ml[leg.side];
        label = `${leg.side === 'home' ? g.homeName : g.awayName} to win`;
      } else if (leg.kind === 'spread') {
        const L = g.spread.find(s => s.line === +x.line);
        leg.line = +x.line;
        m = L && L[leg.side];
        const v = leg.side === 'home' ? leg.line : -leg.line;
        label = `${leg.side === 'home' ? g.homeName : g.awayName} ${v > 0 ? '+' : ''}${v}`;
      } else if (leg.kind === 'total') {
        const L = g.total.find(s => s.line === +x.line);
        leg.line = +x.line;
        m = L && L[leg.side];
        label = `${leg.side === 'over' ? 'Over' : 'Under'} ${leg.line} total`;
      } else if (leg.kind === 'prop') {
        const P = g.props.find(p => p.pid === String(x.pid));
        const stat = String(x.stat);
        if (!P || !P.stats[stat]) return [400, 'That prop isn\'t offered.'];
        leg.pid = P.pid; leg.stat = stat; leg.name = P.name;
        if (stat === 'DD') { m = P.stats.DD[leg.side]; label = `${P.name} double-double ${leg.side === 'yes' ? 'Yes' : 'No'}`; }
        else {
          const L = P.stats[stat].lines.find(s => s.line === +x.line);
          leg.line = +x.line;
          m = L && L[leg.side];
          label = `${P.name} ${leg.side === 'over' ? 'Over' : 'Under'} ${leg.line} ${PROP_STATS[stat].label}`;
        }
        if (P.limited) limited = true;
      } else return [400, 'Unknown pick.'];
      if (!m || !['home', 'away', 'over', 'under', 'yes', 'no'].includes(leg.side)) return [400, 'That line isn\'t offered anymore. Refresh and try again.'];
      if (mine && !(leg.kind === 'ml' && (leg.side === 'home' ? g.home : g.away) === myTeam)) return [400, 'On your own team\'s games you can only bet on your team to win.'];
      leg.mult = m; leg.label = label; leg.game = `${g.awayName} @ ${g.homeName}`; leg.status = 'open';
      legs.push(leg); mult *= m;
    }
    // Picks that can't go together.
    for (let i = 0; i < legs.length; i++) for (let j = i + 1; j < legs.length; j++) {
      const a = legs[i], b = legs[j], same = a.week === b.week && String(a.gid) === String(b.gid);
      if (legKey(a) === legKey(b)) return [400, 'You have the same pick twice.'];
      if (same && a.kind === 'spread' && b.kind === 'spread') return [400, 'Only one spread line per game on a slip.'];
      if (same && ['ml', 'spread'].includes(a.kind) && ['ml', 'spread'].includes(b.kind)) return [400, 'Who wins and the spread for the same game can\'t go on one slip.'];
      if (same && a.kind === 'total' && b.kind === 'total') return [400, 'Only one total line per game on a slip.'];
      if (a.kind === 'prop' && b.kind === 'prop' && a.pid === b.pid && overlaps(a.stat, b.stat)) return [400, `${a.name}'s ${PROP_STATS[a.stat].label} and ${PROP_STATS[b.stat].label} overlap, so they can't be on the same slip.`];
    }
    mult = r2(mult);
    const w = wallet(B, sid, rid, bd.round.key);
    const coins = +w.coins || 0;
    const mineSlips = slipsOf(B, sid).filter(s => s.rid === rid && s.roundKey === bd.round.key);
    if (mineSlips.length >= MAX_SLIPS) return [403, `You've used all ${MAX_SLIPS} slips for ${limitName(bd)}.`];
    const sig = legs.map(legKey).sort().join(';');
    if (mineSlips.some(s => list(s.legs).map(legKey).sort().join(';') === sig)) return [400, 'You already placed this exact slip.'];
    const stake = Math.floor(+body.stake || 0);
    const staked = mineSlips.reduce((s, x) => s + (+x.stake || 0), 0);
    const maxBet = Math.max(0, Math.min(Math.floor((coins + staked) * SLIP_PCT), Math.floor(MAX_PAYOUT / mult), Math.floor(ROUND_PCT * (coins + staked)) - staked, limited ? NEW_PLAYER_MAX : Infinity));
    if (stake < MIN_STAKE) return [400, `The smallest bet is ${MIN_STAKE} coins.`];
    if (stake > maxBet) return [400, `The most you can bet on this slip is ${maxBet} coins.`];
    const id = 's' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const slip = { id, rid, name: acct.displayName || acct.username || 'Player', roundKey: bd.round.key, roundName: limitName(bd), legs, mult, stake, toWin: Math.floor(stake * mult), status: 'open', at: Date.now() };
    set([...B, 'betting', sid, 'slips', id], slip);
    set([...B, 'betting', sid, 'wallets', rid], Object.assign({}, w, { coins: coins - stake }));
    return [200, { ok: true, slip, coins: coins - stake }];
  }

  // What a signed-in player sees: coins, their slips, how much they can still bet.
  function me(lg, sid, rid, bd) {
    const B = baseOf(lg);
    if (!get(['accounts', rid])) return null;
    const w = wallet(B, sid, rid, bd.round && bd.round.key);
    const mine = slipsOf(B, sid).filter(s => s.rid === rid).sort((a, b) => b.at - a.at);
    const inRound = bd.round ? mine.filter(s => s.roundKey === bd.round.key) : [];
    const staked = inRound.reduce((s, x) => s + (+x.stake || 0), 0);
    const pdb = get([...B, 'data', 'playerdb']) || {};
    const p = Object.values(pdb).find(x => x && String(x.robloxId) === String(rid));
    const acct = get(['accounts', rid]) || {};
    return { coins: +w.coins || 0, slips: mine, slipsLeft: Math.max(0, MAX_SLIPS - inRound.length),
      roundLeft: Math.max(0, Math.floor(ROUND_PCT * ((+w.coins || 0) + staked)) - staked), slipCap: Math.floor(((+w.coins || 0) + staked) * SLIP_PCT), team: p ? p.code || null : null, discordId: acct.discordId || null };
  }
  function leaderboard(lg, sid) {
    const B = baseOf(lg);
    const wallets = get([...B, 'betting', sid, 'wallets']) || {};
    const slips = slipsOf(B, sid);
    return Object.entries(wallets).map(([rid, w]) => {
      const a = get(['accounts', rid]) || {}, mine = slips.filter(s => s.rid === rid);
      const open = mine.filter(s => s.status === 'open').reduce((s, x) => s + (+x.stake || 0), 0);
      return { rid, name: a.displayName || a.username || 'Player', avatar: a.avatar || '', coins: +w.coins || 0, inPlay: open,
        won: mine.filter(s => s.status === 'won').length, lost: mine.filter(s => s.status === 'lost').length };
    }).sort((a, b) => (b.coins + b.inPlay) - (a.coins + a.inPlay) || a.name.localeCompare(b.name));
  }

  // ── HTTP ──
  async function handle(req, res, url) {
    if (!url.pathname.startsWith('/bet/')) return false;
    // PBA only: PBCA has no Sportsbook.
    if (url.searchParams.get('league') === 'pbca') { send(res, 200, { on: false, round: null, games: [], list: [] }); return true; }
    const lg = url.searchParams.get('league') === 'pbca' ? 'pbca' : 'pba';
    const sid = String(url.searchParams.get('sid') || '');
    if (url.pathname === '/bet/board' && req.method === 'GET') {
      if (!/^[\w-]{1,64}$/.test(sid)) { send(res, 400, { error: 'Bad season' }); return true; }
      settle(lg);
      const bd = board(lg, sid);
      const sess = sessionOf(req);
      send(res, 200, Object.assign({}, bd, { me: sess && bd.on ? me(lg, sid, String(sess.robloxId), bd) : null,
        rules: { START, BONUS, MAX_LEGS, MAX_SLIPS, SLIP_PCT, ROUND_PCT, MAX_PAYOUT, MIN_X, MAX_X, MIN_STAKE, NEW_PLAYER_MAX } }));
      return true;
    }
    if (url.pathname === '/bet/leaderboard' && req.method === 'GET') {
      if (!/^[\w-]{1,64}$/.test(sid)) { send(res, 400, { error: 'Bad season' }); return true; }
      settle(lg);
      send(res, 200, { list: leaderboard(lg, sid) });
      return true;
    }
    if (url.pathname === '/bet/slip' && req.method === 'POST') {
      const sess = sessionOf(req);
      if (!sess) { send(res, 401, { error: 'Sign in first.' }); return true; }
      let body; try { body = (await readBody(req)) || {}; } catch { send(res, 400, { error: 'Bad request' }); return true; }
      if (body.league === 'pbca') { send(res, 403, { error: 'The Sportsbook is PBA only.' }); return true; }
      const L = body.league === 'pbca' ? 'pbca' : 'pba', S = String(body.sid || '');
      if (!/^[\w-]{1,64}$/.test(S)) { send(res, 400, { error: 'Bad season' }); return true; }
      settle(L);
      const [code, out] = place(L, S, String(sess.robloxId), body);
      delete cache[L + '|' + S];
      send(res, code, typeof out === 'string' ? { error: out } : out);
      return true;
    }
    return false;
  }

  function start() {
    setInterval(() => { for (const lg of ['pba']) { try { settle(lg); } catch (e) { console.error('[sportsbook] settle failed:', e.message); } } }, 60 * 1000);
  }
  return { handle, start, board, settle, place, leaderboard, PROP_STATS };
};
