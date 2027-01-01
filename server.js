// PBA data server — a drop-in replacement for the Firebase Realtime Database REST API,
// built to run on Railway (same approach as laurb5data-production.up.railway.app).
//
// Supports:  GET / PUT / PATCH / POST / DELETE on  /<any/path>.json
//            ?shallow=true, ?print=silent, X-Firebase-ETag + if-match conditional writes
// Storage:   one JSON file on a Railway Volume, written atomically, with a .bak copy.
// Security:  reads are public (like the old Firebase DB). Writes require a Discord token
//            belonging to an admin listed in data/adminAccess (or a SUPER_ADMIN id).
//            Only super admins may change data/adminAccess.

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

// ─────────────────────────── config ───────────────────────────
const PORT = process.env.PORT || 8080;
const DATA_DIR = process.env.DATA_DIR || process.env.RAILWAY_VOLUME_MOUNT_PATH || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const REQUIRE_AUTH = (process.env.REQUIRE_AUTH || 'true').toLowerCase() !== 'false';
const SUPER_ADMIN_IDS = (process.env.SUPER_ADMIN_DISCORD_IDS || '613513131741937684')
  .split(',').map(s => s.trim()).filter(Boolean);
const ADMIN_KEY = process.env.ADMIN_KEY || '';               // for curl backups/restores
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim());
const IMPORT_URL = process.env.FIREBASE_IMPORT_URL || '';    // one-time import when DB is empty
const MAX_BODY = 25 * 1024 * 1024;

// Roblox sign-in (OAuth 2.0). Set these in Railway → Variables.
const ROBLOX_CLIENT_ID = process.env.ROBLOX_CLIENT_ID || '';
const ROBLOX_CLIENT_SECRET = process.env.ROBLOX_CLIENT_SECRET || '';
// Where this server lives publicly (Railway sets RAILWAY_PUBLIC_DOMAIN automatically).
const PUBLIC_URL = (process.env.PUBLIC_URL ||
  (process.env.RAILWAY_PUBLIC_DOMAIN ? 'https://' + process.env.RAILWAY_PUBLIC_DOMAIN : '')).replace(/\/+$/, '');
// Websites allowed to receive a login (comma-separated). Logins are only ever sent back to these.
const SITE_ORIGINS = (process.env.SITE_ORIGINS || 'https://pbarblx.org,https://www.pbarblx.org')
  .split(',').map(s => s.trim().replace(/\/+$/, '')).filter(Boolean);
const SESSION_DAYS = Number(process.env.SESSION_DAYS || 30);

// ─────────────────────────── storage ───────────────────────────
fs.mkdirSync(DATA_DIR, { recursive: true });
// Alt detection (alts.js): hashed networks/devices, VPN check and staff alerts, kept in alts.json.
const alts = require('./alts')(DATA_DIR);
let root = null;
try {
  if (fs.existsSync(DB_FILE)) root = clean(JSON.parse(fs.readFileSync(DB_FILE, 'utf8')));
} catch (e) {
  console.error('db.json unreadable, trying backup:', e.message);
  try { root = clean(JSON.parse(fs.readFileSync(DB_FILE + '.bak', 'utf8'))); } catch { root = null; }
}

let saveTimer = null;
function scheduleSave() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveNow, 200);
}
function saveNow() {
  clearTimeout(saveTimer); saveTimer = null;
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(root ?? null));
  if (fs.existsSync(DB_FILE)) fs.copyFileSync(DB_FILE, DB_FILE + '.bak');
  fs.renameSync(tmp, DB_FILE);
}
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => { try { if (saveTimer) saveNow(); } finally { process.exit(0); } });
}

// ─────────────────────── Firebase-style tree ops ───────────────────────
// Internally everything is stored as plain objects (arrays become {"0":..,"1":..}),
// nulls and empty objects are pruned — exactly like Firebase.
function clean(v) {
  if (v === null || v === undefined) return null;
  if (Array.isArray(v)) v = Object.fromEntries(v.map((x, i) => [String(i), x]));
  if (typeof v !== 'object') return v;
  const out = {};
  for (const [k, x] of Object.entries(v)) {
    const c = clean(x);
    if (c !== null) out[k] = c;
  }
  return Object.keys(out).length ? out : null;
}
function getAt(node, segs) {
  for (const s of segs) {
    if (node === null || typeof node !== 'object' || !(s in node)) return null;
    node = node[s];
  }
  return node;
}
function setAt(node, segs, value) {
  if (!segs.length) return clean(value);
  const [k, ...rest] = segs;
  const obj = node && typeof node === 'object' ? { ...node } : {};
  const child = setAt(obj[k], rest, value);
  if (child === null) delete obj[k]; else obj[k] = child;
  return Object.keys(obj).length ? obj : null;
}
// On the way out, convert integer-keyed objects back to arrays the way Firebase does.
function shape(v) {
  if (v === null || typeof v !== 'object') return v;
  const keys = Object.keys(v);
  const out = {};
  for (const k of keys) out[k] = shape(v[k]);
  if (keys.length && keys.every(k => /^(0|[1-9]\d{0,8})$/.test(k))) {
    const max = Math.max(...keys.map(Number));
    if (max < keys.length * 2) {
      const arr = new Array(max + 1).fill(null);
      for (const k of keys) arr[Number(k)] = out[k];
      return arr;
    }
  }
  return out;
}
function etagOf(v) {
  if (v === null) return 'null_etag';
  return crypto.createHash('sha1').update(JSON.stringify(v)).digest('base64');
}
// Firebase-style push id (chronologically sortable)
const PUSH_CHARS = '-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz';
let lastPush = 0, lastRand = [];
function pushId() {
  let now = Date.now();
  const dup = now === lastPush; lastPush = now;
  let ts = '';
  for (let i = 0; i < 8; i++) { ts = PUSH_CHARS[now % 64] + ts; now = Math.floor(now / 64); }
  if (!dup) lastRand = Array.from({ length: 12 }, () => Math.floor(Math.random() * 64));
  else { let i = 11; while (i >= 0 && lastRand[i] === 63) lastRand[i--] = 0; if (i >= 0) lastRand[i]++; }
  return ts + lastRand.map(n => PUSH_CHARS[n]).join('');
}

// ─────────────────────────── auth ───────────────────────────
const tokenCache = new Map(); // sha(token) -> { id, exp }
async function discordIdFromToken(token) {
  const key = crypto.createHash('sha256').update(token).digest('hex');
  const hit = tokenCache.get(key);
  if (hit && hit.exp > Date.now()) return hit.id;
  const r = await fetch('https://discord.com/api/users/@me', { headers: { Authorization: 'Bearer ' + token }, signal: AbortSignal.timeout(8000) });
  if (!r.ok) { tokenCache.delete(key); return null; }
  const u = await r.json();
  tokenCache.set(key, { id: u.id, exp: Date.now() + 10 * 60 * 1000 });
  if (tokenCache.size > 500) tokenCache.delete(tokenCache.keys().next().value);
  return u.id || null;
}
// ─────────── Admin permissions (LAU-style: per-section grants) ───────────
// data/adminAccess/<discordId> = { name, sections: ['teams','stats',...] }
// Super admins (SUPER_ADMIN_DISCORD_IDS, or a legacy role:'super') can do everything,
// including managing access. Older role:'regular' records keep what they had before.
const ALL_SECTIONS = ['teams', 'stats', 'schedule', 'seasons', 'bracket', 'accolades', 'applications', 'home'];
// Two leagues share this server. PBA lives at the top of the database (as before); PBCA lives under
// leagues/pbca/ with the same layout (data/teams, seasons, schedule, boxscores, …, its own admin list).
// Roblox/Discord accounts are shared; each league has its own player profiles (team, stats).
const LEAGUE_BASES = [[], ['leagues', 'pbca']];
const LEAGUE_IDS = ['pbca'];
function splitLeague(segs) {
  if (segs[0] === 'leagues' && LEAGUE_IDS.includes(segs[1])) return { base: segs.slice(0, 2), rest: segs.slice(2) };
  return { base: [], rest: segs };
}
function permsOf(discordId, base = []) {
  if (!discordId) return null;
  if (SUPER_ADMIN_IDS.includes(discordId)) return { super: true, sections: ALL_SECTIONS };
  const rec = getAt(root, [...base, 'data', 'adminAccess', discordId]);
  if (!rec) return null;
  if (rec.role === 'super') return { super: true, sections: ALL_SECTIONS };
  let sections = rec.sections;
  if (sections && !Array.isArray(sections)) sections = Object.values(sections);
  if (!sections && rec.role === 'regular') sections = ['stats', 'seasons'];
  sections = (sections || []).filter(x => ALL_SECTIONS.includes(x));
  return sections.length ? { super: false, sections } : null;
}
// Which section(s) allow writing to a path. null = super admin only.
function sectionsForPath(segs) {
  const [a, b] = segs;
  if (a === 'data' && (b === 'teams' || b === 'structure')) return ['teams'];   // teams + conferences/divisions
  if (a === 'teams') return ['teams'];                   // each season's own team list: teams/<seasonId>/<code>
  if (a === 'schedule') return ['schedule', 'stats'];   // matchups (Schedule) and scores (Stats & Score)
  // Which season is active (the one the Discord bots update) is the super admin's call only.
  if (a === 'seasons' && segs.length >= 3 && segs[2] === 'active') return null;
  if (a === 'seasons' && segs.length >= 3 && ['playoffs', 'poPosted'].includes(segs[2])) return ['seasons', 'schedule', 'stats', 'bracket'];
  // A season's week count and series layout can be edited from Schedule / Series too.
  if (a === 'seasons' && segs.length >= 3 && ['regWeeks', 'seriesConfig'].includes(segs[2])) return ['seasons', 'schedule'];
  if (a === 'seasons') return ['seasons'];
  if (a === 'bracket') return ['bracket'];
  if (a === 'accolades' || a === 'awards') return ['accolades'];   // Awards + Player of the Series
  if (a === 'boxscores') return ['stats'];                           // player box scores (Stats & Score)
  if (a === 'statLogQueue') return ['stats'];                        // Import Stats logs for the bot's Game Logs channel
  if (a === 'applications') return ['applications'];                // staff application forms (the Discord bot's panel)
  if (a === 'home') return ['home'];                                // the home page's Latest row (videos and pictures)
  return null; // data/adminAccess, data/playerdb, accounts, the root, anything else
}
function allowed(perms, segs) {
  if (perms.super) return true;
  if (!segs.length) return false;
  const need = sectionsForPath(segs);
  return !!need && need.some(x => perms.sections.includes(x));
}
// ─────────── Active seasons ───────────
// seasons/<id>/active marks the season the Discord bots update (one per league). Seasons that
// aren't active are locked: only the super admin can change them or anything that belongs to
// them (scores, stats, bracket, awards, teams, rosters). Checked by comparing the data before
// and after a write, so it covers every way of writing (PUT, PATCH, whole-collection saves…).
const SEASON_OWNED = ['schedule', 'boxscores', 'bracket', 'awards', 'accolades', 'teams', 'rosters'];
const sameJSON = (a, b) => JSON.stringify(a == null ? null : a) === JSON.stringify(b == null ? null : b);
function seasonLockError(before, after, base) {
  const oS = getAt(before, [...base, 'seasons']) || {}, nS = getAt(after, [...base, 'seasons']) || {};
  for (const sid of new Set([...Object.keys(oS), ...Object.keys(nS)])) {
    const o = oS[sid], n = nS[sid];
    if (!!(o && o.active) !== !!(n && n.active)) return 'Only the super admin can change which season is active';
    if (o && !o.active) {
      const label = o.label || o.name || sid;
      if (!sameJSON(o, n)) return `${label} isn't the active season, so it's locked`;
      for (const c of SEASON_OWNED) {
        if (!sameJSON(getAt(before, [...base, c, sid]), getAt(after, [...base, c, sid]))) return `${label} isn't the active season, so it's locked`;
      }
    }
  }
  return null;
}

// Only the owner can make someone a super admin, change a super admin, or remove one.
// (Other super admins can still add, change and remove regular admins.)
const OWNER_ID = (process.env.OWNER_DISCORD_ID || '613513131741937684').trim();
function superAdminError(before, after, base, writerId) {
  if (writerId === OWNER_ID) return null;
  const o = getAt(before, [...base, 'data', 'adminAccess']) || {}, n = getAt(after, [...base, 'data', 'adminAccess']) || {};
  for (const id of new Set([...Object.keys(o), ...Object.keys(n)])) {
    const wasSuper = o[id] && o[id].role === 'super', isSuper = n[id] && n[id].role === 'super';
    if ((wasSuper || isSuper) && !sameJSON(o[id], n[id])) return 'Only the owner can add, change or remove a super admin';
  }
  return null;
}

// Locked games (schedule/<season>/<week>/<game>.locked, set by the super admin) can't be changed
// by anyone else: not the score, the stats, or the lock itself.
function gameLockError(before, after, base) {
  const oS = getAt(before, [...base, 'schedule']) || {}, nS = getAt(after, [...base, 'schedule']) || {};
  const keys = (a, b) => [...new Set([...Object.keys(a || {}), ...Object.keys(b || {})])];
  for (const sid of keys(oS, nS)) for (const wk of keys(oS[sid], nS[sid])) {
    const ow = (oS[sid] || {})[wk] || {}, nw = (nS[sid] || {})[wk] || {};
    for (const gid of keys(ow, nw)) {
      const o = ow[gid], n = nw[gid];
      // Ties (Stats & Scores → Mark as Tie) are super admin only, both marking one and undoing it.
      if (!!(o && o.tie) !== !!(n && n.tie)) return 'Only the super admin can mark a game as a tie or undo one.';
      if (!(o && o.locked) && !(n && n.locked)) continue;
      const box = r => getAt(r, [...base, 'boxscores', sid, wk, gid]);
      if (!sameJSON(o, n) || !sameJSON(box(before), box(after))) return 'That game is locked. Only the super admin can change it.';
    }
  }
  return null;
}

async function authorizeWrite(req, url, affectedPaths) {
  const keyGiven = req.headers['x-admin-key'] || url.searchParams.get('auth');
  if (ADMIN_KEY && keyGiven === ADMIN_KEY) return null; // full access
  if (!REQUIRE_AUTH) return null;
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
  if (!m) return [401, 'Sign in required'];
  let id;
  if (m[1].startsWith('pba:')) {
    // Signed in on the website (Roblox) with a linked Discord: use that Discord ID, no second login.
    const sess = sessions[crypto.createHash('sha256').update(m[1].slice(4)).digest('hex')];
    const acct = sess && !sess.relink && sess.exp >= Date.now() && getAt(root, ['accounts', String(sess.robloxId)]);
    id = acct && acct.discordId ? String(acct.discordId) : null;
  } else {
    try { id = await discordIdFromToken(m[1]); } catch { return [503, 'Could not reach Discord to verify login']; }
  }
  if (!id) return [401, 'Login expired'];
  // Each league has its own admins: check the path against that league's admin list.
  req.writer = { id, limitedBases: [] };   // leagues where this person is NOT a super admin
  for (const segs of affectedPaths) {
    const { base, rest } = splitLeague(segs);
    const perms = permsOf(id, base);
    if (!perms) return [403, 'Not an admin' + (base.length ? ' for ' + base[1].toUpperCase() : '')];
    if (!allowed(perms, rest)) return [403, "You don't have permission to change that"];
    if (!perms.super && !req.writer.limitedBases.some(b => b.join('/') === base.join('/'))) req.writer.limitedBases.push(base);
  }
  return null;
}

// ─────────────────────── Roblox sign-in ───────────────────────
// Sessions are kept in their own file (NOT in db.json, which anyone can read).
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
let sessions = {};
try { if (fs.existsSync(SESSIONS_FILE)) sessions = JSON.parse(fs.readFileSync(SESSIONS_FILE, 'utf8')) || {}; } catch { sessions = {}; }
let sessTimer = null;
function saveSessions() {
  clearTimeout(sessTimer);
  sessTimer = setTimeout(() => {
    const now = Date.now();
    for (const [k, v] of Object.entries(sessions)) if (!v || v.exp < now) delete sessions[k];
    const tmp = SESSIONS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(sessions));
    fs.renameSync(tmp, SESSIONS_FILE);
  }, 200);
}
const pendingLogins = new Map(); // state -> { verifier, returnTo, exp }
function b64url(buf) { return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function safeReturn(raw) {
  try {
    const u = new URL(raw);
    const origin = u.origin;
    const local = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
    if (SITE_ORIGINS.includes(origin) || local) { u.hash = ''; return u.toString(); }
  } catch {}
  return SITE_ORIGINS[0] ? SITE_ORIGINS[0] + '/' : null;
}
function redirect(res, to) { res.writeHead(302, { Location: to, 'Cache-Control': 'no-store' }); res.end(); }
function callbackUrl(req) {
  return (PUBLIC_URL || ('https://' + req.headers.host)) + '/auth/roblox/callback';
}
function publicUser(rec) {
  return { robloxId: rec.robloxId, username: rec.username, displayName: rec.displayName, avatar: rec.avatar || '', createdAt: rec.createdAt || null,
    lastSyncAt: rec.lastSyncAt || null, nextSyncAt: rec.lastSyncAt ? rec.lastSyncAt + SYNC_COOLDOWN_MS : null,
    discordId: rec.discordId || null, discordUsername: rec.discordUsername || '', discordGlobalName: rec.discordGlobalName || '', discordAvatar: rec.discordAvatar || '',
    position: rec.position || null, positionAt: rec.positionAt || null };
}
// The signed-in player's session from "Authorization: Bearer <session token>".
function fmtWait(ms) {
  const mins = Math.max(1, Math.ceil(ms / 60000)), h = Math.floor(mins / 60), m = mins % 60;
  return h ? h + 'h' + (m ? ' ' + m + 'm' : '') : m + 'm';
}
function sessionOf(req) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
  const key = m ? crypto.createHash('sha256').update(m[1]).digest('hex') : '';
  const sess = key && sessions[key];
  return sess && !sess.relink && sess.exp >= Date.now() ? sess : null;
}
// Roblox profile sync (username / display name / avatar): once per 24 hours per account.
// The cooldown is stored on the account on the server, so another browser or tab can't skip it.
const SYNC_COOLDOWN_MS = 24 * 60 * 60 * 1000;
// A Roblox user's profile bio, for the About/Bio code check. Roblox stopped sending "description" from
// users.roblox.com/v1/users/<id> (late 2026), so every source is tried and their text is joined:
//   1. that old endpoint (in case it comes back),
//   2. Open Cloud users/<id> "about" (needs ROBLOX_API_KEY in the server .env, any Open Cloud key works),
//   3. the profile service the roblox.com profile page itself uses.
// Throws only when none of them could be reached.
async function robloxBio(robloxId) {
  const id = encodeURIComponent(String(robloxId));
  const texts = [];
  let reached = 0;
  const grab = (v, depth = 0) => {   // every "description" / "about" / "bio" string anywhere in a reply
    if (!v || typeof v !== 'object' || depth > 8) return;
    for (const [k, x] of Object.entries(v)) {
      if (typeof x === 'string' && /^(description|about|bio)$/i.test(k) && x.trim()) texts.push(x);
      else if (x && typeof x === 'object') grab(x, depth + 1);
    }
  };
  const tries = [
    () => fetch('https://users.roblox.com/v1/users/' + id, { signal: AbortSignal.timeout(8000) }),
    process.env.ROBLOX_API_KEY ? () => fetch('https://apis.roblox.com/cloud/v2/users/' + id, { headers: { 'x-api-key': process.env.ROBLOX_API_KEY }, signal: AbortSignal.timeout(8000) }) : null,
    () => fetch('https://apis.roblox.com/profile-platform-api/v1/profiles/get', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profileId: String(robloxId), profileType: 'User', components: [{ component: 'About' }] }), signal: AbortSignal.timeout(8000) }),
  ].filter(Boolean);
  const results = await Promise.allSettled(tries.map(async (t, i) => {
    const r = await t();
    if (!r.ok) { console.log(`[code-check] bio source ${i + 1} answered ${r.status}`); return; }
    reached++;
    grab(await r.json().catch(() => null));
  }));
  if (!reached && results.length) throw new Error('Roblox unreachable');
  return [...new Set(texts)].join('\n');
}

async function fetchRobloxProfile(robloxId) {
  const id = encodeURIComponent(robloxId);
  const u = await fetch('https://users.roblox.com/v1/users/' + id, { signal: AbortSignal.timeout(8000) });
  if (!u.ok) throw new Error('Roblox user lookup failed (' + u.status + ')');
  const info = await u.json();
  let avatar = '';
  try {
    const t = await fetch('https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=' + id + '&size=150x150&format=Png&isCircular=false', { signal: AbortSignal.timeout(8000) });
    const tj = t.ok ? await t.json() : null;
    const d = tj && tj.data && tj.data[0];
    if (d && d.state === 'Completed' && d.imageUrl) avatar = d.imageUrl;
  } catch {}
  return { username: info.name || '', displayName: info.displayName || info.name || '', avatar };
}
// Apply a fresh Roblox username / display name / avatar to the account and its player profile.
function applyRobloxProfile(rid, prof) {
  const acct = getAt(root, ['accounts', rid]) || {};
  const next = Object.assign({}, acct, { lastSyncAt: Date.now() });
  if (prof.username) next.username = prof.username;
  if (prof.displayName) next.displayName = prof.displayName;
  if (prof.avatar) next.avatar = prof.avatar;
  root = setAt(root, ['accounts', rid], next);
  ensurePlayerRecord(next);   // keeps the profile's name and @username in step
  scheduleSave();
  return next;
}
// Automatic Roblox sync: every 3 hours (and a minute after the server starts), every linked
// account's username, display name and avatar are checked with Roblox, 100 accounts per request
// (users.roblox.com/v1/users and the avatar-headshot batch, both public, no key). A changed name
// updates the account and its player profiles in both leagues, so nobody has to press Sync.
// This doesn't touch the Sync button's cooldown.
const AUTO_SYNC_MS = 3 * 60 * 60 * 1000;
let autoSyncing = false;
async function autoSyncRoblox() {
  if (autoSyncing || !root) return;
  autoSyncing = true;
  let renamed = 0, avatars = 0;
  try {
    const accts = getAt(root, ['accounts']) || {};
    const ids = Object.keys(accts).filter(k => /^\d+$/.test(k) && accts[k] && accts[k].robloxId);
    for (let i = 0; i < ids.length; i += 100) {
      const batch = ids.slice(i, i + 100);
      let users = [];
      try {
        const r = await fetch('https://users.roblox.com/v1/users', { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ userIds: batch.map(Number), excludeBannedUsers: false }), signal: AbortSignal.timeout(15000) });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        users = ((await r.json()) || {}).data || [];
      } catch (e) { console.error('[roblox auto-sync] name lookup failed:', e.message); continue; }
      const thumbs = {};
      try {
        const t = await fetch('https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=' + batch.join(',') + '&size=150x150&format=Png&isCircular=false', { signal: AbortSignal.timeout(15000) });
        const tj = t.ok ? await t.json() : null;
        for (const d of (tj && tj.data) || []) if (d && d.state === 'Completed' && d.imageUrl) thumbs[String(d.targetId)] = d.imageUrl;
      } catch {}
      for (const u of users) {
        const rid = String(u.id);
        const acct = getAt(root, ['accounts', rid]);
        if (!acct) continue;
        const next = Object.assign({}, acct);
        let nameChanged = false;
        if (u.name && u.name !== acct.username) { next.username = u.name; nameChanged = true; }
        if (u.displayName && u.displayName !== acct.displayName) { next.displayName = u.displayName; nameChanged = true; }
        const avChanged = !!thumbs[rid] && thumbs[rid] !== acct.avatar;
        if (avChanged) next.avatar = thumbs[rid];
        if (!nameChanged && !avChanged) continue;
        root = setAt(root, ['accounts', rid], next);
        if (nameChanged) { ensurePlayerRecord(next); renamed++; } else avatars++;
      }
      if (i + 100 < ids.length) await new Promise(r => setTimeout(r, 1500));   // be gentle with Roblox
    }
    if (renamed || avatars) { scheduleSave(); console.log(`[roblox auto-sync] ${renamed} name change(s), ${avatars} new avatar(s)`); }
  } catch (e) { console.error('[roblox auto-sync] failed:', e.message); }
  finally { autoSyncing = false; }
}

const DISCORD_FIELDS = ['discordId', 'discordUsername', 'discordGlobalName', 'discordAvatar', 'discordLinkedAt'];
// Copy (or clear, with null) a player's Discord link onto their account and player profile.
function setDiscord(robloxId, d) {
  const rid = String(robloxId);
  DISCORD_FIELDS.forEach(f => { root = setAt(root, ['accounts', rid, f], d ? (d[f] ?? null) : null); });
  for (const B of LEAGUE_BASES) {
    const db = getAt(root, [...B, 'data', 'playerdb']) || {};
    const pkey = Object.keys(db).find(k => String((db[k] || {}).robloxId || '') === rid);
    if (pkey) ['discordId', 'discordUsername'].forEach(f => { root = setAt(root, [...B, 'data', 'playerdb', pkey, f], d ? (d[f] ?? null) : null); });
  }
  scheduleSave();
}

// Finish a Roblox sign-in / sign-up once we know the Roblox account (from Roblox's sign-in page,
// or from the backup "code in your About" check). info: { preferred_username, name, picture }.
// Returns { error } or { token, relinked, su }.
async function finishRobloxLogin(req, pending, robloxId, info, opts = {}) {
  const E = error => ({ error });
  // Save / update the player's public account record.
  const prev = getAt(root, ['accounts', robloxId]) || {};
  // Sign-up step 5 (Discord already linked in step 3, alt check passed in step 4).
  const su = pending.signup ? signupOf(pending.signup) : null;
  if (pending.signup && (!su || !su.checked)) return E('Your sign-up expired. Start again from Link Discord.');
  if (!su && !prev.robloxId) return E('New here? Start by linking your Discord account.');
  if (su && prev.discordId && String(prev.discordId) !== su.discord.discordId)
    return E('That Roblox account is already linked to a different Discord account. Sign in with that Discord instead.');
  if (su) {
    const accts = getAt(root, ['accounts']) || {};
    if (Object.keys(accts).some(k => k !== robloxId && String((accts[k] || {}).discordId || '') === su.discord.discordId))
      return E('That Discord account is already linked to another player.');
  }
  const ip = alts.clientIp(req);
  // New accounts only; skipped for people staff let through with /vpn_allow.
  if (!prev.robloxId && !(su && alts.vpnAllowed(su.discord.discordId)) && (await alts.vpnCheck(ip)).vpn) return E(VPN_MSG);
  // Signing in always takes the Roblox name/avatar Roblox just sent (it costs nothing extra), so a
  // name change shows as soon as they sign in. The Sync button's 24-hour cooldown only restarts when
  // a sync was due anyway, so signing out and back in doesn't reset it.
  // (opts.fresh: the code-in-About check just read their profile from Roblox.)
  const fresh = opts.fresh || !prev.robloxId || !prev.lastSyncAt || Date.now() - prev.lastSyncAt >= SYNC_COOLDOWN_MS;
  const rec = {
    robloxId,
    username: (info.preferred_username || info.nickname) || prev.username || '',
    displayName: (info.name || info.nickname) || prev.displayName || '',
    avatar: info.picture || prev.avatar || '',
    lastSyncAt: fresh ? Date.now() : prev.lastSyncAt,
    createdAt: prev.createdAt || Date.now(),
    lastLogin: Date.now(),
    acceptedTermsVersion: pending.legalVersion,
    acceptedTermsAt: Date.now(),
  };
  DISCORD_FIELDS.forEach(f => { if (prev[f] != null) rec[f] = prev[f]; });
  if (prev.position) rec.position = prev.position;   // the position they picked on their profile
  if (prev.positionAt) rec.positionAt = prev.positionAt;   // when they last picked it (a new season asks again)
  if (su && !prev.discordId) Object.assign(rec, su.discord);   // the Discord from step 3
  // Linking a new Roblox account after unlinking: move the existing player profile over
  // instead of creating a second one (avoids a stale duplicate under the old name).
  let relinked = false;
  if (pending.relink) {
    const r = relinkPlayer(pending.relink, rec);
    if (r.error) return E(r.error);
    relinked = r.ok;
  }
  root = setAt(root, ['accounts', robloxId], rec);
  ensurePlayerRecord(rec);
  if (su) {
    setDiscord(robloxId, su.discord);   // also puts it on the player profiles
    signups.delete(crypto.createHash('sha256').update(pending.signup).digest('hex'));
  }
  try { mergeStaleProfiles(); } catch (e) { console.error('Profile merge failed:', e.message); }
  scheduleSave();
  alts.record(altKey(rec), ip, pending.device || (su && su.device), su && !prev.robloxId ? 'signup' : 'signin');

  const token = newSession(robloxId);
  return { token, relinked, su };
}

// ── Sign-up (Discord first) ──
// Step 3 links Discord (/auth/signup/discord), step 4 is the alt/VPN check (/auth/signup/check),
// step 5 links Roblox (/auth/roblox/start?signup=…). A Discord that already has an account signs
// straight in. Pending sign-ups live in memory for 30 minutes.
const signups = new Map();   // sha(token) -> { discord, checked, device, exp }
const codeLogins = new Map();   // sha(token) -> { robloxId, code, signup, relink, legalVersion, device, tries, exp } (backup Roblox link)
const altKey = acct => acct && acct.discordId ? 'd:' + acct.discordId : acct && acct.robloxId ? 'r:' + acct.robloxId : null;
function discordFields(d) {
  const avatar = d.avatar
    ? `https://cdn.discordapp.com/avatars/${d.id}/${d.avatar}.${String(d.avatar).startsWith('a_') ? 'gif' : 'png'}?size=256`
    : `https://cdn.discordapp.com/embed/avatars/${Number(BigInt(d.id) >> 22n) % 6}.png`;
  return { discordId: String(d.id), discordUsername: d.username || '', discordGlobalName: d.global_name || '', discordAvatar: avatar, discordLinkedAt: Date.now() };
}
async function discordUser(dtoken) {
  const r = await fetch('https://discord.com/api/users/@me', { headers: { Authorization: 'Bearer ' + dtoken }, signal: AbortSignal.timeout(8000) });
  if (!r.ok) return null;
  const d = await r.json();
  return d && /^\d+$/.test(String(d.id || '')) ? d : null;
}
function newSession(robloxId) {
  const token = b64url(crypto.randomBytes(32));
  sessions[crypto.createHash('sha256').update(token).digest('hex')] = { robloxId, exp: Date.now() + SESSION_DAYS * 86400000 };
  saveSessions();
  return token;
}
const signupOf = t => { const s = t && signups.get(crypto.createHash('sha256').update(String(t)).digest('hex')); return s && s.exp >= Date.now() ? s : null; };
const VPN_MSG = 'It looks like you\'re using a VPN or proxy. Turn it off, then try again.';

async function handleAuth(req, res, url) {
  // Team card on the website: promote / demote (Owner), release (Owner or coach).
  // Saved for that league's Discord bot at <league>/bot/teamreq/<id>; the bot checks in Discord
  // that they really own the team, does it, and writes the result back on the request.
  if (url.pathname === '/auth/team/request' && req.method === 'POST') {
    const sess = sessionOf(req);
    if (!sess) return send(res, 401, { error: 'Sign in first.' });
    const acct = getAt(root, ['accounts', String(sess.robloxId)]);
    if (!acct || !acct.discordId) return send(res, 403, { error: 'Link your Discord account first.' });
    let body; try { body = (await readBody(req)) || {}; } catch { return send(res, 400, { error: 'Bad request' }); }
    const lg = body.league === 'pbca' ? 'pbca' : 'pba';
    const B = lg === 'pbca' ? ['leagues', 'pbca'] : [];
    const type = String(body.type || '');
    if (!['promote', 'demote', 'release'].includes(type)) return send(res, 400, { error: 'Unknown request' });
    const id_ = v => (typeof v === 'string' || typeof v === 'number') && /^[\w-]{1,64}$/.test(String(v)) ? String(v) : null;
    const reqRec = { status: 'pending', at: Date.now(), type, by: String(acct.discordId), byRoblox: String(sess.robloxId), teamCode: id_(body.teamCode) };
    reqRec.target = id_(body.target);
    if (!reqRec.target) return send(res, 400, { error: 'Pick a player.' });
    if (type === 'promote') reqRec.position = ['coach_1', 'coach_2'].includes(body.position) ? body.position : 'coach_1';
    // At most 5 waiting requests per person (stops spam).
    const waiting = Object.values(getAt(root, [...B, 'bot', 'teamreq']) || {}).filter(x => x && x.by === reqRec.by && x.status === 'pending').length;
    if (waiting >= 5) return send(res, 429, { error: 'Slow down: wait for your last changes to finish.' });
    const id = pushId();
    reqRec.id = id;
    root = setAt(root, [...B, 'bot', 'teamreq', id], reqRec);
    scheduleSave();
    return send(res, 200, { id });
  }
  // Bracket Challenge: a signed-in player submits a playoff bracket. Up to 3 per player, and a
  // submitted bracket can't be changed. Open only while the season's playoffs are on and before any playoff game is final.
  // Saved at <league>/picks/<season>/<robloxId> = { robloxId, discordId, name, avatar, brackets: [{ picks: { "round-match": team }, at }] }.
  // A player picks their position on their profile (Customize tab): G, F or C (null clears it).
  // Saved on their account (accounts/<robloxId>/position), so it's the same in PBA and PBCA.
  if (url.pathname === '/auth/position' && req.method === 'POST') {
    const sess = sessionOf(req);
    if (!sess) return send(res, 401, { error: 'Sign in first.' });
    const rid = String(sess.robloxId);
    const acct = getAt(root, ['accounts', rid]);
    if (!acct) return send(res, 401, { error: 'Sign in first.' });
    let body; try { body = (await readBody(req)) || {}; } catch { return send(res, 400, { error: 'Bad request' }); }
    const pos = body.position == null || body.position === '' ? null : String(body.position).toUpperCase();
    if (pos !== null && !['G', 'F', 'C'].includes(pos)) return send(res, 400, { error: 'Pick G, F or C.' });
    root = setAt(root, ['accounts', rid, 'position'], pos);
    // When it was picked: a season made active after this asks them to pick again (the bot DMs them).
    root = setAt(root, ['accounts', rid, 'positionAt'], pos ? Date.now() : null);
    scheduleSave();
    return send(res, 200, publicUser(getAt(root, ['accounts', rid])));
  }

  if (url.pathname === '/auth/picks' && req.method === 'POST') {
    const sess = sessionOf(req);
    if (!sess) return send(res, 401, { error: 'Sign in first.' });
    const acct = getAt(root, ['accounts', String(sess.robloxId)]);
    if (!acct) return send(res, 401, { error: 'Sign in first.' });
    let body; try { body = (await readBody(req)) || {}; } catch { return send(res, 400, { error: 'Bad request' }); }
    const B = body.league === 'pbca' ? ['leagues', 'pbca'] : [];
    const sid = String(body.sid || '');
    if (!/^[\w-]{1,64}$/.test(sid)) return send(res, 400, { error: 'Bad season' });
    const season = getAt(root, [...B, 'seasons', sid]);
    if (!season || !season.playoffs) return send(res, 403, { error: 'Brackets open when the playoffs start.' });
    const cfgWeeks = (Array.isArray(season.seriesConfig) ? season.seriesConfig : Object.values(season.seriesConfig || {}))
      .flatMap(x => (Array.isArray(x && x.weeks) ? x.weeks : Object.values((x && x.weeks) || {})).map(Number));
    const regWeeks = +season.regWeeks || (cfgWeeks.length ? Math.max(...cfgWeeks) : Infinity);
    const sched = getAt(root, [...B, 'schedule', sid]) || {};
    const started = season.picksLocked || Object.keys(sched).some(w => +w > regWeeks && Object.values(sched[w] || {}).some(g => g && g.status === 'final'));
    if (started) return send(res, 403, { error: 'Picks are locked. The playoffs already started.' });
    const picks = {};
    for (const [k, v] of Object.entries(body.picks || {}).slice(0, 128)) {
      if (/^\d{1,2}-\d{1,3}$/.test(k) && typeof v === 'string' && /^[\w-]{1,32}$/.test(v)) picks[k] = v;
    }
    if (!Object.keys(picks).length) return send(res, 400, { error: 'Make your picks first.' });
    const path = [...B, 'picks', sid, String(sess.robloxId)];
    const old = getAt(root, path) || {};
    // Older saves kept one bracket in "picks"; that counts as bracket 1.
    const brackets = (Array.isArray(old.brackets) ? old.brackets : Object.values(old.brackets || {})).filter(b => b && b.picks);
    if (!brackets.length && old.picks && Object.keys(old.picks).length) brackets.push({ picks: old.picks, at: old.at || Date.now() });
    if (brackets.length >= 3) return send(res, 403, { error: 'You already made 3 brackets, that\'s the max.' });
    const same = b => { const a = b.picks || {}, ka = Object.keys(a); return ka.length === Object.keys(picks).length && ka.every(k => a[k] === picks[k]); };
    if (brackets.some(same)) return send(res, 400, { error: 'You already submitted this exact bracket.' });
    brackets.push({ picks, at: Date.now() });
    const rec = { robloxId: String(sess.robloxId), discordId: acct.discordId ? String(acct.discordId) : null,
      name: acct.displayName || acct.username || 'Player', username: acct.username || null, avatar: acct.avatar || '', brackets };
    root = setAt(root, path, rec);
    scheduleSave();
    return send(res, 200, { ok: true, count: brackets.length });
  }
  // Sign-up step 3: Discord. Existing account → signed in. New → a sign-up token for steps 4 and 5.
  if (url.pathname === '/auth/signup/discord' && req.method === 'POST') {
    let body; try { body = await readBody(req); } catch { return send(res, 400, { error: 'Bad request' }); }
    const dtoken = body && String(body.discordToken || '');
    if (!dtoken) return send(res, 400, { error: 'Missing Discord token' });
    let d; try { d = await discordUser(dtoken); } catch { return send(res, 503, { error: 'Could not reach Discord, please try again' }); }
    if (!d) return send(res, 400, { error: 'Discord sign-in expired, please try again' });
    const device = alts.okDevice(body.device) ? body.device : null;
    const accts = getAt(root, ['accounts']) || {};
    const rid = Object.keys(accts).find(k => String((accts[k] || {}).discordId || '') === String(d.id));
    if (rid) {
      // Returning player: sign in with Discord.
      root = setAt(root, ['accounts', rid, 'lastLogin'], Date.now()); scheduleSave();
      alts.record('d:' + d.id, alts.clientIp(req), device, 'signin');
      return send(res, 200, { session: newSession(rid), user: publicUser(getAt(root, ['accounts', rid])) });
    }
    const token = b64url(crypto.randomBytes(24));
    signups.set(crypto.createHash('sha256').update(token).digest('hex'), { discord: discordFields(d), device, checked: false, exp: Date.now() + 30 * 60 * 1000 });
    for (const [k, v] of signups) if (v.exp < Date.now()) signups.delete(k);
    const f = discordFields(d);
    return send(res, 200, { signup: token, discord: { username: f.discordUsername, globalName: f.discordGlobalName, avatar: f.discordAvatar } });
  }
  // Sign-up step 4: alt detection. Refuses VPNs; flags shared networks/devices for staff (never shown here).
  if (url.pathname === '/auth/signup/check' && req.method === 'POST') {
    let body; try { body = await readBody(req); } catch { return send(res, 400, { error: 'Bad request' }); }
    const su = signupOf(body && body.signup);
    if (!su) return send(res, 401, { error: 'Your sign-up expired. Link Discord again.', expired: true });
    const ip = alts.clientIp(req);
    if (!alts.vpnAllowed(su.discord.discordId) && (await alts.vpnCheck(ip)).vpn) return send(res, 403, { error: VPN_MSG, vpn: true });
    if (alts.okDevice(body.device)) su.device = body.device;
    alts.record('d:' + su.discord.discordId, ip, su.device, 'signup');
    su.checked = true;
    return send(res, 200, { ok: true });
  }

  // Backup way to link Roblox, for players Roblox won't let use its sign-in page (under-13 accounts,
  // or a country's minimum age): put a code from the site in your Roblox profile's About, then
  // press Verify. Only the account's owner can edit its About, so that proves it's theirs.
  //   POST /auth/roblox/code/start { username, signup, relink, agree, v, device } → { token, code, user }
  //   POST /auth/roblox/code/check { token } → { session, relinked, isNew } once the code is in the About.
  if (url.pathname === '/auth/roblox/code/start' && req.method === 'POST') {
    let body; try { body = await readBody(req); } catch { return send(res, 400, { error: 'Bad request' }); }
    const username = String((body && body.username) || '').trim().replace(/^@/, '');
    if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return send(res, 400, { error: 'Enter a valid Roblox username.' });
    const agreed = String(body.agree || '').split(',');
    const legalVersion = String(body.v || '').slice(0, 20);
    if (!agreed.includes('terms') || !agreed.includes('privacy') || !legalVersion) return send(res, 400, { error: 'Please accept the Terms of Use and Privacy Policy first.' });
    const signup = String(body.signup || '').slice(0, 100);
    const su = signup ? signupOf(signup) : null;
    if (signup && (!su || !su.checked)) return send(res, 401, { error: 'Your sign-up expired. Start again from Link Discord.', expired: true });
    let user;
    try {
      const r = await fetch('https://users.roblox.com/v1/usernames/users', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ usernames: [username], excludeBannedUsers: true }), signal: AbortSignal.timeout(8000) });
      const j = r.ok ? await r.json() : null;
      user = j && j.data && j.data[0];
    } catch { return send(res, 502, { error: 'Could not reach Roblox, please try again.' }); }
    if (!user || !user.id) return send(res, 404, { error: 'No Roblox account has that username.' });
    // Words only: Roblox's filter often hides numbers in an About with ####.
    const words = ['hoop', 'dunk', 'court', 'rim', 'swish', 'assist', 'rebound', 'layup', 'buzzer', 'jumper', 'crossover', 'baseline',
      'paint', 'arena', 'bench', 'tipoff', 'dribble', 'pivot', 'screen', 'triple', 'block', 'steal', 'pass', 'net'];
    const pick = () => words[crypto.randomInt(words.length)];
    const code = `${pick()} ${pick()} ${pick()} ${pick()} ${pick()}`;
    const token = b64url(crypto.randomBytes(24));
    codeLogins.set(crypto.createHash('sha256').update(token).digest('hex'), {
      robloxId: String(user.id), code, legalVersion, signup, relink: String(body.relink || '').slice(0, 100),
      device: alts.okDevice(body.device) ? body.device : null, tries: 0, exp: Date.now() + 20 * 60 * 1000,
    });
    for (const [k, v] of codeLogins) if (v.exp < Date.now()) codeLogins.delete(k);
    return send(res, 200, { token, code, user: { id: String(user.id), username: user.name, displayName: user.displayName || user.name } });
  }
  if (url.pathname === '/auth/roblox/code/check' && req.method === 'POST') {
    let body; try { body = await readBody(req); } catch { return send(res, 400, { error: 'Bad request' }); }
    const key = crypto.createHash('sha256').update(String((body && body.token) || '')).digest('hex');
    const pend = codeLogins.get(key);
    if (!pend || pend.exp < Date.now()) { codeLogins.delete(key); return send(res, 410, { error: 'This code expired. Get a new one.', expired: true }); }
    if (++pend.tries > 30) { codeLogins.delete(key); return send(res, 429, { error: 'Too many tries. Get a new code.', expired: true }); }
    let about = '';
    try { about = await robloxBio(pend.robloxId); }
    catch { return send(res, 502, { error: 'Could not reach Roblox, please try again.' }); }
    const norm = t => t.toLowerCase().replace(/\s+/g, ' ').trim();
    // Roblox's chat filter can hide words from everyone but the owner (they see their own About as
    // typed, others get ####). So the code also counts when at least 3 of its 5 words show, in order,
    // with each hidden word replaced by #s.
    const codeOk = () => {
      if (norm(about).includes(norm(pend.code))) return true;
      const want = norm(pend.code).split(' '), got = norm(about).split(' ');
      for (let i = 0; i + want.length <= got.length; i++) {
        let shown = 0, ok = true;
        for (let k = 0; k < want.length && ok; k++) {
          if (got[i + k] === want[k]) shown++;
          else if (!/^#+$/.test(got[i + k])) ok = false;
        }
        if (ok && shown >= 3) return true;
      }
      return false;
    };
    if (!codeOk()) {
      const why = !about.trim() ? 'empty' : /#{3,}/.test(about) ? 'hidden' : 'missing';
      console.log(`[code-check] ${pend.robloxId}: About ${why} (${about.length} chars) on try ${pend.tries}`);
      return send(res, 409, { error: why === 'empty'
        ? 'Roblox shows your Bio as empty to everyone else. Make sure you pressed Save on Roblox, wait a minute (Roblox can take a minute to update it), then press Verify again. If it still says this, your Bio is hidden by your Roblox privacy settings. On Roblox go to Settings → Privacy & Content Restrictions → Visibility & Private Servers → Visibility, scroll down to Bio, set it to Everyone, then press Verify again.'
        : why === 'hidden'
        ? 'Roblox is hiding the code with ##### for everyone but you. Press Back, get a new code, and paste that one instead.'
        : 'The code isn\'t showing in your Roblox Bio yet. Make sure you pressed Save on Roblox, wait a minute (Roblox can take a minute to update it), then press Verify again.' });
    }
    let prof;
    try { prof = await fetchRobloxProfile(pend.robloxId); } catch { return send(res, 502, { error: 'Could not reach Roblox, please try again.' }); }
    const r = await finishRobloxLogin(req, pend, pend.robloxId, { preferred_username: prof.username, name: prof.displayName, picture: prof.avatar }, { fresh: true });
    if (r.error) return send(res, 400, { error: r.error });
    codeLogins.delete(key);
    return send(res, 200, { session: r.token, relinked: !!r.relinked, isNew: !!r.su });
  }

  // 1) Send the player to Roblox's login / authorize page.
  if (url.pathname === '/auth/roblox/start' && req.method === 'GET') {
    const returnTo = safeReturn(url.searchParams.get('return') || '');
    if (!ROBLOX_CLIENT_ID || !ROBLOX_CLIENT_SECRET) {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      return res.end('Roblox sign-in is not configured yet (missing ROBLOX_CLIENT_ID / ROBLOX_CLIENT_SECRET).');
    }
    if (!returnTo) { res.writeHead(400, { 'Content-Type': 'text/plain' }); return res.end('Unknown website. Add it to SITE_ORIGINS.'); }
    // The player must have accepted the Terms of Use and Privacy Policy on the site first.
    const agreed = (url.searchParams.get('agree') || '').split(',');
    const legalVersion = (url.searchParams.get('v') || '').slice(0, 20);
    if (!agreed.includes('terms') || !agreed.includes('privacy') || !legalVersion) {
      return redirect(res, returnTo + '#pba_auth_error=' + encodeURIComponent('Please accept the Terms of Use and Privacy Policy first'));
    }
    const state = b64url(crypto.randomBytes(24));
    const verifier = b64url(crypto.randomBytes(32));
    const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
    const relink = (url.searchParams.get('relink') || '').slice(0, 100);
    const signup = (url.searchParams.get('signup') || '').slice(0, 100);
    const device = alts.okDevice(url.searchParams.get('device')) ? url.searchParams.get('device') : null;
    pendingLogins.set(state, { verifier, returnTo, legalVersion, relink, signup, device, exp: Date.now() + 10 * 60 * 1000 });
    for (const [k, v] of pendingLogins) if (v.exp < Date.now()) pendingLogins.delete(k);
    const q = new URLSearchParams({
      client_id: ROBLOX_CLIENT_ID,
      redirect_uri: callbackUrl(req),
      scope: 'openid profile',
      response_type: 'code',
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    return redirect(res, 'https://apis.roblox.com/oauth/v1/authorize?' + q.toString());
  }

  // 2) Roblox sends the player back here with a one-time code.
  if (url.pathname === '/auth/roblox/callback' && req.method === 'GET') {
    const state = url.searchParams.get('state') || '';
    const pending = pendingLogins.get(state);
    pendingLogins.delete(state);
    if (!pending || pending.exp < Date.now()) {
      const back = SITE_ORIGINS[0] ? SITE_ORIGINS[0] + '/' : null;
      if (back) return redirect(res, back + '#pba_auth_error=' + encodeURIComponent('Login expired, please try again'));
      res.writeHead(400, { 'Content-Type': 'text/plain' }); return res.end('Login expired, please try again.');
    }
    const fail = msg => redirect(res, pending.returnTo + '#pba_auth_error=' + encodeURIComponent(msg));
    if (url.searchParams.get('error')) return fail('Roblox sign-in was cancelled');
    const code = url.searchParams.get('code');
    if (!code) return fail('Roblox did not return a login code');
    try {
      const tokRes = await fetch('https://apis.roblox.com/oauth/v1/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: ROBLOX_CLIENT_ID,
          client_secret: ROBLOX_CLIENT_SECRET,
          grant_type: 'authorization_code',
          code,
          redirect_uri: callbackUrl(req),
          code_verifier: pending.verifier,
        }).toString(),
        signal: AbortSignal.timeout(10000),
      });
      if (!tokRes.ok) { console.error('Roblox token error', tokRes.status, await tokRes.text()); return fail('Roblox sign-in failed'); }
      const tok = await tokRes.json();
      const infoRes = await fetch('https://apis.roblox.com/oauth/v1/userinfo', {
        headers: { Authorization: 'Bearer ' + tok.access_token },
        signal: AbortSignal.timeout(10000),
      });
      if (!infoRes.ok) { console.error('Roblox userinfo error', infoRes.status); return fail('Could not read your Roblox profile'); }
      const info = await infoRes.json();
      const robloxId = String(info.sub || '');
      if (!/^\d+$/.test(robloxId)) return fail('Roblox returned an invalid account');

      const r = await finishRobloxLogin(req, pending, robloxId, info);
      if (r.error) return fail(r.error);
      return redirect(res, pending.returnTo + '#pba_session=' + r.token + (r.relinked ? '&pba_relinked=1' : '') + (r.su ? '&pba_new=1' : ''));
    } catch (e) {
      console.error('Roblox sign-in error:', e.message);
      return fail('Could not reach Roblox, please try again');
    }
  }

  // 7) Sync Roblox username / display name / avatar (24-hour cooldown, enforced here).
  if (url.pathname === '/auth/roblox/sync' && req.method === 'POST') {
    const sess = sessionOf(req);
    if (!sess) return send(res, 401, { error: 'Not signed in' });
    const rid = String(sess.robloxId);
    const acct = getAt(root, ['accounts', rid]);
    if (!acct) return send(res, 401, { error: 'Account not found' });
    const wait = (acct.lastSyncAt || 0) + SYNC_COOLDOWN_MS - Date.now();
    if (wait > 0) return send(res, 429, { error: 'You can sync again in ' + fmtWait(wait) + '.', nextSyncAt: acct.lastSyncAt + SYNC_COOLDOWN_MS });
    let prof;
    try { prof = await fetchRobloxProfile(rid); } catch (e) { console.error('Roblox sync failed:', e.message); return send(res, 503, { error: 'Could not reach Roblox, please try again' }); }
    return send(res, 200, publicUser(applyRobloxProfile(rid, prof)));
  }

  // 6) Link a Discord account to the signed-in player (step 2 of creating a profile).
  //    The site gets a Discord token from Discord's own sign-in and sends it here; we check it with Discord.
  if (url.pathname === '/auth/discord/link' && req.method === 'POST') {
    const sess = sessionOf(req);
    if (!sess) return send(res, 401, { error: 'Not signed in' });
    let body; try { body = await readBody(req); } catch { return send(res, 400, { error: 'Bad request' }); }
    const dtoken = body && String(body.discordToken || '');
    if (!dtoken) return send(res, 400, { error: 'Missing Discord token' });
    let d;
    try {
      const r = await fetch('https://discord.com/api/users/@me', { headers: { Authorization: 'Bearer ' + dtoken }, signal: AbortSignal.timeout(8000) });
      if (!r.ok) return send(res, 400, { error: 'Discord sign-in expired, please try again' });
      d = await r.json();
    } catch { return send(res, 503, { error: 'Could not reach Discord, please try again' }); }
    if (!d || !/^\d+$/.test(String(d.id || ''))) return send(res, 400, { error: 'Discord returned an invalid account' });
    const rid = String(sess.robloxId);
    if (!getAt(root, ['accounts', rid])) return send(res, 401, { error: 'Account not found' });
    // One Discord account per player.
    const accts = getAt(root, ['accounts']) || {};
    const taken = Object.keys(accts).find(k => k !== rid && String((accts[k] || {}).discordId || '') === String(d.id));
    if (taken) return send(res, 409, { error: 'That Discord account is already linked to another player. Unlink it there first.' });
    const avatar = d.avatar
      ? `https://cdn.discordapp.com/avatars/${d.id}/${d.avatar}.${String(d.avatar).startsWith('a_') ? 'gif' : 'png'}?size=256`
      : `https://cdn.discordapp.com/embed/avatars/${Number(BigInt(d.id) >> 22n) % 6}.png`;
    setDiscord(rid, { discordId: String(d.id), discordUsername: d.username || '', discordGlobalName: d.global_name || '', discordAvatar: avatar, discordLinkedAt: Date.now() });
    // An old profile from a previous Roblox account with this Discord gets merged into this one.
    try { mergeStaleProfiles(); } catch (e) { console.error('Profile merge failed:', e.message); }
    // Clear this Discord from any other profile still holding it (e.g. one set aside by a Roblox unlink),
    // so a Discord is only ever on one profile.
    for (const B of LEAGUE_BASES) {
      const pdb = getAt(root, [...B, 'data', 'playerdb']) || {};
      Object.keys(pdb).forEach(k => {
        const p = pdb[k] || {};
        if (String(p.discordId || '') === String(d.id) && String(p.robloxId || '') !== rid) {
          root = setAt(root, [...B, 'data', 'playerdb', k, 'discordId'], null);
          root = setAt(root, [...B, 'data', 'playerdb', k, 'discordUsername'], null);
        }
      });
    }

    return send(res, 200, publicUser(getAt(root, ['accounts', rid])));
  }
  if (url.pathname === '/auth/discord/unlink' && req.method === 'POST') {
    const sess = sessionOf(req);
    if (!sess) return send(res, 401, { error: 'Not signed in' });
    setDiscord(sess.robloxId, null);
    const rec = getAt(root, ['accounts', String(sess.robloxId)]);
    return rec ? send(res, 200, publicUser(rec)) : send(res, 401, { error: 'Account not found' });
  }

  // 5) Unlink this Roblox account. The player profile (stats, team, awards) is kept and set aside;
  //    the returned relink token moves it onto whichever Roblox account is linked next.
  if (url.pathname === '/auth/unlink' && req.method === 'POST') {
    const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
    const key = m ? crypto.createHash('sha256').update(m[1]).digest('hex') : '';
    const sess = key && sessions[key];
    if (!sess || sess.exp < Date.now()) return send(res, 401, { error: 'Not signed in' });
    const rid = String(sess.robloxId);
    const acct = getAt(root, ['accounts', rid]);
    if (acct) ensurePlayerRecord(acct);
    const playerKeys = {};
    for (const B of LEAGUE_BASES) {
      const db = getAt(root, [...B, 'data', 'playerdb']) || {};
      const pkey = Object.keys(db).find(k => String((db[k] || {}).robloxId || '') === rid);
      if (!pkey) continue;
      playerKeys[B.join('/')] = pkey;
      root = setAt(root, [...B, 'data', 'playerdb', pkey, 'unlinked'], true);
      root = setAt(root, [...B, 'data', 'playerdb', pkey, 'unlinkedAt'], Date.now());
    }
    root = setAt(root, ['accounts', rid], null);
    for (const [k, v] of Object.entries(sessions)) if (v && !v.relink && String(v.robloxId) === rid) delete sessions[k];
    let relinkToken = null;
    if (Object.keys(playerKeys).length) {
      relinkToken = b64url(crypto.randomBytes(24));
      sessions['relink:' + crypto.createHash('sha256').update(relinkToken).digest('hex')] =
        { relink: true, playerKeys, oldRobloxId: rid, exp: Date.now() + 30 * 86400000 };
    }
    saveSessions(); scheduleSave();
    return send(res, 200, { ok: true, relinkToken });
  }

  // 3) Who is signed in?   4) Sign out.
  if ((url.pathname === '/auth/me' && req.method === 'GET') || (url.pathname === '/auth/logout' && req.method === 'POST')) {
    const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
    const key = m ? crypto.createHash('sha256').update(m[1]).digest('hex') : '';
    const sess = key && sessions[key];
    if (url.pathname === '/auth/logout') {
      if (sess) { delete sessions[key]; saveSessions(); }
      return send(res, 200, { ok: true });
    }
    if (!sess || sess.exp < Date.now()) return send(res, 401, { error: 'Not signed in' });
    const rec = getAt(root, ['accounts', sess.robloxId]);
    if (!rec) return send(res, 401, { error: 'Account not found' });
    alts.record(altKey(rec), alts.clientIp(req), String(req.headers['x-pba-device'] || ''), 'visit');   // at most once an hour
    return send(res, 200, publicUser(rec));
  }

  return send(res, 404, { error: 'Not found' });
}

// ─────────────────────────── http ───────────────────────────
function cors(req, res) {
  const origin = req.headers.origin;
  const allow = ALLOWED_ORIGINS.includes('*') ? '*' : (ALLOWED_ORIGINS.includes(origin) ? origin : '');
  if (allow) res.setHeader('Access-Control-Allow-Origin', allow);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET,PUT,PATCH,POST,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization,X-Firebase-ETag,If-Match,X-Admin-Key,X-PBA-Device');
  res.setHeader('Access-Control-Expose-Headers', 'ETag');
  res.setHeader('Access-Control-Max-Age', '86400');
}
// A list saved as an array, or as an object ({0: .., 1: ..}) after a Firebase-style save.
const idList = v => Array.isArray(v) ? v : v && typeof v === 'object' ? Object.values(v) : v ? [v] : [];

// Responses over 1 KB are gzipped when the caller accepts it (browsers and the bots do). JSON shrinks
// to about a tenth, which is most of Railway's egress (outgoing data) bill.
function send(res, status, body, extra = {}) {
  const text = body === undefined ? '' : JSON.stringify(body);
  const accepts = String((res.req && res.req.headers['accept-encoding']) || '');
  if (text.length > 1024 && /\bgzip\b/.test(accepts)) {
    const gz = zlib.gzipSync(text, { level: 6 });
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Encoding': 'gzip', Vary: 'Accept-Encoding', ...extra });
    return res.end(gz);
  }
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', Vary: 'Accept-Encoding', ...extra });
  res.end(text);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(new Error('too_large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      const txt = Buffer.concat(chunks).toString('utf8');
      if (!txt.trim()) return resolve(null);
      try { resolve(JSON.parse(txt)); } catch { reject(new Error('bad_json')); }
    });
    req.on('error', reject);
  });
}

// ── Playoffs turn on by themselves ──
// When every regular-season game of an active season is final (scores, forfeits, ties and 0-0 "not played"
// all count), seasons/<sid>/playoffs is set to true, the same as the old Playoffs switch. If a regular-season
// game is reopened later, playoffs that were turned on this way turn back off. Checked every minute, both leagues.
function autoPlayoffs() {
  const listOf = v => Array.isArray(v) ? v : Object.values(v || {});
  let changed = false;
  for (const B of [[], ['leagues', 'pbca']]) {
    const seasons = getAt(root, [...B, 'seasons']) || {};
    for (const [sid, s] of Object.entries(seasons)) {
      if (!s || typeof s !== 'object' || !s.active) continue;
      const weeks = listOf(s.seriesConfig).flatMap(x => listOf(x && x.weeks).map(Number)).filter(n => n > 0);
      const reg = +s.regWeeks || (weeks.length ? Math.max(...weeks) : 0);
      if (!reg) continue;
      const sched = getAt(root, [...B, 'schedule', sid]) || {};
      let total = 0, done = 0;
      for (const [wk, games] of Object.entries(sched)) {
        if (!(+wk >= 1 && +wk <= reg) || !games || typeof games !== 'object') continue;
        for (const g of Object.values(games)) {
          if (!g || !g.teamA || !g.teamB) continue;
          total++;
          if (g.status === 'final') done++;
        }
      }
      const regDone = total > 0 && done === total;
      if (regDone && !s.playoffs) {
        root = setAt(root, [...B, 'seasons', sid, 'playoffs'], true);
        root = setAt(root, [...B, 'seasons', sid, 'playoffsAuto'], true);
        changed = true;
        console.log(`[playoffs] ${B.length ? 'pbca' : 'pba'} ${sid}: regular season done, playoffs on`);
      } else if (!regDone && s.playoffs && s.playoffsAuto) {
        root = setAt(root, [...B, 'seasons', sid, 'playoffs'], null);
        root = setAt(root, [...B, 'seasons', sid, 'playoffsAuto'], null);
        changed = true;
        console.log(`[playoffs] ${B.length ? 'pbca' : 'pba'} ${sid}: a regular-season game was reopened, playoffs off`);
      }
    }
  }
  if (changed) scheduleSave();
}

// ── Playoff games waiting on a series ──
// Post Round can post a matchup before one of its teams is known: its games are saved with one side empty
// and waitFor = [A, B] (the two teams of a series in the round before), or with both sides empty and
// waitA / waitB (one series each). Once A or B has won that series,
// the winner is put into the empty side. The bot then edits the Matchups post and makes the thread.
function fillPlayoffWaits() {
  const listOf = v => Array.isArray(v) ? v : Object.values(v || {});
  let changed = false;
  for (const B of [[], ['leagues', 'pbca']]) {
    const seasons = getAt(root, [...B, 'seasons']) || {};
    for (const [sid, s] of Object.entries(seasons)) {
      if (!s || typeof s !== 'object' || !s.active) continue;
      const weeksCfg = listOf(s.seriesConfig).flatMap(x => listOf(x && x.weeks).map(Number)).filter(n => n > 0);
      const reg = +s.regWeeks || (weeksCfg.length ? Math.max(...weeksCfg) : 0);
      const sched = getAt(root, [...B, 'schedule', sid]) || {};
      const bk = getAt(root, [...B, 'bracket', sid]) || {};
      const seriesLen = listOf(bk.series);
      for (const [wk, games] of Object.entries(sched)) {
        if (!games || typeof games !== 'object') continue;
        for (const [gid, g] of Object.entries(games)) {
          if (!g || (g.teamA && g.teamB)) continue;
          // Which side waits on which series: waitA / waitB (both sides waiting), or waitFor (the one empty side).
          const jobs = [];
          if (g.waitA && !g.teamA) jobs.push(['teamA', 'waitA', listOf(g.waitA)]);
          if (g.waitB && !g.teamB) jobs.push(['teamB', 'waitB', listOf(g.waitB)]);
          if (g.waitFor) jobs.push([g.teamA ? 'teamB' : 'teamA', 'waitFor', listOf(g.waitFor)]);
          for (const [slot, field, [x, y]] of jobs) {
          if (!x || !y) continue;
          const prevWeek = +wk - 1;
          const bo = +seriesLen[prevWeek - reg - 1] || 1, need = Math.ceil(bo / 2);
          let wx = 0, wy = 0;
          for (const pg of Object.values(sched[prevWeek] || {})) {
            if (!pg || pg.status !== 'final') continue;
            if (!((pg.teamA === x && pg.teamB === y) || (pg.teamA === y && pg.teamB === x))) continue;
            let w = null;
            if (pg.forfeit) w = pg.winner;
            else if (pg.scoreA != null && pg.scoreB != null && +pg.scoreA !== +pg.scoreB) w = +pg.scoreA > +pg.scoreB ? pg.teamA : pg.teamB;
            if (w === x) wx++; else if (w === y) wy++;
          }
          const winner = wx >= need ? x : wy >= need ? y : null;
          if (!winner) continue;
          root = setAt(root, [...B, 'schedule', sid, wk, gid, slot], winner);
          root = setAt(root, [...B, 'schedule', sid, wk, gid, field], null);
          changed = true;
          console.log(`[playoffs] ${B.length ? 'pbca' : 'pba'} ${sid} week ${wk} ${gid}: ${winner} won its series, filled in`);
          }
        }
      }
    }
  }
  if (changed) scheduleSave();
}

// Sportsbook: reads and writes the same data tree as everything else.
const sportsbook = require('./bet')({
  get: segs => getAt(root, segs),
  set: (segs, v) => { root = setAt(root, segs, v); scheduleSave(); },
  sessionOf, send, readBody,
});
const server = http.createServer(async (req, res) => {
  cors(req, res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/' || url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('PBA data server OK');
  }
  // PBA Sportsbook (bet.js): the board, placing slips, the leaderboard.
  if (url.pathname.startsWith('/bet/')) {
    try { if (await sportsbook.handle(req, res, url)) return; } catch (e) { console.error('[sportsbook]', e); return send(res, 500, { error: 'Something went wrong. Try again.' }); }
    return send(res, 404, { error: 'Not found' });
  }
  // Team logos uploaded in Admin → Teams. The website turns the picture into a PNG (up to 512 px, the
  // transparent parts kept) and sends it here; it's saved in the data folder as logo-<hash>.png (so it's
  // in /admin/backup too) and served from /logos/<name>. Only someone who can edit that league's teams can upload.
  if (url.pathname === '/upload/team-logo' && req.method === 'POST') {
    let body; try { body = (await readBody(req)) || {}; } catch { return send(res, 400, { error: 'That picture is too big' }); }
    const lg = String(body.league || 'pba').toLowerCase();
    const base = lg === 'pba' ? [] : ['leagues', lg];
    if (lg !== 'pba' && !LEAGUE_IDS.includes(lg)) return send(res, 400, { error: 'Unknown league' });
    const code = String(body.code || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 20) || 'team';
    const denied = await authorizeWrite(req, url, [[...base, 'teams']]);
    if (denied) return send(res, denied[0], { error: denied[1] });
    const m = /^data:image\/png;base64,([A-Za-z0-9+/=]+)$/.exec(String(body.png || ''));
    const buf = m ? Buffer.from(m[1], 'base64') : null;
    if (!buf || buf.length < 8 || buf.readUInt32BE(0) !== 0x89504E47) return send(res, 400, { error: 'That isn\'t a PNG' });
    if (buf.length > 3 * 1024 * 1024) return send(res, 400, { error: 'That picture is too big (3 MB at most)' });
    const name = 'logo-' + crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16) + '.png';
    try { fs.writeFileSync(path.join(DATA_DIR, name), buf); } catch (e) { return send(res, 500, { error: 'Couldn\'t save the picture' }); }
    const origin = PUBLIC_URL || ('https://' + (req.headers.host || 'api.pbarblx.org'));
    return send(res, 200, { url: origin + '/logos/' + name });
  }
  // Home page pictures (the Latest row on the home page: pictures and video thumbnails). The site
  // turns each into a JPEG (at most 1600 px) before sending it. Admins who can edit <league>/home.
  if (url.pathname === '/upload/home-image' && req.method === 'POST') {
    let body; try { body = (await readBody(req)) || {}; } catch { return send(res, 400, { error: 'That picture is too big' }); }
    const lg = String(body.league || 'pba').toLowerCase();
    const base = lg === 'pba' ? [] : ['leagues', lg];
    if (lg !== 'pba' && !LEAGUE_IDS.includes(lg)) return send(res, 400, { error: 'Unknown league' });
    const denied = await authorizeWrite(req, url, [[...base, 'home']]);
    if (denied) return send(res, denied[0], { error: denied[1] });
    const m = /^data:image\/(png|jpeg);base64,([A-Za-z0-9+/=]+)$/.exec(String(body.image || ''));
    const buf = m ? Buffer.from(m[2], 'base64') : null;
    const isPng = buf && buf.length > 8 && buf.readUInt32BE(0) === 0x89504E47;
    const isJpg = buf && buf.length > 3 && buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF;
    if (!isPng && !isJpg) return send(res, 400, { error: 'That isn\'t a PNG or JPEG' });
    if (buf.length > 4 * 1024 * 1024) return send(res, 400, { error: 'That picture is too big (4 MB at most)' });
    const name = 'img-' + crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16) + (isPng ? '.png' : '.jpg');
    try { fs.writeFileSync(path.join(DATA_DIR, name), buf); } catch (e) { return send(res, 500, { error: 'Couldn\'t save the picture' }); }
    const origin = PUBLIC_URL || ('https://' + (req.headers.host || 'api.pbarblx.org'));
    return send(res, 200, { url: origin + '/logos/' + name });
  }
  if (url.pathname.startsWith('/logos/') && (req.method === 'GET' || req.method === 'HEAD')) {
    const name = url.pathname.slice(7);
    if (!/^(logo-[a-f0-9]{16}\.png|img-[a-f0-9]{16}\.(png|jpg))$/.test(name)) return send(res, 404, { error: 'Not found' });
    let buf; try { buf = fs.readFileSync(path.join(DATA_DIR, name)); } catch { return send(res, 404, { error: 'Not found' }); }
    res.writeHead(200, { 'Content-Type': /\.jpg$/.test(name) ? 'image/jpeg' : 'image/png', 'Content-Length': buf.length, 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
    return res.end(req.method === 'HEAD' ? undefined : buf);
  }
  // Full backup for moving hosts (admin key only): every saved file in the data folder (db.json,
  // sessions.json, the alt-check files), base64 in one JSON. migrate/restore.js writes them back.
  if (url.pathname === '/admin/backup' && req.method === 'GET') {
    if (!ADMIN_KEY || req.headers['x-admin-key'] !== ADMIN_KEY) return send(res, 403, { error: 'Admin key required' });
    try { saveNow && saveNow(); } catch {}
    const files = {};
    for (const name of fs.readdirSync(DATA_DIR)) {
      const full = path.join(DATA_DIR, name);
      if (/\.(tmp|bak)$/.test(name) || !fs.statSync(full).isFile()) continue;
      files[name] = fs.readFileSync(full).toString('base64');
    }
    return send(res, 200, { at: Date.now(), files });
  }
  // Alt alerts for the Discord bots (admin key only): queue, ack (posted), decide (Confirm Alt / Not an Alt).
  if (url.pathname.startsWith('/alts/')) {
    if (!ADMIN_KEY || req.headers['x-admin-key'] !== ADMIN_KEY) return send(res, 403, { error: 'Admin key required' });
    try {
      if (url.pathname === '/alts/queue' && req.method === 'GET') return send(res, 200, alts.queue(String(url.searchParams.get('league') || 'pba')));
      const body = req.method === 'POST' ? (await readBody(req)) || {} : {};
      if (url.pathname === '/alts/ack' && req.method === 'POST')
        return alts.ack(String(body.id), String(body.league || 'pba'), { channelId: body.channelId || null, messageId: body.messageId || null, rev: Number(body.rev) || 0, at: Date.now() })
          ? send(res, 200, { ok: true }) : send(res, 404, { error: 'Alert not found' });
      if (url.pathname === '/alts/decide' && req.method === 'POST') {
        const a = alts.decide(String(body.id), body.decision === 'alt' ? 'alt' : 'not', body.by ? String(body.by) : null);
        return a ? send(res, 200, a) : send(res, 404, { error: 'Alert not found' });
      }
      if (url.pathname === '/alts/confirm' && req.method === 'POST') {
        const a = alts.confirm(String(body.id), body.by ? String(body.by) : null);
        return a ? send(res, 200, a) : send(res, 404, { error: 'Alert not found' });
      }
      // /delete_account in Discord: { discordId, robloxId, action: 'signout' | 'delete' }
      if (url.pathname === '/alts/privacy' && req.method === 'POST') {
        const out = privacyRequest({ discordId: body.discordId, robloxId: body.robloxId }, body.action === 'delete' ? 'delete' : 'signout');
        if (out) console.log(`[privacy] ${out.action} for roblox ${out.robloxId || '?'} (sessions ended: ${out.sessionsEnded})`);
        return out ? send(res, 200, out) : send(res, 404, { error: 'No website account found for that person' });
      }
      // /vpn_allow in Discord: { discordId, allow: true|false, by }
      if (url.pathname === '/alts/vpnallow' && req.method === 'POST') {
        const a = alts.allowVpn(body.discordId, body.allow !== false, body.by ? String(body.by) : null);
        return a ? send(res, 200, a) : send(res, 400, { error: 'Bad Discord ID' });
      }
      if (url.pathname === '/alts/reverse' && req.method === 'POST') {
        const a = alts.reverse(String(body.id), body.by ? String(body.by) : null);
        return a ? send(res, 200, a) : send(res, 404, { error: 'Alert not found' });
      }
      if (url.pathname === '/alts/check' && req.method === 'GET')
        return send(res, 200, alts.check(String(url.searchParams.get('keys') || '').split(',').map(k => k.trim()).filter(Boolean), url.searchParams.get('all') === '1'));
      if (url.pathname === '/alts/get' && req.method === 'GET') { const a = alts.get(String(url.searchParams.get('id'))); return a ? send(res, 200, a) : send(res, 404, { error: 'Alert not found' }); }
    } catch (e) { console.error(e); return send(res, 500, { error: 'Server error' }); }
    return send(res, 404, { error: 'Not found' });
  }
  if (url.pathname.startsWith('/auth/')) {
    try { return await handleAuth(req, res, url); }
    catch (e) { console.error(e); return send(res, 500, { error: 'Server error' }); }
  }
  if (!url.pathname.endsWith('.json')) return send(res, 404, { error: 'Paths must end in .json' });

  let segs;
  try {
    segs = url.pathname.slice(0, -5).split('/').filter(Boolean).map(decodeURIComponent);
  } catch { return send(res, 400, { error: 'Bad path' }); }

  const silent = url.searchParams.get('print') === 'silent';
  const wantEtag = String(req.headers['x-firebase-etag'] || '').toLowerCase() === 'true';

  try {
    if (req.method === 'GET') {
      const current = shape(getAt(root, segs));
      let v = current;
      if (url.searchParams.get('shallow') === 'true' && v && typeof v === 'object') {
        v = Object.fromEntries(Object.keys(v).map(k => [k, true]));
      }
      return send(res, 200, v, wantEtag ? { ETag: etagOf(current) } : {});
    }

    if (!['PUT', 'PATCH', 'POST', 'DELETE'].includes(req.method)) return send(res, 405, { error: 'Method not allowed' });

    const body = req.method === 'DELETE' ? null : await readBody(req);
    let affected = [segs];
    let newKey = null;
    if (req.method === 'PATCH') {
      if (!body || typeof body !== 'object' || Array.isArray(body)) return send(res, 400, { error: 'PATCH body must be an object' });
      affected = Object.keys(body).map(k => segs.concat(k.split('/').filter(Boolean)));
    } else if (req.method === 'POST') {
      newKey = pushId();
      affected = [segs.concat(newKey)];
    }

    const denied = await authorizeWrite(req, url, affected);
    if (denied) return send(res, denied[0], { error: denied[1] });

    // conditional write (used for atomic "claim" operations)
    const ifMatch = req.headers['if-match'];
    if (ifMatch !== undefined && (req.method === 'PUT' || req.method === 'DELETE')) {
      const current = shape(getAt(root, segs));
      const tag = etagOf(current);
      if (ifMatch !== tag) return send(res, 412, current, { ETag: tag });
    }

    let next = root;
    if (req.method === 'PUT') next = setAt(next, segs, body);
    else if (req.method === 'DELETE') next = setAt(next, segs, null);
    else if (req.method === 'POST') next = setAt(next, segs.concat(newKey), body);
    else for (const [k, v] of Object.entries(body)) next = setAt(next, segs.concat(k.split('/').filter(Boolean)), v);
    // Admins who aren't the super admin can't touch seasons that aren't active.
    for (const base of (req.writer && req.writer.limitedBases) || []) {
      const err = seasonLockError(root, next, base) || gameLockError(root, next, base);
      if (err) return send(res, 403, { error: err });
    }
    // Super admin appointments are the owner's alone.
    if (req.writer) for (const base of LEAGUE_BASES) {
      const err = superAdminError(root, next, base, req.writer.id);
      if (err) return send(res, 403, { error: err });
    }
    root = next;
    scheduleSave();

    if (silent) { res.writeHead(204); return res.end(); }
    if (req.method === 'POST') return send(res, 200, { name: newKey });
    if (req.method === 'DELETE') return send(res, 200, null);
    const extra = wantEtag || ifMatch !== undefined ? { ETag: etagOf(shape(getAt(root, segs))) } : {};
    return send(res, 200, req.method === 'PATCH' ? body : shape(getAt(root, segs)), extra);
  } catch (e) {
    if (e.message === 'too_large') return send(res, 413, { error: 'Body too large' });
    if (e.message === 'bad_json') return send(res, 400, { error: 'Invalid JSON' });
    console.error(e);
    return send(res, 500, { error: 'Server error' });
  }
});

// ─────────────────────── one-time import from Firebase ───────────────────────
// Every account gets a player record (so they appear on the Players page and admins can
// put them on a team). Linked by Roblox ID; starts as a Free Agent with no stats.
function ensurePlayerRecord(rec) {
  for (const B of LEAGUE_BASES) ensurePlayerRecordIn(B, rec);
  scheduleSave();
}
function ensurePlayerRecordIn(B, rec) {
  const db = getAt(root, [...B, 'data', 'playerdb']) || {};
  const key = Object.keys(db).find(k => String((db[k] || {}).robloxId || '') === String(rec.robloxId));
  const name = rec.displayName || rec.username;
  if (!key) {
    // The usual key is rbx_<robloxId>, unless a relinked profile still uses that key.
    let newKey = 'rbx_' + rec.robloxId, n = 2;
    while (db[newKey]) newKey = 'rbx_' + rec.robloxId + '_' + n++;
    const p = { name, robloxId: rec.robloxId, username: rec.username, code: '', pos: '', num: '', fromAccount: true, createdAt: Date.now() };
    if (rec.discordId) { p.discordId = rec.discordId; p.discordUsername = rec.discordUsername || ''; }
    root = setAt(root, [...B, 'data', 'playerdb', newKey], p);
  } else if (db[key].fromAccount) {
    // Keep auto-created records in sync with the player's Roblox name.
    root = setAt(root, [...B, 'data', 'playerdb', key, 'name'], name);
    root = setAt(root, [...B, 'data', 'playerdb', key, 'username'], rec.username);
  }
}

// Privacy requests (/delete_account in Discord, admin key only).
//  • 'signout': ends every sign-in session for that player (they have to sign in again).
//  • 'delete':  deletes the account: every session, the account record, their alt-check records and
//    VPN allowance. Their league history (box scores, awards) is kept, as the privacy policy says,
//    but with their name, Roblox and Discord details removed: it shows as "Deleted Player".
// who = { discordId, robloxId } (either). Returns a summary, or null if no such player.
function privacyRequest(who, action) {
  const did = who.discordId ? String(who.discordId) : '', accts = getAt(root, ['accounts']) || {};
  let rid = who.robloxId ? String(who.robloxId) : '';
  if (!rid && did) rid = Object.keys(accts).find(k => String((accts[k] || {}).discordId || '') === did) || '';
  const acct = rid ? accts[rid] : null;
  const discordId = did || (acct && acct.discordId ? String(acct.discordId) : '');
  // Their player profiles (both leagues).
  const profiles = [];
  for (const B of LEAGUE_BASES) {
    const db = getAt(root, [...B, 'data', 'playerdb']) || {};
    for (const k of Object.keys(db)) {
      const p = db[k] || {};
      if ((rid && String(p.robloxId || '') === rid) || (discordId && String(p.discordId || '') === discordId)) profiles.push([B, k]);
    }
  }
  if (!acct && !profiles.length && !rid) return null;
  let ended = 0;
  for (const [k, v] of Object.entries(sessions)) if (v && !v.relink && rid && String(v.robloxId) === rid) { delete sessions[k]; ended++; }
  if (action !== 'delete') { saveSessions(); return { action, sessionsEnded: ended, robloxId: rid || null, found: !!acct }; }
  // Delete: sessions (incl. relink tokens for this account), account, alt records.
  for (const [k, v] of Object.entries(sessions)) if (v && v.relink && rid && String(v.oldRobloxId) === rid) delete sessions[k];
  if (rid) root = setAt(root, ['accounts', rid], null);
  alts.forget([rid && 'r:' + rid, discordId && 'd:' + discordId].filter(Boolean), discordId);
  // Keep the league record, but anonymous.
  const NAME = 'Deleted Player';
  for (const [B, k] of profiles) {
    const old = getAt(root, [...B, 'data', 'playerdb', k]) || {};
    // Off any current roster; past games still show the team they played for.
    const keep = { name: NAME, code: '', pos: '', num: old.num || '', deleted: true, deletedAt: Date.now() };
    root = setAt(root, [...B, 'data', 'playerdb', k], keep);
    const box = getAt(root, [...B, 'boxscores']) || {};
    for (const sid of Object.keys(box)) for (const wk of Object.keys(box[sid] || {})) for (const gid of Object.keys(box[sid][wk] || {}))
      for (const side of ['teamA', 'teamB']) if (box[sid][wk][gid] && box[sid][wk][gid][side] && box[sid][wk][gid][side][k])
        root = setAt(root, [...B, 'boxscores', sid, wk, gid, side, k, 'name'], NAME);
    // Awards stay linked to the player id, which now shows as "Deleted Player". (An award's "name" is the
    // award's own title, like "MVP", so it isn't renamed.)
  }
  saveSessions(); scheduleSave();
  return { action, sessionsEnded: ended, robloxId: rid || null, found: !!acct, profiles: profiles.length };
}

// Does a player record have league history (box score lines or awards)? Used before merging.
function playerHasHistory(pid, B = []) {
  const box = getAt(root, [...B, 'boxscores']) || {};
  for (const sid of Object.keys(box)) for (const wk of Object.keys(box[sid] || {})) for (const gid of Object.keys(box[sid][wk] || {})) {
    const g = box[sid][wk][gid] || {};
    if ((g.teamA && g.teamA[pid]) || (g.teamB && g.teamB[pid])) return true;
  }
  const aw = getAt(root, [...B, 'awards']) || {};
  for (const sid of Object.keys(aw)) {
    const list = aw[sid] && aw[sid].list;
    if ((Array.isArray(list) ? list : Object.values(list || {})).some(a => a && (a.playerId === pid || (Array.isArray(a.playerIds) ? a.playerIds : Object.values(a.playerIds || {})).includes(pid)))) return true;
  }
  return false;
}
// Merge one player record's league history into another (same league base B): every box score line
// and award saved under `from` moves to `to`. Returns false (and changes nothing) if both records
// have a line in the same game, since that can't be one person.
function sharesAGame(from, to, B = []) {
  const box = getAt(root, [...B, 'boxscores']) || {};
  for (const sid of Object.keys(box)) for (const wk of Object.keys(box[sid] || {})) for (const gid of Object.keys(box[sid][wk] || {})) {
    const g = box[sid][wk][gid] || {};
    const has = id => (g.teamA && g.teamA[id]) || (g.teamB && g.teamB[id]);
    if (has(from) && has(to)) return true;
  }
  return false;
}
function moveHistory(from, to, B = []) {
  const box = getAt(root, [...B, 'boxscores']) || {};
  let lines = 0;
  for (const sid of Object.keys(box)) for (const wk of Object.keys(box[sid] || {})) for (const gid of Object.keys(box[sid][wk] || {}))
    for (const side of ['teamA', 'teamB']) {
      const row = box[sid][wk][gid] && box[sid][wk][gid][side] && box[sid][wk][gid][side][from];
      if (!row) continue;
      root = setAt(root, [...B, 'boxscores', sid, wk, gid, side, to], row);
      root = setAt(root, [...B, 'boxscores', sid, wk, gid, side, from], null);
      lines++;
    }
  const aw = getAt(root, [...B, 'awards']) || {};
  for (const sid of Object.keys(aw)) {
    const list = aw[sid] && aw[sid].list; if (!list) continue;
    for (const i of Object.keys(list)) {
      if (!list[i]) continue;
      if (list[i].playerId === from) root = setAt(root, [...B, 'awards', sid, 'list', i, 'playerId'], to);
      // Team awards: everyone who has it is in playerIds.
      const ids = Array.isArray(list[i].playerIds) ? list[i].playerIds : Object.values(list[i].playerIds || {});
      if (ids.includes(from)) root = setAt(root, [...B, 'awards', sid, 'list', i, 'playerIds'], [...new Set(ids.map(x => x === from ? to : x))]);
    }
  }
  return lines;
}

// Old player profiles left behind when someone switches Roblox accounts get merged into the profile
// they use now, so their stats, awards and team stay together and there's no stale duplicate.
// An old profile = it has a Roblox ID but that account isn't signed up anymore (or it was unlinked).
// It belongs to a current profile with the same Discord, one whose previous Roblox IDs include it,
// or (if that's the only match) the one current profile with the same name. Never merged if both
// profiles played in the same game (they can't be the same person).
function mergeStaleProfiles() {
  const accts = getAt(root, ['accounts']) || {};
  const live = rid => !!(rid && accts[String(rid)]);
  const low = v => String(v || '').trim().toLowerCase();
  let merged = 0;
  for (const B of LEAGUE_BASES) {
    const db = getAt(root, [...B, 'data', 'playerdb']) || {};
    const keys = Object.keys(db).filter(k => db[k]);
    const isLive = k => live(db[k].robloxId) && !db[k].unlinked;
    const isStale = k => !!db[k].robloxId && !db[k].deleted && !isLive(k);
    const current = keys.filter(isLive);
    for (const S of keys.filter(isStale)) {
      const s = db[S];
      let to = current.find(k => s.discordId && String(db[k].discordId || '') === String(s.discordId))
        || current.find(k => idList(db[k].previousRobloxIds).map(String).includes(String(s.robloxId)));
      if (!to && s.name) {
        const names = new Set([low(s.name), low(s.username)].filter(Boolean));
        const same = current.filter(k => {
          const a = accts[String(db[k].robloxId)] || {};
          return [db[k].name, db[k].username, a.displayName, a.username].some(n => n && names.has(low(n)));
        });
        if (same.length === 1) to = same[0];
      }
      if (!to || sharesAGame(S, to, B)) continue;
      const lines = moveHistory(S, to, B);
      const A = getAt(root, [...B, 'data', 'playerdb', to]) || {};
      if (!A.code && s.code) root = setAt(root, [...B, 'data', 'playerdb', to, 'code'], s.code);
      if (!A.staff && s.staff && (A.code || s.code) === s.code) root = setAt(root, [...B, 'data', 'playerdb', to, 'staff'], s.staff);
      const prevIds = [...new Set([...idList(A.previousRobloxIds), String(s.robloxId), ...idList(s.previousRobloxIds)])].filter(x => x !== String(A.robloxId));
      root = setAt(root, [...B, 'data', 'playerdb', to, 'previousRobloxIds'], prevIds);
      root = setAt(root, [...B, 'data', 'playerdb', S], null);
      console.log(`[profiles] merged old profile ${S} (${s.name}) into ${to}: ${lines} box score line(s) (${B.join('/') || 'pba'})`);
      merged++;
    }
  }
  if (merged) scheduleSave();
  return merged;
}

// Move an unlinked player profile (in every league) onto a newly linked Roblox account.
// If the new Roblox account already has its own profile, the two are merged: its games and awards
// move onto the profile being moved, and the other record is removed. Refused only if both
// profiles played in the same game (they can't be the same person).
function relinkPlayer(token, rec) {
  const skey = 'relink:' + crypto.createHash('sha256').update(String(token)).digest('hex');
  const rel = sessions[skey];
  if (!rel || !rel.relink || rel.exp < Date.now()) return { ok: false };
  const keys = rel.playerKeys || (rel.playerKey ? { '': rel.playerKey } : {});
  const newId = String(rec.robloxId);
  const plan = [];
  for (const B of LEAGUE_BASES) {
    const P = keys[B.join('/')], db = getAt(root, [...B, 'data', 'playerdb']) || {};
    if (!P || !db[P]) continue;
    const Q = Object.keys(db).find(k => k !== P && String((db[k] || {}).robloxId || '') === newId);
    // A profile the new Roblox account already has: fold it in if it's empty, refuse if it has history.
    if (Q && playerHasHistory(Q, B) && sharesAGame(Q, P, B)) return { error: 'Both of these player profiles played in the same game, so they can\'t be merged. Link a different account, or ask an admin for help.' };
    plan.push({ B, P, Q, db, merge: !!(Q && playerHasHistory(Q, B)) });
  }
  if (!plan.length) { delete sessions[skey]; saveSessions(); return { ok: false }; }
  // The Discord link travels with the profile, unless someone else has linked that Discord since.
  const first = plan[0].db[plan[0].P] || {};
  if (first.discordId && !rec.discordId) {
    const accts = getAt(root, ['accounts']) || {};
    const takenAcct = Object.values(accts).some(a => a && String(a.discordId || '') === String(first.discordId));
    const takenProfile = plan.some(({ db, P }) => Object.keys(db).some(k => k !== P && db[k] && String(db[k].discordId || '') === String(first.discordId)));
    if (!takenAcct && !takenProfile) { rec.discordId = first.discordId; rec.discordUsername = first.discordUsername || ''; rec.discordLinkedAt = Date.now(); }
  }
  for (const { B, P, Q, db, merge } of plan) {
    if (Q && merge) console.log(`[relink] merged ${moveHistory(Q, P, B)} box score line(s) from ${Q} into ${P} (${B.join('/') || 'pba'})`);
    if (Q) {
      if (!db[P].code && db[Q].code) root = setAt(root, [...B, 'data', 'playerdb', P, 'code'], db[Q].code);
      root = setAt(root, [...B, 'data', 'playerdb', Q], null);
    }
    const cur = getAt(root, [...B, 'data', 'playerdb', P]) || {};
    const next = Object.assign({}, cur, { robloxId: newId, username: rec.username, relinkedAt: Date.now(),
      previousRobloxIds: [...new Set([...idList(cur.previousRobloxIds), String(rel.oldRobloxId)])].filter(x => x !== newId) });
    if (cur.fromAccount !== false) next.name = rec.displayName || rec.username || cur.name;
    delete next.unlinked; delete next.unlinkedAt;
    // The profile's Discord always matches the account it now belongs to.
    if (rec.discordId) { next.discordId = rec.discordId; next.discordUsername = rec.discordUsername || ''; }
    else { delete next.discordId; delete next.discordUsername; }
    root = setAt(root, [...B, 'data', 'playerdb', P], next);
  }
  delete sessions[skey]; saveSessions(); scheduleSave();
  return { ok: true };
}

// One-time cleanup: remove the 36 sample players the admin panel used to seed.
const PLACEHOLDER_NAMES = new Set(["J. Marsh", "P. Ibrahim", "O. Castillo", "R. Calloway", "T. Okafor", "J. Farrow", "A. Whitlock", "D. Reyes", "K. Mbeki", "K. Voss", "E. Marchetti", "N. Halvorsen", "M. Solis", "R. Achterberg", "J. Delgado", "G. Prentiss", "C. Ferreira", "S. Renwick", "C. Danvers", "T. Osgood", "W. Kamau", "N. Osei", "H. Vaccaro", "A. Petrova", "L. Tran", "B. Adeyemi", "F. Nakamura", "S. Okonkwo", "D. Falkenrath", "Y. Marchetti", "V. Castellano", "R. Isherwood", "Q. Beaumont", "B. Larkspur", "E. Whitfield", "I. Solano"]);
function removePlaceholderPlayers() {
  if (getAt(root, ['meta', 'placeholdersRemoved'])) return;
  const db = getAt(root, ['data', 'playerdb']) || {};
  let removed = 0;
  for (const [k, p] of Object.entries(db)) {
    if (p && !p.robloxId && PLACEHOLDER_NAMES.has(p.name)) { root = setAt(root, ['data', 'playerdb', k], null); removed++; }
  }
  root = setAt(root, ['meta', 'placeholdersRemoved'], Date.now());
  // Make sure everyone who already signed in has a player record.
  Object.values(getAt(root, ['accounts']) || {}).forEach(a => { if (a && a.robloxId) ensurePlayerRecord(a); });
  saveNow();
  console.log('Removed ' + removed + ' placeholder players');
}

// One-time per league: give every existing season its own copy of the team list
// (teams/<seasonId>), and mark one season active (the default one, else the newest).
// After this, a brand-new season starts with no teams, and old seasons keep theirs.
function migrateSeasons() {
  for (const B of LEAGUE_BASES) {
    if (getAt(root, [...B, 'meta', 'perSeasonTeams'])) continue;
    const seasons = getAt(root, [...B, 'seasons']) || {};
    const ids = Object.keys(seasons);
    const teams = getAt(root, [...B, 'data', 'teams']);
    for (const sid of ids) if (teams && !getAt(root, [...B, 'teams', sid])) root = setAt(root, [...B, 'teams', sid], teams);
    if (ids.length && !ids.some(id => seasons[id] && seasons[id].active)) {
      const pick = ids.find(id => seasons[id] && seasons[id].isDefault) || ids[ids.length - 1];
      root = setAt(root, [...B, 'seasons', pick, 'active'], true);
    }
    root = setAt(root, [...B, 'meta', 'perSeasonTeams'], Date.now());
    console.log(`Seasons set up for ${B.length ? B[1].toUpperCase() : 'PBA'}: ${ids.length} season(s) got their own team list.`);
  }
  saveNow();
}

async function maybeImport() {
  if (root !== null || !IMPORT_URL) return;
  const base = IMPORT_URL.replace(/\/+$/, '');
  const src = base.endsWith('.json') ? base : base + '/.json';
  console.log('DB is empty — importing from', src);
  try {
    const r = await fetch(src, { signal: AbortSignal.timeout(60000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    root = clean(await r.json());
    saveNow();
    console.log('Import complete:', root ? Object.keys(root).join(', ') : '(source was empty)');
  } catch (e) { console.error('Import failed:', e.message); }
}

maybeImport().finally(() => {
  try { removePlaceholderPlayers(); } catch (e) { console.error('Placeholder cleanup failed:', e.message); }
  try { if (root) migrateSeasons(); } catch (e) { console.error('Season setup failed:', e.message); }
  // Every account gets a player profile in each league (adds PBCA profiles for existing players).
  try {
    const accts = Object.values(getAt(root, ['accounts']) || {}).filter(a => a && a.robloxId);
    accts.forEach(a => ensurePlayerRecord(a));
    mergeStaleProfiles();   // old profiles left behind by Roblox account switches
    if (accts.length) saveNow();
  } catch (e) { console.error('Profile setup failed:', e.message); }
  server.listen(PORT, () => {
    console.log(`PBA data server on :${PORT}  data=${DB_FILE}  auth=${REQUIRE_AUTH ? 'discord' : 'OFF'}`);
    // Roblox names and avatars: checked a minute after start, then every 3 hours.
    setTimeout(autoSyncRoblox, 60 * 1000);
    setInterval(autoSyncRoblox, AUTO_SYNC_MS);
    sportsbook.start();   // pays out slips every minute
    // Playoffs on/off by themselves when the regular season is (or stops being) done.
    setTimeout(() => { try { autoPlayoffs(); } catch (e) { console.error('[playoffs]', e.message); } }, 15 * 1000);
    setInterval(() => { try { autoPlayoffs(); } catch (e) { console.error('[playoffs]', e.message); } }, 60 * 1000);
    // Playoff games waiting on a series: the winner goes in once that series is over.
    setInterval(() => { try { fillPlayoffWaits(); } catch (e) { console.error('[playoffs] fill', e.message); } }, 30 * 1000);
    if (!process.env.DATA_DIR && !process.env.RAILWAY_VOLUME_MOUNT_PATH && process.env.RAILWAY_ENVIRONMENT) {
      console.warn('WARNING: no Railway Volume attached — data will be lost on every redeploy!');
    }
  });
});
