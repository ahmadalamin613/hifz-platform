// منصة الأمين لتحفيظ القرآن الكريم - Cloudflare Worker + Turso (libSQL over HTTPS)
let ENV = {};
const enc = (v) => v === null || v === undefined ? { type: 'null' } : typeof v === 'bigint' ? { type: 'integer', value: String(v) } : typeof v === 'number' ? (Number.isInteger(v) ? { type: 'integer', value: String(v) } : { type: 'float', value: v }) : { type: 'text', value: String(v) };
const dec = (c) => c.type === 'null' ? null : (c.type === 'integer' || c.type === 'float') ? Number(c.value) : c.value;
async function tursoExec(reqs) {
  const url = String(ENV.TURSO_DATABASE_URL).replace(/^libsql:\/\//, 'https://').replace(/\/$/, '');
  for (let i = 0; ; i++) {
    try {
      const r = await fetch(url + '/v2/pipeline', { method: 'POST', headers: { Authorization: 'Bearer ' + ENV.TURSO_AUTH_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify({ requests: [...reqs, { type: 'close' }] }) });
      if (!r.ok) throw new Error('turso http ' + r.status);
      const j = await r.json();
      for (const x of j.results) if (x.type === 'error') { const e = new Error(x.error.message); e.sql = true; throw e; }
      return j.results;
    } catch (e) { if (e.sql || i >= 2) throw e; await new Promise(r => setTimeout(r, 300 * (i + 1))); }
  }
}
const db = {
  async exec(sql) { await tursoExec([{ type: 'sequence', sql }]); },
  prepare(sql) {
    const run = async (a) => (await tursoExec([{ type: 'execute', stmt: { sql, args: a.map(enc) } }]))[0].response.result;
    const rows = (res) => res.rows.map(r => Object.fromEntries(res.cols.map((c, i) => [c.name, dec(r[i])])));
    return { get: async (...a) => rows(await run(a))[0], all: async (...a) => rows(await run(a)),
      run: async (...a) => { const r = await run(a); return { changes: r.affected_row_count, lastInsertRowid: r.last_insert_rowid }; } };
  }
};
const SCHEMA = `
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, teacher_id INTEGER, phone TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS recitations(id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL, teacher_id INTEGER NOT NULL, surah INTEGER NOT NULL, from_ayah INTEGER NOT NULL, to_ayah INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT 'new', status TEXT NOT NULL DEFAULT 'assigned', grade INTEGER, tajweed INTEGER, notes TEXT, audio BLOB, audio_type TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, graded_at TEXT);
CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL, amount REAL NOT NULL, period TEXT NOT NULL, method TEXT, note TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, from_id INTEGER NOT NULL, to_id INTEGER NOT NULL, body TEXT NOT NULL, read INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS complaints(id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS classes(id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL, teacher_id INTEGER NOT NULL, weekday INTEGER NOT NULL, at TEXT NOT NULL, note TEXT, created_day TEXT DEFAULT (date('now','localtime')));
CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, class_id INTEGER NOT NULL, student_id INTEGER NOT NULL, day TEXT NOT NULL, status TEXT NOT NULL, auto INTEGER DEFAULT 1, joined_at TEXT, UNIQUE(class_id,day));
CREATE TABLE IF NOT EXISTS exams(id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL, teacher_id INTEGER NOT NULL, month TEXT NOT NULL, scope TEXT NOT NULL, score REAL NOT NULL, notes TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS push_subs(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, endpoint TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS reminded(class_id INTEGER, day TEXT, PRIMARY KEY(class_id,day));
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
`;
const nowC = () => { const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: 'Africa/Cairo', hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).formatToParts(new Date()).map(x => [x.type, x.value])); return new Date(Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second)); };
const rhex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');
const b64u = (b) => { let s = ''; for (const x of new Uint8Array(b)) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const b64uDec = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const cleanPhone = (v) => String(v || '').replace(/[^0-9+]/g, '').slice(0, 20);
const AL = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const genCode = async (prefix) => { for (;;) { let s = ''; for (const b of crypto.getRandomValues(new Uint8Array(6))) s += AL[b % AL.length]; const c = prefix + '-' + s; if (!(await db.prepare('SELECT 1 FROM users WHERE code=?').get(c))) return c; } };
const getSet = async (k) => (await db.prepare('SELECT v FROM settings WHERE k=?').get(k))?.v;
let SECRET, VAPID_PUB, VAPID_KEY, ready;
async function init() {
  await db.exec(SCHEMA);
  for (const sql of ["ALTER TABLE users ADD COLUMN phone TEXT DEFAULT ''", 'ALTER TABLE messages ADD COLUMN read INTEGER DEFAULT 0']) { try { await db.exec(sql); } catch {} }
  if (!(await getSet('secret'))) await db.prepare('INSERT OR IGNORE INTO settings VALUES(?,?)').run('secret', rhex(24));
  SECRET = await getSet('secret');
  if (!(await db.prepare("SELECT 1 FROM users WHERE role='admin'").get())) await db.prepare('INSERT INTO users(code,role,name) VALUES(?,?,?)').run(ENV.ADMIN_CODE || await genCode('A'), 'admin', 'الإدارة');
  if (!(await getSet('vapid_jwk'))) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const priv = await crypto.subtle.exportKey('jwk', kp.privateKey), raw = await crypto.subtle.exportKey('raw', kp.publicKey);
    await db.prepare('INSERT OR IGNORE INTO settings VALUES(?,?)').run('vapid_jwk', JSON.stringify(priv));
    await db.prepare('INSERT OR IGNORE INTO settings VALUES(?,?)').run('vapid_pub', b64u(raw));
  }
  VAPID_PUB = await getSet('vapid_pub');
  VAPID_KEY = await crypto.subtle.importKey('jwk', JSON.parse(await getSet('vapid_jwk')), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
}
const JITSI = () => ENV.JITSI_DOMAIN || 'meet.jit.si';
const roomFor = async (sid) => { const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); const sig = new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode('room' + sid))); return 'QuranHifz-' + [...sig].map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 20); };

const pad = (n) => String(n).padStart(2, '0');
const dstr = (d) => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
async function attendanceFor(sid, month) {
  const cls = (await db.prepare('SELECT * FROM classes WHERE student_id=?').all(sid));
  const rec = (await db.prepare("SELECT * FROM attendance WHERE student_id=? AND substr(day,1,7)=?").all(sid, month));
  const out = [], now = nowC(), [Y, M] = month.split('-').map(Number), last = new Date(Y, M, 0).getDate();
  for (let d = 1; d <= last; d++) {
    const dt = new Date(Y, M - 1, d), day = dstr(dt);
    for (const c of cls) {
      if (c.weekday !== dt.getDay() || day < c.created_day) continue;
      const r = rec.find(x => x.class_id === c.id && x.day === day);
      const [h, mi] = c.at.split(':').map(Number), start = new Date(Y, M - 1, d, h, mi);
      let status = r ? r.status : (now.getTime() > start.getTime() + 45 * 60000 ? 'absent' : 'upcoming');
      out.push({ class_id: c.id, day, at: c.at, status, auto: r ? !!r.auto : true, joined_at: r?.joined_at || null });
    }
  }
  return out;
}
async function markJoin(u) {
  if (u.role !== 'student') return;
  const now = nowC(), day = dstr(now);
  for (const c of (await db.prepare('SELECT * FROM classes WHERE student_id=? AND weekday=?').all(u.id, now.getDay()))) {
    const [h, mi] = c.at.split(':').map(Number), diff = (now - new Date(now.getFullYear(), now.getMonth(), now.getDate(), h, mi)) / 60000;
    if (diff >= -30 && diff <= 90) (await db.prepare('INSERT OR IGNORE INTO attendance(class_id,student_id,day,status,joined_at) VALUES(?,?,?,?,?)').run(c.id, u.id, day, diff > 10 ? 'late' : 'present', pad(now.getHours()) + ':' + pad(now.getMinutes())));
  }
}

// ---- Web Push (VAPID, payload-less) ----
async function vapidAuth(endpoint) {
  const aud = new URL(endpoint).origin, exp = Math.floor(Date.now() / 1000) + 12 * 3600, te = new TextEncoder();
  const head = b64u(te.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' }))), pl = b64u(te.encode(JSON.stringify({ aud, exp, sub: ENV.VAPID_SUBJECT || 'mailto:admin@example.com' })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, VAPID_KEY, te.encode(head + '.' + pl));
  return 'vapid t=' + head + '.' + pl + '.' + b64u(sig) + ', k=' + VAPID_PUB;
}
async function notify(userId) {
  for (const sub of (await db.prepare('SELECT * FROM push_subs WHERE user_id=?').all(userId))) {
    try {
      const r = await fetch(sub.endpoint, { method: 'POST', headers: { Authorization: await vapidAuth(sub.endpoint), TTL: '3600', Urgency: 'high', 'Content-Length': '0' } });
      if (r.status === 404 || r.status === 410) await db.prepare('DELETE FROM push_subs WHERE id=?').run(sub.id);
    } catch {}
  }
}
async function reminders() { // runs every minute from a cron trigger
  const now = nowC();
  for (const c of (await db.prepare('SELECT * FROM classes WHERE weekday=?').all(now.getDay()))) {
    const [h, mi] = c.at.split(':').map(Number), diff = (new Date(now.getFullYear(), now.getMonth(), now.getDate(), h, mi) - now) / 60000, day = dstr(now);
    if (diff <= 15 && diff > 0 && !(await db.prepare('SELECT 1 FROM reminded WHERE class_id=? AND day=?').get(c.id, day))) { await db.prepare('INSERT INTO reminded VALUES(?,?)').run(c.id, day); await notify(c.student_id); await notify(c.teacher_id); }
  }
}
const send = (code, obj) => new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
const json = async (req) => { try { return await req.json(); } catch { return {}; } };
const authUser = async (req, url) => { const t = (req.headers.get('authorization') || '').replace('Bearer ', '') || url.searchParams.get('token'); if (!t) return null; return (await db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?').get(t)) || null; };
const pub = (u) => ({ id: u.id, name: u.name, role: u.role, code: u.code, teacher_id: u.teacher_id, phone: u.phone });
const attempts = new Map();
const AYAHS = [7,286,200,176,120,165,206,75,129,109,123,111,43,52,99,128,111,110,98,135,112,78,118,64,77,227,93,88,69,60,34,30,73,54,45,83,182,88,75,85,54,53,89,59,37,35,38,29,18,45,60,49,62,55,78,96,29,22,24,13,14,11,11,18,12,12,30,52,52,44,28,28,20,56,40,31,50,40,46,42,29,19,36,25,22,17,19,26,30,20,15,21,11,8,8,19,5,8,8,11,11,8,3,9,5,4,7,3,6,3,5,4,5,6];

function canSee(u, student) { if (!student || student.role !== 'student') return false; return u.role === 'admin' || (u.role === 'teacher' && student.teacher_id === u.id) || (u.role === 'student' && u.id === student.id); }

async function api(req, url) {
  const p = url.pathname, m = req.method;
  if (p === '/api/login' && m === 'POST') {
    const ip = (req.headers.get('cf-connecting-ip') || 'x'), a = attempts.get(ip) || { n: 0, t: Date.now() };
    if (Date.now() - a.t > 6e5) { a.n = 0; a.t = Date.now(); }
    if (a.n >= 10) return send(429, { error: 'محاولات كثيرة، حاول بعد شوية' });
    const { code } = await json(req);
    const u = (await db.prepare('SELECT * FROM users WHERE code=?').get(String(code || '').trim().toUpperCase()));
    if (!u) { a.n++; attempts.set(ip, a); return send(401, { error: 'الكود غير صحيح' }); }
    const token = rhex(24);
    (await db.prepare('INSERT INTO sessions(token,user_id) VALUES(?,?)').run(token, u.id));
    return send(200, { token, user: pub(u) });
  }
  const u = await authUser(req, url);
  if (!u) return send(401, { error: 'سجّل الدخول' });
  if (p === '/api/me') return send(200, { user: pub(u) });
  if (p === '/api/logout' && m === 'POST') { (await db.prepare('DELETE FROM sessions WHERE user_id=?').run(u.id)); return send(200, { ok: true }); }

  if (p === '/api/teachers' && u.role === 'admin') {
    if (m === 'GET') return send(200, (await db.prepare("SELECT t.id,t.name,t.code,t.phone,(SELECT count(*) FROM users s WHERE s.teacher_id=t.id) AS students FROM users t WHERE t.role='teacher' ORDER BY t.id DESC").all()));
    if (m === 'POST') { const { name, phone } = await json(req); if (!name?.trim()) return send(400, { error: 'اكتب الاسم' }); const code = await genCode('T'); (await db.prepare('INSERT INTO users(code,role,name,phone) VALUES(?,?,?,?)').run(code, 'teacher', name.trim().slice(0, 80), cleanPhone(phone))); return send(200, { name, code }); }
  }
  if (p === '/api/students') {
    if (m === 'GET') {
      const q = u.role === 'admin' ? "SELECT s.id,s.name,s.code,s.phone,s.teacher_id,t.name AS teacher_name FROM users s LEFT JOIN users t ON t.id=s.teacher_id WHERE s.role='student' ORDER BY s.id DESC"
        : u.role === 'teacher' ? "SELECT s.id,s.name,s.code,s.phone,s.teacher_id,'' AS teacher_name FROM users s WHERE s.role='student' AND s.teacher_id=? ORDER BY s.id DESC" : null;
      if (!q) return send(403, { error: 'غير مسموح' });
      const rows = u.role === 'teacher' ? (await db.prepare(q).all(u.id)) : (await db.prepare(q).all());
      for (const r of rows) { const s = (await db.prepare("SELECT count(*) c, round(avg(grade),1) g, sum(status='assigned') pend FROM recitations WHERE student_id=?").get(r.id)); r.sessions = s.c; r.avg = s.g; r.pending = s.pend || 0; }
      return send(200, rows);
    }
    if (m === 'POST' && u.role === 'teacher') { const { name, phone } = await json(req); if (!name?.trim()) return send(400, { error: 'اكتب الاسم' }); const code = await genCode('S'); (await db.prepare('INSERT INTO users(code,role,name,teacher_id,phone) VALUES(?,?,?,?,?)').run(code, 'student', name.trim().slice(0, 80), u.id, cleanPhone(phone))); return send(200, { name, code }); }
  }
  if (p === '/api/payments') {
    if (m === 'GET') {
      if (u.role === 'teacher') return send(403, { error: 'غير مسموح' });
      const q = "SELECT p.id,p.student_id,s.name AS student_name,p.amount,p.period,p.method,p.note,p.created_at FROM payments p JOIN users s ON s.id=p.student_id";
      return send(200, u.role === 'admin' ? (await db.prepare(q + ' ORDER BY p.id DESC').all()) : (await db.prepare(q + ' WHERE p.student_id=? ORDER BY p.id DESC').all(u.id)));
    }
    if (m === 'POST' && u.role === 'admin') {
      const b = await json(req); const st = (await db.prepare("SELECT * FROM users WHERE id=? AND role='student'").get(Number(b.student_id))); const amt = Number(b.amount);
      if (!st || !(amt > 0) || !String(b.period || '').trim()) return send(400, { error: 'اختر الطالب واكتب المبلغ والشهر' });
      (await db.prepare('INSERT INTO payments(student_id,amount,period,method,note) VALUES(?,?,?,?,?)').run(st.id, amt, String(b.period).slice(0, 30), String(b.method || '').slice(0, 30), String(b.note || '').slice(0, 300)));
      return send(200, { ok: true });
    }
  }
  const canChat = (a, b) => a && b && a.id !== b.id && ((a.role === 'student' && b.id === a.teacher_id) || (b.role === 'student' && a.id === b.teacher_id) || (a.role === 'teacher' && b.role === 'admin') || (a.role === 'admin' && b.role === 'teacher') || (a.role === 'student' && b.role === 'admin') || (a.role === 'admin' && b.role === 'student'));
  if (p === '/api/regen-code' && m === 'POST') {
    const b = await json(req); const target = b.id ? await db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.id)) : u;
    const ok = target && (target.id === u.id ? u.role === 'admin' : (u.role === 'admin' && target.role !== 'admin') || (u.role === 'teacher' && target.role === 'student' && target.teacher_id === u.id));
    if (!ok) return send(403, { error: 'غير مسموح' });
    const code = await genCode({ admin: 'A', teacher: 'T', student: 'S' }[target.role]);
    await db.prepare('UPDATE users SET code=? WHERE id=?').run(code, target.id);
    const cur = (req.headers.get('authorization') || '').replace('Bearer ', '');
    await db.prepare('DELETE FROM sessions WHERE user_id=? AND token<>?').run(target.id, target.id === u.id ? cur : '');
    return send(200, { code });
  }
  if (p === '/api/contact' && m === 'GET') { const a = (await db.prepare("SELECT id,name,phone FROM users WHERE role='admin' ORDER BY id LIMIT 1").get()); return send(200, a || {}); }
  if (p === '/api/contact' && m === 'POST' && u.role === 'admin') { (await db.prepare('UPDATE users SET phone=? WHERE id=?').run(cleanPhone((await json(req)).phone), u.id)); return send(200, { ok: true }); }
  if (p === '/api/chat/contacts') {
    const all = (await db.prepare('SELECT id,name,role,teacher_id FROM users WHERE id<>?').all(u.id)).filter(x => canChat(u, x));
    return send(200, await Promise.all(all.map(async x => ({ id: x.id, name: x.name, role: x.role, unread: (await db.prepare('SELECT count(*) c FROM messages WHERE from_id=? AND to_id=? AND read=0').get(x.id, u.id))?.c || 0 }))));
  }
  if (p === '/api/chat' && m === 'GET') {
    const o = (await db.prepare('SELECT * FROM users WHERE id=?').get(Number(url.searchParams.get('with'))));
    if (!canChat(u, o)) return send(403, { error: 'غير مسموح' });
    (await db.prepare('UPDATE messages SET read=1 WHERE from_id=? AND to_id=?').run(o.id, u.id));
    return send(200, (await db.prepare('SELECT id,from_id,body,created_at FROM messages WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?) ORDER BY id DESC LIMIT 200').all(u.id, o.id, o.id, u.id)).reverse());
  }
  if (p === '/api/chat' && m === 'POST') {
    const b = await json(req); const o = (await db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.to))); const t = String(b.body || '').trim();
    if (!canChat(u, o)) return send(403, { error: 'غير مسموح' });
    if (!t) return send(400, { error: 'اكتب رسالة' });
    (await db.prepare('INSERT INTO messages(from_id,to_id,body) VALUES(?,?,?)').run(u.id, o.id, t.slice(0, 2000))); await notify(o.id); return send(200, { ok: true });
  }
  if (p === '/api/complaints') {
    if (m === 'POST' && u.role === 'student') { const t = String((await json(req)).body || '').trim(); if (!t) return send(400, { error: 'اكتب الشكوى' }); (await db.prepare('INSERT INTO complaints(student_id,body) VALUES(?,?)').run(u.id, t.slice(0, 2000))); for (const a of (await db.prepare("SELECT id FROM users WHERE role='admin'").all())) await notify(a.id); return send(200, { ok: true }); }
    if (m === 'GET') {
      if (u.role === 'admin') return send(200, (await db.prepare('SELECT c.id,c.body,c.created_at,s.name AS student_name,s.phone,t.name AS teacher_name FROM complaints c JOIN users s ON s.id=c.student_id LEFT JOIN users t ON t.id=s.teacher_id ORDER BY c.id DESC').all()));
      if (u.role === 'student') return send(200, (await db.prepare('SELECT id,body,created_at FROM complaints WHERE student_id=? ORDER BY id DESC').all(u.id)));
      return send(403, { error: 'غير مسموح' });
    }
  }
  let mm;
  if (p === '/api/push/key') return send(200, { key: VAPID_PUB });
  if (p === '/api/push/subscribe' && m === 'POST') { const e = (await json(req)).endpoint; if (!/^https:\/\//.test(e || '')) return send(400, { error: 'bad endpoint' }); (await db.prepare('INSERT INTO push_subs(user_id,endpoint) VALUES(?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id').run(u.id, e)); return send(200, { ok: true }); }
  if (p === '/api/exams') {
    if (m === 'GET') {
      let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
      const st = (await db.prepare('SELECT * FROM users WHERE id=?').get(sid));
      if (!canSee(u, st)) return send(403, { error: 'غير مسموح' });
      return send(200, (await db.prepare('SELECT id,month,scope,score,notes,created_at FROM exams WHERE student_id=? ORDER BY id DESC').all(sid)));
    }
    if (m === 'POST' && u.role === 'teacher') {
      const b = await json(req); const st = (await db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.student_id))); const sc = Number(b.score);
      if (!canSee(u, st) || !(sc >= 0 && sc <= 100) || !String(b.scope || '').trim() || !/^\d{4}-\d\d$/.test(b.month || '')) return send(400, { error: 'اكتب المقرر والدرجة (0-100) والشهر' });
      (await db.prepare('INSERT INTO exams(student_id,teacher_id,month,scope,score,notes) VALUES(?,?,?,?,?,?)').run(st.id, u.id, b.month, String(b.scope).slice(0, 200), sc, String(b.notes || '').slice(0, 500))); await notify(st.id); return send(200, { ok: true });
    }
  }
  if (p === '/api/progress' && m === 'GET') {
    let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
    const st = (await db.prepare('SELECT * FROM users WHERE id=?').get(sid));
    if (!canSee(u, st)) return send(403, { error: 'غير مسموح' });
    const rows = (await db.prepare("SELECT surah,from_ayah,to_ayah FROM recitations WHERE student_id=? AND kind='new' AND status='graded' AND grade>=3").all(sid));
    const sets = {}; for (const r of rows) { sets[r.surah] ||= new Set(); for (let a = r.from_ayah; a <= r.to_ayah; a++) sets[r.surah].add(a); }
    const surahs = {}; let total = 0; for (const k in sets) { surahs[k] = [...sets[k]].sort((a, b) => a - b); total += sets[k].size; }
    return send(200, { surahs, total, percent: Math.round(total / 6236 * 1000) / 10 });
  }
  if (p === '/api/mushaf/sync') {
    if (m === 'POST' && u.role === 'teacher') { const b = await json(req); const st = (await db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.student_id))); if (!canSee(u, st)) return send(403, { error: 'غير مسموح' }); await db.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run('mushaf:' + st.id, JSON.stringify({ surah: Number(b.surah) || 1, ayah: Number(b.ayah) || 1, t: Date.now() })); return send(200, { ok: true }); }
    if (m === 'GET' && u.role === 'student') return send(200, JSON.parse((await getSet('mushaf:' + u.id)) || 'null'));
  }
  if (p === '/api/stats' && m === 'GET' && u.role === 'admin') {
    const month = dstr(nowC()).slice(0, 7), one = async (q, ...a) => (await db.prepare(q).get(...a));
    const teachers = [];
    for (const t of (await db.prepare("SELECT id,name FROM users WHERE role='teacher'").all())) {
      const g = await one("SELECT count(DISTINCT s.id) students, round(avg(r.grade),1) avg, sum(r.to_ayah-r.from_ayah+1) ayahs FROM users s LEFT JOIN recitations r ON r.student_id=s.id AND r.status='graded' AND substr(r.graded_at,1,7)=? WHERE s.teacher_id=?", month, t.id);
      const ids = (await db.prepare('SELECT id FROM users WHERE teacher_id=?').all(t.id)).map(x => x.id); let tot = 0, pr = 0;
      for (const id of ids) for (const a of (await attendanceFor(id, month))) if (a.status !== 'upcoming') { tot++; if (a.status === 'present' || a.status === 'late' || a.status === 'excused') pr++; }
      teachers.push({ name: t.name, students: g.students, avg: g.avg, ayahs: g.ayahs || 0, attendance: tot ? Math.round(pr / tot * 100) : null });
    }
    const months = []; const d0 = nowC(); for (let i = 5; i >= 0; i--) { const d = new Date(d0.getFullYear(), d0.getMonth() - i, 1); const k = dstr(d).slice(0, 7); months.push({ month: k, revenue: (await one('SELECT coalesce(sum(amount),0) v FROM payments WHERE period=?', k)).v }); }
    const sids = (await db.prepare("SELECT id FROM users WHERE role='student'").all()); let at = 0, ap = 0;
    for (const x of sids) for (const a of (await attendanceFor(x.id, month))) if (a.status !== 'upcoming') { at++; if (a.status !== 'absent') ap++; }
    const unpaid = (await db.prepare("SELECT s.name FROM users s WHERE s.role='student' AND NOT EXISTS(SELECT 1 FROM payments p WHERE p.student_id=s.id AND p.period=?)").all(month)).map(x => x.name);
    return send(200, {
      month, teachers_count: teachers.length, students_count: sids.length,
      active_students: (await one("SELECT count(DISTINCT student_id) v FROM recitations WHERE status='graded' AND substr(graded_at,1,7)=?", month)).v,
      avg_grade: (await one("SELECT round(avg(grade),1) v FROM recitations WHERE status='graded' AND substr(graded_at,1,7)=?", month)).v,
      avg_exam: (await one('SELECT round(avg(score),1) v FROM exams WHERE month=?', month)).v,
      ayahs_month: (await one("SELECT coalesce(sum(to_ayah-from_ayah+1),0) v FROM recitations WHERE status='graded' AND kind='new' AND substr(graded_at,1,7)=?", month)).v,
      attendance_rate: at ? Math.round(ap / at * 100) : null, revenue_month: months[5].revenue, revenue_total: (await one('SELECT coalesce(sum(amount),0) v FROM payments')).v,
      months, teachers, unpaid, complaints: (await one('SELECT count(*) v FROM complaints')).v });
  }
  if (p === '/api/honor' && m === 'GET') {
    const month = /^\d{4}-\d\d$/.test(url.searchParams.get('month') || '') ? url.searchParams.get('month') : dstr(nowC()).slice(0, 7);
    const rows = (await db.prepare("SELECT s.id sid, s.name sname, t.id tid, t.name tname, sum((r.to_ayah-r.from_ayah+1)*(r.grade+r.tajweed)/10.0) pts, sum(r.to_ayah-r.from_ayah+1) ay FROM recitations r JOIN users s ON s.id=r.student_id JOIN users t ON t.id=s.teacher_id WHERE r.status='graded' AND substr(r.graded_at,1,7)=? GROUP BY s.id").all(month));
    const best = {}; for (const r of rows) if (!best[r.tid] || r.pts > best[r.tid].pts) best[r.tid] = r;
    return send(200, { month, board: Object.values(best).map(r => ({ teacher: r.tname, student: r.sname, points: Math.round(r.pts * 10) / 10, ayahs: r.ay })).sort((a, b) => b.points - a.points) });
  }
  if (p === '/api/classes') {
    if (m === 'GET') {
      let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
      const st = (await db.prepare('SELECT * FROM users WHERE id=?').get(sid));
      if (!canSee(u, st)) return send(403, { error: 'غير مسموح' });
      return send(200, (await db.prepare('SELECT id,weekday,at,note FROM classes WHERE student_id=? ORDER BY weekday,at').all(sid)));
    }
    if (m === 'POST' && u.role === 'teacher') {
      const b = await json(req); const st = (await db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.student_id))); const wd = Number(b.weekday);
      if (!canSee(u, st) || !(wd >= 0 && wd <= 6) || !/^\d\d:\d\d$/.test(b.at || '')) return send(400, { error: 'اختر اليوم والوقت' });
      (await db.prepare('INSERT INTO classes(student_id,teacher_id,weekday,at,note,created_day) VALUES(?,?,?,?,?,?)').run(st.id, u.id, wd, b.at, String(b.note || '').slice(0, 100), dstr(nowC()))); return send(200, { ok: true });
    }
  }
  if ((mm = p.match(/^\/api\/classes\/(\d+)$/)) && m === 'DELETE' && u.role === 'teacher') { (await db.prepare('DELETE FROM classes WHERE id=? AND teacher_id=?').run(Number(mm[1]), u.id)); return send(200, { ok: true }); }
  if (p === '/api/attendance') {
    if (m === 'GET') {
      let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
      const st = (await db.prepare('SELECT * FROM users WHERE id=?').get(sid));
      if (!canSee(u, st)) return send(403, { error: 'غير مسموح' });
      const month = /^\d{4}-\d\d$/.test(url.searchParams.get('month') || '') ? url.searchParams.get('month') : dstr(nowC()).slice(0, 7);
      return send(200, (await attendanceFor(sid, month)));
    }
    if (m === 'POST' && u.role === 'teacher') {
      const b = await json(req); const c = (await db.prepare('SELECT * FROM classes WHERE id=? AND teacher_id=?').get(Number(b.class_id), u.id));
      if (!c || !/^\d{4}-\d\d-\d\d$/.test(b.day || '') || !['present', 'late', 'absent', 'excused'].includes(b.status)) return send(400, { error: 'بيانات غير صحيحة' });
      (await db.prepare('INSERT INTO attendance(class_id,student_id,day,status,auto) VALUES(?,?,?,?,0) ON CONFLICT(class_id,day) DO UPDATE SET status=excluded.status, auto=0').run(c.id, c.student_id, b.day, b.status));
      return send(200, { ok: true });
    }
  }
  if (p === '/api/report' && m === 'GET') {
    let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
    const st = (await db.prepare('SELECT * FROM users WHERE id=?').get(sid));
    if (!canSee(u, st)) return send(403, { error: 'غير مسموح' });
    const month = /^\d{4}-\d\d$/.test(url.searchParams.get('month') || '') ? url.searchParams.get('month') : nowC().toISOString().slice(0, 7);
    const rs = (await db.prepare("SELECT surah,from_ayah,to_ayah,kind,status,grade,tajweed,notes,created_at FROM recitations WHERE student_id=? AND substr(created_at,1,7)=? ORDER BY id").all(sid, month));
    const g = rs.filter(r => r.status === 'graded'); const avg = (k) => g.length ? Math.round(g.reduce((a, r) => a + r[k], 0) / g.length * 10) / 10 : null;
    const ay = (k) => g.filter(r => r.kind === k).reduce((a, r) => a + r.to_ayah - r.from_ayah + 1, 0);
    const teacher = st.teacher_id ? (await db.prepare('SELECT name FROM users WHERE id=?').get(st.teacher_id))?.name : '';
    return send(200, { student: st.name, teacher, phone: st.phone, month, assigned: rs.length, graded: g.length, avg_hifz: avg('grade'), avg_tajweed: avg('tajweed'), new_ayahs: ay('new'), review_ayahs: ay('review'), exams: (await db.prepare('SELECT scope,score,notes FROM exams WHERE student_id=? AND month=? ORDER BY id').all(sid, month)), attendance: await (async () => { const a = (await attendanceFor(sid, month)).filter(x => x.status !== 'upcoming'); return { total: a.length, present: a.filter(x => x.status === 'present').length, late: a.filter(x => x.status === 'late').length, absent: a.filter(x => x.status === 'absent').length, excused: a.filter(x => x.status === 'excused').length }; })(), items: g });
  }
  
  if (p === '/api/recitations' && m === 'GET') {
    let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
    const s = (await db.prepare('SELECT * FROM users WHERE id=?').get(sid));
    if (!canSee(u, s)) return send(403, { error: 'غير مسموح' });
    return send(200, (await db.prepare('SELECT id,student_id,surah,from_ayah,to_ayah,kind,status,grade,tajweed,notes,created_at,graded_at FROM recitations WHERE student_id=? ORDER BY id DESC').all(sid)));
  }
  if (p === '/api/recitations' && m === 'POST' && u.role === 'teacher') {
    const b = await json(req); const s = (await db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.student_id)));
    if (!canSee(u, s)) return send(403, { error: 'مش طالبك' });
    const sur = Number(b.surah), f = Number(b.from_ayah), t = Number(b.to_ayah);
    if (!(sur >= 1 && sur <= 114) || !(f >= 1 && t >= f && t <= AYAHS[sur - 1])) return send(400, { error: 'رقم السورة أو الآيات غير صحيح' });
    const kind = b.kind === 'review' ? 'review' : 'new';
    (await db.prepare('INSERT INTO recitations(student_id,teacher_id,surah,from_ayah,to_ayah,kind) VALUES(?,?,?,?,?,?)').run(s.id, u.id, sur, f, t, kind)); await notify(s.id);
    return send(200, { ok: true });
  }
  if ((mm = p.match(/^\/api\/recitations\/(\d+)\/(grade)$/))) {
    const r = (await db.prepare('SELECT * FROM recitations WHERE id=?').get(Number(mm[1])));
    const s = r && (await db.prepare('SELECT * FROM users WHERE id=?').get(r.student_id));
    if (!r || !canSee(u, s)) return send(403, { error: 'غير مسموح' });
    if (mm[2] === 'grade' && m === 'POST' && u.role === 'teacher') {
      const b = await json(req); const g = Number(b.grade), t = Number(b.tajweed);
      if (!(g >= 1 && g <= 5) || !(t >= 1 && t <= 5)) return send(400, { error: 'التقييم من 1 إلى 5' });
      (await db.prepare("UPDATE recitations SET grade=?, tajweed=?, notes=?, status='graded', graded_at=CURRENT_TIMESTAMP WHERE id=?").run(g, t, String(b.notes || '').slice(0, 1000), r.id)); await notify(r.student_id);
      return send(200, { ok: true });
    }
  }
  if (p === '/api/video' && m === 'GET') {
    const sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
    const s = (await db.prepare('SELECT * FROM users WHERE id=?').get(sid));
    if (!canSee(u, s)) return send(403, { error: 'غير مسموح' });
    await markJoin(u);
    return send(200, { domain: JITSI(), room: await roomFor(sid), name: u.name, student: s.name });
  }
  return send(404, { error: 'غير موجود' });
}
export default {
  async fetch(req, env, ctx) {
    ENV = env;
    try {
      const url = new URL(req.url);
      if (url.pathname.startsWith('/api/')) { ready ||= init().catch(e => { ready = null; throw e; }); await ready; return await api(req, url); }
      const r = await env.ASSETS.fetch(req), h = new Headers(r.headers);
      h.set('Permissions-Policy', 'camera=*, microphone=*');
      return new Response(r.body, { status: r.status, headers: h });
    } catch (e) { console.error(e && e.stack || e); return send(500, { error: 'خطأ في الخادم' }); }
  },
  async scheduled(event, env, ctx) { ENV = env; ready ||= init().catch(e => { ready = null; throw e; }); await ready; await reminders(); }
};
