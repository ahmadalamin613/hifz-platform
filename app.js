// منصة تحفيظ القرآن - app (DB provided by server.js)
process.env.TZ = process.env.TZ || 'Africa/Cairo';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const db = global.__db;

const cleanPhone = (v) => String(v || '').replace(/[^0-9+]/g, '').slice(0, 20);
const AL = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const genCode = (prefix) => { for (;;) { let s = ''; for (const b of crypto.randomBytes(6)) s += AL[b % AL.length]; const c = prefix + '-' + s; if (!db.prepare('SELECT 1 FROM users WHERE code=?').get(c)) return c; } };
const getSet = (k) => db.prepare('SELECT v FROM settings WHERE k=?').get(k)?.v;
if (!getSet('secret')) db.prepare('INSERT INTO settings VALUES(?,?)').run('secret', crypto.randomBytes(24).toString('hex'));
const SECRET = getSet('secret');
if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
  const code = process.env.ADMIN_CODE || genCode('A');
  db.prepare('INSERT INTO users(code,role,name) VALUES(?,?,?)').run(code, 'admin', 'الإدارة');
  console.log('\n=== كود الإدارة الأول (احفظه): ' + code + ' ===\n');
}
const JITSI = process.env.JITSI_DOMAIN || 'meet.jit.si';
const roomFor = (sid) => 'QuranHifz-' + crypto.createHmac('sha256', SECRET).update('room' + sid).digest('hex').slice(0, 20);


const pad = (n) => String(n).padStart(2, '0');
const dstr = (d) => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
function attendanceFor(sid, month) {
  const cls = db.prepare('SELECT * FROM classes WHERE student_id=?').all(sid);
  const rec = db.prepare("SELECT * FROM attendance WHERE student_id=? AND substr(day,1,7)=?").all(sid, month);
  const out = [], now = new Date(), [Y, M] = month.split('-').map(Number), last = new Date(Y, M, 0).getDate();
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
function markJoin(u) {
  if (u.role !== 'student') return;
  const now = new Date(), day = dstr(now);
  for (const c of db.prepare('SELECT * FROM classes WHERE student_id=? AND weekday=?').all(u.id, now.getDay())) {
    const [h, mi] = c.at.split(':').map(Number), diff = (now - new Date(now.getFullYear(), now.getMonth(), now.getDate(), h, mi)) / 60000;
    if (diff >= -30 && diff <= 90) db.prepare('INSERT OR IGNORE INTO attendance(class_id,student_id,day,status,joined_at) VALUES(?,?,?,?,?)').run(c.id, u.id, day, diff > 10 ? 'late' : 'present', pad(now.getHours()) + ':' + pad(now.getMinutes()));
  }
}

// ---- Web Push (VAPID, payload-less: the service worker shows a generic notice) ----
const b64u = (b) => Buffer.from(b).toString('base64url');
if (!getSet('vapid_priv')) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  db.prepare('INSERT INTO settings VALUES(?,?)').run('vapid_priv', privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const j = publicKey.export({ format: 'jwk' });
  db.prepare('INSERT INTO settings VALUES(?,?)').run('vapid_pub', b64u(Buffer.concat([Buffer.from([4]), Buffer.from(j.x, 'base64url'), Buffer.from(j.y, 'base64url')])));
}
const VAPID_PUB = getSet('vapid_pub'), VAPID_PRIV = crypto.createPrivateKey(getSet('vapid_priv'));
function vapidAuth(endpoint) {
  const aud = new URL(endpoint).origin, exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' })), pl = b64u(JSON.stringify({ aud, exp, sub: process.env.VAPID_SUBJECT || 'mailto:admin@example.com' }));
  const sig = crypto.sign('sha256', Buffer.from(head + '.' + pl), { key: VAPID_PRIV, dsaEncoding: 'ieee-p1363' });
  return 'vapid t=' + head + '.' + pl + '.' + b64u(sig) + ', k=' + VAPID_PUB;
}
async function notify(userId) {
  for (const sub of db.prepare('SELECT * FROM push_subs WHERE user_id=?').all(userId)) {
    try {
      const r = await fetch(sub.endpoint, { method: 'POST', headers: { Authorization: vapidAuth(sub.endpoint), TTL: '3600', Urgency: 'high', 'Content-Length': '0' } });
      if (r.status === 404 || r.status === 410) db.prepare('DELETE FROM push_subs WHERE id=?').run(sub.id);
    } catch {}
  }
}
setInterval(() => { // class reminders, even when the site is closed
  const now = new Date();
  for (const c of db.prepare('SELECT * FROM classes WHERE weekday=?').all(now.getDay())) {
    const [h, mi] = c.at.split(':').map(Number), diff = (new Date(now.getFullYear(), now.getMonth(), now.getDate(), h, mi) - now) / 60000, day = dstr(now);
    if (diff <= 15 && diff > 0 && !db.prepare('SELECT 1 FROM reminded WHERE class_id=? AND day=?').get(c.id, day)) { db.prepare('INSERT INTO reminded VALUES(?,?)').run(c.id, day); notify(c.student_id); notify(c.teacher_id); }
  }
}, 60000);
const mushafSync = new Map(); // student_id -> {surah, ayah, t}
const send = (res, code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(b); };
const body = (req, limit = 6e6) => new Promise((ok, no) => { const ch = []; let n = 0; req.on('data', d => { n += d.length; if (n > limit) { no(new Error('too big')); req.destroy(); } else ch.push(d); }); req.on('end', () => ok(Buffer.concat(ch))); });
const json = async (req) => { const b = await body(req, 1e5); try { return JSON.parse(b.toString() || '{}'); } catch { return {}; } };
const authUser = (req, url) => { const t = (req.headers.authorization || '').replace('Bearer ', '') || url.searchParams.get('token'); if (!t) return null; return db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?').get(t) || null; };
const pub = (u) => ({ id: u.id, name: u.name, role: u.role, code: u.code, teacher_id: u.teacher_id, phone: u.phone });
const attempts = new Map();
const AYAHS = [7,286,200,176,120,165,206,75,129,109,123,111,43,52,99,128,111,110,98,135,112,78,118,64,77,227,93,88,69,60,34,30,73,54,45,83,182,88,75,85,54,53,89,59,37,35,38,29,18,45,60,49,62,55,78,96,29,22,24,13,14,11,11,18,12,12,30,52,52,44,28,28,20,56,40,31,50,40,46,42,29,19,36,25,22,17,19,26,30,20,15,21,11,8,8,19,5,8,8,11,11,8,3,9,5,4,7,3,6,3,5,4,5,6];

function canSee(u, student) { if (!student || student.role !== 'student') return false; return u.role === 'admin' || (u.role === 'teacher' && student.teacher_id === u.id) || (u.role === 'student' && u.id === student.id); }

async function api(req, res, url) {
  const p = url.pathname, m = req.method;
  if (p === '/api/login' && m === 'POST') {
    const ip = req.socket.remoteAddress, a = attempts.get(ip) || { n: 0, t: Date.now() };
    if (Date.now() - a.t > 6e5) { a.n = 0; a.t = Date.now(); }
    if (a.n >= 10) return send(res, 429, { error: 'محاولات كثيرة، حاول بعد شوية' });
    const { code } = await json(req);
    const u = db.prepare('SELECT * FROM users WHERE code=?').get(String(code || '').trim().toUpperCase());
    if (!u) { a.n++; attempts.set(ip, a); return send(res, 401, { error: 'الكود غير صحيح' }); }
    const token = crypto.randomBytes(24).toString('hex');
    db.prepare('INSERT INTO sessions(token,user_id) VALUES(?,?)').run(token, u.id);
    return send(res, 200, { token, user: pub(u) });
  }
  const u = authUser(req, url);
  if (!u) return send(res, 401, { error: 'سجّل الدخول' });
  if (p === '/api/me') return send(res, 200, { user: pub(u) });
  if (p === '/api/logout' && m === 'POST') { db.prepare('DELETE FROM sessions WHERE user_id=?').run(u.id); return send(res, 200, { ok: true }); }

  if (p === '/api/teachers' && u.role === 'admin') {
    if (m === 'GET') return send(res, 200, db.prepare("SELECT t.id,t.name,t.code,t.phone,(SELECT count(*) FROM users s WHERE s.teacher_id=t.id) AS students FROM users t WHERE t.role='teacher' ORDER BY t.id DESC").all());
    if (m === 'POST') { const { name, phone } = await json(req); if (!name?.trim()) return send(res, 400, { error: 'اكتب الاسم' }); const code = genCode('T'); db.prepare('INSERT INTO users(code,role,name,phone) VALUES(?,?,?,?)').run(code, 'teacher', name.trim().slice(0, 80), cleanPhone(phone)); return send(res, 200, { name, code }); }
  }
  if (p === '/api/students') {
    if (m === 'GET') {
      const q = u.role === 'admin' ? "SELECT s.id,s.name,s.code,s.phone,s.teacher_id,t.name AS teacher_name FROM users s LEFT JOIN users t ON t.id=s.teacher_id WHERE s.role='student' ORDER BY s.id DESC"
        : u.role === 'teacher' ? "SELECT s.id,s.name,s.code,s.phone,s.teacher_id,'' AS teacher_name FROM users s WHERE s.role='student' AND s.teacher_id=? ORDER BY s.id DESC" : null;
      if (!q) return send(res, 403, { error: 'غير مسموح' });
      const rows = u.role === 'teacher' ? db.prepare(q).all(u.id) : db.prepare(q).all();
      for (const r of rows) { const s = db.prepare("SELECT count(*) c, round(avg(grade),1) g, sum(status='assigned') pend FROM recitations WHERE student_id=?").get(r.id); r.sessions = s.c; r.avg = s.g; r.pending = s.pend || 0; }
      return send(res, 200, rows);
    }
    if (m === 'POST' && u.role === 'teacher') { const { name, phone } = await json(req); if (!name?.trim()) return send(res, 400, { error: 'اكتب الاسم' }); const code = genCode('S'); db.prepare('INSERT INTO users(code,role,name,teacher_id,phone) VALUES(?,?,?,?,?)').run(code, 'student', name.trim().slice(0, 80), u.id, cleanPhone(phone)); return send(res, 200, { name, code }); }
  }
  if (p === '/api/payments') {
    if (m === 'GET') {
      if (u.role === 'teacher') return send(res, 403, { error: 'غير مسموح' });
      const q = "SELECT p.id,p.student_id,s.name AS student_name,p.amount,p.period,p.method,p.note,p.created_at FROM payments p JOIN users s ON s.id=p.student_id";
      return send(res, 200, u.role === 'admin' ? db.prepare(q + ' ORDER BY p.id DESC').all() : db.prepare(q + ' WHERE p.student_id=? ORDER BY p.id DESC').all(u.id));
    }
    if (m === 'POST' && u.role === 'admin') {
      const b = await json(req); const st = db.prepare("SELECT * FROM users WHERE id=? AND role='student'").get(Number(b.student_id)); const amt = Number(b.amount);
      if (!st || !(amt > 0) || !String(b.period || '').trim()) return send(res, 400, { error: 'اختر الطالب واكتب المبلغ والشهر' });
      db.prepare('INSERT INTO payments(student_id,amount,period,method,note) VALUES(?,?,?,?,?)').run(st.id, amt, String(b.period).slice(0, 30), String(b.method || '').slice(0, 30), String(b.note || '').slice(0, 300));
      return send(res, 200, { ok: true });
    }
  }
  const canChat = (a, b) => a && b && a.id !== b.id && ((a.role === 'student' && b.id === a.teacher_id) || (b.role === 'student' && a.id === b.teacher_id) || (a.role === 'teacher' && b.role === 'admin') || (a.role === 'admin' && b.role === 'teacher') || (a.role === 'student' && b.role === 'admin') || (a.role === 'admin' && b.role === 'student'));
  if (p === '/api/contact' && m === 'GET') { const a = db.prepare("SELECT id,name,phone FROM users WHERE role='admin' ORDER BY id LIMIT 1").get(); return send(res, 200, a || {}); }
  if (p === '/api/contact' && m === 'POST' && u.role === 'admin') { db.prepare('UPDATE users SET phone=? WHERE id=?').run(cleanPhone((await json(req)).phone), u.id); return send(res, 200, { ok: true }); }
  if (p === '/api/chat/contacts') {
    const all = db.prepare('SELECT id,name,role,teacher_id FROM users WHERE id<>?').all(u.id).filter(x => canChat(u, x));
    return send(res, 200, all.map(x => ({ id: x.id, name: x.name, role: x.role, unread: db.prepare('SELECT count(*) c FROM messages WHERE from_id=? AND to_id=? AND read=0').get(x.id, u.id)?.c || 0 })));
  }
  if (p === '/api/chat' && m === 'GET') {
    const o = db.prepare('SELECT * FROM users WHERE id=?').get(Number(url.searchParams.get('with')));
    if (!canChat(u, o)) return send(res, 403, { error: 'غير مسموح' });
    db.prepare('UPDATE messages SET read=1 WHERE from_id=? AND to_id=?').run(o.id, u.id);
    return send(res, 200, db.prepare('SELECT id,from_id,body,created_at FROM messages WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?) ORDER BY id DESC LIMIT 200').all(u.id, o.id, o.id, u.id).reverse());
  }
  if (p === '/api/chat' && m === 'POST') {
    const b = await json(req); const o = db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.to)); const t = String(b.body || '').trim();
    if (!canChat(u, o)) return send(res, 403, { error: 'غير مسموح' });
    if (!t) return send(res, 400, { error: 'اكتب رسالة' });
    db.prepare('INSERT INTO messages(from_id,to_id,body) VALUES(?,?,?)').run(u.id, o.id, t.slice(0, 2000)); notify(o.id); return send(res, 200, { ok: true });
  }
  if (p === '/api/complaints') {
    if (m === 'POST' && u.role === 'student') { const t = String((await json(req)).body || '').trim(); if (!t) return send(res, 400, { error: 'اكتب الشكوى' }); db.prepare('INSERT INTO complaints(student_id,body) VALUES(?,?)').run(u.id, t.slice(0, 2000)); for (const a of db.prepare("SELECT id FROM users WHERE role='admin'").all()) notify(a.id); return send(res, 200, { ok: true }); }
    if (m === 'GET') {
      if (u.role === 'admin') return send(res, 200, db.prepare('SELECT c.id,c.body,c.created_at,s.name AS student_name,s.phone,t.name AS teacher_name FROM complaints c JOIN users s ON s.id=c.student_id LEFT JOIN users t ON t.id=s.teacher_id ORDER BY c.id DESC').all());
      if (u.role === 'student') return send(res, 200, db.prepare('SELECT id,body,created_at FROM complaints WHERE student_id=? ORDER BY id DESC').all(u.id));
      return send(res, 403, { error: 'غير مسموح' });
    }
  }
  let mm;
  if (p === '/api/push/key') return send(res, 200, { key: VAPID_PUB });
  if (p === '/api/push/subscribe' && m === 'POST') { const e = (await json(req)).endpoint; if (!/^https:\/\//.test(e || '')) return send(res, 400, { error: 'bad endpoint' }); db.prepare('INSERT INTO push_subs(user_id,endpoint) VALUES(?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id').run(u.id, e); return send(res, 200, { ok: true }); }
  if (p === '/api/exams') {
    if (m === 'GET') {
      let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
      const st = db.prepare('SELECT * FROM users WHERE id=?').get(sid);
      if (!canSee(u, st)) return send(res, 403, { error: 'غير مسموح' });
      return send(res, 200, db.prepare('SELECT id,month,scope,score,notes,created_at FROM exams WHERE student_id=? ORDER BY id DESC').all(sid));
    }
    if (m === 'POST' && u.role === 'teacher') {
      const b = await json(req); const st = db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.student_id)); const sc = Number(b.score);
      if (!canSee(u, st) || !(sc >= 0 && sc <= 100) || !String(b.scope || '').trim() || !/^\d{4}-\d\d$/.test(b.month || '')) return send(res, 400, { error: 'اكتب المقرر والدرجة (0-100) والشهر' });
      db.prepare('INSERT INTO exams(student_id,teacher_id,month,scope,score,notes) VALUES(?,?,?,?,?,?)').run(st.id, u.id, b.month, String(b.scope).slice(0, 200), sc, String(b.notes || '').slice(0, 500)); notify(st.id); return send(res, 200, { ok: true });
    }
  }
  if (p === '/api/progress' && m === 'GET') {
    let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
    const st = db.prepare('SELECT * FROM users WHERE id=?').get(sid);
    if (!canSee(u, st)) return send(res, 403, { error: 'غير مسموح' });
    const rows = db.prepare("SELECT surah,from_ayah,to_ayah FROM recitations WHERE student_id=? AND kind='new' AND status='graded' AND grade>=3").all(sid);
    const sets = {}; for (const r of rows) { sets[r.surah] ||= new Set(); for (let a = r.from_ayah; a <= r.to_ayah; a++) sets[r.surah].add(a); }
    const surahs = {}; let total = 0; for (const k in sets) { surahs[k] = [...sets[k]].sort((a, b) => a - b); total += sets[k].size; }
    return send(res, 200, { surahs, total, percent: Math.round(total / 6236 * 1000) / 10 });
  }
  if (p === '/api/mushaf/sync') {
    if (m === 'POST' && u.role === 'teacher') { const b = await json(req); const st = db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.student_id)); if (!canSee(u, st)) return send(res, 403, { error: 'غير مسموح' }); mushafSync.set(st.id, { surah: Number(b.surah) || 1, ayah: Number(b.ayah) || 1, t: Date.now() }); return send(res, 200, { ok: true }); }
    if (m === 'GET' && u.role === 'student') return send(res, 200, mushafSync.get(u.id) || null);
  }
  if (p === '/api/stats' && m === 'GET' && u.role === 'admin') {
    const month = dstr(new Date()).slice(0, 7), one = (q, ...a) => db.prepare(q).get(...a);
    const teachers = db.prepare("SELECT id,name FROM users WHERE role='teacher'").all().map(t => {
      const g = one("SELECT count(DISTINCT s.id) students, round(avg(r.grade),1) avg, sum(r.to_ayah-r.from_ayah+1) ayahs FROM users s LEFT JOIN recitations r ON r.student_id=s.id AND r.status='graded' AND substr(r.graded_at,1,7)=? WHERE s.teacher_id=?", month, t.id);
      const ids = db.prepare('SELECT id FROM users WHERE teacher_id=?').all(t.id).map(x => x.id); let tot = 0, pr = 0;
      for (const id of ids) for (const a of attendanceFor(id, month)) if (a.status !== 'upcoming') { tot++; if (a.status === 'present' || a.status === 'late' || a.status === 'excused') pr++; }
      return { name: t.name, students: g.students, avg: g.avg, ayahs: g.ayahs || 0, attendance: tot ? Math.round(pr / tot * 100) : null };
    });
    const months = []; const d0 = new Date(); for (let i = 5; i >= 0; i--) { const d = new Date(d0.getFullYear(), d0.getMonth() - i, 1); const k = dstr(d).slice(0, 7); months.push({ month: k, revenue: one('SELECT coalesce(sum(amount),0) v FROM payments WHERE period=?', k).v }); }
    const sids = db.prepare("SELECT id FROM users WHERE role='student'").all(); let at = 0, ap = 0;
    for (const x of sids) for (const a of attendanceFor(x.id, month)) if (a.status !== 'upcoming') { at++; if (a.status !== 'absent') ap++; }
    const unpaid = db.prepare("SELECT s.name FROM users s WHERE s.role='student' AND NOT EXISTS(SELECT 1 FROM payments p WHERE p.student_id=s.id AND p.period=?)").all(month).map(x => x.name);
    return send(res, 200, {
      month, teachers_count: teachers.length, students_count: sids.length,
      active_students: one("SELECT count(DISTINCT student_id) v FROM recitations WHERE status='graded' AND substr(graded_at,1,7)=?", month).v,
      avg_grade: one("SELECT round(avg(grade),1) v FROM recitations WHERE status='graded' AND substr(graded_at,1,7)=?", month).v,
      avg_exam: one('SELECT round(avg(score),1) v FROM exams WHERE month=?', month).v,
      ayahs_month: one("SELECT coalesce(sum(to_ayah-from_ayah+1),0) v FROM recitations WHERE status='graded' AND kind='new' AND substr(graded_at,1,7)=?", month).v,
      attendance_rate: at ? Math.round(ap / at * 100) : null, revenue_month: months[5].revenue, revenue_total: one('SELECT coalesce(sum(amount),0) v FROM payments').v,
      months, teachers, unpaid, complaints: one('SELECT count(*) v FROM complaints').v });
  }
  if (p === '/api/honor' && m === 'GET') {
    const month = /^\d{4}-\d\d$/.test(url.searchParams.get('month') || '') ? url.searchParams.get('month') : dstr(new Date()).slice(0, 7);
    const rows = db.prepare("SELECT s.id sid, s.name sname, t.id tid, t.name tname, sum((r.to_ayah-r.from_ayah+1)*(r.grade+r.tajweed)/10.0) pts, sum(r.to_ayah-r.from_ayah+1) ay FROM recitations r JOIN users s ON s.id=r.student_id JOIN users t ON t.id=s.teacher_id WHERE r.status='graded' AND substr(r.graded_at,1,7)=? GROUP BY s.id").all(month);
    const best = {}; for (const r of rows) if (!best[r.tid] || r.pts > best[r.tid].pts) best[r.tid] = r;
    return send(res, 200, { month, board: Object.values(best).map(r => ({ teacher: r.tname, student: r.sname, points: Math.round(r.pts * 10) / 10, ayahs: r.ay })).sort((a, b) => b.points - a.points) });
  }
  if (p === '/api/classes') {
    if (m === 'GET') {
      let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
      const st = db.prepare('SELECT * FROM users WHERE id=?').get(sid);
      if (!canSee(u, st)) return send(res, 403, { error: 'غير مسموح' });
      return send(res, 200, db.prepare('SELECT id,weekday,at,note FROM classes WHERE student_id=? ORDER BY weekday,at').all(sid));
    }
    if (m === 'POST' && u.role === 'teacher') {
      const b = await json(req); const st = db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.student_id)); const wd = Number(b.weekday);
      if (!canSee(u, st) || !(wd >= 0 && wd <= 6) || !/^\d\d:\d\d$/.test(b.at || '')) return send(res, 400, { error: 'اختر اليوم والوقت' });
      db.prepare('INSERT INTO classes(student_id,teacher_id,weekday,at,note) VALUES(?,?,?,?,?)').run(st.id, u.id, wd, b.at, String(b.note || '').slice(0, 100)); return send(res, 200, { ok: true });
    }
  }
  if ((mm = p.match(/^\/api\/classes\/(\d+)$/)) && m === 'DELETE' && u.role === 'teacher') { db.prepare('DELETE FROM classes WHERE id=? AND teacher_id=?').run(Number(mm[1]), u.id); return send(res, 200, { ok: true }); }
  if (p === '/api/attendance') {
    if (m === 'GET') {
      let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
      const st = db.prepare('SELECT * FROM users WHERE id=?').get(sid);
      if (!canSee(u, st)) return send(res, 403, { error: 'غير مسموح' });
      const month = /^\d{4}-\d\d$/.test(url.searchParams.get('month') || '') ? url.searchParams.get('month') : dstr(new Date()).slice(0, 7);
      return send(res, 200, attendanceFor(sid, month));
    }
    if (m === 'POST' && u.role === 'teacher') {
      const b = await json(req); const c = db.prepare('SELECT * FROM classes WHERE id=? AND teacher_id=?').get(Number(b.class_id), u.id);
      if (!c || !/^\d{4}-\d\d-\d\d$/.test(b.day || '') || !['present', 'late', 'absent', 'excused'].includes(b.status)) return send(res, 400, { error: 'بيانات غير صحيحة' });
      db.prepare('INSERT INTO attendance(class_id,student_id,day,status,auto) VALUES(?,?,?,?,0) ON CONFLICT(class_id,day) DO UPDATE SET status=excluded.status, auto=0').run(c.id, c.student_id, b.day, b.status);
      return send(res, 200, { ok: true });
    }
  }
  if (p === '/api/report' && m === 'GET') {
    let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
    const st = db.prepare('SELECT * FROM users WHERE id=?').get(sid);
    if (!canSee(u, st)) return send(res, 403, { error: 'غير مسموح' });
    const month = /^\d{4}-\d\d$/.test(url.searchParams.get('month') || '') ? url.searchParams.get('month') : new Date().toISOString().slice(0, 7);
    const rs = db.prepare("SELECT surah,from_ayah,to_ayah,kind,status,grade,tajweed,notes,created_at FROM recitations WHERE student_id=? AND substr(created_at,1,7)=? ORDER BY id").all(sid, month);
    const g = rs.filter(r => r.status === 'graded'); const avg = (k) => g.length ? Math.round(g.reduce((a, r) => a + r[k], 0) / g.length * 10) / 10 : null;
    const ay = (k) => g.filter(r => r.kind === k).reduce((a, r) => a + r.to_ayah - r.from_ayah + 1, 0);
    const teacher = st.teacher_id ? db.prepare('SELECT name FROM users WHERE id=?').get(st.teacher_id)?.name : '';
    return send(res, 200, { student: st.name, teacher, phone: st.phone, month, assigned: rs.length, graded: g.length, avg_hifz: avg('grade'), avg_tajweed: avg('tajweed'), new_ayahs: ay('new'), review_ayahs: ay('review'), exams: db.prepare('SELECT scope,score,notes FROM exams WHERE student_id=? AND month=? ORDER BY id').all(sid, month), attendance: (() => { const a = attendanceFor(sid, month).filter(x => x.status !== 'upcoming'); return { total: a.length, present: a.filter(x => x.status === 'present').length, late: a.filter(x => x.status === 'late').length, absent: a.filter(x => x.status === 'absent').length, excused: a.filter(x => x.status === 'excused').length }; })(), items: g });
  }
  
  if (p === '/api/recitations' && m === 'GET') {
    let sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
    const s = db.prepare('SELECT * FROM users WHERE id=?').get(sid);
    if (!canSee(u, s)) return send(res, 403, { error: 'غير مسموح' });
    return send(res, 200, db.prepare('SELECT id,student_id,surah,from_ayah,to_ayah,kind,status,grade,tajweed,notes,audio IS NOT NULL AS has_audio,created_at,graded_at FROM recitations WHERE student_id=? ORDER BY id DESC').all(sid));
  }
  if (p === '/api/recitations' && m === 'POST' && u.role === 'teacher') {
    const b = await json(req); const s = db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.student_id));
    if (!canSee(u, s)) return send(res, 403, { error: 'مش طالبك' });
    const sur = Number(b.surah), f = Number(b.from_ayah), t = Number(b.to_ayah);
    if (!(sur >= 1 && sur <= 114) || !(f >= 1 && t >= f && t <= AYAHS[sur - 1])) return send(res, 400, { error: 'رقم السورة أو الآيات غير صحيح' });
    const kind = b.kind === 'review' ? 'review' : 'new';
    db.prepare('INSERT INTO recitations(student_id,teacher_id,surah,from_ayah,to_ayah,kind) VALUES(?,?,?,?,?,?)').run(s.id, u.id, sur, f, t, kind); notify(s.id);
    return send(res, 200, { ok: true });
  }
  if ((mm = p.match(/^\/api\/recitations\/(\d+)\/(audio|grade)$/))) {
    const r = db.prepare('SELECT * FROM recitations WHERE id=?').get(Number(mm[1]));
    const s = r && db.prepare('SELECT * FROM users WHERE id=?').get(r.student_id);
    if (!r || !canSee(u, s)) return send(res, 403, { error: 'غير مسموح' });
    if (mm[2] === 'audio' && m === 'POST' && u.role === 'student') {
      const buf = await body(req, 5e6); if (!buf.length) return send(res, 400, { error: 'تسجيل فاضي' });
      for (const _ of [0]) notify(r.teacher_id);
      db.prepare("UPDATE recitations SET audio=?, audio_type=?, status=CASE WHEN status='assigned' THEN 'submitted' ELSE status END WHERE id=?").run(buf, (req.headers['content-type'] || 'audio/webm').split(';')[0], r.id);
      return send(res, 200, { ok: true });
    }
    if (mm[2] === 'audio' && m === 'GET') {
      if (!r.audio) return send(res, 404, { error: 'لا يوجد تسجيل' });
      res.writeHead(200, { 'Content-Type': r.audio_type || 'audio/webm', 'Content-Length': r.audio.length }); return res.end(Buffer.from(r.audio));
    }
    if (mm[2] === 'grade' && m === 'POST' && u.role === 'teacher') {
      const b = await json(req); const g = Number(b.grade), t = Number(b.tajweed);
      if (!(g >= 1 && g <= 5) || !(t >= 1 && t <= 5)) return send(res, 400, { error: 'التقييم من 1 إلى 5' });
      db.prepare("UPDATE recitations SET grade=?, tajweed=?, notes=?, status='graded', graded_at=CURRENT_TIMESTAMP WHERE id=?").run(g, t, String(b.notes || '').slice(0, 1000), r.id); notify(r.student_id);
      return send(res, 200, { ok: true });
    }
  }
  if (p === '/api/video' && m === 'GET') {
    const sid = u.role === 'student' ? u.id : Number(url.searchParams.get('student_id'));
    const s = db.prepare('SELECT * FROM users WHERE id=?').get(sid);
    if (!canSee(u, s)) return send(res, 403, { error: 'غير مسموح' });
    markJoin(u);
    return send(res, 200, { domain: JITSI, room: roomFor(sid), name: u.name, student: s.name });
  }
  send(res, 404, { error: 'غير موجود' });
}
const MIME = { '.png': 'image/png', '.json': 'application/json; charset=utf-8', '.webmanifest': 'application/manifest+json', '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };
http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    const f = path.join(__dirname, 'public', url.pathname === '/' ? 'index.html' : path.normalize(url.pathname).replace(/^(\.\.[/\\])+/, ''));
    if (!f.startsWith(path.join(__dirname, 'public')) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'Permissions-Policy': 'camera=*, microphone=*' }); fs.createReadStream(f).pipe(res);
  } catch (e) { if (!res.headersSent) send(res, 500, { error: 'خطأ في الخادم' }); }
}).listen(PORT, () => console.log('http://localhost:' + PORT));
