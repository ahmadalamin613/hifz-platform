// Hifz platform entry. Local SQLite (node:sqlite) + write-through replication to Turso (libSQL over HTTPS)
// so data survives restarts/redeploys on hosts without a persistent disk.
process.env.TZ = process.env.TZ || 'Africa/Cairo';
const fs = require('fs'), os = require('os'), path = require('path');
const { DatabaseSync } = require('node:sqlite');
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
const TABLES = ['users','sessions','recitations','payments','messages','complaints','classes','attendance','exams','push_subs','reminded','settings'];
const TURL = (process.env.TURSO_DATABASE_URL || '').replace(/^libsql:\/\//, 'https://').replace(/\/$/, '');
const TTOKEN = process.env.TURSO_AUTH_TOKEN || '';
const REMOTE = !!(TURL && TTOKEN);
const enc = (v) => v === null || v === undefined ? { type: 'null' }
  : typeof v === 'bigint' ? { type: 'integer', value: String(v) }
  : typeof v === 'number' ? (Number.isInteger(v) ? { type: 'integer', value: String(v) } : { type: 'float', value: v })
  : v instanceof Uint8Array ? { type: 'blob', base64: Buffer.from(v).toString('base64') }
  : { type: 'text', value: String(v) };
const dec = (c) => c.type === 'null' ? null : c.type === 'integer' ? Number(c.value) : c.type === 'float' ? Number(c.value) : c.type === 'blob' ? Buffer.from(c.base64, 'base64') : c.value;
async function pipeline(reqs) {
  const r = await fetch(TURL + '/v2/pipeline', { method: 'POST', headers: { Authorization: 'Bearer ' + TTOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify({ requests: [...reqs, { type: 'close' }] }) });
  if (!r.ok) throw new Error('turso http ' + r.status + ' ' + (await r.text()).slice(0, 200));
  const j = await r.json();
  for (const x of j.results) if (x.type === 'error') throw new Error('turso: ' + x.error.message);
  return j.results;
}
let queue = Promise.resolve(), pending = 0;
function remote(req, ignoreErr) {
  if (!REMOTE) return;
  pending++;
  queue = queue.then(async () => {
    for (let i = 0; i < 6; i++) { try { await pipeline([req]); return; } catch (e) { if (ignoreErr && /turso:/.test(e.message)) return; console.error('replicate retry', i, e.message); await new Promise(r => setTimeout(r, 1000 * (i + 1))); } }
    console.error('REPLICATION FAILED for a write');
  }).finally(() => { pending--; });
}
const raw = new DatabaseSync(path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'hifz-')), 'hifz.db'));
const db = {
  exec(sql) { raw.exec(sql); remote({ type: 'sequence', sql }, true); },
  prepare(sql) {
    const st = raw.prepare(sql), write = !/^\s*(select|with|pragma)/i.test(sql);
    return { get: (...a) => st.get(...a), all: (...a) => st.all(...a),
      run: (...a) => { const r = st.run(...a); if (write) remote({ type: 'execute', stmt: { sql, args: a.map(enc) } }); return r; } };
  }
};
async function init() {
  raw.exec(SCHEMA);
  if (REMOTE) {
    await pipeline([{ type: 'sequence', sql: SCHEMA }]);
    for (const [sql] of [["ALTER TABLE users ADD COLUMN phone TEXT DEFAULT ''"], ['ALTER TABLE messages ADD COLUMN read INTEGER DEFAULT 0']]) { try { await pipeline([{ type: 'execute', stmt: { sql } }]); } catch {} }
    let n = 0;
    for (const t of TABLES) {
      const res = (await pipeline([{ type: 'execute', stmt: { sql: 'SELECT * FROM ' + t } }]))[0].response.result;
      const cols = res.cols.map(c => c.name), ins = raw.prepare('INSERT OR REPLACE INTO ' + t + '(' + cols.join(',') + ') VALUES(' + cols.map(() => '?').join(',') + ')');
      for (const row of res.rows) { ins.run(...row.map(dec)); n++; }
    }
    console.log('restored ' + n + ' rows from Turso');
  } else console.log('WARNING: TURSO_* not set, data is local only and will be lost on restart');
  global.__db = db;
  require('./app.js');
}
const bye = () => { queue.then(() => process.exit(0)); setTimeout(() => process.exit(0), 8000); };
process.on('SIGTERM', bye); process.on('SIGINT', bye);
init().catch(e => { console.error('init failed', e); process.exit(1); });
