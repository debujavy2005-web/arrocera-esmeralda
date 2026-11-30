'use strict';
/* Servidor de Arrocera La Esmeralda: datos compartidos, sesiones, tiempo real y notificaciones push. */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
let webpush = null;
try { webpush = require('web-push'); } catch (e) { console.warn('[aviso] web-push no está instalado: no habrá notificaciones push. Ejecuta "npm install".'); }

const PORT = +process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const PUB = path.join(__dirname, 'public');
fs.mkdirSync(DATA, { recursive: true });

/* Almacenamiento: en archivos (servidor propio) o en Upstash Redis (hosting gratis sin disco permanente) */
const UP_URL = process.env.UPSTASH_REDIS_REST_URL, UP_TOK = process.env.UPSTASH_REDIS_REST_TOKEN, REMOTE = !!(UP_URL && UP_TOK);
const up = async cmd => {
  const r = await fetch(UP_URL, { method: 'POST', headers: { Authorization: 'Bearer ' + UP_TOK, 'Content-Type': 'application/json' }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error(j.error || r.status);
  return j.result;
};
const rdFile = (f, d) => { try { return JSON.parse(fs.readFileSync(path.join(DATA, f), 'utf8')); } catch (e) { return d; } };
const rd = async (f, d) => { if (!REMOTE) return rdFile(f, d); const v = await up(['GET', 'esm:' + f]); return v ? JSON.parse(v) : d; };
const pending = {}; let flushP = null;
const sleep = ms => new Promise(r => setTimeout(r, ms));
function flush() {
  if (flushP) return flushP;
  flushP = (async () => {
    while (Object.keys(pending).length) {
      const f = Object.keys(pending)[0], o = pending[f]; delete pending[f];
      try { await up(['SET', 'esm:' + f, JSON.stringify(o)]); }
      catch (e) { console.error('[Upstash]', e.message); if (!(f in pending)) pending[f] = o; await sleep(3000); }
    }
    flushP = null;
  })();
  return flushP;
}
const wr = (f, o) => {
  if (REMOTE) { pending[f] = o; flush(); return; }
  const p = path.join(DATA, f); fs.writeFileSync(p + '.tmp', JSON.stringify(o)); fs.renameSync(p + '.tmp', p);
};

const ZN = ['Cultivos y Lotes', 'Recepción y Báscula', 'Secado y Silos', 'Molino y Trilla', 'Empaque y Bodega', 'Despachos y Logística', 'Mantenimiento'];
const SEV = ['Crítica', 'Preventiva', 'Informativa'];
const initial = () => ({
  co: '', users: [], f: [], al: [], imp: [], sql: '',
  roles: [{ n: 'Administrador' },
    { n: 'Operario', p: { inicio: 1, alertas: 2, registro: 0, formularios: 2, dashboard: 1, matriz: 0, reportes: 0 } },
    { n: 'Consulta', p: { inicio: 1, alertas: 1, registro: 1, formularios: 1, dashboard: 1, matriz: 1, reportes: 1 } }],
  forms: {
    'Variedades de Arroz': { cols: ['Variedad', 'Ciclo (días)', 'Rendimiento', 'Unidad'], rows: [] },
    'Agricultores y Proveedores': { cols: ['Nombre', 'Contacto', 'Municipio', 'Producto'], rows: [] },
    'Operaciones de Cosecha y Molino': { cols: ['Operación', 'Lote', 'Cantidad', 'Unidad'], rows: [] }
  }
});

let db, sess, subs, vapid = null;
const st = () => db.state;
const saveDb = () => { db.rev++; wr('db.json', db); broadcast(); };

/* ---------- claves VAPID (identifican a tu servidor ante Google/Apple/Mozilla) ---------- */
async function setupVapid() {
  if (!webpush) return;
  if (process.env.VAPID_PUBLIC && process.env.VAPID_PRIVATE) vapid = { publicKey: process.env.VAPID_PUBLIC, privateKey: process.env.VAPID_PRIVATE };
  else vapid = await rd('vapid.json', null);
  if (!vapid) { vapid = webpush.generateVAPIDKeys(); wr('vapid.json', vapid); }
  webpush.setVapidDetails(process.env.CONTACT_EMAIL ? 'mailto:' + process.env.CONTACT_EMAIL : 'mailto:admin@example.com', vapid.publicKey, vapid.privateKey);
}

/* ---------- contraseñas ---------- */
const hash = p => { const s = crypto.randomBytes(16).toString('hex'); return 'h:' + s + ':' + crypto.scryptSync(String(p), s, 32).toString('hex'); };
const check = (p, h) => {
  if (!h) return false;
  if (h.startsWith('h:')) {
    const [, s, x] = h.split(':');
    try { return crypto.timingSafeEqual(crypto.scryptSync(String(p), s, 32), Buffer.from(x, 'hex')); } catch (e) { return false; }
  }
  return String(p) === h;
};
const nn = s => String(s == null ? '' : s).trim().toLowerCase();
const cl = (s, n) => String(s == null ? '' : s).replace(/[<>]/g, '').slice(0, n);

/* ---------- permisos (igual que en la app) ---------- */
const isAdm = u => u.rol === 'Administrador';
const lvl = (u, s) => {
  if (isAdm(u)) return 2;
  const r = st().roles.find(x => x.n === u.rol);
  return r && r.p && r.p[s] != null ? +r.p[s] : 0;
};
const viewFor = u => {
  const o = JSON.parse(JSON.stringify(st()));
  if (!isAdm(u)) o.users = o.users.map(x => ({ ...x, pw: '' }));
  return o;
};

/* ---------- sesiones ---------- */
const DAYS30 = 30 * 864e5;
const newSession = u => { const t = crypto.randomBytes(32).toString('hex'); sess[t] = { u: u.u, exp: Date.now() + DAYS30 }; wr('sessions.json', sess); return t; };
const authUser = (req, url) => {
  const h = req.headers.authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : url.searchParams.get('t');
  const s = t && sess[t];
  if (!s) return null;
  if (s.exp < Date.now()) { delete sess[t]; return null; }
  const u = st().users.find(x => x.u === s.u);
  return u && !u.bl ? u : null;
};
const tries = new Map();
const tooMany = ip => { const n = Date.now(), a = (tries.get(ip) || []).filter(x => n - x < 3e5); tries.set(ip, a); return a.length >= 10; };
const fail = ip => { const a = tries.get(ip) || []; a.push(Date.now()); tries.set(ip, a); };

/* ---------- tiempo real (SSE) ---------- */
const clients = new Set();
function broadcast() { for (const r of clients) { try { r.write('data: ' + db.rev + '\n\n'); } catch (e) { clients.delete(r); } } }
setInterval(() => { for (const r of clients) { try { r.write(': ping\n\n'); } catch (e) { clients.delete(r); } } }, 25000);

/* ---------- aplicar cambios de un cliente ---------- */
const cleanF = x => ({
  id: +x.id || Date.now() * 1000 + Math.floor(Math.random() * 1000),
  cat: cl(x.cat, 40), desc: cl(x.desc, 600), tipo: cl(x.tipo, 20), imp: cl(x.imp, 10), pl: cl(x.pl, 10), ctrl: cl(x.ctrl, 600)
});
const cleanH = h => ({ ts: +h.ts || Date.now(), u: cl(h.u, 60), est: cl(h.est, 24) });

function applyChanges(user, ch) {
  const S = st(), news = [];
  const adm = isAdm(user);

  if (adm) {
    if ('co' in ch) S.co = cl(ch.co, 120);
    if ('sql' in ch) S.sql = cl(ch.sql, 200);
    if (Array.isArray(ch.imp)) S.imp = ch.imp.map(x => cl(x, 120));
    if (Array.isArray(ch.roles)) S.roles = ch.roles.filter(r => r && r.n).map(r => r.n === 'Administrador' ? { n: 'Administrador' } : { n: cl(r.n, 40), p: r.p && typeof r.p === 'object' ? r.p : {} });
    if (Array.isArray(ch.users)) {
      const old = S.users, out = ch.users.filter(x => x && x.u).map(x => {
        const prev = old.find(o => o.u === x.u);
        let pw = x.pw;
        if (!pw && prev) pw = prev.pw;
        else if (pw && !String(pw).startsWith('h:')) pw = hash(pw);
        else if (pw && prev && pw !== prev.pw) pw = prev.pw; // un "h:" enviado a mano no se acepta como nuevo
        return { u: cl(x.u, 40), n: cl(x.n, 80), em: cl(x.em, 120), pw: pw || hash(crypto.randomBytes(8).toString('hex')), rol: cl(x.rol, 40), bl: !!x.bl };
      });
      const me = out.find(x => x.u === user.u);
      if (me && me.rol === 'Administrador' && !me.bl && out.some(x => x.rol === 'Administrador' && !x.bl)) S.users = out; // nunca dejar la planta sin administrador
    }
  } else if (Array.isArray(ch.users)) { // un usuario normal solo puede cambiar su propio nombre, correo y contraseña
    const mine = ch.users.find(x => x && x.u === user.u), cur = S.users.find(x => x.u === user.u);
    if (mine && cur) {
      cur.n = cl(mine.n, 80) || cur.n; cur.em = cl(mine.em, 120) || cur.em;
      if (mine.pw && String(mine.pw).length >= 6 && !String(mine.pw).startsWith('h:')) cur.pw = hash(mine.pw);
    }
  }

  if (lvl(user, 'formularios') >= 2) {
    if (ch.fm && typeof ch.fm === 'object') for (const [n, f] of Object.entries(ch.fm)) {
      if (f && Array.isArray(f.cols) && Array.isArray(f.rows) && f.rows.length < 50000)
        S.forms[cl(n, 120)] = { cols: f.cols.map(c => cl(c, 80)), rows: f.rows.map(r => (Array.isArray(r) ? r : []).map(c => cl(c, 500))) };
    }
    if (Array.isArray(ch.fmDel)) ch.fmDel.forEach(n => { delete S.forms[n]; });
  }

  if (ch.f && lvl(user, 'registro') >= 2) {
    (ch.f.up || []).forEach(x => { const c = cleanF(x), i = S.f.findIndex(y => y.id === c.id); if (i < 0) S.f.push(c); else S.f[i] = c; });
    if (ch.f.del && ch.f.del.length) S.f = S.f.filter(y => !ch.f.del.includes(y.id));
  }

  if (ch.al && lvl(user, 'alertas') >= 2) {
    (ch.al.up || []).forEach(a => {
      const id = +a.id || Date.now() * 1000 + Math.floor(Math.random() * 1000), ex = S.al.find(y => y.id === id);
      const hist = (Array.isArray(a.hist) ? a.hist : []).slice(-200).map(cleanH);
      if (!ex) {
        const n = {
          id, zona: ZN.includes(a.zona) ? a.zona : ZN[0], sev: SEV.includes(a.sev) ? a.sev : 'Informativa', desc: cl(a.desc, 240), stop: !!a.stop,
          user: user.u, ts: +a.ts || Date.now(), est: 'Activa', hist: [{ ts: +a.ts || Date.now(), u: user.u, est: 'Activa' }]
        };
        hist.slice(1).forEach(h => { n.hist.push({ ...h, u: user.u }); });
        n.est = n.hist[n.hist.length - 1].est;
        S.al.unshift(n); news.push(n);
      } else { // se une el historial: si dos personas cambian el estado a la vez, no se pierde ninguno
        const known = new Set(ex.hist.map(h => h.ts + '|' + h.est));
        hist.filter(h => !known.has(h.ts + '|' + h.est)).forEach(h => ex.hist.push({ ...h, u: user.u }));
        ex.hist.sort((a, b) => a.ts - b.ts);
        ex.est = ex.hist[ex.hist.length - 1].est;
      }
    });
    if (ch.al.del && ch.al.del.length && adm) S.al = S.al.filter(y => !ch.al.del.includes(y.id));
  }
  return news;
}

/* ---------- notificaciones push ---------- */
function pushAlerts(list, by) {
  if (!webpush || !list.length) return;
  for (const a of list) {
    const ico = a.sev === 'Crítica' ? '🔴' : a.sev === 'Preventiva' ? '🟡' : '🟢';
    const payload = JSON.stringify({
      title: ico + ' Alerta ' + a.sev.toLowerCase() + ' · ' + a.zona,
      body: a.desc + (a.stop ? ' — Requiere detención' : '') + ' (' + a.user + ')',
      tag: 'al' + a.id, url: '/#alertas'
    });
    for (const [ep, s] of Object.entries(subs)) {
      if (s.u === by) continue;
      const u = st().users.find(x => x.u === s.u);
      if (!u || u.bl || !lvl(u, 'alertas')) continue;
      webpush.sendNotification(s.sub, payload, { TTL: 86400, urgency: a.sev === 'Crítica' ? 'high' : 'normal' }).catch(e => {
        if (e && (e.statusCode === 404 || e.statusCode === 410)) { delete subs[ep]; wr('subs.json', subs); }
      });
    }
  }
}

/* ---------- utilidades HTTP ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json' };
const send = (res, code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(b); };
const body = req => new Promise((ok, no) => {
  let n = 0; const c = [];
  req.on('data', d => { n += d.length; if (n > 25e6) { no(new Error('grande')); req.destroy(); } else c.push(d); });
  req.on('end', () => { try { ok(c.length ? JSON.parse(Buffer.concat(c).toString('utf8')) : {}); } catch (e) { no(e); } });
  req.on('error', no);
});

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x'), p = url.pathname;
  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress;
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  try {
    if (p === '/healthz') return send(res, 200, { ok: true });

    if (p.startsWith('/api/')) {
      if (p === '/api/vapid') return send(res, 200, { key: vapid ? vapid.publicKey : '' });

      if (p === '/api/setup' && req.method === 'POST') {
        const d = await body(req), S = st();
        if (S.users.length) return send(res, 409, { error: 'Ya existe un administrador registrado.', field: 'u' });
        const u = cl(d.u, 40), n = cl(d.n, 80), em = cl(d.em, 120), pw = String(d.pw || '');
        if (!u || !n || !/^[^ @]+@[^ @]+[.][^ @]+$/.test(em)) return send(res, 400, { error: 'Completa nombre, correo y usuario válidos.', field: 'n' });
        if (pw.length < 6) return send(res, 400, { error: 'La contraseña debe tener mínimo 6 caracteres.', field: 'pw' });
        S.users.push({ u, n, em, pw: hash(pw), rol: 'Administrador', bl: false });
        saveDb();
        return send(res, 200, { token: newSession(S.users[0]), user: u, rev: db.rev, state: viewFor(S.users[0]) });
      }

      if (p === '/api/register' && req.method === 'POST') {
        if (tooMany(ip)) return send(res, 429, { error: 'Demasiados intentos. Espera 5 minutos.', field: 'pw' });
        const d = await body(req), S = st();
        const n = cl(d.n, 80).trim(), em = cl(d.em, 120).trim(), u = cl(d.u, 40).trim(), pw = String(d.pw || '');
        if (!n || !em || !u || !pw) return send(res, 400, { error: 'Completa todos los campos.' });
        if (!/^[^ @]+@[^ @]+[.][^ @]+$/.test(em)) return send(res, 400, { error: 'Correo no válido.', field: 'em' });
        if (pw.length < 6) return send(res, 400, { error: 'La contraseña debe tener mínimo 6 caracteres.', field: 'pw' });
        if (S.users.some(x => nn(x.u) === nn(u))) return send(res, 409, { error: 'Ese usuario ya existe.', field: 'u' });
        if (!S.roles.some(r => r.n === 'Consulta')) S.roles.push({ n: 'Consulta', p: { inicio: 1, alertas: 1, registro: 1, formularios: 1, dashboard: 1, matriz: 1, reportes: 1 } });
        S.users.push({ u, n, em, pw: hash(pw), rol: 'Consulta', bl: false });
        saveDb();
        return send(res, 201, { ok: true });
      }
      }

      if (p === '/api/login' && req.method === 'POST') {
        if (tooMany(ip)) return send(res, 429, { error: 'Demasiados intentos. Espera 5 minutos.', field: 'pw' });
        const d = await body(req), S = st();
        if (!S.users.length) return send(res, 404, { error: 'Aún no hay un administrador registrado. Usa Registro de Administrador.', field: 'u' });
        const u = S.users.find(x => nn(x.u) === nn(d.u));
        if (!u || !check(d.pw, u.pw)) { fail(ip); return send(res, 401, { error: 'Usuario o contraseña incorrectos.', field: 'pw' }); }
        if (u.bl) return send(res, 403, { error: 'Usuario bloqueado. Contacta al administrador.', field: 'u' });
        if (!u.pw.startsWith('h:')) { u.pw = hash(d.pw); wr('db.json', db); }
        return send(res, 200, { token: newSession(u), user: u.u, rev: db.rev, state: viewFor(u) });
      }

      if (p === '/api/recover' && req.method === 'POST') {
        if (tooMany(ip)) return send(res, 429, { error: 'Demasiados intentos. Espera 5 minutos.', field: 'pw' });
        const d = await body(req), S = st();
        const u = S.users.find(x => nn(x.u) === nn(d.u) && nn(x.em) === nn(d.em));
        if (!u) { fail(ip); return send(res, 400, { error: 'Usuario o correo no coinciden.', field: 'em' }); }
        if (u.bl) return send(res, 403, { error: 'Usuario bloqueado. Contacta al administrador.', field: 'u' });
        const pw = String(d.pw || '');
        if (pw.length < 6) return send(res, 400, { error: 'La contraseña debe tener mínimo 6 caracteres.', field: 'pw' });
        u.pw = hash(pw);
        saveDb();
        return send(res, 200, { ok: true });
      }

      const user = authUser(req, url);
      if (!user) return send(res, 401, { error: 'Sesión no válida.' });

      if (p === '/api/state') return send(res, 200, { rev: db.rev, state: viewFor(user) });

      if (p === '/api/sync' && req.method === 'POST') {
        const d = await body(req), news = applyChanges(user, d.changes || {});
        saveDb(); pushAlerts(news, user.u);
        return send(res, 200, { rev: db.rev, state: viewFor(user) });
      }

      if (p === '/api/events') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
        res.write('retry: 4000\n\n'); clients.add(res); req.on('close', () => clients.delete(res)); return;
      }

      if (p === '/api/push/subscribe' && req.method === 'POST') {
        const d = await body(req);
        if (!d.sub || !d.sub.endpoint) return send(res, 400, { error: 'Suscripción no válida.' });
        subs[d.sub.endpoint] = { u: user.u, sub: d.sub }; wr('subs.json', subs);
        return send(res, 200, { ok: true });
      }

      if (p === '/api/logout' && req.method === 'POST') {
        const d = await body(req), t = (req.headers.authorization || '').slice(7);
        delete sess[t]; wr('sessions.json', sess);
        if (d.endpoint && subs[d.endpoint] && subs[d.endpoint].u === user.u) { delete subs[d.endpoint]; wr('subs.json', subs); }
        return send(res, 200, { ok: true });
      }
      return send(res, 404, { error: 'No existe.' });
    }

    /* archivos de la app */
    let f = p === '/' ? '/index.html' : p;
    const fp = path.normalize(path.join(PUB, f));
    if (!fp.startsWith(PUB) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) { res.writeHead(404); return res.end('No encontrado'); }
    const ext = path.extname(fp);
    const h = { 'Content-Type': MIME[ext] || 'application/octet-stream' };
    if (ext === '.html' || f === '/sw.js') h['Cache-Control'] = 'no-cache';
    res.writeHead(200, h); fs.createReadStream(fp).pipe(res);
  } catch (e) {
    if (!res.headersSent) send(res, 400, { error: 'Solicitud no válida.' });
  }
});

(async () => {
  console.log('[inicio] Node ' + process.version + '; Redis configurado: ' + (REMOTE ? 'sí' : 'no') + '; puerto: ' + PORT);
  console.log('[inicio] Cargando base de datos...');
  db = (await rd('db.json', null)) || { rev: 1, state: initial() };
  console.log('[inicio] Base de datos cargada.');
  console.log('[inicio] Cargando sesiones...');
  sess = await rd('sessions.json', {});
  console.log('[inicio] Sesiones cargadas.');
  console.log('[inicio] Cargando suscripciones...');
  subs = await rd('subs.json', {});
  console.log('[inicio] Suscripciones cargadas.');
  console.log('[inicio] Configurando notificaciones push...');
  await setupVapid();
  console.log('[inicio] Notificaciones push configuradas.');
  server.listen(PORT, () => console.log('Arrocera La Esmeralda en el puerto ' + PORT + (REMOTE ? ' (datos en Upstash)' : ' (datos en archivos)')));
})().catch(e => { console.log('[ERROR DE INICIO]', e && (e.stack || e.message || e)); process.exit(1); });
for (const sg of ['SIGTERM', 'SIGINT']) process.on(sg, async () => { try { await flush(); } catch (e) {} process.exit(0); });
