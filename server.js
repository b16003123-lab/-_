'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8080;
const DB = path.join(__dirname, 'data.json');
const INDEX = path.join(__dirname, 'public', 'index.html');

/* ---------- Хранилище (data.json) ---------- */
let db = { users: {}, groups: {}, messages: {} };
try { Object.assign(db, JSON.parse(fs.readFileSync(DB, 'utf8'))); } catch {}
if (!db.groups.general) db.groups.general = { name: 'Общий чат', members: [], all: true };

let timer = null;
function save() {
  clearTimeout(timer);
  timer = setTimeout(() => {
    fs.writeFile(DB + '.tmp', JSON.stringify(db), e => { if (!e) fs.rename(DB + '.tmp', DB, () => {}); });
  }, 300);
}

/* ---------- Пароли ---------- */
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
function checkPw(u, pw) {
  const a = Buffer.from(hash(pw, u.salt), 'hex'), b = Buffer.from(u.hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const LOGIN_RE = /^[\p{L}\p{N}_.-]{3,20}$/u;

/* ---------- Чаты ---------- */
const dmId = (a, b) => 'dm:' + [a, b].sort().join('|');
function canAccess(login, id) {
  if (id.startsWith('dm:')) return id.slice(3).split('|').includes(login);
  if (id.startsWith('g:')) { const g = db.groups[id.slice(2)]; return !!g && (g.all || g.members.includes(login)); }
  return false;
}
function membersOf(id) {
  if (id.startsWith('dm:')) return id.slice(3).split('|');
  const g = db.groups[id.slice(2)];
  return g.all ? Object.keys(db.users) : g.members;
}
const lastOf = id => { const m = db.messages[id]; return m && m.length ? m[m.length - 1] : null; };
function chatsFor(login) {
  const out = [];
  for (const [gid, g] of Object.entries(db.groups)) {
    if (g.all || g.members.includes(login))
      out.push({ id: 'g:' + gid, kind: 'group', title: g.name, count: g.all ? Object.keys(db.users).length : g.members.length, last: lastOf('g:' + gid) });
  }
  for (const id of Object.keys(db.messages)) {
    if (id.startsWith('dm:') && canAccess(login, id)) {
      const other = id.slice(3).split('|').find(x => x !== login) || login;
      out.push({ id, kind: 'dm', title: other, last: lastOf(id) });
    }
  }
  return out;
}

/* ---------- Соединения ---------- */
const clients = new Map(); // login -> Set<ws>
const send = (ws, o) => { if (ws.readyState === 1) ws.send(JSON.stringify(o)); };
const toUser = (l, o) => (clients.get(l) || new Set()).forEach(w => send(w, o));
function presence() {
  const o = { t: 'presence', online: [...clients.keys()] };
  for (const s of clients.values()) s.forEach(w => send(w, o));
}

function handle(ws, d) {
  /* --- вход / регистрация --- */
  if (!ws.user) {
    if (d.t !== 'login' && d.t !== 'register') return;
    if (++ws.fails > 8) return ws.close();
    const login = String(d.login || '').trim(), pw = String(d.password || ''), key = login.toLowerCase();
    if (d.t === 'register') {
      if (!LOGIN_RE.test(login)) return send(ws, { t: 'auth_err', text: 'Логин: 3–20 символов (буквы, цифры, _ . -)' });
      if (pw.length < 6 || pw.length > 100) return send(ws, { t: 'auth_err', text: 'Пароль: минимум 6 символов' });
      if (db.users[key]) return send(ws, { t: 'auth_err', text: 'Такой логин уже занят' });
      const salt = crypto.randomBytes(16).toString('hex');
      db.users[key] = { salt, hash: hash(pw, salt), created: Date.now() };
      save();
    } else {
      const u = db.users[key];
      if (!u || !checkPw(u, pw)) return send(ws, { t: 'auth_err', text: 'Неверный логин или пароль' });
    }
    ws.user = key;
    if (!clients.has(key)) clients.set(key, new Set());
    clients.get(key).add(ws);
    send(ws, { t: 'auth_ok', login: key, chats: chatsFor(key), online: [...clients.keys()] });
    presence();
    return;
  }

  /* --- после входа --- */
  const me = ws.user;
  switch (d.t) {
    case 'open': {
      const id = String(d.chat || '');
      if (!canAccess(me, id)) return;
      send(ws, { t: 'history', chat: id, messages: (db.messages[id] || []).slice(-200) });
      break;
    }
    case 'dm': {
      const u = String(d.user || '').trim().toLowerCase();
      if (!db.users[u]) return send(ws, { t: 'error', text: 'Пользователь «' + u + '» не найден' });
      send(ws, { t: 'dm_ok', chat: dmId(me, u), title: u });
      break;
    }
    case 'send': {
      const id = String(d.chat || ''), text = String(d.text || '').trim().slice(0, 2000);
      if (!text || !canAccess(me, id)) return;
      if (id.startsWith('dm:') && !id.slice(3).split('|').every(u => db.users[u])) return;
      const now = Date.now();
      if (now - (ws.last || 0) < 150) return; // простая защита от флуда
      ws.last = now;
      const msg = { from: me, text, time: now };
      const arr = db.messages[id] || (db.messages[id] = []);
      arr.push(msg);
      if (arr.length > 5000) arr.splice(0, arr.length - 5000);
      save();
      for (const u of membersOf(id)) toUser(u, { t: 'message', chat: id, msg });
      break;
    }
    case 'create_group': {
      const name = String(d.name || '').trim().slice(0, 30);
      if (!name) return send(ws, { t: 'error', text: 'Введите название группы' });
      const raw = (Array.isArray(d.members) ? d.members : []).map(x => String(x).trim().toLowerCase()).filter(Boolean);
      const bad = raw.filter(x => !db.users[x]);
      const list = [...new Set(raw.filter(x => db.users[x]))];
      if (!list.includes(me)) list.push(me);
      const gid = crypto.randomBytes(6).toString('hex');
      db.groups[gid] = { name, members: list, owner: me };
      save();
      list.forEach(u => toUser(u, { t: 'chats', chats: chatsFor(u), open: u === me ? 'g:' + gid : undefined }));
      if (bad.length) send(ws, { t: 'error', text: 'Не найдены: ' + bad.join(', ') });
      break;
    }
  }
}

/* ---------- HTTP + WebSocket ---------- */
const server = http.createServer((req, res) => {
  if (req.url === '/' || req.url.startsWith('/?')) {
    fs.readFile(INDEX, (e, data) => {
      if (e) { res.writeHead(500); return res.end('index.html not found'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(data);
    });
  } else { res.writeHead(404); res.end(); }
});

const wss = new WebSocketServer({ server, maxPayload: 16 * 1024 });
wss.on('connection', ws => {
  ws.user = null; ws.fails = 0;
  ws.on('message', raw => {
    let d; try { d = JSON.parse(raw); } catch { return; }
    if (!d || typeof d !== 'object') return;
    try { handle(ws, d); } catch (e) { console.error(e); }
  });
  ws.on('close', () => {
    if (!ws.user) return;
    const s = clients.get(ws.user);
    if (s) { s.delete(ws); if (!s.size) clients.delete(ws.user); }
    presence();
  });
});

server.listen(PORT, () => console.log('Мессенджер: http://localhost:' + PORT));
