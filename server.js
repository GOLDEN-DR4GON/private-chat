// server.js
'use strict';
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'chat.db');
const JWT_SECRET = process.env.JWT_SECRET || (() => {
  const f = path.join(__dirname, '.secret');
  if (fs.existsSync(f)) return fs.readFileSync(f, 'utf8').trim();
  const s = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(f, s, { mode: 0o600 });
  return s;
})();

const db = new Database(DB_FILE);
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    banned INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at);
`);
const cols = db.prepare("PRAGMA table_info(users)").all().map(c => c.name);
if (!cols.includes('role'))   db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'");
if (!cols.includes('banned')) db.exec("ALTER TABLE users ADD COLUMN banned INTEGER NOT NULL DEFAULT 0");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: true, credentials: true } });
app.use(express.json({ limit: '64kb' }));
app.use(cookieParser());

const CHAT_HTML = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Private Chat</title>
<style>
:root{--bg:#0a0b14;--card:rgba(22,25,42,0.72);--border:rgba(120,130,200,0.15);--border-strong:rgba(120,130,200,0.3);--text:#e6e9f5;--muted:#8b90a8;--accent:#7c5cff;--accent2:#22d3ee;--accent-grad:linear-gradient(135deg,#7c5cff 0%,#22d3ee 100%);--danger:#f85149}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{font-family:'Inter',system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);overflow:hidden}
body::before{content:'';position:fixed;inset:0;z-index:-2;background:radial-gradient(1200px 600px at 10% -10%,rgba(124,92,255,0.18),transparent 60%),radial-gradient(1000px 500px at 100% 110%,rgba(34,211,238,0.14),transparent 60%),radial-gradient(800px 400px at 50% 50%,rgba(124,92,255,0.05),transparent 70%)}
body::after{content:'';position:fixed;inset:0;z-index:-1;pointer-events:none;background-image:linear-gradient(rgba(255,255,255,0.015) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,0.015) 1px,transparent 1px);background-size:48px 48px;mask-image:radial-gradient(ellipse at center,black 40%,transparent 90%)}
#auth-wrap{height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
#auth{width:100%;max-width:400px;padding:36px 32px;background:var(--card);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);border:1px solid var(--border);border-radius:20px;box-shadow:0 24px 80px rgba(0,0,0,0.5),0 0 0 1px rgba(255,255,255,0.02) inset;animation:fadeUp .5s cubic-bezier(.16,1,.3,1)}
#auth .brand{text-align:center;margin-bottom:28px}
#auth .brand h1{margin:0;font-size:26px;font-weight:800;letter-spacing:-0.5px;background:var(--accent-grad);-webkit-background-clip:text;background-clip:text;color:transparent}
#auth .brand p{margin:6px 0 0;font-size:13px;color:var(--muted)}
#auth .field{position:relative;margin-bottom:14px}
#auth input{width:100%;padding:14px 16px;background:rgba(10,11,20,0.6);color:var(--text);border:1px solid var(--border);border-radius:12px;font-size:14px;font-family:inherit;transition:all .2s}
#auth input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(124,92,255,0.15);background:rgba(10,11,20,0.9)}
#auth input::placeholder{color:var(--muted)}
#auth .btns{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:20px}
#auth button{padding:13px 16px;border:0;border-radius:12px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;transition:all .2s}
#auth .primary{background:var(--accent-grad);color:#fff;box-shadow:0 8px 24px rgba(124,92,255,0.35)}
#auth .primary:hover{transform:translateY(-1px);box-shadow:0 12px 32px rgba(124,92,255,0.5)}
#auth .secondary{background:rgba(124,92,255,0.1);color:var(--text);border:1px solid var(--border-strong)}
#auth .secondary:hover{background:rgba(124,92,255,0.2)}
#auth .err{color:var(--danger);font-size:13px;min-height:18px;margin-top:14px;text-align:center}
#chat{display:none;height:100vh;flex-direction:column}
#header{padding:14px 24px;display:flex;justify-content:space-between;align-items:center;background:rgba(15,17,32,0.6);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);border-bottom:1px solid var(--border);z-index:10}
#header .left{display:flex;align-items:center;gap:12px}
#header .logo{width:36px;height:36px;border-radius:10px;background:var(--accent-grad);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:16px;color:#fff;box-shadow:0 6px 20px rgba(124,92,255,0.4)}
#header .title{font-size:16px;font-weight:700;letter-spacing:-0.3px}
#header .title span{background:var(--accent-grad);-webkit-background-clip:text;background-clip:text;color:transparent}
#header .who{font-size:12px;color:var(--muted);margin-top:2px}
#header .right{display:flex;align-items:center;gap:10px}
#header .link{color:var(--text);text-decoration:none;font-size:13px;font-weight:500;padding:8px 14px;border-radius:10px;border:1px solid var(--border-strong);background:rgba(124,92,255,0.1);transition:all .2s}
#header .link:hover{background:rgba(124,92,255,0.25);border-color:var(--accent)}
#header .link.hidden{display:none}
#logout{background:rgba(248,81,73,0.12);color:#ff7b72;border:1px solid rgba(248,81,73,0.3);padding:8px 14px;border-radius:10px;font:inherit;font-size:13px;font-weight:500;cursor:pointer;transition:all .2s}
#logout:hover{background:rgba(248,81,73,0.25)}
#messages{flex:1;overflow-y:auto;padding:24px;display:flex;flex-direction:column;gap:10px;max-width:960px;margin:0 auto;width:100%}
#messages::-webkit-scrollbar{width:8px}
#messages::-webkit-scrollbar-thumb{background:rgba(124,92,255,0.3);border-radius:4px}
.msg{padding:10px 14px;background:var(--card);border:1px solid var(--border);border-radius:14px;max-width:75%;align-self:flex-start;animation:msgIn .25s cubic-bezier(.16,1,.3,1);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}
.msg.self{align-self:flex-end;background:linear-gradient(135deg,rgba(124,92,255,0.18),rgba(34,211,238,0.12));border-color:rgba(124,92,255,0.35)}
.msg .meta{font-size:11px;color:var(--muted);margin-bottom:4px;font-weight:500;display:flex;gap:6px;align-items:center}
.msg.self .meta{color:#a99bff}
.msg .dot{width:6px;height:6px;border-radius:50%;background:var(--accent);display:inline-block}
.msg.self .dot{background:var(--accent2)}
.msg .body{white-space:pre-wrap;word-break:break-word;font-size:14px;line-height:1.5}
#typing{font-size:12px;color:var(--muted);padding:0 24px 8px;height:20px;max-width:960px;margin:0 auto;width:100%}
#typing .dots{display:inline-flex;gap:3px;margin-left:6px;vertical-align:middle}
#typing .dots span{width:5px;height:5px;border-radius:50%;background:var(--accent);animation:bounce 1.4s infinite}
#typing .dots span:nth-child(2){animation-delay:.15s}#typing .dots span:nth-child(3){animation-delay:.3s}
#composer{padding:16px 24px 20px;border-top:1px solid var(--border);background:rgba(15,17,32,0.6);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px)}
#composer .inner{max-width:960px;margin:0 auto;display:flex;gap:10px}
#input{flex:1;padding:14px 18px;background:rgba(10,11,20,0.7);color:var(--text);border:1px solid var(--border);border-radius:14px;font:inherit;font-size:14px;transition:all .2s}
#input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(124,92,255,0.15)}
#send{padding:0 26px;background:var(--accent-grad);color:#fff;border:0;border-radius:14px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;transition:all .2s;box-shadow:0 8px 24px rgba(124,92,255,0.35)}
#send:hover{transform:translateY(-1px);box-shadow:0 12px 32px rgba(124,92,255,0.5)}
#send:active{transform:translateY(0)}
@keyframes fadeUp{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:translateY(0)}}
@keyframes msgIn{from{opacity:0;transform:translateY(6px) scale(.98)}to{opacity:1;transform:translateY(0) scale(1)}}
@keyframes bounce{0%,60%,100%{transform:translateY(0);opacity:.4}30%{transform:translateY(-4px);opacity:1}}
@media(max-width:640px){#header{padding:12px 16px}#header .who{display:none}#messages{padding:16px}#composer{padding:12px 16px 16px}.msg{max-width:88%}}
</style></head><body>

<div id="auth-wrap"><div id="auth">
  <div class="brand">
    <h1>Private Chat</h1>
    <p>messages saved forever</p>
  </div>
  <div class="field"><input id="u" placeholder="choose a username" autocomplete="username"/></div>
  <div class="field"><input id="p" type="password" placeholder="password" autocomplete="current-password"/></div>
  <div class="btns">
    <button id="login" class="primary">Log in</button>
    <button id="register" class="secondary">Register</button>
  </div>
  <div class="err" id="err"></div>
</div></div>

<div id="chat">
  <div id="header">
    <div class="left">
      <div class="logo">P</div>
      <div>
        <div class="title">Private <span>Chat</span></div>
        <div class="who" id="who"></div>
      </div>
    </div>
    <div class="right">
      <a id="adminLink" class="link hidden" href="/admin">Admin</a>
      <button id="logout">Log out</button>
    </div>
  </div>
  <div id="messages"></div>
  <div id="typing"></div>
  <div id="composer"><div class="inner">
    <input id="input" placeholder="Write a message…" maxlength="2000"/>
    <button id="send">Send</button>
  </div></div>
</div>

<script src="/socket.io/socket.io.js"></script>
<script>
const $=s=>document.querySelector(s);
const err=m=>{$('#err').textContent=m||''};
async function post(u,b){const r=await fetch(u,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b||{}),credentials:'same-origin'});return{ok:r.ok,data:await r.json().catch(()=>({}))};}
async function tryBoot(){const r=await fetch('/api/me',{credentials:'same-origin'});if(!r.ok)return;const{user}=await r.json();enterChat(user);}
$('#login').onclick=async()=>{const r=await post('/api/login',{username:$('#u').value.trim(),password:$('#p').value});if(!r.ok)return err(r.data.error||'failed');enterChat(r.data.user);};
$('#register').onclick=async()=>{const r=await post('/api/register',{username:$('#u').value.trim(),password:$('#p').value});if(!r.ok)return err(r.data.error||'failed');enterChat(r.data.user);};
$('#logout').onclick=async()=>{await post('/api/logout');location.reload();};
let socket=null,me=null;const seen=new Set();
const fmtTime=ts=>new Date(ts).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});
function appendMessage(m){if(seen.has(m.id))return;seen.add(m.id);const el=document.createElement('div');el.className='msg'+(m.user_id===me.id?' self':'');el.dataset.id=m.id;el.innerHTML='<div class="meta"><span class="dot"></span><span class="name"></span><span>·</span><span class="time"></span></div><div class="body"></div>';el.querySelector('.name').textContent=m.username;el.querySelector('.time').textContent=fmtTime(m.created_at);el.querySelector('.body').textContent=m.body;const box=$('#messages');const near=box.scrollHeight-box.scrollTop-box.clientHeight<80;box.appendChild(el);if(near)box.scrollTop=box.scrollHeight;}
function removeMessage(id){const el=document.querySelector('.msg[data-id="'+id+'"]');if(el){el.style.transition='all .3s';el.style.opacity='0';el.style.transform='scale(.95)';setTimeout(()=>el.remove(),300);}}
async function loadHistory(){const r=await fetch('/api/messages?limit=200',{credentials:'same-origin'});if(!r.ok)return;const{messages}=await r.json();for(const m of messages)appendMessage(m);$('#messages').scrollTop=$('#messages').scrollHeight;}
let typingTimer=null;
function showTyping(u){const el=$('#typing');el.innerHTML='';const s=document.createElement('span');s.textContent=u+' is typing';const d=document.createElement('span');d.className='dots';d.innerHTML='<span></span><span></span><span></span>';el.appendChild(s);el.appendChild(d);clearTimeout(typingTimer);typingTimer=setTimeout(()=>el.innerHTML='',1800);}
function enterChat(user){me=user;$('#auth-wrap').style.display='none';$('#chat').style.display='flex';$('#who').textContent='signed in as '+user.username;if(user.role==='admin')$('#adminLink').classList.remove('hidden');loadHistory();socket=io({withCredentials:true});socket.on('connect_error',()=>err('connection failed'));socket.on('message',appendMessage);socket.on('message_deleted',({id})=>removeMessage(id));socket.on('typing',({username})=>{if(username!==me.username)showTyping(username);});const input=$('#input');const send=()=>{const body=input.value.trim();if(!body)return;socket.emit('message',{body},res=>{if(!res?.ok)err(res?.error||'send failed');else err('');});input.value='';};$('#send').onclick=send;input.addEventListener('keydown',e=>{if(e.key==='Enter')send();});let lastTyping=0;input.addEventListener('input',()=>{const now=Date.now();if(now-lastTyping>1200){lastTyping=now;socket.emit('typing');}});input.focus();}
tryBoot();
</script></body></html>`;

const ADMIN_HTML = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Private Chat · Admin</title>
<style>
:root{--bg:#0a0b14;--card:rgba(22,25,42,0.72);--border:rgba(120,130,200,0.15);--border-strong:rgba(120,130,200,0.3);--text:#e6e9f5;--muted:#8b90a8;--accent:#7c5cff;--accent-grad:linear-gradient(135deg,#7c5cff,#22d3ee);--danger:#f85149}
*{box-sizing:border-box}html,body{min-height:100%;margin:0}
body{font-family:'Inter',system-ui,sans-serif;background:var(--bg);color:var(--text);padding:32px;min-height:100vh}
body::before{content:'';position:fixed;inset:0;z-index:-2;background:radial-gradient(1200px 600px at 10% -10%,rgba(124,92,255,0.15),transparent 60%),radial-gradient(1000px 500px at 100% 110%,rgba(34,211,238,0.12),transparent 60%)}
.wrap{max-width:1080px;margin:0 auto;animation:fadeUp .5s cubic-bezier(.16,1,.3,1)}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}
.top h1{font-size:22px;margin:0;font-weight:800;letter-spacing:-.5px;background:var(--accent-grad);-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--muted);font-size:13px;margin-bottom:22px}
.back{color:var(--text);text-decoration:none;font-size:13px;font-weight:500;padding:8px 14px;border-radius:10px;border:1px solid var(--border-strong);background:rgba(124,92,255,0.1);transition:all .2s}
.back:hover{background:rgba(124,92,255,0.25);border-color:var(--accent)}
table{width:100%;border-collapse:separate;border-spacing:0;background:var(--card);border:1px solid var(--border);border-radius:16px;overflow:hidden;backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px)}
th,td{padding:14px 16px;text-align:left;border-bottom:1px solid var(--border);font-size:14px}
tr:last-child td{border-bottom:0}
th{background:rgba(124,92,255,0.08);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted)}
tbody tr{transition:background .15s}
tbody tr:hover{background:rgba(124,92,255,0.05)}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:600;letter-spacing:.3px}
.badge.admin{background:rgba(124,92,255,0.2);color:#b6a4ff;border:1px solid rgba(124,92,255,0.35)}
.badge.user{background:rgba(120,130,200,0.12);color:var(--muted);border:1px solid var(--border)}
.badge.banned{background:rgba(248,81,73,0.15);color:#ff7b72;border:1px solid rgba(248,81,73,0.35)}
.badge.active{background:rgba(63,185,80,0.15);color:#7ee787;border:1px solid rgba(63,185,80,0.35)}
button{font:inherit;cursor:pointer;padding:7px 14px;border-radius:9px;font-size:12px;font-weight:600;border:1px solid var(--border-strong);background:rgba(124,92,255,0.1);color:var(--text);transition:all .15s}
button:hover:not(:disabled){background:rgba(124,92,255,0.25);border-color:var(--accent);transform:translateY(-1px)}
button.danger{background:rgba(248,81,73,0.15);border-color:rgba(248,81,73,0.4);color:#ff7b72}
button.danger:hover:not(:disabled){background:rgba(248,81,73,0.3)}
button.success{background:rgba(63,185,80,0.15);border-color:rgba(63,185,80,0.4);color:#7ee787}
button.success:hover:not(:disabled){background:rgba(63,185,80,0.3)}
button:disabled{opacity:.4;cursor:not-allowed}
.actions{display:flex;gap:6px;flex-wrap:wrap}
#msg{padding:12px 16px;background:var(--card);border:1px solid var(--border);border-radius:12px;margin-bottom:16px;display:none;font-size:13px;backdrop-filter:blur(10px);animation:fadeUp .2s}
#msg.err{border-color:rgba(248,81,73,0.5);color:#ff7b72}
#msg.ok{border-color:rgba(63,185,80,0.5);color:#7ee787}
#loading,#denied{text-align:center;padding:60px 20px;color:var(--muted);font-size:14px}
#denied a{color:#b6a4ff;text-decoration:none;font-weight:500}
#denied a:hover{text-decoration:underline}
@keyframes fadeUp{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
@media(max-width:720px){body{padding:16px}th,td{padding:10px 10px;font-size:13px}.badge{font-size:10px;padding:2px 8px}}
</style></head><body>
<div class="wrap">
  <div class="top">
    <h1>Private Chat · Admin</h1>
    <a class="back" href="/">← Back to chat</a>
  </div>
  <div class="sub">Manage users, promote admins, ban, and remove messages.</div>
  <div id="msg"></div>
  <div id="loading">loading…</div>
  <div id="denied" style="display:none">
    You need admin role to view this page.<br><br>
    <a href="/">Return to chat</a>
  </div>
  <div id="panel" style="display:none">
    <table>
      <thead><tr>
        <th>ID</th><th>Username</th><th>Role</th><th>Status</th><th>Joined</th><th>Actions</th>
      </tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </div>
</div>
<script>
const $=s=>document.querySelector(s);let me=null;
function flash(t,k){const el=$('#msg');el.textContent=t;el.className=k||'';el.style.display='block';setTimeout(()=>el.style.display='none',3000);}
async function api(u,o){const r=await fetch(u,{credentials:'same-origin',...o});const data=await r.json().catch(()=>({}));return{ok:r.ok,status:r.status,data};}
const fmtDate=ts=>new Date(ts).toLocaleDateString(undefined,{year:'numeric',month:'short',day:'numeric'});
function render(users){const rows=$('#rows');rows.innerHTML='';for(const u of users){const tr=document.createElement('tr');const self=u.id===me.id;const roleBadge='<span class="badge '+u.role+'">'+u.role+'</span>';const statusBadge=u.banned?'<span class="badge banned">banned</span>':'<span class="badge active">active</span>';tr.innerHTML='<td>'+u.id+'</td><td>'+u.username+(self?' <span class="badge user">you</span>':'')+'</td><td>'+roleBadge+'</td><td>'+statusBadge+'</td><td>'+fmtDate(u.created_at)+'</td><td><div class="actions"></div></td>';const a=tr.querySelector('.actions');if(!self){if(u.role==='admin'){const b=document.createElement('button');b.textContent='Demote';b.className='danger';b.onclick=()=>act('/api/admin/demote',{userId:u.id},'demoted '+u.username);a.appendChild(b);}else{const b=document.createElement('button');b.textContent='Promote';b.className='success';b.onclick=()=>act('/api/admin/promote',{userId:u.id},'promoted '+u.username);a.appendChild(b);}const ban=document.createElement('button');ban.textContent=u.banned?'Unban':'Ban';ban.className=u.banned?'success':'danger';ban.onclick=()=>act('/api/admin/ban',{userId:u.id,banned:u.banned?0:1},(u.banned?'unbanned ':'banned ')+u.username);a.appendChild(ban);}else{a.innerHTML='<span style="color:var(--muted);font-size:12px">—</span>';}rows.appendChild(tr);}}
async function load(){const m=await api('/api/me');if(!m.ok){$('#loading').style.display='none';$('#denied').style.display='block';return;}me=m.data.user;if(me.role!=='admin'){$('#loading').style.display='none';$('#denied').style.display='block';return;}const u=await api('/api/admin/users');$('#loading').style.display='none';if(!u.ok){flash(u.data.error||'load failed','err');return;}$('#panel').style.display='block';render(u.data.users);}
async function act(url,body,msg){const r=await api(url,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body||{})});if(!r.ok)return flash(r.data.error||'failed','err');flash(msg,'ok');await load();}
load();
</script></body></html>`;

app.get('/',      (_req, res) => res.type('html').send(CHAT_HTML));
app.get('/admin', (_req, res) => res.type('html').send(ADMIN_HTML));

const sign = (u) => jwt.sign({ id: u.id, username: u.username, role: u.role }, JWT_SECRET, { expiresIn: '30d' });
function authFromReq(req) {
  const t = req.cookies?.token; if (!t) return null;
  try { return jwt.verify(t, JWT_SECRET); } catch { return null; }
}
function requireAuth(req, res, next) {
  const u = authFromReq(req); if (!u) return res.status(401).json({ error: 'unauth' });
  req.user = u; next();
}
function requireAdmin(req, res, next) {
  const u = authFromReq(req); if (!u) return res.status(401).json({ error: 'unauth' });
  const row = db.prepare('SELECT role,banned FROM users WHERE id = ?').get(u.id);
  if (!row || row.role !== 'admin' || row.banned) return res.status(403).json({ error: 'forbidden' });
  req.user = u; next();
}

app.post('/api/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });
  if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return res.status(400).json({ error: 'username 3-24 chars, a-z0-9_' });
  if (password.length < 6) return res.status(400).json({ error: 'password min 6 chars' });
  try {
    const count = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
    const role = count === 0 ? 'admin' : 'user';
    const hash = bcrypt.hashSync(password, 10);
    const info = db.prepare('INSERT INTO users (username,password_hash,role,created_at) VALUES (?,?,?,?)')
      .run(username, hash, role, Date.now());
    const user = { id: info.lastInsertRowid, username, role };
    res.cookie('token', sign(user), { httpOnly: true, sameSite: 'lax', maxAge: 30 * 864e5 });
    res.json({ ok: true, user });
  } catch (e) {
    if (String(e).includes('UNIQUE')) return res.status(409).json({ error: 'username taken' });
    res.status(500).json({ error: 'server error' });
  }
});
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const row = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!row || !bcrypt.compareSync(password || '', row.password_hash))
    return res.status(401).json({ error: 'invalid credentials' });
  if (row.banned) return res.status(403).json({ error: 'banned' });
  const user = { id: row.id, username: row.username, role: row.role };
  res.cookie('token', sign(user), { httpOnly: true, sameSite: 'lax', maxAge: 30 * 864e5 });
  res.json({ ok: true, user });
});
app.post('/api/logout', (_req, res) => { res.clearCookie('token'); res.json({ ok: true }); });
app.get('/api/me', requireAuth, (req, res) => {
  const row = db.prepare('SELECT id,username,role,banned FROM users WHERE id = ?').get(req.user.id);
  if (!row || row.banned) return res.status(401).json({ error: 'unauth' });
  res.json({ user: row });
});
app.get('/api/messages', requireAuth, (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 100, 500);
  const before = parseInt(req.query.before, 10);
  const rows = before
    ? db.prepare('SELECT * FROM messages WHERE created_at < ? ORDER BY created_at DESC LIMIT ?').all(before, limit)
    : db.prepare('SELECT * FROM messages ORDER BY created_at DESC LIMIT ?').all(limit);
  res.json({ messages: rows.reverse() });
});
app.get('/api/admin/users', requireAdmin, (_req, res) => {
  res.json({ users: db.prepare('SELECT id,username,role,banned,created_at FROM users ORDER BY created_at ASC').all() });
});
app.post('/api/admin/promote', requireAdmin, (req, res) => {
  const { userId } = req.body || {};
  if (!userId) return res.status(400).json({ error: 'userId required' });
  if (userId === req.user.id) return res.status(400).json({ error: 'cannot change own role' });
  if (!db.prepare('SELECT id FROM users WHERE id = ?').get(userId)) return res.status(404).json({ error: 'no such user' });
  db.prepare("UPDATE users SET role='admin' WHERE id=?").run(userId);
  res.json({ ok: true });
});
app.post('/api/admin/demote', requireAdmin, (req, res) => {
  const { userId } = req.body || {};
  if (!userId) return res.status(400).json({ error: 'userId required' });
  if (userId === req.user.id) return res.status(400).json({ error: 'cannot change own role' });
  if (!db.prepare('SELECT id FROM users WHERE id = ?').get(userId)) return res.status(404).json({ error: 'no such user' });
  if (db.prepare("SELECT COUNT(*) AS c FROM users WHERE role='admin'").get().c <= 1)
    return res.status(400).json({ error: 'last admin' });
  db.prepare("UPDATE users SET role='user' WHERE id=?").run(userId);
  res.json({ ok: true });
});
app.post('/api/admin/ban', requireAdmin, (req, res) => {
  const { userId, banned } = req.body || {};
  if (!userId) return res.status(400).json({ error: 'userId required' });
  if (userId === req.user.id) return res.status(400).json({ error: 'cannot ban self' });
  db.prepare('UPDATE users SET banned=? WHERE id=?').run(banned ? 1 : 0, userId);
  res.json({ ok: true });
});
app.delete('/api/admin/messages/:id', requireAdmin, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!id) return res.status(400).json({ error: 'bad id' });
  const info = db.prepare('DELETE FROM messages WHERE id=?').run(id);
  if (info.changes === 0) return res.status(404).json({ error: 'not found' });
  io.emit('message_deleted', { id });
  res.json({ ok: true });
});
app.get('/api/admin/backup', requireAdmin, (req, res) => {
  res.download(DB_FILE, `chat-${new Date().toISOString().slice(0,10)}.db`);
});

io.use((socket, next) => {
  const raw = socket.handshake.headers.cookie || '';
  const m = raw.match(/(?:^|;\s*)token=([^;]+)/);
  if (!m) return next(new Error('unauth'));
  try {
    const p = jwt.verify(decodeURIComponent(m[1]), JWT_SECRET);
    const row = db.prepare('SELECT id,username,role,banned FROM users WHERE id=?').get(p.id);
    if (!row || row.banned) return next(new Error('unauth'));
    socket.user = row; next();
  } catch { next(new Error('unauth')); }
});
io.on('connection', (socket) => {
  const u = socket.user;
  socket.on('message', (payload, ack) => {
    const body = String(payload?.body ?? '').slice(0, 2000).trim();
    if (!body) return ack && ack({ ok: false, error: 'empty' });
    const now = Date.now();
    const info = db.prepare('INSERT INTO messages (user_id,username,body,created_at) VALUES (?,?,?,?)')
      .run(u.id, u.username, body, now);
    const msg = { id: info.lastInsertRowid, user_id: u.id, username: u.username, body, created_at: now };
    io.emit('message', msg);
    ack && ack({ ok: true, message: msg });
  });
  socket.on('typing', () => socket.broadcast.emit('typing', { username: u.username }));
});

server.listen(PORT, () => console.log(`Private Chat listening on :${PORT}`));
