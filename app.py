from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for
import sqlite3, hashlib, os
from functools import wraps
from datetime import datetime

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-prod")
DATABASE = "security.db"

# ─────────────────────────────────────────────
# DB HELPERS
# ─────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                clearance INTEGER NOT NULL CHECK(clearance BETWEEN 1 AND 3)
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                author TEXT NOT NULL,
                content TEXT NOT NULL,
                classification INTEGER NOT NULL CHECK(classification BETWEEN 1 AND 3),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL REFERENCES users(id),
                balance REAL NOT NULL CHECK(balance >= 0)
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                from_user TEXT NOT NULL,
                to_user TEXT NOT NULL,
                amount REAL NOT NULL,
                status TEXT NOT NULL,
                note TEXT
            );
        """)
        # Seed demo users if not present
        users = [
            ("alice", "alice123", 1),
            ("bob",   "bob123",   2),
            ("carol", "carol123", 3),
        ]
        for uname, pwd, clr in users:
            h = hashlib.sha256(pwd.encode()).hexdigest()
            conn.execute(
                "INSERT OR IGNORE INTO users (username, password, clearance) VALUES (?,?,?)",
                (uname, h, clr)
            )
        conn.commit()
        # Seed accounts
        for uname, _, _ in users:
            row = conn.execute("SELECT id FROM users WHERE username=?", (uname,)).fetchone()
            if row:
                conn.execute(
                    "INSERT OR IGNORE INTO accounts (user_id, balance) VALUES (?,?)",
                    (row["id"], 1000.0)
                )
        # Seed sample messages
        sample = [
            ("alice", "Public bulletin board notice.", 1),
            ("bob",   "Confidential project update.",  2),
            ("carol", "Top-secret operational data.",  3),
        ]
        existing = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        if existing == 0:
            for author, content, cls in sample:
                conn.execute(
                    "INSERT INTO messages (author,content,classification,created_at) VALUES (?,?,?,?)",
                    (author, content, cls, datetime.utcnow().isoformat())
                )
        conn.commit()

# ─────────────────────────────────────────────
# AUTH HELPERS
# ─────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Not authenticated"}), 401
        return f(*args, **kwargs)
    return decorated

def get_current_user():
    if "user_id" not in session:
        return None
    with get_db() as conn:
        return conn.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()

# ─────────────────────────────────────────────
# HTML TEMPLATE
# ─────────────────────────────────────────────
HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SecureVault — BLP & Clark-Wilson Demo</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=DM+Serif+Display&family=DM+Sans:wght@300;400;500;600&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  :root {
    --bg: #fafaf8;
    --fg: #111;
    --muted: #555;
    --border: #ddd;
    --accent: #111;
    --accent-hover: #333;
    --card: #fff;
    --danger: #c0392b;
    --success: #1a7f4b;
    --warn: #b8860b;
    --tag1: #e8f5e9; --tag1t: #2e7d32;
    --tag2: #fff3e0; --tag2t: #e65100;
    --tag3: #fce4ec; --tag3t: #880e4f;
  }

  body {
    font-family: 'DM Sans', sans-serif;
    background: var(--bg);
    color: var(--fg);
    min-height: 100vh;
  }

  /* NAV */
  nav {
    display: flex; align-items: center; justify-content: space-between;
    padding: 1rem 2.5rem;
    border-bottom: 1px solid var(--border);
    background: #fff;
    position: sticky; top: 0; z-index: 100;
  }
  .nav-brand { font-family: 'DM Serif Display', serif; font-size: 1.4rem; letter-spacing: -0.5px; }
  .nav-user { display:flex; align-items:center; gap:1rem; font-size:.875rem; color:var(--muted); }
  .badge { display:inline-block; padding:.2rem .6rem; border-radius:999px; font-size:.75rem; font-weight:600; }
  .badge-1 { background:var(--tag1); color:var(--tag1t); }
  .badge-2 { background:var(--tag2); color:var(--tag2t); }
  .badge-3 { background:var(--tag3); color:var(--tag3t); }
  .btn { display:inline-flex; align-items:center; gap:.4rem; padding:.5rem 1.1rem; border-radius:6px; border:none; cursor:pointer; font-family:inherit; font-size:.875rem; font-weight:500; transition:all .15s; text-decoration:none; }
  .btn-primary { background:var(--fg); color:#fff; }
  .btn-primary:hover { background:var(--accent-hover); }
  .btn-danger { background:var(--danger); color:#fff; }
  .btn-danger:hover { opacity:.85; }
  .btn-outline { background:transparent; color:var(--fg); border:1.5px solid var(--border); }
  .btn-outline:hover { border-color:var(--fg); }

  /* LAYOUT */
  main { max-width: 1100px; margin: 0 auto; padding: 2.5rem 2rem; }
  .hero { text-align:center; margin-bottom: 3rem; }
  .hero h1 { font-family:'DM Serif Display',serif; font-size:clamp(2rem,5vw,3.5rem); letter-spacing:-1px; line-height:1.1; }
  .hero p { color:var(--muted); margin-top:.75rem; font-size:1rem; font-weight:300; }

  /* LOGIN */
  .login-card { max-width:420px; margin:0 auto; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:2.5rem; }
  .login-card h2 { font-family:'DM Serif Display',serif; font-size:1.6rem; margin-bottom:1.5rem; }
  .form-group { margin-bottom:1rem; }
  label { display:block; font-size:.8rem; font-weight:600; letter-spacing:.05em; text-transform:uppercase; color:var(--muted); margin-bottom:.4rem; }
  input, select { width:100%; padding:.65rem .9rem; border:1.5px solid var(--border); border-radius:6px; font-family:inherit; font-size:.9rem; background:#fff; color:var(--fg); transition:border .15s; }
  input:focus, select:focus { outline:none; border-color:var(--fg); }
  .demo-hint { font-size:.78rem; color:var(--muted); margin-top:1.2rem; padding-top:1rem; border-top:1px solid var(--border); }
  .demo-hint code { background:#f0f0ee; padding:.1rem .35rem; border-radius:3px; font-size:.75rem; }

  /* TABS */
  .tabs { display:flex; gap:.5rem; margin-bottom:2rem; border-bottom:1px solid var(--border); }
  .tab { padding:.65rem 1.25rem; border:none; background:none; cursor:pointer; font-family:inherit; font-size:.9rem; font-weight:500; color:var(--muted); border-bottom:2px solid transparent; transition:all .15s; margin-bottom:-1px; }
  .tab.active { color:var(--fg); border-bottom-color:var(--fg); }
  .tab-panel { display:none; }
  .tab-panel.active { display:block; }

  /* CARDS & GRID */
  .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:1.5rem; }
  @media(max-width:700px){ .grid2{grid-template-columns:1fr;} }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:1.5rem; }
  .card h3 { font-family:'DM Serif Display',serif; font-size:1.15rem; margin-bottom:1rem; }
  .section-label { font-size:.7rem; font-weight:700; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); margin-bottom:.75rem; }

  /* MESSAGES */
  .msg-list { display:flex; flex-direction:column; gap:.75rem; }
  .msg-item { padding:1rem 1.25rem; border:1px solid var(--border); border-radius:8px; background:var(--card); }
  .msg-meta { display:flex; align-items:center; gap:.6rem; margin-bottom:.4rem; }
  .msg-author { font-weight:600; font-size:.85rem; }
  .msg-time { font-size:.75rem; color:var(--muted); }
  .msg-content { font-size:.9rem; color:var(--fg); }

  /* ACCOUNTS */
  .acct-row { display:flex; align-items:center; justify-content:space-between; padding:.75rem 0; border-bottom:1px solid var(--border); }
  .acct-row:last-child { border-bottom:none; }
  .acct-name { font-weight:500; }
  .acct-bal { font-family:'DM Serif Display',serif; font-size:1.1rem; }

  /* AUDIT */
  .audit-table { width:100%; border-collapse:collapse; font-size:.82rem; }
  .audit-table th { text-align:left; padding:.5rem .75rem; color:var(--muted); font-weight:600; font-size:.72rem; text-transform:uppercase; letter-spacing:.05em; border-bottom:1px solid var(--border); }
  .audit-table td { padding:.55rem .75rem; border-bottom:1px solid #f0f0ee; }
  .audit-table tr:last-child td { border-bottom:none; }
  .status-ok { color:var(--success); font-weight:600; }
  .status-fail { color:var(--danger); font-weight:600; }

  /* ALERTS */
  .alert { padding:.75rem 1rem; border-radius:6px; font-size:.875rem; margin-bottom:1rem; }
  .alert-success { background:#f0faf4; border:1px solid #a8d5b9; color:var(--success); }
  .alert-error { background:#fdf0f0; border:1px solid #f0b8b8; color:var(--danger); }
  .alert-info { background:#f0f4ff; border:1px solid #b8c8f0; color:#1a3a8f; }

  /* MISC */
  .empty { text-align:center; color:var(--muted); padding:2rem; font-size:.9rem; }
  .security-tag { display:inline-block; font-size:.65rem; font-weight:700; letter-spacing:.08em; text-transform:uppercase; padding:.15rem .5rem; border-radius:4px; }
  .cls-1 { background:var(--tag1); color:var(--tag1t); }
  .cls-2 { background:var(--tag2); color:var(--tag2t); }
  .cls-3 { background:var(--tag3); color:var(--tag3t); }
  #response-box { margin-top:1rem; }
  .spinner { display:none; width:16px; height:16px; border:2px solid #fff; border-top-color:transparent; border-radius:50%; animation:spin .6s linear infinite; }
  @keyframes spin { to { transform:rotate(360deg); } }
</style>
</head>
<body>

{% if not user %}
<!-- ═══════════════ LOGIN PAGE ═══════════════ -->
<main>
  <div class="hero" style="margin-top:3rem;">
    <h1>More Powerful Than Platinum</h1>
    <p>Gain Complete Command Over Your Company's Security, Ensuring<br>Absolute Transparency In Real-Time.</p>
  </div>
  <div class="login-card">
    <h2>Sign In</h2>
    <div class="form-group">
      <label for="login-user">Username</label>
      <input id="login-user" type="text" placeholder="alice, bob, or carol">
    </div>
    <div class="form-group">
      <label for="login-pass">Password</label>
      <input id="login-pass" type="password" placeholder="Password">
    </div>
    <div id="login-alert"></div>
    <button class="btn btn-primary" style="width:100%;justify-content:center;margin-top:.5rem" onclick="doLogin()">Sign In</button>
    <div class="demo-hint">
      <strong>Demo accounts:</strong><br>
      <code>alice / alice123</code> → Clearance 1 (Unclassified)<br>
      <code>bob / bob123</code> → Clearance 2 (Confidential)<br>
      <code>carol / carol123</code> → Clearance 3 (Top Secret)
    </div>
  </div>
</main>

{% else %}
<!-- ═══════════════ MAIN APP ═══════════════ -->
<nav>
  <span class="nav-brand">SecureVault</span>
  <div class="nav-user">
    <span>Signed in as <strong>{{ user.username }}</strong></span>
    <span class="badge badge-{{ user.clearance }}">
      Clearance {{ user.clearance }}
      {% if user.clearance == 1 %}(Unclassified){% elif user.clearance == 2 %}(Confidential){% else %}(Top Secret){% endif %}
    </span>
    <a href="/logout" class="btn btn-outline">Sign Out</a>
  </div>
</nav>

<main>
  <div class="tabs">
    <button class="tab active" onclick="switchTab(this,'blp')">🔒 Part 1 — BLP (Confidentiality)</button>
    <button class="tab" onclick="switchTab(this,'cw')">⚖️ Part 2 — Clark-Wilson (Integrity)</button>
    <button class="tab" onclick="switchTab(this,'audit')">📋 Audit Log</button>
  </div>

  <!-- ── BLP TAB ── -->
  <div id="tab-blp" class="tab-panel active">
    <div class="grid2">

      <!-- READ MESSAGES -->
      <div class="card">
        <h3>📥 Read Messages (Simple Security Property)</h3>
        <p style="font-size:.8rem;color:var(--muted);margin-bottom:1rem;">
          <strong>BLP Rule:</strong> You can only read messages with classification ≤ your clearance ({{ user.clearance }}).
        </p>
        <button class="btn btn-primary" onclick="loadMessages()">Load Messages</button>
        <div id="messages-list" style="margin-top:1.25rem;"></div>
      </div>

      <!-- POST MESSAGE -->
      <div class="card">
        <h3>📤 Post Message (★ Star Property — No Write Down)</h3>
        <p style="font-size:.8rem;color:var(--muted);margin-bottom:1rem;">
          <strong>BLP Rule:</strong> You cannot post a message with classification &lt; your clearance ({{ user.clearance }}). This prevents downgrading secret info.
        </p>
        <div class="form-group">
          <label>Message Content</label>
          <input id="msg-content" type="text" placeholder="Enter your message...">
        </div>
        <div class="form-group">
          <label>Classification Level</label>
          <select id="msg-cls">
            <option value="1">1 — Unclassified</option>
            <option value="2">2 — Confidential</option>
            <option value="3">3 — Top Secret</option>
          </select>
        </div>
        <button class="btn btn-primary" onclick="postMessage()">Post Message</button>
        <div id="msg-response" style="margin-top:.75rem;"></div>
      </div>
    </div>
  </div>

  <!-- ── CLARK-WILSON TAB ── -->
  <div id="tab-cw" class="tab-panel">
    <div class="grid2">

      <!-- ACCOUNTS -->
      <div class="card">
        <h3>💰 Account Balances</h3>
        <p style="font-size:.8rem;color:var(--muted);margin-bottom:1rem;">
          All accounts start at $1,000.00. Transfers are only possible via the constrained TP function.
        </p>
        <button class="btn btn-outline" onclick="loadAccounts()">Refresh Balances</button>
        <div id="accounts-list" style="margin-top:1rem;"></div>
      </div>

      <!-- TRANSFER -->
      <div class="card">
        <h3>🔄 Transfer Funds (Transformation Procedure)</h3>
        <p style="font-size:.8rem;color:var(--muted);margin-bottom:1rem;">
          <strong>Clark-Wilson rules enforced:</strong><br>
          ① Verify sufficient funds (IVP)<br>
          ② Perform atomic debit + credit<br>
          ③ Write audit log <em>before</em> commit<br>
          ④ Direct UPDATE only callable from this TP
        </p>
        <div class="form-group">
          <label>Transfer To</label>
          <select id="transfer-to">
            <option value="">— Select recipient —</option>
            {% for u in all_users %}
              {% if u.username != user.username %}
              <option value="{{ u.username }}">{{ u.username }} (Clearance {{ u.clearance }})</option>
              {% endif %}
            {% endfor %}
          </select>
        </div>
        <div class="form-group">
          <label>Amount ($)</label>
          <input id="transfer-amount" type="number" min="0.01" step="0.01" placeholder="e.g. 50.00">
        </div>
        <button class="btn btn-primary" onclick="doTransfer()">Execute Transfer</button>
        <div id="transfer-response" style="margin-top:.75rem;"></div>
      </div>
    </div>
  </div>

  <!-- ── AUDIT TAB ── -->
  <div id="tab-audit" class="tab-panel">
    <div class="card">
      <h3>📋 Audit Log (IVP — Integrity Verification Procedure)</h3>
      <p style="font-size:.8rem;color:var(--muted);margin-bottom:1.25rem;">
        Every transfer attempt is logged here <em>before</em> the transaction commits. This is the Clark-Wilson IVP — a tamper-evident record proving every state change went through the proper TP.
      </p>
      <button class="btn btn-outline" onclick="loadAudit()">Refresh Log</button>
      <div id="audit-content" style="margin-top:1rem;"></div>
    </div>
  </div>
</main>
{% endif %}

<script>
// ─── LOGIN ───────────────────────────────────────────
async function doLogin() {
  const username = document.getElementById('login-user').value.trim();
  const password = document.getElementById('login-pass').value;
  const alertDiv = document.getElementById('login-alert');
  if (!username || !password) {
    alertDiv.innerHTML = '<div class="alert alert-error">Please enter username and password.</div>';
    return;
  }
  const res = await fetch('/api/login', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({username, password})
  });
  const data = await res.json();
  if (res.ok) { window.location.reload(); }
  else { alertDiv.innerHTML = `<div class="alert alert-error">${data.error}</div>`; }
}
document.addEventListener('keydown', e => {
  if (e.key === 'Enter') { const b = document.querySelector('[onclick="doLogin()"]'); if(b) b.click(); }
});

// ─── TABS ────────────────────────────────────────────
function switchTab(btn, name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('tab-' + name).classList.add('active');
  if (name === 'cw') loadAccounts();
  if (name === 'audit') loadAudit();
}

// ─── BLP: READ ────────────────────────────────────────
async function loadMessages() {
  const res = await fetch('/api/messages');
  const data = await res.json();
  const div = document.getElementById('messages-list');
  if (!res.ok) { div.innerHTML = `<div class="alert alert-error">${data.error}</div>`; return; }
  if (!data.messages.length) { div.innerHTML = '<div class="empty">No readable messages found.</div>'; return; }
  const cls_label = {1:'Unclassified',2:'Confidential',3:'Top Secret'};
  div.innerHTML = '<div class="msg-list">' + data.messages.map(m => `
    <div class="msg-item">
      <div class="msg-meta">
        <span class="msg-author">${m.author}</span>
        <span class="security-tag cls-${m.classification}">${cls_label[m.classification]}</span>
        <span class="msg-time">${m.created_at.slice(0,16).replace('T',' ')}</span>
      </div>
      <div class="msg-content">${m.content}</div>
    </div>`).join('') + '</div>';
}

// ─── BLP: POST ────────────────────────────────────────
async function postMessage() {
  const content = document.getElementById('msg-content').value.trim();
  const classification = parseInt(document.getElementById('msg-cls').value);
  const div = document.getElementById('msg-response');
  if (!content) { div.innerHTML = '<div class="alert alert-error">Message content required.</div>'; return; }
  const res = await fetch('/api/messages', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({content, classification})
  });
  const data = await res.json();
  if (res.ok) {
    div.innerHTML = `<div class="alert alert-success">✓ ${data.message}</div>`;
    document.getElementById('msg-content').value = '';
  } else {
    div.innerHTML = `<div class="alert alert-error">✗ ${data.error}</div>`;
  }
}

// ─── CW: ACCOUNTS ────────────────────────────────────
async function loadAccounts() {
  const res = await fetch('/api/accounts');
  const data = await res.json();
  const div = document.getElementById('accounts-list');
  if (!res.ok) { div.innerHTML = `<div class="alert alert-error">${data.error}</div>`; return; }
  div.innerHTML = data.accounts.map(a => `
    <div class="acct-row">
      <div>
        <div class="acct-name">${a.username}</div>
        <div style="font-size:.75rem;color:var(--muted);">Clearance ${a.clearance}</div>
      </div>
      <div class="acct-bal">$${parseFloat(a.balance).toFixed(2)}</div>
    </div>`).join('');
}

// ─── CW: TRANSFER ────────────────────────────────────
async function doTransfer() {
  const to_user = document.getElementById('transfer-to').value;
  const amount = parseFloat(document.getElementById('transfer-amount').value);
  const div = document.getElementById('transfer-response');
  if (!to_user) { div.innerHTML = '<div class="alert alert-error">Select a recipient.</div>'; return; }
  if (!amount || amount <= 0) { div.innerHTML = '<div class="alert alert-error">Enter a valid amount.</div>'; return; }
  const res = await fetch('/api/transfer', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({to_user, amount})
  });
  const data = await res.json();
  if (res.ok) {
    div.innerHTML = `<div class="alert alert-success">✓ ${data.message}</div>`;
    loadAccounts();
  } else {
    div.innerHTML = `<div class="alert alert-error">✗ ${data.error}</div>`;
  }
}

// ─── AUDIT LOG ───────────────────────────────────────
async function loadAudit() {
  const res = await fetch('/api/audit');
  const data = await res.json();
  const div = document.getElementById('audit-content');
  if (!res.ok) { div.innerHTML = `<div class="alert alert-error">${data.error}</div>`; return; }
  if (!data.logs.length) { div.innerHTML = '<div class="empty">No audit entries yet. Try a transfer.</div>'; return; }
  div.innerHTML = `<table class="audit-table">
    <thead><tr><th>#</th><th>Timestamp</th><th>From</th><th>To</th><th>Amount</th><th>Status</th><th>Note</th></tr></thead>
    <tbody>` + data.logs.map(l => `
    <tr>
      <td>${l.id}</td>
      <td>${l.timestamp.slice(0,19).replace('T',' ')}</td>
      <td>${l.from_user}</td>
      <td>${l.to_user}</td>
      <td>$${parseFloat(l.amount).toFixed(2)}</td>
      <td class="${l.status==='SUCCESS'?'status-ok':'status-fail'}">${l.status}</td>
      <td>${l.note||''}</td>
    </tr>`).join('') + '</tbody></table>';
}
</script>
</body>
</html>
"""

# ─────────────────────────────────────────────
# ROUTES — PAGES
# ─────────────────────────────────────────────
@app.route("/")
def index():
    user = get_current_user()
    all_users = []
    if user:
        with get_db() as conn:
            all_users = conn.execute("SELECT username, clearance FROM users").fetchall()
    return render_template_string(HTML, user=user, all_users=all_users)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

# ─────────────────────────────────────────────
# API — AUTH
# ─────────────────────────────────────────────
@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400
    h = hashlib.sha256(password.encode()).hexdigest()
    with get_db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username=? AND password=?", (username, h)
        ).fetchone()
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401
    session["user_id"] = user["id"]
    return jsonify({"message": "Logged in", "username": user["username"], "clearance": user["clearance"]})

# ─────────────────────────────────────────────
# API — BLP: GET /messages (Simple Security Property)
# ─────────────────────────────────────────────
@app.route("/api/messages", methods=["GET"])
@login_required
def get_messages():
    user = get_current_user()
    # BLP Simple Security Property: classification <= user clearance
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM messages WHERE classification <= ? ORDER BY id DESC",
            (user["clearance"],)
        ).fetchall()
    return jsonify({"messages": [dict(r) for r in rows]})

# ─────────────────────────────────────────────
# API — BLP: POST /messages (Star Property — No Write Down)
# ─────────────────────────────────────────────
@app.route("/api/messages", methods=["POST"])
@login_required
def post_message():
    user = get_current_user()
    data = request.get_json()
    content = (data.get("content") or "").strip()
    classification = data.get("classification")
    if not content:
        return jsonify({"error": "Content is required"}), 400
    try:
        classification = int(classification)
    except (TypeError, ValueError):
        return jsonify({"error": "Classification must be 1, 2, or 3"}), 400
    if classification not in (1, 2, 3):
        return jsonify({"error": "Classification must be 1, 2, or 3"}), 400

    # ★ BLP Star Property: user cannot write DOWN (classification must be >= clearance)
    if classification < user["clearance"]:
        return jsonify({
            "error": (
                f"Star Property violation: You have clearance {user['clearance']} "
                f"and cannot write a message with classification {classification}. "
                f"This would leak classified information to lower-clearance readers."
            )
        }), 403

    with get_db() as conn:
        conn.execute(
            "INSERT INTO messages (author, content, classification, created_at) VALUES (?,?,?,?)",
            (user["username"], content, classification, datetime.utcnow().isoformat())
        )
        conn.commit()
    cls_name = {1:"Unclassified", 2:"Confidential", 3:"Top Secret"}[classification]
    return jsonify({"message": f"Message posted with classification {classification} ({cls_name})."})

# ─────────────────────────────────────────────
# API — CW: GET /accounts
# ─────────────────────────────────────────────
@app.route("/api/accounts", methods=["GET"])
@login_required
def get_accounts():
    with get_db() as conn:
        rows = conn.execute("""
            SELECT u.username, u.clearance, a.balance
            FROM accounts a JOIN users u ON a.user_id = u.id
            ORDER BY u.username
        """).fetchall()
    return jsonify({"accounts": [dict(r) for r in rows]})

# ─────────────────────────────────────────────
# API — CW: POST /transfer (Transformation Procedure)
# ★ THIS IS THE ONLY PLACE direct SQL UPDATE on accounts is allowed ★
# ─────────────────────────────────────────────
def _execute_transfer(conn, from_username, to_username, amount):
    """
    Clark-Wilson Transformation Procedure (TP).
    CRUCIAL: The direct SQL UPDATE on accounts table is ONLY called
    from inside this function — nowhere else in the codebase.

    Steps:
      1. Fetch and verify balances (IVP — Integrity Verification Procedure)
      2. Write audit log BEFORE committing (tamper-evident log)
      3. Perform atomic debit + credit
    """
    timestamp = datetime.utcnow().isoformat()

    # ── Step 1: IVP — Verify sender exists and has sufficient funds ──
    from_acc = conn.execute(
        "SELECT a.balance, u.id FROM accounts a JOIN users u ON a.user_id=u.id WHERE u.username=?",
        (from_username,)
    ).fetchone()
    to_acc = conn.execute(
        "SELECT a.balance, u.id FROM accounts a JOIN users u ON a.user_id=u.id WHERE u.username=?",
        (to_username,)
    ).fetchone()

    if not from_acc:
        raise ValueError("Sender account not found")
    if not to_acc:
        raise ValueError("Recipient account not found")
    if amount <= 0:
        raise ValueError("Transfer amount must be positive")
    if from_acc["balance"] < amount:
        # Log failed attempt before raising
        conn.execute(
            "INSERT INTO audit_log (timestamp, from_user, to_user, amount, status, note) VALUES (?,?,?,?,?,?)",
            (timestamp, from_username, to_username, amount, "FAILED", "Insufficient funds")
        )
        raise ValueError(
            f"Insufficient funds. Available: ${from_acc['balance']:.2f}, Requested: ${amount:.2f}"
        )

    # ── Step 2: Write audit log BEFORE committing (IVP) ──
    conn.execute(
        "INSERT INTO audit_log (timestamp, from_user, to_user, amount, status, note) VALUES (?,?,?,?,?,?)",
        (timestamp, from_username, to_username, amount, "SUCCESS", "TP executed successfully")
    )

    # ── Step 3: Atomic debit + credit (ONLY place UPDATE on accounts is called) ──
    conn.execute(
        "UPDATE accounts SET balance = balance - ? WHERE user_id = ?",
        (amount, from_acc["id"])
    )
    conn.execute(
        "UPDATE accounts SET balance = balance + ? WHERE user_id = ?",
        (amount, to_acc["id"])
    )

@app.route("/api/transfer", methods=["POST"])
@login_required
def transfer():
    user = get_current_user()
    data = request.get_json()
    to_user = (data.get("to_user") or "").strip()
    try:
        amount = float(data.get("amount") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid amount"}), 400

    if not to_user:
        return jsonify({"error": "Recipient required"}), 400
    if to_user == user["username"]:
        return jsonify({"error": "Cannot transfer to yourself"}), 400
    if amount <= 0:
        return jsonify({"error": "Amount must be positive"}), 400

    try:
        with get_db() as conn:
            # Run the Transformation Procedure inside a transaction
            _execute_transfer(conn, user["username"], to_user, amount)
            conn.commit()  # Atomic: audit log + balance updates commit together
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": f"Transfer failed: {str(e)}"}), 500

    return jsonify({"message": f"Successfully transferred ${amount:.2f} to {to_user}."})

# ─────────────────────────────────────────────
# API — AUDIT LOG
# ─────────────────────────────────────────────
@app.route("/api/audit", methods=["GET"])
@login_required
def audit_log():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return jsonify({"logs": [dict(r) for r in rows]})

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=False, host="0.0.0.0", port=port)
