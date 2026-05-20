"""
TY Feedback System - Employee Suggestion & Complaint Portal
Run: python3 app.py
"""

import sqlite3, os, base64, uuid, json
from datetime import datetime
from functools import wraps
from flask import (Flask, render_template_string, request, redirect,
                   url_for, session, flash, jsonify, send_from_directory)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = "TY-FEEDBACK-SECRET-2024"

DB_PATH = "feedback.db"
UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ─────────────── DB INIT ───────────────
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'employee',
        display_name TEXT,
        department TEXT,
        created_at TEXT DEFAULT (datetime('now','localtime'))
    );
    CREATE TABLE IF NOT EXISTS memos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        memo_no TEXT UNIQUE,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        category TEXT NOT NULL,
        priority TEXT NOT NULL DEFAULT 'medium',
        department TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        is_anonymous INTEGER DEFAULT 0,
        submitter_id INTEGER,
        submitter_name TEXT,
        image_path TEXT,
        response TEXT,
        responded_by TEXT,
        responded_at TEXT,
        created_at TEXT DEFAULT (datetime('now','localtime')),
        updated_at TEXT DEFAULT (datetime('now','localtime'))
    );
    """)
    # seed users
    users = [
        ("TY01", generate_password_hash("TY01"), "admin", "ผู้ดูแลระบบ", "Management"),
        ("TY2",  generate_password_hash("TY2"),  "staff", "เจ้าหน้าที่", "HR"),
        ("TY3",  generate_password_hash("TY3"),  "employee", "พนักงาน", "Production"),
    ]
    for u in users:
        try:
            c.execute("INSERT INTO users (username,password,role,display_name,department) VALUES (?,?,?,?,?)", u)
        except sqlite3.IntegrityError:
            pass
    # seed sample memos
    samples = [
        ("MEMO-001","แนะนำปรับปรุงพื้นที่ทำงาน","พื้นที่ Production Line 3 มีน้ำมันหกบนพื้น ควรทำความสะอาดให้บ่อยขึ้น","Safety","high","Production","in_progress",0,3,"TY3",None),
        ("MEMO-002","คุณภาพสินค้าไม่ผ่านมาตรฐาน","ชิ้นงาน Lot 2024-11 มีรอยขีดข่วน ควรตรวจสอบกระบวนการผลิต","Quality","medium","QC","resolved",0,3,"TY3",None),
        ("MEMO-003","ข้อเสนอแนะด้าน 5ส","ควรจัดพื้นที่วางเครื่องมือให้เป็นระเบียบมากขึ้น","5ส","low","Production","pending",1,None,"ไม่ระบุชื่อ",None),
        ("MEMO-004","ปัญหาเครื่องจักรขัดข้อง","เครื่อง CNC หมายเลข 5 มีเสียงดังผิดปกติ","Production","high","Maintenance","pending",0,3,"TY3",None),
        ("MEMO-005","ร้องเรียนสภาพแวดล้อม","อุณหภูมิในห้องทำงานร้อนมาก ควรปรับ AC","Complaint","medium","Admin","in_progress",0,3,"TY3",None),
    ]
    for s in samples:
        try:
            c.execute("""INSERT OR IGNORE INTO memos
                (memo_no,title,description,category,priority,department,status,is_anonymous,submitter_id,submitter_name,image_path)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""", s)
        except: pass
    conn.commit()
    conn.close()

# ─────────────── HELPERS ───────────────
def login_required(f):
    @wraps(f)
    def decorated(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") not in ("admin",):
            flash("คุณไม่มีสิทธิ์เข้าถึงหน้านี้", "error")
            return redirect(url_for("dashboard"))
        return f(*a, **kw)
    return decorated

def staff_required(f):
    @wraps(f)
    def decorated(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") not in ("admin","staff"):
            flash("คุณไม่มีสิทธิ์เข้าถึงหน้านี้", "error")
            return redirect(url_for("dashboard"))
        return f(*a, **kw)
    return decorated

def allowed_file(filename):
    return "." in filename and filename.rsplit(".",1)[1].lower() in ALLOWED_EXTENSIONS

def gen_memo_no():
    conn = get_db()
    count = conn.execute("SELECT COUNT(*) FROM memos").fetchone()[0]
    conn.close()
    return f"MEMO-{(count+1):04d}"

# ─────────────── ROUTES ───────────────
@app.route("/")
def index():
    return redirect(url_for("dashboard") if "user_id" in session else url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        uname = request.form.get("username","").strip()
        pwd   = request.form.get("password","").strip()
        conn  = get_db()
        user  = conn.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password"], pwd):
            session["user_id"]      = user["id"]
            session["username"]     = user["username"]
            session["role"]         = user["role"]
            session["display_name"] = user["display_name"] or user["username"]
            session["department"]   = user["department"] or ""
            return redirect(url_for("dashboard"))
        flash("ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง", "error")
    return render_template_string(LOGIN_HTML)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ─────────────── SHARED CSS / JS ───────────────
BASE_STYLE = """
@import url('https://fonts.googleapis.com/css2?family=Noto+Sans+Thai:wght@300;400;500;600;700&family=Sarabun:wght@300;400;500;600;700&display=swap');
@import url('https://cdn.jsdelivr.net/npm/@tabler/icons-webfont@3.19.0/dist/tabler-icons.min.css');

*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0f1117;--bg2:#161b27;--bg3:#1e2535;--card:#1a2132;
  --border:#2a3448;--border2:#3a4a68;
  --text:#e8edf5;--text2:#8a9bc0;--text3:#5a6a8a;
  --accent:#4f8ef7;--accent2:#3d7ae5;
  --success:#22c55e;--warning:#f59e0b;--danger:#ef4444;--info:#06b6d4;
  --safety:#ef4444;--quality:#f59e0b;--production:#4f8ef7;
  --fives:#22c55e;--complaint:#a855f7;
  --r:10px;--r2:6px;--r3:14px;
  --shadow:0 4px 24px rgba(0,0,0,0.4);
  --font:'Sarabun','Noto Sans Thai',sans-serif;
}
body{font-family:var(--font);background:var(--bg);color:var(--text);font-size:15px;line-height:1.6;min-height:100vh}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
input,select,textarea{
  background:var(--bg3);border:1px solid var(--border2);border-radius:var(--r2);
  color:var(--text);padding:8px 12px;font-family:var(--font);font-size:14px;width:100%;
  transition:border-color .2s,box-shadow .2s;outline:none;
}
input:focus,select:focus,textarea:focus{
  border-color:var(--accent);box-shadow:0 0 0 3px rgba(79,142,247,.15)
}
button,.btn{
  display:inline-flex;align-items:center;gap:6px;
  padding:8px 18px;border-radius:var(--r2);font-family:var(--font);font-size:14px;
  font-weight:500;cursor:pointer;border:none;transition:all .2s;
}
.btn-primary{background:var(--accent);color:#fff}
.btn-primary:hover{background:var(--accent2);transform:translateY(-1px)}
.btn-danger{background:var(--danger);color:#fff}
.btn-danger:hover{background:#dc2626}
.btn-success{background:var(--success);color:#fff}
.btn-success:hover{background:#16a34a}
.btn-ghost{background:transparent;color:var(--text2);border:1px solid var(--border)}
.btn-ghost:hover{background:var(--bg3);border-color:var(--border2)}
.btn-sm{padding:5px 12px;font-size:13px}
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--r);padding:20px;box-shadow:var(--shadow)}
.badge{display:inline-flex;align-items:center;gap:4px;padding:3px 10px;border-radius:20px;font-size:12px;font-weight:600}
.badge-pending{background:rgba(245,158,11,.15);color:var(--warning)}
.badge-in_progress{background:rgba(79,142,247,.15);color:var(--accent)}
.badge-resolved{background:rgba(34,197,94,.15);color:var(--success)}
.badge-closed{background:rgba(90,106,138,.2);color:var(--text3)}
.badge-high{background:rgba(239,68,68,.15);color:var(--danger)}
.badge-medium{background:rgba(245,158,11,.15);color:var(--warning)}
.badge-low{background:rgba(34,197,94,.15);color:var(--success)}
.cat-Safety{background:rgba(239,68,68,.15);color:#f87171;border:1px solid rgba(239,68,68,.3)}
.cat-Quality{background:rgba(245,158,11,.15);color:#fcd34d;border:1px solid rgba(245,158,11,.3)}
.cat-Production{background:rgba(79,142,247,.15);color:#93c5fd;border:1px solid rgba(79,142,247,.3)}
.cat-5ส{background:rgba(34,197,94,.15);color:#86efac;border:1px solid rgba(34,197,94,.3)}
.cat-Complaint{background:rgba(168,85,247,.15);color:#d8b4fe;border:1px solid rgba(168,85,247,.3)}
.sidebar{position:fixed;top:0;left:0;height:100vh;width:220px;background:var(--bg2);
  border-right:1px solid var(--border);display:flex;flex-direction:column;z-index:100;overflow-y:auto}
.sidebar-logo{padding:22px 20px 16px;border-bottom:1px solid var(--border)}
.sidebar-logo h2{font-size:18px;font-weight:700;color:var(--text);letter-spacing:.5px}
.sidebar-logo span{font-size:12px;color:var(--text2)}
.sidebar-nav{padding:12px 0;flex:1}
.nav-section{padding:6px 16px 4px;font-size:11px;font-weight:600;color:var(--text3);letter-spacing:1px;text-transform:uppercase}
.nav-item{display:flex;align-items:center;gap:10px;padding:9px 20px;color:var(--text2);
  font-size:14px;transition:all .15s;cursor:pointer;border-left:3px solid transparent}
.nav-item:hover{background:var(--bg3);color:var(--text);border-left-color:var(--border2)}
.nav-item.active{background:rgba(79,142,247,.12);color:var(--accent);border-left-color:var(--accent)}
.nav-item i{font-size:18px;width:20px}
.sidebar-footer{padding:16px 20px;border-top:1px solid var(--border)}
.user-chip{display:flex;align-items:center;gap:10px}
.user-av{width:34px;height:34px;border-radius:50%;background:var(--accent);
  display:flex;align-items:center;justify-content:center;font-weight:700;font-size:14px;color:#fff;flex-shrink:0}
.user-info p{font-size:13px;font-weight:500;margin:0}
.user-info span{font-size:11px;color:var(--text2)}
.main{margin-left:220px;min-height:100vh;padding:28px 32px}
.page-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:24px}
.page-header h1{font-size:22px;font-weight:600}
.page-header p{font-size:14px;color:var(--text2);margin-top:2px}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:16px;margin-bottom:28px}
.stat-card{background:var(--card);border:1px solid var(--border);border-radius:var(--r);padding:20px;
  display:flex;flex-direction:column;gap:8px;position:relative;overflow:hidden}
.stat-card::before{content:'';position:absolute;top:0;right:0;width:80px;height:80px;
  border-radius:50%;opacity:.08;transform:translate(20px,-20px)}
.stat-card.blue::before{background:var(--accent)}
.stat-card.warn::before{background:var(--warning)}
.stat-card.go::before{background:var(--success)}
.stat-card.info::before{background:var(--info)}
.stat-num{font-size:32px;font-weight:700;line-height:1}
.stat-label{font-size:13px;color:var(--text2)}
.stat-icon{font-size:26px;opacity:.6;margin-bottom:4px}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:14px}
th{padding:10px 14px;text-align:left;font-size:12px;font-weight:600;
   color:var(--text3);letter-spacing:.5px;text-transform:uppercase;
   border-bottom:1px solid var(--border)}
td{padding:11px 14px;border-bottom:1px solid var(--border);vertical-align:middle}
tr:last-child td{border-bottom:none}
tr:hover td{background:rgba(255,255,255,.02)}
.form-group{margin-bottom:18px}
.form-group label{display:block;font-size:13px;font-weight:500;color:var(--text2);margin-bottom:6px}
.form-row{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.alert{padding:12px 16px;border-radius:var(--r2);font-size:14px;margin-bottom:16px;display:flex;align-items:center;gap:8px}
.alert-error{background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.3);color:#fca5a5}
.alert-success{background:rgba(34,197,94,.15);border:1px solid rgba(34,197,94,.3);color:#86efac}
.alert-info{background:rgba(79,142,247,.15);border:1px solid rgba(79,142,247,.3);color:#93c5fd}
.memo-no{font-family:monospace;font-size:12px;color:var(--text3);background:var(--bg3);
  padding:2px 8px;border-radius:4px}
.priority-dot{width:8px;height:8px;border-radius:50%;display:inline-block}
.dot-high{background:var(--danger)}
.dot-medium{background:var(--warning)}
.dot-low{background:var(--success)}
.empty-state{text-align:center;padding:60px 20px;color:var(--text3)}
.empty-state i{font-size:48px;display:block;margin-bottom:12px;opacity:.4}
.empty-state p{font-size:15px}
.chip{display:inline-flex;align-items:center;gap:5px;padding:4px 12px;
  background:var(--bg3);border:1px solid var(--border);border-radius:20px;font-size:12px;color:var(--text2)}
.modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:500;
  display:flex;align-items:center;justify-content:center}
.modal{background:var(--bg2);border:1px solid var(--border2);border-radius:var(--r3);
  padding:28px;width:100%;max-width:480px;max-height:90vh;overflow-y:auto}
.modal h3{font-size:18px;margin-bottom:18px}
.tab-bar{display:flex;gap:2px;background:var(--bg3);border-radius:var(--r2);padding:3px;margin-bottom:20px}
.tab{padding:7px 16px;border-radius:6px;font-size:13px;font-weight:500;cursor:pointer;
  color:var(--text2);transition:all .2s}
.tab.active{background:var(--accent);color:#fff}
.progress-bar{height:6px;border-radius:3px;background:var(--bg3);overflow:hidden}
.progress-fill{height:100%;border-radius:3px;transition:width .4s}
.img-preview{max-width:100%;max-height:300px;border-radius:var(--r2);border:1px solid var(--border);margin-top:8px}
@media(max-width:768px){
  .sidebar{width:60px}
  .sidebar-logo h2,.sidebar-logo span,.nav-item span,.user-info{display:none}
  .nav-item{padding:12px;justify-content:center}
  .main{margin-left:60px;padding:16px}
  .form-row{grid-template-columns:1fr}
}
"""

# ─────────────── LAYOUT HELPER ───────────────
def layout(page_name, content, extra_js=""):
    role = session.get("role","")
    dname= session.get("display_name","")
    un   = session.get("username","")
    initials = dname[:2].upper() if dname else "?"
    role_label = {"admin":"ผู้ดูแลระบบ","staff":"เจ้าหน้าที่","employee":"พนักงาน"}.get(role,role)

    staff_nav = ""
    if role in ("admin","staff"):
        staff_nav = f"""
        <div class="nav-section">จัดการ</div>
        <a href="/inbox" class="nav-item {'active' if page_name=='inbox' else ''}">
          <i class="ti ti-inbox"></i><span>กล่องรับ Memo</span>
        </a>
        <a href="/manage" class="nav-item {'active' if page_name=='manage' else ''}">
          <i class="ti ti-list-check"></i><span>จัดการทั้งหมด</span>
        </a>
        <a href="/reports" class="nav-item {'active' if page_name=='reports' else ''}">
          <i class="ti ti-chart-bar"></i><span>รายงาน</span>
        </a>"""

    admin_nav = ""
    if role == "admin":
        admin_nav = f"""
        <div class="nav-section">ผู้ดูแล</div>
        <a href="/admin/users" class="nav-item {'active' if page_name=='admin_users' else ''}">
          <i class="ti ti-users"></i><span>จัดการผู้ใช้</span>
        </a>"""

    return f"""<!DOCTYPE html><html lang="th"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TY Feedback | {page_name}</title>
<style>{BASE_STYLE}</style></head><body>
<nav class="sidebar">
  <div class="sidebar-logo">
    <h2><i class="ti ti-message-report" style="color:var(--accent)"></i> TY System</h2>
    <span>Feedback & Complaint Portal</span>
  </div>
  <div class="sidebar-nav">
    <div class="nav-section">หลัก</div>
    <a href="/dashboard" class="nav-item {'active' if page_name=='dashboard' else ''}">
      <i class="ti ti-layout-dashboard"></i><span>Dashboard</span>
    </a>
    <a href="/submit" class="nav-item {'active' if page_name=='submit' else ''}">
      <i class="ti ti-send"></i><span>ส่ง Memo</span>
    </a>
    <a href="/my-memos" class="nav-item {'active' if page_name=='memos' else ''}">
      <i class="ti ti-notes"></i><span>กล่องจดหมาย</span>
    </a>
    {staff_nav}
    {admin_nav}
  </div>
  <div class="sidebar-footer">
    <div class="user-chip">
      <div class="user-av">{initials}</div>
      <div class="user-info">
        <p>{dname}</p>
        <span>{role_label}</span>
      </div>
    </div>
    <a href="/logout" class="btn btn-ghost btn-sm" style="margin-top:10px;width:100%;justify-content:center">
      <i class="ti ti-logout"></i><span>ออกจากระบบ</span>
    </a>
  </div>
</nav>
<main class="main">{content}</main>
<script>
// Live stats refresh
setInterval(()=>{{
  fetch('/api/stats').then(r=>r.json()).then(d=>{{
    const el=document.getElementById('live-pending');
    if(el) el.textContent=d.pending;
  }})
}},30000);
{extra_js}
</script>
</body></html>"""

# ─────────────── FLASH HELPER ───────────────
def flash_html():
    return """{% with msgs = get_flashed_messages(with_categories=true) %}
{% for cat,msg in msgs %}
<div class="alert alert-{{cat}}"><i class="ti ti-{{'check-circle' if cat=='success' else 'alert-circle'}}"></i>{{msg}}</div>
{% endfor %}{% endwith %}"""

# ─────────────── TEMPLATES ───────────────
LOGIN_HTML = """<!DOCTYPE html><html lang="th"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TY Feedback – เข้าสู่ระบบ</title>
<style>""" + BASE_STYLE + """
body{display:flex;align-items:center;justify-content:center;min-height:100vh;
  background:radial-gradient(ellipse at 20% 50%,rgba(79,142,247,.08) 0%,transparent 60%),var(--bg)}
.login-card{width:100%;max-width:400px;background:var(--card);border:1px solid var(--border);
  border-radius:var(--r3);padding:40px;box-shadow:0 20px 60px rgba(0,0,0,.5)}
.login-logo{text-align:center;margin-bottom:32px}
.login-logo .icon-wrap{width:64px;height:64px;background:linear-gradient(135deg,var(--accent),#7c3aed);
  border-radius:16px;display:flex;align-items:center;justify-content:center;margin:0 auto 14px;font-size:32px}
.login-logo h1{font-size:22px;font-weight:700;margin-bottom:4px}
.login-logo p{font-size:13px;color:var(--text2)}
.role-tabs{display:grid;grid-template-columns:1fr 1fr 1fr;gap:6px;margin-bottom:24px}
.role-tab{padding:8px;border-radius:var(--r2);border:1px solid var(--border);text-align:center;
  cursor:pointer;font-size:13px;color:var(--text2);transition:all .2s}
.role-tab:hover{border-color:var(--border2);background:var(--bg3)}
.role-tab.sel{border-color:var(--accent);background:rgba(79,142,247,.12);color:var(--accent)}
.role-tab i{display:block;font-size:20px;margin-bottom:4px}
.hint{font-size:12px;color:var(--text3);margin-top:4px}
</style></head><body>
<div class="login-card">
  <div class="login-logo">
    <div class="icon-wrap"><i class="ti ti-message-report" style="color:#fff"></i></div>
    <h1>TY Feedback Portal</h1>
    <p>ระบบรับข้อเสนอแนะและร้องเรียน</p>
  </div>
  {% with msgs = get_flashed_messages(with_categories=true) %}
  {% for cat,msg in msgs %}
  <div class="alert alert-{{cat}}"><i class="ti ti-alert-circle"></i>{{msg}}</div>
  {% endfor %}{% endwith %}
  <div class="role-tabs" id="roleTabs">
    <div class="role-tab sel" onclick="setRole('employee','TY3','TY3',this)">
      <i class="ti ti-user"></i>พนักงาน
    </div>
    <div class="role-tab" onclick="setRole('staff','TY2','TY2',this)">
      <i class="ti ti-user-check"></i>Staff
    </div>
    <div class="role-tab" onclick="setRole('admin','TY01','TY01',this)">
      <i class="ti ti-shield-check"></i>Admin
    </div>
  </div>
  <form method="POST">
    <div class="form-group">
      <label>ชื่อผู้ใช้</label>
      <input type="text" name="username" id="ufield" value="TY3" required autocomplete="username">
    </div>
    <div class="form-group">
      <label>รหัสผ่าน</label>
      <input type="password" name="password" id="pfield" value="TY3" required autocomplete="current-password">
      <div class="hint" id="hint">พนักงาน: TY3 / TY3</div>
    </div>
    <button type="submit" class="btn btn-primary" style="width:100%;justify-content:center;padding:11px;font-size:15px">
      <i class="ti ti-login"></i> เข้าสู่ระบบ
    </button>
  </form>
</div>
<script>
function setRole(r,u,p,el){
  document.querySelectorAll('.role-tab').forEach(x=>x.classList.remove('sel'));
  el.classList.add('sel');
  document.getElementById('ufield').value=u;
  document.getElementById('pfield').value=p;
  const hints={employee:'พนักงาน: TY3 / TY3',staff:'Staff: TY2 / TY2',admin:'Admin: TY01 / TY01'};
  document.getElementById('hint').textContent=hints[r];
}
</script></body></html>"""

DASHBOARD_HTML = """{{ layout('dashboard', content) }}"""

def render_dashboard(stats, recent, by_cat, by_dept):
    role = session.get("role","")
    title_txt = "Dashboard ภาพรวม" if role in ("admin","staff") else "Memos ของฉัน"

    cat_bars = ""
    total_cnt = stats["total"] or 1
    cat_colors = {"Safety":"var(--danger)","Quality":"var(--warning)",
                  "Production":"var(--accent)","5ส":"var(--success)","Complaint":"#a855f7"}
    for row in by_cat:
        c = row["category"]; cnt = row["cnt"]
        pct = round(cnt/total_cnt*100)
        col = cat_colors.get(c,"var(--text2)")
        cat_bars += f"""<div style="margin-bottom:12px">
          <div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px">
            <span class="badge {f'cat-{c}'}">{c}</span>
            <span style="color:var(--text2)">{cnt} รายการ ({pct}%)</span>
          </div>
          <div class="progress-bar"><div class="progress-fill" style="width:{pct}%;background:{col}"></div></div>
        </div>"""

    stat_lbl = {"pending":"รอดำเนินการ","in_progress":"กำลังดำเนิน","resolved":"แก้ไขแล้ว","closed":"ปิด"}
    recent_rows = ""
    for m in recent:
        slbl = stat_lbl.get(m['status'], m['status'])
        recent_rows += f"""<tr>
          <td><span class="memo-no">{m['memo_no']}</span></td>
          <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{m['title']}</td>
          <td><span class="badge cat-{m['category']}">{m['category']}</span></td>
          <td><span class="badge badge-{m['status']}">{slbl}</span></td>
          <td><a href="/memo/{m['id']}" class="btn btn-ghost btn-sm"><i class="ti ti-eye"></i></a></td>
        </tr>"""

    if not recent_rows:
        recent_rows = '<tr><td colspan="5"><div class="empty-state"><i class="ti ti-inbox"></i><p>ยังไม่มีรายการ</p></div></td></tr>'

    return f"""
    <div class="page-header">
      <div>
        <h1><i class="ti ti-layout-dashboard" style="color:var(--accent)"></i> {title_txt}</h1>
        <p>ข้อมูล ณ เวลาปัจจุบัน — รีเฟรชอัตโนมัติทุก 30 วินาที</p>
      </div>
      <a href="/submit" class="btn btn-primary"><i class="ti ti-plus"></i> ส่ง Memo ใหม่</a>
    </div>
    <div class="stats-grid">
      <div class="stat-card blue">
        <div class="stat-icon" style="color:var(--accent)"><i class="ti ti-file-text"></i></div>
        <div class="stat-num">{stats['total']}</div>
        <div class="stat-label">Memo ทั้งหมด</div>
      </div>
      <div class="stat-card warn">
        <div class="stat-icon" style="color:var(--warning)"><i class="ti ti-clock"></i></div>
        <div class="stat-num" id="live-pending">{stats['pending']}</div>
        <div class="stat-label">รอดำเนินการ</div>
      </div>
      <div class="stat-card info">
        <div class="stat-icon" style="color:var(--info)"><i class="ti ti-refresh"></i></div>
        <div class="stat-num">{stats['in_progress']}</div>
        <div class="stat-label">กำลังดำเนินการ</div>
      </div>
      <div class="stat-card go">
        <div class="stat-icon" style="color:var(--success)"><i class="ti ti-check"></i></div>
        <div class="stat-num">{stats['resolved']}</div>
        <div class="stat-label">แก้ไขแล้ว</div>
      </div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1.5fr;gap:20px">
      <div class="card">
        <h3 style="font-size:15px;margin-bottom:16px;color:var(--text2);font-weight:500">
          <i class="ti ti-chart-pie" style="color:var(--accent)"></i> แยกตามประเภท
        </h3>
        {cat_bars or '<div class="empty-state" style="padding:20px"><p>ยังไม่มีข้อมูล</p></div>'}
      </div>
      <div class="card">
        <h3 style="font-size:15px;margin-bottom:16px;color:var(--text2);font-weight:500">
          <i class="ti ti-history" style="color:var(--accent)"></i> รายการล่าสุด
        </h3>
        <div class="table-wrap">
          <table><thead><tr>
            <th>เลขที่</th><th>หัวข้อ</th><th>ประเภท</th><th>สถานะ</th><th></th>
          </tr></thead><tbody>{recent_rows}</tbody></table>
        </div>
      </div>
    </div>"""

@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()
    role = session["role"]
    uid  = session["user_id"]
    if role in ("admin","staff"):
        total   = conn.execute("SELECT COUNT(*) FROM memos").fetchone()[0]
        pending = conn.execute("SELECT COUNT(*) FROM memos WHERE status='pending'").fetchone()[0]
        inprog  = conn.execute("SELECT COUNT(*) FROM memos WHERE status='in_progress'").fetchone()[0]
        resolved= conn.execute("SELECT COUNT(*) FROM memos WHERE status='resolved'").fetchone()[0]
        recent  = conn.execute("SELECT * FROM memos ORDER BY created_at DESC LIMIT 5").fetchall()
        by_cat  = conn.execute("SELECT category, COUNT(*) as cnt FROM memos GROUP BY category").fetchall()
        by_dept = conn.execute("SELECT department, COUNT(*) as cnt FROM memos GROUP BY department").fetchall()
    else:
        total   = conn.execute("SELECT COUNT(*) FROM memos WHERE submitter_id=?", (uid,)).fetchone()[0]
        pending = conn.execute("SELECT COUNT(*) FROM memos WHERE submitter_id=? AND status='pending'", (uid,)).fetchone()[0]
        inprog  = conn.execute("SELECT COUNT(*) FROM memos WHERE submitter_id=? AND status='in_progress'", (uid,)).fetchone()[0]
        resolved= conn.execute("SELECT COUNT(*) FROM memos WHERE submitter_id=? AND status='resolved'", (uid,)).fetchone()[0]
        recent  = conn.execute("SELECT * FROM memos WHERE submitter_id=? ORDER BY created_at DESC LIMIT 5", (uid,)).fetchall()
        by_cat  = conn.execute("SELECT category, COUNT(*) as cnt FROM memos WHERE submitter_id=? GROUP BY category", (uid,)).fetchall()
        by_dept = []
    conn.close()
    stats = {"total":total,"pending":pending,"in_progress":inprog,"resolved":resolved}
    content = render_dashboard(stats, recent, by_cat, by_dept)
    return layout("dashboard", content)

SUBMIT_HTML_TEMPLATE = None

@app.route("/submit", methods=["GET","POST"])
@login_required
def submit():
    if request.method == "POST":
        title     = request.form.get("title","").strip()
        desc      = request.form.get("description","").strip()
        category  = request.form.get("category","")
        priority  = request.form.get("priority","medium")
        dept      = request.form.get("department","")
        anon      = 1 if request.form.get("anonymous") else 0
        image_path= None
        if not title or not desc or not category:
            flash("กรุณากรอกข้อมูลให้ครบถ้วน","error")
        else:
            if "image" in request.files:
                f = request.files["image"]
                if f and f.filename and allowed_file(f.filename):
                    ext  = f.filename.rsplit(".",1)[1].lower()
                    name = f"{uuid.uuid4().hex}.{ext}"
                    f.save(os.path.join(UPLOAD_FOLDER, name))
                    image_path = name
            conn = get_db()
            conn.execute("""INSERT INTO memos
                (memo_no,title,description,category,priority,department,is_anonymous,submitter_id,submitter_name,image_path)
                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (gen_memo_no(), title, desc, category, priority, dept,
                 anon,
                 None if anon else session["user_id"],
                 "ไม่ระบุชื่อ" if anon else session["display_name"],
                 image_path))
            conn.commit()
            conn.close()
            flash("ส่ง Memo สำเร็จแล้ว ✓","success")
            from flask import redirect as red
            return red(url_for("my_memos"))

    alerts_html = ""
    from flask import get_flashed_messages
    for cat, msg in get_flashed_messages(with_categories=True):
        icon = "check-circle" if cat == "success" else "alert-circle"
        alerts_html += f'<div class="alert alert-{cat}"><i class="ti ti-{icon}"></i>{msg}</div>'

    content = f"""
    <div class="page-header">
      <div><h1><i class="ti ti-send" style="color:var(--accent)"></i> ส่ง Memo ใหม่</h1>
      <p>กรอกรายละเอียดข้อเสนอแนะหรือร้องเรียน</p></div>
    </div>
    {alerts_html}
    <div style="max-width:680px">
    <div class="card">
    <form method="POST" enctype="multipart/form-data">
      <div class="form-group">
        <label>หัวข้อ Memo <span style="color:var(--danger)">*</span></label>
        <input type="text" name="title" placeholder="ระบุหัวข้อโดยย่อ..." required maxlength="100">
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>ประเภทปัญหา <span style="color:var(--danger)">*</span></label>
          <select name="category" required>
            <option value="">-- เลือกประเภท --</option>
            <option value="Safety">🔴 Safety – ความปลอดภัย</option>
            <option value="Quality">🟡 Quality – คุณภาพ</option>
            <option value="Production">🔵 Production – การผลิต</option>
            <option value="5ส">🟢 5ส – ความสะอาด</option>
            <option value="Complaint">🟣 Complaint – ร้องเรียน</option>
          </select>
        </div>
        <div class="form-group">
          <label>ระดับความสำคัญ</label>
          <select name="priority">
            <option value="low">🟢 Low – ทั่วไป</option>
            <option value="medium" selected>🟡 Medium – ปานกลาง</option>
            <option value="high">🔴 High – เร่งด่วน</option>
          </select>
        </div>
      </div>
      <div class="form-group">
        <label>แผนก / พื้นที่</label>
        <select name="department">
          <option value="">-- เลือกแผนก --</option>
          <option>Production</option><option>QC</option><option>Maintenance</option>
          <option>HR</option><option>Admin</option><option>Warehouse</option><option>Safety</option>
        </select>
      </div>
      <div class="form-group">
        <label>รายละเอียด <span style="color:var(--danger)">*</span></label>
        <textarea name="description" rows="5" placeholder="อธิบายปัญหาหรือข้อเสนอแนะโดยละเอียด..." required></textarea>
      </div>
      <div class="form-group">
        <label>แนบรูปภาพ (ถ้ามี)</label>
        <input type="file" name="image" accept="image/*" id="imgInput" style="padding:6px">
        <div id="imgPreviewWrap" style="display:none">
          <img id="imgPreview" class="img-preview" src="" alt="preview">
        </div>
        <div class="hint" style="margin-top:6px;font-size:12px;color:var(--text3)">รองรับ JPG, PNG, GIF, WEBP (ขนาดไม่เกิน 5MB)</div>
      </div>
      <div class="form-group" style="display:flex;align-items:center;gap:10px;padding:12px;
        background:var(--bg3);border-radius:var(--r2);border:1px solid var(--border)">
        <input type="checkbox" name="anonymous" id="anonCheck" style="width:18px;height:18px;flex-shrink:0">
        <label for="anonCheck" style="margin:0;color:var(--text);cursor:pointer">
          <span style="font-weight:500">โหมดไม่ระบุชื่อ</span>
          <span style="color:var(--text3);font-size:12px;display:block">ชื่อของคุณจะไม่ปรากฏในรายงาน</span>
        </label>
      </div>
      <div style="display:flex;gap:12px;margin-top:8px">
        <button type="submit" class="btn btn-primary" style="flex:1;justify-content:center;padding:11px">
          <i class="ti ti-send"></i> ส่ง Memo
        </button>
        <a href="/dashboard" class="btn btn-ghost" style="padding:11px 20px">ยกเลิก</a>
      </div>
    </form>
    </div></div>"""

    js = """
document.getElementById('imgInput').addEventListener('change',function(){
  const f=this.files[0];
  if(f){
    const r=new FileReader();
    r.onload=e=>{
      document.getElementById('imgPreview').src=e.target.result;
      document.getElementById('imgPreviewWrap').style.display='block';
    };r.readAsDataURL(f);
  }
});"""
    return layout("submit", content, js)

@app.route("/my-memos")
@login_required
def my_memos():
    conn  = get_db()
    uid   = session["user_id"]
    role  = session["role"]
    status_filter = request.args.get("status","")
    q = "SELECT * FROM memos"
    params = []
    if role == "employee":
        q += " WHERE submitter_id=?"
        params.append(uid)
        if status_filter:
            q += " AND status=?"
            params.append(status_filter)
    else:
        if status_filter:
            q += " WHERE status=?"
            params.append(status_filter)
    q += " ORDER BY created_at DESC"
    memos = conn.execute(q, params).fetchall()
    conn.close()

    status_labels = {"pending":"รอดำเนินการ","in_progress":"กำลังดำเนินการ","resolved":"แก้ไขแล้ว","closed":"ปิด"}
    rows = ""
    for m in memos:
        anon_badge = '<span class="chip" style="font-size:11px"><i class="ti ti-eye-off" style="font-size:12px"></i>ไม่ระบุชื่อ</span>' if m["is_anonymous"] else ""
        img_icon  = '<i class="ti ti-photo" style="color:var(--text3)"></i>' if m["image_path"] else ""
        rows += f"""<tr>
          <td><span class="memo-no">{m['memo_no']}</span></td>
          <td>
            <div style="font-weight:500">{m['title']}</div>
            <div style="font-size:12px;color:var(--text3)">{m['created_at'][:16]}</div>
            {anon_badge}
          </td>
          <td><span class="badge cat-{m['category']}">{m['category']}</span></td>
          <td>
            <span class="priority-dot dot-{m['priority']}"></span>
            {{'high':'สูง','medium':'กลาง','low':'ต่ำ'}}.get('{m['priority']}','{m['priority']}')
          </td>
          <td><span class="badge badge-{m['status']}">{status_labels.get(m['status'],m['status'])}</span></td>
          <td>{img_icon}</td>
          <td><a href="/memo/{m['id']}" class="btn btn-ghost btn-sm"><i class="ti ti-eye"></i> ดู</a></td>
        </tr>"""

    if not rows:
        rows = '<tr><td colspan="7"><div class="empty-state"><i class="ti ti-inbox"></i><p>ยังไม่มีรายการ</p></div></td></tr>'

    pri_map = {"'high'":"สูง","'medium'":"กลาง","'low'":"ต่ำ"}

    filter_tabs = ""
    for sf, lbl in [("","ทั้งหมด"),("pending","รอดำเนินการ"),("in_progress","กำลังดำเนิน"),("resolved","แก้ไขแล้ว")]:
        active = "active" if status_filter == sf else ""
        filter_tabs += f'<a href="?status={sf}" class="tab {active}">{lbl}</a>'

    content = f"""
    <div class="page-header">
      <div><h1><i class="ti ti-notes" style="color:var(--accent)"></i> กล่องรับ Memo</h1>
      <p>รายการ Memo ทั้งหมด</p></div>
      <a href="/submit" class="btn btn-primary"><i class="ti ti-plus"></i> ส่ง Memo ใหม่</a>
    </div>
    <div class="tab-bar">{filter_tabs}</div>
    <div class="card">
    <div class="table-wrap">
    <table><thead><tr>
      <th>เลขที่</th><th>หัวข้อ</th><th>ประเภท</th><th>ความสำคัญ</th><th>สถานะ</th><th>ไฟล์</th><th>ดำเนินการ</th>
    </tr></thead><tbody>{rows}</tbody></table>
    </div></div>"""
    return layout("memos", content)

@app.route("/memo/<int:memo_id>", methods=["GET","POST"])
@login_required
def memo_detail(memo_id):
    conn = get_db()
    memo = conn.execute("SELECT * FROM memos WHERE id=?", (memo_id,)).fetchone()
    if not memo:
        conn.close()
        flash("ไม่พบ Memo ดังกล่าว","error")
        from flask import redirect as red
        return red(url_for("my_memos"))
    role = session["role"]
    uid  = session["user_id"]
    if role == "employee" and memo["submitter_id"] != uid:
        conn.close()
        flash("คุณไม่มีสิทธิ์ดู Memo นี้","error")
        from flask import redirect as red
        return red(url_for("my_memos"))
    if request.method == "POST" and role in ("admin","staff"):
        new_status = request.form.get("status")
        response   = request.form.get("response","").strip()
        conn.execute("""UPDATE memos SET status=?,response=?,responded_by=?,
            responded_at=datetime('now','localtime'),updated_at=datetime('now','localtime')
            WHERE id=?""", (new_status, response, session["display_name"], memo_id))
        conn.commit()
        flash("อัปเดตสถานะสำเร็จ","success")
        conn.close()
        from flask import redirect as red
        return red(url_for("memo_detail", memo_id=memo_id))
    conn.close()

    # re-fetch after possible update
    conn = get_db()
    memo = conn.execute("SELECT * FROM memos WHERE id=?", (memo_id,)).fetchone()
    conn.close()

    img_html = ""
    if memo["image_path"]:
        img_html = f'<div class="form-group"><label>รูปภาพแนบ</label><br><img src="/uploads/{memo["image_path"]}" class="img-preview"></div>'

    resp_html = ""
    if memo["response"]:
        resp_html = f"""<div style="background:rgba(79,142,247,.08);border:1px solid rgba(79,142,247,.2);
          border-radius:var(--r2);padding:14px;margin-top:12px">
          <div style="font-size:12px;color:var(--text3);margin-bottom:6px">
            <i class="ti ti-message-reply"></i> ตอบโดย {memo['responded_by']} เมื่อ {memo['responded_at'][:16]}
          </div>
          <p style="margin:0">{memo['response']}</p>
        </div>"""

    update_form = ""
    if role in ("admin","staff"):
        update_form = f"""
        <div class="card" style="margin-top:20px">
          <h3 style="font-size:15px;margin-bottom:14px;color:var(--text2)"><i class="ti ti-edit" style="color:var(--accent)"></i> อัปเดตสถานะ</h3>
          <form method="POST">
            <div class="form-row">
              <div class="form-group">
                <label>สถานะ</label>
                <select name="status">
                  <option value="pending" {'selected' if memo['status']=='pending' else ''}>รอดำเนินการ</option>
                  <option value="in_progress" {'selected' if memo['status']=='in_progress' else ''}>กำลังดำเนินการ</option>
                  <option value="resolved" {'selected' if memo['status']=='resolved' else ''}>แก้ไขแล้ว</option>
                  <option value="closed" {'selected' if memo['status']=='closed' else ''}>ปิด</option>
                </select>
              </div>
            </div>
            <div class="form-group">
              <label>ตอบกลับ / หมายเหตุ</label>
              <textarea name="response" rows="3" placeholder="ระบุการดำเนินการหรือคำตอบ...">{memo['response'] or ''}</textarea>
            </div>
            <button type="submit" class="btn btn-primary"><i class="ti ti-device-floppy"></i> บันทึก</button>
          </form>
        </div>"""

        if role == "admin":
            update_form += f"""
            <form method="POST" action="/admin/memo/delete/{memo_id}"
              onsubmit="return confirm('ยืนยันการลบ Memo นี้?')" style="margin-top:10px">
              <button type="submit" class="btn btn-danger btn-sm"><i class="ti ti-trash"></i> ลบ Memo นี้</button>
            </form>"""

    status_labels = {"pending":"รอดำเนินการ","in_progress":"กำลังดำเนินการ","resolved":"แก้ไขแล้ว","closed":"ปิด"}
    alerts_html = ""
    from flask import get_flashed_messages
    for cat, msg in get_flashed_messages(with_categories=True):
        icon = "check-circle" if cat == "success" else "alert-circle"
        alerts_html += f'<div class="alert alert-{cat}"><i class="ti ti-{icon}"></i>{msg}</div>'

    content = f"""
    <div class="page-header">
      <div>
        <a href="/my-memos" style="color:var(--text3);font-size:13px"><i class="ti ti-arrow-left"></i> กลับ</a>
        <h1 style="margin-top:6px"><span class="memo-no">{memo['memo_no']}</span> {memo['title']}</h1>
        <p>{memo['created_at'][:16]} • ส่งโดย {memo['submitter_name']}</p>
      </div>
    </div>
    {alerts_html}
    <div style="display:grid;grid-template-columns:2fr 1fr;gap:20px;align-items:start">
      <div>
        <div class="card">
          <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px">
            <span class="badge cat-{memo['category']}">{memo['category']}</span>
            <span class="badge badge-{memo['status']}">{status_labels.get(memo['status'],memo['status'])}</span>
            <span class="badge badge-{memo['priority']}">Priority: {memo['priority']}</span>
            {'<span class="chip"><i class="ti ti-eye-off" style="font-size:12px"></i>ไม่ระบุชื่อ</span>' if memo['is_anonymous'] else ''}
          </div>
          <div class="form-group"><label>รายละเอียด</label>
            <div style="background:var(--bg3);border-radius:var(--r2);padding:14px;line-height:1.7">
              {memo['description']}
            </div>
          </div>
          {img_html}
          {resp_html}
        </div>
      </div>
      <div class="card">
        <h3 style="font-size:14px;margin-bottom:14px;color:var(--text2)"><i class="ti ti-info-circle"></i> ข้อมูล</h3>
        <div style="font-size:13px;display:flex;flex-direction:column;gap:10px">
          <div><span style="color:var(--text3)">แผนก</span><div style="margin-top:2px">{memo['department'] or '—'}</div></div>
          <div><span style="color:var(--text3)">สร้างเมื่อ</span><div style="margin-top:2px">{memo['created_at'][:16]}</div></div>
          <div><span style="color:var(--text3)">อัปเดตล่าสุด</span><div style="margin-top:2px">{memo['updated_at'][:16]}</div></div>
          {f'<div><span style="color:var(--text3)">ตอบโดย</span><div style="margin-top:2px">{memo["responded_by"]}</div></div>' if memo["responded_by"] else ''}
        </div>
      </div>
    </div>
    {update_form}"""
    return layout("detail", content)

@app.route("/inbox")
@staff_required
def inbox():
    conn  = get_db()
    memos = conn.execute(
        "SELECT * FROM memos WHERE status='pending' ORDER BY CASE priority WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, created_at ASC"
    ).fetchall()
    conn.close()
    pri_labels = {"high":"🔴 สูง","medium":"🟡 กลาง","low":"🟢 ต่ำ"}
    rows = ""
    for m in memos:
        plbl = pri_labels.get(m['priority'], m['priority'])
        rows += f"""<tr>
          <td><span class="memo-no">{m['memo_no']}</span></td>
          <td><div style="font-weight:500">{m['title']}</div>
              <div style="font-size:12px;color:var(--text3)">{m['submitter_name']} • {m['created_at'][:16]}</div></td>
          <td><span class="badge cat-{m['category']}">{m['category']}</span></td>
          <td><span class="badge badge-{m['priority']}">{plbl}</span></td>
          <td>{m['department'] or '—'}</td>
          <td><a href="/memo/{m['id']}" class="btn btn-primary btn-sm"><i class="ti ti-arrow-right"></i> ดำเนินการ</a></td>
        </tr>"""
    if not rows:
        rows = '<tr><td colspan="6"><div class="empty-state"><i class="ti ti-check-circle" style="color:var(--success)"></i><p>ไม่มีรายการรอดำเนินการ</p></div></td></tr>'
    content = f"""
    <div class="page-header">
      <div><h1><i class="ti ti-inbox" style="color:var(--warning)"></i> กล่องรับ — รอดำเนินการ</h1>
      <p>Memo ที่ยังไม่ได้รับการดำเนินการ เรียงตามความสำคัญ</p></div>
      <div class="chip"><i class="ti ti-clock"></i> {len(memos)} รายการ</div>
    </div>
    <div class="card">
    <div class="table-wrap">
    <table><thead><tr>
      <th>เลขที่</th><th>หัวข้อ</th><th>ประเภท</th><th>ความสำคัญ</th><th>แผนก</th><th>ดำเนินการ</th>
    </tr></thead><tbody>{rows}</tbody></table>
    </div></div>"""
    return layout("inbox", content)

@app.route("/manage")
@staff_required
def manage():
    conn   = get_db()
    status = request.args.get("status","")
    cat    = request.args.get("category","")
    q      = "SELECT * FROM memos WHERE 1=1"
    params = []
    if status: q += " AND status=?"; params.append(status)
    if cat:    q += " AND category=?"; params.append(cat)
    q += " ORDER BY created_at DESC"
    memos  = conn.execute(q, params).fetchall()
    conn.close()

    status_labels = {"pending":"รอดำเนินการ","in_progress":"กำลังดำเนิน","resolved":"แก้ไขแล้ว","closed":"ปิด"}
    rows = ""
    for m in memos:
        del_btn = f'<form method="POST" action="/admin/memo/delete/{m["id"]}" style="display:inline" onsubmit="return confirm(\'ลบ?\')"><button class="btn btn-danger btn-sm"><i class="ti ti-trash"></i></button></form>' if session["role"] == "admin" else ""
        rows += f"""<tr>
          <td><span class="memo-no">{m['memo_no']}</span></td>
          <td style="max-width:200px"><div style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{m['title']}</div>
            <div style="font-size:12px;color:var(--text3)">{m['submitter_name']} • {m['created_at'][:10]}</div></td>
          <td><span class="badge cat-{m['category']}">{m['category']}</span></td>
          <td><span class="badge badge-{m['priority']}">{m['priority']}</span></td>
          <td><span class="badge badge-{m['status']}">{status_labels.get(m['status'],m['status'])}</span></td>
          <td>{m['department'] or '—'}</td>
          <td style="white-space:nowrap">
            <a href="/memo/{m['id']}" class="btn btn-ghost btn-sm"><i class="ti ti-eye"></i></a>
            {del_btn}
          </td>
        </tr>"""

    if not rows:
        rows = '<tr><td colspan="7"><div class="empty-state"><i class="ti ti-search"></i><p>ไม่พบรายการ</p></div></td></tr>'

    filter_html = f"""
    <form method="GET" style="display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap">
      <div class="form-group" style="margin:0;flex:1;min-width:140px">
        <label style="font-size:12px">สถานะ</label>
        <select name="status" onchange="this.form.submit()">
          <option value="">ทั้งหมด</option>
          <option value="pending" {'selected' if status=='pending' else ''}>รอดำเนินการ</option>
          <option value="in_progress" {'selected' if status=='in_progress' else ''}>กำลังดำเนิน</option>
          <option value="resolved" {'selected' if status=='resolved' else ''}>แก้ไขแล้ว</option>
          <option value="closed" {'selected' if status=='closed' else ''}>ปิด</option>
        </select>
      </div>
      <div class="form-group" style="margin:0;flex:1;min-width:140px">
        <label style="font-size:12px">ประเภท</label>
        <select name="category" onchange="this.form.submit()">
          <option value="">ทั้งหมด</option>
          <option value="Safety" {'selected' if cat=='Safety' else ''}>Safety</option>
          <option value="Quality" {'selected' if cat=='Quality' else ''}>Quality</option>
          <option value="Production" {'selected' if cat=='Production' else ''}>Production</option>
          <option value="5ส" {'selected' if cat=='5ส' else ''}>5ส</option>
          <option value="Complaint" {'selected' if cat=='Complaint' else ''}>Complaint</option>
        </select>
      </div>
      <a href="/manage" class="btn btn-ghost btn-sm">รีเซ็ต</a>
    </form>"""

    content = f"""
    <div class="page-header">
      <div><h1><i class="ti ti-list-check" style="color:var(--accent)"></i> จัดการ Memo ทั้งหมด</h1>
      <p>กรอง ดู และอัปเดตสถานะ Memo</p></div>
      <div class="chip"><i class="ti ti-files"></i> {len(memos)} รายการ</div>
    </div>
    <div class="card" style="margin-bottom:16px">{filter_html}</div>
    <div class="card">
    <div class="table-wrap">
    <table><thead><tr>
      <th>เลขที่</th><th>หัวข้อ</th><th>ประเภท</th><th>Priority</th><th>สถานะ</th><th>แผนก</th><th>ดำเนินการ</th>
    </tr></thead><tbody>{rows}</tbody></table>
    </div></div>"""
    return layout("manage", content)

@app.route("/reports")
@staff_required
def reports():
    conn   = get_db()
    by_cat  = conn.execute("SELECT category, COUNT(*) as cnt FROM memos GROUP BY category ORDER BY cnt DESC").fetchall()
    by_stat = conn.execute("SELECT status, COUNT(*) as cnt FROM memos GROUP BY status").fetchall()
    by_dept = conn.execute("SELECT department, COUNT(*) as cnt FROM memos WHERE department!='' GROUP BY department ORDER BY cnt DESC LIMIT 8").fetchall()
    by_pri  = conn.execute("SELECT priority, COUNT(*) as cnt FROM memos GROUP BY priority").fetchall()
    monthly = conn.execute("""SELECT strftime('%Y-%m', created_at) as month, COUNT(*) as cnt
        FROM memos GROUP BY month ORDER BY month DESC LIMIT 6""").fetchall()
    conn.close()

    def bar_section(title, icon, data, colors):
        total = sum(r["cnt"] for r in data) or 1
        html  = f'<div class="card"><h3 style="font-size:14px;margin-bottom:14px;color:var(--text2)"><i class="ti ti-{icon}" style="color:var(--accent)"></i> {title}</h3>'
        for row in data:
            pct = round(row[0] if isinstance(row[0],int) else row["cnt"], 0)
            cnt = row["cnt"] if "cnt" in row.keys() else row[1]
            key = row[0] if not isinstance(row[0],int) else str(row[0])
            label = {"pending":"รอดำเนินการ","in_progress":"กำลังดำเนิน","resolved":"แก้ไขแล้ว",
                     "closed":"ปิด","high":"สูง","medium":"กลาง","low":"ต่ำ"}.get(key, key)
            pct2 = round(cnt/total*100)
            col  = colors.get(key, "var(--text2)")
            html += f"""<div style="margin-bottom:12px">
              <div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:5px">
                <span>{label}</span><span style="color:var(--text3)">{cnt} ({pct2}%)</span>
              </div>
              <div class="progress-bar"><div class="progress-fill" style="width:{pct2}%;background:{col}"></div></div>
            </div>"""
        html += "</div>"
        return html

    cat_html  = bar_section("ตามประเภท","chart-bar",by_cat,
        {"Safety":"var(--danger)","Quality":"var(--warning)","Production":"var(--accent)","5ส":"var(--success)","Complaint":"#a855f7"})
    stat_html = bar_section("ตามสถานะ","activity",by_stat,
        {"pending":"var(--warning)","in_progress":"var(--accent)","resolved":"var(--success)","closed":"var(--text3)"})
    pri_html  = bar_section("ตามความสำคัญ","flag",by_pri,
        {"high":"var(--danger)","medium":"var(--warning)","low":"var(--success)"})

    dept_rows = "".join(
        f'<tr><td>{r["department"]}</td><td style="text-align:right"><strong>{r["cnt"]}</strong></td></tr>'
        for r in by_dept
    ) or '<tr><td colspan="2" style="text-align:center;color:var(--text3)">ไม่มีข้อมูล</td></tr>'

    monthly_rows = "".join(
        f'<tr><td>{r["month"]}</td><td style="text-align:right"><strong>{r["cnt"]}</strong></td></tr>'
        for r in monthly
    ) or '<tr><td colspan="2" style="text-align:center;color:var(--text3)">ไม่มีข้อมูล</td></tr>'

    content = f"""
    <div class="page-header">
      <div><h1><i class="ti ti-chart-bar" style="color:var(--accent)"></i> รายงานและสถิติ</h1>
      <p>ภาพรวมสถิติ Memo แยกตามมิติต่างๆ</p></div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px;margin-bottom:20px">
      {cat_html}{stat_html}{pri_html}
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
      <div class="card">
        <h3 style="font-size:14px;margin-bottom:14px;color:var(--text2)"><i class="ti ti-building" style="color:var(--accent)"></i> ตามแผนก</h3>
        <table><thead><tr><th>แผนก</th><th style="text-align:right">จำนวน</th></tr></thead>
        <tbody>{dept_rows}</tbody></table>
      </div>
      <div class="card">
        <h3 style="font-size:14px;margin-bottom:14px;color:var(--text2)"><i class="ti ti-calendar" style="color:var(--accent)"></i> รายเดือน</h3>
        <table><thead><tr><th>เดือน</th><th style="text-align:right">จำนวน</th></tr></thead>
        <tbody>{monthly_rows}</tbody></table>
      </div>
    </div>"""
    return layout("reports", content)

@app.route("/admin/users")
@admin_required
def admin_users():
    conn  = get_db()
    users = conn.execute("SELECT * FROM users ORDER BY role, username").fetchall()
    conn.close()

    alerts_html = ""
    from flask import get_flashed_messages
    for cat, msg in get_flashed_messages(with_categories=True):
        icon = "check-circle" if cat == "success" else "alert-circle"
        alerts_html += f'<div class="alert alert-{cat}"><i class="ti ti-{icon}"></i>{msg}</div>'

    role_badge = {"admin":"<span class='badge badge-high'>Admin</span>",
                  "staff":"<span class='badge badge-in_progress'>Staff</span>",
                  "employee":"<span class='badge badge-resolved'>Employee</span>"}

    rows = ""
    for u in users:
        me = "✓" if u["id"] == session["user_id"] else ""
        rows += f"""<tr>
          <td><code style="font-size:13px">{u['username']}</code> {me}</td>
          <td>{u['display_name'] or '—'}</td>
          <td>{role_badge.get(u['role'],u['role'])}</td>
          <td>{u['department'] or '—'}</td>
          <td>{u['created_at'][:10]}</td>
          <td>
            <button class="btn btn-ghost btn-sm" onclick="openEdit({u['id']},'{u['username']}','{u['display_name'] or ''}','{u['role']}','{u['department'] or ''}')">
              <i class="ti ti-edit"></i>
            </button>
            {'<form method="POST" action="/admin/users/delete/'+str(u['id'])+'" style="display:inline" onsubmit="return confirm(\'ลบผู้ใช้ '+u['username']+'?\')">' +
             '<button class="btn btn-danger btn-sm"><i class="ti ti-trash"></i></button></form>'
             if u['id'] != session['user_id'] else ''}
          </td>
        </tr>"""

    content = f"""
    <div class="page-header">
      <div><h1><i class="ti ti-users" style="color:var(--accent)"></i> จัดการผู้ใช้งาน</h1>
      <p>เพิ่ม แก้ไข หรือลบบัญชีผู้ใช้</p></div>
      <button class="btn btn-primary" onclick="document.getElementById('addModal').style.display='flex'">
        <i class="ti ti-user-plus"></i> เพิ่มผู้ใช้
      </button>
    </div>
    {alerts_html}
    <div class="card">
    <div class="table-wrap">
    <table><thead><tr>
      <th>Username</th><th>ชื่อ</th><th>บทบาท</th><th>แผนก</th><th>สร้างเมื่อ</th><th>ดำเนินการ</th>
    </tr></thead><tbody>{rows}</tbody></table>
    </div></div>

    <!-- Add Modal -->
    <div id="addModal" class="modal-overlay" style="display:none" onclick="if(event.target==this)this.style.display='none'">
      <div class="modal">
        <h3><i class="ti ti-user-plus" style="color:var(--accent)"></i> เพิ่มผู้ใช้ใหม่</h3>
        <form method="POST" action="/admin/users/add">
          <div class="form-group"><label>Username</label><input name="username" required placeholder="เช่น TY4"></div>
          <div class="form-group"><label>รหัสผ่าน</label><input type="password" name="password" required></div>
          <div class="form-group"><label>ชื่อที่แสดง</label><input name="display_name" placeholder="ชื่อ-นามสกุล"></div>
          <div class="form-row">
            <div class="form-group"><label>บทบาท</label>
              <select name="role">
                <option value="employee">Employee</option>
                <option value="staff">Staff</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            <div class="form-group"><label>แผนก</label>
              <select name="department">
                <option value="">-- เลือก --</option>
                <option>Production</option><option>QC</option><option>Maintenance</option>
                <option>HR</option><option>Admin</option><option>Warehouse</option><option>Safety</option>
              </select>
            </div>
          </div>
          <div style="display:flex;gap:10px">
            <button type="submit" class="btn btn-primary"><i class="ti ti-check"></i> บันทึก</button>
            <button type="button" class="btn btn-ghost" onclick="document.getElementById('addModal').style.display='none'">ยกเลิก</button>
          </div>
        </form>
      </div>
    </div>

    <!-- Edit Modal -->
    <div id="editModal" class="modal-overlay" style="display:none" onclick="if(event.target==this)this.style.display='none'">
      <div class="modal">
        <h3><i class="ti ti-edit" style="color:var(--accent)"></i> แก้ไขผู้ใช้: <span id="editName"></span></h3>
        <form method="POST" id="editForm">
          <div class="form-group"><label>ชื่อที่แสดง</label><input name="display_name" id="editDname"></div>
          <div class="form-group"><label>รหัสผ่านใหม่ (เว้นว่างถ้าไม่เปลี่ยน)</label>
            <input type="password" name="password" placeholder="เว้นว่างถ้าไม่เปลี่ยน"></div>
          <div class="form-row">
            <div class="form-group"><label>บทบาท</label>
              <select name="role" id="editRole">
                <option value="employee">Employee</option>
                <option value="staff">Staff</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            <div class="form-group"><label>แผนก</label>
              <select name="department" id="editDept">
                <option value="">-- เลือก --</option>
                <option>Production</option><option>QC</option><option>Maintenance</option>
                <option>HR</option><option>Admin</option><option>Warehouse</option><option>Safety</option>
              </select>
            </div>
          </div>
          <div style="display:flex;gap:10px">
            <button type="submit" class="btn btn-primary"><i class="ti ti-device-floppy"></i> บันทึก</button>
            <button type="button" class="btn btn-ghost" onclick="document.getElementById('editModal').style.display='none'">ยกเลิก</button>
          </div>
        </form>
      </div>
    </div>"""

    js = """
function openEdit(id,un,dn,role,dept){
  document.getElementById('editName').textContent=un;
  document.getElementById('editForm').action='/admin/users/edit/'+id;
  document.getElementById('editDname').value=dn;
  document.getElementById('editRole').value=role;
  document.getElementById('editDept').value=dept;
  document.getElementById('editModal').style.display='flex';
}"""
    return layout("admin_users", content, js)

@app.route("/admin/memo/delete/<int:memo_id>", methods=["POST"])
@admin_required
def admin_delete_memo(memo_id):
    conn = get_db()
    conn.execute("DELETE FROM memos WHERE id=?", (memo_id,))
    conn.commit()
    conn.close()
    flash("ลบ Memo สำเร็จ","success")
    from flask import redirect as red
    return red(url_for("manage"))

@app.route("/admin/users/add", methods=["POST"])
@admin_required
def admin_add_user():
    uname = request.form.get("username","").strip()
    pwd   = request.form.get("password","").strip()
    role  = request.form.get("role","employee")
    dname = request.form.get("display_name","").strip()
    dept  = request.form.get("department","").strip()
    if not uname or not pwd:
        flash("กรุณากรอกข้อมูลให้ครบ","error")
        from flask import redirect as red
        return red(url_for("admin_users"))
    conn = get_db()
    try:
        conn.execute("INSERT INTO users (username,password,role,display_name,department) VALUES (?,?,?,?,?)",
                     (uname, generate_password_hash(pwd), role, dname, dept))
        conn.commit()
        flash(f"เพิ่มผู้ใช้ {uname} สำเร็จ","success")
    except sqlite3.IntegrityError:
        flash("ชื่อผู้ใช้นี้มีอยู่แล้ว","error")
    conn.close()
    from flask import redirect as red
    return red(url_for("admin_users"))

@app.route("/admin/users/edit/<int:uid>", methods=["POST"])
@admin_required
def admin_edit_user(uid):
    role  = request.form.get("role","employee")
    dname = request.form.get("display_name","").strip()
    dept  = request.form.get("department","").strip()
    pwd   = request.form.get("password","").strip()
    conn  = get_db()
    if pwd:
        conn.execute("UPDATE users SET role=?,display_name=?,department=?,password=? WHERE id=?",
                     (role, dname, dept, generate_password_hash(pwd), uid))
    else:
        conn.execute("UPDATE users SET role=?,display_name=?,department=? WHERE id=?",
                     (role, dname, dept, uid))
    conn.commit()
    conn.close()
    flash("แก้ไขข้อมูลผู้ใช้สำเร็จ","success")
    from flask import redirect as red
    return red(url_for("admin_users"))

@app.route("/admin/users/delete/<int:uid>", methods=["POST"])
@admin_required
def admin_delete_user(uid):
    if uid == session["user_id"]:
        flash("ไม่สามารถลบบัญชีของตนเองได้","error")
        from flask import redirect as red
        return red(url_for("admin_users"))
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id=?", (uid,))
    conn.commit()
    conn.close()
    flash("ลบผู้ใช้สำเร็จ","success")
    from flask import redirect as red
    return red(url_for("admin_users"))

@app.route("/uploads/<path:filename>")
@login_required
def uploaded_file(filename):
    return send_from_directory(UPLOAD_FOLDER, filename)

@app.route("/api/stats")
@login_required
def api_stats():
    conn    = get_db()
    pending = conn.execute("SELECT COUNT(*) FROM memos WHERE status='pending'").fetchone()[0]
    total   = conn.execute("SELECT COUNT(*) FROM memos").fetchone()[0]
    conn.close()
    return jsonify({"pending": pending, "total": total, "ts": datetime.now().strftime("%H:%M:%S")})

if __name__ == "__main__":
    init_db()
    print("\n" + "="*55)
    print("  TY Feedback & Complaint Portal")
    print("="*55)
    print("  URL  : http://localhost:5000")
    print("  ─────────────────────────────")
    print("  พนักงาน : TY3   / TY3")
    print("  Staff   : TY2   / TY2")
    print("  Admin   : TY01  / TY01")
    print("="*55 + "\n")
    app.run(debug=True, host="0.0.0.0", port=5000)