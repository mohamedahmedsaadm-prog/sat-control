#!/usr/bin/env python3
"""SatControl server: accounts, receiver serials, audio, channel files.
Run: ADMIN_PASSWORD=secret python3 server.py [port]
"""
import hashlib, hmac, json, os, secrets, sqlite3, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sat.db")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "change-me")
YEAR = 365 * 24 * 3600

DATABASE_URL = os.environ.get("DATABASE_URL", "")

class PgCursor:
    def __init__(self, cur, lastrowid=None):
        self.cur = cur; self.lastrowid = lastrowid
    def fetchone(self):
        r = self.cur.fetchone()
        if r is None: return None
        return dict(zip([d.name for d in self.cur.description], r))
    def __iter__(self):
        cols = [d.name for d in self.cur.description]
        for r in self.cur.fetchall():
            yield dict(zip(cols, r))

class PgConn:
    def __init__(self):
        import psycopg
        self.c = psycopg.connect(DATABASE_URL, autocommit=False)
    def execute(self, sql, params=()):
        sql = sql.replace("COLLATE NOCASE", "")
        sql = sql.replace("?", "%s")
        lastrowid = None
        cur = self.c.cursor()
        if sql.strip().upper().startswith("INSERT INTO") and "TOKENS" not in sql.upper():
            cur.execute(sql + " RETURNING id", params)
            lastrowid = cur.fetchone()[0]
        else:
            cur.execute(sql, params)
        return PgCursor(cur, lastrowid)
    def executescript(self, script):
        cur = self.c.cursor()
        for stmt in script.split(";"):
            if stmt.strip():
                cur.execute(stmt.replace("INTEGER PRIMARY KEY", "SERIAL PRIMARY KEY"))
    def commit(self): self.c.commit()
    def close(self): self.c.close()

def db():
    if DATABASE_URL:
        return PgConn()
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def init():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY, username TEXT UNIQUE, pass_hash TEXT, created INTEGER);
    CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, user_id INTEGER);
    CREATE TABLE IF NOT EXISTS devices(
      id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, model TEXT,
      serial TEXT UNIQUE, expires INTEGER, created INTEGER);
    CREATE TABLE IF NOT EXISTS audio(
      id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, url TEXT,
      top_display INTEGER DEFAULT 1, created INTEGER);
    CREATE TABLE IF NOT EXISTS files(
      id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, note TEXT, created INTEGER);
    """)
    c.commit(); c.close()

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 60000).hex()
    return f"{salt}${h}"

def check_pw(pw, stored):
    try:
        salt = stored.split("$")[0]
        return hmac.compare_digest(hash_pw(pw, salt), stored)
    except Exception:
        return False

ADMIN_HTML = """<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>لوحة تحكم رسيفراتي</title>
<style>body{font-family:system-ui;background:#070b18;color:#f2f5ff;margin:0;padding:20px}
.card{background:#131c36;border-radius:18px;padding:18px;margin:14px 0}
input,button{padding:12px;border-radius:12px;border:0;margin:4px;font-size:16px}
input{background:#1b2748;color:#fff}button{background:#ff7a1a;color:#fff;font-weight:bold;cursor:pointer}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #26325c;text-align:right}
.big{font-size:34px;color:#2ee6a8;font-weight:bold}</style></head><body>
<h1>رسيفراتي — لوحة التحكم</h1>
<div class="card"><input id="pw" type="password" placeholder="كلمة مرور الأدمن">
<button onclick="load()">دخول</button> <span id="msg"></span></div>
<div id="out"></div>
<script>
async function load(){
  const r=await fetch('/api/admin/overview',{headers:{'X-Admin':document.getElementById('pw').value}});
  if(!r.ok){document.getElementById('msg').textContent='كلمة المرور غلط';return;}
  const d=await r.json();
  let h='<div class="card"><span class="big">'+d.users+'</span> مستخدم &nbsp; <span class="big">'+d.devices.length+'</span> جهاز &nbsp; <span class="big">'+d.audio+'</span> صوتية</div>';
  h+='<div class="card"><h2>الأجهزة</h2><table><tr><th>المستخدم</th><th>الجهاز</th><th>الموديل</th><th>السيريال</th><th>الانتهاء</th></tr>';
  for(const x of d.devices)h+='<tr><td>'+x.username+'</td><td>'+x.name+'</td><td>'+x.model+'</td><td>'+x.serial+'</td><td>'+new Date(x.expires*1000).toLocaleDateString('ar-EG')+'</td></tr>';
  h+='</table></div>';
  document.getElementById('out').innerHTML=h;
}
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Admin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.end_headers(); self.wfile.write(body)
    def do_OPTIONS(self): self.send_json(200, {"ok": True})
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n: return {}
        try: return json.loads(self.rfile.read(n).decode())
        except Exception: return {}
    def user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "): return None
        c = db()
        row = c.execute("SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token=?",
                        (auth[7:],)).fetchone()
        c.close(); return row

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/admin"):
            body = ADMIN_HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers(); self.wfile.write(body); return
        if path == "/api/admin/overview":
            if self.headers.get("X-Admin") != ADMIN_PASSWORD:
                return self.send_json(401, {"error": "admin password"})
            c = db()
            out = {"users": c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"],
                   "audio": c.execute("SELECT COUNT(*) n FROM audio").fetchone()["n"],
                   "devices": [dict(r) for r in c.execute(
                       "SELECT d.*, u.username FROM devices d JOIN users u ON u.id=d.user_id ORDER BY d.id DESC")]}
            c.close(); return self.send_json(200, out)
        if path.startswith("/api/receiver/"):
            serial = unquote(path.split("/api/receiver/")[1]).strip()
            c = db()
            dev = c.execute("SELECT * FROM devices WHERE UPPER(serial)=UPPER(?)", (serial,)).fetchone()
            if not dev:
                c.close(); return self.send_json(404, {"error": "serial not registered"})
            out = {"device": dict(dev),
                   "active": dev["expires"] > time.time(),
                   "audio": [dict(r) for r in c.execute(
                       "SELECT id,name,url,top_display FROM audio WHERE user_id=? ORDER BY id", (dev["user_id"],))],
                   "files": [dict(r) for r in c.execute(
                       "SELECT id,name,note FROM files WHERE user_id=? ORDER BY id", (dev["user_id"],))]}
            c.close(); return self.send_json(200, out)
        u = self.user()
        if not u: return self.send_json(401, {"error": "login required"})
        c = db()
        if path == "/api/devices":
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM devices WHERE user_id=? ORDER BY id DESC", (u["id"],))]
        elif path == "/api/audio":
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM audio WHERE user_id=? ORDER BY id", (u["id"],))]
        elif path == "/api/files":
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM files WHERE user_id=? ORDER BY id DESC", (u["id"],))]
        elif path == "/api/me":
            rows = {"username": u["username"]}
            c.close(); return self.send_json(200, rows)
        else:
            c.close(); return self.send_json(404, {"error": "not found"})
        c.close(); return self.send_json(200, rows)

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.body()
        c = db()
        if path == "/api/admin/import-audio":
            if self.headers.get("X-Admin") != ADMIN_PASSWORD:
                c.close(); return self.send_json(401, {"error": "admin password"})
            u = c.execute("SELECT id FROM users WHERE username=?",
                          (str(data.get("username", "")).strip(),)).fetchone()
            if not u:
                c.close(); return self.send_json(404, {"error": "user not found"})
            n = 0
            for it in data.get("items", []):
                name = str(it.get("name", "")).strip()
                url = str(it.get("url", "")).strip()
                if not name or not url:
                    continue
                if c.execute("SELECT id FROM audio WHERE user_id=? AND name=? AND url=?",
                             (u["id"], name, url)).fetchone():
                    continue
                c.execute("INSERT INTO audio(user_id,name,url,top_display,created) VALUES(?,?,?,?,?)",
                          (u["id"], name, url, 1, int(time.time())))
                n += 1
            c.commit(); c.close()
            return self.send_json(200, {"ok": True, "imported": n})
        if path in ("/api/register", "/api/login"):
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            if len(username) < 3 or len(password) < 4:
                c.close(); return self.send_json(400, {"error": "username/password too short"})
            if path == "/api/register":
                try:
                    cur = c.execute("INSERT INTO users(username,pass_hash,created) VALUES(?,?,?)",
                                    (username, hash_pw(password), int(time.time())))
                    c.commit(); uid = cur.lastrowid
                except Exception:
                    c.close(); return self.send_json(409, {"error": "username taken"})
            else:
                row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
                if not row or not check_pw(password, row["pass_hash"]):
                    c.close(); return self.send_json(401, {"error": "wrong username or password"})
                uid = row["id"]
            token = secrets.token_urlsafe(32)
            c.execute("INSERT INTO tokens(token,user_id) VALUES(?,?)", (token, uid))
            c.commit(); c.close()
            return self.send_json(200, {"token": token, "username": username})
        u = self.user()
        if not u:
            c.close(); return self.send_json(401, {"error": "login required"})
        now = int(time.time())
        if path == "/api/devices":
            serial = str(data.get("serial", "")).strip().upper()
            if not serial:
                c.close(); return self.send_json(400, {"error": "serial required"})
            try:
                cur = c.execute(
                    "INSERT INTO devices(user_id,name,model,serial,expires,created) VALUES(?,?,?,?,?,?)",
                    (u["id"], str(data.get("name", "رسيفر")), str(data.get("model", "")),
                     serial, now + YEAR, now))
                c.commit()
            except Exception:
                c.close(); return self.send_json(409, {"error": "serial already registered"})
            row = dict(c.execute("SELECT * FROM devices WHERE id=?", (cur.lastrowid,)).fetchone())
            c.close(); return self.send_json(200, row)
        if path.startswith("/api/devices/") and path.endswith("/renew"):
            did = int(path.split("/")[3])
            row = c.execute("SELECT * FROM devices WHERE id=? AND user_id=?", (did, u["id"])).fetchone()
            if not row:
                c.close(); return self.send_json(404, {"error": "device not found"})
            exp = max(now, row["expires"]) + YEAR
            c.execute("UPDATE devices SET expires=? WHERE id=?", (exp, did)); c.commit(); c.close()
            return self.send_json(200, {"expires": exp})
        if path == "/api/audio":
            name, url = str(data.get("name", "")).strip(), str(data.get("url", "")).strip()
            if not name or not url:
                c.close(); return self.send_json(400, {"error": "name and url required"})
            cur = c.execute("INSERT INTO audio(user_id,name,url,top_display,created) VALUES(?,?,?,?,?)",
                            (u["id"], name, url, 1 if data.get("top_display", True) else 0, now))
            c.commit()
            row = dict(c.execute("SELECT * FROM audio WHERE id=?", (cur.lastrowid,)).fetchone())
            c.close(); return self.send_json(200, row)
        if path == "/api/files":
            name = str(data.get("name", "")).strip()
            if not name:
                c.close(); return self.send_json(400, {"error": "name required"})
            cur = c.execute("INSERT INTO files(user_id,name,note,created) VALUES(?,?,?,?)",
                            (u["id"], name, str(data.get("note", "")), now))
            c.commit()
            row = dict(c.execute("SELECT * FROM files WHERE id=?", (cur.lastrowid,)).fetchone())
            c.close(); return self.send_json(200, row)
        c.close(); return self.send_json(404, {"error": "not found"})

    def do_PUT(self):
        path = urlparse(self.path).path
        u = self.user()
        if not u: return self.send_json(401, {"error": "login required"})
        data = self.body(); c = db()
        if path.startswith("/api/audio/"):
            aid = int(path.split("/")[3])
            c.execute("UPDATE audio SET name=?, url=?, top_display=? WHERE id=? AND user_id=?",
                      (str(data.get("name", "")), str(data.get("url", "")),
                       1 if data.get("top_display", True) else 0, aid, u["id"]))
            c.commit(); c.close(); return self.send_json(200, {"ok": True})
        c.close(); return self.send_json(404, {"error": "not found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        u = self.user()
        if not u: return self.send_json(401, {"error": "login required"})
        parts = path.split("/")
        table = {"devices": "devices", "audio": "audio", "files": "files"}.get(parts[2])
        if not table: return self.send_json(404, {"error": "not found"})
        c = db()
        c.execute(f"DELETE FROM {table} WHERE id=? AND user_id=?", (int(parts[3]), u["id"]))
        c.commit(); c.close(); return self.send_json(200, {"ok": True})

if __name__ == "__main__":
    init()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8080"))
    print(f"SatControl server on http://0.0.0.0:{port}  admin: /admin")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
