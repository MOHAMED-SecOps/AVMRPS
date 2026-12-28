import platform
import sqlite3
from pathlib import Path

import flask
from flask import Flask, Response, jsonify, request

app = Flask(__name__)

DB_PATH = Path("/tmp/lab_sqli_demo.db")
BANNER_HTML = (
    '<div style="background:#3f1d1d;color:#fecaca;padding:10px 16px;'
    'font-family:monospace;border-bottom:1px solid #991b1b;">'
    "AVMRPS Isolated Lab Target — Intentionally Vulnerable for Authorized Local Testing Only"
    "</div>"
)


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL,
                bio TEXT NOT NULL
            )
            """
        )
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            conn.executemany(
                "INSERT INTO users (username, password, role, bio) VALUES (?, ?, ?, ?)",
                [
                    ("admin", "demo-admin-pass-9001", "admin", "Lab administrator test account"),
                    ("alice", "alice-lab-pass-101", "analyst", "Security analyst in local lab"),
                    ("bob", "bob-lab-pass-202", "developer", "Backend developer in local lab"),
                ],
            )
        conn.commit()
    finally:
        conn.close()


def _render_page(title: str, body_html: str, status_code: int = 200) -> Response:
    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{title} | AVMRPS Lab Target</title>
</head>
<body style="margin:0;background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;">
  {BANNER_HTML}
  <main style="max-width:780px;margin:24px auto;padding:0 16px;">
    <nav style="margin-bottom:20px;font-family:monospace;font-size:13px;">
      <a href="/" style="color:#34d399;margin-right:14px;">Home</a>
      <a href="/search?q=alice" style="color:#34d399;margin-right:14px;">Search (SQLi)</a>
      <a href="/login" style="color:#34d399;margin-right:14px;">Login (SQLi)</a>
      <a href="/greet?name=visitor" style="color:#34d399;margin-right:14px;">Greet (XSS)</a>
      <a href="/debug/env" style="color:#34d399;margin-right:14px;">Debug Metadata</a>
      <a href="/status" style="color:#34d399;">Status</a>
    </nav>
    {body_html}
  </main>
</body>
</html>"""
    return Response(page, status=status_code, mimetype="text/html")


@app.route("/", methods=["GET"])
def index() -> Response:
    body = """
    <h1>Lab SQLi / XSS / Metadata Target</h1>
    <p>Isolated local web target on <code>avmrps_net</code> for authorized Nuclei and Strix testing.</p>
    <ul>
      <li><code>GET /search?q=alice</code> — Intentionally vulnerable SQL concatenation user directory search (CWE-89)</li>
      <li><code>GET/POST /login</code> — Intentionally vulnerable SQL concatenation authentication form (CWE-89)</li>
      <li><code>GET /greet?name=visitor</code> — Intentionally unescaped HTML reflection (CWE-79)</li>
      <li><code>GET /debug/env</code> and <code>GET /status</code> — Simulated application metadata disclosure (CWE-200)</li>
    </ul>
    """
    return _render_page("Home", body)


@app.route("/search", methods=["GET"])
def search() -> Response:
    q = request.args.get("q", "")
    rows_html = ""
    error_html = ""
    status_code = 200

    # Intentionally vulnerable string-concatenated SQL query (CWE-89)
    sql = f"SELECT id, username, role, bio FROM users WHERE username LIKE '%{q}%' OR bio LIKE '%{q}%'"
    conn = get_db()
    try:
        rows = conn.execute(sql).fetchall()
        if rows:
            items = "".join(
                f"<tr><td>{r['id']}</td><td>{r['username']}</td><td>{r['role']}</td><td>{r['bio']}</td></tr>"
                for r in rows
            )
            rows_html = (
                "<table border='1' cellpadding='6' cellspacing='0'>"
                "<tr><th>ID</th><th>Username</th><th>Role</th><th>Bio</th></tr>"
                f"{items}</table>"
            )
        else:
            rows_html = "<p>No matching directory entries found.</p>"
    except sqlite3.Error as exc:
        status_code = 500
        error_html = f"<pre style='color:#fca5a5;'>SQLite Query Error: {exc}</pre>"
    finally:
        conn.close()

    body = f"""
    <h1>User Directory Search</h1>
    <form method="GET" action="/search" style="margin-bottom:16px;">
      <label for="q">Query:</label>
      <input id="q" name="q" type="text" value="{q}" />
      <button type="submit">Search</button>
    </form>
    <p style="font-family:monospace;font-size:12px;color:#94a3b8;">Executed query filter for: {q}</p>
    {error_html}
    {rows_html}
    """
    return _render_page("Search", body, status_code=status_code)


@app.route("/login", methods=["GET", "POST"])
def login() -> Response:
    result_html = ""
    status_code = 200
    username_val = ""

    if request.method == "POST":
        json_body = request.get_json(silent=True) or {}
        username = str(request.form.get("username") or json_body.get("username") or "")
        password = str(request.form.get("password") or json_body.get("password") or "")
        username_val = username

        # Intentionally vulnerable string-concatenated SQL login check (CWE-89)
        sql = (
            "SELECT id, username, role FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        conn = get_db()
        try:
            row = conn.execute(sql).fetchone()
            if row is not None:
                result_html = (
                    f"<p style='color:#86efac;'>Authentication succeeded for "
                    f"<b>{row['username']}</b> (role: {row['role']})</p>"
                )
            else:
                status_code = 401
                result_html = "<p style='color:#fca5a5;'>Invalid credentials.</p>"
        except sqlite3.Error as exc:
            status_code = 500
            result_html = f"<pre style='color:#fca5a5;'>SQLite Auth Error: {exc}</pre>"
        finally:
            conn.close()

    body = f"""
    <h1>Lab Login</h1>
    <form method="POST" action="/login" style="display:flex;flex-direction:column;gap:8px;max-width:320px;">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" value="{username_val}" />
      <label for="password">Password</label>
      <input id="password" name="password" type="password" />
      <button type="submit">Sign In</button>
    </form>
    {result_html}
    """
    return _render_page("Login", body, status_code=status_code)


@app.route("/greet", methods=["GET"])
def greet() -> Response:
    name = request.args.get("name", "Guest")
    # Intentionally unescaped HTML reflection (CWE-79)
    body = f"""
    <h1>Greeting</h1>
    <form method="GET" action="/greet" style="margin-bottom:16px;">
      <label for="name">Name:</label>
      <input id="name" name="name" type="text" />
      <button type="submit">Greet</button>
    </form>
    <div id="greeting-output" style="padding:12px;border:1px solid #334155;">
      <h2>Hello, {name}!</h2>
    </div>
    """
    return _render_page("Greet", body)


@app.route("/debug/env", methods=["GET"])
@app.route("/status", methods=["GET"])
def debug_env() -> Response:
    # Deliberately returns synthetic application metadata only (never os.environ)
    payload = {
        "status": "ok",
        "banner": "AVMRPS Isolated Lab Target — Intentionally Vulnerable for Authorized Local Testing Only",
        "app_name": "avmrps-lab-sqli-demo",
        "framework": "Flask",
        "framework_version": flask.__version__,
        "python_version": platform.python_version(),
        "database_engine": "sqlite3",
        "sqlite_version": sqlite3.sqlite_version,
        "database_file": str(DB_PATH),
        "simulated_config": {
            "LAB_MODE": "isolated_demo",
            "EXPOSED_ENDPOINTS": ["/search", "/login", "/greet", "/status", "/debug/env"],
        },
    }
    return jsonify(payload)


init_db()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
