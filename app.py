import os
import re
import secrets
import smtplib
import ssl
import time
from email.message import EmailMessage
from functools import wraps
from urllib.parse import quote

import pymysql
from flask import (
    Flask,
    jsonify,
    redirect,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)


def E(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


app.secret_key = E("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=E("SESSION_COOKIE_SECURE", "1") == "1",
)

LOGO_FILE = E("LOGO_FILE", "55691-removebg-preview.png")
DEV_MODE = E("DEV_MODE", "0") == "1"
OTP_TTL_SECONDS = 300
PENDING_OTPS: dict[str, dict] = {}


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ca_path = E("TIDB_SSL_CA", "").strip()
    if ca_path and os.path.exists(ca_path):
        ctx.load_verify_locations(cafile=ca_path)
    return ctx


def db(sql: str, params=(), commit: bool = False):
    host = E("TIDB_HOST").strip()
    port = int(E("TIDB_PORT", "4000").strip() or "4000")
    user = E("TIDB_USER").strip()
    password = E("TIDB_PASSWORD").strip()
    database = E("TIDB_DB", "techwings_erp").strip()

    if not host or not user or not database:
        raise RuntimeError("Missing TIDB_HOST, TIDB_USER, or TIDB_DB environment variable.")

    # Convert SQLite-style '?' placeholders to PyMySQL '%s'
    mysql_sql = sql.replace("?", "%s")

    conn = pymysql.connect(
        host=host,
        port=port,
        user=user,
        password=password,
        database=database,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        ssl={"ssl": _ssl_context()},
        connect_timeout=15,
        read_timeout=30,
        write_timeout=30,
        autocommit=False,
    )
    try:
        with conn.cursor() as cur:
            cur.execute(mysql_sql, params or ())
            if commit or re.match(r"^\s*(INSERT|UPDATE|DELETE|CREATE|ALTER)\b", mysql_sql, re.I):
                conn.commit()
                return cur.lastrowid, cur.rowcount
            rows = cur.fetchall()
            return rows, len(rows)
    finally:
        conn.close()


def q(sql: str, *p):
    return db(sql, p)[0]


def one(sql: str, *p):
    rows = q(sql, *p)
    return rows[0] if rows else None


def ensure_tables() -> None:
    db(
        """
        CREATE TABLE IF NOT EXISTS schools (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            email VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """,
        commit=True,
    )
    db(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            school_id INT NULL,
            name VARCHAR(255) DEFAULT '',
            email VARCHAR(255) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            ver INT NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """,
        commit=True,
    )


def me():
    uid = session.get("uid")
    if not uid:
        return None
    return one("SELECT * FROM users WHERE id=?", uid)


def csrf_token() -> str:
    tok = session.get("csrf")
    if not tok:
        tok = secrets.token_hex(16)
        session["csrf"] = tok
    return tok


def verify_csrf() -> bool:
    sent = request.form.get("csrf", "")
    expected = session.get("csrf", "")
    return bool(sent and expected and secrets.compare_digest(sent, expected))


def mail(to_email: str, subject: str, body: str) -> None:
    host = E("SMTP_HOST").strip()
    user = E("SMTP_USER").strip()
    password = E("SMTP_PASS").strip()
    port = int(E("SMTP_PORT", "587").strip() or "587")
    sender = E("SMTP_FROM", user or "noreply@techwings.local").strip()

    if DEV_MODE or not host or not user or not password:
        if not DEV_MODE:
            raise RuntimeError("SMTP is not configured (set SMTP_HOST, SMTP_USER, SMTP_PASS).")
        app.logger.warning("[DEV_MODE OTP] To=%s | %s", to_email, body)
        return

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)

    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=20, context=ssl.create_default_context()) as s:
            s.login(user, password)
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=20) as s:
            s.starttls(context=ssl.create_default_context())
            s.login(user, password)
            s.send_message(msg)


def otp_start(purpose: str, email: str, payload: dict) -> str:
    otp_id = secrets.token_urlsafe(16)
    code = f"{secrets.randbelow(900000) + 100000:06d}"
    PENDING_OTPS[otp_id] = {
        "purpose": purpose,
        "email": email.strip().lower(),
        "code": code,
        "payload": payload,
        "exp": time.time() + OTP_TTL_SECONDS,
    }
    mail(
        email.strip().lower(),
        "Tech Wing School ERP - Verification OTP",
        f"Your OTP code is {code}. It expires in 5 minutes.",
    )
    return otp_id


def inp(name: str, field_type: str = "text", placeholder: str = "") -> str:
    label = placeholder or name.replace("_", " ").title()
    return (
        f'<input class="field" type="{field_type}" name="{name}" '
        f'placeholder="{label}" required autocomplete="off">'
    )


def page(body_html: str, error_msg: str = "", info_msg: str = "") -> str:
    csrf = csrf_token()
    banner = ""
    if error_msg:
        banner += f'<div class="alert err">{error_msg}</div>'
    if info_msg:
        banner += f'<div class="alert ok">{info_msg}</div>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tech Wing School ERP</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    background: #0b5d66;
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }}
  .card {{
    width: 100%;
    max-width: 420px;
    background: #d8f5f2;
    border-radius: 18px;
    padding: 28px 24px;
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.25);
    text-align: center;
  }}
  .logo {{
    width: 120px;
    height: auto;
    margin: 0 auto 10px;
    display: block;
  }}
  h1 {{
    margin: 0 0 20px;
    font-size: 24px;
    color: #083b42;
  }}
  form {{
    display: flex;
    flex-direction: column;
    gap: 12px;
  }}
  .field {{
    width: 100%;
    padding: 12px 14px;
    border: 1px solid #88b8b3;
    border-radius: 10px;
    background: #ffffff;
    font-size: 15px;
  }}
  .actions {{
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-top: 4px;
  }}
  button {{
    width: 100%;
    padding: 12px 16px;
    border: 0;
    border-radius: 10px;
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
    background: #0b5d66;
    color: #ffffff;
  }}
  button.secondary {{
    background: #147d88;
  }}
  .links {{
    margin-top: 16px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }}
  a {{
    color: #084c54;
    font-weight: 600;
    text-decoration: underline;
  }}
  .alert {{
    padding: 10px 12px;
    border-radius: 10px;
    margin-bottom: 14px;
    font-size: 14px;
    text-align: left;
  }}
  .err {{ background: #fde2e1; color: #8a1c1c; }}
  .ok  {{ background: #dcfce7; color: #14532d; }}
</style>
</head>
<body>
  <div class="card">
    {banner}
    {body_html.replace("<form method=post>", f'<form method=post><input type="hidden" name="csrf" value="{csrf}">')}
  </div>
</body>
</html>"""


LOGO = '<img src="/logo" alt="Tech Wings" class="logo"><h1>Tech Wing School ERP</h1>'


@app.get("/health")
def health():
    try:
        one("SELECT 1")
        return jsonify({"status": "ok", "db": "connected"})
    except Exception as exc:
        app.logger.exception("Health check failed")
        return jsonify({"status": "error", "detail": str(exc)}), 500


@app.get("/logo")
def logo():
    candidates = [
        os.path.join(app.root_path, LOGO_FILE),
        os.path.join(app.root_path, "static", LOGO_FILE),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return send_file(path, mimetype="image/png")
    return ("Logo not found", 404)


@app.route("/", methods=["GET", "POST"])
def login():
    if me():
        return redirect(url_for("dashboard"))

    error = ""
    info = ""
    if request.method == "POST":
        if not verify_csrf():
            error = "Session expired. Refresh and try again."
        else:
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            action = request.form.get("action", "login")
            try:
                ensure_tables()
                user = one("SELECT * FROM users WHERE email=?", email)
                if not user or not check_password_hash(user["password_hash"], password):
                    error = "Invalid email or password."
                elif action == "otp":
                    otp_id = otp_start("login", email, {"uid": user["id"]})
                    return redirect(url_for("otp_verify", otp_id=otp_id))
                else:
                    session["uid"] = user["id"]
                    return redirect(url_for("dashboard"))
            except Exception as exc:
                app.logger.exception("Login failed")
                error = f"Sign-in error: {exc}"

    form_html = (
        LOGO
        + "<form method=post>"
        + inp("email", "email", "Email")
        + inp("password", "password", "Password")
        + '<div class="actions">'
        + '<button type="submit" name="action" value="login">Log in</button>'
        + '<button type="submit" name="action" value="otp" class="secondary">Send OTP</button>'
        + "</div>"
        + "</form>"
        + '<div class="links"><a href="/register">Register your school</a></div>'
    )
    return page(form_html, error_msg=error, info_msg=info)


@app.route("/register", methods=["GET", "POST"])
def register():
    error = ""
    if request.method == "POST":
        if not verify_csrf():
            error = "Session expired. Refresh and try again."
        else:
            school_name = request.form.get("school_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if not school_name or not email or len(password) < 6:
                error = "Enter school name, valid email, and password (6+ chars)."
            else:
                try:
                    ensure_tables()
                    existing = one("SELECT id FROM users WHERE email=?", email)
                    if existing:
                        error = "An account with this email already exists."
                    else:
                        otp_id = otp_start(
                            "register",
                            email,
                            {
                                "school_name": school_name,
                                "email": email,
                                "password_hash": generate_password_hash(password),
                            },
                        )
                        return redirect(url_for("otp_verify", otp_id=otp_id))
                except Exception as exc:
                    app.logger.exception("Registration failed")
                    error = f"Registration error: {exc}"

    form_html = (
        LOGO
        + "<form method=post>"
        + inp("school_name", "text", "School Name")
        + inp("email", "email", "Admin Email")
        + inp("password", "password", "Password")
        + '<div class="actions"><button type="submit">Register & Send OTP</button></div>'
        + "</form>"
        + '<div class="links"><a href="/">Back to sign in</a></div>'
    )
    return page(form_html, error_msg=error)


@app.route("/otp/<otp_id>", methods=["GET", "POST"])
def otp_verify(otp_id: str):
    entry = PENDING_OTPS.get(otp_id)
    if not entry or time.time() > entry["exp"]:
        PENDING_OTPS.pop(otp_id, None)
        return page(LOGO + '<div class="links"><a href="/">OTP expired — return to sign in</a></div>', error_msg="OTP expired.")

    error = ""
    if request.method == "POST":
        if not verify_csrf():
            error = "Session expired. Refresh and try again."
        else:
            code = request.form.get("otp", "").strip()
            if code != entry["code"]:
                error = "Invalid OTP code."
            else:
                try:
                    ensure_tables()
                    PENDING_OTPS.pop(otp_id, None)
                    if entry["purpose"] == "register":
                        p = entry["payload"]
                        school_id, _ = db(
                            "INSERT INTO schools (name, email) VALUES (?, ?)",
                            (p["school_name"], p["email"]),
                            commit=True,
                        )
                        uid, _ = db(
                            "INSERT INTO users (school_id, name, email, password_hash, ver) VALUES (?, ?, ?, ?, 1)",
                            (school_id, p["school_name"], p["email"], p["password_hash"]),
                            commit=True,
                        )
                        session["uid"] = uid
                    else:
                        session["uid"] = entry["payload"]["uid"]
                    return redirect(url_for("dashboard"))
                except Exception as exc:
                    app.logger.exception("OTP verification failed")
                    error = f"Verification error: {exc}"

    dev_hint = f"<p>Dev OTP: <b>{entry['code']}</b></p>" if DEV_MODE else ""
    form_html = (
        LOGO
        + f"<p>Enter the 6-digit OTP sent to <b>{entry['email']}</b>.</p>"
        + dev_hint
        + "<form method=post>"
        + inp("otp", "text", "6-digit OTP")
        + '<div class="actions"><button type="submit">Verify OTP</button></div>'
        + "</form>"
        + '<div class="links"><a href="/">Cancel</a></div>'
    )
    return page(form_html, error_msg=error)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not me():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


@app.get("/dashboard")
@login_required
def dashboard():
    user = me()
    body = (
        LOGO
        + f"<p>Signed in as <b>{user['email']}</b></p>"
        + '<div class="links"><a href="/logout">Log out</a></div>'
    )
    return page(body, info_msg="Database & session active.")


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.errorhandler(Exception)
def handle_exception(exc):
    app.logger.exception("Unhandled exception")
    return (
        page(
            LOGO
            + "<p>Internal Server Error — check Render Logs for the database or app traceback.</p>"
            + '<div class="links"><a href="/">Return to sign in</a></div>',
            error_msg=f"Server Error: {exc}" if DEV_MODE else "Server Error",
        ),
        500,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(E("PORT", "10000")))
