import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from flask import Flask, flash, redirect, render_template_string, request, session, url_for
from werkzeug.security import generate_password_hash


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32).hex()

def _slugify_tenant(school_name: str, email: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", school_name.strip().lower()).strip("-")
    if not base:
        base = re.sub(r"[^a-z0-9]+", "-", email.split("@")[0].lower()).strip("-") or "school"
    return base[:100]


def _otp_pepper() -> bytes:
    secret = os.environ.get("SECRET_KEY") or os.environ.get("OTP_PEPPER")
    if not secret:
        raise RuntimeError("SECRET_KEY is not configured.")
    return secret.encode("utf-8")


def _hash_otp(otp_id: int, code: str) -> str:
    msg = f"{otp_id}:{code}".encode("utf-8")
    return hmac.new(_otp_pepper(), msg, hashlib.sha256).hexdigest()


def mail(recipient: str, subject: str, body: str) -> None:
    host = (os.environ.get("SMTP_HOST") or "").strip()
    user = (os.environ.get("SMTP_USER") or "").strip()
    password = (os.environ.get("SMTP_PASS") or os.environ.get("SMTP_PASSWORD") or "").strip()
    port = int((os.environ.get("SMTP_PORT") or "587").strip())
    sender = (os.environ.get("SMTP_FROM") or user).strip()

    if not host or not user or not password:
        raise RuntimeError("SMTP is not configured (set SMTP_HOST, SMTP_USER, SMTP_PASS).")

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient.strip().lower()
    msg["Subject"] = subject
    msg.set_content(body)

    with smtplib.SMTP(host, port, timeout=20) as server:
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(user, password)
        server.send_message(msg)


def otp_start(purpose: str, payload: dict, email: str, subject: str | None = None, body_prefix: str | None = None) -> int:
    email_norm = email.strip().lower()
    school_name = (payload.get("school_name") or "Tech Wing School ERP").strip()
    tenant_slug = (payload.get("tenant_slug") or _slugify_tenant(school_name, email_norm)).strip()

    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).replace(tzinfo=None)

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE email_otps
                SET consumed_at = UTC_TIMESTAMP()
                WHERE tenant_slug = %s AND email_normalized = %s AND purpose = %s AND consumed_at IS NULL
                """,
                (tenant_slug, email_norm, purpose),
            )
            cur.execute(
                """
                INSERT INTO email_otps
                    (tenant_slug, email_normalized, purpose, otp_hash, payload_json, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (tenant_slug, email_norm, purpose, "PENDING", json.dumps(payload), expires_at),
            )
            otp_id = cur.lastrowid
            digest = _hash_otp(otp_id, code)
            cur.execute("UPDATE email_otps SET otp_hash = %s WHERE id = %s", (digest, otp_id))
        conn.commit()
    finally:
        conn.close()

    final_subject = subject or f"{school_name} - Tech Wing School ERP Verification OTP"
    prefix = f"{body_prefix}\n" if body_prefix else ""
    body = (
        f"{prefix}"
        f"School: {school_name}\n"
        f"Your verification OTP is: {code}\n"
        f"It expires in 10 minutes. If you did not request this, ignore this email."
    )
    mail(email_norm, final_subject, body)
    return otp_id


REGISTER_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Register - Tech Wing School ERP</title>
  <style>
    body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:#0f5c63; display:flex; min-height:100vh; align-items:center; justify-content:center; padding:16px; }
    .card { width:100%; max-width:420px; background:#d6f2ef; border-radius:20px; padding:28px 22px; box-sizing:border-box; }
    h1 { margin:8px 0 20px; text-align:center; color:#12373a; font-size:28px; }
    .field { width:100%; box-sizing:border-box; padding:14px 16px; margin-bottom:12px; border-radius:12px; border:1.5px solid #b8d8d5; background:#fff; font-size:16px; }
    .field:focus { outline:none; border-color:#e09b16; }
    .btn { width:100%; padding:15px; border:0; border-radius:12px; background:#0b5d63; color:#fff; font-size:17px; font-weight:600; cursor:pointer; margin-top:4px; }
    .msg { background:#fff3cd; color:#664d03; border:1px solid #ffecb5; padding:10px 12px; border-radius:10px; margin-bottom:14px; font-size:14px; }
    .link { display:block; text-align:center; margin-top:16px; color:#12373a; font-size:16px; font-weight:600; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Tech Wing School ERP</h1>
    {% for m in get_flashed_messages() %}
      <div class="msg">{{ m }}</div>
    {% endfor %}
    <form method="post" action="{{ url_for('register') }}">
      <input class="field" type="text" name="full_name" placeholder="Your Full Name" value="{{ form.full_name or '' }}" required>
      <input class="field" type="tel" name="phone" placeholder="Phone Number" value="{{ form.phone or '' }}" required>
      <input class="field" type="text" name="school_name" placeholder="School Name" value="{{ form.school_name or '' }}" required>
      <input class="field" type="email" name="admin_email" placeholder="Admin Email" value="{{ form.admin_email or '' }}" required>
      <input class="field" type="password" name="password" placeholder="Password (min 8 chars)" minlength="8" required>
      <button class="btn" type="submit">Register &amp; Send OTP</button>
    </form>
    <a class="link" href="{{ url_for('login') }}">Back to sign in</a>
  </div>
</body>
</html>"""


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = (request.form.get("full_name") or "").strip()
        phone = (request.form.get("phone") or "").strip()
        school_name = (request.form.get("school_name") or "").strip()
        admin_email = (request.form.get("admin_email") or "").strip().lower()
        password = request.form.get("password") or ""

        if not all([full_name, phone, school_name, admin_email, password]):
            flash("Please fill in Name, Phone Number, School Name, Admin Email, and Password.")
            return render_template_string(REGISTER_HTML, form=request.form), 400

        if len(password) < 8:
            flash("Password must be at least 8 characters.")
            return render_template_string(REGISTER_HTML, form=request.form), 400

        tenant_slug = _slugify_tenant(school_name, admin_email)
        payload = {
            "tenant_slug": tenant_slug,
            "full_name": full_name,
            "phone": phone,
            "school_name": school_name,
            "admin_email": admin_email,
            "password_hash": generate_password_hash(password),
        }

        try:
            otp_id = otp_start("register", payload, admin_email)
        except Exception as exc:
            app.logger.exception("Registration OTP failed: %s", exc)
            flash("Could not send OTP email right now. Please check email settings or try again.")
            return render_template_string(REGISTER_HTML, form=request.form), 500

        session["pending_otp_id"] = otp_id
        session["pending_otp_email"] = admin_email
        session["pending_tenant_slug"] = tenant_slug
        flash("OTP sent to your email. Please verify to complete school registration.")
        return redirect(url_for("verify_otp"))

    return render_template_string(REGISTER_HTML, form={})


@app.route("/login", methods=["GET", "POST"])
def login():
    return redirect(url_for("register"))


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    return redirect(url_for("register"))
