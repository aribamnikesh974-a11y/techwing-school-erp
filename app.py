import hashlib, os, re, secrets, smtplib, sqlite3, sys, time, urllib.parse, urllib.request, json
from email.message import EmailMessage
from flask import Flask, request, jsonify, redirect, g, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024
DB = os.environ.get('ERP_DB', '/home/ubuntu/erp.db')
ROLES = ('Admin', 'Principal', 'Accountant', 'Teacher')
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()

def connect():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c

def db():
    if 'db' not in g:
        g.db = connect()
    return g.db

@app.teardown_appcontext
def close(_):
    if 'db' in g:
        g.db.close()

def fail(msg, code=400):
    abort(app.response_class(json.dumps({'error': msg}), code, mimetype='application/json'))

def body():
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        fail('Bad request')
    return {k: str(v).strip() if k not in ('password', 'confirm') else str(v) for k, v in d.items()}

def captcha(token):
    secret = os.environ.get('TURNSTILE_SECRET')
    if not secret:
        return
    data = urllib.parse.urlencode({'secret': secret, 'response': token}).encode()
    with urllib.request.urlopen('https://challenges.cloudflare.com/turnstile/v0/siteverify', data, timeout=10) as r:
        if not json.load(r).get('success'):
            fail('Captcha failed. Reload the page.')

def check_password(d):
    u = db().execute('SELECT * FROM users WHERE username=? OR email=?',
                     (d.get('identifier'), d.get('identifier', '').lower())).fetchone()
    if u and int(u['locked_until'] or 0) > time.time():
        fail('Too many attempts. Try again in 15 minutes.', 429)
    if not u or not check_password_hash(u['password_hash'], d.get('password', '')):
        if u:
            n = u['failed_logins'] + 1
            db().execute('UPDATE users SET failed_logins=?, locked_until=? WHERE id=?',
                         (n % 5, int(time.time()) + 900 if n >= 5 else 0, u['id']))
            db().commit()
        fail('Wrong username or password', 401)
    if u['status'] != 'active':
        fail('Your account is waiting for approval', 403)
    db().execute('UPDATE users SET failed_logins=0 WHERE id=?', (u['id'],))
    db().commit()
    return u

def new_user(d):
    email = d.get('email', '').lower()
    if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
        fail('Enter a valid email')
    if not re.fullmatch(r'\w{3,30}', d.get('username', '')):
        fail('Username: 3 to 30 letters, numbers or _')
    if not re.fullmatch(r'\+\d{1,3}', d.get('code', '')) or not re.fullmatch(r'\d{7,12}', d.get('phone', '')):
        fail('Enter a valid phone number')
    if len(d.get('password', '')) < 10 or d['password'] != d.get('confirm'):
        fail('Passwords must match and have 10 or more characters')
    if d.get('role') not in ROLES:
        fail('Choose a role')
    school = db().execute('SELECT id FROM schools WHERE code=?', (d.get('school_code'),)).fetchone()
    if not school:
        fail('Unknown school code')
    if db().execute('SELECT 1 FROM users WHERE username=? OR email=?', (d['username'], email)).fetchone():
        fail('Username or email already used')
    return school['id'], email

def send_mail(to, otp):
    m = EmailMessage()
    m['From'], m['To'], m['Subject'] = os.environ['SMTP_USER'], to, 'Tech Wings ERP OTP'
    m.set_content(f'Your OTP is {otp}. It expires in 5 minutes. Do not share it.')
    with smtplib.SMTP_SSL('smtp.gmail.com', 465, timeout=15) as s:
        s.login(os.environ['SMTP_USER'], os.environ['SMTP_PASSWORD'])
        s.send_message(m)

@app.post('/api/otp/send')
def otp_send():
    d = body()
    captcha(d.get('cf-turnstile-response', ''))
    purpose = d.get('purpose')
    if purpose == 'login':
        email = check_password(d)['email']
    elif purpose == 'register':
        email = new_user(d)[1]
    else:
        fail('Bad request')
    now = int(time.time())
    last = db().execute('SELECT MAX(CAST(expires_at AS INTEGER)) FROM otps WHERE destination=?', (email,)).fetchone()[0]
    if last and last - 300 > now - 60:
        fail('Wait one minute before asking again', 429)
    otp = f'{secrets.randbelow(10**6):06d}'
    try:
        send_mail(email, otp)
    except Exception:
        app.logger.exception('mail failed')
        fail('Could not send email', 502)
    db().execute('DELETE FROM otps WHERE destination=?', (email,))
    db().execute('INSERT INTO otps(destination,purpose,otp_hash,expires_at) VALUES(?,?,?,?)',
                 (email, purpose, sha(otp), now + 300))
    db().commit()
    return jsonify(ok=True)

def otp_row(email, purpose, otp):
    r = db().execute('SELECT * FROM otps WHERE destination=? AND purpose=?', (email, purpose)).fetchone()
    if not r or int(r['expires_at']) < time.time() or r['attempts'] >= 5 or r['used'] == 2:
        fail('OTP expired. Send a new one.')
    if r['otp_hash'] != sha(otp):
        db().execute('UPDATE otps SET attempts=attempts+1 WHERE id=?', (r['id'],))
        db().commit()
        fail('Wrong OTP')
    return r

def mark(row, used):
    db().execute('UPDATE otps SET used=? WHERE id=?', (used, row['id']))

@app.post('/api/otp/verify')
def otp_verify():
    d = body()
    purpose = d.get('purpose')
    email = check_password(d)['email'] if purpose == 'login' else d.get('email', '').lower()
    mark(otp_row(email, purpose, d.get('otp', '')), 1)
    db().commit()
    return jsonify(ok=True)

@app.post('/api/register')
def register():
    d = body()
    school_id, email = new_user(d)
    r = otp_row(email, 'register', d.get('otp', ''))
    if r['used'] != 1:
        fail('Verify the OTP first')
    db().execute('BEGIN IMMEDIATE')
    first_admin = d['role'] == 'Admin' and not db().execute(
        "SELECT 1 FROM users WHERE school_id=? AND role='Admin' AND status='active'", (school_id,)).fetchone()
    status = 'active' if first_admin else 'pending'
    db().execute('INSERT INTO users(school_id,username,email,phone,password_hash,role,status) VALUES(?,?,?,?,?,?,?)',
                 (school_id, d['username'], email, d['code'] + d['phone'], generate_password_hash(d['password']), d['role'], status))
    mark(r, 2)
    db().commit()
    return jsonify(status=status)

@app.post('/api/login')
def login():
    d = body()
    u = check_password(d)
    r = otp_row(u['email'], 'login', d.get('otp', ''))
    if r['used'] != 1:
        fail('Verify the OTP first')
    token = secrets.token_urlsafe(32)
    db().execute('INSERT INTO sessions VALUES(?,?,?)', (sha(token), u['id'], int(time.time()) + 28800))
    mark(r, 2)
    db().commit()
    res = jsonify(role=u['role'])
    res.set_cookie('sid', token, max_age=28800, secure=True, httponly=True, samesite='Strict')
    return res

def current():
    return db().execute('SELECT u.*, s.name school FROM sessions x JOIN users u ON u.id=x.user_id '
                        'JOIN schools s ON s.id=u.school_id WHERE x.token_hash=? AND CAST(x.expires_at AS INTEGER)>?',
                        (sha(request.cookies.get('sid', '')), int(time.time()))).fetchone()

def page(title, u):
    from markupsafe import escape
    return (f'<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<link rel="stylesheet" href="/style.css"><main><h1>{escape(u["school"])}</h1>'
            f'<p>{title}: {escape(u["username"])} ({u["role"]}). Coming next.</p>'
            '<form method="post" action="/logout"><button>Log out</button></form></main>')

@app.get('/dashboard')
def dashboard():
    u = current()
    if not u:
        return redirect('/')
    return redirect('/punch') if u['role'] == 'Teacher' else page('Dashboard', u)

@app.get('/punch')
def punch():
    u = current()
    return page('Punch In / Punch Out', u) if u else redirect('/')

@app.post('/logout')
def logout():
    db().execute('DELETE FROM sessions WHERE token_hash=?', (sha(request.cookies.get('sid', '')),))
    db().commit()
    res = redirect('/')
    res.delete_cookie('sid')
    return res

if __name__ == '__main__':
    c = connect()
    if len(sys.argv) == 4 and sys.argv[1] == 'add-school':
        c.execute('INSERT INTO schools(code,name) VALUES(?,?)', sys.argv[2:])
        print('School added')
    elif len(sys.argv) == 3 and sys.argv[1] == 'approve':
        n = c.execute("UPDATE users SET status='active' WHERE username=?", (sys.argv[2],)).rowcount
        print('Approved' if n else 'No such user')
    else:
        print('Use: add-school CODE "NAME"  |  approve USERNAME')
    c.commit()