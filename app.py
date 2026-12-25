import os, io, csv, json, re, ssl, sys, time, secrets, hashlib, smtplib, traceback, datetime as dt, sqlite3, requests
from email.message import EmailMessage
from urllib.parse import quote
from flask import Flask, request, session, redirect, abort, flash, render_template_string, Response, send_from_directory
from werkzeug.security import generate_password_hash as hpw, check_password_hash as cpw

try:
    import pymysql
    from pymysql.cursors import DictCursor
except ImportError:
    pymysql = None
    DictCursor = None

E = os.environ.get
DEV = E("DEV_MODE") == "1"
app = Flask(__name__)
app.secret_key = E("SECRET_KEY") or secrets.token_hex(32)
app.config.update(MAX_CONTENT_LENGTH=5_000_000, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=not DEV)
SESSIONS = [f"{y}-{str(y+1)[2:]}" for y in range(2027, 2032)]
ROLES = ["admin", "principal", "accountant", "teacher", "nonteaching"]
PUNCHERS = ("teacher", "nonteaching", "principal")
TABLES = ["students", "staff", "deposits", "fees", "expenses", "loans", "attendance", "salary_bills", "exams", "backups"]
PENDING = {}

LOGO_FILE = "55691-removebg-preview.png"

@app.get("/logo")
def logo_file():
    if os.path.exists(LOGO_FILE):
        return send_from_directory(".", LOGO_FILE)
    static_logo = os.path.join("static", LOGO_FILE)
    if os.path.exists(static_logo):
        return send_from_directory("static", LOGO_FILE)
    abort(404)

# ---------- database: TiDB Cloud -> Cloudflare D1 -> SQLite ----------
def _use_tidb():
    return bool((E("TIDB_HOST") or "").strip())

def _tidb_ssl_context():
    ca = (E("TIDB_CA_PATH") or "").strip()
    ctx = ssl.create_default_context(cafile=ca) if (ca and os.path.exists(ca)) else ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx

def _adapt_sql_mysql(sql):
    s = re.sub(r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", "INSERT IGNORE INTO", sql, flags=re.IGNORECASE)
    s = re.sub(r"\bINSERT\s+OR\s+REPLACE\s+INTO\b", "REPLACE INTO", s, flags=re.IGNORECASE)
    return s.replace("?", "%s")

def db(sql, p=()):
    if _use_tidb():
        if pymysql is None:
            raise RuntimeError("PyMySQL is not installed. Add PyMySQL and cryptography to requirements.txt.")
        conn = pymysql.connect(
            host=E("TIDB_HOST").strip(),
            port=int((E("TIDB_PORT") or "4000").strip()),
            user=(E("TIDB_USER") or "").strip(),
            password=E("TIDB_PASSWORD") or "",
            database=(E("TIDB_DB") or "techwings_erp").strip(),
            charset="utf8mb4",
            cursorclass=DictCursor,
            autocommit=False,
            ssl=_tidb_ssl_context(),
            connect_timeout=15,
            read_timeout=30,
            write_timeout=30,
        )
        try:
            with conn.cursor() as cur:
                cur.execute(_adapt_sql_mysql(sql), tuple(p))
                rows_out = cur.fetchall() if cur.description else []
                last_id = cur.lastrowid
            conn.commit()
            return [dict(x) for x in rows_out], last_id
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    if E("D1_DATABASE_ID"):
        url = f"https://api.cloudflare.com/client/v4/accounts/{E('CF_ACCOUNT_ID')}/d1/database/{E('D1_DATABASE_ID')}/query"
        j = requests.post(url, headers={"Authorization": "Bearer " + E("CF_API_TOKEN")},
                          json={"sql": sql, "params": list(p)}, timeout=20).json()
        if not j["success"]:
            raise RuntimeError(j["errors"])
        r = j["result"][0]
        return r["results"], r["meta"].get("last_row_id")

    c = sqlite3.connect("erp.db")
    c.row_factory = sqlite3.Row
    with c:
        cur = c.execute(sql, p)
        out = [dict(x) for x in cur.fetchall()] if cur.description else []
        last_id = cur.lastrowid
    c.close()
    return out, last_id

def q(sql, *p): return db(sql, p)[0]
def one(sql, *p): return (q(sql, *p) or [None])[0]
def add(table, d):
    ph = "%s" if _use_tidb() else "?"
    return db(f"INSERT INTO {table}({','.join(d)}) VALUES({','.join([ph]*len(d))})", list(d.values()))[1]

if not _use_tidb() and not E("D1_DATABASE_ID") and os.path.exists("schema.sql"):
    with sqlite3.connect("erp.db") as c:
        c.executescript(open("schema.sql").read())

# ---------- OTP, email, WhatsApp ----------
def mail(to, subject, body):
    if not E("SMTP_HOST"):
        if DEV:
            print("DEV MAIL", to, subject, body)
            return
        raise RuntimeError("SMTP is not configured")
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = E("SMTP_USER"), to, subject
    m.set_content(body)
    with smtplib.SMTP_SSL(E("SMTP_HOST"), 465) as s:
        s.login(E("SMTP_USER"), E("SMTP_PASS"))
        s.send_message(m)

def aadhaar_api(path, data):
    """Adapter for a licensed Aadhaar KYC provider. Match the fields to your provider's API."""
    if not E("AADHAAR_API_URL"):
        if not DEV:
            raise RuntimeError("Aadhaar provider is not configured")
        if path == "send":
            code = f"{secrets.randbelow(10**6):06}"
            print("DEV Aadhaar OTP (not real verification):", code)
            return {"ref": "DEV-" + code}
        return {"verified": data["ref"] == "DEV-" + data["otp"]}
    r = requests.post(E("AADHAAR_API_URL") + "/" + path, json=data, timeout=20,
                      headers={"Authorization": "Bearer " + E("AADHAAR_API_KEY")})
    r.raise_for_status()
    return r.json()

def otp_start(kind, data, email):
    code, t = f"{secrets.randbelow(10**6):06}", secrets.token_urlsafe(16)
    mail(email, "Tech Wing School ERP OTP", f"Your OTP is {code}. Valid for 5 minutes.")
    PENDING[t] = dict(kind=kind, data=data, h=hashlib.sha256(code.encode()).hexdigest(), exp=time.time()+300, tries=0)
    session["otp"] = t
    return redirect("/otp")

def whatsapp(to, text):
    if E("WA_TOKEN"):
        r = requests.post(f"https://graph.facebook.com/{E('WA_API_VERSION')}/{E('WA_PHONE_ID')}/messages",
            headers={"Authorization": "Bearer " + E("WA_TOKEN")}, timeout=20,
            json={"messaging_product": "whatsapp", "to": to, "type": "text", "text": {"body": text}})
        return None if r.ok else abort(502, "WhatsApp API rejected the message")
    return f"https://wa.me/{''.join(filter(str.isdigit, to))}?text={quote(text)}"

# ---------- layout, auth ----------
BASE = """<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>Tech Wing School ERP</title>
<style>body{font:15px system-ui;margin:0;background:#0b5d66;color:#132238}nav{background:#063940;padding:8px;display:flex;flex-wrap:wrap;gap:4px;align-items:center}
nav a{color:#fff;text-decoration:none;padding:7px}main{padding:12px;overflow-x:auto}.c{background:#fff;border-radius:12px;padding:14px;margin:0 auto 12px}
.auth{max-width:380px;text-align:center;background:#d8f5f2;border:1px solid #7fd4cd;box-shadow:0 10px 28px rgba(0,0,0,.22)}
input,select,textarea,button{font:inherit;padding:9px;margin:3px;border:1px solid #7bb8b5;border-radius:8px;max-width:100%;background:#fff}
button{background:#0f766e;color:#fff;border:none;cursor:pointer}table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #ccd;padding:4px}
.logo{width:150px;height:auto;object-fit:contain}video,.shot{width:min(300px,85vw);height:420px;object-fit:cover;border-radius:50%;background:#111;border:5px solid #1d4ed8}
.id{width:280px;border-left:14px solid #15539b;border-bottom:18px solid #15539b;background:#fff;text-align:center;padding:10px;display:inline-block;margin:6px}
.id img{width:110px;height:130px;object-fit:cover}@media print{nav,.np,button{display:none}@page{size:landscape}}</style>
{% if u %}<nav><img src=/logo height=34>{% for p,l in menu %}<a href="/{{p}}">{{l}}</a>{% endfor %}
<form action=/session method=post><input type=hidden name=csrf value="{{csrf}}"><select name=s onchange=this.form.submit()>{% for s in sessions %}<option {{'selected' if s==cur}}>{{s}}</option>{% endfor %}</select></form><a href=/logout>Sign out</a></nav>{% endif %}
<main>{% for m in get_flashed_messages() %}<div class=c>{{m}}</div>{% endfor %}BODY</main>
<script>document.querySelectorAll('form[method=post]').forEach(f=>{if(!f.csrf)f.insertAdjacentHTML('beforeend','<input type=hidden name=csrf value="{{csrf}}">')});
document.querySelectorAll('input[data-img]').forEach(i=>i.onchange=()=>{let m=new Image();m.onload=()=>{let c=document.createElement('canvas');c.width=240;c.height=300;c.getContext('2d').drawImage(m,0,0,240,300);i.form[i.dataset.img].value=c.toDataURL('image/jpeg',.7)};m.src=URL.createObjectURL(i.files[0])})</script>"""

MENU = [("dashboard","Dashboard",ROLES),("students","Students",ROLES[:4]),("staff","Staff",ROLES[:3]),("fees","Fees",ROLES[:3]),
 ("deposits","Bank",ROLES[:3]),("expenses","Expenses",ROLES[:3]),("loans","Advance Loan",ROLES[:3]),("salary","Salary",ROLES[:3]),
 ("attendance","Attendance",ROLES),("exams","Exams",ROLES[:2]+["teacher"]),("cards","ID/Admit",ROLES[:2]+["teacher"]),
 ("comms","Messages",ROLES[:2]+["teacher"]),("backup","Backup",ROLES[:1]),("settings","Settings",ROLES)]

def me():
    uid = session.get("uid")
    if not uid:
        return None
    u = one("SELECT * FROM users WHERE id=?", uid)
    return u if u and u["ver"] == session.get("ver") else None

def cur(): return session.get("s", SESSIONS[0])
def need(*roles):
    u = me()
    if not u: abort(401)
    if u["role"] not in (roles or ROLES): abort(403)
    return u

def page(body, tail="", **k):
    u = me()
    session.setdefault("csrf", secrets.token_hex(16))
    return render_template_string(BASE.replace("BODY", body+"{{tail|safe}}"), tail=tail, u=u, csrf=session["csrf"], cur=cur(), sessions=SESSIONS,
        menu=[(p,l) for p,l,r in MENU if u and u["role"] in r], **k)

@app.get("/health")
def health():
    return {"ok": True, "db": "tidb" if _use_tidb() else ("d1" if E("D1_DATABASE_ID") else "sqlite")}

@app.before_request
def csrf():
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
        abort(400, "Bad CSRF token")

@app.errorhandler(401)
def e401(e): return redirect("/")

@app.errorhandler(Exception)
def e_all(e):
    code = getattr(e, "code", 500)
    if code in (400, 403, 404):
        return page("<div class=c>{{err}}</div>", err=str(e)), code
    traceback.print_exc(file=sys.stderr)
    sys.stderr.flush()
    msg = f"{type(e).__name__}: {e}" if DEV else "Internal Server Error — check Render Logs for the database or app traceback."
    return page("<div class=c><h3>Server Error</h3><p>{{err}}</p></div>", err=msg), 500

LOGO = "<div class='c auth'><img class=logo src=/logo><h2>Tech Wing School ERP</h2>"
def inp(n, t="text", extra="required"):
    return f"<input name={n} type={t} placeholder='{n.replace('_',' ').title()}' {'step=any' if t=='number' else ''} {extra}>"

@app.route("/", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u = one("SELECT * FROM users WHERE email=?", request.form["email"].lower())
        if u and cpw(u["password"], request.form["password"]):
            return otp_start("login", u["id"], u["email"])
        flash("Wrong email or password")
    return page(LOGO+"<form method=post>"+inp("email","email")+inp("password","password")+"<button>Send OTP</button></form><a href=/register>Register your school</a></div>")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        f = request.form.to_dict()
        f["email"] = f["email"].lower()
        if one("SELECT 1 x FROM users WHERE email=?", f["email"]):
            flash("Email already registered")
        elif len(f["password"]) < 10:
            flash("Password needs 10+ characters")
        else:
            f["password"] = hpw(f["password"])
            return otp_start("register", f, f["email"])
    return page(LOGO+"<form method=post>"+inp("school_name")+inp("name")+inp("email","email")+inp("phone","tel","required pattern='[0-9]{10,15}' title='WhatsApp number with country code'")+inp("password","password")+"<button>Register & Send OTP</button></form><a href=/>Sign in</a></div>")

@app.route("/otp", methods=["GET","POST"])
def otp():
    p = PENDING.get(session.get("otp"))
    if not p or p["exp"] < time.time():
        flash("OTP expired")
        return redirect("/")
    if request.method == "POST":
        p["tries"] += 1
        if p["tries"] > 5:
            PENDING.pop(session["otp"])
            return redirect("/")
        if hashlib.sha256(request.form["code"].encode()).hexdigest() == p["h"]:
            PENDING.pop(session["otp"])
            d = p["data"]
            if p["kind"] == "register":
                sid = add("schools", {"name": d["school_name"]})
                uid = add("users", {"school_id":sid,"name":d["name"],"email":d["email"],"phone":d["phone"],"password":d["password"],"role":"admin"})
            else:
                uid = d
            u = one("SELECT * FROM users WHERE id=?", uid)
            session.clear()
            session.update(uid=u["id"], ver=u["ver"])
            return redirect("/dashboard")
        flash("Wrong OTP")
    return page(LOGO+"<form method=post>"+inp("code")+"<button>Verify</button></form></div>")

@app.route("/logout")
def logout(): session.clear(); return redirect("/")

@app.post("/session")
def setsession():
    need()
    if request.form["s"] in SESSIONS:
        session["s"] = request.form["s"]
    return redirect("/dashboard")

def rows(t, u): return q(f"SELECT * FROM {t} WHERE school_id=? AND academic_session=? ORDER BY id DESC", u["school_id"], cur())
def base(u): return {"school_id": u["school_id"], "academic_session": cur()}
TBL = """<div class=c><table><tr>{% for k in cols %}<th>{{k}}{% endfor %}</tr>{% for r in data %}<tr>{% for k in cols %}<td>{{r[k]}}{% endfor %}</tr>{% endfor %}</table></div>"""
def table(data):
    cols = [k for k in (data[0] if data else {}) if k not in ("school_id","photo","selfie_in","selfie_out","aadhaar_ref","academic_session")]
    return render_template_string(TBL, cols=cols, data=data)

@app.route("/dashboard")
def dashboard():
    u = need()
    s = one("SELECT * FROM schools WHERE id=?", u["school_id"])
    def total(t, col="amount"): return one(f"SELECT COALESCE(SUM({col}),0) v FROM {t} WHERE school_id=? AND academic_session=?", u["school_id"], cur())["v"]
    st = {}
    if u["role"] in ROLES[:3]:
        st = {"fees_collected": total("fees"), "bank_deposits": total("deposits"), "expenses": total("expenses"),
              "advance_loans": total("loans"), "salary_bills": total("salary_bills","net_payable")}
        st["total_income"] = st["fees_collected"] + (st["bank_deposits"] if s["deposits_as_income"] else 0)
        st["total_expenditure"] = st["expenses"] + st["advance_loans"] + st["salary_bills"]
        st["net_balance"] = st["total_income"] - st["total_expenditure"]
    return page("<div class=c><img class=logo src=/logo><h2>{{s.name}}</h2>{{s.address}}<p>Session {{cur}}</p>{% for k,v in st.items() %}<p>{{k}}: <b>₹{{'%.2f'|format(v)}}</b></p>{% endfor %}</div>", s=s, st=st)

# ---------- students, income, expenses, loans ----------
SIMPLE = {"students": "adm_no name class_name roll_no father_name dob:date address phone:tel aadhaar:text",
          "fees": "date:date adm_no receipt_no mode amount:number", "deposits": "date:date bank_name amount:number",
          "expenses": "date:date category amount:number", "loans": "date:date staff_id:number amount:number"}

@app.route("/<any(students,fees,deposits,expenses,loans):mod>", methods=["GET","POST"])
def simple(mod):
    u = need(*[r for p,l,r in MENU if p == mod][0])
    fields = [(x.split(":")+["text"])[:2] for x in SIMPLE[mod].split()]
    if request.method == "POST":
        if mod == "students" and u["role"] not in ("admin","principal"): abort(403)
        d = {**base(u), **{n: request.form[n] for n,t in fields}}
        if "amount" in d and float(d["amount"]) <= 0: abort(400)
        if mod == "students":
            a = d.pop("aadhaar")
            if not (a.isdigit() and len(a) == 12): abort(400, "Aadhaar must be 12 digits")
            d.update(aadhaar_masked="XXXX-XXXX-"+a[-4:], photo=request.form["photo"])
        if mod == "loans":
            if not one("SELECT id FROM staff WHERE id=? AND school_id=? AND academic_session=?", d["staff_id"], u["school_id"], cur()): abort(400, "Unknown staff ID")
            q("UPDATE staff SET advance_loan_balance=advance_loan_balance+? WHERE id=?", float(d["amount"]), d["staff_id"])
        add(mod, d)
        return redirect("/"+mod)
    form = "".join(inp(n,t) for n,t in fields)
    if mod == "students":
        form += "Photo <input type=file accept=image/* data-img=photo><input type=hidden name=photo>"
    return page(f"<div class=c><h3>{mod.title()}</h3><form method=post>{form}<button>Save</button></form></div>", table(rows(mod,u)))

# ---------- staff with Aadhaar OTP ----------
PAY = "basic_pay da_amt allowances increment_amt special_allow transport_allow epf_employee"
TXT = "designation qualification bank_name account_no ifsc epf_no"
@app.route("/staff", methods=["GET","POST"])
def staff():
    u = need("admin","principal","accountant")
    f = request.form
    if request.method == "POST":
        if u["role"] == "accountant": abort(403)
        if "otp" in f:
            p = PENDING.get(session.get("kyc"))
            if not p or p["exp"] < time.time() or p["tries"] >= 5: abort(400, "Verification expired")
            p["tries"] += 1
            if not aadhaar_api("verify", {"ref":p["ref"], "otp":f["otp"]}).get("verified"): abort(400, "Aadhaar OTP failed")
            d = p["data"]
            uid = add("users", d.pop("user"))
            add("staff", {**d, "user_id":uid})
            PENDING.pop(session["kyc"])
            flash("Aadhaar verified and staff saved")
            return redirect("/staff")
        a, email, role = f["aadhaar"], f["email"].lower(), f["role"]
        if not (a.isdigit() and len(a) == 12 and f["photo"]): abort(400, "12-digit Aadhaar and photo are required")
        if role not in ROLES[1:]: abort(400)
        if one("SELECT 1 x FROM users WHERE email=?", email): abort(400, "Email already used")
        ref = aadhaar_api("send", {"aadhaar": a})["ref"]
        d = {**base(u), "name":f["name"], "role":role, "photo":f["photo"], "aadhaar_masked":"XXXX-XXXX-"+a[-4:], "aadhaar_ref":ref,
             **{k:f[k] for k in TXT.split()}, **{k:float(f[k] or 0) for k in PAY.split()},
             "user":{"school_id":u["school_id"],"name":f["name"],"email":email,"phone":f["phone"],"password":hpw(f["password"]),"role":role}}
        t = session["kyc"] = secrets.token_urlsafe(16)
        PENDING[t] = {"data":d,"ref":ref,"exp":time.time()+300,"tries":0}
        return page("<div class=c><form method=post>Aadhaar OTP "+inp("otp")+"<button>Verify & save</button></form></div>")
    form = inp("name")+inp("email","email")+inp("phone","tel")+inp("password","password","required minlength=10")
    form += "<select name=role>" + "".join(f"<option>{r}</option>" for r in ROLES[1:]) + "</select>"
    form += inp("aadhaar","text","required pattern='[0-9]{12}'") + "".join(inp(k,"text","") for k in TXT.split()) + "".join(inp(k,"number","") for k in PAY.split())
    form += "Photo <input type=file accept=image/* data-img=photo required><input type=hidden name=photo>"
    return page(f"<div class=c><h3>Staff registration</h3><form method=post>{form}<button>Send Aadhaar OTP</button></form></div>", table(rows("staff",u)))

# ---------- salary ----------
SHEET = """<div class=c style="text-align:center"><h2>PAY BILL OF {{title}}</h2><h3>{{s.name}}, {{s.address}}<br>FOR THE MONTH OF {{m}}</h3><table>
<tr>{% for h in ['Sl','Name','Designation','Bill No','Basic','DA','Sub Total','Allow.','Incre.','Special','Tr. Allow','Total','Extra','Absent days','Absent amt','Other ded.','Grand Total','EPF Emp.','Loan','Payable','Remarks'] %}<th>{{h}}{% endfor %}</tr>
{% for b in data %}<tr><td>{{loop.index}}<td>{{b.name}}<td>{{b.designation}}<td>{{b.bill_no}}<td>{{b.basic_pay}}<td>{{b.da_amt}}<td>{{b.basic_pay+b.da_amt}}<td>{{b.allowances}}<td>{{b.increment_amt}}<td>{{b.special_allow}}<td>{{b.transport_allow}}<td>{{b.gross}}<td>{{b.extra_class_pay}}<td>{{b.absent_days}}<td>{{b.absent_deduction}}<td>{{b.other_deduction}}<td>{{'%.2f'|format(b.gross+b.extra_class_pay-b.absent_deduction-b.other_deduction)}}<td>{{b.epf_employee}}<td>{{b.advance_loan_deduction}}<td><b>{{b.net_payable}}</b><td>{% endfor %}
<tr><th colspan=19>Total payable<th>{{'%.2f'|format(data|sum(attribute='net_payable'))}}<th></table><br><br><br><table><tr><td>Prepared &amp; checked by<td>Vice Principal / Principal<br>{{s.principal}}<td>Sanctioned by Secretary/Chairman</table></div>"""

@app.route("/salary", methods=["GET","POST"])
def salary():
    u = need("admin","principal","accountant")
    s = one("SELECT * FROM schools WHERE id=?", u["school_id"])
    f = request.form
    if request.method == "POST":
        st = one("SELECT * FROM staff WHERE id=? AND school_id=? AND academic_session=?", f["staff_id"], u["school_id"], cur()) or abort(404)
        days, absent = int(f["days_in_month"]), float(f["absent_days"] or 0)
        extra, rate, other = (float(f[k] or 0) for k in ("extra_classes","extra_class_rate","other_deduction"))
        if not (1 <= days <= 31 and 0 <= absent <= days and min(extra,rate,other) >= 0): abort(400, "Check the numbers")
        if one("SELECT 1 x FROM salary_bills WHERE staff_id=? AND month=? AND academic_session=?", st["id"], f["month"], cur()): abort(400, "Bill already exists for this month")
        parts = {k: st[k] for k in PAY.split()[:6]}
        gross = sum(parts.values())
        per_day = gross/days
        ded = round(per_day*absent, 2)
        xp = round(extra*rate, 2)
        pre = max(0, round(gross-ded+xp-other-st["epf_employee"], 2))
        loan = min(st["advance_loan_balance"], pre)
        add("salary_bills", {**base(u), "staff_id":st["id"], "bill_no":f.get("bill_no",""), "month":f["month"], "days_in_month":days,
            "absent_days":absent, "extra_classes":extra, "extra_class_rate":rate, "other_deduction":other, **parts, "gross":gross,
            "per_day":round(per_day,2), "absent_deduction":ded, "extra_class_pay":xp, "epf_employee":st["epf_employee"],
            "advance_loan_deduction":loan, "net_payable":round(pre-loan,2)})
        q("UPDATE staff SET advance_loan_balance=advance_loan_balance-? WHERE id=?", loan, st["id"])
        return redirect("/salary?month="+f["month"])
    m = request.args.get("month", dt.date.today().strftime("%Y-%m"))
    kind = request.args.get("type","teaching")
    form = (f"<div class='c np'><form method=post><select name=staff_id>{{% for x in people %}}<option value={{{{x.id}}}}>{{{{x.name}}}}</option>{{% endfor %}}</select>{inp('bill_no','text','')}<input type=month name=month value='{{{{m}}}}' required>"
            f"Days<input name=days_in_month type=number value={s['month_days']}>{inp('absent_days','number','')}{inp('extra_classes','number','')}Rate ₹<input name=extra_class_rate type=number step=any value={s['extra_rate']}>{inp('other_deduction','number','')}<button>Calculate & save</button></form>"
            "<form><input type=month name=month><select name=type><option>teaching</option><option>non-teaching</option></select><button>View sheet</button></form><button onclick=print()>Print</button></div>")
    op = "=" if kind == "non-teaching" else "!="
    data = q(f"SELECT b.*,s.name,s.designation FROM salary_bills b JOIN staff s ON s.id=b.staff_id WHERE b.school_id=? AND b.academic_session=? AND b.month=? AND s.role{op}'nonteaching'", u["school_id"], cur(), m)
    return page(form+SHEET, people=rows("staff",u), s=s, m=m, data=data, title="NON-TEACHING STAFF" if op=="=" else "TEACHING STAFF")

# ---------- attendance ----------
CAM = """<div class=c style="text-align:center"><video id=v autoplay playsinline muted></video><p id=g>Waiting for GPS</p><button onclick=start()>Enable camera & GPS</button>
<form method=post id=f><input type=hidden name=gps><input type=hidden name=selfie><button name=act value=in>Punch In</button><button name=act value=out>Punch Out</button></form></div>
<script>async function start(){v.srcObject=await navigator.mediaDevices.getUserMedia({video:{facingMode:'user'}});navigator.geolocation.getCurrentPosition(p=>{f.gps.value=p.coords.latitude+','+p.coords.longitude;g.textContent=f.gps.value})}
f.onsubmit=e=>{if(!v.videoWidth||!f.gps.value){e.preventDefault();return alert('Enable camera and GPS first')}let c=document.createElement('canvas');c.width=240;c.height=320;c.getContext('2d').drawImage(v,0,0,240,320);f.selfie.value=c.toDataURL('image/jpeg',.6)}</script>"""

@app.route("/attendance", methods=["GET","POST"])
def attendance():
    u = need()
    st = one("SELECT * FROM staff WHERE user_id=? AND academic_session=?", u["id"], cur())
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=5, minutes=30)))
    day, f = now.date().isoformat(), request.form
    if request.method == "POST":
        if f["act"] == "absent":
            if u["role"] not in ("admin","principal"): abort(403)
            if not one("SELECT 1 x FROM staff WHERE id=? AND school_id=? AND academic_session=?", f["staff_id"], u["school_id"], cur()): abort(404)
            if not one("SELECT 1 x FROM attendance WHERE staff_id=? AND date=?", f["staff_id"], f["date"]):
                add("attendance", {**base(u), "staff_id":f["staff_id"], "date":f["date"], "status":"Absent"})
        else:
            if u["role"] not in PUNCHERS or not st: abort(403, "No staff record for this session")
            if not (f["gps"] and f["selfie"].startswith("data:image/jpeg")): abort(400)
            r = one("SELECT * FROM attendance WHERE staff_id=? AND date=?", st["id"], day)
            label = now.strftime("%I:%M %p")
            if f["act"] == "in" and not r:
                add("attendance", {**base(u),"staff_id":st["id"],"date":day,"status":"Present","punch_in_label":label,"gps_in":f["gps"],"selfie_in":f["selfie"]})
            elif f["act"] == "out" and r and r["status"] == "Present" and not r["punch_out_label"]:
                q("UPDATE attendance SET punch_out_label=?,gps_out=?,selfie_out=? WHERE id=?", label, f["gps"], f["selfie"], r["id"])
            else:
                flash("Punch not allowed (already done, or no punch in)")
        return redirect("/attendance")
    boss = u["role"] in ("admin","principal")
    data = rows("attendance",u) if boss else [r for r in rows("attendance",u) if st and r["staff_id"] == st["id"]]
    summ = {}
    for r in data:
        x = summ.setdefault(r["staff_id"], {"staff_id":r["staff_id"],"present_days":0,"absent_days":0})
        x["present_days" if r["status"]=="Present" else "absent_days"] += 1
    body = CAM if u["role"] in PUNCHERS else ""
    if boss:
        body += f"<div class=c><form method=post>Mark absent {inp('staff_id','number')}<input type=date name=date value={day}><button name=act value=absent>Save</button></form></div>"
    tail = table(list(summ.values())) + table(data)
    tail += render_template_string("<div class=c>{% for r in data if r.selfie_in %}<img class=shot style='width:90px;height:125px' src='{{r.selfie_in}}'>{% endfor %}</div>", data=data[:8])
    return page(body, tail)

# ---------- exams, cards, messages ----------
@app.route("/exams", methods=["GET","POST"])
def exams():
    u = need("admin","principal","teacher")
    f = request.form
    if request.method == "POST":
        d = dt.date.fromisoformat(f["start_date"])
        for sub in filter(None, map(str.strip, f["subjects"].split(","))):
            if d.weekday() == 6: d += dt.timedelta(1)
            add("exams", {**base(u),"exam_name":f["exam_name"],"class_name":f["class_name"],"subject":sub,"date":d.isoformat(),"time":f["time"]})
            d += dt.timedelta(1)
        return redirect("/exams")
    return page("<div class='c np'><h3>Time-table generator</h3><form method=post>"+inp("exam_name")+inp("class_name")+inp("start_date","date")+inp("time","time")+inp("subjects")+"<small>comma separated; Sundays skipped</small><button>Generate</button></form><button onclick=print()>Print</button></div>", table(rows("exams",u)))

CARDS = """<div class=np><a href=?type=id>School ID cards</a> | <a href=?type=admit>Admit cards</a> <button onclick=print()>Print</button></div>
{% for x in data %}<div class=id><h3>{{s.name}}</h3><small>{{s.address}}</small><br>{% if x.photo %}<img src="{{x.photo}}">{% endif %}<h3>{{x.name}}</h3><b>CLASS {{x.class_name}}</b><p>Roll No: {{x.roll_no}}<br>Father: {{x.father_name}}
{% if kind=='admit' %}<br>Adm No: {{x.adm_no}}</p><table>{% for e in ex if e.class_name==x.class_name %}<tr><td>{{e.exam_name}}<td>{{e.subject}}<td>{{e.date}} {{e.time}}{% endfor %}</table>{% else %}<br>Address: {{x.address}}<br>Phone: {{x.phone}}</p>{% endif %}<p>{{s.principal}}<br>Principal</p></div>{% endfor %}"""
@app.route("/cards")
def cards():
    u = need("admin","principal","teacher")
    return page(CARDS, s=one("SELECT * FROM schools WHERE id=?", u["school_id"]), data=rows("students",u), ex=rows("exams",u)[::-1], kind=request.args.get("type","id"))

@app.route("/comms", methods=["GET","POST"])
def comms():
    u = need("admin","principal","teacher")
    if request.method == "POST":
        f = request.form
        if f["channel"] == "email":
            mail(f["to"], "School notice", f["message"])
            flash("Email sent")
        else:
            link = whatsapp(f["to"], f["message"])
            if link: return redirect(link)
            flash("WhatsApp accepted the message")
        return redirect("/comms")
    ex = "\n".join(f"{e['class_name']}: {e['subject']} {e['date']} {e['time']}" for e in rows("exams",u)[::-1])
    return page("<div class=c><h3>Notice / exam notification</h3><form method=post><select name=channel><option>whatsapp</option><option>email</option></select>"+inp("to")+"<textarea name=message rows=8 cols=35>{{ex}}</textarea><button>Send</button></form></div>", ex=ex)

# ---------- settings and backup ----------
@app.route("/settings", methods=["GET","POST"])
def settings():
    u = need()
    f = request.form
    if request.method == "POST":
        if f["act"] == "school":
            need("admin","principal")
            q("UPDATE schools SET name=?,address=?,principal=?,extra_rate=?,month_days=?,deposits_as_income=? WHERE id=?",
              f["name"], f["address"], f["principal"], float(f["extra_rate"]), int(f["month_days"]), int(f["dai"]), u["school_id"])
        elif f["act"] == "password" and cpw(u["password"], f["old"]) and len(f["new"]) >= 10:
            q("UPDATE users SET password=?,ver=ver+1 WHERE id=?", hpw(f["new"]), u["id"])
        elif f["act"] == "revoke":
            q("UPDATE users SET ver=ver+1 WHERE id=?", u["id"])
        else:
            flash("Not changed")
        return redirect("/settings")
    body = """{% if u.role in ['admin','principal'] %}<div class=c><h3>School</h3><form method=post>Name<input name=name value="{{s.name}}"> Address<input name=address value="{{s.address}}"> Principal<input name=principal value="{{s.principal}}">
Extra class ₹<input name=extra_rate value="{{s.extra_rate}}"> Days<input name=month_days value="{{s.month_days}}"> Count deposits as income<select name=dai><option value=0>No</option><option value=1 {{'selected' if s.deposits_as_income}}>Yes</option></select><button name=act value=school>Save</button></form></div>{% endif %}
<div class=c><form method=post><input type=password name=old placeholder="Old password"><input type=password name=new placeholder="New password"><button name=act value=password>Change password</button><button name=act value=revoke>Sign out all devices</button></form></div>"""
    return page(body, s=one("SELECT * FROM schools WHERE id=?", u["school_id"]))

@app.route("/backup", methods=["GET","POST"])
def backup():
    u = need("admin")
    sid = u["school_id"]
    if request.method == "POST":
        if request.form["act"] == "create":
            data = {t: q(f"SELECT * FROM {t} WHERE school_id=?", sid) for t in TABLES}
            add("backups", {"school_id":sid, "created":dt.datetime.now().isoformat(" ","seconds"), "data":json.dumps(data)})
        else:
            b = one("SELECT data FROM backups WHERE id=? AND school_id=?", request.form["id"], sid) or abort(404)
            for t, items in json.loads(b["data"]).items():
                if t not in TABLES: continue
                q(f"DELETE FROM {t} WHERE school_id=?", sid)
                for r in items: add(t, r)
            flash("Restored")
        return redirect("/backup")
    body = """<div class=c><form method=post><button name=act value=create>Create JSON snapshot</button></form>{% for b in bs %}<form method=post>{{b.created}} <input type=hidden name=id value={{b.id}}><button name=act value=restore>Restore</button> <a href=/export/json/{{b.id}}>Download</a></form>{% endfor %}
<p>CSV: {% for t in tables %}<a href=/export/csv/{{t}}>{{t}}</a> {% endfor %}</p></div>"""
    return page(body, bs=q("SELECT id,created FROM backups WHERE school_id=? ORDER BY id DESC", sid), tables=TABLES)

@app.route("/export/<kind>/<name>")
def export(kind, name):
    u = need("admin")
    if kind == "json":
        b = one("SELECT data FROM backups WHERE id=? AND school_id=?", name, u["school_id"]) or abort(404)
        out = b["data"]
    else:
        if name not in TABLES: abort(404)
        data = rows(name,u)
        buf = io.StringIO()
        if data:
            w = csv.DictWriter(buf, data[0])
            w.writeheader()
            w.writerows({k: "'"+v if isinstance(v,str) and v[:1] in "=+-@" and v else v for k,v in r.items()} for r in data)
        out = buf.getvalue()
    return Response(out, mimetype="text/plain", headers={"Content-Disposition": f"attachment; filename={kind}-{name}.{kind}"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
