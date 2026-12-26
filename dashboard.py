from flask import request, redirect, render_template_string
from app import app, db, current

SESSIONS = [f'{y}-{(y + 1) % 100:02d}' for y in range(2026, 2036)]
MONTHS = [(4,'Apr'),(5,'May'),(6,'Jun'),(7,'Jul'),(8,'Aug'),(9,'Sep'),(10,'Oct'),(11,'Nov'),(12,'Dec'),(1,'Jan'),(2,'Feb'),(3,'Mar')]
MENU = ['Attendance','Admission','Fees','Salary','Class Routine','Loan','Extra Curriculum',
        'Exam','Communication','Expenses','ID Card','Left School','Setting']
ALLOWED_ROLES = {'Admin', 'Principal', 'Director', 'Accountant', 'Clerk', 'Manager'}

PAGE = '''<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dashboard</title><style>
*{box-sizing:border-box}body{margin:0;background:#e6fbfb;font:15px system-ui,sans-serif;color:#102a2b}
header{background:#05595b;color:#fff;padding:12px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
header div{flex:1;min-width:180px}h1{font-size:1.2rem;margin:0}
.logo{width:48px;height:48px;border-radius:50%;background:#afeeee;color:#05595b;display:grid;place-items:center;font-weight:700;object-fit:cover}
nav{display:flex;overflow-x:auto;gap:6px;padding:8px;background:#00ced1}
nav span{white-space:nowrap;background:#afeeee;padding:8px 12px;border-radius:6px}nav .on{background:#fff;font-weight:700}
main{padding:12px;max-width:900px;margin:auto}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
section,.card{background:#fff;border-radius:8px;padding:12px}section{margin-top:12px}.card b{display:block;font-size:1.8rem}
.bars{display:flex;gap:4px;align-items:flex-end;height:170px}
.m{flex:1;text-align:center;font-size:11px}.p{height:140px;display:flex;gap:1px;align-items:flex-end}
.p i{flex:1}.c{background:#008b8b}.e{background:#f2a900}
.pie{width:160px;height:160px;border-radius:50%;margin:10px auto}
select,button{font:inherit;padding:7px;border-radius:6px;border:0}
</style>
<header>
{% if logo_url %}<img class="logo" src="{{logo_url}}" alt="School logo">{% else %}<span class="logo">{{school_initial}}</span>{% endif %}
<div><h1>{{s.name}}</h1>UDISE: {{s.udise or '-'}} · School No: {{s.school_no or '-'}} · Affiliation: {{s.affiliation_no or '-'}}<br>{{u.username}} ({{u.role}})</div>
<form method="get">Session <select name="session">{% for x in sessions %}<option value="{{x}}" {{'selected' if x==sel}}>{{x}}</option>{% endfor %}</select> <button type="submit">Go</button></form>
<form method="post" action="/logout"><button type="submit">Log out</button></form>
</header>
<nav><span class="on">Dashboard</span>{% for m in menu %}<span title="Coming soon">{{m}}</span>{% endfor %}</nav>
<main>
<div class="cards">{% for label,n in cards %}<div class="card">{{label}}<b>{{n}}</b></div>{% endfor %}</div>
<section><h2>Monthly collection and expenses</h2>
<span style="color:#008b8b">■ Collected ₹{{tc}}</span> <span style="color:#b07a00">■ Expenses ₹{{te}}</span>
<div class="bars">{% for name,c,e in chart %}<div class="m"><div class="p">
<i class="c" style="height:{{c*100/top}}%" title="₹{{c}}"></i><i class="e" style="height:{{e*100/top}}%" title="₹{{e}}"></i></div>{{name}}</div>{% endfor %}</div></section>
<section><h2>Session total</h2>
{% if tc+te %}<div class="pie" style="background:conic-gradient(#008b8b 0 {{tc*100/(tc+te)}}%,#f2a900 0)"></div>
{% else %}<p>No amounts entered for this session yet.</p>{% endif %}</section>
<p>Other menus are not built yet.</p>
</main>'''

def one(sql, *a):
    row = db().execute(sql, a).fetchone()
    return (row[0] or 0) if row else 0

def by_month(sql, *a):
    out = {}
    for r in db().execute(sql, a):
        if r[0]:
            out[int(r[0])] = out.get(int(r[0]), 0) + (r[1] or 0)
    return out

def safe_logo(url):
    if not url:
        return None
    u = str(url).strip()
    if u.startswith(('https://', 'http://', '/')) and not u.startswith('//'):
        return u
    return None

def dashboard():
    u = current()
    if not u:
        return redirect('/')
    if u['role'] == 'Teacher':
        return redirect('/punch')
    if u['role'] not in ALLOWED_ROLES:
        return redirect('/')
    sid = u['school_id']
    school = db().execute('SELECT * FROM schools WHERE id=?', (sid,)).fetchone()
    if not school:
        return redirect('/')
    sel = request.args.get('session')
    if sel not in SESSIONS:
        sel = SESSIONS[0]
    admitted = one('SELECT COUNT(*) FROM enrollments e JOIN students t ON t.id=e.student_id WHERE e.school_id=? AND e.session=? AND t.left_on IS NULL', sid, sel)
    total = one('SELECT COUNT(*) FROM students WHERE school_id=? AND left_on IS NULL', sid)
    not_admitted = max(0, total - admitted)
    staff_sql = 'SELECT COUNT(*) FROM staff WHERE school_id=? AND type=? AND left_on IS NULL'
    cards = [
        ('Students admitted', admitted),
        ('Students not admitted', not_admitted),
        ('Teaching staff', one(staff_sql, sid, 'Teaching')),
        ('Non-teaching staff', one(staff_sql, sid, 'Non-Teaching')),
    ]
    col = by_month("SELECT strftime('%m',f.paid_on), SUM(f.amount) FROM fee_payments f JOIN enrollments e ON e.id=f.enrollment_id WHERE f.school_id=? AND e.session=? GROUP BY 1", sid, sel)
    exp = by_month("SELECT strftime('%m',spent_on), SUM(amount) FROM expenses WHERE school_id=? AND session=? GROUP BY 1", sid, sel)
    chart = [(name, col.get(m, 0), exp.get(m, 0)) for m, name in MONTHS]
    tc = sum(col.values())
    te = sum(exp.values())
    school_name = (school['name'] or 'School').strip()
    school_initial = school_name[:1].upper() if school_name else 'S'
    return render_template_string(
        PAGE,
        s=school,
        logo_url=safe_logo(school['logo_url']),
        school_initial=school_initial,
        u=u,
        sel=sel,
        sessions=SESSIONS,
        menu=MENU,
        cards=cards,
        chart=chart,
        top=max([1] + [max(c, e) for _, c, e in chart]),
        tc=tc,
        te=te,
    )

app.view_functions['dashboard'] = dashboard