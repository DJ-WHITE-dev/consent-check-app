"""Consent Check: self-serve cookie-consent audit with a free summary and a paid full report.

Run locally:   python app.py            (http://127.0.0.1:5057)
Configuration (environment variables, all optional for local use):
  SECRET_KEY              Flask secret
  PAYMENT_LINK            Stripe Payment Link URL; the job id is appended as client_reference_id
  STRIPE_WEBHOOK_SECRET   signing secret of the Stripe webhook endpoint (/stripe/webhook)
  PRICE_LABEL             text shown on the button, default "19 €"
  CONTACT_EMAIL           shown in the footer
  ADMIN_TOKEN             enables /admin/unlock/<job>?token=... to unlock a report by hand (bank transfer, invoice)
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import pathlib
import queue
import secrets
import socket
import sqlite3
import threading
import time
from types import SimpleNamespace
from urllib.parse import urlparse

from flask import Flask, abort, jsonify, redirect, render_template_string, request, send_from_directory, url_for

import audit

BASE = pathlib.Path(__file__).parent
DATA = BASE / "data"
SHOTS = DATA / "shots"
SHOTS.mkdir(parents=True, exist_ok=True)
DB = DATA / "jobs.sqlite"

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(16))
PAYMENT_LINK = os.environ.get("PAYMENT_LINK", "")
WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
PRICE_LABEL = os.environ.get("PRICE_LABEL", "19 €")
CONTACT = os.environ.get("CONTACT_EMAIL", "")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
MAX_QUEUE, PER_IP_PER_HOUR = 20, 5

jobs_q: "queue.Queue[str]" = queue.Queue()
_hits: dict[str, list[float]] = {}


def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB)
    con.execute("""create table if not exists job(
        id text primary key, url text, created real, status text, paid int default 0,
        summary text, detail text)""")
    return con


def public_http_url(raw: str) -> str | None:
    """Accept only http(s) URLs whose host resolves to public addresses (no internal network access)."""
    raw = (raw or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    u = urlparse(raw)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.port not in (None, 80, 443):
        return None
    try:
        infos = socket.getaddrinfo(u.hostname, None)
    except OSError:
        return None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            return None
    return f"{u.scheme}://{u.hostname}{u.path or '/'}"


def summarise(url: str, row: dict, phases: dict) -> tuple[dict, dict]:
    def real(p):
        return sorted({h["tracker"] for h in p["hits"] if h["category"] != "tag manager" and not h.get("cookieless")})

    def cookies(p):
        return sorted({f'{n}: {c["name"]}' for c in p["cookies"] for n, rx in audit.TRACKING_COOKIES if rx.search(c["name"])})

    b, r, a = phases["baseline"], phases["reject"], phases["accept"]
    before, after = real(b), real(r) if r["clicked"] else []
    summary = dict(
        url=url, verdict=row["verdict"], cmp=row["cmp"], banner=row["banner_visible"],
        before_count=len(before), after_reject_count=len(after), reject_tested=bool(r["clicked"]), accept_tested=bool(a["clicked"]),
        cookies_before=len(cookies(b)), third_party_before=row["baseline_third_party_cookies"],
        inconclusive=row["inconclusive_reason"], consent_mode=row["consent_mode_detected"],
    )
    detail = dict(
        before=before, after_reject=after, after_accept=real(a),
        cookies={ph: cookies(p) for ph, p in phases.items()},
        pings={ph: sorted({h["tracker"] for h in p["hits"] if h.get("cookieless")}) for ph, p in phases.items()},
        requests=[dict(phase=ph, tracker=h["tracker"], url=h["url"][:200]) for ph, p in phases.items() for h in p["hits"] if h["category"] != "tag manager"][:120],
        shots={ph: p.get("shot", "") for ph, p in phases.items()},
        issues=row["issues"], consent_commands=row["consent_default_commands"],
    )
    return summary, detail


def worker() -> None:
    from playwright.async_api import async_playwright

    async def run() -> None:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            args = SimpleNamespace(locale="en-GB", timezone="Europe/Tallinn", proxy=os.environ.get("AUDIT_PROXY"), timeout=40, settle=6)
            loop = asyncio.get_event_loop()
            while True:
                jid = await loop.run_in_executor(None, jobs_q.get)
                con = db()
                url = con.execute("select url from job where id=?", (jid,)).fetchone()[0]
                con.execute("update job set status='running' where id=?", (jid,))
                con.commit()
                try:
                    shots = SHOTS / jid
                    shots.mkdir(exist_ok=True)
                    row, phases = await audit.audit_site(browser, url, args, shots)
                    s, d = summarise(url, row, phases)
                    con.execute("update job set status='done', summary=?, detail=? where id=?", (json.dumps(s), json.dumps(d), jid))
                except Exception as ex:  # the job fails, the worker keeps going
                    con.execute("update job set status='failed', summary=? where id=?", (json.dumps({"error": type(ex).__name__}), jid))
                con.commit()
                con.close()

    asyncio.run(run())


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }}</title><meta name="robots" content="{{ 'index,follow' if index else 'noindex' }}">
<style>
:root{--ink:#111827;--mut:#4b5563;--line:#e5e7eb;--bg:#f8fafc;--acc:#14532d;--bad:#b91c1c;--warn:#b45309;--ok:#15803d}
*{box-sizing:border-box}body{margin:0;font:17px/1.55 "Segoe UI",system-ui,Arial,sans-serif;color:var(--ink);background:var(--bg)}
.w{max-width:820px;margin:0 auto;padding:28px 20px 60px}h1{font-size:clamp(28px,5vw,40px);line-height:1.15;letter-spacing:-.02em;margin:10px 0 12px}
h2{font-size:21px;margin:30px 0 8px}p{margin:0 0 12px}.lead{color:var(--mut);font-size:19px}.card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:20px;margin:16px 0}
form{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0}input[type=text]{flex:1;min-width:240px;padding:13px 14px;border:1.5px solid #cbd5e1;border-radius:9px;font:inherit}
button,.btn{background:var(--acc);color:#fff;border:0;border-radius:9px;padding:13px 20px;font:600 17px/1 inherit;cursor:pointer;text-decoration:none;display:inline-block}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}.kpi b{display:block;font-size:34px;letter-spacing:-.02em}.kpi span{color:var(--mut);font-size:14.5px}
.FAIL{color:var(--bad)}.PASS{color:var(--ok)}.INC{color:var(--warn)}.tag{display:inline-block;padding:3px 10px;border-radius:99px;font-weight:700;font-size:14px;border:1.5px solid currentColor}
ul{margin:6px 0 0;padding-left:20px}li{margin:3px 0}.mut{color:var(--mut);font-size:14.5px}.lock{filter:blur(5px);user-select:none}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;word-break:break-all}
img{max-width:100%;border:1px solid var(--line);border-radius:8px}footer{margin-top:40px;color:var(--mut);font-size:14px}.err{color:var(--bad)}
</style></head><body><div class="w">{{ body|safe }}
<footer>Automated technical observation of one page at one moment. Not legal advice.{% if contact %} · <a href="mailto:{{ contact }}">{{ contact }}</a>{% endif %}</footer></div></body></html>"""

HOME = """<div class="mut">Consent Check</div>
<h1>Do your trackers wait for consent?</h1>
<p class="lead">Enter a page address. A real browser opens it three times (before consent, after Reject, after Accept) and counts the tracking scripts and cookies in each state. Takes about a minute.</p>
<form method="post" action="{{ url_for('check') }}"><input type="text" name="url" placeholder="https://your-shop.com" required><button>Check for free</button></form>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<div class="card"><h2 style="margin-top:0">What you get</h2>
<p><b>Free:</b> the verdict, how many tracking scripts fire before consent and after Reject, and which consent platform was detected.</p>
<p><b>Full report, {{ price }}:</b> the names of the scripts, the cookies they set, the requests they send, screenshots of each state and a fix checklist.</p></div>
<p class="mut">In a December 2026 check of 283 Estonian online shops, 152 (54%) fired at least one tracking script before the visitor made a choice.</p>"""

WAIT = """<div class="mut">Consent Check</div><h1>Checking {{ url }}</h1>
<p class="lead" id="s">Opening the page in three clean browser sessions. This usually takes 40 to 90 seconds.</p>
<script>async function p(){try{const r=await fetch("{{ url_for('status', jid=jid) }}");const j=await r.json();
if(j.status==="done"||j.status==="failed"){location.reload();return}document.getElementById("s").textContent=j.status==="queued"?"Waiting in the queue…":"Opening the page in three clean browser sessions. This usually takes 40 to 90 seconds."}catch(e){}setTimeout(p,3000)}p()</script>"""

RESULT = """<div class="mut">Consent Check · {{ s.url }}</div>
<h1><span class="tag {{ cls }}">{{ label }}</span></h1>
<div class="card"><div class="kpis">
<div class="kpi"><b class="{{ 'FAIL' if s.before_count else 'PASS' }}">{{ s.before_count }}</b><span>tracking scripts fired before consent</span></div>
<div class="kpi"><b class="{{ 'FAIL' if s.after_reject_count else ('PASS' if s.reject_tested else 'INC') }}">{{ s.after_reject_count if s.reject_tested else '?' }}</b><span>still firing after Reject{{ '' if s.reject_tested else ' (no first-layer Reject found)' }}</span></div>
<div class="kpi"><b>{{ s.cookies_before }}</b><span>tracking cookies set before consent</span></div>
<div class="kpi"><b style="font-size:22px;line-height:1.6">{{ s.cmp or 'not recognised' }}</b><span>consent platform</span></div></div>
{% if s.inconclusive %}<p class="mut" style="margin-top:12px">Could not be fully tested: {{ s.inconclusive }}.</p>{% endif %}</div>
{% if paid %}
<h2>Before consent</h2><ul>{% for t in d.before %}<li>{{ t }}</li>{% else %}<li>none</li>{% endfor %}</ul>
<h2>After Reject</h2><ul>{% for t in d.after_reject %}<li>{{ t }}</li>{% else %}<li>{{ 'none' if s.reject_tested else 'not tested' }}</li>{% endfor %}</ul>
<h2>After Accept</h2><ul>{% for t in d.after_accept %}<li>{{ t }}</li>{% else %}<li>none</li>{% endfor %}</ul>
<h2>Tracking cookies</h2>{% for ph, cs in d.cookies.items() %}<p><b>{{ ph }}:</b> {{ cs|join(', ') or 'none' }}</p>{% endfor %}
<h2>Cookieless Consent Mode pings</h2>{% for ph, cs in d.pings.items() %}<p><b>{{ ph }}:</b> {{ cs|join(', ') or 'none' }}</p>{% endfor %}
<h2>Fix checklist</h2><ul>
<li>Load every script listed under "Before consent" only after the matching consent category is granted (in Google Tag Manager: consent-aware triggers; in the consent platform: script blocking by category).</li>
<li>If a consent platform is installed, check that its auto-blocking or script categorisation covers tags added directly to the theme.</li>
<li>For Google tags, set consent defaults to "denied" before any tag fires, then update on the visitor's choice.</li>
<li>Re-run this check after each change and after every theme or plugin update.</li></ul>
<h2>Requests</h2><table><tr><th>State</th><th>Tracker</th><th>Request</th></tr>{% for q in d.requests %}<tr><td>{{ q.phase }}</td><td>{{ q.tracker }}</td><td>{{ q.url }}</td></tr>{% endfor %}</table>
<h2>Screenshots</h2>{% for ph, f in d.shots.items() %}{% if f %}<p><b>{{ ph }}</b><br><img src="{{ url_for('shot', jid=jid, name=f) }}" alt="{{ ph }}"></p>{% endif %}{% endfor %}
{% else %}
<div class="card"><h2 style="margin-top:0">Full report</h2>
<p>Which scripts they are, the cookies they set, the requests they send, screenshots of each state and a fix checklist.</p>
<ul class="lock"><li>Tracker name hidden</li><li>Tracker name hidden</li><li>Cookie names hidden</li></ul>
{% if pay %}<p style="margin-top:14px"><a class="btn" href="{{ pay }}">Unlock the full report · {{ price }}</a></p>
<p class="mut">After payment this page shows the full report. Keep the address of this page.</p>
{% else %}<p class="mut" style="margin-top:14px">To get the full report ({{ price }}), write to {{ contact or 'the site owner' }} and include this page's address.</p>{% endif %}</div>
{% endif %}
<p><a href="{{ url_for('home') }}">Check another page</a></p>"""


def render(body_tpl: str, title: str, index: bool = False, **kw) -> str:
    body = render_template_string(body_tpl, price=PRICE_LABEL, contact=CONTACT, **kw)
    return render_template_string(PAGE, body=body, title=title, index=index, contact=CONTACT)


@app.get("/")
def home():
    return render(HOME, "Consent Check: do your trackers wait for consent?", index=True, error=request.args.get("e"))


@app.post("/check")
def check():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()
    now = time.time()
    _hits[ip] = [t for t in _hits.get(ip, []) if now - t < 3600]
    if len(_hits[ip]) >= PER_IP_PER_HOUR:
        return redirect(url_for("home", e="Too many checks from your address this hour. Please try again later."))
    url = public_http_url(request.form.get("url", ""))
    if not url:
        return redirect(url_for("home", e="Please enter a public http(s) address."))
    if jobs_q.qsize() >= MAX_QUEUE:
        return redirect(url_for("home", e="The queue is full right now. Please try again in a few minutes."))
    _hits[ip].append(now)
    start_worker()
    jid = secrets.token_urlsafe(16)
    con = db()
    con.execute("insert into job(id,url,created,status) values(?,?,?,?)", (jid, url, now, "queued"))
    con.commit()
    jobs_q.put(jid)
    return redirect(url_for("result", jid=jid))


@app.get("/status/<jid>")
def status(jid):
    row = db().execute("select status from job where id=?", (jid,)).fetchone()
    return jsonify(status=row[0] if row else "unknown")


@app.get("/r/<jid>")
def result(jid):
    row = db().execute("select url,status,paid,summary,detail from job where id=?", (jid,)).fetchone()
    if not row:
        abort(404)
    url, st, paid, summary, detail = row
    if st in ("queued", "running"):
        return render(WAIT, "Checking…", url=url, jid=jid)
    if st == "failed":
        return render('<h1>The check failed</h1><p class="lead">The page could not be tested. <a href="{{ url_for(\'home\') }}">Try again</a>.</p>', "Check failed")
    s, d = json.loads(summary), json.loads(detail)
    v = s["verdict"]
    cls, label = ("FAIL", "Tracking without consent") if v.startswith("FAIL") else ("PASS", "No tracking before consent") if v == "PASS" else ("INC", "Could not be fully tested")
    pay = f"{PAYMENT_LINK}{'&' if '?' in PAYMENT_LINK else '?'}client_reference_id={jid}" if PAYMENT_LINK else ""
    return render(RESULT, f"Consent check: {urlparse(url).hostname}", s=SimpleNamespace(**s), d=SimpleNamespace(**d), jid=jid, paid=bool(paid), cls=cls, label=label, pay=pay)


@app.get("/shot/<jid>/<name>")
def shot(jid, name):
    row = db().execute("select paid from job where id=?", (jid,)).fetchone()
    if not row or not row[0]:
        abort(404)
    return send_from_directory(SHOTS / jid, name)


@app.post("/stripe/webhook")
def stripe_webhook():
    """Marks a job as paid when Stripe confirms the checkout. The signature is verified before anything is trusted."""
    if not WEBHOOK_SECRET:
        abort(404)
    payload = request.get_data()
    parts = dict(p.split("=", 1) for p in request.headers.get("Stripe-Signature", "").split(",") if "=" in p)
    ts, sig = parts.get("t", ""), parts.get("v1", "")
    expected = hmac.new(WEBHOOK_SECRET.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    if not ts or not hmac.compare_digest(expected, sig) or abs(time.time() - int(ts)) > 300:
        abort(400)
    event = json.loads(payload)
    if event.get("type") == "checkout.session.completed":
        obj = event["data"]["object"]
        jid = obj.get("client_reference_id")
        if jid and obj.get("payment_status") == "paid":
            con = db()
            con.execute("update job set paid=1 where id=?", (jid,))
            con.commit()
    return jsonify(ok=True)


@app.get("/admin/unlock/<jid>")
def admin_unlock(jid):
    if not ADMIN_TOKEN or not hmac.compare_digest(request.args.get("token", ""), ADMIN_TOKEN):
        abort(404)
    con = db()
    con.execute("update job set paid=1 where id=?", (jid,))
    con.commit()
    return redirect(url_for("result", jid=jid))


_worker_lock, _worker_started = threading.Lock(), False


def start_worker() -> None:
    """Starts the single background worker once per process (also when served by gunicorn)."""
    global _worker_started
    with _worker_lock:
        if not _worker_started:
            threading.Thread(target=worker, daemon=True).start()
            _worker_started = True


if __name__ == "__main__":
    start_worker()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5057")), debug=False)
