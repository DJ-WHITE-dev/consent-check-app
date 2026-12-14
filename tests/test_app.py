"""Tests for the parts that must not fail: input validation, payment webhook, access to paid content.
No network and no browser: DNS is stubbed and no audit job is started."""
import hashlib
import hmac
import json
import os
import pathlib
import sys
import time

import pytest

SECRET = "whsec_unit_test_value"
os.environ["STRIPE_WEBHOOK_SECRET"] = SECRET
os.environ["ADMIN_TOKEN"] = "unit-test-admin-token"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import app as appmod  # noqa: E402


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(appmod, "DB", tmp_path / "jobs.sqlite")
    monkeypatch.setattr(appmod, "SHOTS", tmp_path / "shots")
    return appmod.app.test_client()


def add_job(jid="job1", paid=0):
    con = appmod.db()
    con.execute("insert into job(id,url,created,status,paid,summary,detail) values(?,?,?,?,?,?,?)",
                (jid, "https://example.com/", time.time(), "done", paid, "{}", "{}"))
    con.commit()


def is_paid(jid="job1"):
    return appmod.db().execute("select paid from job where id=?", (jid,)).fetchone()[0]


def signed(payload: bytes, ts: int | None = None, secret: str = SECRET) -> dict:
    ts = int(time.time()) if ts is None else ts
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return {"Stripe-Signature": f"t={ts},v1={sig}"}


def event(jid="job1", status="paid") -> bytes:
    return json.dumps({"type": "checkout.session.completed",
                       "data": {"object": {"client_reference_id": jid, "payment_status": status}}}).encode()


def fake_dns(mapping):
    def getaddrinfo(host, *a, **kw):
        if host not in mapping:
            raise OSError("unknown host")
        return [(2, 1, 6, "", (mapping[host], 0))]
    return getaddrinfo


def test_public_url_is_accepted_and_normalised(monkeypatch):
    monkeypatch.setattr(appmod.socket, "getaddrinfo", fake_dns({"shop.example": "93.184.216.34"}))
    assert appmod.public_http_url("shop.example") == "https://shop.example/"
    assert appmod.public_http_url("http://shop.example/page") == "http://shop.example/page"


@pytest.mark.parametrize("raw", [
    "", "ftp://shop.example/", "https://user@shop.example/", "https://shop.example:8443/",
    "http://internal.example/", "http://loopback.example/", "http://metadata.example/", "http://nowhere.example/",
])
def test_internal_and_odd_urls_are_rejected(monkeypatch, raw):
    monkeypatch.setattr(appmod.socket, "getaddrinfo", fake_dns({
        "shop.example": "93.184.216.34", "internal.example": "10.0.0.5",
        "loopback.example": "127.0.0.1", "metadata.example": "169.254.169.254"}))
    assert appmod.public_http_url(raw) is None


def test_webhook_without_or_with_wrong_signature_is_rejected(client):
    add_job()
    body = event()
    assert client.post("/stripe/webhook", data=body).status_code == 400
    assert client.post("/stripe/webhook", data=body, headers=signed(body, secret="whsec_other")).status_code == 400
    assert is_paid() == 0


def test_webhook_with_old_timestamp_is_rejected(client):
    add_job()
    body = event()
    assert client.post("/stripe/webhook", data=body, headers=signed(body, ts=int(time.time()) - 3600)).status_code == 400
    assert is_paid() == 0


def test_signature_does_not_cover_a_changed_body(client):
    add_job()
    headers = signed(event(jid="someone-else"))
    assert client.post("/stripe/webhook", data=event(), headers=headers).status_code == 400
    assert is_paid() == 0


def test_valid_paid_event_unlocks_the_report(client):
    add_job()
    body = event()
    assert client.post("/stripe/webhook", data=body, headers=signed(body)).status_code == 200
    assert is_paid() == 1


def test_unpaid_checkout_does_not_unlock(client):
    add_job()
    body = event(status="unpaid")
    assert client.post("/stripe/webhook", data=body, headers=signed(body)).status_code == 200
    assert is_paid() == 0


def test_screenshots_are_served_only_after_payment(client, tmp_path):
    add_job()
    (tmp_path / "shots" / "job1").mkdir(parents=True)
    (tmp_path / "shots" / "job1" / "baseline.png").write_bytes(b"png")
    assert client.get("/shot/job1/baseline.png").status_code == 404
    body = event()
    client.post("/stripe/webhook", data=body, headers=signed(body))
    assert client.get("/shot/job1/baseline.png").status_code == 200


def test_manual_unlock_needs_the_admin_token(client):
    add_job()
    assert client.get("/admin/unlock/job1?token=wrong").status_code == 404
    assert is_paid() == 0
    assert client.get("/admin/unlock/job1?token=unit-test-admin-token").status_code == 302
    assert is_paid() == 1


def test_unknown_report_is_404(client):
    assert client.get("/r/does-not-exist").status_code == 404
