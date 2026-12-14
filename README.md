# consent-check-app

A small self-serve web service: a visitor enters a page address, a real browser checks whether the site's trackers wait for cookie consent, and the visitor gets a free summary with the option to buy the full report.

It is a complete paid-product loop in one Flask file: input validation, a background job queue, a results page, a Stripe payment, and content that unlocks only after Stripe confirms the payment.

## How it works

1. `POST /check` validates the address and queues a job.
2. A background worker opens the page in Chromium three times (before consent, after Reject, after Accept) using the audit engine in `audit.py`.
3. `GET /r/<job>` shows the free summary: verdict, number of trackers before consent and after Reject, consent platform.
4. The "full report" button leads to a Stripe Payment Link with the job id as `client_reference_id`.
5. Stripe calls `POST /stripe/webhook`. After the signature is verified and the checkout is marked paid, the report unlocks: tracker names, cookies, requests, screenshots of each state and a fix checklist.

## What is handled

- **Server-side request forgery.** Only `http(s)` addresses on ports 80 and 443 whose host resolves to public IP addresses are accepted. Internal addresses, credentials in the URL and other ports are rejected.
- **Webhook authenticity.** The `Stripe-Signature` header is verified with HMAC-SHA256 over `timestamp.payload`, compared in constant time, and timestamps older than five minutes are refused. Nothing in the request body is trusted before that.
- **Paid content.** Screenshots and details are served only for jobs marked paid; an unpaid checkout event does not unlock anything.
- **Abuse limits.** Five checks per IP address per hour and a bounded queue.
- **Payments outside Stripe.** An optional admin token unlocks a report by hand, for a bank transfer or an invoice.

## Run locally

```bash
pip install -r requirements.txt
playwright install chromium
python run_local.py
```

Open http://127.0.0.1:5057. `run_local.py` sets dummy secrets so the webhook and the manual unlock can be tried without a Stripe account.

## Configuration

Environment variables, all optional for a local run. See `.env.example`.

| Variable | Meaning |
|---|---|
| `SECRET_KEY` | Flask secret |
| `PAYMENT_LINK` | Stripe Payment Link URL |
| `STRIPE_WEBHOOK_SECRET` | signing secret of the webhook endpoint; the endpoint answers 404 when it is not set |
| `PRICE_LABEL` | text on the button, default `19 €` |
| `CONTACT_EMAIL` | shown in the footer |
| `ADMIN_TOKEN` | enables `/admin/unlock/<job>?token=...` |
| `AUDIT_PROXY` | optional proxy for the audit browser |

## Tests

```bash
pip install pytest
python -m pytest -q
```

Seventeen tests cover address validation, the webhook (missing, wrong and stale signatures, a body that does not match its signature, paid and unpaid events), access to paid screenshots and the manual unlock. They need no network and no browser.

## Limits

- One worker thread and an in-memory queue: queued jobs are lost on restart. Enough for a small service, not for scale.
- Jobs are stored in SQLite in `data/`.
- The audit observes one page at one moment. It is a technical observation, not legal advice.
