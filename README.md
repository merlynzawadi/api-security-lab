# api-security-lab

A small FastAPI service with **five deliberately planted API security flaws**, a **fixed version**, **automated exploit tests**, and a **written assessment report**. I built it to practise and demonstrate how I find, prove, and fix common API vulnerabilities.

> **Safety:** `vulnerable_app` is insecure on purpose. Run it locally only. Do not deploy it. The SSRF target is simulated in-process with fake data; the lab makes no real network requests.

## What's inside

```
vulnerable_app/   FastAPI app with 5 planted flaws
fixed_app/        same app, remediated
exploits/         pytest exploit tests + evidence.py (prints raw request/response evidence)
report/           security-assessment.md / .pdf (findings, reproduction, fixes, retest)
```

## The flaws (OWASP API Security Top 10, 2023)

| ID | Flaw | Endpoint | OWASP |
|----|------|----------|-------|
| F1 | BOLA / IDOR: read other users' orders | `GET /orders/{id}` | API1 |
| F2 | Hardcoded JWT secret, no token expiry | login + auth | API2 |
| F3 | No brute-force protection | `POST /login` | API2 / API4 |
| F4 | Mass assignment (`role` writable) | `PATCH /users/me` | API3 |
| F5 | SSRF in URL preview | `POST /preview` | API7 |

## Run it

```bash
pip install fastapi httpx pytest pyjwt

# Exploits should SUCCEED on the vulnerable app (flaws present)
TARGET=vulnerable pytest exploits -v

# Exploits should be BLOCKED on the fixed app (flaws fixed), and normal use still works
TARGET=fixed pytest exploits -v

# Raw evidence for both versions side by side
python3 exploits/evidence.py

# See every change that fixed the flaws
diff -u vulnerable_app/main.py fixed_app/main.py
```

Each exploit test passes when the attack's result matches what is expected for the chosen target, so a green run on both targets proves "vulnerable before, fixed after". Four extra tests check that legitimate behaviour (login, own orders, profile rename, admin access, preview of an allowed host) still works after the fixes.

## Report

See [`report/security-assessment.md`](report/security-assessment.md) (PDF export alongside it). It covers scope, method, each finding with reproduction steps, impact, fix, and retest, plus notes on what a production fix would additionally need.

## Limitations

- This is a lab, not a client engagement. The flaws are planted, so the report demonstrates method rather than original discovery.
- Rate limiting is in-memory and per-username; production needs per-IP limits and a shared store.
- The SSRF fix is an allowlist; arbitrary-URL features need DNS resolution checks, redirect control, and network isolation.
