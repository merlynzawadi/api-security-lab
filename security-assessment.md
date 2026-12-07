---
title: "API Security Assessment: Sample Report"
subtitle: "Target: a deliberately vulnerable demo API built by the author"
---

**Prepared by:** Merlyn (GitHub: @merlynzawadi) · **Date:** 17 November 2026 · **Type:** Sample report for portfolio use

> **Read this first.** This is a sample report on a demo application I built myself for this purpose (`api-security-lab`). It is not a client engagement. The flaws were planted deliberately so the report shows my method, the way I write findings, and the way I verify fixes. No third-party systems were tested.

# 1. Executive summary

The demo is a small FastAPI "orders" service with login, orders, profile update, an admin endpoint, and a URL preview feature. I assessed it against the OWASP API Security Top 10 (2023) and found **5 issues: 1 Critical, 3 High and 1 Medium**. Each was reproduced with a short automated exploit, then fixed and retested.

| ID | Finding | OWASP API 2023 | Severity | Status after fix |
|--|--------------------------------------|-----------|--------|-------------|
| F1 | Any user can read other users' orders (BOLA/IDOR) | API1 | High | Fixed, retested |
| F2 | Hardcoded JWT secret allows forged admin tokens; tokens never expire | API2 | Critical | Fixed, retested |
| F3 | No brute-force protection on login | API2 / API4 | Medium | Fixed, retested |
| F4 | Mass assignment lets a user make themselves admin | API3 | High | Fixed, retested |
| F5 | Server-side request forgery in URL preview | API7 | High | Fixed, retested |

**Business impact in plain terms:** an attacker with no account could become an administrator (F2). A normal user could read every customer's orders (F1) or promote themselves to admin (F4). Passwords could be guessed at unlimited speed (F3), and the server could be tricked into reading internal cloud credentials (F5).

**Result of retest:** all 5 exploits succeed against the original version and fail against the fixed version. 4 normal-use tests (login with own-order access, profile rename, admin access, preview of an allowed site) pass on both versions, so the fixes did not break legitimate behaviour.

# 2. Scope and method

- **In scope:** all 5 endpoints of the demo API (`/login`, `/orders/{id}`, `/users/me`, `/admin/users`, `/preview`), run locally.
- **Test accounts:** two normal users (alice, bob) and one admin.
- **Approach:** (1) map endpoints and trust boundaries, (2) test each against the OWASP API Top 10, (3) write a repeatable exploit for each finding, (4) fix, (5) rerun every exploit against the fixed version.
- **Limits:** the SSRF target is simulated in-process with fake data; no real network requests are made. Findings F1 to F5 are by design, so this report demonstrates method rather than discovery.

# 3. Findings

## F1. Broken object level authorization (BOLA / IDOR). High

**Where:** `GET /orders/{id}`

**What:** The endpoint checks that the caller is logged in but never checks that the order belongs to them.

**Reproduce:** log in as alice, then request bob's order.

```
GET /orders/2          Authorization: Bearer <alice's token>
-> 200 {"id":2,"owner_id":3,"item":"Mechanical keyboard","total":120}
```

**Impact:** any authenticated user can read every order by counting IDs.

**Fix:** compare the order's owner to the caller; return the same 404 for "missing" and "not yours" so IDs cannot be enumerated.

```python
if not order or order["owner_id"] != user["id"]:
    raise HTTPException(404, "Not found")
```

**Retest:** `GET /orders/2` as alice returns `404 Not found`.

## F2. Weak JWT handling. Critical

**Where:** token creation and verification

**What:** (a) The signing secret is the hardcoded string `secret`, so anyone can mint valid tokens. (b) Tokens carry no expiry, so a stolen token works forever.

**Reproduce:** with no account at all, sign a token for user 1 (the admin).

```
GET /admin/users       Authorization: Bearer <token signed with "secret", sub=1>
-> 200 [{"id":1,"username":"admin","role":"admin", ...}, ...]

Claims in a legitimately issued token: {'sub': '2'}      <- no "exp"
```

**Impact:** full administrator access without credentials; no way to limit the lifetime of a leaked token.

**Fix:** load the secret from the environment (long random value, rotated outside the codebase), require an `exp` claim, issue 15-minute tokens, and pin the algorithm.

```python
JWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(32)
jwt.decode(token, JWT_SECRET, algorithms=["HS256"], options={"require": ["exp", "sub"]})
```

**Retest:** the forged token returns `401 Invalid token`; issued tokens now contain `iat` and `exp` 900 seconds apart.

## F3. No brute-force protection on login. Medium

**Where:** `POST /login`

**What:** unlimited password attempts with no lockout or delay.

**Reproduce:** try a 21-word list against alice.

```
Status codes over 21 attempts: 401 x20, then 200 on the 21st (password recovered)
```

**Impact:** weak or reused passwords can be guessed at machine speed.

**Fix:** allow 5 failed attempts per username in a 5-minute window, then return `429`, including for the correct password during the lockout.

**Retest:** `401 x5, then 429 for every later attempt`; the password is not recovered.

**Note for production:** a per-username limit can be abused to lock real users out. A production system should also rate-limit per IP and per account with a shared store (for example Redis) and add alerting.

## F4. Mass assignment. High

**Where:** `PATCH /users/me`

**What:** the endpoint copies every field in the request body onto the user record, including `role`.

**Reproduce:**

```
PATCH /users/me  {"role": "admin"}   -> 200 {"id":2,"username":"alice","role":"admin", ...}
GET /admin/users                      -> 200
```

**Impact:** any user can escalate to administrator.

**Fix:** a strict request schema that allows only `display_name` and rejects unknown fields.

```python
class UpdateMe(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(min_length=1, max_length=50)
```

**Retest:** the same request returns `422`, and `GET /admin/users` returns `403`.

## F5. Server-side request forgery (SSRF). High

**Where:** `POST /preview`

**What:** the server fetches any URL a user supplies, including internal addresses.

**Reproduce:** ask the server to fetch the cloud metadata address (simulated with fake data in this lab).

```
POST /preview  {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role"}
-> 200 {"content": "{\"AccessKeyId\": \"AKIA-FAKE-LAB-ONLY\", \"SecretAccessKey\": \"fake-lab-secret\"}"}
```

**Impact:** in a real cloud deployment this can expose instance credentials and internal services.

**Fix:** allow only `https` URLs to hosts on an explicit allowlist.

```python
def is_url_allowed(url):
    p = urlparse(url)
    return p.scheme == "https" and p.hostname in ALLOWED_PREVIEW_HOSTS
```

**Retest:** the metadata URL returns `400 URL not allowed`; an allowed host still works.

**Note for production:** if the feature must fetch arbitrary public sites, an allowlist is not enough. Resolve DNS yourself, block private and link-local ranges after resolution, disable redirects, and run the fetcher in an isolated network segment.

# 4. Verification summary

| Check | Original version | Fixed version |
|--------------------------------------|-------------|-------------|
| F1 BOLA exploit | Works | Blocked |
| F2 forged admin token | Works | Blocked |
| F2 tokens have no expiry | True | False |
| F3 password brute force | Works | Blocked |
| F4 mass assignment | Works | Blocked |
| F5 SSRF | Works | Blocked |
| Normal use (login, own order, rename, admin, allowed preview) | Passes | Passes |

Reproduce with `TARGET=vulnerable pytest exploits -v` and `TARGET=fixed pytest exploits -v`.

# 5. Recommended next steps for a real system

1. Add centralized authorization checks (policy layer or middleware) so ownership checks do not depend on each developer remembering them.
2. Store secrets in a secrets manager and rotate them; add refresh-token rotation with reuse detection.
3. Add structured audit logging and alerts for failed logins, 403/404 spikes, and outbound fetches.
4. Add dependency scanning and the exploit tests above to CI so these flaws cannot return unnoticed.
