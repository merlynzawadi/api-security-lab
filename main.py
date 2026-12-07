"""Remediated version of the lab API.

Same endpoints and behaviour as vulnerable_app, with each planted flaw fixed.
Run `diff -u vulnerable_app/main.py fixed_app/main.py` to see every change.

  F1  BOLA / IDOR        -> ownership check, 404 for other users' orders
  F2  Weak JWT handling  -> secret from environment (random fallback), 15-minute expiry required
  F3  No brute-force     -> 5 failed logins per username per 5 minutes, then HTTP 429
  F4  Mass assignment    -> strict schema; only display_name is writable
  F5  SSRF               -> https only, host allowlist, no IP literals
"""
import hashlib
import hmac
import os
import secrets
import time
from urllib.parse import urlparse

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

# F2: secret comes from the environment; a random one is generated if unset
JWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(32)
TOKEN_TTL_SECONDS = 15 * 60

# F3: lockout policy
MAX_FAILED_LOGINS = 5
LOCKOUT_WINDOW_SECONDS = 5 * 60

# F5: only these hosts may be previewed
ALLOWED_PREVIEW_HOSTS = {"example.com", "www.example.com"}

INTERNAL_RESOURCES = {
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role":
        '{"AccessKeyId": "AKIA-FAKE-LAB-ONLY", "SecretAccessKey": "fake-lab-secret"}',
    "http://localhost:8000/internal/admin": "internal admin panel (fake)",
}


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$")
    candidate = hash_password(password, bytes.fromhex(salt_hex)).split("$")[1]
    return hmac.compare_digest(candidate, digest_hex)


def fetch_url(url: str) -> str:
    """Simulated HTTP fetch. Returns fake internal data for internal URLs."""
    return INTERNAL_RESOURCES.get(url, f"<html>preview of {url}</html>")


def is_url_allowed(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme == "https" and parsed.hostname in ALLOWED_PREVIEW_HOSTS


class UpdateMe(BaseModel):
    # F4: unknown fields (role, id, ...) are rejected with HTTP 422
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(min_length=1, max_length=50)


def create_app() -> FastAPI:
    app = FastAPI(title="Fixed Orders API (lab)")

    users: dict[int, dict] = {}
    orders: dict[int, dict] = {}
    failed_logins: dict[str, list[float]] = {}

    def add_user(username: str, password: str, role: str = "user") -> dict:
        uid = len(users) + 1
        users[uid] = {
            "id": uid,
            "username": username,
            "password": hash_password(password),
            "role": role,
            "display_name": username,
        }
        return users[uid]

    # Seed data (identical to the vulnerable app)
    add_user("admin", "Adm1n-Secret-Lab!", role="admin")
    alice = add_user("alice", "alice-pass-1")
    bob = add_user("bob", "bob-pass-2")
    orders[1] = {"id": 1, "owner_id": alice["id"], "item": "Laptop stand", "total": 45}
    orders[2] = {"id": 2, "owner_id": bob["id"], "item": "Mechanical keyboard", "total": 120}

    def find_user(username: str) -> dict | None:
        return next((u for u in users.values() if u["username"] == username), None)

    def recent_failures(username: str) -> list[float]:
        cutoff = time.time() - LOCKOUT_WINDOW_SECONDS
        failed_logins[username] = [t for t in failed_logins.get(username, []) if t > cutoff]
        return failed_logins[username]

    def current_user(authorization: str = Header(default="")) -> dict:
        if not authorization.startswith("Bearer "):
            raise HTTPException(401, "Missing token")
        token = authorization.removeprefix("Bearer ")
        try:
            # F2: algorithm pinned, expiry required
            claims = jwt.decode(
                token, JWT_SECRET, algorithms=["HS256"], options={"require": ["exp", "sub"]}
            )
        except jwt.PyJWTError:
            raise HTTPException(401, "Invalid token")
        user = users.get(int(claims["sub"]))
        if not user:
            raise HTTPException(401, "Unknown user")
        return user

    @app.post("/login")
    def login(body: dict):
        username = body.get("username", "")
        # F3: refuse once the failure budget is spent, even for the right password
        if len(recent_failures(username)) >= MAX_FAILED_LOGINS:
            raise HTTPException(429, "Too many failed attempts. Try again later.")
        user = find_user(username)
        if not user or not verify_password(body.get("password", ""), user["password"]):
            failed_logins.setdefault(username, []).append(time.time())
            raise HTTPException(401, "Invalid credentials")
        failed_logins.pop(username, None)
        now = int(time.time())
        token = jwt.encode(
            {"sub": str(user["id"]), "iat": now, "exp": now + TOKEN_TTL_SECONDS},
            JWT_SECRET,
            algorithm="HS256",
        )
        return {"access_token": token}

    @app.get("/orders/{order_id}")
    def get_order(order_id: int, user: dict = Depends(current_user)):
        order = orders.get(order_id)
        # F1: same 404 whether the order is missing or belongs to someone else
        if not order or order["owner_id"] != user["id"]:
            raise HTTPException(404, "Not found")
        return order

    @app.patch("/users/me")
    def update_me(body: UpdateMe, user: dict = Depends(current_user)):
        user["display_name"] = body.display_name
        return {k: v for k, v in user.items() if k != "password"}

    @app.get("/admin/users")
    def admin_users(user: dict = Depends(current_user)):
        if user["role"] != "admin":
            raise HTTPException(403, "Admins only")
        return [{k: v for k, v in u.items() if k != "password"} for u in users.values()]

    @app.post("/preview")
    def preview(body: dict, user: dict = Depends(current_user)):
        url = body.get("url", "")
        # F5: allowlist check before any fetch
        if not is_url_allowed(url):
            raise HTTPException(400, "URL not allowed")
        return {"content": fetch_url(url)}

    return app
