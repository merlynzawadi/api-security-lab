"""INTENTIONALLY VULNERABLE demo API.

Built for security-assessment practice and portfolio demonstration.
Run locally only. Never deploy this. No real network calls are made:
the SSRF target is simulated in-process with fake data.

Planted flaws (OWASP API Security Top 10, 2023):
  F1  BOLA / IDOR            GET /orders/{id}        (API1)
  F2  Weak JWT handling      hardcoded secret, no expiry   (API2)
  F3  No brute-force limits  POST /login             (API2 / API4)
  F4  Mass assignment        PATCH /users/me         (API3)
  F5  SSRF                   POST /preview           (API7)
"""
import hashlib
import hmac
import os

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException

# F2: hardcoded, guessable signing secret
JWT_SECRET = "secret"

# Simulated internal-only resources an SSRF could reach (fake data, lab only)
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


def create_app() -> FastAPI:
    app = FastAPI(title="Vulnerable Orders API (lab)")

    users: dict[int, dict] = {}
    orders: dict[int, dict] = {}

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

    # Seed data
    add_user("admin", "Adm1n-Secret-Lab!", role="admin")
    alice = add_user("alice", "alice-pass-1")
    bob = add_user("bob", "bob-pass-2")
    orders[1] = {"id": 1, "owner_id": alice["id"], "item": "Laptop stand", "total": 45}
    orders[2] = {"id": 2, "owner_id": bob["id"], "item": "Mechanical keyboard", "total": 120}

    def find_user(username: str) -> dict | None:
        return next((u for u in users.values() if u["username"] == username), None)

    def current_user(authorization: str = Header(default="")) -> dict:
        if not authorization.startswith("Bearer "):
            raise HTTPException(401, "Missing token")
        token = authorization.removeprefix("Bearer ")
        try:
            # F2: no expiry required
            claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        except jwt.PyJWTError:
            raise HTTPException(401, "Invalid token")
        user = users.get(int(claims.get("sub", 0)))
        if not user:
            raise HTTPException(401, "Unknown user")
        return user

    @app.post("/login")
    def login(body: dict):
        # F3: no rate limiting, no lockout
        user = find_user(body.get("username", ""))
        if not user or not verify_password(body.get("password", ""), user["password"]):
            raise HTTPException(401, "Invalid credentials")
        # F2: token never expires
        token = jwt.encode({"sub": str(user["id"])}, JWT_SECRET, algorithm="HS256")
        return {"access_token": token}

    @app.get("/orders/{order_id}")
    def get_order(order_id: int, user: dict = Depends(current_user)):
        order = orders.get(order_id)
        if not order:
            raise HTTPException(404, "Not found")
        # F1: no check that the order belongs to the caller
        return order

    @app.patch("/users/me")
    def update_me(body: dict, user: dict = Depends(current_user)):
        # F4: every submitted field is written, including "role"
        user.update(body)
        return {k: v for k, v in user.items() if k != "password"}

    @app.get("/admin/users")
    def admin_users(user: dict = Depends(current_user)):
        if user["role"] != "admin":
            raise HTTPException(403, "Admins only")
        return [{k: v for k, v in u.items() if k != "password"} for u in users.values()]

    @app.post("/preview")
    def preview(body: dict, user: dict = Depends(current_user)):
        # F5: server fetches any URL the caller supplies
        return {"content": fetch_url(body.get("url", ""))}

    return app
