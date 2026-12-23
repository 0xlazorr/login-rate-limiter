"""Flask login app with Argon2id hashes, timing equalization, trusted proxy handling, and rate limiting."""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask import Flask, jsonify, request

from limiter import MemoryLimiter, RateLimiter

ph = PasswordHasher(time_cost=2, memory_cost=16384, parallelism=1)
DUMMY_HASH = ph.hash("dummy-password-for-timing-equalization")
UNIFORM_ERROR = {"error": "Invalid credentials or too many attempts"}


def create_app(
    users: dict[str, str] | None = None,
    limiter: RateLimiter | None = None,
    trusted_proxies: set[str] | None = None,
) -> Flask:
    app = Flask(__name__)
    user_db = users if users is not None else {"alice": ph.hash("secret123")}
    lim = limiter or MemoryLimiter()
    proxies = trusted_proxies or set()

    def _client_ip() -> str:
        peer = request.remote_addr or "127.0.0.1"
        if peer in proxies:
            xff = request.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[0].strip()
        return peer

    @app.post("/login")
    def login():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        ip = _client_ip()

        retry = lim.check(username, ip)
        if retry > 0:
            resp = jsonify(UNIFORM_ERROR)
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry)
            return resp

        stored_hash = user_db.get(username)
        target_hash = stored_hash if stored_hash is not None else DUMMY_HASH
        try:
            matched = ph.verify(target_hash, password)
            valid = matched and (stored_hash is not None)
        except VerifyMismatchError:
            valid = False

        if valid:
            lim.reset(username)
            return jsonify({"status": "ok"}), 200

        lim.record_failure(username, ip)
        return jsonify(UNIFORM_ERROR), 401

    return app
