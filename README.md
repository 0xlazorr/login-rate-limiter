# login-rate-limiter

Argon2id login service with IPv6 /64 sliding-window backoff and atomic shared counters.

## Architecture

Enforces per-account and per-IP (/32 IPv4, /64 IPv6) exponential Retry-After delays without hard lockouts, equalizes unknown-user timing via dummy Argon2id verification, gates X-Forwarded-For on trusted proxies, and supports multi-worker atomic counter storage.

## Usage & Verification

```bash
pytest -q tests/test_limiter.py
```
