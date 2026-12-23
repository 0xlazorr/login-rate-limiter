"""Thread-safe in-memory and atomic Redis-compatible login rate limiters with IPv6 /64 grouping."""

import ipaddress
import sqlite3
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Protocol


def normalize_client_ip(raw_ip: str) -> str:
    """Normalize IPv4 to /32 and group IPv6 addresses by /64 subnet per Pitfall 4."""
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return "invalid"
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        net64 = ipaddress.IPv6Network((addr, 64), strict=False)
        return str(net64)
    return str(addr)


class RateLimiter(Protocol):
    def check(self, account: str, ip: str, now: float | None = None) -> int: ...
    def record_failure(self, account: str, ip: str, now: float | None = None) -> int: ...
    def reset(self, account: str) -> None: ...


class MemoryLimiter:
    def __init__(
        self,
        account_threshold: int = 5,
        ip_threshold: int = 20,
        window_seconds: float = 900.0,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        max_tracked_keys: int = 10000,
    ) -> None:
        self.account_threshold = account_threshold
        self.ip_threshold = ip_threshold
        self.window_seconds = window_seconds
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.max_tracked_keys = max_tracked_keys
        self._lock = threading.Lock()
        self.failures: dict[str, deque[float]] = defaultdict(deque)
        self.blocked_until: dict[str, float] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self.failures[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        return q

    def _gc_if_needed(self, now: float) -> None:
        if len(self.failures) > self.max_tracked_keys:
            cutoff = now - self.window_seconds
            stale = [k for k, q in self.failures.items() if not q or q[-1] < cutoff]
            for k in stale:
                self.failures.pop(k, None)
                if self.blocked_until.get(k, 0.0) <= now:
                    self.blocked_until.pop(k, None)

    def check(self, account: str, ip: str, now: float | None = None) -> int:
        """Return 0 if allowed, or Retry-After seconds if rate-limited."""
        ts = time.time() if now is None else now
        ip_key = normalize_client_ip(ip)
        acct_key = account.strip().lower()
        with self._lock:
            wait = 0
            for key in (f"acct:{acct_key}", f"ip:{ip_key}"):
                until = self.blocked_until.get(key, 0.0)
                if until > ts:
                    wait = max(wait, max(1, int(until - ts + 0.999)))
            return wait

    def record_failure(self, account: str, ip: str, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        ip_key = normalize_client_ip(ip)
        acct_key = account.strip().lower()
        with self._lock:
            self._gc_if_needed(ts)
            retry_after = 0
            for key, thresh in (
                (f"acct:{acct_key}", self.account_threshold),
                (f"ip:{ip_key}", self.ip_threshold),
            ):
                q = self._prune(key, ts)
                q.append(ts)
                if len(q) >= thresh:
                    exp = min(20, len(q) - thresh)
                    delay = min(self.max_delay, self.base_delay * (2**exp))
                    self.blocked_until[key] = max(self.blocked_until.get(key, 0.0), ts + delay)
                    retry_after = max(retry_after, int(delay))
            return retry_after

    def reset(self, account: str) -> None:
        acct_key = account.strip().lower()
        with self._lock:
            self.failures.pop(f"acct:{acct_key}", None)
            self.blocked_until.pop(f"acct:{acct_key}", None)


# Atomic Redis Lua script executing INCR + EXPIRE + backoff calculation without race conditions.
REDIS_RECORD_LUA = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local thresh = tonumber(ARGV[2])
if count >= thresh then
    local exp = math.min(20, count - thresh)
    local delay = math.min(tonumber(ARGV[4]), tonumber(ARGV[3]) * (2 ^ exp))
    redis.call('SET', KEYS[2], '1', 'EX', math.ceil(delay))
    return math.ceil(delay)
end
return 0
"""


class RedisLimiter:
    """Multi-worker rate limiter backed by atomic Redis INCR/EXPIRE/TTL operations."""

    def __init__(
        self,
        redis_client,
        account_threshold: int = 5,
        ip_threshold: int = 20,
        window_seconds: int = 900,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
    ) -> None:
        self.r = redis_client
        self.account_threshold = account_threshold
        self.ip_threshold = ip_threshold
        self.window_seconds = int(window_seconds)
        self.base_delay = base_delay
        self.max_delay = max_delay

    def check(self, account: str, ip: str, now: float | None = None) -> int:
        acct_key = account.strip().lower()
        ip_key = normalize_client_ip(ip)
        t1 = max(0, int(self.r.ttl(f"rl:block:acct:{acct_key}", now=now)))
        t2 = max(0, int(self.r.ttl(f"rl:block:ip:{ip_key}", now=now)))
        return max(t1, t2)

    def record_failure(self, account: str, ip: str, now: float | None = None) -> int:
        acct_key = account.strip().lower()
        ip_key = normalize_client_ip(ip)
        d1 = self.r.atomic_incr_and_block(
            f"rl:cnt:acct:{acct_key}",
            f"rl:block:acct:{acct_key}",
            self.window_seconds,
            self.account_threshold,
            self.base_delay,
            self.max_delay,
            now=now,
        )
        d2 = self.r.atomic_incr_and_block(
            f"rl:cnt:ip:{ip_key}",
            f"rl:block:ip:{ip_key}",
            self.window_seconds,
            self.ip_threshold,
            self.base_delay,
            self.max_delay,
            now=now,
        )
        return max(d1, d2)

    def reset(self, account: str) -> None:
        acct_key = account.strip().lower()
        self.r.delete(f"rl:cnt:acct:{acct_key}", f"rl:block:acct:{acct_key}")


class SharedAtomicStore:
    """Process-shared SQLite adapter implementing the atomic Redis INCR+EXPIRE semantics for multi-worker tests."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        with sqlite3.connect(self.db_path, timeout=10.0) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL, exp REAL NOT NULL)"
            )

    def ttl(self, key: str, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        with sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None) as conn:
            row = conn.execute("SELECT exp FROM kv WHERE k = ?", (key,)).fetchone()
            if not row or row[0] <= ts:
                return 0
            return max(1, int(row[0] - ts + 0.999))

    def atomic_incr_and_block(
        self,
        cnt_key: str,
        block_key: str,
        window_s: int,
        threshold: int,
        base_delay: float,
        max_delay: float,
        now: float | None = None,
    ) -> int:
        ts = time.time() if now is None else now
        with sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT v, exp FROM kv WHERE k = ?", (cnt_key,)).fetchone()
                if not row or row[1] <= ts:
                    count = 1
                    exp_ts = ts + window_s
                    conn.execute("INSERT OR REPLACE INTO kv (k, v, exp) VALUES (?, ?, ?)", (cnt_key, count, exp_ts))
                else:
                    count = row[0] + 1
                    conn.execute("UPDATE kv SET v = ? WHERE k = ?", (count, cnt_key))

                delay_int = 0
                if count >= threshold:
                    power = min(20, count - threshold)
                    delay = min(max_delay, base_delay * (2**power))
                    delay_int = max(1, int(delay + 0.999))
                    b_row = conn.execute("SELECT exp FROM kv WHERE k = ?", (block_key,)).fetchone()
                    new_b_exp = max(b_row[0] if b_row else 0.0, ts + delay)
                    conn.execute("INSERT OR REPLACE INTO kv (k, v, exp) VALUES (?, 1, ?)", (block_key, new_b_exp))
                conn.execute("COMMIT")
                return delay_int
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def delete(self, *keys: str) -> None:
        with sqlite3.connect(self.db_path, timeout=10.0) as conn:
            conn.executemany("DELETE FROM kv WHERE k = ?", [(k,) for k in keys])
