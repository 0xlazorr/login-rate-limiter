"""Tests for Login Rate Limiter."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import create_app, ph
from attack import run_brute_force
from limiter import MemoryLimiter, RedisLimiter, SharedAtomicStore


def test_exponential_backoff_cap_and_ipv6_64_grouping():
    lim = MemoryLimiter(account_threshold=3, ip_threshold=4, base_delay=2.0, max_delay=10.0)
    t = 1000.0
    assert lim.record_failure("alice", "1.2.3.4", now=t) == 0
    assert lim.record_failure("alice", "1.2.3.4", now=t + 1) == 0
    assert lim.record_failure("alice", "1.2.3.4", now=t + 2) == 2
    assert lim.record_failure("alice", "1.2.3.4", now=t + 5) == 4
    assert lim.record_failure("alice", "1.2.3.4", now=t + 10) == 8
    assert lim.record_failure("alice", "1.2.3.4", now=t + 20) == 10

    # Rotating hosts inside the same IPv6 /64 against different accounts triggers per-IP limit
    for idx in range(3):
        assert lim.record_failure(f"user{idx}", f"2001:db8:abcd:1234::{idx + 1}", now=t) == 0
    assert lim.record_failure("user99", "2001:db8:abcd:1234::ffff", now=t + 1) == 2


def test_multi_worker_shared_redis_limiter_and_untrusted_xff(tmp_path: Path):
    shared = SharedAtomicStore(tmp_path / "redis_shared.db")
    worker1_lim = RedisLimiter(shared, account_threshold=2, base_delay=10.0)
    worker2_lim = RedisLimiter(shared, account_threshold=2, base_delay=10.0)

    app1 = create_app(users={"alice": ph.hash("goodpw")}, limiter=worker1_lim)
    app2 = create_app(users={"alice": ph.hash("goodpw")}, limiter=worker2_lim)
    c1 = app1.test_client()
    c2 = app2.test_client()

    # Failure 1 on Worker 1, Failure 2 on Worker 2 -> Attempt 3 on Worker 1 is blocked (429)!
    r_unknown = c1.post("/login", json={"username": "no_such_user", "password": "bad"})
    r_known = c1.post("/login", json={"username": "alice", "password": "bad"})
    assert r_unknown.get_json() == r_known.get_json()  # Equalized error messages

    assert c2.post(
        "/login",
        json={"username": "alice", "password": "bad"},
        headers={"X-Forwarded-For": "8.8.8.8"},  # Forged XFF ignored when proxy untrusted
    ).status_code == 401

    r3 = c1.post("/login", json={"username": "alice", "password": "goodpw"})
    assert r3.status_code == 429
    assert int(r3.headers["Retry-After"]) >= 1


def test_1000_guess_attack_only_evaluates_first_threshold():
    lim = MemoryLimiter(account_threshold=5, base_delay=30.0)
    app = create_app(users={"alice": ph.hash("correct")}, limiter=lim)
    stats = run_brute_force(app.test_client(), "alice", attempts=1000)
    assert stats["evaluated"] == 5
    assert stats["delayed"] == 995
