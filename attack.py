"""Brute-force simulation script against the protected login endpoint."""

from flask.testing import FlaskClient


def run_brute_force(client: FlaskClient, username: str, attempts: int = 1000) -> dict[str, int]:
    evaluated = 0
    delayed = 0
    for i in range(attempts):
        resp = client.post("/login", json={"username": username, "password": f"guess_{i}"})
        if resp.status_code == 401:
            evaluated += 1
        elif resp.status_code == 429:
            delayed += 1
    return {"evaluated": evaluated, "delayed": delayed}
