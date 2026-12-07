"""Smoke tests for the login app. Run with: python test_app.py"""

import os
import tempfile
from pathlib import Path
from urllib.parse import urlparse

# Point the app at a throwaway database *before* importing it.
TEST_DB = Path(tempfile.mkdtemp()) / "test.db"
os.environ["DATABASE_PATH"] = str(TEST_DB)
os.environ["SHOW_DEV_RESET_LINK"] = "1"
os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"

import app as app_module  # noqa: E402


def fresh_client():
    # Start each test run from a clean database.
    if TEST_DB.exists():
        TEST_DB.unlink()
    app_module.init_db()
    app_module.LOGIN_ATTEMPTS.clear()
    application = app_module.app
    application.config.update(TESTING=True)
    return application.test_client()


def csrf(client):
    with client.session_transaction() as sess:
        return sess.get("csrf_token", "")


def post(client, path, payload):
    return client.post(path, json=payload, headers={"X-CSRF-Token": csrf(client)})


def main():
    client = fresh_client()

    # Pages render
    home = client.get("/")
    assert home.status_code == 200, home.status_code
    assert b"Sign in" in home.data
    assert b'name="csrf-token"' in home.data

    # CSRF is enforced
    bad = client.post("/api/register", json={"username": "x", "email": "x@y.z", "password": "Aa123456"})
    assert bad.status_code == 403, bad.status_code

    # Registration validation
    weak = post(client, "/api/register", {"username": "demo", "email": "demo@example.com", "password": "short"})
    assert weak.status_code == 400, weak.status_code

    bad_email = post(client, "/api/register", {"username": "demo", "email": "nope", "password": "Demo@123"})
    assert bad_email.status_code == 400, bad_email.status_code

    ok = post(client, "/api/register", {"username": "demo", "email": "demo@example.com", "password": "Demo@123"})
    assert ok.status_code == 200, (ok.status_code, ok.get_json())

    dup = post(client, "/api/register", {"username": "demo", "email": "other@example.com", "password": "Demo@123"})
    assert dup.status_code == 409, dup.status_code

    # Protected page redirects anonymous users
    anon = client.get("/dashboard")
    assert anon.status_code == 302 and "/dashboard" not in anon.headers["Location"]

    # Wrong password
    wrong = post(client, "/api/login", {"username": "demo", "password": "WrongPass1"})
    assert wrong.status_code == 401, wrong.status_code

    # Login by username
    login = post(client, "/api/login", {"username": "demo", "password": "Demo@123", "remember": True, "save_username": True})
    assert login.status_code == 200, (login.status_code, login.get_json())
    assert login.get_json()["redirect"] == "/dashboard"

    dash = client.get("/dashboard")
    assert dash.status_code == 200, dash.status_code
    assert b"Welcome back, demo" in dash.data

    me = client.get("/api/me")
    assert me.get_json() == {"ok": True, "username": "demo"}

    # Logout
    out = post(client, "/api/logout", {})
    assert out.status_code == 200, out.status_code
    assert client.get("/dashboard").status_code == 302

    # Login by email
    login2 = post(client, "/api/login", {"username": "demo@example.com", "password": "Demo@123"})
    assert login2.status_code == 200, login2.status_code
    assert post(client, "/api/logout", {}).status_code == 200
    client.get("/")  # logout clears the session, so fetch a fresh CSRF token

    # Forgot password returns a dev link and a generic response for unknown emails
    unknown = post(client, "/api/forgot-password", {"email": "missing@example.com"})
    assert unknown.status_code == 200 and "dev_reset_link" not in unknown.get_json()

    forgot = post(client, "/api/forgot-password", {"email": "demo@example.com"})
    forgot_json = forgot.get_json()
    assert forgot.status_code == 200 and forgot_json.get("dev_reset_link"), forgot_json

    token = urlparse(forgot_json["dev_reset_link"]).path.rsplit("/", 1)[-1]
    page = client.get(f"/reset-password/{token}")
    assert page.status_code == 200 and b"Choose a new password" in page.data

    reset = post(client, "/api/reset-password", {"token": token, "password": "NewDemo@456"})
    assert reset.status_code == 200, (reset.status_code, reset.get_json())

    # Token is single-use
    reuse = post(client, "/api/reset-password", {"token": token, "password": "Another@789"})
    assert reuse.status_code == 400, reuse.status_code

    # Old password no longer works, new one does
    old = post(client, "/api/login", {"username": "demo", "password": "Demo@123"})
    assert old.status_code == 401, old.status_code
    new = post(client, "/api/login", {"username": "demo", "password": "NewDemo@456"})
    assert new.status_code == 200, new.status_code

    # Login throttling: 5 failed attempts lock the identifier
    assert post(client, "/api/register", {"username": "throttle", "email": "throttle@example.com", "password": "Throttle@1"}).status_code == 200
    for _ in range(5):
        assert post(client, "/api/login", {"username": "throttle", "password": "nope"}).status_code == 401
    locked = post(client, "/api/login", {"username": "throttle", "password": "nope"})
    assert locked.status_code == 429, locked.status_code
    assert "retry_after" in locked.get_json()

    print("All smoke tests passed.")


if __name__ == "__main__":
    main()