import hashlib
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from dotenv import load_dotenv
from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "app.db")))
S
app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-change-this-secret-key")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)

ph = PasswordHasher()

# Simple in-memory login throttle (good for demo/project; use Redis in production).
LOGIN_ATTEMPTS = {}
MAX_ATTEMPTS = 5
WINDOW_SECONDS = 10 * 60
LOCK_SECONDS = 10 * 60


def now_utc():
    return datetime.now(timezone.utc)


def utc_iso(dt=None):
    return (dt or now_utc()).isoformat()


def parse_iso(value):
    return datetime.fromisoformat(value)


def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """
    )
    db.commit()
    db.close()


# Create tables on import so `python app.py` and `flask run` both work.
init_db()


def find_user(identifier):
    ident = (identifier or "").strip().lower()
    db = get_db()
    return db.execute(
        "SELECT * FROM users WHERE lower(username) = ? OR lower(email) = ?",
        (ident, ident),
    ).fetchone()


def find_user_by_email(email):
    email = (email or "").strip().lower()
    db = get_db()
    return db.execute("SELECT * FROM users WHERE lower(email) = ?", (email,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Authentication required."}), 401
            return redirect(url_for("home"))
        return view(*args, **kwargs)

    return wrapped


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def require_csrf():
    sent = request.headers.get("X-CSRF-Token", "")
    return sent and session.get("csrf_token") and secrets.compare_digest(sent, session["csrf_token"])


@app.before_request
def ensure_csrf():
    # Ensure a CSRF token exists for pages that render forms.
    if request.method == "GET":
        csrf_token()


def client_key(identifier=""):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    ident = (identifier or "").strip().lower()
    return f"{ip}:{ident}"


def throttle_status(identifier=""):
    key = client_key(identifier)
    record = LOGIN_ATTEMPTS.get(key)
    if not record:
        return {"locked": False, "retry_after": 0}
    now = now_utc().timestamp()
    if record.get("locked_until", 0) > now:
        return {"locked": True, "retry_after": int(record["locked_until"] - now) + 1}
    # expire old window
    if now - record.get("first", now) > WINDOW_SECONDS:
        LOGIN_ATTEMPTS.pop(key, None)
    return {"locked": False, "retry_after": 0}


def record_failure(identifier=""):
    key = client_key(identifier)
    now = now_utc().timestamp()
    record = LOGIN_ATTEMPTS.get(key)
    if not record or now - record.get("first", now) > WINDOW_SECONDS:
        record = {"count": 0, "first": now, "locked_until": 0}
    record["count"] += 1
    if record["count"] >= MAX_ATTEMPTS:
        record["locked_until"] = now + LOCK_SECONDS
    LOGIN_ATTEMPTS[key] = record
    return record


def clear_failures(identifier=""):
    LOGIN_ATTEMPTS.pop(client_key(identifier), None)


def password_strength_error(password):
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if not any(c.islower() for c in password):
        return "Password must include a lowercase letter."
    if not any(c.isupper() for c in password):
        return "Password must include an uppercase letter."
    if not any(c.isdigit() for c in password):
        return "Password must include a number."
    return None


def valid_username(username):
    if len(username) < 3 or len(username) > 30:
        return False
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    return all(c in allowed for c in username)


def valid_email(email):
    return "@" in email and "." in email.rsplit("@", 1)[-1] and len(email) <= 254


@app.get("/")
def home():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    saved_username = request.cookies.get("saved_username", "")
    return render_template("index.html", csrf_token=csrf_token(), saved_username=saved_username)


@app.get("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = db.execute("SELECT username, email, created_at FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if not user:
        session.clear()
        return redirect(url_for("home"))
    return render_template("dashboard.html", user=user, csrf_token=csrf_token())


@app.get("/reset-password/<token>")
def reset_password_page(token):
    return render_template("reset_password.html", csrf_token=csrf_token(), token=token)


@app.post("/api/register")
def register():
    if not require_csrf():
        return jsonify({"ok": False, "error": "Invalid session. Refresh and try again."}), 403

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not valid_username(username):
        return jsonify({"ok": False, "error": "Username must be 3-30 chars and use letters, numbers, . _ -"}), 400
    if not valid_email(email):
        return jsonify({"ok": False, "error": "Please enter a valid email address."}), 400
    pw_error = password_strength_error(password)
    if pw_error:
        return jsonify({"ok": False, "error": pw_error}), 400

    db = get_db()
    existing = db.execute(
        "SELECT id FROM users WHERE lower(username) = ? OR lower(email) = ?",
        (username.lower(), email),
    ).fetchone()
    if existing:
        return jsonify({"ok": False, "error": "An account with that username or email already exists."}), 409

    db.execute(
        "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
        (username, email, ph.hash(password), utc_iso()),
    )
    db.commit()
    return jsonify({"ok": True, "message": "Account created. You can sign in now."})


@app.post("/api/login")
def login():
    if not require_csrf():
        return jsonify({"ok": False, "error": "Invalid session. Refresh and try again."}), 403

    data = request.get_json(silent=True) or {}
    identifier = (data.get("username") or "").strip()
    password = data.get("password") or ""
    remember = bool(data.get("remember"))
    save_username = bool(data.get("save_username"))

    if not identifier or not password:
        return jsonify({"ok": False, "error": "Username and password are required."}), 400

    status = throttle_status(identifier)
    if status["locked"]:
        return (
            jsonify(
                {
                    "ok": False,
                    "error": f"Too many failed attempts. Try again in {status['retry_after']} seconds.",
                    "retry_after": status["retry_after"],
                }
            ),
            429,
        )

    user = find_user(identifier)
    valid = False
    if user:
        try:
            ph.verify(user["password_hash"], password)
            valid = True
            # Rehash if parameters changed.
            if ph.check_needs_rehash(user["password_hash"]):
                db = get_db()
                db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (ph.hash(password), user["id"]))
                db.commit()
        except (VerifyMismatchError, InvalidHashError):
            valid = False

    if not valid:
        record_failure(identifier)
        return jsonify({"ok": False, "error": "Incorrect username/email or password."}), 401

    clear_failures(identifier)
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session.permanent = remember
    csrf_token()  # rotate/create for the authenticated session

    response = jsonify({"ok": True, "message": "Signed in successfully.", "redirect": url_for("dashboard")})
    if save_username:
        response.set_cookie(
            "saved_username",
            user["username"],
            max_age=60 * 60 * 24 * 30,
            httponly=False,  # readable by JS for the "save login" field prefill
            samesite="Lax",
            secure=app.config["SESSION_COOKIE_SECURE"],
        )
    else:
        response.delete_cookie("saved_username")
    return response


@app.post("/api/logout")
def logout():
    if not require_csrf():
        return jsonify({"ok": False, "error": "Invalid session."}), 403
    session.clear()
    response = jsonify({"ok": True, "redirect": url_for("home")})
    # Keep saved_username cookie if present (it only remembers the username).
    return response


@app.post("/api/forgot-password")
def forgot_password():
    if not require_csrf():
        return jsonify({"ok": False, "error": "Invalid session. Refresh and try again."}), 403

    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    generic = {
        "ok": True,
        "message": "If an account exists for that email, a password reset link has been created.",
    }
    if not valid_email(email):
        # Still return generic to avoid account enumeration.
        return jsonify(generic)

    user = find_user_by_email(email)
    if not user:
        return jsonify(generic)

    raw_token = secrets.token_urlsafe(32)
    # Only the SHA-256 hash of the token is stored, so a DB leak can't be used to reset accounts.
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    expires_at = utc_iso(now_utc() + timedelta(minutes=30))
    db = get_db()
    db.execute(
        "INSERT INTO password_resets (user_id, token_hash, expires_at, used_at, created_at) VALUES (?, ?, ?, NULL, ?)",
        (user["id"], token_hash, expires_at, utc_iso()),
    )
    db.commit()

    reset_link = url_for("reset_password_page", token=raw_token, _external=True)
    # Dev-friendly: log the link. In production, send email via SMTP/provider.
    app.logger.warning("PASSWORD RESET LINK for %s: %s", email, reset_link)
    print(f"[DEV] Password reset link for {email}: {reset_link}")

    response = dict(generic)
    # Show link in local/dev mode only to make the project runnable without email setup.
    if os.getenv("SHOW_DEV_RESET_LINK", "1") == "1":
        response["dev_reset_link"] = reset_link
    return jsonify(response)


@app.post("/api/reset-password")
def reset_password():
    if not require_csrf():
        return jsonify({"ok": False, "error": "Invalid session. Refresh and try again."}), 403

    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    password = data.get("password") or ""

    pw_error = password_strength_error(password)
    if pw_error:
        return jsonify({"ok": False, "error": pw_error}), 400
    if not token:
        return jsonify({"ok": False, "error": "Invalid or missing reset token."}), 400

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    db = get_db()
    row = db.execute(
        """
        SELECT pr.id, pr.user_id, pr.expires_at, pr.used_at
        FROM password_resets pr
        WHERE pr.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()

    if not row:
        return jsonify({"ok": False, "error": "This reset link is invalid or has expired."}), 400
    if row["used_at"] is not None:
        return jsonify({"ok": False, "error": "This reset link has already been used."}), 400
    if parse_iso(row["expires_at"]) < now_utc():
        return jsonify({"ok": False, "error": "This reset link has expired."}), 400

    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (ph.hash(password), row["user_id"]))
    db.execute("UPDATE password_resets SET used_at = ? WHERE id = ?", (utc_iso(), row["id"]))
    # Invalidate other outstanding tokens for the user.
    db.execute(
        "UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL AND id != ?",
        (utc_iso(), row["user_id"], row["id"]),
    )
    db.commit()
    return jsonify({"ok": True, "message": "Password updated. You can sign in now.", "redirect": url_for("home")})


@app.get("/api/me")
@login_required
def me():
    return jsonify({"ok": True, "username": session.get("username")})


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "1") == "1")
