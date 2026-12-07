"""Create the demo account (demo / Demo@123) if it doesn't exist.

Usage:
    python seed_demo.py
"""

from app import app, find_user, get_db, ph, utc_iso

DEMO = {
    "username": "demo",
    "email": "demo@example.com",
    "password": "Demo@123",
}


def main():
    with app.app_context():
        if find_user(DEMO["username"]):
            print("Demo account already exists.")
            return
        db = get_db()
        db.execute(
            "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (DEMO["username"], DEMO["email"], ph.hash(DEMO["password"]), utc_iso()),
        )
        db.commit()
        print(f"Demo account created: {DEMO['username']} / {DEMO['password']}")


if __name__ == "__main__":
    main()