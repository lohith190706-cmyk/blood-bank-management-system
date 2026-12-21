"""Secure interactive legacy admin password migration utility for Supabase PostgreSQL.

Connects to PostgreSQL via DATABASE_URL with sslmode=require.
Never prints passwords, hashes, or connection strings.

Usage (run manually when ready):
  python scripts/hash_legacy_passwords.py
"""
import argparse
import getpass
import os
import re
import sys

import bcrypt
import psycopg
from dotenv import load_dotenv

load_dotenv()

BCRYPT_ROUNDS = 12


def is_bcrypt_hash(value: str | None) -> bool:
    """Return True if value looks like a standard bcrypt hash."""
    if not value:
        return False
    return value.startswith(("$2a$", "$2b$", "$2y$")) and len(value) >= 59


def validate_strong_password(password: str) -> tuple[bool, str]:
    """Enforce a strong password policy for privileged accounts."""
    if len(password) < 12:
        return False, "Password must be at least 12 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must include at least one digit."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    return True, "OK"


def _build_pg_conninfo(db_url: str) -> str:
    if "sslmode=" in db_url:
        return db_url
    sep = "&" if "?" in db_url else "?"
    return f"{db_url}{sep}sslmode=require"


def migrate_admin_password(target_username: str = "admin") -> int:
    """Interactively hash and update the specified admin account password in PostgreSQL."""
    db_url = os.getenv("DATABASE_URL", "").strip()
    if not db_url:
        print("ERROR: DATABASE_URL is not set in environment or .env.")
        return 1

    conn = psycopg.connect(
        _build_pg_conninfo(db_url),
        sslmode=os.getenv("DB_SSLMODE", "require"),
        connect_timeout=15,
    )

    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT user_id, username, role, password FROM users WHERE username=%s LIMIT 1",
                (target_username,),
            )
            row = cur.fetchone()
            if not row:
                print(f"No user found with username '{target_username}'.")
                return 1

            user_id, username, role, current_pw = row
            already_hashed = is_bcrypt_hash(current_pw)
            status_label = "bcrypt-hashed" if already_hashed else "legacy non-bcrypt"
            print(
                f"Target account: user_id={user_id}, username='{username}', "
                f"role='{role}', status={status_label}"
            )

            confirm = input(f"Update password for '{username}' now? [y/N]: ").strip().lower()
            if confirm != "y":
                print("Aborted by user. No database changes were made.")
                return 0

            pw1 = getpass.getpass("Enter new strong password (min 12 chars, upper/lower/digit/special): ")
            pw2 = getpass.getpass("Confirm new password: ")
            if pw1 != pw2:
                print("ERROR: Passwords do not match. No database changes were made.")
                return 1

            ok, reason = validate_strong_password(pw1)
            if not ok:
                print(f"ERROR: {reason} No database changes were made.")
                return 1

            new_hash = bcrypt.hashpw(
                pw1.encode("utf-8"),
                bcrypt.gensalt(rounds=BCRYPT_ROUNDS),
            ).decode("utf-8")

            cur.execute(
                "UPDATE users SET password=%s WHERE user_id=%s AND username=%s",
                (new_hash, user_id, username),
            )
            if cur.rowcount != 1:
                raise RuntimeError("Unexpected rowcount during password update; rolling back.")

            # Verify stored hash without exposing password or hash
            cur.execute("SELECT password FROM users WHERE user_id=%s", (user_id,))
            stored = cur.fetchone()
            if not stored or not bcrypt.checkpw(pw1.encode("utf-8"), stored[0].encode("utf-8")):
                raise RuntimeError("Post-update bcrypt verification failed; rolling back.")

        conn.commit()
        print(f"SUCCESS: Password securely updated and verified for user_id={user_id} ('{username}').")
        return 0

    except Exception as exc:
        conn.rollback()
        print(f"ERROR: Password update failed and was rolled back ({type(exc).__name__}).")
        return 1
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="Securely migrate legacy admin password to bcrypt in PostgreSQL.")
    parser.add_argument("--username", default="admin", help="Target admin username (default: admin)")
    args = parser.parse_args()
    sys.exit(migrate_admin_password(target_username=args.username))


if __name__ == "__main__":
    main()
