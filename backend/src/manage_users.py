"""Controlled CLI utility for provisioning NETRAXIS username/password accounts.

No public registration endpoint exists and no roles are assigned. Run locally
to create accounts, rotate passwords, list usernames, or revoke sessions:

    python src/manage_users.py create-user --username admin
    python src/manage_users.py list-users
    python src/manage_users.py revoke-sessions --username admin
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from dotenv import load_dotenv

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.auth import AuthService, MIN_PASSWORD_LENGTH, sanitize_user
from src.database import Database


def _prompt_password() -> str:
    env_password = os.getenv("NETRAXIS_USER_PASSWORD") or os.getenv("IDS_ADMIN_PASSWORD")
    if env_password:
        return env_password
    first = getpass.getpass(f"Enter password (min {MIN_PASSWORD_LENGTH} characters): ")
    if len(first) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    second = getpass.getpass("Confirm password: ")
    if first != second:
        raise ValueError("Passwords do not match.")
    return first


def main() -> int:
    env_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".env"))
    load_dotenv(env_path)
    parser = argparse.ArgumentParser(description="Manage NETRAXIS username/password accounts.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser("create-user", help="Create or update a user account.")
    create_parser.add_argument("--username", required=True, help="Login username (3-64 chars).")
    create_parser.add_argument("--update-password", action="store_true", help="Rotate password if user exists.")

    subparsers.add_parser("list-users", help="List configured usernames (metadata only).")

    revoke_parser = subparsers.add_parser("revoke-sessions", help="Revoke all active sessions for a user.")
    revoke_parser.add_argument("--username", required=True, help="Username whose sessions should be revoked.")

    args = parser.parse_args()
    db = Database()
    auth = AuthService(db.db)

    try:
        if args.command == "create-user":
            password = _prompt_password()
            user = auth.create_user(
                username=args.username,
                password=password,
                update_existing_password=args.update_password,
            )
            print(f"Account ready: username={user['username']}")
            return 0

        if args.command == "list-users":
            docs = list(auth.users.find({}, {"_id": 0, "password_hash": 0}).sort("username", 1))
            if not docs:
                print("No users configured. Run 'python src/seed_users.py' or 'python src/manage_users.py create-user --username admin'.")
                return 0
            for doc in docs:
                safe = sanitize_user(doc)
                status_text = "active" if doc.get("is_active", False) else "disabled"
                print(f"- {safe['username']} ({status_text})")
            return 0

        if args.command == "revoke-sessions":
            user = auth.find_user_by_username(args.username)
            if not user:
                print(f"User not found: {args.username}", file=sys.stderr)
                return 1
            count = auth.revoke_user_sessions(user["user_id"])
            print(f"Revoked {count} active session(s) for '{user['username']}'.")
            return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
