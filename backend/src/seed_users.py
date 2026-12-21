"""Idempotent seed script for initial NETRAXIS username/password accounts.

Passwords are never hardcoded in source code. Supply them via environment
variables or interactive prompts when running the script:

    NETRAXIS_SEED_NIKHIL_PASSWORD
    NETRAXIS_SEED_ADMIN_PASSWORD
    NETRAXIS_SEED_ANALYST_PASSWORD

Existing usernames are safely skipped to prevent duplicate account creation.
No roles or role-based permissions are assigned.
"""

from __future__ import annotations

import getpass
import os
import sys

from dotenv import load_dotenv

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.auth import AuthService, MIN_PASSWORD_LENGTH
from src.database import Database


INITIAL_ACCOUNTS: tuple[tuple[str, str], ...] = (
    ("nikhil", "NETRAXIS_SEED_NIKHIL_PASSWORD"),
    ("admin", "NETRAXIS_SEED_ADMIN_PASSWORD"),
    ("analyst", "NETRAXIS_SEED_ANALYST_PASSWORD"),
)


def _resolve_password(username: str, env_var: str) -> str:
    value = os.getenv(env_var)
    if value:
        return value
    if not sys.stdin.isatty():
        raise ValueError(f"Missing password environment variable '{env_var}' for user '{username}'.")
    first = getpass.getpass(f"Enter password for '{username}' (min {MIN_PASSWORD_LENGTH} chars): ")
    if len(first) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password for '{username}' must be at least {MIN_PASSWORD_LENGTH} characters long.")
    second = getpass.getpass(f"Confirm password for '{username}': ")
    if first != second:
        raise ValueError(f"Passwords for '{username}' do not match.")
    return first


def seed_initial_users(auth_service: AuthService, accounts: dict[str, str] | None = None) -> dict[str, list[str]]:
    """Create initial accounts if absent, skipping existing usernames."""
    created: list[str] = []
    skipped: list[str] = []

    for username, env_var in INITIAL_ACCOUNTS:
        normalized = username.strip().lower()
        if auth_service.find_user_by_username(normalized):
            skipped.append(normalized)
            continue
        password = accounts[normalized] if accounts is not None else _resolve_password(normalized, env_var)
        auth_service.create_user(username=normalized, password=password)
        created.append(normalized)

    return {"created": created, "skipped": skipped}


def main() -> int:
    env_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".env"))
    load_dotenv(env_path)
    db = Database()
    auth_service = AuthService(db.db)

    try:
        result = seed_initial_users(auth_service)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    for username in result["created"]:
        print(f"Created account: {username}")
    for username in result["skipped"]:
        print(f"Skipped existing account (duplicate prevented): {username}")
    print(f"Seed complete — database={db.db_name} created={len(result['created'])} skipped={len(result['skipped'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
