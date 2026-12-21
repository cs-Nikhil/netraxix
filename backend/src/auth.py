"""Username-and-password authentication, Argon2id hashing, secure sessions, CSRF, and rate limiting.

No roles or role-based permissions are used. All authenticated accounts have the
same access to the NETRAXIS dashboard. Uses dedicated MongoDB collections
(`auth_users`, `auth_sessions`) inside the existing database without modifying
any existing pipeline collections.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field, field_validator
from pymongo import ASCENDING
from pymongo.errors import DuplicateKeyError


# --- Configuration helpers ---

def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, value)


def is_production_env() -> bool:
    env = (os.getenv("APP_ENV") or os.getenv("ENVIRONMENT") or "development").strip().lower()
    return env in {"prod", "production"}


def get_allowed_origins() -> list[str]:
    raw = os.getenv("CORS_ALLOWED_ORIGINS")
    if raw is not None and raw.strip():
        return [
            origin.strip().rstrip("/")
            for origin in raw.split(",")
            if origin.strip() and origin.strip() != "*"
        ]
    if is_production_env():
        # Do not silently allow localhost origins in production.
        return []
    return [
        "http://localhost:4200",
        "http://127.0.0.1:4200",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]


@dataclass(frozen=True)
class AuthConfig:
    cookie_name: str
    csrf_cookie_name: str
    cookie_secure: bool
    cookie_samesite: str
    session_ttl_seconds: int
    remember_ttl_seconds: int
    rate_limit_max_attempts: int
    rate_limit_ip_max_attempts: int
    rate_limit_window_seconds: int
    allowed_origins: tuple[str, ...]

    @classmethod
    def from_env(cls) -> "AuthConfig":
        samesite = os.getenv("AUTH_COOKIE_SAMESITE", "lax").strip().lower()
        if samesite not in {"lax", "strict", "none"}:
            samesite = "lax"
        cookie_secure = _env_bool("AUTH_COOKIE_SECURE", is_production_env())
        # Browsers require Secure when SameSite=None.
        if samesite == "none" and not cookie_secure:
            cookie_secure = True
        return cls(
            cookie_name=os.getenv("AUTH_COOKIE_NAME", "bids_session").strip() or "bids_session",
            csrf_cookie_name=os.getenv("AUTH_CSRF_COOKIE_NAME", "bids_csrf").strip() or "bids_csrf",
            cookie_secure=cookie_secure,
            cookie_samesite=samesite,
            session_ttl_seconds=_env_int("AUTH_SESSION_TTL_SECONDS", 8 * 3600, minimum=60),
            remember_ttl_seconds=_env_int("AUTH_REMEMBER_TTL_SECONDS", 7 * 86400, minimum=300),
            rate_limit_max_attempts=_env_int("AUTH_RATE_LIMIT_MAX_ATTEMPTS", 5, minimum=1),
            rate_limit_ip_max_attempts=_env_int("AUTH_RATE_LIMIT_IP_MAX_ATTEMPTS", 20, minimum=1),
            rate_limit_window_seconds=_env_int("AUTH_RATE_LIMIT_WINDOW_SECONDS", 300, minimum=10),
            allowed_origins=tuple(get_allowed_origins()),
        )


# --- Password hashing (Argon2id via argon2-cffi) ---

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 256
USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,64}$")
_PASSWORD_HASHER = PasswordHasher()


def hash_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters.")
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LENGTH:
        return False
    if not isinstance(stored_hash, str) or not stored_hash:
        return False
    try:
        return bool(_PASSWORD_HASHER.verify(stored_hash, password))
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


# Dummy hash used when a username does not exist to equalize verification cost.
_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return datetime.min.replace(tzinfo=timezone.utc)


def sanitize_user(doc: dict[str, Any]) -> dict[str, Any]:
    last_login = doc.get("last_login_at")
    return {
        "user_id": doc.get("user_id"),
        "username": doc.get("username"),
        "last_login_at": _as_utc(last_login).isoformat() if isinstance(last_login, datetime) else None,
    }


# --- Rate limiting ---

class LoginRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by (ip, username) and ip."""

    def __init__(self, max_per_account: int, max_per_ip: int, window_seconds: int):
        self.max_per_account = max_per_account
        self.max_per_ip = max_per_ip
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._account_attempts: dict[tuple[str, str], deque[float]] = {}
        self._ip_attempts: dict[str, deque[float]] = {}

    def _prune(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def check_blocked(self, client_ip: str, username: str) -> int:
        """Return Retry-After seconds if blocked, else 0."""
        now = time.monotonic()
        account_key = (client_ip, username.lower())
        with self._lock:
            acc = self._account_attempts.get(account_key)
            if acc:
                self._prune(acc, now)
                if len(acc) >= self.max_per_account:
                    return max(1, int(self.window_seconds - (now - acc[0])) + 1)
                if not acc:
                    self._account_attempts.pop(account_key, None)

            ip_bucket = self._ip_attempts.get(client_ip)
            if ip_bucket:
                self._prune(ip_bucket, now)
                if len(ip_bucket) >= self.max_per_ip:
                    return max(1, int(self.window_seconds - (now - ip_bucket[0])) + 1)
                if not ip_bucket:
                    self._ip_attempts.pop(client_ip, None)
        return 0

    def record_failure(self, client_ip: str, username: str) -> None:
        now = time.monotonic()
        account_key = (client_ip, username.lower())
        with self._lock:
            acc = self._account_attempts.setdefault(account_key, deque())
            self._prune(acc, now)
            acc.append(now)

            ip_bucket = self._ip_attempts.setdefault(client_ip, deque())
            self._prune(ip_bucket, now)
            ip_bucket.append(now)

    def reset_account(self, client_ip: str, username: str) -> None:
        account_key = (client_ip, username.lower())
        with self._lock:
            self._account_attempts.pop(account_key, None)

    def clear(self) -> None:
        with self._lock:
            self._account_attempts.clear()
            self._ip_attempts.clear()


# --- Request schema (username + password only) ---

class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    remember_me: bool = False

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("Username is required.")
        return normalized


# --- Core Auth Service ---

class AuthService:
    def __init__(self, mongo_db: Any, config: Optional[AuthConfig] = None):
        self.mongo_db = mongo_db
        self.config = config or AuthConfig.from_env()
        self.users = mongo_db["auth_users"]
        self.sessions = mongo_db["auth_sessions"]
        self.rate_limiter = LoginRateLimiter(
            max_per_account=self.config.rate_limit_max_attempts,
            max_per_ip=self.config.rate_limit_ip_max_attempts,
            window_seconds=self.config.rate_limit_window_seconds,
        )
        self._ensure_indexes()

    def _ensure_indexes(self) -> None:
        self.users.create_index([("user_id", ASCENDING)], unique=True)
        self.users.create_index([("username", ASCENDING)], unique=True)

        self.sessions.create_index([("session_id_hash", ASCENDING)], unique=True)
        self.sessions.create_index([("user_id", ASCENDING)])
        self.sessions.create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)

    def create_user(
        self,
        *,
        username: str,
        password: str,
        update_existing_password: bool = False,
    ) -> dict[str, Any]:
        normalized_username = username.strip().lower()
        if not USERNAME_RE.match(normalized_username):
            raise ValueError("Username must be 3-64 characters using lowercase letters, digits, '.', '_' or '-'.")

        password_hash = hash_password(password)
        now = _utcnow()
        existing = self.users.find_one({"username": normalized_username})
        if existing:
            if not update_existing_password:
                raise ValueError(f"User '{normalized_username}' already exists. Pass --update-password to rotate credentials.")
            self.users.update_one(
                {"user_id": existing["user_id"]},
                {"$set": {"password_hash": password_hash, "updated_at": now, "is_active": True}},
            )
            self.revoke_user_sessions(existing["user_id"])
            updated = self.users.find_one({"user_id": existing["user_id"]})
            return sanitize_user(updated)

        doc: dict[str, Any] = {
            "user_id": str(uuid.uuid4()),
            "username": normalized_username,
            "password_hash": password_hash,
            "is_active": True,
            "created_at": now,
            "updated_at": now,
            "last_login_at": None,
        }

        try:
            self.users.insert_one(doc)
        except DuplicateKeyError as exc:
            raise ValueError(f"User '{normalized_username}' already exists.") from exc
        return sanitize_user(doc)

    def find_user_by_username(self, username: str) -> Optional[dict[str, Any]]:
        normalized = username.strip().lower()
        if not normalized:
            return None
        return self.users.find_one({"username": normalized})

    def authenticate_user(self, username: str, password: str) -> Optional[dict[str, Any]]:
        user = self.find_user_by_username(username)
        if not user or not user.get("is_active", False):
            # Equalize timing so callers cannot enumerate valid usernames.
            verify_password(password, _DUMMY_PASSWORD_HASH)
            return None
        stored_hash = user.get("password_hash", "")
        if not verify_password(password, stored_hash):
            return None
        if _PASSWORD_HASHER.check_needs_rehash(stored_hash):
            self.users.update_one(
                {"user_id": user["user_id"]},
                {"$set": {"password_hash": hash_password(password), "updated_at": _utcnow()}},
            )
        return user

    def create_session(self, user_doc: dict[str, Any], remember_me: bool) -> tuple[str, dict[str, Any]]:
        now = _utcnow()
        ttl = self.config.remember_ttl_seconds if remember_me else self.config.session_ttl_seconds
        expires_at = now + timedelta(seconds=ttl)
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)

        session_doc = {
            "session_id_hash": hash_session_token(raw_token),
            "csrf_token": csrf_token,
            "user_id": user_doc["user_id"],
            "remember_me": bool(remember_me),
            "created_at": now,
            "last_seen_at": now,
            "expires_at": expires_at,
            "revoked": False,
        }
        self.sessions.insert_one(session_doc)
        self.users.update_one({"user_id": user_doc["user_id"]}, {"$set": {"last_login_at": now, "updated_at": now}})
        return raw_token, session_doc

    def get_session_and_user(self, raw_token: Optional[str]) -> Optional[tuple[dict[str, Any], dict[str, Any]]]:
        if not raw_token or len(raw_token) < 16 or len(raw_token) > 256:
            return None
        token_hash = hash_session_token(raw_token)
        session = self.sessions.find_one({"session_id_hash": token_hash, "revoked": False})
        if not session:
            return None
        now = _utcnow()
        expires_at = _as_utc(session.get("expires_at"))
        if expires_at <= now:
            self.sessions.update_one({"_id": session["_id"]}, {"$set": {"revoked": True}})
            return None

        user = self.users.find_one({"user_id": session.get("user_id"), "is_active": True})
        if not user:
            return None

        last_seen = _as_utc(session.get("last_seen_at"))
        if (now - last_seen).total_seconds() >= 60:
            self.sessions.update_one({"_id": session["_id"]}, {"$set": {"last_seen_at": now}})
            session["last_seen_at"] = now

        return session, user

    def revoke_session(self, raw_token: Optional[str]) -> None:
        if not raw_token:
            return
        self.sessions.update_one(
            {"session_id_hash": hash_session_token(raw_token)},
            {"$set": {"revoked": True, "revoked_at": _utcnow()}},
        )

    def revoke_user_sessions(self, user_id: str) -> int:
        result = self.sessions.update_many(
            {"user_id": user_id, "revoked": False},
            {"$set": {"revoked": True, "revoked_at": _utcnow()}},
        )
        return int(result.modified_count)

    def set_auth_cookies(self, response: Response, raw_token: str, csrf_token: str, remember_me: bool) -> None:
        max_age = self.config.remember_ttl_seconds if remember_me else None
        response.set_cookie(
            key=self.config.cookie_name,
            value=raw_token,
            max_age=max_age,
            httponly=True,
            secure=self.config.cookie_secure,
            samesite=self.config.cookie_samesite,
            path="/",
        )
        response.set_cookie(
            key=self.config.csrf_cookie_name,
            value=csrf_token,
            max_age=max_age,
            httponly=False,
            secure=self.config.cookie_secure,
            samesite=self.config.cookie_samesite,
            path="/",
        )

    def clear_auth_cookies(self, response: Response) -> None:
        response.delete_cookie(
            key=self.config.cookie_name,
            path="/",
            httponly=True,
            secure=self.config.cookie_secure,
            samesite=self.config.cookie_samesite,
        )
        response.delete_cookie(
            key=self.config.csrf_cookie_name,
            path="/",
            httponly=False,
            secure=self.config.cookie_secure,
            samesite=self.config.cookie_samesite,
        )

    def validate_origin(self, request: Request) -> None:
        origin = request.headers.get("origin")
        if not origin:
            return
        normalized = origin.strip().rstrip("/")
        if normalized in self.config.allowed_origins:
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request origin is not permitted.",
        )

    def validate_csrf(self, request: Request, session: dict[str, Any]) -> None:
        self.validate_origin(request)
        header_token = request.headers.get("x-csrf-token", "")
        expected_token = session.get("csrf_token", "")
        if not header_token or not expected_token or not hmac.compare_digest(header_token, expected_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing CSRF token.",
            )

    def build_session_payload(self, user_doc: dict[str, Any], session_doc: dict[str, Any]) -> dict[str, Any]:
        return {
            "user": sanitize_user(user_doc),
            "expires_at": _as_utc(session_doc["expires_at"]).isoformat(),
            "remember_me": bool(session_doc.get("remember_me", False)),
            "csrf_token": session_doc["csrf_token"],
        }


# --- FastAPI Dependencies ---

def get_auth_service(request: Request) -> AuthService:
    service = getattr(request.app.state, "auth_service", None)
    if service is None:
        raise HTTPException(status_code=500, detail="Authentication service is not configured.")
    return service


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "unknown"


def require_auth(request: Request, auth_service: AuthService = Depends(get_auth_service)) -> dict[str, Any]:
    raw_token = request.cookies.get(auth_service.config.cookie_name)
    resolved = auth_service.get_session_and_user(raw_token)
    if not resolved:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in to continue.",
            headers={"WWW-Authenticate": "Cookie"},
        )
    session, user = resolved
    request.state.auth_session = session
    request.state.auth_user = user
    return sanitize_user(user)


def require_csrf(request: Request, auth_service: AuthService = Depends(get_auth_service)) -> None:
    session = getattr(request.state, "auth_session", None)
    if session is None:
        raw_token = request.cookies.get(auth_service.config.cookie_name)
        resolved = auth_service.get_session_and_user(raw_token)
        if not resolved:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. Please sign in to continue.",
                headers={"WWW-Authenticate": "Cookie"},
            )
        session, user = resolved
        request.state.auth_session = session
        request.state.auth_user = user
    auth_service.validate_csrf(request, session)
