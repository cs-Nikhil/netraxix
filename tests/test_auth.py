import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from pymongo.errors import DuplicateKeyError

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from unittest import mock

import src.api as api_module
from src.auth import (
    AuthConfig,
    AuthService,
    get_allowed_origins,
    get_auth_service,
    hash_password,
    hash_session_token,
    verify_password,
)
from src.database import _resolve_mongo_uri
from src.seed_users import seed_initial_users


class _UpdateResult:
    def __init__(self, modified_count: int):
        self.modified_count = modified_count


class _InMemoryCollection:
    """Minimal subset of PyMongo Collection for isolated auth unit/API tests."""

    def __init__(self):
        self.docs: list[dict] = []
        self._unique_fields: list[tuple[str, bool]] = []
        self._next_id = 1

    def create_index(self, keys, unique=False, **_kwargs):
        if unique and len(keys) == 1:
            sparse = bool(_kwargs.get("sparse", False))
            self._unique_fields.append((keys[0][0], sparse))

    def _matches(self, doc: dict, query: dict) -> bool:
        for key, value in query.items():
            if doc.get(key) != value:
                return False
        return True

    def insert_one(self, doc: dict):
        copy = dict(doc)
        for field, sparse in self._unique_fields:
            if sparse and (field not in copy or copy[field] is None):
                continue
            for existing in self.docs:
                if existing.get(field) == copy.get(field):
                    raise DuplicateKeyError(f"Duplicate key on {field}")
        if "_id" not in copy:
            copy["_id"] = self._next_id
            self._next_id += 1
        self.docs.append(copy)
        return copy

    def find_one(self, query: dict, projection=None):
        for doc in self.docs:
            if self._matches(doc, query):
                result = dict(doc)
                if projection and projection.get("_id") == 0:
                    result.pop("_id", None)
                return result
        return None

    def find(self, query: dict, projection=None):
        results = []
        for doc in self.docs:
            if self._matches(doc, query):
                result = dict(doc)
                if projection:
                    for key, flag in projection.items():
                        if flag == 0:
                            result.pop(key, None)
                results.append(result)
        return results

    def update_one(self, query: dict, update: dict):
        for doc in self.docs:
            if self._matches(doc, query):
                if "$set" in update:
                    doc.update(update["$set"])
                return _UpdateResult(1)
        return _UpdateResult(0)

    def update_many(self, query: dict, update: dict):
        modified = 0
        for doc in self.docs:
            if self._matches(doc, query):
                if "$set" in update:
                    doc.update(update["$set"])
                modified += 1
        return _UpdateResult(modified)


class _InMemoryMongoDB:
    def __init__(self):
        self.collections: dict[str, _InMemoryCollection] = {}

    def __getitem__(self, name: str) -> _InMemoryCollection:
        return self.collections.setdefault(name, _InMemoryCollection())


class TestPasswordHashing(unittest.TestCase):
    def test_argon2id_hash_is_salted_and_verifies(self):
        h1 = hash_password("Str0ng!Pass#1")
        h2 = hash_password("Str0ng!Pass#1")
        self.assertNotEqual(h1, h2)
        self.assertTrue(h1.startswith("$argon2id$"))
        self.assertNotIn("Str0ng!Pass#1", h1)
        self.assertTrue(verify_password("Str0ng!Pass#1", h1))
        self.assertFalse(verify_password("Wrong!Pass#1", h1))

    def test_short_password_rejected(self):
        with self.assertRaises(ValueError):
            hash_password("short")


class TestSeedUsers(unittest.TestCase):
    def test_seed_is_idempotent_and_has_no_roles(self):
        mem_db = _InMemoryMongoDB()
        service = AuthService(mem_db)
        creds = {
            "nikhil": "TestPass#One1!",
            "admin": "TestPass#Two2!",
            "analyst": "TestPass#Three3!",
        }

        first = seed_initial_users(service, accounts=creds)
        self.assertEqual(first["created"], ["nikhil", "admin", "analyst"])
        self.assertEqual(first["skipped"], [])
        self.assertEqual(len(service.users.docs), 3)
        for doc in service.users.docs:
            self.assertTrue(doc["password_hash"].startswith("$argon2id$"))
            self.assertNotIn("role", doc)
            self.assertNotIn("email", doc)

        second = seed_initial_users(service, accounts=creds)
        self.assertEqual(second["created"], [])
        self.assertEqual(second["skipped"], ["nikhil", "admin", "analyst"])
        self.assertEqual(len(service.users.docs), 3)


class TestAuthenticationAPI(unittest.TestCase):
    def setUp(self):
        self.mem_db = _InMemoryMongoDB()
        self.config = AuthConfig(
            cookie_name="bids_session",
            csrf_cookie_name="bids_csrf",
            cookie_secure=False,
            cookie_samesite="lax",
            session_ttl_seconds=3600,
            remember_ttl_seconds=7 * 86400,
            rate_limit_max_attempts=3,
            rate_limit_ip_max_attempts=10,
            rate_limit_window_seconds=300,
            allowed_origins=("http://localhost:4200", "http://127.0.0.1:4200"),
        )
        self.auth_service = AuthService(self.mem_db, config=self.config)
        self.auth_service.create_user(
            username="analyst",
            password="ValidPassword!2026",
        )
        self.original_auth_service = api_module.app.state.auth_service
        api_module.app.state.auth_service = self.auth_service
        self.client = TestClient(api_module.app)

    def tearDown(self):
        api_module.app.state.auth_service = self.original_auth_service
        api_module.app.dependency_overrides.pop(get_auth_service, None)

    def _login(self, username="analyst", password="ValidPassword!2026", remember_me=False, headers=None):
        return self.client.post(
            "/api/auth/login",
            json={"username": username, "password": password, "remember_me": remember_me},
            headers=headers or {},
        )

    def test_duplicate_username_rejected(self):
        with self.assertRaises(ValueError):
            self.auth_service.create_user(username="Analyst", password="AnotherValid!2026")

    def test_protected_endpoints_reject_unauthenticated_requests(self):
        get_paths = [
            "/api/auth/me",
            "/api/kpis",
            "/api/risk-distribution",
            "/api/top-suspicious-ips",
            "/api/destination-analysis",
            "/api/protocol-distribution",
            "/api/port-distribution",
            "/api/timelines",
            "/api/events/sample",
            "/api/alerts",
            "/api/alerts/nonexistent",
        ]
        for path in get_paths:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 401, f"Expected 401 on {path}, got {resp.status_code}")

        post_resp = self.client.post(
            "/api/analyze-csv",
            files={"file": ("test.csv", b"a,b\n1,2\n", "text/csv")},
            data={"mode": "historical"},
        )
        self.assertEqual(post_resp.status_code, 401)

    def test_valid_login_sets_httponly_cookie_without_roles_or_secrets(self):
        resp = self._login(username="Analyst", remember_me=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["user"]["username"], "analyst")
        self.assertNotIn("role", body["user"])
        self.assertNotIn("email", body["user"])
        self.assertNotIn("password_hash", body["user"])
        self.assertNotIn("password", body)
        self.assertTrue(body["remember_me"])
        self.assertIn("csrf_token", body)

        set_cookie_headers = resp.headers.get_list("set-cookie")
        session_cookie_header = next(h for h in set_cookie_headers if h.startswith("bids_session="))
        self.assertIn("httponly", session_cookie_header.lower())
        self.assertIn("samesite=lax", session_cookie_header.lower())
        self.assertIn("max-age=", session_cookie_header.lower())
        self.assertEqual(resp.headers.get("cache-control"), "no-store")

        raw_cookie = resp.cookies.get("bids_session")
        stored_session = self.auth_service.sessions.docs[0]
        self.assertNotEqual(stored_session["session_id_hash"], raw_cookie)
        self.assertEqual(stored_session["session_id_hash"], hash_session_token(raw_cookie))

        me_resp = self.client.get("/api/auth/me")
        self.assertEqual(me_resp.status_code, 200)
        self.assertEqual(me_resp.json()["user"]["username"], "analyst")
        self.assertNotIn("role", me_resp.json()["user"])

    def test_session_cookie_without_remember_me_has_no_max_age(self):
        resp = self._login(remember_me=False)
        self.assertEqual(resp.status_code, 200)
        session_cookie_header = next(
            h for h in resp.headers.get_list("set-cookie") if h.startswith("bids_session=")
        )
        self.assertNotIn("max-age=", session_cookie_header.lower())

    def test_invalid_credentials_and_rate_limiting(self):
        for _ in range(3):
            bad = self._login(password="WrongPassword!")
            self.assertEqual(bad.status_code, 401)
            self.assertEqual(bad.json()["detail"], "Invalid username or password.")
        blocked = self._login(password="ValidPassword!2026")
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("retry-after", {k.lower() for k in blocked.headers.keys()})

    def test_evil_origin_rejected_on_login_and_csrf_enforced(self):
        evil = self._login(headers={"Origin": "https://attacker.example"})
        self.assertEqual(evil.status_code, 403)

        ok = self._login(headers={"Origin": "http://localhost:4200"})
        self.assertEqual(ok.status_code, 200)
        csrf_token = ok.json()["csrf_token"]

        logout_no_csrf = self.client.post("/api/auth/logout", headers={"Origin": "http://localhost:4200"})
        self.assertEqual(logout_no_csrf.status_code, 403)

        csv_no_csrf = self.client.post(
            "/api/analyze-csv",
            files={"file": ("test.csv", b"Timestamp\n", "text/csv")},
            data={"mode": "historical"},
            headers={"Origin": "http://localhost:4200"},
        )
        self.assertEqual(csv_no_csrf.status_code, 403)

        logout_ok = self.client.post(
            "/api/auth/logout",
            headers={"Origin": "http://localhost:4200", "X-CSRF-Token": csrf_token},
        )
        self.assertEqual(logout_ok.status_code, 200)
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)

    def test_expired_session_is_rejected(self):
        ok = self._login()
        self.assertEqual(ok.status_code, 200)
        self.auth_service.sessions.docs[0]["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=5)
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
        self.assertEqual(self.client.get("/api/kpis").status_code, 401)

    def test_authenticated_existing_kpis_response_unchanged(self):
        ok = self._login()
        self.assertEqual(ok.status_code, 200)
        kpis = self.client.get("/api/kpis")
        self.assertEqual(kpis.status_code, 200)
        expected_keys = {
            "total_events",
            "normal_events",
            "anomalies",
            "total_alerts",
            "lm_alerts",
            "high_critical_alerts",
            "suspicious_hosts",
        }
        self.assertEqual(set(kpis.json().keys()), expected_keys)


class TestProductionReadiness(unittest.TestCase):
    def test_health_endpoint_returns_safe_status(self):
        client = TestClient(api_module.app)
        resp = client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body, {"status": "ok", "service": "netraxis-api", "database": "connected"})

    def test_production_defaults_harden_cookies_and_cors(self):
        with mock.patch.dict(os.environ, {"APP_ENV": "production", "CORS_ALLOWED_ORIGINS": "", "AUTH_COOKIE_SECURE": ""}, clear=False):
            cfg = AuthConfig.from_env()
            self.assertTrue(cfg.cookie_secure)
            self.assertEqual(get_allowed_origins(), [])

        with mock.patch.dict(os.environ, {"APP_ENV": "development", "AUTH_COOKIE_SAMESITE": "none", "AUTH_COOKIE_SECURE": "false"}, clear=False):
            cfg = AuthConfig.from_env()
            self.assertEqual(cfg.cookie_samesite, "none")
            self.assertTrue(cfg.cookie_secure)

    def test_mongodb_uri_takes_precedence_and_blocks_placeholders(self):
        with mock.patch.dict(
            os.environ,
            {
                "MONGODB_URI": "mongodb+srv://user:secret@cluster0.l9jmpd5.mongodb.net/ids_project?retryWrites=true&w=majority",
                "MONGO_URI": "mongodb://localhost:27017/",
            },
            clear=False,
        ):
            self.assertTrue(_resolve_mongo_uri().startswith("mongodb+srv://"))

        with mock.patch.dict(
            os.environ,
            {"MONGODB_URI": "mongodb+srv://<DB_USERNAME>:<NEW_PASSWORD>@cluster0.l9jmpd5.mongodb.net/ids_project"},
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                _resolve_mongo_uri()

    def test_wildcard_cors_is_stripped(self):
        with mock.patch.dict(os.environ, {"CORS_ALLOWED_ORIGINS": "*,https://netraxis.example.com/"}, clear=False):
            self.assertEqual(get_allowed_origins(), ["https://netraxis.example.com"])


if __name__ == "__main__":
    unittest.main()
