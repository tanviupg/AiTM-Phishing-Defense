"""Focused tests for secure authentication sessions."""

import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
import uuid

from module3_hardening import database


class TestAuthSessions(unittest.TestCase):
    def setUp(self) -> None:
        self.db_path = Path(__file__).parent / f".auth-session-test-{uuid.uuid4().hex}.sqlite3"
        self.path_patch = patch.object(database, "DB_PATH", self.db_path)
        self.path_patch.start()
        database.init_db()
        self.user = database.create_auth_user("session-user", "password")

    def tearDown(self) -> None:
        self.path_patch.stop()
        if self.db_path.exists():
            self.db_path.unlink()

    def test_create_and_validate_session_and_store_only_hashes(self) -> None:
        session = database.create_auth_session(self.user["user_id"])
        self.assertIsNotNone(session)
        self.assertEqual(database.validate_auth_session(session["session_token"])["user_id"], self.user["user_id"])
        with closing(database.get_db_connection()) as conn:
            row = conn.execute(
                "SELECT token_hash, csrf_token_hash FROM auth_sessions WHERE session_id = ?",
                (session["session_id"],),
            ).fetchone()
        self.assertNotIn(session["session_token"], tuple(row))
        self.assertNotIn(session["csrf_token"], tuple(row))
        self.assertNotEqual(row["token_hash"], session["session_token"])
        self.assertNotEqual(row["csrf_token_hash"], session["csrf_token"])

    def test_invalid_token_is_rejected(self) -> None:
        self.assertIsNone(database.validate_auth_session("invalid-token"))

    def test_expired_session_is_rejected(self) -> None:
        session = database.create_auth_session(self.user["user_id"])
        expired_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        with closing(database.get_db_connection()) as conn:
            conn.execute("UPDATE auth_sessions SET expires_at = ? WHERE session_id = ?", (expired_at, session["session_id"]))
            conn.commit()
        self.assertIsNone(database.validate_auth_session(session["session_token"]))

    def test_revoked_session_is_rejected_and_cannot_be_revoked_twice(self) -> None:
        session = database.create_auth_session(self.user["user_id"])
        self.assertTrue(database.revoke_auth_session(session["session_token"]))
        self.assertFalse(database.revoke_auth_session(session["session_token"]))
        self.assertIsNone(database.validate_auth_session(session["session_token"]))

    def test_inactive_user_session_is_rejected(self) -> None:
        session = database.create_auth_session(self.user["user_id"])
        with closing(database.get_db_connection()) as conn:
            conn.execute("UPDATE auth_users SET is_active = 0 WHERE user_id = ?", (self.user["user_id"],))
            conn.commit()
        self.assertIsNone(database.validate_auth_session(session["session_token"]))
        self.assertFalse(database.verify_auth_csrf(session["session_token"], session["csrf_token"]))

    def test_csrf_verification_success_and_failure(self) -> None:
        session = database.create_auth_session(self.user["user_id"])
        self.assertTrue(database.verify_auth_csrf(session["session_token"], session["csrf_token"]))
        self.assertFalse(database.verify_auth_csrf(session["session_token"], "wrong-csrf-token"))
        self.assertFalse(database.verify_auth_csrf("invalid-token", session["csrf_token"]))


if __name__ == "__main__":
    unittest.main()
