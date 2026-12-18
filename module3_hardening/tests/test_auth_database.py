"""Focused tests for authentication persistence."""

import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
import uuid

from module3_hardening import database


class TestAuthDatabase(unittest.TestCase):
    def setUp(self) -> None:
        self.db_path = Path(__file__).parent / f".auth-test-{uuid.uuid4().hex}.sqlite3"
        self.path_patch = patch.object(database, "DB_PATH", self.db_path)
        self.path_patch.start()
        database.init_db()

    def tearDown(self) -> None:
        self.path_patch.stop()
        if self.db_path.exists():
            self.db_path.unlink()

    def test_database_initialization_does_not_seed_an_administrator(self) -> None:
        with closing(database.get_db_connection()) as conn:
            count = conn.execute("SELECT COUNT(*) FROM auth_users").fetchone()[0]
        self.assertEqual(count, 0)

    def test_create_account_stores_hash_and_returns_safe_fields(self) -> None:
        user = database.create_auth_user("alice", "correct horse")
        self.assertEqual(user["username"], "alice")
        self.assertEqual(user["role"], "user")
        self.assertNotIn("password_hash", user)
        self.assertNotIn("password", user)

        with closing(database.get_db_connection()) as conn:
            row = conn.execute("SELECT password_hash FROM auth_users WHERE username = ?", ("alice",)).fetchone()
        self.assertNotEqual(row["password_hash"], "correct horse")
        self.assertTrue(database.verify_password("correct horse", row["password_hash"]))

    def test_duplicate_username_is_rejected(self) -> None:
        database.create_auth_user("alice", "first password")
        with self.assertRaises(ValueError):
            database.create_auth_user("alice", "second password")

    def test_roles_are_explicit_and_unknown_roles_are_rejected(self) -> None:
        self.assertEqual(database.create_auth_user("operator", "password", role="operator")["role"], "operator")
        self.assertEqual(database.create_auth_user("administrator", "password", role="admin")["role"], "admin")
        with self.assertRaisesRegex(ValueError, "role must be"):
            database.create_auth_user("invalid-role", "password", role="root")

    def test_successful_login_returns_safe_information(self) -> None:
        created = database.create_auth_user("alice", "correct horse")
        authenticated = database.authenticate_user("alice", "correct horse")
        self.assertEqual(authenticated["user_id"], created["user_id"])
        self.assertNotIn("password_hash", authenticated)

    def test_incorrect_password_fails_generically(self) -> None:
        database.create_auth_user("alice", "correct horse")
        self.assertIsNone(database.authenticate_user("alice", "wrong password"))
        self.assertIsNone(database.authenticate_user("unknown", "wrong password"))

    def test_inactive_account_cannot_log_in(self) -> None:
        user = database.create_auth_user("alice", "correct horse")
        with closing(database.get_db_connection()) as conn:
            conn.execute("UPDATE auth_users SET is_active = 0 WHERE user_id = ?", (user["user_id"],))
            conn.commit()
        self.assertIsNone(database.authenticate_user("alice", "correct horse"))


if __name__ == "__main__":
    unittest.main()
