"""Tests for the standalone password security helpers."""

import unittest

from module3_hardening.auth_security import hash_password, verify_password


class TestAuthSecurity(unittest.TestCase):
    def test_hash_password_returns_non_empty_encoded_hash(self) -> None:
        self.assertTrue(hash_password("correct horse battery staple"))

    def test_same_password_uses_unique_salts(self) -> None:
        first = hash_password("same password")
        second = hash_password("same password")
        self.assertNotEqual(first, second)

    def test_correct_password_verifies(self) -> None:
        encoded = hash_password("correct password")
        self.assertTrue(verify_password("correct password", encoded))

    def test_incorrect_password_does_not_verify(self) -> None:
        encoded = hash_password("correct password")
        self.assertFalse(verify_password("incorrect password", encoded))

    def test_malformed_hashes_fail_safely(self) -> None:
        for malformed in ("", "not-a-hash", "scrypt$v1$32768$8$1$32$$", "scrypt$v2$32768$8$1$32$abc$def"):
            with self.subTest(stored_hash=malformed):
                self.assertFalse(verify_password("password", malformed))


if __name__ == "__main__":
    unittest.main()
