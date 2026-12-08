"""Standalone password hashing helpers for the hardening module.

Hashes use the format ``scrypt$v1$N$r$p$dklen$salt$derived_key`` with the
salt and derived key encoded as unpadded URL-safe base64.
"""

import base64
import binascii
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone


_ALGORITHM = "scrypt"
_VERSION = "v1"
_N = 32768
_R = 8
_P = 1
_DKLEN = 32
_SALT_BYTES = 16
_MAXMEM = 64 * 1024 * 1024


def generate_auth_token() -> str:
    """Generate a high-entropy URL-safe token for an authentication session."""
    return secrets.token_urlsafe(32)


def hash_auth_token(token: str) -> str:
    """Return the SHA-256 hex digest for a session or CSRF token."""
    if not isinstance(token, str):
        raise TypeError("token must be a string")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def auth_session_expiry(now: datetime, lifetime_seconds: int) -> datetime:
    """Calculate a UTC session expiry from a positive lifetime."""
    if isinstance(lifetime_seconds, bool) or not isinstance(lifetime_seconds, int) or lifetime_seconds <= 0:
        raise ValueError("lifetime_seconds must be a positive integer")
    return now + timedelta(seconds=lifetime_seconds)


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode(value: str) -> bytes:
    if not value or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in value):
        raise ValueError("invalid base64 field")
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def hash_password(password: str) -> str:
    """Hash a password using scrypt and a fresh cryptographically random salt."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")

    salt = secrets.token_bytes(_SALT_BYTES)
    derived_key = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN, maxmem=_MAXMEM
    )
    return "$".join(
        (_ALGORITHM, _VERSION, str(_N), str(_R), str(_P), str(_DKLEN), _encode(salt), _encode(derived_key))
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Return whether ``password`` matches a supported encoded scrypt hash."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False

    try:
        parts = stored_hash.split("$")
        if len(parts) != 8:
            return False
        algorithm, version, n_text, r_text, p_text, dklen_text, salt_text, key_text = parts
        if (algorithm, version, n_text, r_text, p_text, dklen_text) != (
            _ALGORITHM, _VERSION, str(_N), str(_R), str(_P), str(_DKLEN)
        ):
            return False

        salt = _decode(salt_text)
        expected_key = _decode(key_text)
        if len(salt) != _SALT_BYTES or len(expected_key) != _DKLEN:
            return False

        actual_key = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN, maxmem=_MAXMEM
        )
        return hmac.compare_digest(actual_key, expected_key)
    except (ValueError, TypeError, UnicodeError, binascii.Error, OverflowError, MemoryError):
        return False
