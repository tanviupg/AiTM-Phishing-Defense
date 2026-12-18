"""SQLite-backed mock-IdP sessions shared with Module 3 containment."""

import hashlib
from typing import Any, Optional

from module3_hardening.database import (
    get_db_connection,
    record_session,
    revoke_session_db,
    verify_session_access,
)


class MockIdPSessionStore:
    def session_id_for_token(self, token: str) -> str:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return f"LIVE-{digest}"

    def register(self, token: str, username: str) -> str:
        session_id = self.session_id_for_token(token)
        record_session(
            session_id=session_id,
            user_alias=username,
            client_context="mock-idp",
            source_ip="127.0.0.1",
            scenario="live_mock_idp",
        )
        return session_id

    def get(self, token: str) -> Optional[dict[str, Any]]:
        session_id = self.session_id_for_token(token)
        conn = get_db_connection()
        try:
            row = conn.execute(
                "SELECT session_id, user_alias, status FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def is_active(self, token: str) -> bool:
        record = self.get(token)
        if record is None:
            return False
        return (
            record["status"] == "active"
            and verify_session_access(record["session_id"]).get("access_granted") is True
        )

    def list_active(self) -> list[dict[str, str]]:
        conn = get_db_connection()
        try:
            rows = conn.execute(
                "SELECT session_id, user_alias FROM sessions "
                "WHERE status = 'active' AND session_id LIKE 'LIVE-%' "
                "ORDER BY created_at DESC"
            ).fetchall()
            return [
                {"session_id": row["session_id"], "username": row["user_alias"]}
                for row in rows
            ]
        finally:
            conn.close()

    def revoke(self, token: str, performed_by: str = "Mock IdP logout") -> bool:
        record = self.get(token)
        if record is None:
            return False
        if record["status"] == "revoked":
            return not verify_session_access(record["session_id"]).get("access_granted", True)
        result = revoke_session_db(record["session_id"], performed_by=performed_by)
        return result.get("containment_verified") is True
