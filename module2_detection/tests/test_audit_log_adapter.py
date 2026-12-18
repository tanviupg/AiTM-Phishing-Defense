"""
Unit tests for IdP Audit Log Adapter (Real-World Read-Only Integration).
Verifies ingestion and normalization of enterprise audit logs (Entra ID, Okta).
"""

import unittest
from pathlib import Path
import tempfile
from unittest.mock import patch

from module2_detection.audit_log_adapter import IdPAuditLogAdapter
from integration.event_validation import validate_event
from module3_hardening import database

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "sample_idp_audit_logs"


class TestIdPAuditLogAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path_patch = patch.object(
            database,
            "DB_PATH",
            Path(self.temporary_directory.name) / "audit-adapter.sqlite3",
        )
        self.database_path_patch.start()
        database.init_db()
        self.adapter = IdPAuditLogAdapter()

    def tearDown(self) -> None:
        self.database_path_patch.stop()
        self.temporary_directory.cleanup()

    def test_parse_entra_id_benign_record(self) -> None:
        record = {
            "id": "test-benign-1",
            "createdDateTime": "2026-10-21T10:00:00Z",
            "userPrincipalName": "alice@contoso.com",
            "ipAddress": "198.51.100.10",
            "status": {"errorCode": 0},
            "deviceDetail": {"deviceId": "DEV-01", "operatingSystem": "Windows 11", "isCompliant": True},
            "tokenBindingStatus": "valid",
        }
        event = self.adapter.parse_entra_id_log(record)
        self.assertEqual(event["session_id"], "test-benign-1")
        self.assertEqual(event["auth_result"], "success")
        self.assertFalse(event["tls_anomaly"])
        self.assertFalse(event["replay_indicator"])
        self.assertIn("user_alias", event)
        self.assertNotIn("user_principal_name", event)
        self.assertTrue(validate_event(event))

    def test_ingest_and_evaluate_entra_id_sample_file(self) -> None:
        sample_file = DATA_DIR / "entra_id_audit_sample.json"
        self.assertTrue(sample_file.exists())

        results = self.adapter.evaluate_audit_log_file(sample_file)
        self.assertEqual(len(results), 2)

        # First entry is benign
        benign_res = results[0]["detection"]
        self.assertEqual(benign_res["composite_verdict"], "benign")

        # Second entry has proxy redirect loop and token binding failure -> flagged as suspicious!
        susp_res = results[1]["detection"]
        self.assertEqual(susp_res["composite_verdict"], "suspicious")
        self.assertGreaterEqual(susp_res["composite_risk_score"], 0.50)
        self.assertTrue(all(result["event_persisted"] for result in results))

        conn = database.get_db_connection()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)
        finally:
            conn.close()

    def test_audit_fixture_uses_current_database_rule_configuration(self) -> None:
        conn = database.get_db_connection()
        try:
            conn.execute(
                "UPDATE detection_rules SET enabled = 0 WHERE rule_id = 'DET-003'"
            )
            conn.commit()
        finally:
            conn.close()

        results = self.adapter.evaluate_audit_log_file(
            DATA_DIR / "entra_id_audit_sample.json"
        )
        self.assertEqual(results[1]["detection"]["composite_verdict"], "benign")


if __name__ == "__main__":
    unittest.main()
