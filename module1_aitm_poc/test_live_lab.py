"""
End-to-End Live Lab Test & Industrial Workflow Demonstration.
Demonstrates:
Generate events (Live Proxy) -> Detect suspicious activity (M2) -> Explain risk ->
Recommend defenses (M3) -> Display alerts -> Verify simulated containment.
"""

import http.client
import json
import os
import threading
import tempfile
import time
import uuid
import unittest
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from module1_aitm_poc import mock_idp
from module1_aitm_poc.mock_idp import (
    get_mock_credentials,
    is_valid_session,
    run_idp,
)
from module1_aitm_poc import lab_proxy
from module1_aitm_poc.lab_proxy import run_proxy, INTERCEPTED_LOOT
from module2_detection.detector import AiTMDetector
from module3_hardening.recommendation_engine import HardeningEngine
from module3_hardening.models import RiskLevel
from module3_hardening.event_ingestion import ingest_synthetic_event, process_synthetic_event
from module3_hardening import database


class TestLiveLabPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lab_environment = patch.dict(
            os.environ,
            {
                "AITM_ENV": "development",
                "AITM_MOCK_IDP_ENABLED": "1",
                "AITM_MOCK_IDP_USER": "synthetic@example.test",
                "AITM_MOCK_IDP_PASSWORD": "synthetic-lab-password",
                "AITM_MOCK_IDP_OTP": "654321",
            },
        )
        cls.lab_environment.start()
        cls.event_directory = tempfile.TemporaryDirectory()
        cls.database_directory = tempfile.TemporaryDirectory()
        cls.database_path_patch = patch.object(
            database, "DB_PATH", Path(cls.database_directory.name) / "live-lab.sqlite3"
        )
        cls.database_path_patch.start()
        INTERCEPTED_LOOT.clear()
        cls.output_directory_patch = patch.object(
            lab_proxy, "OUTPUT_DIR", Path(cls.event_directory.name)
        )
        cls.output_directory_patch.start()
        # Start Mock IdP on port 5001 in daemon thread
        cls.idp_thread = threading.Thread(target=run_idp, kwargs={"port": 5001}, daemon=True)
        cls.idp_thread.start()

        # Start Lab Proxy on port 5002 in daemon thread
        cls.proxy_thread = threading.Thread(target=run_proxy, kwargs={"port": 5002}, daemon=True)
        cls.proxy_thread.start()

        time.sleep(1.0)  # Allow sockets to bind

    @classmethod
    def tearDownClass(cls) -> None:
        for server in (lab_proxy.PROXY_SERVER, mock_idp.IDP_SERVER):
            if server is not None:
                server.shutdown()
        cls.proxy_thread.join(timeout=3)
        cls.idp_thread.join(timeout=3)
        cls.output_directory_patch.stop()
        cls.database_path_patch.stop()
        cls.database_directory.cleanup()
        cls.event_directory.cleanup()
        cls.lab_environment.stop()

    def test_complete_aitm_workflow_and_containment(self) -> None:
        print("\n" + "=" * 80)
        print("STAGE 1: SIMULATE VICTIM LOGIN THROUGH PROXY (Port 5002)")
        print("=" * 80)

        # 1. Step 1: User visits login page via proxy
        login_url = "http://127.0.0.1:5002/login"
        req = urllib.request.Request(login_url)
        with urllib.request.urlopen(req) as resp:
            content = resp.read().decode("utf-8")
            self.assertIn("AiTM REVERSE PROXY SIMULATION ACTIVE", content)
            self.assertIn("Lab Identity Provider", content)
            print("[+] Victim accessed login page through reverse proxy.")

        # 2. Step 2: User submits credentials to proxy
        username, password, otp = get_mock_credentials()
        login_data = urllib.parse.urlencode({
            "username": username,
            "password": password,
        }).encode("utf-8")

        post_req = urllib.request.Request(login_url, data=login_data, method="POST")
        with urllib.request.urlopen(post_req) as resp:
            mfa_page = resp.read().decode("utf-8")
            self.assertIn("Two-Factor Authentication", mfa_page)
            print("[+] Synthetic credentials relayed through the local proxy; MFA challenge received.")

        # Extract MFA state token from form
        state_marker = 'name="state" value="'
        state_idx = mfa_page.find(state_marker) + len(state_marker)
        mfa_state = mfa_page[state_idx:mfa_page.find('"', state_idx)]

        # 3. Step 3: User submits MFA OTP to proxy
        mfa_data = urllib.parse.urlencode({
            "state": mfa_state,
            "otp": otp,
        }).encode("utf-8")

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(NoRedirect)
        mfa_req = urllib.request.Request("http://127.0.0.1:5002/mfa", data=mfa_data, method="POST")

        try:
            mfa_resp = opener.open(mfa_req)
        except urllib.error.HTTPError as e:
            mfa_resp = e
        self.assertEqual(mfa_resp.code, 303)
        self.assertEqual(mfa_resp.headers.get("Location"), "/portal")

        # Check that proxy intercepted the Set-Cookie
        self.assertGreaterEqual(len(INTERCEPTED_LOOT), 1)
        latest_loot = INTERCEPTED_LOOT[-1]
        stolen_token = latest_loot["stolen_token_value"]
        self.assertTrue(stolen_token.startswith("LAB_AUTH_SESSION_"))
        print("[+] Proxy captured the synthetic session token (value redacted).")

        loot_req = urllib.request.Request("http://127.0.0.1:5002/api/loot")
        with urllib.request.urlopen(loot_req) as loot_resp:
            loot_body = loot_resp.read().decode("utf-8")
            self.assertNotIn(stolen_token, loot_body)
            self.assertIn("[redacted]", loot_body)
        sessions_req = urllib.request.Request("http://127.0.0.1:5001/api/active_sessions")
        with urllib.request.urlopen(sessions_req) as sessions_resp:
            sessions_body = sessions_resp.read().decode("utf-8")
            self.assertNotIn(stolen_token, sessions_body)
        session_id = latest_loot["session_id"]
        self.assertEqual(session_id, lab_proxy.SESSION_STORE.session_id_for_token(stolen_token))
        self.assertIn(session_id, sessions_body)

        # Verify stolen token works against genuine IdP on port 5001
        portal_req = urllib.request.Request("http://127.0.0.1:5001/portal")
        portal_req.add_header("Cookie", f"session_token={stolen_token}")
        with urllib.request.urlopen(portal_req) as portal_resp:
            portal_html = portal_resp.read().decode("utf-8")
            self.assertIn("ACTIVE SESSION", portal_html)
            self.assertIn("Enterprise Cloud Portal", portal_html)
            self.assertNotIn(stolen_token, portal_html)
            print("[+] Synthetic session-cookie reuse accessed the mock portal before revocation.")

        # 4. Step 4: DETECTION (Module 2 - Devyani)
        print("\n" + "=" * 80)
        print("STAGE 2: RUN DETECTION ENGINE (Module 2)")
        print("=" * 80)

        live_event_paths = list(Path(lab_proxy.OUTPUT_DIR).glob("live_intercepted_event_*.json"))
        self.assertEqual(len(live_event_paths), 1)
        live_event = json.loads(live_event_paths[0].read_text(encoding="utf-8"))
        self.assertNotIn("stolen_token", live_event)
        self.assertNotIn(stolen_token, json.dumps(live_event))
        self.assertEqual(live_event["session_id"], session_id)
        self.assertEqual(live_event["auth_result"], "success")
        self.assertEqual(live_event["redirect_count"], 1)
        self.assertEqual(live_event["redirect_chain"], ["127.0.0.1:5001"])
        self.assertEqual(
            live_event["observed_redirect_destinations"],
            ["http://127.0.0.1:5001/portal"],
        )
        self.assertFalse(live_event["tls_anomaly"])
        self.assertFalse(live_event["replay_indicator"])
        provenance = live_event["telemetry_provenance"]
        self.assertEqual(provenance["transport_protocol"], "http")
        self.assertIn("redirect_count", provenance["observed_fields"])
        self.assertIn("scenario", provenance["simulated_fields"])
        self.assertIn("tls_anomaly", provenance["not_observed_fields"])
        self.assertIn("replay_indicator", provenance["not_observed_fields"])

        detector = AiTMDetector()
        actual_evaluation = process_synthetic_event(live_event, detector=detector, persist=False)
        observed_detection = actual_evaluation["detection"]
        self.assertEqual(observed_detection["composite_verdict"], "benign")
        self.assertEqual(observed_detection["composite_risk_score"], 0.0)
        self.assertEqual(actual_evaluation["risk"]["score_out_of_100"], 0)
        print(f"[+] Observed login result: {observed_detection['composite_verdict'].upper()}")
        print(f"[+] Observed login score: {observed_detection['composite_risk_score']} / 1.00")
        print(f"[+] Observed login indicators: {observed_detection['all_triggered_indicators']}")

        simulated_detection_event = dict(live_event)
        simulated_detection_event.update({
            "event_id": f"EVT-{uuid.uuid4().hex}",
            "scenario": "suspicious_simulation",
            "redirect_count": 4,
            "redirect_chain": [
                "client-browser.local",
                "lab-proxy.local:5002",
                "mock-idp.local:5001",
                "lab-proxy.local:5002",
            ],
        })
        simulated_provenance = dict(provenance)
        simulated_provenance["observed_fields"] = [
            field for field in provenance["observed_fields"]
            if field not in {"redirect_count", "redirect_chain"}
        ]
        simulated_provenance["simulated_fields"] = [
            *provenance["simulated_fields"],
            "redirect_count",
            "redirect_chain",
        ]
        simulated_detection_event["telemetry_provenance"] = simulated_provenance
        simulated_evaluation = process_synthetic_event(
            simulated_detection_event,
            detector=detector,
            persist=False,
        )
        detection_result = simulated_evaluation["detection"]
        self.assertEqual(detection_result["composite_verdict"], "suspicious")
        self.assertGreaterEqual(detection_result["composite_risk_score"], 0.50)
        self.assertEqual(
            simulated_evaluation["risk"]["variables"]["E"],
            1,
        )
        self.assertEqual(simulated_evaluation["risk"]["score_out_of_100"], 15)
        print(f"[+] Simulated fixture result: {detection_result['composite_verdict'].upper()}")
        print(f"[+] Simulated fixture score: {detection_result['composite_risk_score']} / 1.00")
        print(f"[+] Simulated fixture indicators: {detection_result['all_triggered_indicators']}")

        # 5. Step 5: HARDENING & DEFENSE (Module 3 - Vaishnavi)
        print("\n" + "=" * 80)
        print("STAGE 3: GENERATE HARDENING & CONTAINMENT PLAYBOOK (Module 3)")
        print("=" * 80)

        engine = HardeningEngine()
        hardening_plan = engine.evaluate_detection(detection_result)
        self.assertEqual(hardening_plan.input_risk_level, RiskLevel.HIGH)
        print(f"[+] Hardening Tier: {hardening_plan.input_risk_level.value}")
        print(f"[+] Recommendations: {hardening_plan.primary_recommendations}")

        # 6. Step 6: Module 3 RBAC containment and shared-store verification
        print("\n" + "=" * 80)
        print("STAGE 4: EXECUTE & VERIFY SIMULATED CONTAINMENT")
        print("=" * 80)

        # The dashboard/API and mock protected resource use the same SQLite session row.
        database.create_auth_user("live-lab-operator", "synthetic-operator-password", role="operator")
        from module3_hardening.api import app

        with TestClient(app, base_url="http://localhost:8000") as api_client:
            login = api_client.post(
                "/api/auth/login",
                json={
                    "username": "live-lab-operator",
                    "password": "synthetic-operator-password",
                },
            )
            self.assertEqual(login.status_code, 200)
            csrf = api_client.get("/api/auth/csrf").json()["csrf_token"]
            api_client.headers.update({"X-CSRF-Token": csrf})

            event_rows = api_client.get("/api/v1/events").json()
            persisted_live_event = next(
                event for event in event_rows if event["event_id"] == live_event["event_id"]
            )
            self.assertEqual(persisted_live_event["session_id"], session_id)
            self.assertEqual(
                persisted_live_event["raw_json"]["observed_redirect_destinations"],
                live_event["observed_redirect_destinations"],
            )
            self.assertNotIn(stolen_token, json.dumps(persisted_live_event))
            before_summary = api_client.get("/api/v1/dashboard/summary").json()
            detection_ingest = ingest_synthetic_event(simulated_detection_event)
            self.assertEqual(detection_ingest["detection"]["composite_verdict"], "suspicious")
            self.assertEqual(
                detection_ingest["detection"]["composite_risk_score"],
                detection_result["composite_risk_score"],
            )
            self.assertEqual(
                detection_ingest["risk"]["variables"],
                simulated_evaluation["risk"]["variables"],
            )
            self.assertEqual(detection_ingest["event"]["session_id"], session_id)
            after_event_rows = api_client.get("/api/v1/events").json()
            after_summary = api_client.get("/api/v1/dashboard/summary").json()
            self.assertEqual(len(after_event_rows), len(event_rows) + 1)
            self.assertEqual(
                after_summary["summary_cards"]["events_processed"],
                before_summary["summary_cards"]["events_processed"] + 1,
            )
            incident_rows = api_client.get("/api/v1/incidents").json()
            matching_incident = next(
                incident for incident in incident_rows if incident["session_id"] == session_id
            )
            self.assertEqual(matching_incident["incident_id"], detection_ingest["incident_id"])
            self.assertEqual(
                api_client.get("/api/v1/sessions").status_code,
                200,
            )
            self.assertEqual(
                api_client.post(f"/api/v1/sessions/{session_id}/test_access").json()["status_code"],
                200,
            )
            self.assertEqual(
                after_summary["summary_cards"]["active_incidents"],
                before_summary["summary_cards"]["active_incidents"] + 1,
            )
            self.assertTrue(is_valid_session(stolen_token))
            revoke_response = api_client.post(
                f"/api/v1/sessions/{session_id}/revoke",
                json={"performed_by": "spoofed-operator"},
            )
            self.assertEqual(revoke_response.status_code, 200)
            self.assertNotEqual(
                api_client.get("/api/v1/containment/audit").json()[0]["performed_by"],
                "spoofed-operator",
            )
            self.assertEqual(
                api_client.get(f"/api/v1/incidents/{matching_incident['incident_id']}").json()["session_current_status"],
                "revoked",
            )
            print("[+] Module 3 revoked the shared synthetic session; audit actor came from authentication.")

        # Test replay again with the revoked token: MUST BE 401 UNAUTHORIZED
        try:
            with urllib.request.urlopen(portal_req) as portal_resp2:
                self.fail("Expected 401 Unauthorized after session revocation")
        except urllib.error.HTTPError as err:
            self.assertEqual(err.code, 401)
            self.assertFalse(is_valid_session(stolen_token))
            print("[+] CONTAINMENT VERIFIED: mock portal rejected the revoked synthetic session with HTTP 401.")

        print("\n" + "=" * 80)
        print("COMPLETE INDUSTRIAL WORKFLOW VERIFIED SUCCESSFULLY!")
        print("=" * 80 + "\n")


if __name__ == "__main__":
    unittest.main()
