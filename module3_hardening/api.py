"""
AiTM Sentinel - Comprehensive Defense & Hardening REST API (Module 3 & System Core).
Exposes endpoints for the entire 8-Screen Web SOC Architecture:
- Screen 01: Command Centre (/api/v1/dashboard/summary)
- Screen 02: Detection Lab (/api/v1/lab/scenarios, /api/v1/lab/scenarios/{id}/run, /api/v1/lab/reset)
- Screen 03: Event Explorer (/api/v1/events)
- Screen 04: Incident Investigation (/api/v1/incidents, /api/v1/incidents/{id}, /api/v1/incidents/{id}/export)
- Screen 05: Session Management (/api/v1/sessions, /api/v1/sessions/{id}/revoke, /api/v1/sessions/{id}/test_access)
- Screen 06: Detection Rules (/api/v1/rules, /api/v1/rules/{id})
- Screen 07: Security Hardening (/api/v1/hardening/checklist, /api/v1/hardening/checklist/{id})
- Screen 08: User Training & Certification (/api/v1/training/modules, /api/v1/training/quiz/verify)
"""

import sys
from typing import Any, Optional
from contextlib import asynccontextmanager
import json
import os
import ipaddress
import logging
import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from fastapi import FastAPI, HTTPException, Body, Query, Depends, Request
    from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False

from module3_hardening.recommendation_engine import HardeningEngine
from module3_hardening.hardening_checklist import HardeningChecklist
from module3_hardening.auth_defense import AuthDefenseKnowledgeBase
from module3_hardening.database import (
    get_db_connection, record_event, record_incident,
    record_session, revoke_session_db, verify_session_access,
    reset_test_data, init_db, get_detection_rule_configuration
)
from module3_hardening.database import (authenticate_user, create_auth_session,
    validate_auth_session, revoke_auth_session, verify_auth_csrf,
    login_is_throttled, record_login_failure, clear_login_failures)
from module3_hardening.training_quiz import LESSONS, QUIZ_QUESTIONS, evaluate_quiz_submission
from module3_hardening.lab_scenarios import LAB_SCENARIOS, list_scenarios, run_lab_scenario
from module3_hardening.event_ingestion import (
    ingest_synthetic_event,
    process_synthetic_event,
)
from integration.event_validation import get_field_provenance, get_signal_provenance

# Optional imports from Module 2 for unified pipeline evaluation
try:
    from module2_detection.detector import AiTMDetector
    from module2_detection.session_tracker import SessionTracker
    from module2_detection.tls_analyzer import TLSAnalyzer
    MODULE2_AVAILABLE = True
except ImportError:
    MODULE2_AVAILABLE = False

engine = HardeningEngine()
checklist = HardeningChecklist()
kb = AuthDefenseKnowledgeBase()

if MODULE2_AVAILABLE:
    shared_detector = AiTMDetector()
    shared_session_tracker = SessionTracker()
    shared_tls_analyzer = TLSAnalyzer()
else:
    shared_detector = None
    shared_session_tracker = None
    shared_tls_analyzer = None


def get_recommendations_for_event(detection_result: dict[str, Any]) -> dict[str, Any]:
    """Direct Python interface to evaluate detection result and return defense plan dictionary."""
    plan = engine.evaluate_detection(detection_result)
    return plan.to_dict()


def get_hardening_checklist_data() -> dict[str, Any]:
    """Direct Python interface to retrieve the machine-readable hardening checklist."""
    return checklist.to_dict()


def get_auth_methods_matrix() -> list[dict[str, Any]]:
    """Direct Python interface to retrieve the authentication methods comparison."""
    return [p.to_dict() for p in kb.get_all_profiles()]


if FASTAPI_AVAILABLE:
    AUTH_COOKIE = "aitm_auth_session"
    CSRF_COOKIE = "aitm_csrf_token"
    CSRF_HEADER = "X-CSRF-Token"
    AUTH_SESSION_SECONDS = 3600
    AUTH_ENV = os.environ.get("AITM_ENV", "production").strip().lower()
    if AUTH_ENV not in {"production", "prod", "development", "dev", "local"}:
        raise RuntimeError("AITM_ENV must be production or development")
    DEVELOPMENT_MODE = AUTH_ENV in {"development", "dev", "local"}
    PUBLIC_ORIGIN = os.environ.get("AITM_PUBLIC_ORIGIN", "").rstrip("/")
    DEVELOPMENT_ORIGIN_DEFAULTED = DEVELOPMENT_MODE and not PUBLIC_ORIGIN
    if DEVELOPMENT_MODE:
        PUBLIC_ORIGIN = PUBLIC_ORIGIN or "http://localhost:8000"
    else:
        parsed_origin = urlsplit(PUBLIC_ORIGIN)
        try:
            parsed_origin.port
        except ValueError as exc:
            raise RuntimeError("AITM_PUBLIC_ORIGIN must be a valid HTTPS origin") from exc
        if (
            parsed_origin.scheme != "https"
            or not parsed_origin.hostname
            or parsed_origin.username is not None
            or parsed_origin.password is not None
            or parsed_origin.path not in ("", "/")
            or parsed_origin.query
            or parsed_origin.fragment
        ):
            raise RuntimeError(
                "Production requires AITM_PUBLIC_ORIGIN set to the trusted https:// application origin"
            )
    LOGIN_FAILURE_LIMIT = int(os.environ.get("AITM_LOGIN_FAILURE_LIMIT", "5"))
    LOGIN_COOLDOWN_SECONDS = int(os.environ.get("AITM_LOGIN_COOLDOWN_SECONDS", "300"))
    if LOGIN_FAILURE_LIMIT < 1 or LOGIN_COOLDOWN_SECONDS < 1:
        raise RuntimeError("Login throttling limits must be positive integers")

    def require_operator(request: Request) -> dict[str, Any]:
        user = require_auth_session(request)
        if user.get("role") not in {"operator", "admin"}:
            raise HTTPException(status_code=403, detail="Operator role required")
        return user

    def require_admin(request: Request) -> dict[str, Any]:
        user = require_auth_session(request)
        if user.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Administrator role required")
        return user

    def require_auth_session(request: Request) -> dict[str, Any]:
        token = request.cookies.get(AUTH_COOKIE)
        user = validate_auth_session(token) if token else None
        if user is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        request.state.auth_token = token
        return user

    def login_origin_is_allowed(origin: Optional[str]) -> bool:
        if not origin:
            return DEVELOPMENT_MODE
        if origin.rstrip("/") == PUBLIC_ORIGIN:
            return True
        if not DEVELOPMENT_ORIGIN_DEFAULTED:
            return False
        try:
            parsed_origin = urlsplit(origin)
            configured_origin = urlsplit(PUBLIC_ORIGIN)
            origin_port = parsed_origin.port
            configured_port = configured_origin.port
        except ValueError:
            return False
        if (
            parsed_origin.scheme != configured_origin.scheme
            or origin_port != configured_port
            or parsed_origin.username is not None
            or parsed_origin.password is not None
            or parsed_origin.path not in ("", "/")
            or parsed_origin.query
            or parsed_origin.fragment
            or not parsed_origin.hostname
        ):
            return False
        hostname = parsed_origin.hostname.lower()
        if hostname == "localhost":
            return True
        try:
            return ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            return False

    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; base-uri 'self'; object-src 'none'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
        return response

    @asynccontextmanager
    async def app_lifespan(_: FastAPI):
        init_db()
        yield

    app = FastAPI(
        title="AiTM Sentinel - Defensive Detection & Response Platform",
        description="Comprehensive REST API for DeepCytes Fellowship Track H (Adversary-in-the-Middle Phishing Defense)",
        version="2.0.0",
        lifespan=app_lifespan,
    )

    @app.middleware("http")
    async def authentication_and_csrf_middleware(request: Request, call_next):
        path = request.url.path
        is_loopback_health_probe = False
        if path == "/api/defense/health" and request.client is not None:
            try:
                is_loopback_health_probe = ipaddress.ip_address(
                    request.client.host
                ).is_loopback
            except ValueError:
                is_loopback_health_probe = False
        if (
            not DEVELOPMENT_MODE
            and request.url.scheme != "https"
            and not is_loopback_health_probe
        ):
            from fastapi.responses import RedirectResponse
            target = PUBLIC_ORIGIN + request.url.path
            if request.url.query:
                target += "?" + request.url.query
            return add_security_headers(RedirectResponse(target, status_code=308))
        public = path in {"/api/defense/health", "/api/auth/login", "/login"}
        if not public:
            token = request.cookies.get(AUTH_COOKIE)
            user = validate_auth_session(token) if token else None
            if user is None:
                if path.startswith("/api/"):
                    return add_security_headers(
                        JSONResponse({"detail": "Authentication required"}, status_code=401)
                    )
                if path == "/":
                    from fastapi.responses import RedirectResponse
                    return add_security_headers(RedirectResponse("/login", status_code=303))
            else:
                request.state.auth_token = token
                if request.method not in {"GET", "HEAD", "OPTIONS"}:
                    csrf = request.headers.get(CSRF_HEADER)
                    if not verify_auth_csrf(token, csrf or ""):
                        return add_security_headers(
                            JSONResponse({"detail": "CSRF token missing or invalid"}, status_code=403)
                        )
        response = await call_next(request)
        if not DEVELOPMENT_MODE and request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return add_security_headers(response)

    @app.post("/api/auth/login")
    def login(request: Request, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        origin = request.headers.get("origin")
        if not login_origin_is_allowed(origin):
            raise HTTPException(status_code=403, detail="Login origin rejected")
        username = payload.get("username")
        password = payload.get("password")
        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or len(username) > 254
            or len(password) > 1024
        ):
            raise HTTPException(status_code=422, detail="Invalid username or password")
        source_ip = request.client.host if request.client else "unknown"
        if login_is_throttled(source_ip, username if isinstance(username, str) else "", LOGIN_FAILURE_LIMIT, LOGIN_COOLDOWN_SECONDS):
            raise HTTPException(status_code=401, detail="Invalid username or password")
        user = authenticate_user(username, password)
        if user is None:
            record_login_failure(source_ip, username if isinstance(username, str) else "", LOGIN_FAILURE_LIMIT, LOGIN_COOLDOWN_SECONDS)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        clear_login_failures(source_ip, username)
        session = create_auth_session(user["user_id"], AUTH_SESSION_SECONDS)
        if session is None:
            raise HTTPException(status_code=401, detail="Invalid username or password")
        is_https = not DEVELOPMENT_MODE
        response = JSONResponse({"user": user})
        response.set_cookie(AUTH_COOKIE, session["session_token"], httponly=True,
            secure=is_https, samesite="lax", path="/", max_age=AUTH_SESSION_SECONDS)
        response.set_cookie(CSRF_COOKIE, session["csrf_token"], httponly=False,
            secure=is_https, samesite="lax", path="/", max_age=AUTH_SESSION_SECONDS)
        return response

    @app.post("/api/auth/logout", dependencies=[Depends(require_auth_session)])
    def logout(request: Request) -> JSONResponse:
        token = request.cookies.get(AUTH_COOKIE)
        if token:
            revoke_auth_session(token)
        response = JSONResponse({"status": "logged_out"})
        is_https = not DEVELOPMENT_MODE
        response.delete_cookie(AUTH_COOKIE, path="/", secure=is_https,
            httponly=True, samesite="lax")
        response.delete_cookie(CSRF_COOKIE, path="/", secure=is_https,
            httponly=False, samesite="lax")
        return response

    @app.get("/api/auth/csrf")
    def get_csrf_token(request: Request) -> dict[str, str]:
        token = request.cookies.get(AUTH_COOKIE)
        csrf = request.cookies.get(CSRF_COOKIE)
        if not token or not csrf or not verify_auth_csrf(token, csrf):
            raise HTTPException(status_code=401, detail="Authentication required")
        return {"csrf_token": csrf}

    @app.get("/login", response_class=HTMLResponse)
    def login_page() -> HTMLResponse:
        return HTMLResponse("""<!doctype html><html><meta charset='utf-8'><title>AiTM Sentinel Login</title>
<body style='font:16px sans-serif;max-width:360px;margin:10vh auto'><h1>AiTM Sentinel</h1>
<form id='f'><label>Username <input name='username' required></label><p><label>Password <input name='password' type='password' required></label></p>
<button>Sign in</button><p id='e' role='alert'></p></form><script>
f.onsubmit=async e=>{e.preventDefault();const d=Object.fromEntries(new FormData(f));const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});if(r.ok)location.href='/';else document.getElementById('e').textContent='Sign-in failed.'};
</script></body></html>""")


# Dashboard and API use the same origin.
# CORS is unnecessary for the current deployment.


    # =========================================================================
    # SYSTEM & DASHBOARD UI ROOT
    # =========================================================================

    @app.get("/api/defense/health")
    def health_check() -> dict[str, Any]:
        """Check API readiness and availability of the initialized SQLite schema."""
        required_tables = {
            "events",
            "incidents",
            "sessions",
            "containment_audit_log",
            "detection_rules",
            "auth_users",
            "auth_sessions",
            "auth_login_throttle",
        }
        required_columns = {
            "events": {
                "event_id", "timestamp", "session_id", "user_alias", "scenario",
                "auth_result", "redirect_count", "redirect_chain", "tls_anomaly",
                "replay_indicator", "source_ip", "device_id", "severity", "raw_json",
                "created_at",
            },
            "incidents": {
                "incident_id", "session_id", "title", "severity", "risk_score",
                "risk_level", "status", "user_alias", "scenario", "signals_json",
                "formula_breakdown_json", "recommendations_json", "created_at", "updated_at",
            },
            "sessions": {
                "session_id", "user_alias", "client_context", "source_ip", "status",
                "replay_indicator", "scenario", "created_at", "revoked_at",
            },
            "containment_audit_log": {
                "id", "timestamp", "session_id", "action", "performed_by", "status",
                "details",
            },
            "detection_rules": {
                "rule_id", "name", "description", "severity", "weight", "enabled",
                "condition_desc", "last_tested", "threshold",
            },
            "auth_users": {
                "user_id", "username", "password_hash", "role", "created_at", "is_active",
            },
            "auth_sessions": {
                "session_id", "user_id", "token_hash", "csrf_token_hash", "created_at",
                "expires_at", "revoked_at",
            },
            "auth_login_throttle": {
                "source_key", "username_key", "failures", "window_started", "blocked_until",
            },
        }
        try:
            conn = get_db_connection(read_only=True)
            try:
                available_tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                available_columns = {}
                for table_name in required_tables & available_tables:
                    available_columns[table_name] = {
                        row["name"]
                        for row in conn.execute(
                            f'PRAGMA table_info("{table_name}")'
                        ).fetchall()
                    }
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise HTTPException(
                status_code=503, detail="Application database is not ready"
            ) from exc
        if (
            not required_tables.issubset(available_tables)
            or any(
                not columns.issubset(available_columns.get(table_name, set()))
                for table_name, columns in required_columns.items()
            )
        ):
            raise HTTPException(
                status_code=503, detail="Application database is not ready"
            )
        return {
            "status": "healthy",
            "checks": {"database": "ready"},
            "readiness_scope": (
                "API response and required SQLite schema only; detection, ingestion, "
                "incident creation, and containment are not tested"
            ),
            "platform": "AiTM Sentinel Defensive Platform",
            "fellowship_track": "Track H: Adversary-in-the-Middle (AiTM) Phishing Defense",
            "environment": "ISOLATED_LAB",
            "telemetry_type": "Synthetic & Controlled Relay Telemetry",
            "module_1": "Synthetic lab proxy and event-generation components; not tested by this endpoint",
            "module_2": "Detection and risk-scoring components; behavior not tested by this endpoint",
            "module_3": (
                "Authentication, RBAC, and synthetic session-containment components; containment "
                "is not tested by this endpoint. WebAuthn/FIDO2, DPoP/mTLS, CAE, and "
                "managed-device integrations are not implemented"
            ),
            "module_4": "SOC dashboard and educational training; not tested by this endpoint",
        }

    @app.get("/", response_class=HTMLResponse, dependencies=[Depends(require_auth_session)])
    def get_dashboard() -> HTMLResponse:
        """Serves the interactive SOC Detection & Hardening Web UI."""
        dashboard_path = Path(__file__).parent / "static" / "dashboard.html"
        if not dashboard_path.exists():
            return HTMLResponse("<h2>Dashboard HTML not found.</h2>", status_code=404)
        return HTMLResponse(content=dashboard_path.read_text(encoding="utf-8"))

    # =========================================================================
    # SCREEN 01: COMMAND CENTRE (/api/v1/dashboard/summary)
    # =========================================================================

    @app.get("/api/v1/dashboard/summary")
    def get_dashboard_summary(
        current_user: dict[str, Any] = Depends(require_auth_session),
    ) -> dict[str, Any]:
        """
        Screen 01: Query live SQLite metrics and persisted incident formula signals.
        """
        conn = get_db_connection()
        try:
            c = conn.cursor()
            events_processed = c.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]
            active_incidents = c.execute(
                "SELECT COUNT(*) FROM incidents WHERE status IN ('Open', 'Investigating')"
            ).fetchone()[0]
            total_incidents = c.execute(
                "SELECT COUNT(*) FROM incidents"
            ).fetchone()[0]
            suspicious_sessions = c.execute(
                "SELECT COUNT(DISTINCT session_id) FROM incidents"
            ).fetchone()[0]
            contained_sessions = c.execute(
                "SELECT COUNT(*) FROM sessions WHERE status = 'revoked'"
            ).fetchone()[0]
            recent_incidents = [
                dict(row)
                for row in c.execute("""
                    SELECT incident_id, title, severity, risk_score, risk_level, status,
                           user_alias, scenario, created_at
                    FROM incidents
                    ORDER BY created_at DESC LIMIT 6
                """).fetchall()
            ]

            signal_counts = {signal: 0 for signal in ("D", "C", "S", "E", "A")}
            signal_incident_count = 0
            for row in c.execute(
                "SELECT formula_breakdown_json FROM incidents"
            ).fetchall():
                formula = json.loads(row["formula_breakdown_json"])
                variables = formula.get("variables") if isinstance(formula, dict) else None
                if not isinstance(variables, dict) or not all(
                    signal in variables
                    and type(variables[signal]) in (bool, int)
                    and variables[signal] in (0, 1)
                    for signal in signal_counts
                ):
                    continue
                signal_incident_count += 1
                for signal in signal_counts:
                    signal_counts[signal] += int(bool(variables[signal]))
        finally:
            conn.close()

        signal_percentages = {
            signal: round(count / signal_incident_count * 100, 1)
            if signal_incident_count
            else 0
            for signal, count in signal_counts.items()
        }

        return {
            "environment": "ISOLATED LAB",
            "current_user": {"role": current_user["role"]},
            "telemetry_source": "Controlled Mock IdP & Synthetic Relay Telemetry",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "summary_cards": {
                "active_incidents": active_incidents,
                "active_alerts": active_incidents,
                "events_processed": events_processed,
                "suspicious_sessions": suspicious_sessions,
                "contained_sessions": contained_sessions,
                "revoked_sessions": contained_sessions,
                "total_incidents": total_incidents,
            },
            "detection_breakdown": {
                "basis": "incidents_with_stored_formula_variables",
                "basis_count": signal_incident_count,
                "counts": signal_counts,
                "percentages": signal_percentages,
            },
            "recent_incidents": recent_incidents,
        }

    # =========================================================================
    # SCREEN 02: DETECTION LAB (/api/v1/lab/*)
    # =========================================================================

    @app.get("/api/v1/lab/scenarios", dependencies=[Depends(require_auth_session)])
    def get_lab_scenarios() -> list[dict[str, Any]]:
        """Screen 02: List all 6 controlled test scenarios."""
        return list_scenarios()

    @app.post("/api/v1/lab/scenarios/{scenario_id}/run", dependencies=[Depends(require_operator)])
    def execute_lab_scenario(scenario_id: str) -> dict[str, Any]:
        """
        Screen 02: Run a controlled lab scenario end-to-end:
        Generates synthetic telemetry -> Evaluates M2 detection & R formula -> Generates M3 plan ->
        Logs to SQLite -> Evaluates whether observed matched expected.
        """
        try:
            if not MODULE2_AVAILABLE or shared_detector is None:
                raise HTTPException(status_code=503, detail="Detection engine is unavailable")
            return run_lab_scenario(
                scenario_id=scenario_id,
                detector=shared_detector,
                hardening_engine=engine,
                session_tracker=SessionTracker() if MODULE2_AVAILABLE else None,
                tls_analyzer=shared_tls_analyzer,
                rule_configuration=get_detection_rule_configuration(),
            )
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except HTTPException:
            raise
        except Exception:
            logging.getLogger(__name__).exception("Lab scenario execution failed")
            raise HTTPException(status_code=500, detail="Scenario execution failed")

    @app.post("/api/v1/lab/reset", dependencies=[Depends(require_admin)])
    def reset_lab_telemetry() -> dict[str, Any]:
        """Screen 02: Resets isolated lab database to clean baseline."""
        result = reset_test_data()
        if shared_session_tracker is not None:
            shared_session_tracker.reset()
        return result

    # =========================================================================
    # SCREEN 03: EVENT EXPLORER (/api/v1/events)
    # =========================================================================

    @app.get("/api/v1/events", dependencies=[Depends(require_auth_session)])
    def get_explorer_events(
        severity: Optional[str] = Query(default=None, max_length=32),
        scenario: Optional[str] = Query(default=None, max_length=128),
        search: Optional[str] = Query(default=None, max_length=128),
        limit: int = Query(default=50, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        """
        Screen 03: Event Explorer.
        Query normalized security events with filtering by severity, scenario, and text search.
        """
        conn = get_db_connection()
        c = conn.cursor()

        query = "SELECT * FROM events WHERE 1=1"
        params: list[Any] = []

        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if scenario:
            query += " AND scenario = ?"
            params.append(scenario)
        if search:
            query += " AND (event_id LIKE ? OR session_id LIKE ? OR user_alias LIKE ?)"
            term = f"%{search}%"
            params.extend([term, term, term])

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        c.execute(query, params)
        rows = c.fetchall()
        conn.close()

        results = []
        for r in rows:
            d = dict(r)
            d["redirect_chain"] = json.loads(d["redirect_chain"]) if d["redirect_chain"] else []
            d["raw_json"] = json.loads(d["raw_json"]) if d["raw_json"] else {}
            d["signal_provenance"] = get_signal_provenance(d["raw_json"])
            results.append(d)
        return results

    @app.post("/api/v1/events/ingest", dependencies=[Depends(require_operator)])
    def ingest_event_endpoint(event: dict[str, Any] = Body(...)) -> dict[str, Any]:
        """Validate, detect, score, and persist one synthetic lab event."""
        try:
            if not MODULE2_AVAILABLE or shared_detector is None:
                raise HTTPException(status_code=503, detail="Detection engine is unavailable")
            return ingest_synthetic_event(
                event,
                detector=shared_detector,
                session_tracker=shared_session_tracker,
                tls_analyzer=shared_tls_analyzer,
                hardening_engine=engine,
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except HTTPException:
            raise
        except Exception:
            logging.getLogger(__name__).exception("Synthetic event ingestion failed")
            raise HTTPException(status_code=500, detail="Synthetic event ingestion failed")

    # =========================================================================
    # SCREEN 04: INCIDENT INVESTIGATION (/api/v1/incidents/*)
    # =========================================================================

    @app.get("/api/v1/incidents", dependencies=[Depends(require_auth_session)])
    def list_incidents(status: Optional[str] = None) -> list[dict[str, Any]]:
        """Screen 04: List all flagged security incidents."""
        conn = get_db_connection()
        c = conn.cursor()
        if status:
            c.execute("SELECT * FROM incidents WHERE status = ? ORDER BY created_at DESC", (status,))
        else:
            c.execute("SELECT * FROM incidents ORDER BY created_at DESC")
        rows = c.fetchall()
        conn.close()

        results = []
        for r in rows:
            d = dict(r)
            d["signals"] = json.loads(d["signals_json"]) if d.get("signals_json") else {}
            d["formula_breakdown"] = json.loads(d["formula_breakdown_json"]) if d.get("formula_breakdown_json") else {}
            d["recommendations"] = json.loads(d["recommendations_json"]) if d.get("recommendations_json") else []
            results.append(d)
        return results

    @app.get("/api/v1/incidents/{incident_id}", dependencies=[Depends(require_auth_session)])
    def get_incident_details(incident_id: str) -> dict[str, Any]:
        """Screen 04: Retrieve deep incident triage details, signals, formula breakdown, and timeline."""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        row = c.fetchone()

        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")

        incident = dict(row)
        incident["signals"] = json.loads(incident["signals_json"]) if incident.get("signals_json") else {}
        incident["formula_breakdown"] = json.loads(incident["formula_breakdown_json"]) if incident.get("formula_breakdown_json") else {}
        incident["recommendations"] = json.loads(incident["recommendations_json"]) if incident.get("recommendations_json") else []

        # Fetch associated events for chronological timeline
        c.execute("SELECT * FROM events WHERE session_id = ? ORDER BY timestamp ASC", (incident["session_id"],))
        event_rows = c.fetchall()
        timeline = []
        for er in event_rows:
            ed = dict(er)
            raw_event = json.loads(ed["raw_json"]) if ed.get("raw_json") else {}
            tls_provenance = get_field_provenance(raw_event, "tls_anomaly")
            replay_provenance = get_field_provenance(raw_event, "replay_indicator")
            redirect_provenance = get_field_provenance(raw_event, "redirect_count")
            tls_value = "anomaly indicator" if ed["tls_anomaly"] else "no anomaly flag"
            replay_value = "indicator supplied" if ed["replay_indicator"] else "no indicator flag"
            timeline.append({
                "event_id": ed["event_id"],
                "timestamp": ed["timestamp"],
                "stage": "Initial Phishing Inbound / Redirect" if ed["redirect_count"] > 1 else "Authentication Sign-in",
                "details": (
                    f"{redirect_provenance['label']} redirect count: {ed['redirect_count']} hops "
                    f"from {ed['source_ip']}; {tls_provenance['label']} TLS {tls_value}; "
                    f"{replay_provenance['label']} replay {replay_value}."
                ),
                "signal_provenance": get_signal_provenance(raw_event),
                "raw_event": raw_event,
            })

        # Add simulated replay step to timeline if replay indicator is set
        if incident["signals"].get("replay_indicator"):
            replay_provenance = incident["formula_breakdown"].get(
                "formula_signal_provenance", {}
            ).get("S", {
                "label": "Unverified replay-related claim; token reuse is not verified"
            })
            timeline.append({
                "timestamp": incident["updated_at"],
                "stage": "Replay-related heuristic",
                "details": replay_provenance["label"],
                "signal_provenance": incident["formula_breakdown"].get(
                    "formula_signal_provenance", {}
                ).get("S", {"status": "unverified"}),
            })

        incident["timeline"] = timeline

        # Check if session is currently revoked
        c.execute("SELECT status FROM sessions WHERE session_id = ?", (incident["session_id"],))
        sess_row = c.fetchone()
        incident["session_current_status"] = sess_row["status"] if sess_row else "unknown"

        conn.close()
        return incident

    @app.patch("/api/v1/incidents/{incident_id}/status", dependencies=[Depends(require_operator)])
    def update_incident_status(incident_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        """Screen 04: Update incident triage status (Open, Investigating, Contained, Resolved)."""
        new_status = payload.get("status")
        if not isinstance(new_status, str) or new_status not in {
            "Open", "Investigating", "Contained", "Resolved"
        }:
            raise HTTPException(status_code=422, detail="Invalid incident status")

        conn = get_db_connection()
        c = conn.cursor()
        now_iso = datetime.now(timezone.utc).isoformat()
        c.execute("UPDATE incidents SET status = ?, updated_at = ? WHERE incident_id = ?", (new_status, now_iso, incident_id))
        if c.rowcount == 0:
            conn.close()
            raise HTTPException(status_code=404, detail="Incident not found")
        conn.commit()
        conn.close()
        return {"incident_id": incident_id, "new_status": new_status, "updated_at": now_iso}

    @app.get("/api/v1/incidents/{incident_id}/export", response_class=PlainTextResponse, dependencies=[Depends(require_auth_session)])
    def export_incident_dossier(incident_id: str) -> str:
        """Screen 04: Exports a ready-to-print Markdown Forensic Incident Dossier for SOC handoff."""
        details = get_incident_details(incident_id)
        signals = details.get("signals", {})
        fb = details.get("formula_breakdown", {})
        recs = details.get("recommendations", [])

        md = f"""# AiTM Sentinel - Security Incident Triage Dossier
**Incident ID**: {details['incident_id']}
**Generated**: {datetime.now(timezone.utc).isoformat()}
**Environment**: DeepCytes Fellowship Track H Isolated Lab
**Severity**: {details['severity']} | **Risk Score**: {details['risk_score']}/100 ({details['risk_level']})
**Status**: {details['status']} | **Session ID**: {details['session_id']}
**Target User**: {details['user_alias']} | **Scenario**: {details['scenario']}

---

## 1. Executive Summary & Attack Hypothesis
The submitted event signals triggered an AiTM investigation hypothesis. This report does not independently verify that a reverse proxy attack occurred, that a session token was harvested, or that token reuse was attempted. Review each signal's provenance below; simulated signals describe synthetic-lab evidence only.

## 2. Explainable Risk-Scoring Formula Breakdown
Scoring Formula: `R = 30D + 20C + 25S + 15E + 10A`
- **D (Unexpected Destination Domain)**: {fb.get('contributions', {}).get('D', 0)} pts (Weight: 30)
- **C (Suspicious Certificate / TLS)**: {fb.get('contributions', {}).get('C', 0)} pts (Weight: 20)
- **S (Session Replay Indicator)**: {fb.get('contributions', {}).get('S', 0)} pts (Weight: 25)
- **E (Suspicious Redirect Sequence)**: {fb.get('contributions', {}).get('E', 0)} pts (Weight: 15)
- **A (Authentication Context Anomaly)**: {fb.get('contributions', {}).get('A', 0)} pts (Weight: 10)
**Total Score**: `{details['risk_score']}/100` (Investigation Threshold: 60)

## 3. Contributing Signals & Telemetry Evidence
- Destination Host Anomaly: {signals.get('unexpected_domain', False)}
- Client TLS / Certificate Anomaly: {signals.get('tls_anomaly', False)}
- TLS evidence provenance: {fb.get('signal_provenance', {}).get('tls_anomaly', {}).get('label', 'Unverified claim (provenance missing)')}
- Replay Indicator (Token Bifurcation): {signals.get('replay_indicator', False)}
- Replay flag provenance: {fb.get('signal_provenance', {}).get('replay_indicator', {}).get('label', 'Unverified claim (provenance missing)')}
- Formula replay signal provenance: {fb.get('formula_signal_provenance', {}).get('S', {}).get('label', 'Unverified replay-related claim; token reuse is not verified')}
- Multi-Hop Redirect Loop: {signals.get('redirect_anomaly', False)}
- Client Context Shift: {signals.get('context_anomaly', False)}

## 4. Defensive Recommendations & SOC Containment
"""
        for r in recs:
            md += f"- **{r}**\n"

        md += f"""
---
*AiTM Sentinel Defensive Engine - DeepCytes Cyber Labs UK Fellowship*
"""
        return md

    # =========================================================================
    # SCREEN 05: SESSION MANAGEMENT & CONTAINMENT (/api/v1/sessions/*)
    # =========================================================================

    @app.get("/api/v1/sessions", dependencies=[Depends(require_auth_session)])
    def list_sessions(status: Optional[str] = None) -> list[dict[str, Any]]:
        """Screen 05: List synthetic sessions and their active/revoked states."""
        conn = get_db_connection()
        c = conn.cursor()
        if status:
            c.execute("SELECT * FROM sessions WHERE status = ? ORDER BY created_at DESC", (status,))
        else:
            c.execute("SELECT * FROM sessions ORDER BY created_at DESC")
        rows = [dict(r) for r in c.fetchall()]
        conn.close()
        return rows

    @app.post("/api/v1/sessions/{session_id}/revoke")
    def revoke_session_endpoint(
        session_id: str,
        actor: dict[str, Any] = Depends(require_operator),
    ) -> dict[str, Any]:
        """
        Screen 05: Revoke synthetic session token.
        Proves defensive containment: invalidates session in DB and updates incident status.
        """
        result = revoke_session_db(session_id, performed_by=actor["username"])
        if result["status"] == "not_found":
            raise HTTPException(status_code=404, detail="Session not found")
        if not result["containment_verified"]:
            raise HTTPException(status_code=409, detail="Session revocation could not be verified")
        return result

    @app.post("/api/v1/sessions/{session_id}/test_access", dependencies=[Depends(require_operator)])
    def test_session_access_endpoint(session_id: str) -> dict[str, Any]:
        """
        Screen 05: Attempts a simulated client request with the session_id.
        Verifies that access is granted if active, and blocked (HTTP 401) if revoked.
        """
        return verify_session_access(session_id)

    @app.get("/api/v1/containment/audit", dependencies=[Depends(require_auth_session)])
    def get_containment_audit() -> list[dict[str, Any]]:
        """Screen 05: Retrieve containment audit trail log."""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT * FROM containment_audit_log ORDER BY timestamp DESC LIMIT 50")
        rows = [dict(r) for r in c.fetchall()]
        conn.close()
        return rows

    # =========================================================================
    # SCREEN 06: DETECTION RULES (/api/v1/rules/*)
    # =========================================================================

    @app.get("/api/v1/rules", dependencies=[Depends(require_auth_session)])
    def get_detection_rules() -> list[dict[str, Any]]:
        """List stored detection rule settings and their active thresholds."""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT * FROM detection_rules ORDER BY rule_id ASC")
        rows = [dict(r) for r in c.fetchall()]
        conn.close()
        return rows

    @app.patch("/api/v1/rules/{rule_id}", dependencies=[Depends(require_admin)])
    def update_detection_rule(rule_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        """Update an active rule's enabled state, weight, or supported threshold."""
        enabled = payload.get("enabled")
        weight = payload.get("weight")
        threshold = payload.get("threshold")
        if not payload or any(key not in {"enabled", "weight", "threshold"} for key in payload):
            raise HTTPException(status_code=422, detail="Provide enabled, weight, and/or threshold")
        if "enabled" in payload and not isinstance(enabled, bool):
            raise HTTPException(status_code=422, detail="'enabled' must be a boolean")
        if "weight" in payload and (
            isinstance(weight, bool) or not isinstance(weight, int) or not 0 <= weight <= 100
        ):
            raise HTTPException(status_code=422, detail="'weight' must be an integer from 0 to 100")
        if "threshold" in payload:
            if isinstance(threshold, bool) or not isinstance(threshold, int):
                raise HTTPException(status_code=422, detail="'threshold' must be an integer")
            threshold_bounds = {
                "DET-002": (0, 20, "elevated redirect-count threshold"),
                "DET-005": (1, 3600, "rapid source-IP window in seconds"),
            }
            if rule_id not in threshold_bounds:
                raise HTTPException(
                    status_code=422,
                    detail=f"Rule {rule_id} does not support a threshold",
                )
            minimum, maximum, meaning = threshold_bounds[rule_id]
            if not minimum <= threshold <= maximum:
                raise HTTPException(
                    status_code=422,
                    detail=f"'threshold' for {rule_id} ({meaning}) must be from {minimum} to {maximum}",
                )

        conn = get_db_connection()
        c = conn.cursor()

        exists = c.execute("SELECT 1 FROM detection_rules WHERE rule_id = ?", (rule_id,)).fetchone()
        if exists is None:
            conn.close()
            raise HTTPException(status_code=404, detail="Detection rule not found")

        if "enabled" in payload:
            c.execute("UPDATE detection_rules SET enabled = ?, last_tested = datetime('now') WHERE rule_id = ?", (1 if enabled else 0, rule_id))
        if "weight" in payload:
            c.execute("UPDATE detection_rules SET weight = ?, last_tested = datetime('now') WHERE rule_id = ?", (int(weight), rule_id))
        if "threshold" in payload:
            c.execute("UPDATE detection_rules SET threshold = ?, last_tested = datetime('now') WHERE rule_id = ?", (threshold, rule_id))

        conn.commit()
        c.execute("SELECT * FROM detection_rules WHERE rule_id = ?", (rule_id,))
        updated = dict(c.fetchone())
        conn.close()
        return updated

    # =========================================================================
    # SCREEN 07: SECURITY HARDENING CHECKLIST (/api/v1/hardening/checklist/*)
    # =========================================================================

    checklist_implementation_scope = {
        "CHK-FIDO2-01": (
            "Educational only",
            "No WebAuthn registration or assertion verification is implemented.",
        ),
        "CHK-FIDO2-02": (
            "Planned integration",
            "No external identity-provider authentication policy is configured.",
        ),
        "CHK-TOK-01": (
            "Educational only",
            "No DPoP proof validation or mTLS client-certificate integration is implemented.",
        ),
        "CHK-CA-01": (
            "Planned integration",
            "Local session revocation is not identity-provider CAE integration.",
        ),
        "CHK-DEV-01": (
            "Planned integration",
            "No managed-device or MDM compliance integration is implemented.",
        ),
        "CHK-MON-01": (
            "Implemented and tested in lab",
            "Correlation operates on synthetic telemetry; no external SIEM is connected.",
        ),
        "CHK-IR-01": (
            "Implemented and tested in lab",
            "Local operator-driven session revocation is available; no external automated playbook is integrated.",
        ),
        "CHK-TRN-01": (
            "Implemented and tested in lab",
            "Local training and quiz are available; this is not identity-control enforcement.",
        ),
    }

    @app.get("/api/v1/hardening/checklist", dependencies=[Depends(require_auth_session)])
    def get_hardening_checklist_db() -> list[dict[str, Any]]:
        """Return checklist records plus application implementation scope."""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT * FROM hardening_checklist_items ORDER BY item_id ASC")
        rows = [dict(r) for r in c.fetchall()]
        conn.close()
        scoped_rows = []
        for row in rows:
            scope_label, scope_detail = checklist_implementation_scope.get(
                row["item_id"],
                ("Unclassified", "Implementation scope has not been assessed."),
            )
            scoped_rows.append({
                **row,
                "implementation_scope": {
                    "label": scope_label,
                    "detail": scope_detail,
                },
            })
        return scoped_rows

    @app.patch("/api/v1/hardening/checklist/{item_id}", dependencies=[Depends(require_admin)])
    def update_checklist_item_status(item_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        """Screen 07: Update checklist item status ('Not assessed', 'In progress', 'Verified', 'Not applicable')."""
        new_status = payload.get("status")
        notes = payload.get("notes")
        valid_statuses = {"Not assessed", "In progress", "Verified", "Not applicable"}
        if new_status is not None and (
            not isinstance(new_status, str) or new_status not in valid_statuses
        ):
            raise HTTPException(status_code=422, detail="Invalid checklist status")
        if notes is not None and (not isinstance(notes, str) or len(notes) > 2000):
            raise HTTPException(status_code=422, detail="'notes' must be a string of at most 2000 characters")
        if new_status is None and notes is None:
            raise HTTPException(status_code=422, detail="Provide status and/or notes")

        conn = get_db_connection()
        c = conn.cursor()
        now_iso = datetime.now(timezone.utc).isoformat()

        if new_status and notes is not None:
            c.execute("UPDATE hardening_checklist_items SET status = ?, notes = ?, last_reviewed = ? WHERE item_id = ?", (new_status, notes, now_iso, item_id))
        elif new_status:
            c.execute("UPDATE hardening_checklist_items SET status = ?, last_reviewed = ? WHERE item_id = ?", (new_status, now_iso, item_id))
        elif notes is not None:
            c.execute("UPDATE hardening_checklist_items SET notes = ?, last_reviewed = ? WHERE item_id = ?", (notes, now_iso, item_id))

        if c.rowcount == 0:
            conn.close()
            raise HTTPException(status_code=404, detail="Checklist item not found")
        conn.commit()
        c.execute("SELECT * FROM hardening_checklist_items WHERE item_id = ?", (item_id,))
        updated = dict(c.fetchone())
        conn.close()
        return updated

    # =========================================================================
    # SCREEN 08: USER TRAINING & INTERACTIVE QUIZ (/api/v1/training/*)
    # =========================================================================

    @app.get("/api/v1/training/modules", dependencies=[Depends(require_auth_session)])
    def get_training_modules() -> dict[str, Any]:
        """Screen 08: Retrieve the 3 educational lessons and quiz question set."""
        # Strip correct_index from questions when serving to client to prevent inspection cheating
        sanitized_questions = [
            {
                "question_id": q["question_id"],
                "question": q["question"],
                "options": q["options"],
            }
            for q in QUIZ_QUESTIONS
        ]
        return {
            "title": "AiTM Phishing Defense Awareness & Certification",
            "lessons": LESSONS,
            "questions": sanitized_questions,
            "passing_threshold_pct": 75.0,
        }

    def _log_quiz_verification_diagnostics(
        answers: Any, result: dict[str, Any]
    ) -> None:
        if not DEVELOPMENT_MODE:
            return

        logger = logging.getLogger("uvicorn.error")
        missing = object()

        def safe_question_id(value: Any) -> str:
            if not isinstance(value, str):
                return "<redacted-id>"
            candidate = value.upper()
            suffix = candidate[1:] if candidate.startswith("Q") else ""
            if suffix.startswith(("-", "_")):
                suffix = suffix[1:]
            return value if suffix.isdigit() and 1 <= len(suffix) <= 3 else "<redacted-id>"

        def safe_submitted_index(value: Any) -> Any:
            if type(value) is bool:
                return "<boolean>"
            if type(value) is int:
                return value if 0 <= value <= 3 else "<out-of-range>"
            if type(value) is float:
                return value if value == value and 0 <= value <= 3 else "<out-of-range>"
            if type(value) is str and value in {
                "A", "B", "C", "D", "a", "b", "c", "d", "0", "1", "2", "3"
            }:
                return value
            if value is None:
                return "<null>"
            return "<redacted>"

        received_ids = (
            [safe_question_id(question_id) for question_id in answers]
            if isinstance(answers, dict)
            else []
        )
        logger.info(
            "quiz_diagnostic received_question_ids=%s answers_type=%s",
            received_ids,
            type(answers).__name__,
        )

        if isinstance(answers, dict):
            for question_id, value in answers.items():
                logger.info(
                    "quiz_diagnostic received_answer question_id=%s value_type=%s submitted_index=%s",
                    safe_question_id(question_id),
                    type(value).__name__,
                    safe_submitted_index(value),
                )

        for feedback in result["feedback"]:
            question_id = feedback["question_id"]
            value = answers.get(question_id, missing) if isinstance(answers, dict) else missing
            value_type = "missing" if value is missing else type(value).__name__
            submitted_index = "<missing>" if value is missing else safe_submitted_index(value)
            expected_index = next(
                question["correct_index"]
                for question in QUIZ_QUESTIONS
                if question["question_id"] == question_id
            )
            logger.info(
                "quiz_diagnostic graded_question question_id=%s submitted_type=%s "
                "submitted_index=%s expected_index=%s correct=%s",
                safe_question_id(question_id),
                value_type,
                submitted_index,
                expected_index,
                feedback["is_correct"],
            )

        logger.info(
            "quiz_diagnostic final_score=%s correct_answers=%s total_questions=%s",
            result["score_percentage"],
            result["correct_answers"],
            result["total_questions"],
        )

    @app.post("/api/v1/training/quiz/verify", dependencies=[Depends(require_auth_session)])
    def verify_training_quiz(submission: dict[str, Any] = Body(...)) -> dict[str, Any]:
        """
        Screen 08: Evaluates submitted quiz answers.
        Body: {"answers": {"Q-01": 1, "Q-02": 1, ...}}
        Returns score percentage, pass/fail status, and explanation for each question.
        """
        answers = submission.get("answers", {})
        if not isinstance(answers, dict):
            raise HTTPException(status_code=422, detail="'answers' must be an object")
        try:
            result = evaluate_quiz_submission(answers)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        _log_quiz_verification_diagnostics(answers, result)
        return result

    # =========================================================================
    # BACKWARD-COMPATIBLE PIPELINE & DEFENSE ENDPOINTS
    # =========================================================================

    @app.post("/api/pipeline/evaluate", dependencies=[Depends(require_auth_session)])
    def evaluate_pipeline(event: dict[str, Any] = Body(...)) -> dict[str, Any]:
        """
        Runs the end-to-end pipeline:
        Event (M1) -> Composite Detection (M2) -> Defense & Hardening Plan (M3).
        """
        try:
            if MODULE2_AVAILABLE and shared_detector:
                processing_result = process_synthetic_event(
                    event,
                    detector=shared_detector,
                    # Evaluation is intentionally isolated from ingestion history.
                    session_tracker=SessionTracker(),
                    tls_analyzer=shared_tls_analyzer,
                    persist=False,
                )
            else:
                raise HTTPException(status_code=503, detail="Detection engine is unavailable")

            detection_result = processing_result["detection"]
            plan = engine.evaluate_detection(detection_result)
            return {
                "event": processing_result["event"],
                "detection": detection_result,
                "risk": processing_result["risk"],
                "signal_provenance": processing_result["signal_provenance"],
                "plan": plan.to_dict(),
            }
        except HTTPException:
            raise
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid pipeline input")
        except Exception:
            logging.getLogger(__name__).exception("Pipeline evaluation failed")
            raise HTTPException(status_code=500, detail="Pipeline evaluation failed")

    @app.post("/api/defense/recommendations", dependencies=[Depends(require_auth_session)])
    def generate_recommendations(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        """Consumes Module 2 detection output and returns structured defense recommendations."""
        try:
            plan = engine.evaluate_detection(payload)
            return plan.to_dict()
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid recommendation input")
        except Exception:
            logging.getLogger(__name__).exception("Recommendation generation failed")
            raise HTTPException(status_code=500, detail="Recommendation generation failed")

    @app.get("/api/defense/recommendations/{risk_level}", dependencies=[Depends(require_auth_session)])
    def get_recommendations_by_tier(risk_level: str) -> dict[str, Any]:
        """Quick endpoint to retrieve recommendations for a given tier (LOW, MEDIUM, HIGH)."""
        norm = risk_level.strip().upper()
        if norm not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid risk level '{risk_level}'. Must be LOW, MEDIUM, or HIGH.",
            )
        plan = engine.evaluate_risk_level("HIGH" if norm == "CRITICAL" else norm)
        return plan.to_dict()

    @app.get("/api/defense/checklist", dependencies=[Depends(require_auth_session)])
    def get_legacy_checklist(priority: Optional[str] = None, category: Optional[str] = None) -> dict[str, Any]:
        """Retrieve legacy checklist."""
        data = checklist.to_dict()
        items = data["checklist"]
        if priority:
            items = [i for i in items if i["priority"].upper() == priority.upper()]
        if category:
            items = [i for i in items if i["category"].upper() == category.upper()]
        data["checklist"] = items
        return data

    @app.get("/api/defense/auth-methods", dependencies=[Depends(require_auth_session)])
    def get_auth_methods() -> list[dict[str, Any]]:
        """Retrieve comparison matrix of authentication factors and their AiTM resistance."""
        return [p.to_dict() for p in kb.get_all_profiles()]

    @app.get("/api/defense/origin-binding", dependencies=[Depends(require_auth_session)])
    def get_origin_binding_explanation() -> dict[str, Any]:
        """Deep technical explanation of FIDO2 / WebAuthn origin-binding security invariants."""
        return kb.explain_origin_binding()

    @app.get("/api/defense/token-binding", dependencies=[Depends(require_auth_session)])
    def get_token_binding_explanation() -> dict[str, Any]:
        """Technical explanation of Cryptographic Token Binding (OAuth 2.0 DPoP / mTLS)."""
        return kb.explain_token_binding()


def run_standalone_server(
    host: Optional[str] = None, port: Optional[int] = None
) -> None:
    """Run the API server with uvicorn (if installed)."""
    if not FASTAPI_AVAILABLE:
        print("FastAPI is not installed. Use Python functions directly.")
        return

    import uvicorn
    host = host or os.environ.get("AITM_BIND_HOST", "127.0.0.1")
    port = port or int(os.environ.get("PORT", "8000"))
    print(f"Starting Module 3 Defense & Hardening API at http://{host}:{port}")
    proxy_hosts = os.environ.get("AITM_TRUSTED_PROXY_HOSTS", "")
    trusted_hosts = [entry.strip() for entry in proxy_hosts.split(",") if entry.strip()]
    if "*" in trusted_hosts:
        raise RuntimeError("AITM_TRUSTED_PROXY_HOSTS must not trust all forwarded-header sources")
    try:
        trusted_networks = [
            ipaddress.ip_network(trusted_host, strict=False) for trusted_host in trusted_hosts
        ]
    except ValueError as exc:
        raise RuntimeError("AITM_TRUSTED_PROXY_HOSTS must contain only explicit IP addresses or CIDRs") from exc
    if any(network.prefixlen == 0 for network in trusted_networks):
        raise RuntimeError("AITM_TRUSTED_PROXY_HOSTS must not trust all forwarded-header sources")
    uvicorn.run(app, host=host, port=port, proxy_headers=bool(trusted_hosts),
                forwarded_allow_ips=",".join(trusted_hosts) if trusted_hosts else "")


if __name__ == "__main__":
    run_standalone_server()
