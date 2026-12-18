# Module 4: SOC Dashboard and Training

Module 4 is the existing static dashboard served by the Module 3 FastAPI application at `/`. This directory documents its contracts; it does not contain a second frontend or duplicate backend.

## User-facing workflow

- **Command Centre:** current counts, risk summary, and recent incidents.
- **Detection Lab:** runs the six synthetic scenarios and displays formula score, observed risk, detector verdict, expected outcomes, containment, and actual PASS/FAIL.
- **Event Explorer:** filters the persisted synthetic event stream.
- **Incident Investigation:** displays signals and timeline, updates incident status, and exports an investigation dossier.
- **Sessions and Containment:** tests a protected-resource result, revokes a session through the authenticated Module 3 API, and shows audit history.
- **Detection Rules:** administrators can update enabled flags, weights, and supported thresholds; these settings affect detector evaluation. They do not change the separate fixed risk-scoring formula.
- **Hardening Checklist:** records administrative checklist review status.
- **Training:** presents educational lessons and a server-verified quiz.

The detector evaluates supplied synthetic TLS/certificate telemetry; it does not inspect live TLS connections. Replay-related detection is heuristic and does not verify raw token reuse. FIDO2/WebAuthn and DPoP/mTLS are educational recommendations only and are not implemented.

## Roles

`user` accounts can read dashboard data and training content. `operator` and `admin` accounts can run scenarios, update incidents, test access, and revoke sessions. Only `admin` can reset lab telemetry or update rule metadata and checklist status. The API remains authoritative; hidden dashboard controls are not an authorization boundary.

## Local demonstration

1. Follow the root README to provision a local application account and start the API on loopback.
2. Sign in at `http://127.0.0.1:8000/` and run the Detection Lab scenarios as an operator or admin.
3. Use the incident, event, session, and audit screens to follow the persisted synthetic workflow.
4. To demonstrate live mock-IdP containment, configure synthetic-only environment values and start the Module 1 loopback services. The proxy ingests a normalized event into the same SQLite database used by the dashboard and session revocation.

Do not use real accounts, credentials, or external identity providers. Docker does not run or publish the mock IdP or proxy.

## Tests

The Node-backed `module3_hardening/tests/test_dashboard_client.py` tests dashboard request failures and behavior; it requires Node.js 22 and uses only Node built-ins. The contract test in this directory guards the dashboard navigation and API wiring. Run:

```powershell
python -m pytest -p no:cacheprovider module4_dashboard_training/tests module3_hardening/tests/test_dashboard_client.py
```
