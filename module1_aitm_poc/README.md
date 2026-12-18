# Module 1: AiTM Lab Simulation & Event Generator

## Purpose
Generate and locally ingest synthetic authentication telemetry for testing the AiTM detection engine in an authorized lab environment.

## Components
- `event_generator.py` — Generates sample authentication events.
- `../integration/event_schema.json` and `event_validation.py` — Shared strict event contract used by generation, batch processing, and API ingestion.
- `mock_idp.py` and `lab_proxy.py` — Optional synthetic-only services bound to loopback.
- `session_store.py` — SQLite adapter shared with Module 3 session revocation.
- `events/sample_events_<id>.json` — Per-run generated event fixtures; existing files are preserved.
- `tests/` — Event-generation and mock-service safety tests.

## Event Fields

| Field | Meaning |
|---|---|
| `session_id` | Unique synthetic session identifier |
| `timestamp` | Time the event was generated |
| `auth_result` | Simulated authentication outcome |
| `redirect_count` | Number of redirects represented |
| `redirect_chain` | Illustrative sequence of lab hostnames |
| `tls_anomaly` | Simulated TLS anomaly indicator |
| `replay_indicator` | Simulated session-replay indicator |
| `source_ip` | Reserved example IP address |
| `device_id` | Synthetic device identifier |
| `scenario` | Normal or suspicious simulation |
| `telemetry_provenance` | Distinguishes observed, derived, simulated, and not-observed fields |

## Run
From the repository root:

```powershell
python -m module1_aitm_poc.event_generator
python -m unittest discover -s .\module1_aitm_poc\tests -v
```

## Expected Output
Each run writes two synthetic events to a uniquely named `events/sample_events_<id>.json` file. The batch pipeline selects the newest generated fixture and falls back to the legacy `sample_events.json` fixture when no generated files exist. The live proxy writes each observed transaction to a unique `live_intercepted_event_<id>.json` file using exclusive creation.

Generated sample telemetry is explicitly marked simulated. Live mock-IdP telemetry reflects the observed loopback HTTP redirect and client context; TLS anomaly and replay are marked not observed. Automated tests verify event provenance, unique output files, and that generation does not overwrite prior fixtures.

## Safety

This module generates synthetic data only. It does not collect real credentials or session cookies, or interact with real identity providers.

## Mock identity provider

`mock_idp.py` is an isolated demonstration fixture, not an application identity provider. It accepts synthetic credentials only and must never be exposed to a public or production network. Startup is denied unless `AITM_ENV` is `development`, `dev`, `local`, or `lab` and `AITM_MOCK_IDP_ENABLED=1`; it binds only to localhost or a loopback IP. The Docker image does not publish or run the mock IdP or lab proxy.

For a local demonstration, use a separate terminal:

```powershell
$env:AITM_ENV = "development"
$env:AITM_MOCK_IDP_ENABLED = "1"
$env:AITM_MOCK_IDP_USER = Read-Host "Synthetic lab username"
$securePassword = Read-Host -AsSecureString "Synthetic lab password"
$env:AITM_MOCK_IDP_PASSWORD = (New-Object System.Net.NetworkCredential("", $securePassword)).Password
$env:AITM_MOCK_IDP_OTP = Read-Host "Six-digit synthetic lab OTP"
python -m module1_aitm_poc.mock_idp
```

In another PowerShell terminal, set `$env:AITM_ENV = "development"` and `$env:AITM_MOCK_IDP_ENABLED = "1"`, then run `python -m module1_aitm_poc.lab_proxy`. Open `http://127.0.0.1:5002/login` in a browser to exercise the loopback mock. The proxy forwards only to `127.0.0.1:5001`.

The mock IdP has no built-in credentials. Before starting it, set `AITM_MOCK_IDP_USER`, `AITM_MOCK_IDP_PASSWORD`, and `AITM_MOCK_IDP_OTP` to synthetic lab-only values. Startup is refused if any value is missing or empty; the OTP must contain exactly six digits. Do not use real or reused credentials. These values are not consulted by the application's authentication system; provision application accounts separately with distinct credentials.

Successful mock-IdP sessions are recorded in the same SQLite session table used by Module 3. The proxy emits the matching ID using a one-way token hash and ingests a validated synthetic event; neither the token nor cookie is written to the event JSON or database. Session revocation is performed through the authenticated Module 3 operator/admin API, not an unauthenticated IdP route. The portal checks that shared session row and rejects a revoked token with HTTP 401. The session-list and loot responses redact token values.

The live proxy still keeps its intercepted synthetic token in process memory for the isolated exercise and demonstrates session reuse only against the mock portal on `127.0.0.1:5001`. The portal does not display the cookie value. Do not expose either service to a network, or use real accounts, secrets, or identity providers.
