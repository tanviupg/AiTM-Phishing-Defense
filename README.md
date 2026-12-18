# AiTM Sentinel: Defensive AiTM Phishing Detection & Response Platform

A comprehensive cybersecurity research and detection framework designed to analyze, detect, and mitigate **Adversary-in-the-Middle (AiTM)** phishing attacks. Developed for the **DeepCytes Cyber Labs UK Fellowship (Track H: Adversary-in-the-Middle Phishing)**.

This platform combines safe attack simulation, analysis of supplied TLS/certificate telemetry, redirect-sequence heuristics, temporal session correlation, explainable mathematical risk scoring ($R = 30D + 20C + 25S + 15E + 10A$), educational FIDO2/passkey guidance, and an enterprise SOC command center. It does not inspect live TLS connections or implement WebAuthn or token-binding enforcement.

---

## Table of Contents
1. [What is AiTM Phishing?](#what-is-aitm-phishing)
2. [Why Traditional Defenses Fail](#why-traditional-defenses-fail)
3. [Project Architecture & Four-Module Division](#project-architecture--four-module-division)
4. [Explainable Risk-Scoring Formula](#explainable-risk-scoring-formula)
5. [The 8-Screen SOC Architecture](#the-8-screen-soc-architecture)
6. [Interactive Detection Lab Scenarios](#interactive-detection-lab-scenarios)
7. [FIDO2 & Cryptographic Token Protection](#fido2--cryptographic-token-protection)
8. [Installation & Quick Start](#installation--quick-start)
9. [Running Automated Tests](#running-automated-tests)
10. [REST API Reference](#rest-api-reference)
11. [Ethical & Safe Lab Boundaries](#ethical--safe-lab-boundaries)
12. [Team & Contributors](#team--contributors)

---

## What is AiTM Phishing?

Traditional phishing attacks create a static fake login page to steal usernames and passwords. When Multi-Factor Authentication (MFA) is enabled (e.g. SMS codes or authenticator app approval), stolen passwords alone are useless to an attacker.

**Adversary-in-the-Middle (AiTM) phishing** bypasses traditional MFA by placing an automated **reverse proxy** (e.g., *Evilginx2* or *Morker*) between the user and the legitimate Identity Provider (IdP):

```
[ Victim User ] 
       │ 1. Enters credentials & approves genuine MFA
       ▼
[ Attacker Reverse Proxy ] (e.g. login.microsoftonline.corp-auth.invalid)
       │ 2. Transparently relays traffic in real time
       ▼
[ Legitimate Identity Provider ] (Microsoft / Google / Okta)
       │ 3. Issues authenticated session token/cookie
       ▼
[ Attacker Captures Token ] ──► 4. Replays token to hijack account!
```

MITRE ATT&CK identifies stolen session cookies as [T1539](https://attack.mitre.org/techniques/T1539/) and session-cookie replay as [T1550.004](https://attack.mitre.org/techniques/T1550/004/).

---

## Why Traditional Defenses Fail

| Traditional Defense | Why It Misses AiTM Reverse Proxies |
| :--- | :--- |
| **URL Blocklists** | Newly registered proxy domains are used within hours, before blocklists index them. |
| **Page Content Matching** | The reverse proxy relays the real login page; logos, branding, and CSS are 100% genuine. |
| **HTTPS Padlock Indicator** | HTTPS only proves traffic to the *displayed domain* is encrypted; attackers easily obtain free, valid SSL certificates. |
| **SMS / Mobile Push MFA** | The transparent proxy forwards the MFA challenge to the victim and the victim's approval to the real IdP. |
| **Single-Event Monitoring** | Individual login events appear legitimate without cross-domain redirect and session-device correlation. |

---

## Project Architecture & Four-Module Division

The platform is organized into four modules working as one synthetic telemetry workflow:

```mermaid
flowchart TD
    M1["Module 1: Synthetic events, loopback-only mock IdP and proxy"]
    -->|Validated normalized event| M2["Module 2: Multi-signal detection and formula scoring"]
    -->|Detection and risk evidence| M3["Module 3: FastAPI, RBAC, SQLite, incidents and containment"]
    -->|Authenticated API| M4["Module 4: Static SOC dashboard and training quiz"]
```

* **Module 1 (`module1_aitm_poc/`):** Synthetic event generator, strict event validation, and opt-in loopback mock IdP/proxy. Live proxy events are ingested into Module 3's SQLite store.
* **Module 2 (`module2_detection/`):** Redirect analysis, analysis of supplied synthetic TLS/certificate telemetry, temporal session correlation, and detection of post-revocation access attempts.
* **Module 3 (`module3_hardening/`):** FastAPI authentication/RBAC, incident and session persistence, containment API, application user provisioning, and the shared synthetic-event ingestion service.
* **Module 4 (`module4_dashboard_training/`):** Documentation and contract tests for the static dashboard served by Module 3; this is not a separate React application.

---

## Explainable Risk-Scoring Formula

To eliminate black-box opacity, the platform implements the exact explainable scoring model specified by the DeepCytes Fellowship:

$$R = 30D + 20C + 25S + 15E + 10A$$

Where each variable is an explainable binary or weighted indicator:
* **$D$ (Weight 30):** Unexpected identity-provider destination domain or hostname mismatch.
* **$C$ (Weight 20):** Suspicious certificate or TLS anomaly represented in supplied telemetry (self-signed, untrusted root, expired, or SNI mismatch). The application does not inspect live TLS connections.
* **$S$ (Weight 25):** Replay-related session signal, such as a configured session-context indicator or post-revocation access. This is not proof of raw-token reuse; the detector does not match cookie values.
* **$E$ (Weight 15):** Suspicious redirect sequence (cyclic hops, proxy injection, or hop count $> 3$).
* **$A$ (Weight 10):** Authentication-context anomaly (rapid IP transition $< 60\text{s}$ or OS platform divergence).

* **Threshold:** Score $\ge 60$ triggers an automated **HIGH RISK** alert and recommended session containment.
* **Tiers:** `LOW` is below 30, `MEDIUM` is 30-59, and `HIGH` is 60-100. Scenario outcomes report detector verdict, formula-derived risk, and protected-resource containment separately.

Detection rules are active configuration, not informational metadata: enabled flags gate supported signals, weights scale detector contributions, and thresholds tune supported predicates (`DET-002` redirect count and `DET-005` rapid-IP interval). These settings do not change the separate fixed risk-scoring formula above. Replay-related signals are heuristic or synthetic; no raw session token matching or live proxy-observed replay detection is implemented.

---

## The 8-Screen SOC Architecture

The web platform provides a comprehensive desktop security operations workflow:

1. **Screen 01: Command Centre (`/api/v1/dashboard/summary`):** High-level SOC metrics, active alerts, events processed, threat breakdown radar, and recent incidents table.
2. **Screen 02: Detection Lab (`/api/v1/lab/*`):** Interactive scenario execution runner with hop-by-hop flow visualizer, live formula chip scoring, and threat model verification.
3. **Screen 03: Event Explorer (`/api/v1/events`):** Filterable security event stream with severity badges, search filtering, and raw JSON telemetry inspector.
4. **Screen 04: Incident Investigation (`/api/v1/incidents/*`):** Chronological attack stage timelines, triage status updates, and one-click Markdown **Forensic Incident Dossier Export**.
5. **Screen 05: Session Management & Containment (`/api/v1/sessions/*`):** Active synthetic sessions table, one-click **"Revoke Session"** containment, and **"Test Access"** button proving HTTP 401 Unauthorized access rejection.
6. **Screen 06: Detection Rules (`/api/v1/rules`):** Admin-managed enabled flags, weights, and supported thresholds affect detector behavior. They do not change the separate fixed risk-scoring formula.
7. **Screen 07: Security Hardening (`/api/v1/hardening/checklist`):** CISA and NIST SP 800-63B hardening checklist with status toggles (`Verified`, `In progress`, `Not assessed`).
8. **Screen 08: User Training & Quiz (`/api/v1/training/*`):** 3 educational lessons on AiTM mechanics and an interactive 8-question certification quiz with automated scoring and feedback.

---

## Interactive Detection Lab Scenarios

The Detection Lab provides 6 reproducible test scenarios:

| Scenario ID | Title | Threat Category | Expected Outcome |
| :--- | :--- | :--- | :--- |
| `SCN-001` | Normal Authentication | Baseline | **LOW RISK** (score 0) — Normal legitimate SSO |
| `SCN-002` | Unexpected Login Domain | Domain Anomaly | **MEDIUM RISK** (score 50 from D+C) — Lookalike host with TLS metadata |
| `SCN-003` | Suspicious Redirect Chain | Redirect Chain | **MEDIUM RISK** (score 45 from D+E) — Cyclic proxy insertion loop |
| `SCN-004` | Synthetic Session Replay | Token Hijacking | **HIGH RISK** (score 80) — Replay from external Linux context |
| `SCN-005` | Access After Session Revocation | Defensive Containment | Detector raises a high-severity incident; the unchanged formula reports LOW (score 25), containment must be verified, and the protected resource must return **HTTP 401** |
| `SCN-006` | Legitimate Network Change | False-Positive Test | **LOW RISK** (score 10) — Same-device network transition remains benign |

SCN-004 exercises synthetic replay-related telemetry; it does not prove that the proxy observed or detected actual token reuse.

---

## FIDO2 & Cryptographic Token Protection

This section is educational guidance, not an implemented authenticator. The MVP does not perform WebAuthn registration/assertion, validate real identity-provider tokens, or implement OAuth DPoP/mTLS proof-of-possession. The hardening checklist and recommendations explain these controls; they do not enforce them.

### Why Passkeys (FIDO2 / WebAuthn) Resist Phishing
When correctly implemented and configured, WebAuthn binds an authentication assertion to a relying party and the browser-verified origin. A lookalike proxy origin generally cannot obtain an assertion for the legitimate service's relying party ID, providing strong resistance to classic real-time credential relay.

Passkeys do not eliminate every session-theft, endpoint-compromise, malware, or post-authentication attack, and do not by themselves protect a session token stolen after authentication. This project provides educational guidance only; it does not register passkeys or validate WebAuthn assertions.

### Cryptographic Token Protection (RFC 9449 DPoP)
DPoP is described as a recommended defense only. The lab detector consumes synthetic token-binding telemetry; it does not create or validate cryptographic proof-of-possession tokens.

---

## Installation & Quick Start

### 1. Prerequisites
* Python 3.12
* Git
* Node.js 22 (required for dashboard JavaScript tests)

### 2. Install
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### 3. Provision a local account
There are no default accounts or passwords. Provision an account interactively; choose `admin` for the first local operator account:
```bash
python -m module3_hardening.provision_user --role admin
```

The command prompts for a username and a 12-character-minimum password without echoing the password. It initializes missing schema objects but does not replace existing database records.

### 4. Start the API (PowerShell)
```powershell
$env:AITM_ENV = "development"
python -m module3_hardening.api
```
Development mode permits local HTTP and disables Secure cookies and HSTS; do not use it for production. Production startup requires `AITM_PUBLIC_ORIGIN` to be set to the exact trusted HTTPS origin.
Open your browser:
* **Interactive SOC Command Center:** `http://127.0.0.1:8000/`
* **Swagger OpenAPI Documentation:** `http://127.0.0.1:8000/docs`

Sign in to the dashboard with the application account provisioned in Step 3. Use an administrator account only for administrative tasks; ordinary accounts have read-only SOC access.

### 5. Optional live loopback workflow
In separate PowerShell terminals, set `AITM_ENV=development`, `AITM_MOCK_IDP_ENABLED=1`, and synthetic-only values for `AITM_MOCK_IDP_USER`, `AITM_MOCK_IDP_PASSWORD`, and `AITM_MOCK_IDP_OTP`. Start `python -m module1_aitm_poc.mock_idp` and `python -m module1_aitm_poc.lab_proxy`, then open `http://127.0.0.1:5002/login`. The proxy forwards only to the loopback mock IdP, validates and ingests its synthetic event, and records the session ID derived from a one-way token hash. Revoke the session through the authenticated dashboard/API; the mock portal consults that same SQLite session state and returns 401 after revocation. Never use real or reused credentials, accounts, or external identity providers.

---

## Running Automated Tests

Run the complete suite from the repository root while excluding the nested backup repository. Dashboard JavaScript tests use Node.js 22; they do not require npm packages.

PowerShell:
```powershell
$env:AITM_ENV = "development"
python -m pytest -q --ignore=AiTM-Phishing-Defense
```

Linux/macOS (same command used by CI):
```sh
AITM_ENV=development python -m pytest -q --ignore=AiTM-Phishing-Defense
```

Database-backed tests use temporary SQLite paths. The live lab test also uses a temporary database and binds only to loopback. CI uses Python 3.12 and Node.js 22.

## Docker deployment

For Docker prerequisites, local startup, production HTTPS configuration, health checks, and SQLite persistence, see the [Docker deployment guide](docs/DOCKER_DEPLOYMENT.md). The Compose service binds to host loopback and requires an explicit development mode for local HTTP; production mode requires the configured trusted HTTPS origin.

---

## REST API Reference

| Endpoint | Method | Screen / Purpose |
| :--- | :---: | :--- |
| `/api/defense/health` | `GET` | Health check & pipeline status |
| `/api/v1/dashboard/summary` | `GET` | Screen 01: High-level metrics & incident queues |
| `/api/v1/lab/scenarios` | `GET` | Screen 02: List 6 controlled lab scenarios |
| `/api/v1/lab/scenarios/{id}/run` | `POST` | Screen 02: Execute scenario & evaluate formula $R$ |
| `/api/v1/lab/reset` | `POST` | Screen 02: Reset lab test database to clean baseline |
| `/api/v1/events` | `GET` | Screen 03: Query normalized security event telemetry |
| `/api/v1/events/ingest` | `POST` | Validate, detect, score, and persist one synthetic event (operator role) |
| `/api/v1/incidents` | `GET` | Screen 04: List security incidents |
| `/api/v1/incidents/{id}` | `GET` | Screen 04: Deep incident triage details & timeline |
| `/api/v1/incidents/{id}/export` | `GET` | Screen 04: Export Markdown Forensic Incident Dossier |
| `/api/v1/sessions` | `GET` | Screen 05: List synthetic sessions |
| `/api/v1/sessions/{id}/revoke` | `POST` | Screen 05: Revoke session token (Defensive Containment) |
| `/api/v1/sessions/{id}/test_access` | `POST` | Screen 05: Verify access is blocked (HTTP 401) |
| `/api/v1/rules` | `GET` | Screen 06: List detection rules DET-001 to DET-005 |
| `/api/v1/hardening/checklist` | `GET` | Screen 07: CISA/NIST hardening checklist items |
| `/api/v1/hardening/checklist/{id}` | `PATCH`| Screen 07: Update checklist item review status |
| `/api/v1/training/modules` | `GET` | Screen 08: Retrieve lessons and quiz questions |
| `/api/v1/training/quiz/verify` | `POST` | Screen 08: Submit and evaluate certification quiz |

---

## Ethical & Safe Lab Boundaries

* **No Real-World Attack Tooling:** This project does not deploy turnkey weaponized credential harvesting proxies against real Microsoft, Google, or Meta accounts.
* **Controlled Lab Environment:** Demonstrations run against local, isolated test endpoints (`mock_idp.py` on localhost:5001) using operator-configured synthetic credentials and synthetic tokens.
* **Mock IdP isolation:** The mock IdP is not an application login service. It requires explicit development/lab mode, `AITM_MOCK_IDP_ENABLED=1`, and all three credential environment variables; it binds only to loopback and is not exposed by Docker Compose. It has no built-in credentials. Its session state is shared with the authenticated Module 3 revocation API. See [the Module 1 guide](module1_aitm_poc/README.md) for configuration. Never use mock credentials for application authentication or connect the lab service to real accounts.
* **Persistent storage:** Application startup initializes only missing tables; importing modules does not initialize or mutate the persistent SQLite file. Do not use `POST /api/v1/lab/reset` on data you need to preserve.
* **Limitations:** TLS/certificate analysis evaluates telemetry supplied to the application; there is no live TLS inspection. Replay-related detection is heuristic and does not verify raw token reuse. Detection-rule enabled flags, weights, and supported thresholds affect detector behavior, while risk scoring retains its separate fixed formula. FIDO2/WebAuthn and DPoP/mTLS are not implemented. The app is intended for a single-node lab and does not provide production-grade distributed event processing.
* **Defensive Focus:** The engineering contribution focuses entirely on telemetry correlation, explainable detection heuristics, and rapid session containment.

---

## Team & Contributors

Developed for the **DeepCytes Cyber Labs UK Fellowship**:
* **Module 1 (Lab Simulation & Reverse Proxy PoC):** Tanvi Upganlawar ([@tanviupg](https://github.com/tanviupg)) — Branch: `tanvi/aitm-poc`
* **Module 2 (Detection & Risk-Scoring Engine):** Devyani Gurgude ([@devyanigurgude](https://github.com/devyanigurgude)) — Branch: `devyani/detection`
* **Module 3 (FIDO2 Hardening & API Core):** Vaishnavi Phalke — Branch: `vaishnavi/hardening`
* **Module 4 (SOC Dashboard & User Training):** Josna — Branch: `josna/dashboard-training`
