# Module 3: Hardening Recommendations, API, and Containment

**Owner:** Vaishnavi  
**Branch:** `vaishnavi/hardening`  
**Role:** Provide defensive recommendations, application authentication, and synthetic-lab session containment for Adversary-in-the-Middle (AiTM) scenarios.

---

## 1. Executive Summary

Adversary-in-the-Middle (AiTM) phishing attacks place a transparent reverse proxy (such as Evilginx or Modlishka) between the victim and the genuine Identity Provider (IdP). Because traditional authentication credentials—including passwords, SMS OTPs, email magic links, and conventional mobile authenticator push notifications—are not cryptographically bound to the genuine origin, the proxy relays them to the real service in real time, intercepts the resulting authenticated session cookies, and compromises the account.

**Module 3 implements the API, explainable recommendations, and synthetic-lab containment workflow** for the AiTM Phishing Defense platform. It:
1. Evaluates detection verdicts and composite telemetry produced by **Module 2 (Detection Engine)**.
2. Maps risks to a transparent triage hierarchy:
   - `LOW` &rarr; Continue monitoring & maintain baseline telemetry.
   - `MEDIUM` &rarr; Investigate authentication activity, check context drift, and apply conditional step-up MFA.
   - `HIGH` &rarr; Supports operator-driven synthetic session revocation and recommends phishing-resistant MFA and further investigation.
3. Produces a machine-readable hardening checklist with implementation scope clearly separated from review status.
4. Provides educational guidance about **FIDO2 / WebAuthn origin binding** and **OAuth 2.0 DPoP (RFC 9449)**; these controls are not implemented by this application.
5. Exposes a clean Python interface and FastAPI REST endpoints ready for consumption by **Module 4 (SOC Dashboard & User Training)**.

The application implements password-based authentication, RBAC, synthetic telemetry detection, operator-driven local session revocation, and training. It does not implement WebAuthn/FIDO2, DPoP/mTLS, CAE, or managed-device enforcement. Checklist status is manually maintained review metadata, not proof that the application enforces a control.

---

## 2. Educational guidance: FIDO2 / Passkeys and AiTM Phishing

Conventional MFA authenticates the user to whatever server the user's browser is currently connected to. If that server is an attacker's reverse proxy, the credentials and one-time codes are delivered directly into the attacker's hands.

### Origin binding in correctly configured WebAuthn

When correctly implemented and configured by an identity provider, FIDO2 / WebAuthn provides origin-bound authentication. The browser verifies that the requested relying party ID is valid for the current origin, and the relying party validates the assertion and origin. This can strongly resist classic real-time credential relay. This general protocol behavior is educational guidance and is not implemented by this application:

```
+-------------------------------------------------------------------------------+
| Victim User Browser (at https://evil-login.phish.com)                         |
|                                                                               |
| 1. Legitimate IdP issues challenge for rpId: "login.microsoft.com"            |
| 2. AiTM Proxy forwards challenge to user browser                              |
| 3. Browser executes navigator.credentials.get()                               |
| 4. BROWSER KERNEL constructs clientDataJSON:                                  |
|      {                                                                        |
|        "type": "webauthn.get",                                                |
|        "challenge": "dGVzdC1jaGFsbGVuZ2U...",                                 |
|        "origin": "https://evil-login.phish.com"   <-- BROWSER INJECTS THIS    |
|      }                                                                        |
| 5. Browser validates rpId ("login.microsoft.com") against active origin.      |
|    ==> "evil-login.phish.com" != "login.microsoft.com"                        |
|    ==> Browser raises SecurityError and REFUSES to invoke the authenticator!  |
+-------------------------------------------------------------------------------+
```

If the proxy origin is not valid for the legitimate relying party ID, the browser will not produce an assertion for that relying party. The service must still validate the challenge, origin, and assertion correctly. Passkeys do not eliminate every session-theft, endpoint-compromise, malware, or post-authentication attack, and do not by themselves protect an already authenticated session.

### Authentication Method Comparison

| Authentication Factor | NIST SP 800-63B Level | AiTM Resistance | Reason / Failure Mode |
|---|---|---|---|
| **Password Only** | AAL1 | **VULNERABLE** | Plaintext credential intercepted directly by proxy. |
| **Password + SMS / Voice OTP** | AAL2 (Restricted) | **VULNERABLE** | 6-digit code relayed by proxy to IdP within valid window. |
| **Password + Email Link / OTP** | AAL2 | **VULNERABLE** | Intercepted via proxy form or session replay. |
| **Password + Authenticator (TOTP)** | AAL2 | **VULNERABLE** | Time-based code relayed to IdP within 30-second window. |
| **Mobile Push (Approve/Deny)** | AAL2 | **VULNERABLE** | Subject to MFA prompt fatigue; approves relayed proxy session. |
| **Push with Number Matching** | AAL2 | **PARTIALLY RESISTANT** | Mitigates fatigue, but proxy displays 2-digit number to user. |
| **FIDO2 Hardware Key (YubiKey)** | **AAL3** | **Phishing resistant when correctly implemented** | Browser-enforced origin binding; not integrated in this application. |
| **Platform Passkey (Touch ID/Hello)** | **AAL3** | **Phishing resistant when correctly implemented** | Origin binding; not integrated in this application. |
| **Synced Passkey (iCloud/Google)** | **AAL2 / AAL3** | **Phishing resistant when correctly implemented** | WebAuthn origin binding; not integrated in this application. |
| **OAuth 2.0 DPoP (RFC 9449)** | Token protection | **Replay resistance when correctly integrated** | Proof-of-possession validation is not integrated in this application. |

Assurance-level labels depend on the authenticator and verifier configuration; a method name alone does not establish an AAL.

### Detection configuration and signal limitations

The database-backed detection rules are active configuration, not informational metadata. Enabled flags gate supported signals, weights scale detector contributions, and supported thresholds tune their predicates: `DET-002` sets the redirect-count threshold and `DET-005` sets the rapid-IP-change interval. These settings are reloaded for event evaluation and do not alter the separate fixed risk-scoring formula (`30D + 20C + 25S + 15E + 10A`).

TLS/certificate analysis evaluates telemetry supplied with an event; live TLS connection or certificate inspection is not implemented. Replay-related detection uses synthetic or heuristic session/context indicators. It does not match raw cookie/token values, so such indicators are not proof that token reuse was observed. FIDO2/WebAuthn and DPoP/mTLS remain unimplemented.

---

## 3. Module 3 Component Architecture

```
module3_hardening/
├── __init__.py                 # Package exports and public interface
├── models.py                   # Data models (RiskLevel, AuthMethodProfile, HardeningPlan, etc.)
├── auth_defense.py             # Technical analysis & origin/token binding knowledge base
├── hardening_checklist.py      # Machine-readable checklist (NIST & CISA aligned)
├── recommendation_engine.py    # Core recommendation engine consuming Module 2 outputs
├── api.py                      # FastAPI REST API & Python helper functions
├── run_defense.py              # End-to-end CLI demonstration runner
├── README.md                   # Complete module documentation
└── tests/
    ├── test_auth_defense.py            # Tests auth method matrix and explanations
    ├── test_hardening_checklist.py     # Tests checklist schema, filtering, and JSON export
    ├── test_recommendation_engine.py   # Tests LOW/MEDIUM/HIGH mapping and signal rules
    └── test_end_to_end_pipeline.py     # Tests Module 1 -> Module 2 -> Module 3 flow
```

---

## 4. Risk-Based Recommendation Hierarchy

The recommendation engine consumes detection results from Module 2 and maps them to clear, standardized operational playbooks:

### 🟢 LOW RISK (Risk Score < 30 / 100)
- **Primary Recommendations:**
  - `Continue monitoring`
  - `Maintain baseline authentication logging`
  - `Ensure standard session timeout policies apply`
- **SOC Action:** Routine logging; no user friction or session disruption.

### 🟡 MEDIUM RISK (30 &le; Risk Score < 60 / 100)
- **Primary Recommendations:**
  - `Investigate authentication activity`
  - `Monitor unusual authentication sessions`
  - `Monitor suspicious redirect behavior`
  - `Evaluate device context and IP transition telemetry`
  - `Prepare conditional step-up challenge for sensitive operations`
- **SOC Action:** Flagged for analyst queue; enforce step-up MFA if accessing sensitive cloud resources.

### 🔴 HIGH RISK (Risk Score &ge; 60 / 100)
- **Primary Recommendations:**
  - `Investigate session`
  - `Re-authenticate user`
  - `Prefer FIDO2/passkey`
  - `Enable FIDO2/passkeys`
  - `Prefer phishing-resistant MFA`
  - `Revoke active session tokens and refresh tokens`
  - `Isolate suspicious session from sensitive services`
- **SOC Action:** Immediate automated session invalidation (`revokeSignInSessions`), force FIDO2/passkey re-authentication, block intermediate proxy domains at SWG/DNS.

---

## 5. Machine-Readable Hardening Checklist

Module 3 includes a structured, machine-readable hardening checklist structured across six architectural categories:

```json
{
  "recommendations": [
    "Enable FIDO2/passkeys",
    "Prefer phishing-resistant MFA",
    "Monitor unusual authentication sessions",
    "Monitor suspicious redirect behavior",
    "Re-authenticate suspicious sessions",
    "Implement cryptographic token binding (DPoP/mTLS)",
    "Enforce strict Relying Party ID origin validation"
  ],
  "checklist": [
    {
      "id": "CHK-IDP-01",
      "category": "IDP_POLICY",
      "title": "Enforce FIDO2 / Passkeys for All Privileged Accounts",
      "priority": "CRITICAL",
      "nist_reference": "NIST SP 800-63B Section 5.1.7 (AAL3 Requirement)",
      "cisa_guidance": "CISA Advisory: Transition to Phishing-Resistant MFA Immediately"
    },
    {
      "id": "CHK-WEBAUTHN-01",
      "category": "WEBAUTHN_CONFIG",
      "title": "Enforce Strict Relying Party ID Origin Verification",
      "priority": "CRITICAL",
      "nist_reference": "W3C WebAuthn Section 7.2"
    },
    {
      "id": "CHK-TOKEN-01",
      "category": "TOKEN_BINDING",
      "title": "Deploy OAuth 2.0 DPoP (Demonstrating Proof-of-Possession)",
      "priority": "CRITICAL",
      "nist_reference": "IETF RFC 9449 OAuth 2.0 DPoP"
    }
  ]
}
```

---

## 6. How to Run and Verify

### Run Module 3 Automated Unit & Integration Tests
```powershell
python -m unittest discover -s module3_hardening/tests -v
```

### Run Full End-to-End Pipeline Demonstration
```powershell
python module3_hardening/run_defense.py
```

### Run Module 3 REST API Server (for Module 4 Dashboard)
```powershell
python module3_hardening/api.py
```
*API interactive documentation will be accessible at: `http://127.0.0.1:8000/docs`*

---

## 7. REST API Endpoints for Module 4 (Dashboard)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/defense/recommendations` | Consumes Module 2 detection JSON and returns complete `HardeningPlan`. |
| `GET` | `/api/defense/recommendations/{tier}` | Quick retrieval of recommendations for `LOW`, `MEDIUM`, or `HIGH`. |
| `GET` | `/api/defense/checklist` | Returns full machine-readable hardening checklist with NIST/CISA links. |
| `GET` | `/api/defense/auth-methods` | Returns comparative matrix of authentication factors. |
| `GET` | `/api/defense/origin-binding` | Returns technical explanation of FIDO2 origin-binding mechanics. |
| `GET` | `/api/defense/token-binding` | Returns technical explanation of DPoP and mTLS token binding. |
| `GET` | `/api/defense/health` | Health check endpoint. |

## Authentication transport configuration

The API defaults to production mode. Production startup requires `AITM_PUBLIC_ORIGIN` to be the exact externally visible `https://` origin (for example `https://sentinel.example`). Plain HTTP requests receive a 308 redirect to that configured origin, and HSTS is sent only on HTTPS responses. Authentication cookies always use `Secure` in production.

For local development only, explicitly set `AITM_ENV=development`; this permits HTTP and omits HSTS and the `Secure` cookie flag. Login Origin checks use the configured `AITM_PUBLIC_ORIGIN`, or `http://localhost:8000` when omitted. With that default only, `localhost`, `127.0.0.1`, and `[::1]` are accepted on the configured port; non-loopback origins remain rejected.

When terminating TLS at a reverse proxy, configure the proxy to overwrite forwarded headers and set `AITM_TRUSTED_PROXY_HOSTS` to the exact proxy IPs/CIDRs accepted by Uvicorn. The application does not use forwarded headers to decide whether a request is secure. The proxy must pass trusted scheme information through Uvicorn's proxy-header support, and must not be directly reachable by untrusted clients. Alternatively terminate TLS directly at the application server. Never set the trusted proxy list to `*`.

Login throttling is stored in the shared SQLite database, keyed by hashed source address and normalized username. Defaults are five failures within ten minutes followed by a five-minute cooldown; adjust with `AITM_LOGIN_FAILURE_LIMIT` and `AITM_LOGIN_COOLDOWN_SECONDS`. All workers must use the same durable SQLite file on storage with SQLite locking semantics.

Passwords are stored as salted scrypt hashes. Application session and CSRF tokens are generated using cryptographic randomness; only SHA-256 token hashes are persisted. Authentication cookies are HttpOnly, SameSite=Lax, and Secure outside development mode. Unsafe methods require the session-bound CSRF token. Sessions expire after one hour and can be revoked. The API has no built-in administrator account or default application credentials.

Accounts have no defaults. Create them through `python -m module3_hardening.provision_user --role user|operator|admin`; passwords are prompted without echo. The CLI initializes only missing schema objects and stores accounts in the configured SQLite database. Operators can run lab scenarios and perform containment/incident triage, while administrators can reset lab data and modify detection-rule settings or checklist records. Ordinary users have read-only SOC access. Unknown roles do not receive elevated permissions.

Mock-IdP sessions and Module 3 containment share the same SQLite session table. The mock IdP stores no raw bearer token; Module 3 derives audit attribution from the authenticated actor. Revocation verifies that the local synthetic session is revoked and that the mock resource denies subsequent access; it does not establish enterprise IdP revocation or detection of attacker token replay.

The API emits content-type, framing, referrer, and content-security headers. CORS is intentionally not enabled because the dashboard and API are same-origin. When a reverse proxy is used, `AITM_TRUSTED_PROXY_HOSTS` accepts only explicit IP addresses or CIDRs; wildcard trust is rejected. Configure the proxy to overwrite forwarded headers, and expose it only to trusted clients.
