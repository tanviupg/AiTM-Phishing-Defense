# Adversary-in-the-Middle (AiTM) Phishing Case Study & Technical Defense Report

**Track H:** Adversary-in-the-Middle Phishing Case Study  
**DeepCytes Cyber Labs UK — Fellowship Technical Problem Statements (p. 45 of 59)**  
**Authors:** Tanvi, Devyani, Vaishnavi, Josna  
**Repository:** [https://github.com/tanviupg/AiTM-Phishing-Defense](https://github.com/tanviupg/AiTM-Phishing-Defense)

---

## Executive Summary

This repository contains an isolated demonstration using a local mock identity provider, a loopback-only HTTP proxy, synthetic credentials, and disposable synthetic session cookies. It does not connect to a real identity provider, use real credentials or accounts, or provide a production identity-security control.

The lab demonstrates local authentication, observation of a synthetic cookie issuance, telemetry ingestion, detection of a separately labelled synthetic suspicious event, and revocation of the matching mock session. The integration test presents the resulting synthetic session to the protected mock portal before revocation and verifies access is denied afterward. This validates local session continuity and containment; it is not evidence that the proxy observed attacker replay or detected raw-token reuse. The actual successful login transaction is recorded as observed loopback HTTP telemetry; it does not establish that TLS anomalies or cookie replay were observed by the proxy. Suspicious replay and redirect indicators in generated fixtures are synthetic test inputs. Session revocation is verified against the mock portal, which returns HTTP 401 after revocation.

FIDO2/WebAuthn, passkeys, DPoP, mTLS, CAE, managed-device integration, and TLS certificate inspection are not implemented. The defensive checklist and threat discussion below are educational context, not evidence that these controls are deployed by this project.

---

## 1. Real-World Threat Landscape & Case Studies

### 1.1 Storm-0832 (DEV-1101) & Large-Scale Phishing-as-a-Service (PaaS)
Public reporting from Microsoft Threat Intelligence, Mandiant, and the Cybersecurity and Infrastructure Security Agency (CISA) highlights the explosive growth of **Phishing-as-a-Service (PaaS)** kits utilizing reverse-proxy architectures:

* **Storm-0832 (DEV-1101):** An open-market PaaS operation that sells automated AiTM phishing kits configured for Microsoft 365. For a modest subscription fee, threat actors gain access to automated domain-generation algorithms (DGA), automated TLS certificate provisioning via Let's Encrypt, and pre-packaged "phishlets" targeting corporate Single Sign-On (SSO) portals.
* **Widespread Enterprise Compromise:** Microsoft disclosed that a single AiTM campaign orchestrated via DEV-1101 targeted more than **10,000 enterprise organizations**, attempting session-hijacking against corporate email accounts to execute Business Email Compromise (BEC) and unauthorized financial wire fraud.
* **Post-Compromise Automation:** Once session cookies are stolen, automated scripts immediately access the victim's mailbox via the Microsoft Graph API, create malicious inbox forwarding rules to conceal attacker communications, and conduct secondary internal phishing attacks against the victim's colleagues.

```
+---------------+           +--------------------+           +----------------------+
|  Victim User  | <=======> |  AiTM Reverse      | <=======> |  Legitimate Identity  |
|  Workstation  |  HTTPS    |  Proxy (Evilginx)  |  HTTPS    |  Provider (Entra ID)  |
+---------------+           +--------------------+           +----------------------+
                                      |
                      Intercepts HTTP "Set-Cookie"
                      (session_token / ESTSAUTH / ESTSAUTHPERSISTENT)
                                      |
                                      v
                             +------------------+
                             | Stolen Credential| ===> Attacker Replays Token
                             | & Session Vault  |      (Full Account Hijack)
                             +------------------+
```

---

## 2. This Repository's Local Mock Architecture

The client, proxy, and mock IdP run on loopback addresses. The proxy accepts requests on `127.0.0.1:5002` and forwards them only to the fixed mock IdP at `http://127.0.0.1:5001`. Both services require explicit isolated-lab configuration and refuse non-loopback binding. The transport is HTTP, not HTTPS.

The mock IdP authenticates an operator-configured synthetic username and password, checks a configured synthetic six-digit OTP, and issues a disposable HttpOnly session cookie. The proxy relays the local form and MFA requests, observes the mock IdP's `303` response and `Set-Cookie` header, and correlates the cookie to a SHA-256-derived session identifier in the shared SQLite session store. Token values are not written to event fixtures, displayed in the portal, or returned by the loot endpoint.

For the successful MFA response, the event records the observed status-derived redirect count, loopback destination, client IP and user-agent, and mock session identifier. The scenario label and derived device identifier are identified as simulated or derived in telemetry provenance. TLS anomaly and replay are marked not observed for this HTTP issuance transaction. Separately generated suspicious redirect fixtures identify their redirect fields as simulated; they are detection test inputs, not observations from the login exchange.

The live integration test uses disposable credentials, a temporary SQLite database, and a temporary event-output directory. It verifies the local mock session can access the portal before revocation and that the same session is rejected with HTTP 401 afterward. This is a synthetic cookie-handling demonstration only; it is not a connection to a real identity provider or proof of compromise of any real account.

---

## 3. General Threat Background (Not a Repository Capability)

Traditional email security gateways (SEG), Web Content Filters, and Secure Web Gateways (SWG) rely on three primary defensive paradigms: URL blocklists, domain reputation scoring, and static webpage visual analysis. **AiTM reverse proxies systematically evade all three.**

### 3.1 Failure of URL & Domain Blocklists
* **Zero-Day Lookalike Domains:** Threat actors register newly created domains (NRDs) hours before launching an email campaign. Because blocklists (e.g., Spamhaus, Google Safe Browsing) require hours or days to crawl, analyze, and categorize malicious URLs, the attack window is completed before the domain appears on any list.
* **Dynamic Cloaking & IP Geofencing:** Advanced AiTM kits detect automated security crawlers (e.g., Microsoft Defender, Palo Alto WildFire) by inspecting User-Agent strings, checking for headless browser flags (`navigator.webdriver`), and verifying the source IP against known security vendor ASN ranges. If a crawler is detected, the proxy displays a benign 404 page or redirects to the authentic company homepage. Only legitimate victims receive the active phishing proxy.

### 3.2 Failure of Heuristic & Visual Scanners
* **100% Authentic Web Code:** Traditional heuristic engines look for mismatched CSS, suspicious form submission targets, or low-quality page clones. In an AiTM attack, **the HTML and CSS rendered in the browser are 100% genuine code directly fetched from Microsoft or Google**. Heuristic content scanners see authentic Microsoft copyrights, authentic company branding, and authentic cryptographic challenges.

### 3.3 The Core Root Cause: Channel De-coupling
Traditional authentication methods authenticate the user over whatever channel the user’s browser opened. The protocol does not bind the authentication assertion to the specific Fully Qualified Domain Name (FQDN) in the browser's address bar. Thus, a password or SMS code is universally valid whether sent to `microsoft.com` or `attacker-proxy.com`.

---

## 4. Implemented Detection and Containment

The application evaluates supplied synthetic event fields with database-configurable detection rules, calculates risk using its separate fixed formula (`30D + 20C + 25S + 15E + 10A`), persists event/session records, and creates incidents when its configured detection or investigation criteria are met. Enabled flags gate supported signals, weights scale detector contributions, and supported thresholds tune redirect-count (`DET-002`) and rapid-IP-change (`DET-005`) predicates. The live test distinguishes two kinds of evidence:

1. **Observed transaction:** the local mock login's actual loopback HTTP redirect and client context. The expected result is benign; TLS anomaly and replay are not observed.
2. **Simulated suspicious fixture:** a separately labelled synthetic event with simulated redirect-cycle and replay-related fields. It exercises detection and incident persistence while retaining the actual mock session identifier for containment linkage. These fields do not prove raw token reuse.

TLS/certificate analysis consumes telemetry supplied with an event; live TLS or certificate inspection is not implemented. Session/replay indicators are heuristics or synthetic inputs, not token-value correlation. FIDO2/WebAuthn and DPoP/mTLS are not implemented.

The integration test authenticates to the protected mock portal using the disposable session, invokes the authenticated containment API, verifies the shared session becomes revoked, and confirms the mock portal rejects subsequent access with HTTP 401. This verifies the mock-session lifecycle only. It does not demonstrate token theft from a real service, real-world attacker access, or enterprise-wide revocation.

## 5. Educational Controls and Planned Integrations

The following are defense concepts for discussion, not implemented integrations in this repository:

- FIDO2/WebAuthn and passkey enrollment or origin validation.
- DPoP, mTLS, or other cryptographic sender-constrained token enforcement.
- Continuous Access Evaluation (CAE) with an external identity provider.
- Managed-device or MDM compliance evaluation.
- TLS termination, certificate-chain inspection, SAN validation, or SNI analysis.
- External identity-provider, tenant, account, or production-session integration.

No protection from these controls should be inferred from the lab's simulated checklist or educational material.

---

## 6. Example Enterprise Hardening Checklist (Recommendations Only)

| Priority | Category | Control Title | Implementation Action | NIST / CISA Reference |
|---|---|---|---|---|
| **CRITICAL** | IDP_POLICY | Enforce Phishing-Resistant MFA | Mandate FIDO2 hardware keys or platform passkeys for all administrators. | NIST SP 800-63B § 5.1.7 |
| **CRITICAL** | WEBAUTHN | Strict Relying Party ID Origin Validation | Verify `clientDataJSON.origin` byte-for-byte against expected FQDN. | W3C WebAuthn § 7.2 |
| **CRITICAL** | TOKEN_BINDING | Deploy OAuth 2.0 DPoP (RFC 9449) | Bind API access tokens to asymmetric client key pairs. | RFC 9449 |
| **HIGH** | IDP_POLICY | Deprecate SMS & Voice OTP | Disable out-of-band cellular OTP in tenant authentication policies. | NIST SP 800-63B § 5.1.3 |
| **HIGH** | SESSION | Implement Continuous Access Evaluation (CAE) | Enable near-instantaneous token revocation upon critical security events. | NIST SP 800-63B § 7 |
| **HIGH** | CONDITIONAL | Require Compliant / Managed Device Trust | Restrict sensitive cloud resource access to MDM-enrolled devices. | CISA Zero Trust Pillar |
| **MEDIUM** | TRANSPORT | Enforce HSTS Preloading & DNS CAA | Mandate strict HTTPS across all subdomains with browser preload lists. | NIST SP 800-52 Rev 2 |

---

## 7. Conclusion and Scope

The project is an educational, defensive lab for synthetic telemetry and local session containment. It demonstrates a loopback HTTP exchange with a mock IdP, a disposable synthetic session cookie, event evaluation, a simulated suspicious detection fixture, and verified revocation against the mock portal.

No real identity provider is connected. No real credentials or accounts are used. The proxy and mock IdP use loopback HTTP. TLS certificate inspection is not implemented. FIDO2/WebAuthn and DPoP/mTLS are not implemented. The lab demonstrates synthetic session handling and defensive containment, not a production-ready identity security solution.
