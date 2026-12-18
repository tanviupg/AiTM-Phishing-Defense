"""
User Awareness Training & Interactive Quiz Engine (Screen 08 & Deliverable 6).
Provides structured educational lessons, interactive domain-verification exercises,
and a 8-question certification quiz for employees and security analysts.
"""

from typing import Any


LESSONS: list[dict[str, Any]] = [
    {
        "lesson_id": "LES-01",
        "title": "Understanding Adversary-in-the-Middle (AiTM) Phishing",
        "category": "Attack Mechanics",
        "summary": "How modern reverse proxies bypass passwords, SMS codes, and authenticator push notifications.",
        "content_markdown": """
### What is AiTM Phishing?
In a traditional credential phishing attack, attackers create a static fake page (e.g. `fakemicrosoft.com`) to steal your username and password. However, when companies enable **Multi-Factor Authentication (MFA)**, stolen passwords alone are useless to attackers.

To bypass MFA, attackers created **Adversary-in-the-Middle (AiTM)** phishing (using tools like *Evilginx2* and *Morker*).

#### The Attack Flow:
1. **The Bait**: Victim receives an email directing them to a lookalike domain (e.g., `login.microsoftonline.corp-auth-check.invalid`).
2. **The Relay**: An attacker-controlled **Reverse Proxy** sits between your browser and the genuine Microsoft/Google sign-in servers.
3. **Transparent Proxying**: Every request you make is forwarded to the real identity provider. You see genuine login screens, real branding, and real MFA prompts.
4. **Session Theft**: After successful MFA, the real identity provider may issue a **session token/cookie**. An AiTM proxy that obtains it may use the session to access resources until the session expires, is revoked, or another control blocks access.
        """,
        "key_takeaway": "A correct password, successful MFA approval, and a working login do NOT mean your connection is secure if an attacker is proxying your session."
    },
    {
        "lesson_id": "LES-02",
        "title": "Warning Signs & Domain Verification",
        "category": "Detection & Vigilance",
        "summary": "How to inspect the address bar and recognize abnormal authentication redirect behavior.",
        "content_markdown": """
### Why Traditional Phishing Defenses Fail:
- **The HTTPS Green Padlock**: HTTPS only means your connection to the *displayed domain* is encrypted. Attackers obtain legitimate, free SSL certificates (via Let's Encrypt) for their proxy domains.
- **URL Blocklists**: Attackers register brand new domains hours before launching a campaign. Blocklists haven't indexed them yet.
- **Visual Clones**: Because the proxy relays the real login page, visual logos and CSS are 100% authentic.

### What You Must Look For:
1. **The Exact Hostname in the Address Bar**: Check the root domain carefully. 
   - Genuine: `https://login.microsoftonline.com/...`
   - Attacker Proxy: `https://login.microsoftonline.com.secure-verify-session.net/...`
2. **Unexpected Redirect Loops**: Noticeable lag, flashing URL transitions, or landing on an unexpected intermediate page before reaching the dashboard.
3. **Unprompted MFA Prompts**: If you get an authenticator push notification or SMS code when you weren't actively logging in, do NOT approve it.
        """,
        "key_takeaway": "Always verify the address bar domain before typing your password or approving an authenticator prompt."
    },
    {
        "lesson_id": "LES-03",
        "title": "Phishing-Resistant Authentication: Passkeys & FIDO2",
        "category": "Hardening & Prevention",
        "summary": "How WebAuthn origin binding resists credential phishing by AiTM proxies.",
        "content_markdown": """
### How Passkeys (FIDO2 / WebAuthn) Resist Credential Phishing
Unlike passwords or 6-digit OTP codes, WebAuthn credentials are scoped to a relying party and assertions are associated with the browser's origin.

#### Why Origin Binding Helps
1. The browser checks that the requested relying party ID (`rpId`) is valid for the current origin.
2. A lookalike proxy origin generally cannot obtain an assertion for the legitimate service's relying party ID.
3. The relying party validates the challenge and origin before accepting an assertion.

When correctly implemented and configured, these checks make WebAuthn strongly resistant to the classic real-time credential-relay flow. They do not eliminate every session-theft, endpoint-compromise, malware, or post-authentication attack, and they do not prevent theft of an already authenticated session by themselves.

#### Emergency Response if You Suspect Compromise:
- Immediately report the email to your SOC using the "Report Phishing" button.
- Have the SOC revoke affected sessions and refresh tokens using the identity provider's supported controls.
- Update credentials and enroll in hardware security keys or passkeys.
        """,
        "key_takeaway": "Correctly deployed WebAuthn provides strong origin-bound resistance to credential phishing, but does not replace endpoint security or post-authentication session protection."
    }
]

QUIZ_QUESTIONS: list[dict[str, Any]] = [
    {
        "question_id": "Q-01",
        "question": "In an Adversary-in-the-Middle (AiTM) phishing attack, what is the primary objective of the attacker's reverse proxy?",
        "options": [
            "To permanently disable the victim's internet connection",
            "To relay real authentication traffic and capture a usable post-authentication session token",
            "To crack the victim's password hash using rainbow tables",
            "To send spam emails directly from the user's browser"
        ],
        "correct_index": 1,
        "explanation": "AiTM reverse proxies sit between the victim and legitimate identity provider to intercept and replay the authenticated session cookie/token (MITRE ATT&CK T1539/T1550.004)."
    },
    {
        "question_id": "Q-02",
        "question": "Why does a valid HTTPS certificate (lock icon) NOT protect a user from an AiTM phishing attack?",
        "options": [
            "HTTPS has been deprecated by web browsers",
            "HTTPS only encrypts the traffic between the browser and the displayed domain; attackers can obtain valid certificates for domains they control",
            "Certificates are only used for payment gateways, not authentication",
            "AiTM attacks only work on unencrypted HTTP connections"
        ],
        "correct_index": 1,
        "explanation": "A valid TLS certificate proves encryption to the destination domain, but does not prove that the domain belongs to the legitimate organization. Attackers easily obtain valid TLS certs for lookalike proxy domains."
    },
    {
        "question_id": "Q-03",
        "question": "Why can an attacker bypass conventional MFA (SMS OTP or Mobile App Push) using an AiTM proxy?",
        "options": [
            "The attacker hacks into the cellular carrier's SMS towers",
            "The attacker's reverse proxy relays the OTP prompt to the victim and forwards the victim's valid approval to the real IdP in real-time",
            "Conventional MFA algorithms have a known cryptographic backdoor",
            "Mobile authenticator apps do not work when WiFi is enabled"
        ],
        "correct_index": 1,
        "explanation": "Because the relay is live and transparent, the user receives and approves the genuine MFA prompt. Once the IdP validates it, the proxy captures the resulting session cookie."
    },
    {
        "question_id": "Q-04",
        "question": "Which authentication method provides origin-bound resistance to credential phishing?",
        "options": [
            "Longer alphanumeric passwords with special characters",
            "SMS text message verification codes",
            "FIDO2 / WebAuthn Passkeys with cryptographic origin binding",
            "Security questions regarding mother's maiden name"
        ],
        "correct_index": 2,
        "explanation": "When correctly implemented, WebAuthn binds an assertion to a relying party and browser origin, making classic real-time credential relay substantially harder. It does not prevent every endpoint compromise or post-authentication session theft."
    },
    {
        "question_id": "Q-05",
        "question": "What is the primary action a SOC analyst must execute immediately upon confirming an AiTM session hijacking alert?",
        "options": [
            "Wait 24 hours to see if more events occur",
            "Immediately revoke the affected user's active session tokens and initiate credential reset",
            "Delete the user's mailbox",
            "Reboot the corporate domain controller"
        ],
        "correct_index": 1,
        "explanation": "Revoking affected sessions through the identity provider can invalidate those sessions. The available revocation guarantees depend on the provider and session type."
    },
    {
        "question_id": "Q-06",
        "question": "How can DPoP or mTLS protect supported OAuth access tokens?",
        "options": [
            "Encrypts the user's hard drive",
            "Binds a supported access token to a client key that the resource server validates",
            "Forces users to change passwords every 30 days",
            "Prevents users from opening multiple browser tabs"
        ],
        "correct_index": 1,
        "explanation": "When correctly implemented, DPoP or mTLS can bind supported OAuth access-token use to a client key that the resource server validates. These controls are not implemented here and do not automatically protect generic session cookies or compromised endpoints."
    },
    {
        "question_id": "Q-07",
        "question": "In the AiTM Sentinel risk formula R = 30D + 20C + 25S + 15E + 10A, what does the variable 'S' represent?",
        "options": [
            "Server downtime indicator",
            "A replay-related session signal, such as a configured context or post-revocation indicator",
            "System RAM memory usage",
            "Spam email volume count"
        ],
        "correct_index": 1,
        "explanation": "S represents replay-related session signals (weight 25), such as configured session-context or post-revocation indicators. These are heuristic or synthetic signals; the detector does not compare raw token values to prove token reuse."
    },
    {
        "question_id": "Q-08",
        "question": "Why should detection systems avoid relying solely on IP address changes to flag session compromise?",
        "options": [
            "IP addresses are completely static and never change in modern networks",
            "Legitimate factors like corporate VPNs, mobile network handoffs, and CDNs frequently cause legitimate IP address shifts",
            "IP addresses cannot be logged by web servers",
            "Attackers never change their IP address"
        ],
        "correct_index": 1,
        "explanation": "Benign events like switching between WiFi and mobile data or toggling a corporate VPN produce IP shifts. A robust detector correlates IP shifts with redirect chains, TLS anomalies, and token binding to minimize false positives."
    }
]


def evaluate_quiz_submission(answers: dict[str, Any]) -> dict[str, Any]:
    """
    Evaluates a user's quiz submission.
    answers: dict mapping question_id -> selected integer option index
    Returns score, percentage, answer-free question feedback, and certification status.
    """
    questions_by_id = {question["question_id"]: question for question in QUIZ_QUESTIONS}
    for question_id, selected_index in answers.items():
        if type(selected_index) is not int:
            raise ValueError("Answer indices must be integers")
        question = questions_by_id.get(question_id)
        option_counts = (
            [len(question["options"])]
            if question is not None
            else [len(item["options"]) for item in QUIZ_QUESTIONS]
        )
        if not any(0 <= selected_index < option_count for option_count in option_counts):
            raise ValueError("Answer index is out of range")

    total = len(QUIZ_QUESTIONS)
    correct_count = 0
    feedback: list[dict[str, Any]] = []

    for q in QUIZ_QUESTIONS:
        qid = q["question_id"]
        chosen = answers.get(qid)
        is_correct = (chosen == q["correct_index"])
        if is_correct:
            correct_count += 1

        feedback.append({
            "question_id": qid,
            "question": q["question"],
            "selected_index": chosen,
            "is_correct": is_correct,
            "explanation": q["explanation"]
        })

    pct = round((correct_count / total) * 100, 1)
    passed = pct >= 75.0

    return {
        "total_questions": total,
        "correct_answers": correct_count,
        "score_percentage": pct,
        "passed": passed,
        "certificate_eligible": passed,
        "feedback": feedback,
        "status_message": (
            "Congratulations! You demonstrated strong awareness of AiTM phishing mechanics and FIDO2 defense."
            if passed else
            "Review the lesson materials on reverse proxies and passkey origin binding, then re-take the quiz."
        )
    }
