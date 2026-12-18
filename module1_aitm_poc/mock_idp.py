"""
Safe Local Test Identity Provider (IdP) for AiTM Lab Simulation.
Runs on http://127.0.0.1:5001.

Simulates an enterprise Single Sign-On (SSO) login flow:
- Authenticates an operator-configured synthetic test user
- Challenges for an operator-configured MFA OTP
- Issues genuine HTTP session cookie (session_token=...)
- Supports administrative session revocation (simulated containment).
"""

import http.server
import html
import ipaddress
import json
import os
import secrets
import sys
import urllib.parse
from http.cookies import CookieError, SimpleCookie
from typing import Any, Optional

from module1_aitm_poc.session_store import MockIdPSessionStore
from module3_hardening.database import init_db

IDP_PORT = 5001
MAX_REQUEST_BODY_BYTES = 8192

SESSION_STORE = MockIdPSessionStore()
PENDING_MFA: dict[str, str] = {}  # mfa_state -> username
IDP_SERVER: Optional[http.server.ThreadingHTTPServer] = None


def create_session(username: str) -> str:
    token = f"LAB_AUTH_SESSION_{secrets.token_hex(16)}"
    SESSION_STORE.register(token, username)
    return token


def is_valid_session(token: str) -> bool:
    return SESSION_STORE.is_active(token)


def revoke_session(token: str) -> bool:
    return SESSION_STORE.revoke(token)


HTML_LOGIN = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Corporate Identity Provider - Sign In</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0B0F19; color: #F3F4F6; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
    .card { background: #111827; border: 1px solid #1F2937; border-radius: 10px; padding: 2rem; width: 360px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
    h2 { margin-top: 0; font-size: 1.25rem; color: #06B6D4; display: flex; align-items: center; gap: 0.5rem; }
    .badge { font-size: 0.65rem; background: #1E293B; border: 1px solid #334155; padding: 0.15rem 0.4rem; border-radius: 4px; color: #94A3B8; text-transform: uppercase; }
    input { width: 100%; box-sizing: border-box; background: #030712; border: 1px solid #374151; color: #fff; padding: 0.65rem; border-radius: 6px; margin: 0.5rem 0 1rem; }
    button { width: 100%; background: #0284C7; color: #fff; border: none; padding: 0.75rem; border-radius: 6px; font-weight: 600; cursor: pointer; }
    button:hover { background: #0369A1; }
    .note { font-size: 0.75rem; color: #9CA3AF; margin-top: 1rem; border-top: 1px solid #1F2937; padding-top: 0.75rem; }
    .error { color: #EF4444; font-size: 0.8rem; margin-bottom: 0.5rem; }
  </style>
</head>
<body>
  <div class="card">
    <h2><span>🛡️</span> Lab Identity Provider <span class="badge">Port 5001</span></h2>
    <p style="font-size: 0.85rem; color: #9CA3AF;">Authorized synthetic test environment</p>
    __ERROR__
    <form method="POST" action="/login">
      <label style="font-size: 0.8rem;">Email address</label>
      <input type="email" name="username" required>
      <label style="font-size: 0.8rem;">Password</label>
      <input type="password" name="password" required>
      <button type="submit">Sign In</button>
    </form>
    <div class="note">
      Synthetic lab credentials are configured by the operator.<br>
      This endpoint is only for isolated demonstrations.
    </div>
  </div>
</body>
</html>
"""

HTML_MFA = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Identity Provider - MFA Verification</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0B0F19; color: #F3F4F6; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
    .card { background: #111827; border: 1px solid #1F2937; border-radius: 10px; padding: 2rem; width: 360px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
    h2 { margin-top: 0; font-size: 1.25rem; color: #F59E0B; }
    input { width: 100%; box-sizing: border-box; background: #030712; border: 1px solid #374151; color: #fff; padding: 0.65rem; border-radius: 6px; margin: 0.5rem 0 1rem; text-align: center; letter-spacing: 0.2em; font-size: 1.25rem; font-family: monospace; }
    button { width: 100%; background: #D97706; color: #fff; border: none; padding: 0.75rem; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .note { font-size: 0.75rem; color: #9CA3AF; margin-top: 1rem; }
    .error { color: #EF4444; font-size: 0.8rem; margin-bottom: 0.5rem; }
  </style>
</head>
<body>
  <div class="card">
    <h2>🔐 Two-Factor Authentication</h2>
    <p style="font-size: 0.85rem; color: #9CA3AF;">Enter the 6-digit verification code from your authenticator app.</p>
    __ERROR__
    <form method="POST" action="/mfa">
      <input type="hidden" name="state" value="__STATE__">
      <input type="text" name="otp" placeholder="6-digit lab code" maxlength="6" required autofocus>
      <button type="submit">Verify Code</button>
    </form>
    <div class="note">Enter the synthetic lab code configured by the operator.</div>
  </div>
</body>
</html>
"""

HTML_PORTAL = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Enterprise Portal - Authenticated Session</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0B0F19; color: #F3F4F6; margin: 0; padding: 2rem; }
    .container { max-width: 800px; margin: 0 auto; background: #111827; border: 1px solid #1F2937; border-radius: 12px; padding: 2rem; }
    .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1F2937; padding-bottom: 1rem; margin-bottom: 1.5rem; }
    .badge { background: rgba(16, 185, 129, 0.2); border: 1px solid #10B981; color: #10B981; padding: 0.3rem 0.8rem; border-radius: 9999px; font-size: 0.8rem; font-weight: 700; }
    button { background: #EF4444; color: #fff; border: none; padding: 0.5rem 1rem; border-radius: 6px; cursor: pointer; font-weight: 600; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h2 style="margin: 0; color: #F3F4F6;">🏢 Enterprise Cloud Portal</h2>
        <span style="font-size: 0.8rem; color: #9CA3AF;">Authenticated User: __USER__</span>
      </div>
      <span class="badge">ACTIVE SESSION</span>
    </div>
    <p>You have successfully authenticated through Single Sign-On.</p>
    <p style="font-size: 0.8rem; color: #9CA3AF;">
      This isolated lab portal uses an HttpOnly synthetic session cookie. The cookie value is never displayed.
    </p>
    <form method="POST" action="/logout">
      <button type="submit">Sign Out</button>
    </form>
  </div>
</body>
</html>
"""


class MockIdPHandler(http.server.BaseHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'",
        )
        super().end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/", "/login"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_LOGIN.replace("__ERROR__", "").encode("utf-8"))

        elif path == "/portal":
            token = self._extract_session_cookie()
            session = SESSION_STORE.get(token) if token else None
            if not session or not is_valid_session(token):
                self.send_response(401)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                content = "<h2>401 Unauthorized</h2><p>Invalid or revoked session token. Authentication required.</p><a href='/login'>Return to Login</a>"
                self.wfile.write(content.encode("utf-8"))
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            page = HTML_PORTAL.replace("__USER__", html_escape(session["user_alias"]))
            self.wfile.write(page.encode("utf-8"))

        elif path == "/api/active_sessions":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            sessions = SESSION_STORE.list_active()
            self.wfile.write(json.dumps({"sessions": sessions}).encode("utf-8"))

        elif path == "/api/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "running", "idp_port": IDP_PORT}).encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self.send_error(400)
            return
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            self.send_error(413)
            return
        try:
            body = self.rfile.read(length).decode("utf-8")
        except UnicodeDecodeError:
            self.send_error(400)
            return
        params = urllib.parse.parse_qs(body)
        test_user, test_password, test_otp = get_mock_credentials()

        if path == "/login":
            username = params.get("username", [""])[0]
            password = params.get("password", [""])[0]

            if secrets.compare_digest(username.encode("utf-8"), test_user.encode("utf-8")) and secrets.compare_digest(
                password.encode("utf-8"), test_password.encode("utf-8")
            ):
                state = secrets.token_hex(8)
                PENDING_MFA[state] = username
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                html = HTML_MFA.replace("__STATE__", state).replace("__ERROR__", "")
                self.wfile.write(html.encode("utf-8"))
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                err = "<div class='error'>Invalid credentials.</div>"
                self.wfile.write(HTML_LOGIN.replace("__ERROR__", err).encode("utf-8"))

        elif path == "/mfa":
            state = params.get("state", [""])[0]
            otp = params.get("otp", [""])[0]

            if state in PENDING_MFA and secrets.compare_digest(otp.encode("utf-8"), test_otp.encode("utf-8")):
                username = PENDING_MFA.pop(state)
                session_token = create_session(username)

                # Set session cookie on IdP domain
                self.send_response(303)
                self.send_header("Location", "/portal")
                self.send_header(
                    "Set-Cookie",
                    f"session_token={session_token}; Path=/; HttpOnly; SameSite=Strict",
                )
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                err = "<div class='error'>Invalid verification code.</div>"
                self.wfile.write(HTML_MFA.replace("__STATE__", state).replace("__ERROR__", err).encode("utf-8"))

        elif path == "/logout":
            token = self._extract_session_cookie()
            if token:
                revoke_session(token)
            self.send_response(303)
            self.send_header("Location", "/login")
            self.send_header("Set-Cookie", "session_token=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
            self.end_headers()

        else:
            self.send_response(404)
            self.end_headers()

    def _extract_session_cookie(self) -> Optional[str]:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
            if "session_token" in cookie:
                return cookie["session_token"].value
        except CookieError:
            pass
        return None

    def log_message(self, format: str, *args: Any) -> None:
        # Clean custom logging
        sys.stderr.write(f"[Mock IdP:5001] {self.address_string()} - {format % args}\n")


def run_idp(host: str = "127.0.0.1", port: int = IDP_PORT) -> None:
    global IDP_SERVER
    environment = os.environ.get("AITM_ENV", "production").strip().lower()
    if environment not in {"development", "dev", "local", "lab"}:
        raise RuntimeError("The mock IdP can only run in development or isolated lab mode")
    if os.environ.get("AITM_MOCK_IDP_ENABLED", "").strip().lower() not in {"1", "true", "yes"}:
        raise RuntimeError("Set AITM_MOCK_IDP_ENABLED=1 to explicitly enable the lab-only mock IdP")
    bind_host = "127.0.0.1" if host.lower() == "localhost" else host
    if bind_host != "127.0.0.1":
        try:
            if not ipaddress.ip_address(bind_host).is_loopback:
                raise RuntimeError("The mock IdP may bind only to a loopback interface")
        except ValueError as exc:
            raise RuntimeError("The mock IdP may bind only to localhost or a loopback IP") from exc
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    get_mock_credentials()
    init_db()
    server = http.server.ThreadingHTTPServer((bind_host, port), MockIdPHandler)
    IDP_SERVER = server
    print(f"[*] Safe Test Identity Provider running at http://{bind_host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Shutting down Test IdP...")
    finally:
        server.server_close()
        IDP_SERVER = None


def get_mock_credentials() -> tuple[str, str, str]:
    """Return operator-configured synthetic credentials; no credentials are supplied by default."""
    username = os.environ.get("AITM_MOCK_IDP_USER", "")
    password = os.environ.get("AITM_MOCK_IDP_PASSWORD", "")
    otp = os.environ.get("AITM_MOCK_IDP_OTP", "")
    missing = [
        name
        for name, value in (
            ("AITM_MOCK_IDP_USER", username),
            ("AITM_MOCK_IDP_PASSWORD", password),
            ("AITM_MOCK_IDP_OTP", otp),
        )
        if not value
    ]
    if missing:
        raise RuntimeError(f"Missing required mock IdP environment variable(s): {', '.join(missing)}")
    if len(otp) != 6 or not otp.isdigit():
        raise RuntimeError("Mock IdP credentials must be non-empty and the OTP must contain six digits")
    return username, password, otp


def html_escape(value: str) -> str:
    return html.escape(value, quote=True)


if __name__ == "__main__":
    run_idp()
