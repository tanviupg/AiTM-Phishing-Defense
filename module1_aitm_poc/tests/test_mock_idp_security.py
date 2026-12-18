import socket

import pytest

from module1_aitm_poc import mock_idp
from module1_aitm_poc.lab_proxy import run_proxy
from module1_aitm_poc.mock_idp import (
    create_session,
    get_mock_credentials,
    is_valid_session,
    run_idp,
)
from module1_aitm_poc.session_store import MockIdPSessionStore
from module3_hardening import database


def test_mock_idp_refuses_production_even_when_explicitly_enabled(monkeypatch):
    monkeypatch.setenv("AITM_ENV", "production")
    monkeypatch.setenv("AITM_MOCK_IDP_ENABLED", "1")

    with pytest.raises(RuntimeError, match="development or isolated lab"):
        run_idp()


def test_mock_idp_requires_explicit_development_opt_in(monkeypatch):
    monkeypatch.setenv("AITM_ENV", "development")
    monkeypatch.delenv("AITM_MOCK_IDP_ENABLED", raising=False)

    with pytest.raises(RuntimeError, match="AITM_MOCK_IDP_ENABLED"):
        run_idp()


def test_mock_idp_rejects_non_loopback_bind_address(monkeypatch):
    monkeypatch.setenv("AITM_ENV", "development")
    monkeypatch.setenv("AITM_MOCK_IDP_ENABLED", "1")
    monkeypatch.setenv("AITM_MOCK_IDP_USER", "synthetic@example.test")
    monkeypatch.setenv("AITM_MOCK_IDP_PASSWORD", "synthetic-lab-password")
    monkeypatch.setenv("AITM_MOCK_IDP_OTP", "654321")

    with pytest.raises(RuntimeError, match="loopback"):
        run_idp(host="0.0.0.0")


def test_mock_idp_binds_localhost_to_a_loopback_address(monkeypatch, tmp_path):
    monkeypatch.setenv("AITM_ENV", "development")
    monkeypatch.setenv("AITM_MOCK_IDP_ENABLED", "1")
    monkeypatch.setenv("AITM_MOCK_IDP_USER", "synthetic@example.test")
    monkeypatch.setenv("AITM_MOCK_IDP_PASSWORD", "synthetic-lab-password")
    monkeypatch.setenv("AITM_MOCK_IDP_OTP", "654321")
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "mock-idp.sqlite3")

    server_type = mock_idp.http.server.ThreadingHTTPServer
    bound_addresses = []

    class StoppedServer(server_type):
        def __init__(self, address, handler):
            super().__init__(address, handler)
            bound_addresses.append(self.server_address)

        def serve_forever(self):
            raise KeyboardInterrupt

    monkeypatch.setattr(mock_idp.http.server, "ThreadingHTTPServer", StoppedServer)
    with socket.socket() as available_port:
        available_port.bind(("127.0.0.1", 0))
        port = available_port.getsockname()[1]
    run_idp(host="localhost", port=port)

    assert len(bound_addresses) == 1
    assert mock_idp.ipaddress.ip_address(bound_addresses[0][0]).is_loopback


def test_mock_idp_session_state_uses_module3_revocation(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "mock-idp-session.sqlite3")
    database.init_db()
    token = create_session("synthetic@example.test")
    session_id = MockIdPSessionStore().session_id_for_token(token)

    assert is_valid_session(token) is True
    result = database.revoke_session_db(session_id, performed_by="synthetic-operator")
    assert result["containment_verified"] is True
    assert is_valid_session(token) is False


def test_lab_proxy_refuses_production_and_non_loopback_startup(monkeypatch):
    monkeypatch.setenv("AITM_ENV", "production")
    monkeypatch.setenv("AITM_MOCK_IDP_ENABLED", "1")
    with pytest.raises(RuntimeError, match="development or isolated lab"):
        run_proxy()

    monkeypatch.setenv("AITM_ENV", "development")
    with pytest.raises(RuntimeError, match="loopback"):
        run_proxy(host="0.0.0.0")


@pytest.mark.parametrize(
    "missing_variable",
    ("AITM_MOCK_IDP_USER", "AITM_MOCK_IDP_PASSWORD", "AITM_MOCK_IDP_OTP"),
)
def test_mock_credentials_require_each_environment_variable(monkeypatch, missing_variable):
    monkeypatch.setenv("AITM_MOCK_IDP_USER", "synthetic@example.test")
    monkeypatch.setenv("AITM_MOCK_IDP_PASSWORD", "synthetic-lab-password")
    monkeypatch.setenv("AITM_MOCK_IDP_OTP", "654321")
    monkeypatch.delenv(missing_variable)

    with pytest.raises(RuntimeError, match=missing_variable):
        get_mock_credentials()


def test_mock_idp_refuses_to_start_without_credentials(monkeypatch):
    monkeypatch.setenv("AITM_ENV", "development")
    monkeypatch.setenv("AITM_MOCK_IDP_ENABLED", "1")
    monkeypatch.delenv("AITM_MOCK_IDP_USER", raising=False)
    monkeypatch.delenv("AITM_MOCK_IDP_PASSWORD", raising=False)
    monkeypatch.delenv("AITM_MOCK_IDP_OTP", raising=False)
    monkeypatch.setattr(
        mock_idp.http.server,
        "ThreadingHTTPServer",
        lambda *args, **kwargs: pytest.fail("server must not start without credentials"),
    )

    with pytest.raises(RuntimeError, match="AITM_MOCK_IDP_USER"):
        run_idp()


def test_mock_credentials_are_configurable_and_validate_otp(monkeypatch):
    monkeypatch.setenv("AITM_MOCK_IDP_USER", "synthetic@example.test")
    monkeypatch.setenv("AITM_MOCK_IDP_PASSWORD", "synthetic-lab-password")
    monkeypatch.setenv("AITM_MOCK_IDP_OTP", "654321")
    assert get_mock_credentials() == (
        "synthetic@example.test",
        "synthetic-lab-password",
        "654321",
    )

    monkeypatch.setenv("AITM_MOCK_IDP_OTP", "bad-code")
    with pytest.raises(RuntimeError, match="six digits"):
        get_mock_credentials()
