from unittest.mock import patch

import pytest

from module3_hardening import database
from module3_hardening.provision_user import main


def test_provision_user_creates_only_the_explicitly_requested_account(tmp_path, capsys):
    with patch.object(database, "DB_PATH", tmp_path / "provision.sqlite3"), \
            patch("builtins.input", return_value="synthetic-admin"), \
            patch("module3_hardening.provision_user.getpass",
                  side_effect=["synthetic-long-password", "synthetic-long-password"]):
        assert main(["--role", "admin"]) == 0
        assert database.authenticate_user("synthetic-admin", "synthetic-long-password")["role"] == "admin"
    output = capsys.readouterr().out
    assert "Created admin account" in output
    assert "synthetic-long-password" not in output


def test_provision_user_rejects_short_or_mismatched_password_before_initializing(tmp_path):
    db_path = tmp_path / "not-created.sqlite3"
    with patch.object(database, "DB_PATH", db_path), \
            patch("builtins.input", return_value="synthetic-user"), \
            patch("module3_hardening.provision_user.getpass", return_value="short"):
        with pytest.raises(SystemExit):
            main(["--role", "user"])
    assert not db_path.exists()
