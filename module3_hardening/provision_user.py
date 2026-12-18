"""Interactively provision a local application account without default credentials."""

import argparse
from getpass import getpass

from module3_hardening.database import create_auth_user, init_db


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("user", "operator", "admin"), required=True)
    args = parser.parse_args(argv)

    username = input("Username: ").strip()
    password = getpass("Password (12+ characters): ")
    confirmation = getpass("Confirm password: ")
    if len(password) < 12:
        parser.error("password must be at least 12 characters")
    if password != confirmation:
        parser.error("password confirmation does not match")

    init_db()
    user = create_auth_user(username, password, role=args.role)
    print(f"Created {user['role']} account for {user['username']}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
