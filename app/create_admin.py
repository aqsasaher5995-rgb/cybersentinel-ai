"""Create the first admin account (or reset a lost password).

    python -m app.create_admin yourname
"""
import getpass
import sys

from app import audit
from app.auth import users


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python -m app.create_admin <username>")
    name = sys.argv[1]
    pw = getpass.getpass("Password (10+ characters): ")
    if pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match.")
    try:
        existing = users.get_user(name)
        if existing:
            users.set_password(name, pw)
            audit.record("password_reset_cli", "cli", target=existing["username"])
            print(f"Password updated for existing user '{existing['username']}' (role unchanged: {existing['role']}).")
        else:
            users.create_user(name, pw, "admin")
            audit.record("user_created", "cli", target=f"{name.strip().lower()} (admin)")
            print(f"Admin '{name.strip().lower()}' created. You can now log in.")
    except users.UserError as e:
        sys.exit(f"Error: {e}")


if __name__ == "__main__":
    main()
