"""Create or update teacher credentials for the activities application."""

import getpass
import json
import secrets
from pathlib import Path

from app import hash_teacher_password


def main():
    username = input("Teacher username: ").strip()
    if not username:
        raise SystemExit("A username is required.")

    credentials_path = Path(__file__).with_name("teachers.json")
    try:
        data = json.loads(credentials_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {"teachers": {}}
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"Cannot read {credentials_path}: {error}") from error

    if (
        not isinstance(data, dict)
        or not isinstance(data.get("teachers"), dict)
    ):
        raise SystemExit(f"{credentials_path} has an invalid format.")

    password = getpass.getpass("Teacher password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if not password:
        raise SystemExit("A password is required.")
    if password != confirmation:
        raise SystemExit("The passwords do not match.")

    salt = secrets.token_bytes(16)
    password_hash = hash_teacher_password(password, salt)
    data["teachers"][username] = {
        "salt": salt.hex(),
        "password_hash": password_hash.hex(),
    }

    credentials_path.write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8"
    )
    credentials_path.chmod(0o600)
    print(f"Credentials saved for {username} in {credentials_path}.")


if __name__ == "__main__":
    main()
