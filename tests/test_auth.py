import hashlib
import hmac
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from src.app import (
    PASSWORD_HASH_ITERATIONS,
    SESSION_COOKIE_NAME,
    create_session_token,
    get_activities,
    get_session_username,
    hash_teacher_password,
    load_teacher_credentials,
    signup_for_activity,
    unregister_from_activity,
)


def make_request(cookie=None):
    headers = []
    if cookie:
        headers.append(
            (b"cookie", f"{SESSION_COOKIE_NAME}={cookie}".encode("ascii"))
        )
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": headers,
            "client": ("testclient", 123),
            "server": ("testserver", 80),
        }
    )


class TeacherAuthenticationTests(unittest.TestCase):
    def test_password_hash_uses_salt_and_validates_only_matching_password(self):
        salt = secrets.token_bytes(16)
        stored_hash = hash_teacher_password("teacher-password", salt)

        self.assertEqual(len(stored_hash), hashlib.sha256().digest_size)
        self.assertTrue(
            hmac.compare_digest(
                stored_hash,
                hashlib.pbkdf2_hmac(
                    "sha256",
                    b"teacher-password",
                    salt,
                    PASSWORD_HASH_ITERATIONS,
                ),
            )
        )
        self.assertNotEqual(
            stored_hash, hash_teacher_password("incorrect-password", salt)
        )

    def test_session_rejects_tampering_and_expired_tokens(self):
        token = create_session_token("teacher")
        expired_token = create_session_token("teacher", int(time.time()) - 1)

        self.assertEqual(get_session_username(token), "teacher")
        self.assertIsNone(get_session_username(token[:-1] + "x"))
        self.assertIsNone(get_session_username(expired_token))

    def test_unauthenticated_users_cannot_change_registrations(self):
        for operation in (signup_for_activity, unregister_from_activity):
            with self.subTest(operation=operation.__name__):
                with self.assertRaises(HTTPException) as error:
                    operation("Chess Club", "student@example.edu", make_request())
                self.assertEqual(error.exception.status_code, 401)

    def test_authenticated_teacher_can_manage_registrations(self):
        salt = secrets.token_bytes(16)
        password_hash = hash_teacher_password("teacher-password", salt)
        with tempfile.TemporaryDirectory() as directory:
            credentials_path = Path(directory) / "teachers.json"
            credentials_path.write_text(
                json.dumps(
                    {
                        "teachers": {
                            "teacher": {
                                "salt": salt.hex(),
                                "password_hash": password_hash.hex(),
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            with patch.dict("os.environ", {"TEACHERS_FILE": str(credentials_path)}):
                credentials = load_teacher_credentials()
                self.assertIn("teacher", credentials)

                original_participants = get_activities()["Chess Club"][
                    "participants"
                ].copy()
                request = make_request(create_session_token("teacher"))
                try:
                    signup_for_activity(
                        "Chess Club", "new-student@example.edu", request
                    )
                    self.assertIn(
                        "new-student@example.edu",
                        get_activities()["Chess Club"]["participants"],
                    )
                    unregister_from_activity(
                        "Chess Club", "new-student@example.edu", request
                    )
                    self.assertNotIn(
                        "new-student@example.edu",
                        get_activities()["Chess Club"]["participants"],
                    )
                finally:
                    get_activities()["Chess Club"][
                        "participants"
                    ] = original_participants


if __name__ == "__main__":
    unittest.main()
