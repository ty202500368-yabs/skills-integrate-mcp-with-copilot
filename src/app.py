"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse

PASSWORD_HASH_ITERATIONS = 600_000
SESSION_DURATION_SECONDS = 8 * 60 * 60
SESSION_COOKIE_NAME = "teacher_session"
TEACHERS_FILE = Path(__file__).with_name("teachers.json")
SESSION_SIGNING_KEY = os.environ.get("SESSION_SECRET", "").encode("utf-8")
if not SESSION_SIGNING_KEY:
    SESSION_SIGNING_KEY = secrets.token_bytes(32)

logger = logging.getLogger(__name__)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1)


def hash_teacher_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS
    )


def load_teacher_credentials() -> dict[str, tuple[bytes, bytes]]:
    credentials_path = Path(os.environ.get("TEACHERS_FILE", TEACHERS_FILE))
    try:
        data = json.loads(credentials_path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="Teacher accounts are not configured. See src/README.md.",
        ) from error
    except (OSError, json.JSONDecodeError) as error:
        logger.exception("Unable to read teacher credentials from %s", credentials_path)
        raise HTTPException(
            status_code=503, detail="Teacher accounts cannot be loaded."
        ) from error

    teachers = data.get("teachers") if isinstance(data, dict) else None
    if not isinstance(teachers, dict) or not teachers:
        raise HTTPException(
            status_code=503, detail="Teacher accounts are not configured."
        )

    parsed_credentials = {}
    for username, record in teachers.items():
        if not isinstance(username, str) or not username or not isinstance(record, dict):
            raise HTTPException(
                status_code=503, detail="Teacher account configuration is invalid."
            )
        try:
            salt = bytes.fromhex(record["salt"])
            password_hash = bytes.fromhex(record["password_hash"])
        except (KeyError, TypeError, ValueError) as error:
            raise HTTPException(
                status_code=503, detail="Teacher account configuration is invalid."
            ) from error
        if len(salt) < 16 or len(password_hash) != hashlib.sha256().digest_size:
            raise HTTPException(
                status_code=503, detail="Teacher account configuration is invalid."
            )
        parsed_credentials[username] = (salt, password_hash)

    return parsed_credentials


def create_session_token(username: str, expires_at: int | None = None) -> str:
    payload = {
        "username": username,
        "expires_at": expires_at or int(time.time()) + SESSION_DURATION_SECONDS,
    }
    encoded_payload = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=")
    signature = hmac.new(
        SESSION_SIGNING_KEY, encoded_payload, hashlib.sha256
    ).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=")
    return f"{encoded_payload.decode('ascii')}.{encoded_signature.decode('ascii')}"


def get_session_username(token: str | None) -> str | None:
    if not token:
        return None

    try:
        encoded_payload, encoded_signature = token.encode("ascii").split(b".", 1)
        signature = base64.urlsafe_b64decode(
            encoded_signature + b"=" * (-len(encoded_signature) % 4)
        )
        expected_signature = hmac.new(
            SESSION_SIGNING_KEY, encoded_payload, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(signature, expected_signature):
            return None

        payload = json.loads(
            base64.urlsafe_b64decode(
                encoded_payload + b"=" * (-len(encoded_payload) % 4)
            )
        )
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None

    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("username"), str)
        or not isinstance(payload.get("expires_at"), int)
        or payload["expires_at"] <= int(time.time())
    ):
        return None
    return payload["username"]


def require_teacher(request: Request) -> str:
    username = get_session_username(request.cookies.get(SESSION_COOKIE_NAME))
    if username is None:
        raise HTTPException(status_code=401, detail="Teacher login required")
    if username not in load_teacher_credentials():
        raise HTTPException(status_code=401, detail="Teacher login required")
    return username

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")

# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/activities")
def get_activities():
    return activities


@app.get("/auth/status")
def get_auth_status(request: Request):
    username = get_session_username(request.cookies.get(SESSION_COOKIE_NAME))
    if username is not None and username not in load_teacher_credentials():
        username = None
    return {"authenticated": username is not None}


@app.post("/auth/login")
def login(credentials: LoginRequest, request: Request, response: Response):
    teachers = load_teacher_credentials()
    teacher = teachers.get(credentials.username)
    salt, expected_hash = teacher or (b"\0" * 16, b"\0" * hashlib.sha256().digest_size)
    supplied_hash = hash_teacher_password(credentials.password, salt)

    if teacher is None or not hmac.compare_digest(supplied_hash, expected_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=create_session_token(credentials.username),
        max_age=SESSION_DURATION_SECONDS,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    return {"message": "Logged in"}


@app.post("/auth/logout")
def logout(request: Request, response: Response):
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    return {"message": "Logged out"}


@app.post("/activities/{activity_name}/signup")
def signup_for_activity(activity_name: str, email: str, request: Request):
    """Sign up a student for an activity"""
    require_teacher(request)

    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete("/activities/{activity_name}/unregister")
def unregister_from_activity(activity_name: str, email: str, request: Request):
    """Unregister a student from an activity"""
    require_teacher(request)

    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
