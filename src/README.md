# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Teacher-only sign-up and unregistration
- Public view of activity participants

## Teacher Access

Only authenticated teachers can register or unregister students. Teacher
credentials are stored as salted password hashes in `src/teachers.json`, which
is excluded from Git.

Create a teacher account from the repository root:

```sh
python src/manage_teachers.py
```

The command prompts for a username and password; run it again to add or update
another teacher. The application returns an error from the login endpoint if
no teacher accounts have been configured.

Sessions use an HTTP-only, same-site cookie and expire after eight hours. For
stable sessions across server restarts (and when running multiple workers), set
a strong `SESSION_SECRET` environment variable. Generate one with:

```sh
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

## Getting Started

1. Install the dependencies:

   ```
   pip install fastapi uvicorn
   ```

2. Run the application:

   ```
   python app.py
   ```

3. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities with their details and current participant count |
| GET    | `/auth/status`                                                    | Check whether the current browser is signed in as a teacher          |
| POST   | `/auth/login`                                                     | Sign in with a teacher username and password                         |
| POST   | `/auth/logout`                                                    | Sign out                                                             |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Teacher-only student registration                                    |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Teacher-only unregistration                                        |

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
