# AttendIQ

AttendIQ is a web-based attendance management system for colleges and universities. Faculty start a course session and display a rotating QR code; enrolled students scan it to record attendance. The application blocks duplicate marks at both the API and SQLite constraint layers and reports course attendance against a configurable threshold.

The proposed project contribution is the combination of rotating session verification, duplicate protection, and attendance risk analytics. This is a project proposal, not a claim of patentability or global novelty. Rotating QR codes reduce reuse of old codes but cannot prevent a student from sharing a currently valid code. Stronger identity checks can be explored as a future enhancement.

## Current MVP

- Role-based accounts for admins, faculty, and students
- Student self-registration and admin creation of student/faculty accounts
- Course creation, faculty assignment, and student enrollment
- Faculty attendance sessions with HMAC-signed QR tokens that expire every 30 seconds
- Student attendance marking with enrollment validation and duplicate prevention
- Attendance summaries, configurable minimums, remaining-class shortage estimates, monthly trends, and CSV export
- Responsive dashboards for student, faculty, and admin workflows

The thresholds and risk bands are configurable examples for this project. Institutions should apply their own attendance rules.

## Run locally

Requires Python 3.10 or later.

```sh
cd AttendIQ
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m backend.app
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). SQLite is created at `instance/attendiq.sqlite3` on first launch. The first launch seeds one demo user per role and an example course.

| Role | Email | Password |
| --- | --- | --- |
| Admin | `admin@attendiq.local` | `Admin123!` |
| Faculty | `faculty@attendiq.local` | `Faculty123!` |
| Student | `student@attendiq.local` | `Student123!` |

These are local demonstration credentials. Before deployment, set unique `FLASK_SECRET_KEY` and `ATTENDIQ_SECRET` environment variables, use HTTPS, replace the demo database, and provision real accounts. The built-in secret defaults are for local development only.

## Main API routes

All request and response bodies use JSON unless noted.

| Method and route | Access | Purpose |
| --- | --- | --- |
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | Public / signed-in | Sign in, sign out, and inspect the current account |
| `POST /api/register` | Public | Create a student account |
| `GET /api/courses` | Signed-in | List courses visible to the current role |
| `POST /api/admin/users` | Admin | Create a student or faculty account |
| `POST /api/admin/courses` | Admin | Create a course and set its attendance threshold |
| `POST /api/admin/enrollments` | Admin | Enroll a student in a course |
| `POST /api/sessions` | Faculty / admin | Start an attendance session |
| `GET /api/sessions/<id>/qr` | Session owner / admin | Get current QR image and expiring token |
| `POST /api/sessions/<id>/end` | Session owner / admin | Close a session |
| `POST /api/attendance/mark` | Student | Validate token and record attendance |
| `GET /api/attendance/summary` | Signed-in | Get attendance and risk summaries |
| `GET /api/attendance/trend` | Signed-in | Get up to six monthly participation rates |

## Verify the core workflows

```sh
python -m unittest discover -s tests -v
```

The included tests cover invalid credentials, role-based access, QR generation, successful marking, duplicate rejection, expired-token rejection, session closure, and a monthly trend response.

## SDLC approach

AttendIQ follows a hybrid prototyping and incremental model. The first increment validates authentication, expiring QR generation, attendance marking, and duplicate prevention. Subsequent increments extend academic management, dashboards, reports, analytics, and risk guidance. The current repository provides an integrated prototype for those main flows.

When an admin sets a course's planned session count, the report estimates how many future classes each student needs to attend to reach the course minimum and how many remain. If planned sessions are left at zero, the app falls back to a current attendance band because it cannot forecast the course end state.

## Project structure

```text
backend/app.py             Flask API and SQLite schema
frontend/static/           Responsive interface and client-side behavior
requirements.txt           Python dependencies
instance/                  Local SQLite database (generated, not committed)
```
