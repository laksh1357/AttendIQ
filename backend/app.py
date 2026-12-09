from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import sqlite3
import time
from datetime import datetime
from functools import wraps
from pathlib import Path

import qrcode
from flask import Flask, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
DATABASE = Path(os.environ.get("ATTENDIQ_DATABASE", ROOT / "instance" / "attendiq.sqlite3"))
TOKEN_SECRET = os.environ.get("ATTENDIQ_SECRET", "dev-only-change-this-secret")
TOKEN_SECONDS = 30

app = Flask(__name__, static_folder="../frontend/static", static_url_path="/static")
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-this-secret")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def db():
    if "db" not in g:
        DATABASE.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def initialize_database():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE)
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','faculty','student')),
            roll_number TEXT UNIQUE,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            faculty_id INTEGER NOT NULL REFERENCES users(id),
            minimum_attendance INTEGER NOT NULL DEFAULT 75 CHECK(minimum_attendance BETWEEN 1 AND 100),
            planned_sessions INTEGER NOT NULL DEFAULT 0 CHECK(planned_sessions >= 0)
        );
        CREATE TABLE IF NOT EXISTS enrollments (
            student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
            PRIMARY KEY(student_id, course_id)
        );
        CREATE TABLE IF NOT EXISTS attendance_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            course_id INTEGER NOT NULL REFERENCES courses(id),
            faculty_id INTEGER NOT NULL REFERENCES users(id),
            started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
        );
        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL REFERENCES users(id),
            session_id INTEGER NOT NULL REFERENCES attendance_sessions(id),
            marked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(student_id, session_id)
        );
    """)
    course_columns = {row[1] for row in connection.execute("PRAGMA table_info(courses)")}
    if "planned_sessions" not in course_columns:
        connection.execute("ALTER TABLE courses ADD COLUMN planned_sessions INTEGER NOT NULL DEFAULT 0")
    if connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        # Demonstration accounts. Change these credentials before any real deployment.
        users = [
            ("AttendIQ Admin", "admin@attendiq.local", "Admin123!", "admin", None),
            ("Aarav Faculty", "faculty@attendiq.local", "Faculty123!", "faculty", None),
            ("Aarav Student", "student@attendiq.local", "Student123!", "student", "STU001"),
        ]
        ids = {}
        for name, email, password, role, roll in users:
            cur = connection.execute("INSERT INTO users(name,email,password_hash,role,roll_number) VALUES(?,?,?,?,?)",
                                     (name, email, generate_password_hash(password), role, roll))
            ids[role] = cur.lastrowid
        course = connection.execute("INSERT INTO courses(code,name,faculty_id) VALUES(?,?,?)",
                                    ("CS101", "Introduction to Computing", ids["faculty"]))
        connection.execute("INSERT INTO enrollments(student_id,course_id) VALUES(?,?)",
                           (ids["student"], course.lastrowid))
    connection.commit()
    connection.close()


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    row = db().execute("SELECT id,name,email,role,roll_number FROM users WHERE id=?", (user_id,)).fetchone()
    return dict(row) if row else None


def require_auth(*roles):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify(error="Please sign in to continue."), 401
            if roles and user["role"] not in roles:
                return jsonify(error="You do not have access to this action."), 403
            g.user = user
            return fn(*args, **kwargs)
        return wrapped
    return decorator


def sign_token(session_id: int, bucket: int) -> str:
    payload = f"{session_id}.{bucket}"
    digest = hmac.new(TOKEN_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{digest}"


def validate_token(token: str):
    try:
        session_id_s, bucket_s, digest = token.split(".")
        session_id, bucket = int(session_id_s), int(bucket_s)
    except (ValueError, AttributeError):
        return None
    current_bucket = int(time.time()) // TOKEN_SECONDS
    if bucket != current_bucket or not hmac.compare_digest(sign_token(session_id, bucket), token):
        return None
    return session_id


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/api/health")
def health():
    return jsonify(status="ok", service="AttendIQ")


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    email, password = str(data.get("email", "")).strip(), str(data.get("password", ""))
    user = db().execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify(error="Email or password is incorrect."), 401
    session.clear()
    session["user_id"] = user["id"]
    return jsonify(user=current_user())


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
@require_auth()
def me():
    return jsonify(user=g.user)


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    name, email, password = (str(data.get(k, "")).strip() for k in ("name", "email", "password"))
    if not name or "@" not in email or len(password) < 8:
        return jsonify(error="Enter a name, valid email, and password with at least 8 characters."), 400
    try:
        cur = db().execute("INSERT INTO users(name,email,password_hash,role,roll_number) VALUES(?,?,?,'student',?)",
                           (name, email, generate_password_hash(password), str(data.get("roll_number", "")).strip() or None))
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="That email or roll number is already registered."), 409
    return jsonify(ok=True, user_id=cur.lastrowid), 201


@app.get("/api/courses")
@require_auth()
def courses():
    user = g.user
    if user["role"] == "student":
        rows = db().execute("""SELECT c.*,u.name faculty_name FROM courses c JOIN users u ON u.id=c.faculty_id
            JOIN enrollments e ON e.course_id=c.id WHERE e.student_id=? ORDER BY c.code""", (user["id"],)).fetchall()
    elif user["role"] == "faculty":
        rows = db().execute("SELECT c.*,u.name faculty_name FROM courses c JOIN users u ON u.id=c.faculty_id WHERE c.faculty_id=? ORDER BY c.code", (user["id"],)).fetchall()
    else:
        rows = db().execute("SELECT c.*,u.name faculty_name FROM courses c JOIN users u ON u.id=c.faculty_id ORDER BY c.code").fetchall()
    return jsonify(courses=[dict(row) for row in rows])


@app.get("/api/admin/users")
@require_auth("admin")
def list_users():
    rows = db().execute("SELECT id,name,email,role,roll_number FROM users ORDER BY role,name").fetchall()
    return jsonify(users=[dict(row) for row in rows])


@app.post("/api/admin/users")
@require_auth("admin")
def create_user():
    data = request.get_json(silent=True) or {}
    name, email = str(data.get("name", "")).strip(), str(data.get("email", "")).strip()
    role, password = data.get("role"), str(data.get("password", ""))
    if not name or "@" not in email or role not in ("faculty", "student") or len(password) < 8:
        return jsonify(error="Provide name, valid email, faculty/student role, and an 8+ character password."), 400
    try:
        cur = db().execute("INSERT INTO users(name,email,password_hash,role,roll_number) VALUES(?,?,?,?,?)",
                           (name,email,generate_password_hash(password),role,data.get("roll_number") if role == "student" else None))
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="Email or roll number already exists."), 409
    return jsonify(id=cur.lastrowid), 201


@app.post("/api/admin/courses")
@require_auth("admin")
def create_course():
    data = request.get_json(silent=True) or {}
    try:
        cur = db().execute("INSERT INTO courses(code,name,faculty_id,minimum_attendance,planned_sessions) VALUES(?,?,?,?,?)",
                           (str(data["code"]).strip().upper(), str(data["name"]).strip(), int(data["faculty_id"]), int(data.get("minimum_attendance",75)), int(data.get("planned_sessions",0))))
        db().commit()
    except (KeyError, TypeError, ValueError):
        return jsonify(error="Provide course code, name, faculty ID, and a valid threshold."), 400
    except sqlite3.IntegrityError:
        return jsonify(error="Course code must be unique and faculty ID must exist."), 409
    return jsonify(id=cur.lastrowid), 201


@app.post("/api/admin/enrollments")
@require_auth("admin")
def enroll_student():
    data = request.get_json(silent=True) or {}
    try:
        db().execute("INSERT INTO enrollments(student_id,course_id) VALUES(?,?)", (int(data["student_id"]), int(data["course_id"])))
        db().commit()
    except (KeyError, TypeError, ValueError):
        return jsonify(error="Provide student_id and course_id."), 400
    except sqlite3.IntegrityError:
        return jsonify(error="Student or course does not exist, or enrollment already exists."), 409
    return jsonify(ok=True), 201


@app.post("/api/sessions")
@require_auth("faculty", "admin")
def start_session():
    data = request.get_json(silent=True) or {}
    try:
        course_id = int(data["course_id"])
    except (KeyError, TypeError, ValueError):
        return jsonify(error="course_id is required."), 400
    course = db().execute("SELECT * FROM courses WHERE id=?", (course_id,)).fetchone()
    if not course or (g.user["role"] == "faculty" and course["faculty_id"] != g.user["id"]):
        return jsonify(error="Course not found or not assigned to you."), 404
    db().execute("UPDATE attendance_sessions SET active=0 WHERE course_id=? AND active=1", (course_id,))
    cur = db().execute("INSERT INTO attendance_sessions(course_id,faculty_id) VALUES(?,?)", (course_id,g.user["id"]))
    db().commit()
    return jsonify(session_id=cur.lastrowid, course=course["code"]), 201


@app.get("/api/sessions/<int:session_id>/qr")
@require_auth("faculty", "admin")
def get_qr(session_id):
    row = db().execute("SELECT s.*,c.code FROM attendance_sessions s JOIN courses c ON c.id=s.course_id WHERE s.id=?", (session_id,)).fetchone()
    if not row or not row["active"] or (g.user["role"] == "faculty" and row["faculty_id"] != g.user["id"]):
        return jsonify(error="Active session not found."), 404
    bucket = int(time.time()) // TOKEN_SECONDS
    token = sign_token(session_id, bucket)
    qr = qrcode.make(token)
    image = io.BytesIO()
    qr.save(image, format="PNG")
    return jsonify(token=token, qr_data="data:image/png;base64," + base64.b64encode(image.getvalue()).decode(),
                   expires_in=TOKEN_SECONDS - int(time.time()) % TOKEN_SECONDS, session_id=session_id, course=row["code"])


@app.post("/api/sessions/<int:session_id>/end")
@require_auth("faculty", "admin")
def end_session(session_id):
    query = "UPDATE attendance_sessions SET active=0 WHERE id=?"
    params = [session_id]
    if g.user["role"] == "faculty":
        query += " AND faculty_id=?"
        params.append(g.user["id"])
    cur = db().execute(query, params)
    db().commit()
    if not cur.rowcount:
        return jsonify(error="Session not found."), 404
    return jsonify(ok=True)


@app.post("/api/attendance/mark")
@require_auth("student")
def mark_attendance():
    data = request.get_json(silent=True) or {}
    session_id = validate_token(str(data.get("token", "")))
    if not session_id:
        return jsonify(error="This QR code has expired or is invalid. Scan the current code."), 400
    row = db().execute("SELECT s.course_id,s.active FROM attendance_sessions s WHERE s.id=?", (session_id,)).fetchone()
    if not row or not row["active"]:
        return jsonify(error="This attendance session is closed."), 400
    enrollment = db().execute("SELECT 1 FROM enrollments WHERE student_id=? AND course_id=?", (g.user["id"],row["course_id"])).fetchone()
    if not enrollment:
        return jsonify(error="You are not enrolled in this course."), 403
    try:
        db().execute("INSERT INTO attendance(student_id,session_id) VALUES(?,?)", (g.user["id"],session_id))
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="Attendance has already been marked for this session."), 409
    return jsonify(ok=True, message="Attendance marked successfully.")


@app.get("/api/attendance/summary")
@require_auth()
def attendance_summary():
    user, course_id = g.user, request.args.get("course_id", type=int)
    if user["role"] == "student":
        condition, params = "e.student_id=?", [user["id"]]
    elif user["role"] == "faculty":
        condition, params = "c.faculty_id=?", [user["id"]]
    else:
        condition, params = "1=1", []
    if course_id:
        condition += " AND c.id=?"
        params.append(course_id)
    query = f"""SELECT c.id course_id,c.code,c.name,c.minimum_attendance,
        u.id student_id,u.name student_name,u.roll_number,
        COUNT(DISTINCT s.id) total_sessions,COUNT(DISTINCT a.session_id) attended,
        CASE WHEN COUNT(DISTINCT s.id)=0 THEN 0 ELSE ROUND(100.0*COUNT(DISTINCT a.session_id)/COUNT(DISTINCT s.id),1) END percentage,
        c.planned_sessions
        FROM courses c JOIN users f ON f.id=c.faculty_id
        JOIN enrollments e ON e.course_id=c.id JOIN users u ON u.id=e.student_id
        LEFT JOIN attendance_sessions s ON s.course_id=c.id AND s.active=0
        LEFT JOIN attendance a ON a.session_id=s.id AND a.student_id=u.id
        WHERE {condition} GROUP BY c.id,u.id ORDER BY c.code,u.name"""
    rows = [dict(r) for r in db().execute(query, params).fetchall()]
    for row in rows:
        if row["planned_sessions"]:
            row["classes_remaining"] = max(0, row["planned_sessions"] - row["total_sessions"])
            row["classes_needed"] = max(0, int((row["minimum_attendance"] * row["planned_sessions"] + 99) // 100) - row["attended"])
            margin = row["classes_remaining"] - row["classes_needed"]
            row["risk"] = "shortage" if margin < 0 else ("warning" if margin <= 1 else "safe")
        else:
            row["classes_remaining"] = None
            row["classes_needed"] = None
            row["risk"] = "safe" if row["percentage"] > row["minimum_attendance"] else ("warning" if row["percentage"] >= row["minimum_attendance"] - 5 else "shortage")
    if user["role"] == "student":
        rows = [r for r in rows if r["student_id"] == user["id"]]
    return jsonify(summaries=rows)


@app.get("/api/attendance/trend")
@require_auth()
def attendance_trend():
    user = g.user
    if user["role"] == "student":
        scope, params = "e.student_id=?", [user["id"]]
    elif user["role"] == "faculty":
        scope, params = "c.faculty_id=?", [user["id"]]
    else:
        scope, params = "1=1", []
    query = f"""SELECT strftime('%Y-%m',s.started_at) month,
        COUNT(DISTINCT s.id) total_sessions,
        SUM(CASE WHEN a.id IS NOT NULL THEN 1 ELSE 0 END) attended_opportunities,
        COUNT(*) attendance_opportunities
        FROM attendance_sessions s JOIN courses c ON c.id=s.course_id
        JOIN enrollments e ON e.course_id=c.id
        LEFT JOIN attendance a ON a.session_id=s.id AND a.student_id=e.student_id
        WHERE s.active=0 AND {scope}
        GROUP BY strftime('%Y-%m',s.started_at) ORDER BY month DESC LIMIT 6"""
    rows = [dict(row) for row in reversed(db().execute(query, params).fetchall())]
    for row in rows:
        row["attended_sessions"] = row.pop("attended_opportunities")
        opportunities = row.pop("attendance_opportunities")
        row["percentage"] = round(100 * row["attended_sessions"] / opportunities, 1) if opportunities else 0
        row["label"] = datetime.strptime(row["month"], "%Y-%m").strftime("%b %y")
    return jsonify(trend=rows)


@app.get("/api/sessions/active")
@require_auth("faculty", "admin")
def active_sessions():
    if g.user["role"] == "admin":
        rows = db().execute("SELECT s.id session_id,c.code,c.name FROM attendance_sessions s JOIN courses c ON c.id=s.course_id WHERE s.active=1").fetchall()
    else:
        rows = db().execute("SELECT s.id session_id,c.code,c.name FROM attendance_sessions s JOIN courses c ON c.id=s.course_id WHERE s.active=1 AND s.faculty_id=?", (g.user["id"],)).fetchall()
    return jsonify(sessions=[dict(r) for r in rows])


initialize_database()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", port=int(os.environ.get("PORT", 5000)))
