import os
import tempfile
import time
import unittest

TEMP_DB = tempfile.NamedTemporaryFile(suffix=".sqlite3", delete=False)
TEMP_DB.close()
os.environ["ATTENDIQ_DATABASE"] = TEMP_DB.name

from backend import app as module  # noqa: E402


class AttendIQWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        module.initialize_database()

    def setUp(self):
        self.client = module.app.test_client()

    def login(self, email, password):
        return self.client.post("/api/login", json={"email": email, "password": password})

    def test_invalid_login_and_role_protection(self):
        self.assertEqual(self.login("student@attendiq.local", "wrong").status_code, 401)
        self.login("student@attendiq.local", "Student123!")
        self.assertEqual(self.client.get("/api/admin/users").status_code, 403)
        self.assertEqual(self.client.post("/api/sessions", json={"course_id": 1}).status_code, 403)
        self.client.post("/api/logout")
        self.assertEqual(self.client.get("/api/courses").status_code, 401)

    def test_live_qr_marks_attendance_once_and_rejects_expired_code(self):
        faculty = module.app.test_client()
        faculty.post("/api/login", json={"email": "faculty@attendiq.local", "password": "Faculty123!"})
        started = faculty.post("/api/sessions", json={"course_id": 1})
        self.assertEqual(started.status_code, 201)
        session_id = started.json["session_id"]
        qr = faculty.get(f"/api/sessions/{session_id}/qr")
        self.assertEqual(qr.status_code, 200)
        self.assertTrue(qr.json["qr_data"].startswith("data:image/png;base64,"))

        self.login("student@attendiq.local", "Student123!")
        self.assertEqual(self.client.post("/api/attendance/mark", json={"token": qr.json["token"]}).status_code, 200)
        self.assertEqual(self.client.post("/api/attendance/mark", json={"token": qr.json["token"]}).status_code, 409)
        expired = module.sign_token(session_id, int(time.time()) // module.TOKEN_SECONDS - 1)
        self.assertEqual(self.client.post("/api/attendance/mark", json={"token": expired}).status_code, 400)
        self.assertEqual(faculty.post(f"/api/sessions/{session_id}/end").status_code, 200)
        trend = self.client.get("/api/attendance/trend")
        self.assertEqual(trend.status_code, 200)
        self.assertEqual(trend.json["trend"][0]["percentage"], 100.0)


if __name__ == "__main__":
    unittest.main()
