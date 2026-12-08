import re
import unittest
from unittest.mock import patch

from werkzeug.security import check_password_hash, generate_password_hash

from backend import main


class AuthAppTests(unittest.TestCase):
    def setUp(self):
        main.app.config.update(TESTING=True)
        self.client = main.app.test_client()

    def test_protected_pages_and_dashboard_require_a_session(self):
        for page_path in ("/index.html", "/new-test.html", "/findings.html"):
            page = self.client.get(page_path)
            self.assertEqual(page.status_code, 302)
            self.assertEqual(page.headers["Location"], "/login.html")
        dashboard = self.client.get("/api/dashboard")

        self.assertEqual(dashboard.status_code, 401)

    def test_frontend_pages_and_assets_remain_available(self):
        page = self.client.get("/login.html")
        script = self.client.get("/js/auth.js")
        page_status = page.status_code
        script_status = script.status_code
        page.close()
        script.close()

        self.assertEqual(page_status, 200)
        self.assertEqual(script_status, 200)

    @patch("backend.main.get_user_by_email")
    def test_login_requires_the_human_check(self, get_user_by_email):
        response = self.client.post(
            "/api/auth/login",
            json={"email": "a@gmail.com", "password": "correct-horse"},
        )

        self.assertEqual(response.status_code, 400)
        get_user_by_email.assert_not_called()

    @patch("backend.main.get_user_by_id")
    @patch("backend.main.get_dashboard_data")
    @patch("backend.main.get_user_by_email")
    def test_login_dashboard_and_history_use_the_signed_in_user(
        self,
        get_user_by_email,
        get_dashboard_data,
        get_user_by_id,
    ):
        password_hash = generate_password_hash("correct-horse")
        user = {"id": 41, "name": "A User", "email": "a@gmail.com", "password": password_hash}
        get_user_by_email.return_value = user
        get_user_by_id.return_value = user
        get_dashboard_data.return_value = {
            "stats": {"total_scans": 1, "completed_scans": 0, "findings_count": 0},
            "history": [{
                "id": 9,
                "target_url": "https://owned.example",
                "status": "pending",
                "started_at": None,
                "completed_at": None,
                "findings_count": 0,
            }],
        }

        login = self.client.post(
            "/api/auth/login",
            json={
                "email": "a@gmail.com",
                "password": "correct-horse",
                "robot_check": True,
            },
        )
        dashboard = self.client.get("/api/dashboard")

        self.assertEqual(login.status_code, 200)
        self.assertEqual(dashboard.status_code, 200)
        self.assertEqual(dashboard.json["user"]["name"], "A User")
        self.assertEqual(dashboard.json["history"][0]["target_url"], "https://owned.example")
        get_dashboard_data.assert_called_once_with(41)

    @patch("backend.main.create_user_with_verified_email")
    def test_registration_requires_both_human_and_authorization_checks(self, create_user):
        with self.client.session_transaction() as user_session:
            user_session["verified_email"] = "a@gmail.com"

        response = self.client.post(
            "/api/auth/register",
            json={
                "full_name": "A User",
                "email": "a@gmail.com",
                "password": "correct-horse",
                "robot_check": True,
                "authorized_testing": False,
            },
        )

        self.assertEqual(response.status_code, 400)
        create_user.assert_not_called()

    @patch("backend.main.create_user_with_verified_email", return_value="created")
    def test_registration_verifies_code_and_stores_a_password_hash(self, create_user):
        with self.client.session_transaction() as user_session:
            user_session["verified_email"] = "a@gmail.com"

        response = self.client.post(
            "/api/auth/register",
            json={
                "full_name": "A User",
                "email": "A@GMAIL.COM",
                "password": "correct-horse",
                "robot_check": True,
                "authorized_testing": True,
            },
        )

        self.assertEqual(response.status_code, 201)
        name, email, password_hash = create_user.call_args.args
        self.assertEqual((name, email), ("A User", "a@gmail.com"))
        self.assertTrue(check_password_hash(password_hash, "correct-horse"))

    @patch("backend.main.create_user_with_verified_email")
    def test_registration_requires_email_verification_in_the_same_session(self, create_user):
        response = self.client.post(
            "/api/auth/register",
            json={
                "full_name": "A User",
                "email": "a@gmail.com",
                "password": "correct-horse",
                "robot_check": True,
                "authorized_testing": True,
            },
        )

        self.assertEqual(response.status_code, 400)
        create_user.assert_not_called()

    @patch("backend.main.verify_email_code", return_value=True)
    def test_verification_endpoint_normalizes_email_before_confirming_code(self, verify_email):
        response = self.client.post(
            "/api/auth/verify-code",
            json={"email": "PERSON@GMAIL.COM", "verification_code": "012345"},
        )

        self.assertEqual(response.status_code, 200)
        verify_email.assert_called_once_with("person@gmail.com", "012345")
        with self.client.session_transaction() as user_session:
            self.assertEqual(user_session["verified_email"], "person@gmail.com")

    @patch("backend.main.update_scan_status")
    @patch("backend.main.save_scan_findings", return_value=0)
    @patch("backend.main.FortifyScanner")
    @patch("backend.main.create_scan_for_user", return_value=73)
    @patch("backend.main.get_user_by_id", return_value={"id": 41, "name": "A User", "email": "a@gmail.com"})
    def test_scan_request_is_saved_under_the_authenticated_user(
        self,
        _get_user_by_id,
        create_scan,
        scanner_class,
        _save_findings,
        _update_status,
    ):
        # The endpoint runs the scanner synchronously (not just saving
        # a pending request), so the scanner and the findings/status
        # writes must be mocked too. The original test posted without
        # authorized_testing, which the endpoint requires, and left
        # the scanner unmocked, so it failed with 400 and would then
        # have tried a real DNS lookup and a real database write.
        scanner_class.return_value.scan.return_value.to_dict.return_value = {
            "target_url": "https://owned.example",
            "normalized_url": "https://owned.example/",
            "response": {"status_code": 200},
            "error": None,
            "checks": [
                {"check_name": "https_availability", "findings": []},
                {"check_name": "security_headers", "findings": []},
            ],
        }
        with self.client.session_transaction() as user_session:
            user_session["user_id"] = 41

        response = self.client.post(
            "/api/scans",
            json={
                "target_url": "https://owned.example",
                "checks": ["https_check", "headers_check"],
                "authorized_testing": True,
            },
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json["scan_id"], 73)
        self.assertEqual(response.json["status"], "completed")
        create_scan.assert_called_once_with(
            41,
            "https://owned.example",
            ["https_check", "headers_check"],
        )

    @patch("backend.main.save_email_verification_code")
    @patch("backend.main._send_verification_email")
    @patch("backend.main.verification_code_recently_sent", return_value=False)
    @patch("backend.main.get_user_by_email", return_value=None)
    def test_send_code_emails_and_stores_a_six_digit_code(
        self,
        _get_user_by_email,
        _recently_sent,
        send_email,
        save_code,
    ):
        response = self.client.post(
            "/api/auth/send-code",
            json={"email": "person@gmail.com"},
        )

        self.assertEqual(response.status_code, 200)
        email, code = send_email.call_args.args
        self.assertEqual(email, "person@gmail.com")
        self.assertRegex(code, re.compile(r"^\d{6}$"))
        save_code.assert_called_once_with(email, code)
        self.assertNotIn(code, response.get_data(as_text=True))

    @patch("backend.main.save_email_verification_code")
    @patch("backend.main._send_verification_email")
    @patch("backend.main.verification_code_recently_sent", return_value=True)
    @patch("backend.main.get_user_by_email", return_value=None)
    def test_send_code_is_limited_within_the_cooldown(
        self,
        _get_user_by_email,
        _recently_sent,
        send_email,
        save_code,
    ):
        response = self.client.post(
            "/api/auth/send-code",
            json={"email": "person@gmail.com"},
        )

        self.assertEqual(response.status_code, 429)
        send_email.assert_not_called()
        save_code.assert_not_called()


if __name__ == "__main__":
    unittest.main()
