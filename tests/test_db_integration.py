"""Live PostgreSQL integration tests for Fortify.

These tests use a REAL PostgreSQL server and a SEPARATE test
database — never the production database. They are skipped
automatically when no server is reachable, so the normal test suite
stays green on a machine without PostgreSQL.

Run them with a test database configured, for example::

    DB_NAME=fortify_test_db python -m unittest tests.test_db_integration -v

The test database is created automatically when the configured
PostgreSQL user has permission to do so. If DB_NAME is
``fortify_db`` (the production name) the whole file is skipped:
integration tests must never run against production data.
"""
import os
import unittest
import uuid

import psycopg2
from werkzeug.security import check_password_hash, generate_password_hash

# Read the connection settings before importing the application code
# (get_connection() reads these from the environment on every call,
# and load_dotenv() in the application does not override them).
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_PORT = os.environ.get("DB_PORT", "5432")
DB_NAME = os.environ.get("DB_NAME", "fortify_test_db")
DB_USER = os.environ.get("DB_USER", "postgres")
DB_PASSWORD = os.environ.get("DB_PASSWORD")


def _connect(database):
    return psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        database=database,
        user=DB_USER,
        password=DB_PASSWORD,
        connect_timeout=5,
    )


def _schema_path():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "backend", "database", "fortify_db.sql")


class DatabaseIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if DB_NAME == "fortify_db":
            raise unittest.SkipTest(
                "Refusing to run integration tests against "
                "the production database 'fortify_db'."
            )
        try:
            conn = _connect("postgres")
        except psycopg2.Error as exc:
            raise unittest.SkipTest(
                f"No PostgreSQL server reachable at {DB_HOST}:{DB_PORT}: {exc}"
            ) from exc
        conn.autocommit = True
        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT 1 FROM pg_database WHERE datname = %s;", (DB_NAME,)
                )
                if cursor.fetchone() is None:
                    cursor.execute(f'CREATE DATABASE "{DB_NAME}";')
        except psycopg2.Error as exc:
            raise unittest.SkipTest(
                f"Cannot create test database {DB_NAME!r}: {exc}"
            ) from exc
        finally:
            conn.close()

        # Apply the real schema to the test database (idempotent).
        with _connect(DB_NAME) as conn:
            with open(_schema_path(), encoding="utf-8") as handle:
                schema = handle.read()
            with conn.cursor() as cursor:
                cursor.execute(schema)
            conn.commit()

        # Import here, after the environment is known, so the
        # application code connects to the test database.
        global get_connection, check_database_connection
        global get_dashboard_data, get_scan_history
        global get_user_by_email, get_user_by_id
        global save_email_verification_code, verify_email_code
        global verification_code_recently_sent
        global create_user_with_verified_email
        global create_scan_for_user, save_scan_findings, update_scan_status
        from backend.database.connection import (
            check_database_connection,
            get_connection,
        )
        from backend.database.operations import (
            create_scan_for_user,
            create_user_with_verified_email,
            get_dashboard_data,
            get_scan_history,
            get_user_by_email,
            get_user_by_id,
            save_email_verification_code,
            save_scan_findings,
            update_scan_status,
            verification_code_recently_sent,
            verify_email_code,
        )

    def setUp(self):
        self._emails = []
        self._user_ids = []

    def tearDown(self):
        # Remove only the users this test created (and, via explicit
        # deletes, their targets, scans, findings and recommendations).
        if not self._user_ids:
            return
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    DELETE FROM recommendations
                    WHERE finding_id IN (
                        SELECT f.id FROM findings f
                        JOIN scans s ON s.id = f.scan_id
                        JOIN targets t ON t.id = s.target_id
                        WHERE t.user_id = ANY(%s)
                    );
                    DELETE FROM findings
                    WHERE scan_id IN (
                        SELECT s.id FROM scans s
                        JOIN targets t ON t.id = s.target_id
                        WHERE t.user_id = ANY(%s)
                    );
                    DELETE FROM scans
                    WHERE target_id IN (
                        SELECT id FROM targets WHERE user_id = ANY(%s)
                    );
                    DELETE FROM targets WHERE user_id = ANY(%s);
                    DELETE FROM users WHERE id = ANY(%s);
                    """,
                    (
                        self._user_ids,
                        self._user_ids,
                        self._user_ids,
                        self._user_ids,
                        self._user_ids,
                    ),
                )
            conn.commit()
        for email in self._emails:
            with get_connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "DELETE FROM email_verification_codes WHERE email = %s;",
                        (email,),
                    )
                conn.commit()

    # -- helpers ------------------------------------------------------
    def _email(self):
        email = f"fortify-test-{uuid.uuid4().hex[:12]}@gmail.com"
        self._emails.append(email)
        return email

    def _create_user(self, email=None, name="Test User"):
        email = email or self._email()
        save_email_verification_code(email, "123456")
        self.assertTrue(verify_email_code(email, "123456"))
        result = create_user_with_verified_email(
            name, email, generate_password_hash("TestPass123")
        )
        self.assertEqual(result, "created")
        user = get_user_by_email(email)
        self.assertIsNotNone(user)
        self._user_ids.append(user["id"])
        return user

    def _sql(self, statement, params=()):
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(statement, params)
                rows = cursor.fetchall() if cursor.description else None
            conn.commit()
        return rows

    # -- connection ---------------------------------------------------
    def test_connection_succeeds(self):
        ok, message = check_database_connection()
        self.assertTrue(ok, message)
        self.assertIn("PostgreSQL", message)

    def test_invalid_credentials_are_rejected(self):
        # A non-existent role is rejected under any authentication
        # method, including trust auth on a local socket (where a
        # password alone is ignored by design).
        with self.assertRaises(psycopg2.OperationalError):
            psycopg2.connect(
                host=DB_HOST,
                port=DB_PORT,
                database=DB_NAME,
                user="fortify_no_such_user_xyz",
                password="definitely-not-the-password",
                connect_timeout=5,
            )
        # The application's wrapper must not leak the password.
        import os as _os
        from unittest.mock import patch

        with patch.dict(
            _os.environ, {"DB_USER": "fortify_no_such_user_xyz"}
        ):
            with self.assertRaises(RuntimeError) as ctx:
                get_connection()
        self.assertNotIn("definitely-not-the-password", str(ctx.exception))
        self.assertIn(DB_HOST, str(ctx.exception))

    def test_missing_database_is_rejected(self):
        with self.assertRaises(psycopg2.OperationalError):
            _connect("fortify_no_such_database_xyz")

    def test_missing_tables_raise_instead_of_silently_failing(self):
        empty_db = "fortify_empty_test_db"
        conn = _connect("postgres")
        conn.autocommit = True
        try:
            with conn.cursor() as cursor:
                cursor.execute(f'DROP DATABASE IF EXISTS "{empty_db}";')
                cursor.execute(f'CREATE DATABASE "{empty_db}";')
        finally:
            conn.close()
        empty_conn = _connect(empty_db)
        try:
            with empty_conn.cursor() as cursor:
                with self.assertRaises(psycopg2.Error):
                    cursor.execute("SELECT id FROM users LIMIT 1;")
                empty_conn.rollback()
        finally:
            empty_conn.close()
            conn = _connect("postgres")
            conn.autocommit = True
            try:
                with conn.cursor() as cursor:
                    cursor.execute(f'DROP DATABASE IF EXISTS "{empty_db}";')
            finally:
                conn.close()

    # -- verification codes -------------------------------------------
    def test_user_registration_flow(self):
        email = self._email()
        user = self._create_user(email)
        self.assertEqual(get_user_by_id(user["id"])["email"], email)
        self.assertTrue(
            check_password_hash(user["password"], "TestPass123")
        )
        # A second registration for the same email is reported, not
        # duplicated: the verification row is gone after the first.
        save_email_verification_code(email, "654321")
        self.assertTrue(verify_email_code(email, "654321"))
        result = create_user_with_verified_email(
            "Test User", email, generate_password_hash("TestPass123")
        )
        self.assertEqual(result, "exists")

    def test_verification_code_is_stored_as_a_salted_hash(self):
        email = self._email()
        save_email_verification_code(email, "123456")
        rows = self._sql(
            "SELECT code_hash FROM email_verification_codes WHERE email = %s;",
            (email,),
        )
        self.assertEqual(len(rows), 1)
        code_hash = rows[0][0]
        self.assertNotEqual(code_hash, "123456")
        self.assertGreater(len(code_hash), 64)
        self.assertTrue(check_password_hash(code_hash, "123456"))
        self.assertFalse(check_password_hash(code_hash, "000000"))

    def test_wrong_code_is_rejected_and_attempts_are_counted(self):
        email = self._email()
        save_email_verification_code(email, "123456")
        self.assertFalse(verify_email_code(email, "000000"))
        self.assertFalse(verify_email_code(email, "111111"))
        rows = self._sql(
            "SELECT attempts FROM email_verification_codes WHERE email = %s;",
            (email,),
        )
        self.assertEqual(rows[0][0], 2)
        self.assertTrue(verify_email_code(email, "123456"))

    def test_expired_code_is_rejected(self):
        email = self._email()
        save_email_verification_code(email, "123456")
        self._sql(
            "UPDATE email_verification_codes "
            "SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 minute' "
            "WHERE email = %s;",
            (email,),
        )
        self.assertFalse(verify_email_code(email, "123456"))

    def test_verified_code_cannot_be_reused(self):
        email = self._email()
        save_email_verification_code(email, "123456")
        self.assertTrue(verify_email_code(email, "123456"))
        # Reuse is rejected, but the verified row stays so the user
        # can still register with it.
        self.assertFalse(verify_email_code(email, "123456"))
        rows = self._sql(
            "SELECT verified_at FROM email_verification_codes WHERE email = %s;",
            (email,),
        )
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(rows[0][0])
        result = create_user_with_verified_email(
            "Test User", email, generate_password_hash("TestPass123")
        )
        self.assertEqual(result, "created")
        user = get_user_by_email(email)
        self._user_ids.append(user["id"])

    def test_resend_cooldown(self):
        email = self._email()
        save_email_verification_code(email, "123456")
        self.assertTrue(verification_code_recently_sent(email))
        # A code sent 5 minutes ago (expires in 5 minutes) is outside
        # the 60-second cooldown.
        self._sql(
            "UPDATE email_verification_codes "
            "SET expires_at = CURRENT_TIMESTAMP + INTERVAL '5 minutes' "
            "WHERE email = %s;",
            (email,),
        )
        self.assertFalse(verification_code_recently_sent(email))

    # -- scans and findings -------------------------------------------
    def test_scan_creation_and_findings(self):
        user = self._create_user()
        scan_id = create_scan_for_user(
            user["id"], "https://owned.example", ["https_check", "headers_check"]
        )
        rows = self._sql(
            "SELECT authorization_confirmed FROM targets "
            "WHERE user_id = %s;",
            (user["id"],),
        )
        self.assertTrue(rows[0][0])
        rows = self._sql(
            "SELECT selected_checks FROM scans WHERE id = %s;", (scan_id,)
        )
        self.assertEqual(
            rows[0][0], ["https_check", "headers_check"]
        )
        saved = save_scan_findings(
            scan_id,
            [
                {
                    "check_name": "https_availability",
                    "findings": [
                        {
                            "name": "HTTPS",
                            "status": "available",
                            "severity": "info",
                            "description": "HTTPS is available.",
                            "evidence": "200",
                        }
                    ],
                },
                {
                    "check_name": "security_headers",
                    "findings": [
                        {
                            "name": "Strict-Transport-Security",
                            "status": "missing",
                            "severity": "high",
                            "description": "HSTS header is missing.",
                            "evidence": "No header",
                            "recommendation": "Add the HSTS header.",
                        }
                    ],
                },
            ],
        )
        # The passing (info) finding is not saved as a problem.
        self.assertEqual(saved, 1)
        rows = self._sql(
            "SELECT vulnerability_type, severity FROM findings "
            "WHERE scan_id = %s;",
            (scan_id,),
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1], "high")
        rows = self._sql(
            "SELECT recommendation FROM recommendations "
            "WHERE finding_id IN (SELECT id FROM findings WHERE scan_id = %s);",
            (scan_id,),
        )
        self.assertEqual(len(rows), 1)

    def test_scan_status_updates_set_timestamps(self):
        user = self._create_user()
        scan_id = create_scan_for_user(
            user["id"], "https://owned.example", ["https_check"]
        )
        update_scan_status(scan_id, "running")
        rows = self._sql(
            "SELECT status, started_at, completed_at FROM scans WHERE id = %s;",
            (scan_id,),
        )
        self.assertEqual(rows[0][0], "running")
        self.assertIsNotNone(rows[0][1])
        update_scan_status(scan_id, "completed")
        rows = self._sql(
            "SELECT status, started_at, completed_at FROM scans WHERE id = %s;",
            (scan_id,),
        )
        self.assertEqual(rows[0][0], "completed")
        self.assertIsNotNone(rows[0][1])
        self.assertIsNotNone(rows[0][2])

    def test_dashboard_and_history(self):
        user = self._create_user()
        scan_id = create_scan_for_user(
            user["id"], "https://owned.example", ["https_check"]
        )
        update_scan_status(scan_id, "completed")
        save_scan_findings(
            scan_id,
            [
                {
                    "check_name": "security_headers",
                    "findings": [
                        {
                            "name": "HSTS",
                            "status": "missing",
                            "severity": "high",
                            "description": "Missing.",
                            "evidence": "",
                        }
                    ],
                }
            ],
        )
        create_scan_for_user(
            user["id"], "https://other.example", ["https_check"]
        )
        dashboard = get_dashboard_data(user["id"])
        self.assertEqual(dashboard["stats"]["total_scans"], 2)
        self.assertEqual(dashboard["stats"]["completed_scans"], 1)
        self.assertEqual(dashboard["stats"]["findings_count"], 1)
        history = dashboard["history"]
        self.assertEqual(len(history), 2)
        # History is newest first, so the completed scan with the
        # finding is not necessarily history[0].
        self.assertEqual(
            sum(entry["findings_count"] for entry in history), 1
        )

    def test_user_data_isolation(self):
        user_a = self._create_user()
        user_b = self._create_user()
        create_scan_for_user(
            user_a["id"], "https://a.example", ["https_check"]
        )
        create_scan_for_user(
            user_b["id"], "https://b.example", ["https_check"]
        )
        self.assertEqual(
            get_dashboard_data(user_a["id"])["stats"]["total_scans"], 1
        )
        self.assertEqual(
            get_dashboard_data(user_b["id"])["stats"]["total_scans"], 1
        )
        # get_scan_history returns rows (id, url, status, ...).
        history_a = get_scan_history(user_a["id"])
        self.assertEqual(len(history_a), 1)
        self.assertIn("a.example", history_a[0][1])
        self.assertIsNone(get_user_by_email("nobody@example.com"))

    def test_foreign_key_violation_rolls_back_without_orphans(self):
        with self.assertRaises(Exception):
            create_scan_for_user(
                999999, "https://orphan.example", ["https_check"]
            )
        rows = self._sql(
            "SELECT COUNT(*) FROM targets WHERE url = %s;",
            ("https://orphan.example",),
        )
        self.assertEqual(rows[0][0], 0)


if __name__ == "__main__":
    unittest.main()
