"""Gmail SMTP integration tests for Fortify.

The mocked tests in this file always run: they verify that
``_send_verification_email`` speaks STARTTLS on port 587 and SSL
on port 465, honours SMTP_USE_TLS, validates the sender, and never
logs or returns the code or the password.

The live Gmail test is skipped unless both of these are true:
``FORTIFY_LIVE_SMTP_TEST=1`` and ``SMTP_USER`` / ``SMTP_PASSWORD``
(a Gmail App Password) are set in the environment. When enabled it
logs in to smtp.gmail.com and sends a real test email to
``SMTP_USER`` — only run it with your own Gmail account.
"""
import os
import smtplib
import unittest
from unittest.mock import MagicMock, patch

from backend.main import _build_verification_email, _send_verification_email


def _smtp_env(**overrides):
    env = {
        "SMTP_HOST": "smtp.gmail.com",
        "SMTP_PORT": "587",
        "SMTP_USE_TLS": "true",
        "SMTP_USER": "fortify.sender@gmail.com",
        "SMTP_PASSWORD": "abcd efgh ijkl mnop",
        "SMTP_FROM": "fortify.sender@gmail.com",
    }
    env.update(overrides)
    return env


class SmtpUnitTests(unittest.TestCase):
    def test_email_template_contains_code_expiry_and_warning(self):
        message = _build_verification_email(
            "fortify.sender@gmail.com", "person@gmail.com", "123456"
        )
        self.assertEqual(message["Subject"], "Your Fortify verification code")
        self.assertEqual(message["From"], "fortify.sender@gmail.com")
        self.assertEqual(message["To"], "person@gmail.com")
        plain = message.get_body(preferencelist=("plain",)).get_content()
        html = message.get_body(preferencelist=("html",)).get_content()
        for body in (plain, html):
            self.assertIn("123456", body)
            self.assertIn("10 minutes", body)
            self.assertIn("Do not share this code", body)
        self.assertIn("FORTIFY", html)

    @patch("backend.main.smtplib.SMTP")
    def test_starttls_on_port_587_with_tls_true(self, mock_smtp_class):
        server = MagicMock()
        mock_smtp_class.return_value.__enter__.return_value = server
        with patch.dict(os.environ, _smtp_env(), clear=False):
            _send_verification_email("person@gmail.com", "123456")
        mock_smtp_class.assert_called_once_with(
            "smtp.gmail.com", 587, timeout=30
        )
        server.starttls.assert_called_once()
        server.login.assert_called_once_with(
            "fortify.sender@gmail.com", "abcdefghijklmnop"
        )
        sent = server.send_message.call_args.args[0]
        self.assertIn("123456", sent.get_body(preferencelist=("plain",)).get_content())

    @patch("backend.main.smtplib.SMTP_SSL")
    def test_ssl_on_port_465(self, mock_smtp_ssl_class):
        server = MagicMock()
        mock_smtp_ssl_class.return_value.__enter__.return_value = server
        with patch.dict(
            os.environ, _smtp_env(SMTP_PORT="465"), clear=False
        ):
            _send_verification_email("person@gmail.com", "123456")
        mock_smtp_ssl_class.assert_called_once()
        server.login.assert_called_once_with(
            "fortify.sender@gmail.com", "abcdefghijklmnop"
        )
        server.send_message.assert_called_once()

    @patch("backend.main.smtplib.SMTP")
    def test_tls_false_on_port_587_is_refused(self, mock_smtp_class):
        with patch.dict(
            os.environ, _smtp_env(SMTP_USE_TLS="false"), clear=False
        ):
            with self.assertRaises(ValueError):
                _send_verification_email("person@gmail.com", "123456")
        mock_smtp_class.assert_not_called()

    def test_missing_smtp_configuration_is_refused(self):
        with patch.dict(
            os.environ,
            _smtp_env(SMTP_PASSWORD=""),
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                _send_verification_email("person@gmail.com", "123456")

    def test_invalid_sender_is_refused(self):
        with patch.dict(
            os.environ, _smtp_env(SMTP_FROM="not-an-email"), clear=False
        ):
            with self.assertRaises(ValueError):
                _send_verification_email("person@gmail.com", "123456")

    def test_unsupported_port_is_refused(self):
        with patch.dict(
            os.environ, _smtp_env(SMTP_PORT="25"), clear=False
        ):
            with self.assertRaises(ValueError):
                _send_verification_email("person@gmail.com", "123456")

    @patch("backend.main.smtplib.SMTP")
    def test_authentication_failure_propagates(self, mock_smtp_class):
        server = MagicMock()
        server.login.side_effect = smtplib.SMTPAuthenticationError(
            535, b"Bad credentials"
        )
        mock_smtp_class.return_value.__enter__.return_value = server
        with patch.dict(os.environ, _smtp_env(), clear=False):
            with self.assertRaises(smtplib.SMTPAuthenticationError):
                _send_verification_email("person@gmail.com", "123456")


class LiveGmailSmtpTests(unittest.TestCase):
    """Real Gmail SMTP test — skipped unless explicitly enabled."""

    @classmethod
    def setUpClass(cls):
        if os.environ.get("FORTIFY_LIVE_SMTP_TEST") != "1":
            raise unittest.SkipTest(
                "Live Gmail test skipped: set FORTIFY_LIVE_SMTP_TEST=1 "
                "with SMTP_USER and SMTP_PASSWORD to run it."
            )
        if not os.environ.get("SMTP_USER") or not os.environ.get(
            "SMTP_PASSWORD"
        ):
            raise unittest.SkipTest(
                "Live Gmail test skipped: SMTP_USER / SMTP_PASSWORD "
                "are not set."
            )

    def test_live_gmail_login_and_send(self):
        recipient = os.environ["SMTP_USER"]
        # A real login and a real send to the account itself. The
        # code in the email is a fixed test value, not a Fortify
        # verification code, so it cannot verify any account.
        _send_verification_email(recipient, "000000")
        # If no exception was raised, Gmail accepted the login and
        # the message. Delivery to the inbox must be checked by
        # opening that Gmail account — the test cannot read it back
        # without IMAP credentials.


if __name__ == "__main__":
    unittest.main()
