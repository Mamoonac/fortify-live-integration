"""Fortify Gmail SMTP diagnostic.

Logs in to Gmail SMTP using the settings in .env and reports success
or the exact failure. By default it only logs in. Pass --send to
also send a real test email to SMTP_USER (use your own Gmail account).
Run:  python test_gmail.py [--send]
"""
import os
import smtplib
import ssl
import sys

from email.message import EmailMessage
from pathlib import Path
from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=True)

HOST = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
USERNAME = os.getenv("SMTP_USER", "").strip()
PASSWORD = os.getenv("SMTP_PASSWORD", "").replace(" ", "").strip()
SENDER = os.getenv("SMTP_FROM", "").strip() or USERNAME
try:
    PORT = int((os.getenv("SMTP_PORT") or "587").strip())
except ValueError:
    PORT = 587
USE_TLS = (os.getenv("SMTP_USE_TLS") or "").strip().lower()


def _login(server):
    server.ehlo()
    if isinstance(server, smtplib.SMTP):
        server.starttls(context=ssl.create_default_context())
        server.ehlo()
    server.login(USERNAME, PASSWORD)


def test_gmail(send_test_email=False):
    if not USERNAME or not PASSWORD:
        print("ERROR: Gmail username or password is missing.")
        print("Set SMTP_USER and SMTP_PASSWORD (a Gmail App Password) in .env.")
        return False

    print("Fortify Gmail SMTP Diagnostic")
    print("-----------------------------")
    print("SMTP Host:", HOST)
    print("Configured port:", PORT)
    print("SMTP_USE_TLS:", USE_TLS or "(not set; 587 uses STARTTLS, 465 uses SSL)")
    print("Gmail Account:", USERNAME)
    print("Password configured:", bool(PASSWORD))

    context = ssl.create_default_context()

    # Try the configured port first: 587 with STARTTLS is the
    # documented Fortify configuration; 465 with SSL is the fallback.
    attempts = [587, 465] if PORT == 587 else [465, 587]
    logged_in = None
    for port in attempts:
        print(f"\nTesting Gmail connection on port {port}...")
        try:
            if port == 465:
                server = smtplib.SMTP_SSL(HOST, port, timeout=20, context=context)
            else:
                server = smtplib.SMTP(HOST, port, timeout=20)
            with server:
                _login(server)
                print(f"SUCCESS: Gmail authentication on port {port}.")
                logged_in = port
                if send_test_email:
                    message = EmailMessage()
                    message["Subject"] = "Fortify SMTP test"
                    message["From"] = SENDER
                    message["To"] = USERNAME
                    message.set_content(
                        "This is a test email from Fortify. "
                        "If you received it, Gmail SMTP is working."
                    )
                    server.send_message(message)
                    print(f"SUCCESS: Test email sent to {USERNAME}.")
                return True
        except Exception as error:
            print(f"Port {port} failed:", type(error).__name__, str(error))

    print("\nBoth SMTP authentication tests failed.")
    print("Check your Gmail App Password (2-Step Verification must be on),")
    print("that SMTP_USER is the Gmail address, and your network connection.")
    return False


if __name__ == "__main__":
    sys.exit(0 if test_gmail(send_test_email="--send" in sys.argv) else 1)
