
import os
import smtplib
import ssl
import socket

from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=True)

HOST = "smtp.gmail.com"
USERNAME = os.getenv("SMTP_USER", "").strip()
PASSWORD = os.getenv("SMTP_PASSWORD", "").replace(" ", "").strip()


def test_gmail():
    if not USERNAME or not PASSWORD:
        print("ERROR: SMTP credentials are missing.")
        return

    print("FORTIFY GMAIL SMTP TEST")
    print("-----------------------")

    try:
        addresses = socket.getaddrinfo(
            HOST, 465, socket.AF_INET, socket.SOCK_STREAM
        )
        ip = addresses[0][4][0]
        print("Gmail IPv4:", ip)

        print("\nConnecting to Gmail...")

        with smtplib.SMTP_SSL(
            HOST,
            465,
            timeout=30,
            context=ssl.create_default_context()
        ) as smtp:

            smtp.set_debuglevel(1)

            print("\nConnection established.")
            print("Testing SMTP greeting...")

            print("EHLO:", smtp.ehlo()[0])

            print("\nTesting Gmail authentication...")

            smtp.login(USERNAME, PASSWORD)

            print("\nSUCCESS: Gmail authentication completed.")

    except Exception as error:
        print("\nSMTP TEST FAILED")
        print("Error type:", type(error).__name__)
        print("Error details:", str(error))


if __name__ == "__main__":
    test_gmail()
