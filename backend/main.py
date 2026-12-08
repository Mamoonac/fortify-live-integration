
"""Web application and command-line entry point for Fortify."""

import argparse
from email.message import EmailMessage
import json
import os
import re
import secrets
import smtplib
import ssl
import sys
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

from backend.database.operations import (
    create_scan_for_user,
    get_dashboard_data,
    get_user_by_email,
    get_user_by_id,
    save_email_verification_code,
    create_user_with_verified_email,
    verification_code_recently_sent,
    verify_email_code,
    save_scan_findings,
    update_scan_status,
)
from backend.scanner import FortifyScanner


# Load environment variables from the project root.
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(PROJECT_DIR, ".env"))

FRONTEND_DIR = os.path.join(PROJECT_DIR, "frontend")

GMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@gmail\.com$",
    re.IGNORECASE,
)

# Only these two checks are currently implemented in the scanner.
SUPPORTED_CHECKS = {
    "https_check": "https_availability",
    "headers_check": "security_headers",
}


app = Flask(__name__, static_folder=None)

# The shipped .env contained the literal placeholder
# "replace-with-a-random-secret" as FLASK_SECRET_KEY, i.e. a publicly
# known session secret. Never use the placeholder value; generate a
# random per-process key instead (sessions will not survive a restart
# until a real persistent secret is set, as the README requires).
_configured_secret = os.environ.get("FLASK_SECRET_KEY")
if not _configured_secret or _configured_secret == "replace-with-a-random-secret":
    app.secret_key = secrets.token_hex(32)
else:
    app.secret_key = _configured_secret

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.environ.get("FLASK_COOKIE_SECURE", "").lower() == "true"
    ),
)


@app.errorhandler(500)
def _json_server_error(error):
    """Return JSON (not Flask's HTML error page) for API failures.

    Previously a database outage made /api/auth/login and
    /api/auth/send-code return an HTML 500 page, which the frontend
    could only report as a generic failure.
    """
    if request.path.startswith("/api/"):
        return jsonify({
            "message": "The service is temporarily unavailable. Please try again."
        }), 500
    return "Internal Server Error", 500


def _json_body():
    """Return a JSON request body as a dictionary."""
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def _gmail_address(value):
    """Validate and normalize a Gmail address."""
    email = value.strip().lower() if isinstance(value, str) else ""
    return email if GMAIL_PATTERN.fullmatch(email) else None


def _build_verification_email(sender, recipient, code):
    """Build the Fortify verification email (plain text + HTML).

    The code is only ever placed in the message body, never in a
    subject, log line or API response.
    """
    plain_text = (
        "Fortify — Verify your email address\n"
        "\n"
        f"Your Fortify verification code is: {code}\n"
        "\n"
        "Enter this code in Fortify to verify your Gmail address. "
        "It expires in 10 minutes.\n"
        "\n"
        "Do not share this code with anyone. Fortify will never ask "
        "for it by phone, chat or email.\n"
        "\n"
        "If you did not request this code, you can safely ignore "
        "this email.\n"
    )
    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"></head>
<body style="margin:0;font-family:Arial,Helvetica,sans-serif;background:#FFFFF4;color:#26260A;">
  <div style="max-width:520px;margin:0 auto;padding:24px;">
    <div style="background:#26260A;color:#FFFFF4;padding:16px 20px;border-radius:12px 12px 0 0;">
      <strong style="letter-spacing:2px;">FORTIFY</strong>
      <span style="float:right;font-size:12px;color:#E6E673;">Security Testing</span>
    </div>
    <div style="background:#FFFFFF;border:1px solid #E6E673;border-top:none;padding:24px;border-radius:0 0 12px 12px;">
      <h1 style="font-size:20px;margin:0 0 8px;">Verify your email address</h1>
      <p style="font-size:14px;line-height:1.6;">Enter this code in Fortify to verify your Gmail address:</p>
      <p style="font-size:32px;letter-spacing:8px;font-weight:bold;text-align:center;background:#FFFFF4;border:1px solid #E6E673;border-radius:8px;padding:16px;margin:16px 0;">{code}</p>
      <p style="font-size:14px;line-height:1.6;">This code expires in <strong>10 minutes</strong>.</p>
      <p style="font-size:13px;line-height:1.6;color:#4D4D14;">Do not share this code with anyone. Fortify will never ask for it by phone, chat or email. If you did not request this code, you can safely ignore this email.</p>
    </div>
  </div>
</body>
</html>"""
    message = EmailMessage()
    message["Subject"] = "Your Fortify verification code"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(plain_text)
    message.add_alternative(html_body, subtype="html")
    return message


def _smtp_use_tls():
    """Return the configured SMTP_USE_TLS value, or None if unset.

    Gmail's documented configuration for Fortify is port 587 with
    STARTTLS (SMTP_USE_TLS=true). Port 465 always uses implicit SSL,
    regardless of this setting.
    """
    raw = os.environ.get("SMTP_USE_TLS")
    if raw is None or not raw.strip():
        return None
    value = raw.strip().lower()
    if value in {"true", "1", "yes"}:
        return True
    if value in {"false", "0", "no"}:
        return False
    raise ValueError(
        "SMTP_USE_TLS must be 'true' or 'false'."
    )


def _send_verification_email(email, code):
    """Send a verification code using Gmail SMTP.

    Port 465: implicit SSL (SMTP_SSL). Port 587: STARTTLS, which is
    the configured Gmail setup (SMTP_USE_TLS=true). Any other port,
    or SMTP_USE_TLS=false on port 587, is refused rather than
    sending the code in clear text. The SMTP connection is always
    closed by the ``with`` statement, including on login failure.
    Credentials are never logged; smtplib errors are raised to the
    caller, which reports only a generic message to the frontend.
    """
    host = (os.environ.get("SMTP_HOST") or "").strip()
    username = (os.environ.get("SMTP_USER") or "").strip()
    # Gmail app passwords are usually shown with spaces
    # ("xxxx xxxx xxxx xxxx"); strip them before login.
    password = (os.environ.get("SMTP_PASSWORD") or "").replace(" ", "").strip()
    sender = (os.environ.get("SMTP_FROM") or "").strip() or username

    if not all((host, username, password, sender)):
        raise RuntimeError(
            "SMTP email delivery is not configured."
        )

    # Invalid sender configuration: the From address must be a
    # syntactically valid email address, otherwise Gmail rejects
    # the message after authentication.
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", sender):
        raise ValueError(
            "SMTP_FROM is not a valid email address."
        )

    use_tls = _smtp_use_tls()
    try:
        port = int((os.environ.get("SMTP_PORT") or "587").strip())
    except ValueError as exc:
        raise ValueError(
            "SMTP_PORT must be a number."
        ) from exc

    message = _build_verification_email(sender, email, code)
    context = ssl.create_default_context()

    # Gmail SSL connection (implicit TLS).
    if port == 465:
        with smtplib.SMTP_SSL(
            host,
            port,
            timeout=30,
            context=context,
        ) as smtp:
            smtp.login(username, password)
            smtp.send_message(message)
        return

    # Gmail STARTTLS connection.
    if port == 587:
        if use_tls is False:
            raise ValueError(
                "SMTP_USE_TLS=false is not allowed on port 587: "
                "Gmail requires STARTTLS."
            )
        with smtplib.SMTP(
            host,
            port,
            timeout=30,
        ) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(username, password)
            smtp.send_message(message)
        return

    raise ValueError(
        "Unsupported SMTP port. Use 465 (SSL) or 587 (STARTTLS)."
    )


def _authenticated_user():
    """Return the currently authenticated user."""
    user_id = session.get("user_id")

    if user_id is None:
        return None

    user = get_user_by_id(user_id)

    if user is None:
        session.clear()

    return user


def _page(page_name):
    """Serve frontend pages with authentication checks."""

    protected_pages = {
        "index.html",
        "new-test.html",
        "findings.html",
    }

    if page_name in protected_pages:
        if _authenticated_user() is None:
            return redirect("/login.html")

    elif page_name in {"login.html", "register.html"}:
        if _authenticated_user():
            return redirect("/index.html")

    return send_from_directory(FRONTEND_DIR, page_name)


@app.get("/")
def home():
    """Open the dashboard or redirect to login."""

    if _authenticated_user() is None:
        return redirect("/login.html")

    return send_from_directory(FRONTEND_DIR, "index.html")


@app.get("/<page_name>")
def frontend_page(page_name):
    """Serve approved frontend pages."""

    allowed_pages = {
        "index.html",
        "login.html",
        "register.html",
        "new-test.html",
        "findings.html",
    }

    if page_name not in allowed_pages:
        return jsonify({"message": "Not found."}), 404

    return _page(page_name)


@app.get("/css/<path:filename>")
def frontend_css(filename):
    """Serve frontend CSS files."""

    return send_from_directory(
        os.path.join(FRONTEND_DIR, "css"),
        filename,
    )


@app.get("/js/<path:filename>")
def frontend_js(filename):
    """Serve frontend JavaScript files."""

    return send_from_directory(
        os.path.join(FRONTEND_DIR, "js"),
        filename,
    )


@app.post("/api/auth/send-code")
def send_code():
    """Send an email verification code."""

    email = _gmail_address(_json_body().get("email"))

    if email is None:
        return jsonify({
            "message": "A valid @gmail.com address is required."
        }), 400

    session.pop("verified_email", None)

    if get_user_by_email(email):
        return jsonify({
            "message": "An account already exists for this email."
        }), 409

    # Repeated code requests are controlled: a new code cannot be
    # requested within 60 seconds of the previous one. This stops
    # code-request spam and inbox flooding without blocking a
    # legitimate retry. A database failure here must not block the
    # send, so it is treated as "not recently sent".
    try:
        if verification_code_recently_sent(email):
            return jsonify({
                "message": (
                    "A verification code was just sent. "
                    "Please wait a minute before requesting another."
                )
            }), 429
    except Exception:
        app.logger.exception(
            "Unable to check the verification-code cooldown."
        )

    code = f"{secrets.randbelow(1_000_000):06d}"

    # Save the code BEFORE sending it. Previously the code was sent
    # first and only then saved, unhandled: if the database save
    # failed, the user received a code that could never verify, and
    # the request ended in an unhandled 500.
    try:
        save_email_verification_code(email, code)
    except Exception:
        app.logger.exception(
            "Unable to store the verification code."
        )
        return jsonify({
            "message": "Email verification is temporarily unavailable."
        }), 503

    try:
        _send_verification_email(email, code)

    except RuntimeError:
        app.logger.exception(
            "Verification email delivery is not configured."
        )
        return jsonify({
            "message": "Email verification is temporarily unavailable."
        }), 503

    except (OSError, smtplib.SMTPException, ValueError):
        app.logger.exception(
            "Unable to send a verification email."
        )
        return jsonify({
            "message": (
                "Unable to send the verification email. Please try again."
            )
        }), 503

    return jsonify({
        "message": "Verification code sent."
    }), 200


@app.post("/api/auth/verify-code")
def verify_code():
    """Verify the email verification code."""

    body = _json_body()

    email = _gmail_address(body.get("email"))
    code = body.get("verification_code")

    if email is None:
        return jsonify({
            "message": "A valid @gmail.com address is required."
        }), 400

    if not isinstance(code, str) or not re.fullmatch(r"\d{6}", code):
        return jsonify({
            "message": "Enter the 6-digit email verification code."
        }), 400

    if not verify_email_code(email, code):
        return jsonify({
            "message": "The verification code is invalid or expired."
        }), 400

    session["verified_email"] = email

    return jsonify({
        "message": "Email verified. Continue creating your account."
    }), 200


@app.post("/api/auth/register")
def register():
    """Register a user after email verification."""

    body = _json_body()

    full_name = body.get("full_name")
    email = _gmail_address(body.get("email"))
    password = body.get("password")

    if not isinstance(full_name, str) or not (
        2 <= len(full_name.strip()) <= 100
    ):
        return jsonify({
            "message": "Enter a name between 2 and 100 characters."
        }), 400

    if email is None:
        return jsonify({
            "message": "A valid @gmail.com address is required."
        }), 400

    if session.get("verified_email") != email:
        return jsonify({
            "message": (
                "Verify this Gmail address before creating the account."
            )
        }), 400

    if not isinstance(password, str) or not (
        8 <= len(password) <= 128
    ):
        return jsonify({
            "message": "Password must be between 8 and 128 characters."
        }), 400

    if (
        body.get("robot_check") is not True
        or body.get("authorized_testing") is not True
    ):
        return jsonify({
            "message": (
                "Complete both verification and authorized-testing consent."
            )
        }), 400

    result = create_user_with_verified_email(
        full_name.strip(),
        email,
        generate_password_hash(password),
    )

    if result == "unverified":
        return jsonify({
            "message": (
                "Verify this Gmail address before creating the account."
            )
        }), 400

    if result == "exists":
        return jsonify({
            "message": "An account already exists for this email."
        }), 409

    session.pop("verified_email", None)

    return jsonify({
        "message": "Account created successfully."
    }), 201


@app.post("/api/auth/login")
def login():
    """Authenticate an existing user."""

    body = _json_body()

    email = body.get("email")
    password = body.get("password")

    if body.get("robot_check") is not True:
        return jsonify({
            "message": "Confirm that you are not a robot before signing in."
        }), 400

    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({
            "message": "Email and password are required."
        }), 400

    user = get_user_by_email(email.strip().lower())

    if user is None or not check_password_hash(
        user["password"],
        password,
    ):
        return jsonify({
            "message": "Invalid email or password."
        }), 401

    session.clear()
    session["user_id"] = user["id"]

    return jsonify({
        "message": "Signed in successfully."
    }), 200


@app.post("/api/auth/logout")
def logout():
    """Sign out the current user."""

    session.clear()

    return jsonify({
        "message": "Signed out successfully."
    }), 200


@app.get("/api/dashboard")
def dashboard():
    """Return dashboard information for the logged-in user."""

    user = _authenticated_user()

    if user is None:
        return jsonify({
            "message": "Authentication required."
        }), 401

    data = get_dashboard_data(user["id"])

    for scan in data["history"]:
        for field in ("started_at", "completed_at"):
            if scan[field] is not None:
                scan[field] = scan[field].isoformat()

    return jsonify({
        "user": {
            "name": user["name"],
        },
        "stats": data["stats"],
        "history": data["history"],
    }), 200


@app.post("/api/scans")
def create_scan():
    """
    Create and execute a scan for the authenticated user.

    The scanner currently implements HTTPS availability and
    security-header checks only.
    """

    user = _authenticated_user()

    if user is None:
        return jsonify({
            "message": "Authentication required."
        }), 401

    body = _json_body()

    target_url = body.get("target_url")
    checks = body.get("checks")

    # Require explicit consent for this scan.
    if body.get("authorized_testing") is not True:
        return jsonify({
            "message": (
                "Confirm that you own this website or have permission "
                "to scan it."
            )
        }), 400

    # Validate target URL.
    if not isinstance(target_url, str) or not (
        1 <= len(target_url.strip()) <= 500
    ):
        return jsonify({
            "message": "Enter a valid target URL."
        }), 400

    target_url = target_url.strip()

    try:
        parsed_url = urlsplit(target_url)

        valid_url = (
            parsed_url.scheme.lower() in {"http", "https"}
            and bool(parsed_url.hostname)
            and parsed_url.username is None
            and parsed_url.password is None
        )

        _ = parsed_url.port

    except ValueError:
        valid_url = False

    if not valid_url:
        return jsonify({
            "message": "Enter a valid HTTP or HTTPS target URL."
        }), 400

    # Validate requested checks.
    if (
        not isinstance(checks, list)
        or not checks
        or any(
            not isinstance(check_name, str)
            or check_name not in SUPPORTED_CHECKS
            for check_name in checks
        )
    ):
        return jsonify({
            "message": (
                "Select at least one implemented security check: "
                "HTTPS or Security Headers."
            )
        }), 400

    # Remove duplicate check selections while preserving order.
    checks = list(dict.fromkeys(checks))

    # Create the pending scan in PostgreSQL.
    try:
        scan_id = create_scan_for_user(
            user["id"],
            target_url,
            checks,
        )

    except Exception:
        app.logger.exception("Unable to create scan record.")

        return jsonify({
            "message": "Unable to create the scan. Please try again."
        }), 500

    scanner = FortifyScanner(
        target_url,
        authorization_confirmed=True,
    )

    try:
        # Mark the scan running so started_at is set. Previously the
        # scan went straight from pending to completed/failed, so
        # started_at stayed NULL and history always said "Not started".
        try:
            update_scan_status(scan_id, "running")
        except Exception:
            app.logger.exception(
                "Unable to mark scan %s as running.",
                scan_id,
            )

        # Execute the security scanner.
        scan_result = scanner.scan()
        result_data = scan_result.to_dict()

        # Keep only the checks selected by the user.
        selected_check_names = {
            SUPPORTED_CHECKS[check_name]
            for check_name in checks
        }

        selected_results = [
            check
            for check in result_data["checks"]
            if check.get("check_name") in selected_check_names
        ]

        # Store the selected checks and their findings.
        findings_saved = save_scan_findings(
            scan_id,
            selected_results,
        )

        # A request or validation error means the scan did not complete.
        final_status = (
            "failed" if result_data.get("error") else "completed"
        )

        update_scan_status(scan_id, final_status)

        return jsonify({
            "scan_id": scan_id,
            "status": final_status,
            "target_url": result_data["target_url"],
            "normalized_url": result_data["normalized_url"],
            "response": result_data["response"],
            "error": result_data["error"],
            "checks": selected_results,
            "findings_saved": findings_saved,
            "message": (
                "Scan completed successfully."
                if final_status == "completed"
                else "The scan could not complete successfully."
            ),
        }), 201

    except Exception:
        app.logger.exception(
            "An error occurred while executing scan %s.",
            scan_id,
        )

        try:
            update_scan_status(scan_id, "failed")
        except Exception:
            app.logger.exception(
                "Unable to mark scan %s as failed.",
                scan_id,
            )

        return jsonify({
            "scan_id": scan_id,
            "status": "failed",
            "message": (
                "The scan could not be completed because of a server error."
            ),
        }), 500

    finally:
        scanner.close()


def main() -> int:
    """Run the scanner from the command line."""

    argument_parser = argparse.ArgumentParser(
        description=(
            "Run HTTPS and security-header checks "
            "on an authorized target."
        )
    )

    argument_parser.add_argument(
        "url",
        nargs="?",
        help="Target URL (prompted for when omitted)",
    )

    args = argument_parser.parse_args()

    # input() raises EOFError (with a traceback) when stdin is closed
    # or piped without data. Treat that as "no input given".
    try:
        if args.url is None:
            print(
                "Target URL: ",
                end="",
                file=sys.stderr,
                flush=True,
            )
            raw_url = input()
        else:
            raw_url = args.url

        print(
            "Confirm that you have permission to scan this target? [y/N]: ",
            end="",
            file=sys.stderr,
            flush=True,
        )

        confirmation = input().strip().lower()
    except EOFError:
        print("No input provided.", file=sys.stderr)
        return 1

    scanner = FortifyScanner(
        raw_url,
        authorization_confirmed=confirmation in {"y", "yes"},
    )

    try:
        result = scanner.scan()
    finally:
        scanner.close()

    print(json.dumps(result.to_dict(), indent=2))

    if not scanner.authorization_confirmed:
        return 1

    if result.normalized_url is None:
        return 2

    if result.error:
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
