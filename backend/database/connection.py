
"""PostgreSQL database connection for Fortify."""

import os
from pathlib import Path

import psycopg2
from dotenv import load_dotenv

# Load .env from the project root, not from the current working
# directory. load_dotenv() with no path only finds a .env in the CWD,
# so running Flask from any other directory silently left DB_HOST /
# DB_PASSWORD unset and every database call failed.
PROJECT_DIR = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_DIR / ".env")


def _db_settings():
    """Read database settings from the environment (never hardcoded)."""
    port_raw = (os.getenv("DB_PORT") or "5432").strip()
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise ValueError(
            f"DB_PORT must be a number, got {port_raw!r}."
        ) from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"DB_PORT must be between 1 and 65535, got {port}.")
    return {
        "host": (os.getenv("DB_HOST") or "localhost").strip(),
        "port": port,
        "database": (os.getenv("DB_NAME") or "fortify_db").strip(),
        "user": (os.getenv("DB_USER") or "postgres").strip(),
        "password": os.getenv("DB_PASSWORD"),
    }


def get_connection():
    """Create and return a PostgreSQL connection.

    Raises a RuntimeError with a meaningful message (host, port,
    database and user only — never the password) when the server
    cannot be reached, instead of leaking a raw driver traceback
    to API callers. Callers must close the connection; every
    operation in ``operations.py`` does so in a ``finally`` block.
    """
    settings = _db_settings()
    try:
        return psycopg2.connect(
            connect_timeout=5,
            **settings,
        )
    except psycopg2.OperationalError as exc:
        raise RuntimeError(
            "Unable to connect to PostgreSQL at "
            f"{settings['host']}:{settings['port']} "
            f"(database {settings['database']!r}, "
            f"user {settings['user']!r}). Check that PostgreSQL is "
            "running, that the database exists, and that DB_HOST, "
            "DB_PORT, DB_NAME, DB_USER and DB_PASSWORD in .env are "
            "correct."
        ) from exc


def check_database_connection():
    """Return (True, message) if PostgreSQL is reachable, else (False, message).

    Used by diagnostics and setup checks. The message never contains
    the database password.
    """
    try:
        connection = get_connection()
    except Exception as exc:  # noqa: BLE001 - diagnostics report any failure
        return False, str(exc)
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT version();")
            version = cursor.fetchone()[0]
        return True, f"Connected to PostgreSQL: {version}"
    finally:
        connection.close()
