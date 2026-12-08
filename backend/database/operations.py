
"""Database operations for Fortify."""

from werkzeug.security import check_password_hash, generate_password_hash

from backend.database.connection import get_connection


def get_user_by_email(email: str) -> dict | None:
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id, name, email, password FROM users WHERE email = %s;",
                (email,),
            )
            row = cursor.fetchone()

            if row is None:
                return None

            return {
                "id": row[0],
                "name": row[1],
                "email": row[2],
                "password": row[3],
            }
    finally:
        conn.close()


def get_user_by_id(user_id: int) -> dict | None:
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id, name, email FROM users WHERE id = %s;",
                (user_id,),
            )
            row = cursor.fetchone()

            if row is None:
                return None

            return {
                "id": row[0],
                "name": row[1],
                "email": row[2],
            }
    finally:
        conn.close()


def save_email_verification_code(email: str, code: str) -> None:
    # Salted hash: a 6-digit code is only 1,000,000 possibilities, so an
    # unsalted SHA-256 hash can be brute-forced offline in seconds if
    # the table ever leaks. generate_password_hash salts it.
    code_hash = generate_password_hash(code)
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS email_verification_codes (
                    email VARCHAR(150) PRIMARY KEY,
                    code_hash TEXT NOT NULL,
                    expires_at TIMESTAMP NOT NULL,
                    attempts SMALLINT NOT NULL DEFAULT 0,
                    verified_at TIMESTAMP
                );
            """)

            # Databases created by an earlier version of this function
            # (or of fortify_db.sql) have code_hash CHAR(64), which
            # cannot hold the 162-character salted hash now stored.
            # Make the table self-healing instead of failing the
            # first verification-code save on such a database.
            cursor.execute("""
                ALTER TABLE email_verification_codes
                    ALTER COLUMN code_hash TYPE TEXT;
            """)

            cursor.execute("""
                INSERT INTO email_verification_codes
                    (email, code_hash, expires_at, attempts, verified_at)
                VALUES (
                    %s,
                    %s,
                    CURRENT_TIMESTAMP + INTERVAL '10 minutes',
                    0,
                    NULL
                )
                ON CONFLICT (email) DO UPDATE
                SET code_hash = EXCLUDED.code_hash,
                    expires_at = EXCLUDED.expires_at,
                    attempts = 0,
                    verified_at = NULL;
            """, (email, code_hash))

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def verification_code_recently_sent(
    email: str,
    cooldown_seconds: int = 60,
) -> bool:
    """Return True if a code was sent to this email within the cooldown.

    The code's sent time is derived from its expiry: a code expires
    10 minutes after it is sent, so a code sent less than
    ``cooldown_seconds`` ago expires later than now + (10 min - cooldown).
    Returns False when there is no live code, or the table does not
    exist yet (first ever send). The row is left untouched so a
    verified email can still register.
    """
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT 1
                FROM email_verification_codes
                WHERE email = %s
                  AND verified_at IS NULL
                  AND expires_at > CURRENT_TIMESTAMP
                      + (INTERVAL '10 minutes' - INTERVAL '1 second' * %s);
            """, (email, cooldown_seconds))
            return cursor.fetchone() is not None
    except Exception:
        # Missing table on a fresh database is not a cooldown.
        # The save step creates the table; do not block the send.
        try:
            conn.rollback()
        except Exception:
            pass
        return False
    finally:
        conn.close()


def verify_email_code(email: str, code: str) -> bool:
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT code_hash,
                       expires_at > CURRENT_TIMESTAMP,
                       attempts,
                       verified_at
                FROM email_verification_codes
                WHERE email = %s
                FOR UPDATE;
            """, (email,))

            row = cursor.fetchone()

            # A code that was already used to verify this email cannot
            # be reused: verified_at is set, and the row must stay in
            # place so registration can still check it. Do not delete
            # the row here, or registration would lose its proof.
            if row is not None and row[3] is not None:
                conn.commit()
                return False

            if row is None or not row[1] or row[2] >= 5:
                cursor.execute(
                    "DELETE FROM email_verification_codes WHERE email = %s;",
                    (email,),
                )
                conn.commit()
                return False

            if not check_password_hash(row[0], code):
                cursor.execute("""
                    UPDATE email_verification_codes
                    SET attempts = attempts + 1
                    WHERE email = %s;
                """, (email,))
                conn.commit()
                return False

            cursor.execute("""
                UPDATE email_verification_codes
                SET verified_at = CURRENT_TIMESTAMP
                WHERE email = %s;
            """, (email,))

        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def create_user_with_verified_email(
    name: str,
    email: str,
    password_hash: str,
) -> str:
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT
                    verified_at IS NOT NULL
                    AND expires_at > CURRENT_TIMESTAMP
                    AND attempts < 5
                FROM email_verification_codes
                WHERE email = %s
                FOR UPDATE;
            """, (email,))

            row = cursor.fetchone()

            if row is None or not row[0]:
                conn.commit()
                return "unverified"

            cursor.execute("""
                INSERT INTO users (name, email, password)
                VALUES (%s, %s, %s)
                ON CONFLICT (email) DO NOTHING
                RETURNING id;
            """, (name, email, password_hash))

            created = cursor.fetchone()

            cursor.execute(
                "DELETE FROM email_verification_codes WHERE email = %s;",
                (email,),
            )

        conn.commit()
        return "created" if created else "exists"
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def create_scan_for_user(
    user_id: int,
    url: str,
    checks: list[str],
) -> int:
    """Create an authorized target and a pending scan."""

    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO targets (
                    user_id,
                    url,
                    authorization_confirmed
                )
                VALUES (%s, %s, %s)
                RETURNING id;
            """, (user_id, url, True))

            target_id = cursor.fetchone()[0]

            cursor.execute("""
                INSERT INTO scans (
                    target_id,
                    status,
                    selected_checks
                )
                VALUES (%s, %s, %s)
                RETURNING id;
            """, (target_id, "pending", checks))

            scan_id = cursor.fetchone()[0]

        conn.commit()
        return scan_id
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def save_scan_findings(scan_id: int, checks: list[dict]) -> int:
    """Save findings and recommendations for a scan."""

    conn = get_connection()
    saved_count = 0

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id FROM scans WHERE id = %s FOR UPDATE;",
                (scan_id,),
            )

            if cursor.fetchone() is None:
                raise ValueError(f"Scan {scan_id} does not exist.")

            for check in checks:
                if not isinstance(check, dict):
                    continue

                check_name = str(
                    check.get("check_name", "Security Check")
                )

                findings = check.get("findings", [])

                if not isinstance(findings, list):
                    continue

                for finding in findings:
                    if not isinstance(finding, dict):
                        continue

                    # "valid" / "available" findings are passing checks,
                    # not vulnerabilities. Storing them inflated the
                    # dashboard "Findings Identified" count (7 for a
                    # perfectly secure site) and listed passing headers
                    # as if they were problems.
                    if finding.get("status") in {"valid", "available"}:
                        continue

                    finding_name = str(
                        finding.get("name", "Unnamed Finding")
                    )

                    vulnerability_type = (
                        f"{check_name}: {finding_name}"
                    )[:150]

                    severity = str(
                        finding.get("severity", "info")
                    ).lower()

                    if severity not in {
                        "info", "low", "medium", "high", "critical"
                    }:
                        severity = "info"

                    description = str(
                        finding.get("description") or ""
                    )

                    evidence = finding.get("evidence")
                    evidence = (
                        str(evidence) if evidence is not None else None
                    )

                    recommendation = finding.get("recommendation")

                    cursor.execute("""
                        INSERT INTO findings (
                            scan_id,
                            vulnerability_type,
                            severity,
                            description,
                            evidence
                        )
                        VALUES (%s, %s, %s, %s, %s)
                        RETURNING id;
                    """, (
                        scan_id,
                        vulnerability_type,
                        severity,
                        description,
                        evidence,
                    ))

                    finding_id = cursor.fetchone()[0]

                    if recommendation:
                        cursor.execute("""
                            INSERT INTO recommendations (
                                finding_id,
                                recommendation
                            )
                            VALUES (%s, %s);
                        """, (
                            finding_id,
                            str(recommendation),
                        ))

                    saved_count += 1

        conn.commit()
        return saved_count
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def update_scan_status(scan_id: int, status: str) -> None:
    allowed_statuses = {
        "pending", "running", "completed", "failed"
    }

    if status not in allowed_statuses:
        raise ValueError("Invalid scan status.")

    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE scans
                SET status = %s,
                    started_at = CASE
                        WHEN %s IN ('running', 'completed', 'failed')
                        THEN COALESCE(started_at, CURRENT_TIMESTAMP)
                        ELSE started_at
                    END,
                    completed_at = CASE
                        WHEN %s IN ('completed', 'failed')
                        THEN CURRENT_TIMESTAMP
                        ELSE completed_at
                    END
                WHERE id = %s;
            """, (status, status, status, scan_id))

            if cursor.rowcount == 0:
                raise ValueError(f"Scan {scan_id} does not exist.")

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_dashboard_data(user_id: int) -> dict:
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT
                    COUNT(DISTINCT scans.id),
                    COUNT(DISTINCT scans.id)
                        FILTER (WHERE scans.status = 'completed'),
                    -- Only actionable findings (severity != 'info').
                    -- Scans made before the save-time filter may still
                    -- hold info-only rows for passing checks.
                    COUNT(findings.id)
                        FILTER (WHERE findings.severity <> 'info')
                FROM targets
                LEFT JOIN scans ON scans.target_id = targets.id
                LEFT JOIN findings ON findings.scan_id = scans.id
                WHERE targets.user_id = %s;
            """, (user_id,))

            totals = cursor.fetchone()

            cursor.execute("""
                SELECT
                    scans.id,
                    targets.url,
                    scans.status,
                    scans.selected_checks,
                    scans.started_at,
                    scans.completed_at,
                    COUNT(findings.id)
                        FILTER (WHERE findings.severity <> 'info')
                FROM scans
                JOIN targets ON targets.id = scans.target_id
                LEFT JOIN findings ON findings.scan_id = scans.id
                WHERE targets.user_id = %s
                GROUP BY scans.id, targets.url
                ORDER BY scans.id DESC;
            """, (user_id,))

            history = [
                {
                    "id": row[0],
                    "target_url": row[1],
                    "status": row[2],
                    "checks": row[3],
                    "started_at": row[4],
                    "completed_at": row[5],
                    "findings_count": row[6],
                }
                for row in cursor.fetchall()
            ]

        return {
            "stats": {
                "total_scans": totals[0],
                "completed_scans": totals[1],
                "findings_count": totals[2],
            },
            "history": history,
        }
    finally:
        conn.close()


def create_target(
    user_id: int,
    url: str,
    authorization_confirmed: bool = False,
) -> int:
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO targets (
                    user_id,
                    url,
                    authorization_confirmed
                )
                VALUES (%s, %s, %s)
                RETURNING id;
            """, (user_id, url, authorization_confirmed))

            target_id = cursor.fetchone()[0]

        conn.commit()
        return target_id
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def create_scan(target_id: int) -> int:
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO scans (target_id, status, started_at)
                VALUES (%s, %s, CURRENT_TIMESTAMP)
                RETURNING id;
            """, (target_id, "running"))

            scan_id = cursor.fetchone()[0]

        conn.commit()
        return scan_id
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_scan_history(user_id: int) -> list[tuple]:
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT
                    scans.id,
                    targets.url,
                    scans.status,
                    scans.started_at,
                    scans.completed_at
                FROM scans
                JOIN targets ON scans.target_id = targets.id
                WHERE targets.user_id = %s
                ORDER BY scans.id DESC;
            """, (user_id,))

            return cursor.fetchall()
    finally:
        conn.close()
