# Fortify — Live PostgreSQL and Gmail SMTP Integration Report

## Summary

- **PostgreSQL live integration: IMPLEMENTED and VERIFIED against a real
  PostgreSQL 16.2 server.** 15 database integration tests pass, and a
  full Flask workflow (send-code → verify → register → login →
  dashboard → scan → dashboard) was run against a real database.
- **Gmail SMTP integration: IMPLEMENTED in code and verified with
  mocked SMTP, but NOT verified live.** No Gmail credentials were
  supplied with this task, and this environment blocks outgoing SMTP
  (see "Gmail SMTP — live test: NOT RUN" below). The live test is
  env-gated in `tests/test_smtp_integration.py` and the manual
  procedure to run it is in this report and in the README.
- **Previous fixes preserved:** all 22 fixes from `ERROR_REPORT.md`
  are still in place. The full test suite passes: **65 tests run,
  64 passed, 1 skipped** (the live Gmail test) when a database is
  available; 50 tests run, 48 passed, 2 skipped without one.
- **No credentials are in the delivered project.** No `.env` file is
  shipped; `.env.example` contains placeholders only.

## Modified files (this round)

- `backend/database/connection.py` — DB_PORT validation, 5 s connect
  timeout, meaningful connection errors (host/port/database/user only,
  never the password), new `check_database_connection()` helper.
- `backend/database/operations.py` — inline `CREATE TABLE` for
  verification codes now uses `code_hash TEXT` (was `CHAR(64)`, which
  cannot hold the 162-character salted hash) with a self-healing
  `ALTER COLUMN`; `verify_email_code()` now rejects reuse of an
  already-verified code without deleting the row registration needs;
  new `verification_code_recently_sent()` (60 s resend cooldown).
- `backend/database/fortify_db.sql` — added idempotent indexes
  (`idx_targets_user_id`, `idx_scans_target_id`,
  `idx_findings_scan_id`, `idx_recommendations_finding_id`,
  `idx_reports_scan_id`, `idx_test_cases_finding_id`,
  `idx_email_verification_codes_expires_at`). Schema is still safe
  to re-apply to an existing database; no tables are dropped.
- `backend/main.py` — SMTP: new `SMTP_USE_TLS` handling (port 587
  STARTTLS, port 465 SSL, `SMTP_USE_TLS=false` on 587 refused,
  other ports refused), explicit TLS context, sender-format
  validation, default port changed 465 → 587; new professional
  plain-text + HTML verification email (`_build_verification_email`);
  `send_code` now enforces the 60 s resend cooldown (HTTP 429).
- `.env.example` — now documents `SMTP_USE_TLS=true`,
  `SMTP_PORT=587`, the Gmail App Password requirement, and how to
  generate `FLASK_SECRET_KEY`.
- `README.md` — full PostgreSQL setup, Gmail App Password setup,
  how to run the app and both integration test suites.
- `check_smtp.py` — now also reports `SMTP_USE_TLS` (values are
  never printed for the password).
- `test_gmail.py` — tries the configured port first (587 STARTTLS,
  then 465 SSL), honours `SMTP_USE_TLS`, exits non-zero on failure,
  and accepts `--send` to send a real test email to `SMTP_USER`.
- `tests/test_auth_app.py` — send-code tests mock the new cooldown
  helper; new test: a code request inside the cooldown returns 429
  and sends/saves nothing.
- `tests/test_db_integration.py` — NEW, 15 live PostgreSQL tests
  (see below).
- `tests/test_smtp_integration.py` — NEW, 7 mocked SMTP tests + 1
  env-gated live Gmail test.
- Added: `LIVE_INTEGRATION_REPORT.md` (this file).
- Unchanged and still passing: all other backend, scanner, frontend
  and test files from the previous fix round.

## Part 1 — PostgreSQL integration

### How it connects

`backend/database/connection.py` reads `DB_HOST`, `DB_PORT`,
`DB_NAME`, `DB_USER`, `DB_PASSWORD` from the environment (loaded
from the project-root `.env` by `load_dotenv`, never hardcoded) and
connects with `psycopg2` (`connect_timeout=5`). A bad port is
rejected with a clear message before connecting. A failed
connection raises a `RuntimeError` naming host, port, database and
user — never the password — and Flask turns it into a generic JSON
500, so no database detail leaks to the browser. Every operation
in `operations.py` closes its connection in a `finally` block, and
all SQL uses `%s` parameters (no string-built queries).

### Schema verification

Applied `backend/database/fortify_db.sql` to a fresh database and
confirmed all 8 tables exist (`users`, `email_verification_codes`,
`targets`, `scans`, `findings`, `reports`, `recommendations`,
`test_cases`) with the fixed columns present:
`targets.authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE`
and `email_verification_codes.code_hash TEXT`. Foreign keys are
`targets.user_id → users(id)`, `scans.target_id → targets(id)`,
`findings.scan_id → scans(id)`,
`recommendations.finding_id → findings(id)`,
`reports.scan_id → scans(id)`,
`test_cases.finding_id → findings(id)`. The 7 new indexes were
created. Re-applying the schema a second time changed nothing
(idempotent). One live-only bug was found and fixed in this round:
the inline `CREATE TABLE` inside `save_email_verification_code()`
still said `code_hash CHAR(64)`, so on a database where the schema
had not been applied first, saving a salted hash would have failed
with "value too long for type character(64)".

### Live PostgreSQL test — how it was run

This VM has no system PostgreSQL and runs as root (PostgreSQL
refuses to run as root), and `apt-get update` did not complete in
the time available. A real PostgreSQL 16.2 server was therefore
started from the official PostgreSQL binaries (`pgserver`,
PostgreSQL 16.2 on x86_64-pc-linux-gnu) on a Unix socket
(`/tmp/fortify_pgdata_live`, port 5432, trust auth for the local
`postgres` superuser). The application connected to it with
psycopg2 exactly as it connects to a TCP server — the only
difference from a standard install is `DB_HOST` (socket directory
instead of `localhost`); `.env.example` still documents the
standard `localhost:5432` setup, which is what you should use on
your own machine. Two databases were created: `fortify_db` (the
application database) and `fortify_test_db` (the separate test
database). No production data exists in this environment, and the
integration tests refuse to run if `DB_NAME` is `fortify_db`.

### Live PostgreSQL test results — all passed

**Integration suite (`tests/test_db_integration.py`): 15 tests, 15 passed.**

- Connection succeeds; `check_database_connection()` reports the
  PostgreSQL 16.2 version string.
- Invalid credentials are rejected (non-existent role; a local
  trust-auth socket ignores passwords by design, so the test uses
  a non-existent user, which is rejected under any auth method).
  The wrapper error message contains the host but not the password.
- Missing database is rejected (`OperationalError`).
- Missing tables raise instead of silently failing (fresh empty
  database, then dropped).
- Full registration flow: save code → verify → create user →
  retrieve by email and by id → password hash verifies → second
  registration returns `exists`, no duplicate user.
- Verification code is stored as a salted hash, not plaintext
  (162 characters, `check_password_hash` true for the right code,
  false for a wrong one).
- Wrong codes are rejected and attempts are counted (2 wrong
  attempts → `attempts = 2` in the database; the correct code
  still verifies afterwards).
- Expired code is rejected (expiry moved into the past in the DB).
- Verified code cannot be reused (second verify returns False,
  the verified row stays in place, and registration with it still
  succeeds).
- Resend cooldown: a code sent just now is "recently sent"; a code
  sent 5 minutes ago is not.
- Scan creation: target row has `authorization_confirmed = true`,
  scan row stores `selected_checks = ['https_check',
  'headers_check']`; `save_scan_findings` saves 1 actionable
  finding and skips the passing info finding, and its
  recommendation is saved.
- Scan status updates set `started_at` (on `running`) and
  `completed_at` (on `completed`).
- Dashboard and history: 2 scans, 1 completed, 1 actionable
  finding; history contains both scans.
- User data isolation: two users each see only their own scan and
  dashboard totals; unknown email returns `None`.
- Foreign-key violation rolls back without orphans: creating a
  scan for user id 999999 raises, and no target row is left behind.

**Full Flask workflow against real `fortify_db` (SMTP mocked only,
because no Gmail credentials were supplied):**

- `POST /api/auth/send-code` → 200, SMTP send called.
- `POST /api/auth/verify-code` (correct code) → 200.
- `POST /api/auth/verify-code` (same code again) → 400, reuse rejected.
- `POST /api/auth/register` → 201, user row `(1, 'Live Test',
  'live.workflow@gmail.com')` present in PostgreSQL.
- `POST /api/auth/login` → 200.
- `GET /api/dashboard` → 200, user "Live Test", 0 scans.
- `POST /api/scans` (mocked scanner, **real** DB status and
  findings) → 201, `status: completed`, `scan_id: 2`,
  `findings_saved: 1`.
- Dashboard after the scan → 1 completed scan, 1 finding; the scan
  row in PostgreSQL is `(2, 'completed', started_at set,
  completed_at set, 1 finding)`, the finding is
  `security_headers: Strict-Transport-Security, high`, and its
  recommendation "Add HSTS." is stored.

  (An earlier scan in the same workflow, scan id 1, shows
  `pending` with no timestamps because `update_scan_status` was
  mocked for that single step; it is a test artefact, not an
  application bug — the unmocked scan, id 2, proves the real
  status flow.)

**Live external scan: NOT RUN in this environment.** The sandbox
DNS resolves every public hostname (example.com, neverssl.com,
google.com, github.com) to `198.18.x.x` (CGNAT/reserved range), so
Fortify's SSRF validator correctly rejects those targets with
"The target URL failed validation." That is the validator working
as designed, not a scanner bug. The scanner itself is covered by
the 31 network-isolated tests in `test_scanner_checks.py` (all
passing), and the scan → database flow above was verified live
with a mocked scanner.

## Part 2 — Gmail SMTP integration

### How it is configured

`.env.example` now documents the exact required configuration:

```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USE_TLS=true
SMTP_USER=<your Gmail address>
SMTP_PASSWORD=<16-character Gmail App Password>
SMTP_FROM=<same Gmail address, or empty to use SMTP_USER>
```

`_send_verification_email()` in `backend/main.py` now:

- reads `SMTP_USE_TLS` (`true`/`false`, unset = default by port);
- port 587 → `smtplib.SMTP` + `ehlo()` + `starttls()` with an
  explicit `ssl.create_default_context()` + `ehlo()` + `login()`;
- port 465 → `smtplib.SMTP_SSL` with the same TLS context;
- refuses `SMTP_USE_TLS=false` on port 587 and any port other
  than 465/587, rather than sending a code in clear text;
- strips spaces from the Gmail App Password (`xxxx xxxx xxxx xxxx`);
- validates `SMTP_FROM` is a syntactically valid email address;
- uses a 30 s timeout and always closes the connection via the
  `with` statement, including on login failure;
- never logs or returns the code or the password; an SMTP failure
  is logged server-side only and the frontend receives only
  "Unable to send the verification email. Please try again." (503).

The verification email (`_build_verification_email`) is now a
professional plain-text + HTML message: Fortify branding, subject
"Your Fortify verification code", the 6-digit code in large type,
"expires in 10 minutes", and "Do not share this code with anyone.
Fortify will never ask for it by phone, chat or email." plus
"If you did not request this code, you can safely ignore this
email."

### Verification workflow — verified where possible

Steps 1–4 and 7–12 (validate Gmail address, generate a secure
6-digit code with `secrets`, store a salted hash, retrieve and
verify it, check expiry, mark verified, allow registration only
after verification in the same session) were verified live against
real PostgreSQL through the Flask endpoints above. Unverified
emails cannot register: `register` requires `session["verified_email"]`
to match, and `create_user_with_verified_email` re-checks the
verified row in the database. Incorrect codes, expired codes,
code reuse, the 5-attempt limit and the 60 s resend cooldown were
all verified live (integration tests) or through the endpoints.
SMTP authentication failure was verified with a mocked SMTP
server: `send-code` returns 503 with the generic message, and the
code row **stays stored** in PostgreSQL, so a retry can still
verify it.

Steps 5–6 (actually sending the email through Gmail, and the user
reading it) were **not** verified live — see below.

### Gmail SMTP — live test: NOT RUN (blocked, not skipped lightly)

Two things are missing, and both are outside this project:

1. **No Gmail credentials were supplied.** No `SMTP_USER`,
   `SMTP_PASSWORD` or test email account was included in the task
   or in the uploaded project (the shipped `.env` had empty SMTP
   fields). There is no credential in this environment to log in
   with, and inventing one is not possible.
2. **This environment blocks outgoing SMTP.** A TCP connection to
   `smtp.gmail.com:587` and `:465` returns this banner instead of
   Gmail's greeting:

   > `muse: Outgoing email (SMTP) is turned off for this assistant.
   > To allow it, ask the user to open Muse settings -> Permissions
   > -> Direct network protocols and switch email_smtp from Deny to Ask.`

   So even with a valid App Password, a live Gmail login cannot be
   performed from this environment until that permission is changed.

**What was verified instead:** the 7 mocked SMTP tests in
`tests/test_smtp_integration.py` all pass (STARTTLS on 587 with
`SMTP_USE_TLS=true`, SSL on 465, `TLS=false` on 587 refused,
missing configuration refused, invalid sender refused,
unsupported port refused, authentication failure propagates), the
email template test passes (code, expiry and warning present in
both plain-text and HTML), and `test_gmail.py` / `check_smtp.py`
correctly report missing credentials and exit non-zero.

### Manual live Gmail test (run this on your own machine)

1. Enable the SMTP permission if you are running this in Muse:
   Muse settings → Permissions → Direct network protocols →
   switch `email_smtp` from Deny to Ask.
2. In the Gmail account, turn on 2-Step Verification, then create
   an App Password (Google Account → Security → 2-Step
   Verification → App passwords → Mail → Fortify) and copy the
   16-character password.
3. Copy `.env.example` to `.env` and set `SMTP_HOST`,
   `SMTP_PORT=587`, `SMTP_USE_TLS=true`, `SMTP_USER`,
   `SMTP_PASSWORD` (the App Password) and `SMTP_FROM`.
4. Run `python check_smtp.py` — all six settings should say
   CONFIGURED.
5. Run `python test_gmail.py` — it should report
   "SUCCESS: Gmail authentication on port 587."
6. Run `python test_gmail.py --send` — check that Gmail address's
   inbox for the "Fortify SMTP test" email.
7. Run the env-gated test:
   `FORTIFY_LIVE_SMTP_TEST=1 python -m unittest tests.test_smtp_integration.LiveGmailSmtpTests`
   — it logs in to smtp.gmail.com and sends a real verification
   email to `SMTP_USER`.
8. End-to-end: start Flask, open the Register page, enter a Gmail
   address, click "Send Code", confirm the email arrives, enter
   the code (wrong code → "invalid or expired"; wait 10 minutes
   or use a fresh code after expiry → same message; reuse the
   code after verifying → same message), then complete registration.

## Automated test results

- Without a database: `python -m unittest discover -s tests` →
  **50 tests, 48 passed, 2 skipped** (DB integration class and
  live Gmail test are skipped when their services are unavailable).
- With the live PostgreSQL test database:
  `DB_HOST=/tmp/fortify_pgdata_live DB_PORT=5432
  DB_NAME=fortify_test_db DB_USER=postgres
  python -m unittest discover -s tests` →
  **65 tests, 64 passed, 1 skipped** (live Gmail only).
- Breakdown: 42 pre-existing unit tests (41 from the previous
  round + 1 new cooldown test) + 15 DB integration tests + 8 SMTP
  tests (7 mocked + 1 live, skipped) = 65. No test was deleted
  or weakened.

## Remaining errors and limitations

- **Live Gmail SMTP: NOT VERIFIED** (see above). This is the one
  outstanding item from the previous report, and it remains
  outstanding for the two reasons given. Nothing in the code
  blocks it: the implementation, the diagnostics and the env-gated
  test are all in place.
- **Live external scan: NOT RUN** in this sandbox (DNS returns
  reserved addresses; the SSRF validator correctly rejects them).
  Verify on your own machine with a site you own or have written
  permission to test.
- **No CSRF tokens and no login/send-code rate limiting** beyond
  the 5-attempt verification cap and the 60 s resend cooldown
  (noted in the previous report; adding them would be a new
  feature, not a repair).
- The live PostgreSQL server used here was a local test server on
  a Unix socket with trust auth. On a standard install, use
  `DB_HOST=localhost`, `DB_PORT=5432` and a dedicated database
  user with a strong password — do not use the `postgres`
  superuser for the application in production.
- `requirements.txt` is unchanged: `psycopg2-binary` and
  `python-dotenv` remain unpinned, as before.

## How to run Fortify

```bash
# 1. Install dependencies (from the project root)
python -m pip install -r requirements.txt

# 2. Create the database and apply the schema
sudo -u postgres psql -c "CREATE DATABASE fortify_db;"
sudo -u postgres psql -d fortify_db -f backend/database/fortify_db.sql
# (Windows: psql -U postgres -c "CREATE DATABASE fortify_db;"
#  then psql -U postgres -d fortify_db -f backend/database/fortify_db.sql)

# 3. Configure the environment
cp .env.example .env
# Edit .env: DB_* credentials, a persistent random FLASK_SECRET_KEY,
# and Gmail SMTP settings (see "Gmail SMTP setup" in README.md).

# 4. Check both integrations before starting
python check_tables.py   # PostgreSQL reachable, tables listed
python check_smtp.py     # all SMTP settings present
python test_gmail.py     # Gmail login on port 587 succeeds

# 5. Run the tests
python -m unittest discover -s tests
# With a test database configured:
# DB_NAME=fortify_test_db python -m unittest tests.test_db_integration -v

# 6. Start the application (Flask serves the frontend itself)
flask --app backend.main:app run
# Open http://127.0.0.1:5000
```
