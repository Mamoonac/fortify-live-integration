# Fortify — Error Identification and Resolution Report

## Summary

- **Errors identified: 22**
- **Errors resolved: 22**
- **Errors remaining unresolved: 0** (see "Not implemented — not counted as errors" and
  "Blocked / untested" below for work that was deliberately not added)
- **Tests before fixes: 41 run, 39 passed, 2 failed**
- **Tests after fixes: 41 run, 41 passed**

No feature was added, no module was rebuilt, and the technology stack,
folder structure and interface design were not changed. The only
interface change is the removal of two check options that were offered
but never implemented, and the addition of the authorization checkbox
the backend already required.

Line endings were normalised from Windows CRLF to LF in the files
touched by this work; no content was changed by that normalisation.

**Important — re-apply the database schema.** Existing databases must
re-run `backend/database/fortify_db.sql` (it now contains
`ADD COLUMN IF NOT EXISTS` / `ALTER COLUMN` statements for the two
schema fixes). Old verification codes stored as unsalted SHA-256 will
no longer verify; they expire in 10 minutes anyway, so users simply
request a new code.

**Important — set real credentials.** The shipped `.env` was removed
from this delivery (it was byte-identical to `.env.example`). Copy
`.env.example` to `.env` and set a real `DB_PASSWORD`, a persistent
random `FLASK_SECRET_KEY`, and Gmail SMTP credentials before running.

## Error list

| # | Severity | Error | Affected file(s) | Root cause | Fix |
|---|----------|-------|------------------|------------|-----|
| E1 | Critical | Every scan creation fails in the database | `backend/database/fortify_db.sql`, `backend/database/operations.py` | `operations.create_scan_for_user()` and `create_target()` insert `targets.authorization_confirmed`, but the `targets` table in the SQL schema has no such column (`UndefinedColumn`). | Added `authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE` to the `targets` table, plus `ALTER TABLE … ADD COLUMN IF NOT EXISTS` for existing databases. |
| E2 | Critical | `selected_checks` cannot be saved | `backend/database/operations.py` | `create_scan_for_user()` passed `Json(checks)` to a `TEXT[]` column. psycopg2 adapts that as the JSON string `'["https_check", "headers_check"]'`, which is not a valid PostgreSQL array literal (malformed array literal). | Pass the Python list directly; psycopg2 adapts it as `ARRAY['https_check','headers_check']`. Removed the now-unused `Json` import. |
| E3 | Critical | New Security Test always returns 400 | `frontend/js/scan.js`, `frontend/new-test.html`, `backend/main.py` | The backend requires `authorized_testing is True`, but `scan.js` never sent that field and `new-test.html` had no authorization checkbox at all, so no scan submitted from the UI could ever pass validation. | Added an "I own this website or have explicit written permission" checkbox (`#authAgree`, `#authError`) to `new-test.html`; `scan.js` now validates it client-side and sends `authorized_testing` in the POST body. |
| E4 | Critical | Default scan form always returns 400 | `frontend/new-test.html` | The form offered 4 checks, all checked by default, but the backend only implements `https_check` and `headers_check`. Submitting the default form sent `cookie_check` / `form_check`, which the backend rejects. | Removed the cookie and form check options from the form, changed the counter to "2 of 2 selected", and added a note that those checks are not implemented yet. No new checks were implemented. |
| E5 | High | Verification code can be emailed but never verify | `backend/main.py` (`send_code`) | The code was emailed first and only then saved, with the save outside any `try`. If the database save failed, the user received a code that did not exist in the database and the request ended in an unhandled 500. | Save the code first (inside `try`, returning JSON 503 on failure), then send the email. A failed send now leaves a valid stored code the user can retry. |
| E6 | High | Verification codes stored as unsalted SHA-256 | `backend/database/operations.py`, `backend/database/fortify_db.sql` | A 6-digit code has only 1,000,000 possibilities; unsalted `sha256(code)` can be brute-forced offline in seconds if the table leaks. | Store a salted hash with Werkzeug `generate_password_hash` / `check_password_hash` (the same mechanism already used for user passwords). Changed `code_hash` from `CHAR(64)` to `TEXT` in the schema, with an `ALTER COLUMN` for existing databases. |
| E7 | High | Shipped `.env` used a publicly known session secret and no credentials | `.env`, `.env.example` | The shipped `.env` was byte-identical to `.env.example`: `FLASK_SECRET_KEY=replace-with-a-random-secret` (28 chars, publicly known), empty `DB_PASSWORD`, empty SMTP user/password. Anyone with the repo could forge sessions. | Removed the shipped `.env` from this delivery. `main.py` now refuses the literal placeholder value and generates a random per-process secret instead (sessions do not survive a restart until a real persistent secret is set, as the README requires). |
| E8 | High | Testing History always shows "Not started" | `backend/main.py`, `backend/database/operations.py` | A scan went straight from `pending` to `completed`/`failed`, and `update_scan_status()` only set `started_at` on the `running` transition, so `started_at` stayed NULL forever. | `create_scan` now marks the scan `running` before executing it, and `update_scan_status()` now also sets `started_at` (via `COALESCE`) on `completed`/`failed`, as a safety net. |
| E9 | High | "Findings Identified" counts passing checks as problems | `backend/database/operations.py` | `save_scan_findings()` stored every check finding, including `valid` / `available` info findings, so a perfectly secure site produced 7 "findings". | `save_scan_findings()` now skips findings with status `valid` / `available`. Dashboard totals and per-scan counts now count only `severity <> 'info'`, so scans made before this fix are also reported correctly. |
| E10 | High | Database outage returns an HTML 500 page to API callers | `backend/main.py` | `login`, `send-code`, `verify-code`, `register` and `dashboard` call the database with no error handling, so a down database produced Flask's HTML 500 page, which the frontend could only report generically. | Added a Flask 500 error handler that returns JSON `{"message": "The service is temporarily unavailable…"}` for `/api/*` paths. Verified: with no database running, login/send-code/verify-code now return JSON 500 instead of HTML. |
| E11 | High | Windows connection-refused misclassified | `backend/scanner/http_client.py` | `classify_request_exception()` only checked `errno == errno.ECONNREFUSED` (111 on Linux). On Windows the errno is 10061 (`WSAECONNREFUSED`), so Windows refusals were reported as generic `connection_error` instead of `connection_refused`, changing the HTTPS check outcome. | Also return `connection_refused` for `ConnectionRefusedError` regardless of errno, and for errno 10061. The existing test for this case now passes. |
| E12 | Medium | Gmail app password with spaces fails in the app | `backend/main.py` | The diagnostic scripts (`test_gmail.py`, `test_gmail_ipv4.py`) strip spaces from `SMTP_PASSWORD`, but `_send_verification_email()` did not, so a valid Gmail app password shown as "xxxx xxxx xxxx xxxx" failed to log in. | Strip spaces (and surrounding whitespace) from `SMTP_PASSWORD`, `SMTP_USER`, `SMTP_FROM` and `SMTP_PORT` in `_send_verification_email()`. |
| E13 | Medium | Scan success message never seen; text contradicted the code | `frontend/js/scan.js`, `frontend/new-test.html`, `frontend/findings.html` | `scan.js` set the success alert and then immediately did `window.location.href = "findings.html"`, so the message never appeared; it also said "saved and is pending execution" although the backend executes the scan synchronously. The same "pending until a worker is connected" text appeared in `new-test.html` and `findings.html`. | The alert now shows the server's real message / status (`completed` vs `failed`) and the redirect is delayed 1.2 s so it is visible. The "What happens next" steps, the findings page subtitle and the README now describe synchronous execution. |
| E14 | Medium | Stale scan test failed (400) | `tests/test_auth_app.py` | `test_scan_request_is_saved_under_the_authenticated_user` posted without `authorized_testing` (which the endpoint requires) and left the scanner, findings save and status update unmocked, so it failed with 400 and would then have attempted a real DNS lookup and a real database write. | Updated the test to send `authorized_testing: True` and to mock `FortifyScanner`, `save_scan_findings` and `update_scan_status`, with a structured mock scan result. |
| E15 | Medium | Database config silently missing when run from another directory | `backend/database/connection.py` | `load_dotenv()` with no path only reads a `.env` in the current working directory, so running Flask from anywhere other than the project root left `DB_HOST` / `DB_PASSWORD` unset. | Load `.env` from the project root (`Path(__file__).resolve().parents[2] / ".env"`), matching `main.py`. |
| E16 | Medium | Dead "Account Settings" navigation link | `frontend/index.html` | The sidebar linked to `href="#"` with no page, route or handler; the other two protected pages do not have the link at all. | Removed the dead link (with a comment) until that page is implemented. No page was invented. |
| E17 | Low | Dashboard error handling wrote invalid table markup | `frontend/js/main.js` | On a dashboard-load failure, the catch block set `historyBody.textContent` directly on a `<tbody>`, producing invalid markup instead of a table row. | Render a proper `<tr><td colspan="4">…</td></tr>` row via `replaceChildren()`. |
| E18 | Low | "Use a different email" left old verification state active | `frontend/js/auth.js` | `changeEmailBtn` cleared `verifiedEmail` but not `codeSentToEmail`, the code input, or the code step, so the old code step stayed visible and a code sent to the previous address could still be used. | Reset `codeSentToEmail`, clear the code input, and hide the code step and OTP status when changing email. |
| E19 | Low | CLI crashes with a traceback on closed stdin | `backend/main.py` (`main()`) | `input()` raises `EOFError` when stdin is closed/piped without data, and it was unhandled. | Catch `EOFError`, print "No input provided." to stderr and return exit code 1. Verified: `python -m backend.main` with empty stdin now exits 1 without a traceback. |
| E20 | Low | Delivery included a Windows venv, caches, git data and `.env` | (zip contents), `.gitignore` | The uploaded zip contained `.venv/` (Windows, ~1,200 files, most of the 6.6 MB), `__pycache__/` (including stale top-level `checks/` and `scanner/` caches for modules that no longer exist), `.git/`, and `.env`, despite `.gitignore` listing them; `.gitignore` also listed `.venv/` twice. | Deduplicated `.gitignore`. This delivery excludes `.venv/`, `.git/`, `__pycache__/` and `.env`. No source code was in those directories. |
| E21 | Low | README contradicted the implemented scan flow | `README.md` | The README said "Requests remain pending until a scan-execution worker is connected", but `main.py` executes scans synchronously. | README now describes synchronous execution, the two implemented checks, the placeholder-secret warning, and how to run the tests. |
| E22 | Low | Schema header claimed "PostgreSQL 19" | `backend/database/fortify_db.sql` | No such PostgreSQL major version exists. | Header now says "PostgreSQL" with no version number. |

## Modified files (15)

- `backend/main.py`
- `backend/database/connection.py`
- `backend/database/operations.py`
- `backend/database/fortify_db.sql`
- `backend/scanner/http_client.py`
- `frontend/index.html`
- `frontend/new-test.html`
- `frontend/findings.html`
- `frontend/js/auth.js`
- `frontend/js/main.js`
- `frontend/js/scan.js`
- `tests/test_auth_app.py`
- `tests/test_scanner_checks.py` (comment only, documenting E11)
- `README.md`
- `.gitignore`
- Added: `ERROR_REPORT.md` (this file)
- Removed from delivery: `.env` (identical to `.env.example`; see E7), `.venv/`, `.git/`, `__pycache__/`

Files checked and left unchanged because they were correct: `backend/scanner/__init__.py`,
`backend/scanner/validator.py`, `backend/scanner/parser.py`,
`backend/checks/https_check.py`, `backend/checks/security_headers.py`,
`backend/checks/results.py`, `backend/checks/protocols.py`,
`frontend/login.html`, `frontend/register.html`, `frontend/css/style.css`,
`check_smtp.py`, `check_tables.py`, `test_gmail.py`, `test_gmail_ipv4.py`,
`requirements.txt`.

## Tests executed and actual results

Environment: Python 3.12.3, fresh virtual environment, `pip install -r requirements.txt`
(Flask 3.1.3, psycopg2-binary, python-dotenv, requests, beautifulsoup4 — all installed
successfully). No PostgreSQL server was available in this environment (see below).

1. **Existing test suite, before fixes** — `python -m unittest discover -s tests`
   - 41 tests run, **39 passed, 2 failed**:
     - `test_scan_request_is_saved_under_the_authenticated_user`: `AssertionError: 400 != 201` (E3/E14)
     - `test_network_exceptions_have_stable_categories`: `'connection_error' != 'connection_refused'` for errno 10061 (E11)
2. **Existing test suite, after fixes** — same command
   - 41 tests run, **41 passed, 0 failed**.
3. **Syntax / static checks, after fixes**
   - `python -m py_compile` on all backend, test and root scripts: **OK**
   - `node --check` on `frontend/js/auth.js`, `main.js`, `scan.js`: **OK**
4. **Flask smoke test, after fixes (no database running, expected)**
   - `GET /` → 302 to `/login.html`; `GET /login.html` → 200; `GET /new-test.html` (unauthenticated) → 302; `GET /css/style.css`, `/js/main.js` → 200.
   - `POST /api/auth/login`, `/api/auth/send-code`, `/api/auth/verify-code` with the database down → **JSON 500** `{"message": "The service is temporarily unavailable…"}` (before: HTML 500) — E10 verified.
   - Salted code-hash round-trip: `generate_password_hash("123456")` (162 chars) verifies correctly and rejects a wrong code — E6 verified in isolation.
   - `classify_request_exception` with `ConnectionRefusedError(10061)`: now `connection_refused` — E11 verified.
   - CLI with empty stdin: exit code 1, no traceback — E19 verified.
5. **Scan-flow test, after fixes (mocked database + mocked scanner)**
   - Old frontend payload (4 checks, no `authorized_testing`) → **400**, as the backend requires.
   - New payload (2 checks, `authorized_testing: True`) → **201**, `status: "completed"`, and `update_scan_status` was called with `running` then `completed` — E3/E4/E8 verified.
   - psycopg2 adaptation: a Python list adapts as `ARRAY['https_check','headers_check']` for `TEXT[]`, while the old `Json(...)` adapted as the JSON string `'["https_check", "headers_check"]'` — E2 verified at the adapter level.
6. **Regression check**
   - All 39 tests that passed before the fixes still pass; the 2 that failed now pass. No test was deleted or weakened.

## Remaining unresolved errors

None of the 22 identified errors remain unresolved.

## Blocked / untested

- **Live PostgreSQL end-to-end test — BLOCKED.** No PostgreSQL server was
  available in this environment (`psql` not installed; `apt-get update` did
  not complete in the time available). The two schema errors (E1, E2) were
  therefore verified by schema inspection, by the psycopg2 adaptation
  output above, and by the mocked test suite — not by running the SQL
  against a live server. Before presenting the project, run
  `backend/database/fortify_db.sql` against a real PostgreSQL database and
  exercise register → login → new scan → history once with real credentials.
- **Live Gmail SMTP test — BLOCKED.** No SMTP credentials were supplied
  (the shipped `.env` had empty SMTP fields). `check_smtp.py` /
  `test_gmail.py` were checked by reading only. Set real Gmail app-password
  credentials in `.env` and run `python test_gmail.py` before presenting.
- **Live external scan — NOT RUN.** No scan was run against a real public
  website from this environment (the sandbox DNS resolves `example.com`
  to a blocked address, and scanning a real target needs the owner's
  authorisation). The scanner itself is covered by the 31 network-isolated
  tests in `tests/test_scanner_checks.py`, all passing.

## Not implemented — not counted as errors

These are features the interface or documentation mentions but the code
does not implement. They were **not** built, because the task was to fix
existing work, not add features:

- **AI / LLM integration.** There is no LLM code, API key, model call or
  AI endpoint anywhere in the project. "AI Guidance" / "AI review ready"
  on the dashboard and login page is marketing copy only, and the
  `reports` / `test_cases` tables are never read or written.
- **Cookie and form security checks.** Offered in the old UI, never
  implemented in `backend/checks/`. The UI no longer offers them (E4).
  `backend/scanner/parser.py` (`extract_links` / `extract_forms` /
  `extract_page_title`) is also implemented but never called.
- **Scan-findings detail view.** Findings and recommendations are saved
  to the database, but there is no `GET /api/scans/<id>` endpoint and no
  detail page; Testing History shows only the scan list and counts.
- **Account Settings page.** No page, route or backend for it (E16).
- **CSRF protection and login / send-code rate limiting.** Not present.
  Session cookies are `HttpOnly` and `SameSite=Lax`, which mitigates
  cross-site POSTs in modern browsers, but there is no CSRF token and no
  rate limit beyond the 5-attempt cap on verification codes. Adding either
  would be a new feature / new dependency and was left for the team to
  decide.
