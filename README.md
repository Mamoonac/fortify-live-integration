# Fortify

## Run the web application

1. Install dependencies with `python -m pip install -r requirements.txt`.
2. Create the PostgreSQL database and apply `backend/database/fortify_db.sql` (see "PostgreSQL setup" below).
3. Copy `.env.example` to `.env` and set the database credentials, a persistent random `FLASK_SECRET_KEY`, and Gmail SMTP credentials. Gmail SMTP requires an app password, not your normal Gmail password (see "Gmail SMTP setup" below).
4. Start Flask from the project root with `flask --app backend.main:app run`, then open http://127.0.0.1:5000 in your browser. There is no separate frontend server: Flask serves the files in `frontend/` itself.

Set `FLASK_COOKIE_SECURE=true` when serving the application over HTTPS.

Submitting a scan in the web UI runs the HTTPS and security-header
checks synchronously, saves the scan and its actionable findings to
PostgreSQL, and shows the result in Testing History. Only those two
checks are implemented; cookie and form checks are not offered in
the UI. Do not use the placeholder `FLASK_SECRET_KEY` from
`.env.example` — set a persistent random secret, otherwise sessions
are signed with a publicly known key.

## PostgreSQL setup

Install PostgreSQL (Ubuntu/Debian: `sudo apt update && sudo apt install postgresql`; Windows: download the installer from postgresql.org and remember the password you set for the `postgres` user), then create the database and apply the schema. The schema file is idempotent: it uses `CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS`, so it can be re-run on an existing database without dropping tables or deleting data.

```bash
# Linux, as the postgres user (adjust the database name if needed):
sudo -u postgres psql -c "CREATE DATABASE fortify_db;"
sudo -u postgres psql -d fortify_db -f backend/database/fortify_db.sql

# Windows (PowerShell, from the project root):
#   psql -U postgres -c "CREATE DATABASE fortify_db;"
#   psql -U postgres -d fortify_db -f backend/database/fortify_db.sql
```

Check the connection without starting Flask:

```bash
python check_tables.py
```

That script reports whether PostgreSQL is reachable and lists the tables in the configured database. If it fails, check that PostgreSQL is running and that `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` and `DB_PASSWORD` in `.env` are correct. Database passwords are never printed in logs or API responses; a failed connection returns a generic "service is temporarily unavailable" message to the browser.

## Gmail SMTP setup

1. In the Google account that will send the emails, turn on 2-Step Verification (Google Account > Security > 2-Step Verification).
2. On the same page, open **App passwords**, choose Mail / Other, name it "Fortify", and copy the 16-character password it shows (it looks like `xxxx xxxx xxxx xxxx` — spaces are fine, Fortify strips them).
3. In `.env`, set:
   - `SMTP_HOST=smtp.gmail.com`
   - `SMTP_PORT=587`
   - `SMTP_USE_TLS=true`
   - `SMTP_USER=` to that Gmail address
   - `SMTP_PASSWORD=` to the app password (never your normal Gmail password)
   - `SMTP_FROM=` to the same Gmail address, or leave it empty to use `SMTP_USER`
4. Check the configuration with `python check_smtp.py` (reports which settings are present, never prints the password), then test the real connection with `python test_gmail.py`. That script tries port 587 with STARTTLS first, then port 465 with SSL, logs in, and reports success or the exact failure (wrong app password, 2-Step Verification off, network blocked, and so on).

Verification codes are generated with `secrets`, stored as salted hashes, expire after 10 minutes, allow at most 5 wrong attempts, cannot be reused after a successful verification, and cannot be re-requested within 60 seconds of the previous code. Registration is only possible after the email has been verified in the same browser session.

## Tests

Run the unit tests with `python -m unittest discover -s tests`.

Database integration tests live in `tests/test_db_integration.py`. They run against a **separate test database** (`DB_NAME` from the environment, default `fortify_test_db`) and are skipped automatically when no PostgreSQL server is reachable, so the normal suite stays green on a machine without a database. Run them with a test database configured, for example:

```bash
DB_NAME=fortify_test_db python -m unittest tests.test_db_integration -v
```

SMTP integration tests live in `tests/test_smtp_integration.py`. The mocked tests (STARTTLS on 587, SSL on 465, missing configuration, invalid sender, unsupported port) always run. The live Gmail test is skipped unless `FORTIFY_LIVE_SMTP_TEST=1` and `SMTP_USER` / `SMTP_PASSWORD` are set; when enabled it logs in to smtp.gmail.com and sends a real test email to `SMTP_USER`, so only run it with your own Gmail app password.
