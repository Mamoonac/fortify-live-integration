
-- FORTIFY DATABASE SCHEMA
-- PostgreSQL

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_verification_codes (
    email VARCHAR(150) PRIMARY KEY,
    code_hash TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    attempts SMALLINT NOT NULL DEFAULT 0,
    verified_at TIMESTAMP
);

-- Existing databases created with a fixed-length SHA-256 hash must
-- accept the longer salted password-style hash now stored here.
ALTER TABLE email_verification_codes
    ALTER COLUMN code_hash TYPE TEXT;

ALTER TABLE email_verification_codes
    ADD COLUMN IF NOT EXISTS verified_at TIMESTAMP;

CREATE TABLE IF NOT EXISTS targets (
    id SERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id),
    url VARCHAR(500) NOT NULL,
    authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- The application inserts authorization_confirmed for every target.
-- Add it to databases created from the earlier version of this schema.
ALTER TABLE targets
    ADD COLUMN IF NOT EXISTS authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS scans (
    id SERIAL PRIMARY KEY,
    target_id INT NOT NULL REFERENCES targets(id),
    status VARCHAR(50) DEFAULT 'pending',
    selected_checks TEXT[] NOT NULL DEFAULT '{}',
    started_at TIMESTAMP,
    completed_at TIMESTAMP
);

ALTER TABLE scans
    ADD COLUMN IF NOT EXISTS selected_checks TEXT[] NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS findings (
    id SERIAL PRIMARY KEY,
    scan_id INT NOT NULL REFERENCES scans(id),
    vulnerability_type VARCHAR(150),
    severity VARCHAR(50),
    description TEXT,
    evidence TEXT
);

CREATE TABLE IF NOT EXISTS reports (
    id SERIAL PRIMARY KEY,
    scan_id INT NOT NULL REFERENCES scans(id),
    report_content TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS recommendations (
    id SERIAL PRIMARY KEY,
    finding_id INT NOT NULL REFERENCES findings(id),
    recommendation TEXT
);

CREATE TABLE IF NOT EXISTS test_cases (
    id SERIAL PRIMARY KEY,
    finding_id INT NOT NULL REFERENCES findings(id),
    test_case TEXT,
    expected_result TEXT
);

-- Indexes for the joins the application actually runs. Foreign keys
-- do not create indexes by themselves in PostgreSQL, so without
-- these, dashboard/history lookups scan the child tables.
-- CREATE INDEX IF NOT EXISTS is idempotent and safe on existing data.
CREATE INDEX IF NOT EXISTS idx_targets_user_id ON targets (user_id);
CREATE INDEX IF NOT EXISTS idx_scans_target_id ON scans (target_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings (scan_id);
CREATE INDEX IF NOT EXISTS idx_recommendations_finding_id
    ON recommendations (finding_id);
CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON reports (scan_id);
CREATE INDEX IF NOT EXISTS idx_test_cases_finding_id
    ON test_cases (finding_id);
CREATE INDEX IF NOT EXISTS idx_email_verification_codes_expires_at
    ON email_verification_codes (expires_at);
