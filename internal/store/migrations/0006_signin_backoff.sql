-- Failed local sign-ins per existing account, so the account's slow-down
-- survives a restart, a failover or a second instance. Keyed by the
-- internal user id only: no email or client address is stored, and an
-- unknown email never adds a row. A row is forgotten failWindow after the
-- account's last failure, or at its next successful sign-in.
CREATE TABLE signin_backoff (
    user_id   TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    failures  INTEGER NOT NULL,
    forget_at BIGINT NOT NULL
);

CREATE INDEX signin_backoff_forget_at ON signin_backoff (forget_at);
