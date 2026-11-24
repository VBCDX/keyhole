-- The jti of every control-plane assertion Keyhole accepted, kept until
-- the assertion can no longer verify (its exp plus the clock skew), so a
-- replay is refused across a restart, a failover or a second instance.
CREATE TABLE assertion_jtis (
    jti        TEXT PRIMARY KEY,
    expires_at BIGINT NOT NULL
);

CREATE INDEX assertion_jtis_expires_at ON assertion_jtis (expires_at);
