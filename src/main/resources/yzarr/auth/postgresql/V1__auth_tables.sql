-- Baseline for a new PostgreSQL database. V2 adds Google identity support.
CREATE TABLE users (
    id uuid PRIMARY KEY,
    username varchar(255) NOT NULL,
    password_hash varchar(255) NOT NULL,
    email varchar(255) NOT NULL UNIQUE,
    provider varchar(255) NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    role smallint NOT NULL CHECK (role IN (0, 1)),
    is_email_verified boolean NOT NULL,
    is_active boolean NOT NULL
);

CREATE TABLE refresh_tokens (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id),
    token_hash varchar(255) NOT NULL UNIQUE,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    absolute_expiry timestamptz NOT NULL,
    revoked_at timestamptz,
    remember_me boolean NOT NULL,
    status varchar(20) NOT NULL,
    revoke_reason varchar(20)
);

CREATE TABLE verification_tokens (
    id uuid PRIMARY KEY,
    token_hash varchar(255) NOT NULL UNIQUE,
    user_id uuid NOT NULL REFERENCES users(id),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    type varchar(255) NOT NULL,
    status varchar(255) NOT NULL,
    metadata varchar(255),
    changed_at timestamptz
);
