-- Upgrade the original 0.0.1 schema. Existing Google rows require a verified subject backfill.
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
ALTER TABLE users ADD COLUMN provider_subject varchar(255);
ALTER TABLE users ADD CONSTRAINT users_provider_subject_unique UNIQUE (provider, provider_subject);
UPDATE users SET password_hash = NULL WHERE provider = 'GOOGLE';
CREATE INDEX refresh_tokens_user_status ON refresh_tokens(user_id, status);
CREATE INDEX verification_tokens_user_type_issued ON verification_tokens(user_id, type, issued_at DESC);
