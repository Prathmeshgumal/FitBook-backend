-- ============================================================
-- FitBook Auth Schema
-- Run this in Supabase SQL Editor (Dashboard → SQL Editor)
-- ============================================================

-- Required Postgres extension (already enabled on Supabase)
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ── Enum ────────────────────────────────────────────────────
CREATE TYPE otp_purpose AS ENUM (
    'email_verification',   -- after signup, verify user's own email
    'login',                -- 2-FA OTP on every login
    'forgot_password',      -- password reset flow
    'onboarder'             -- sent to hardcoded admin email at signup
);

-- ── Users ───────────────────────────────────────────────────
CREATE TABLE users (
    id                 UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    full_name          TEXT        NOT NULL,
    email              TEXT        NOT NULL UNIQUE,
    phone              TEXT        NOT NULL,
    password_hash      TEXT        NOT NULL,
    is_email_verified  BOOLEAN     NOT NULL DEFAULT FALSE,
    is_active          BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── OTPs ────────────────────────────────────────────────────
-- Stores HMAC-SHA256 hashes of all OTPs (onboarder + email OTPs)
CREATE TABLE otps (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    email       TEXT        NOT NULL,
    otp_hash    TEXT        NOT NULL,
    purpose     otp_purpose NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,               -- NULL = unused
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Refresh Tokens ──────────────────────────────────────────
-- Stores SHA-256 hashes of opaque refresh tokens
CREATE TABLE refresh_tokens (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT        NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,               -- NULL = active
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Password Reset Tokens ───────────────────────────────────
-- Short-lived tokens issued after forgot-password OTP is verified
CREATE TABLE password_reset_tokens (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT        NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Indexes ─────────────────────────────────────────────────
CREATE INDEX idx_users_email              ON users(email);
CREATE INDEX idx_otps_email_purpose       ON otps(email, purpose);
CREATE INDEX idx_otps_expires_at          ON otps(expires_at);
CREATE INDEX idx_refresh_tokens_user_id   ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_hash      ON refresh_tokens(token_hash);
CREATE INDEX idx_prt_token_hash           ON password_reset_tokens(token_hash);

-- ── auto-update updated_at ───────────────────────────────────
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
