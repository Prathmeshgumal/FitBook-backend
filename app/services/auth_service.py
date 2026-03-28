from datetime import datetime, timedelta, timezone

import asyncpg
from fastapi import HTTPException, status

from app.config import settings
from app.utils.hashing import (
    generate_opaque_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.utils.jwt import create_access_token, create_password_reset_token


# ── User helpers ─────────────────────────────────────────────
async def get_user_by_email(pool: asyncpg.Pool, email: str) -> asyncpg.Record | None:
    async with pool.acquire() as conn:
        return await conn.fetchrow(
            "SELECT * FROM users WHERE email = $1 AND is_active = TRUE", email
        )


async def get_user_by_id(pool: asyncpg.Pool, user_id: str) -> asyncpg.Record | None:
    async with pool.acquire() as conn:
        return await conn.fetchrow(
            "SELECT * FROM users WHERE id = $1 AND is_active = TRUE", user_id
        )


# ── Signup ───────────────────────────────────────────────────
async def create_user(
    pool: asyncpg.Pool,
    full_name: str,
    email: str,
    phone: str,
    password: str,
) -> asyncpg.Record:
    existing = await get_user_by_email(pool, email)
    if existing:
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")

    pw_hash = hash_password(password)
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO users (full_name, email, phone, password_hash)
            VALUES ($1, $2, $3, $4)
            RETURNING *
            """,
            full_name,
            email,
            phone,
            pw_hash,
        )
    return row


async def mark_email_verified(pool: asyncpg.Pool, email: str) -> None:
    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE users SET is_email_verified = TRUE WHERE email = $1", email
        )


# ── Login credential check ───────────────────────────────────
async def authenticate_user(
    pool: asyncpg.Pool, email: str, password: str
) -> asyncpg.Record:
    user = await get_user_by_email(pool, email)
    if not user or not verify_password(password, user["password_hash"]):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
    if not user["is_email_verified"]:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Email not verified")
    return user


# ── Token pair ───────────────────────────────────────────────
async def issue_token_pair(
    pool: asyncpg.Pool, user_id: str
) -> tuple[str, str]:
    """Returns (access_token, refresh_token)."""
    access_token = create_access_token(user_id)

    raw_refresh = generate_opaque_token()
    refresh_hash = hash_token(raw_refresh)
    expires_at = datetime.now(timezone.utc) + timedelta(days=settings.refresh_token_expire_days)

    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
            VALUES ($1, $2, $3)
            """,
            user_id,
            refresh_hash,
            expires_at,
        )

    return access_token, raw_refresh


async def refresh_token_pair(
    pool: asyncpg.Pool, raw_refresh: str
) -> tuple[str, str]:
    refresh_hash = hash_token(raw_refresh)

    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            SELECT id, user_id, expires_at, revoked_at
            FROM refresh_tokens
            WHERE token_hash = $1
            """,
            refresh_hash,
        )

    if not row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")
    if row["revoked_at"] is not None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token revoked")
    if row["expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token expired")

    user_id = str(row["user_id"])

    # Rotate: revoke old, issue new
    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = $1",
            row["id"],
        )

    return await issue_token_pair(pool, user_id)


async def revoke_refresh_token(pool: asyncpg.Pool, raw_refresh: str) -> None:
    refresh_hash = hash_token(raw_refresh)
    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE refresh_tokens SET revoked_at = NOW() WHERE token_hash = $1",
            refresh_hash,
        )


# ── Password reset ───────────────────────────────────────────
async def issue_password_reset_token(
    pool: asyncpg.Pool, email: str
) -> str:
    user = await get_user_by_email(pool, email)
    if not user:
        # Don't leak whether the email exists
        raise HTTPException(status.HTTP_200_OK, "If that email exists, a reset token was issued")

    raw_token = generate_opaque_token()
    token_hash = hash_token(raw_token)
    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=settings.password_reset_token_expire_minutes
    )

    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
            VALUES ($1, $2, $3)
            """,
            user["id"],
            token_hash,
            expires_at,
        )

    return raw_token


async def reset_password(
    pool: asyncpg.Pool, raw_token: str, new_password: str
) -> None:
    token_hash = hash_token(raw_token)

    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            SELECT id, user_id, expires_at, used_at
            FROM password_reset_tokens
            WHERE token_hash = $1
            """,
            token_hash,
        )

    if not row:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired reset token")
    if row["used_at"] is not None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Reset token already used")
    if row["expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Reset token expired")

    new_hash = hash_password(new_password)

    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE users SET password_hash = $1 WHERE id = $2",
            new_hash,
            row["user_id"],
        )
        await conn.execute(
            "UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1",
            row["id"],
        )
        # Revoke all existing refresh tokens for security
        await conn.execute(
            "UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
            row["user_id"],
        )
