from datetime import datetime, timedelta, timezone

import asyncpg
from fastapi import HTTPException, status

from app.config import settings
from app.utils.hashing import generate_otp, hash_otp, verify_otp_hash


def _expires_at() -> datetime:
    return datetime.now(timezone.utc) + timedelta(minutes=settings.otp_expire_minutes)


async def create_otp(pool: asyncpg.Pool, email: str, purpose: str) -> str:
    """
    Invalidate any existing unused OTPs for this email+purpose,
    then create and persist a new one. Returns the plaintext OTP.
    """
    otp = generate_otp()
    otp_hash = hash_otp(otp)

    async with pool.acquire() as conn:
        # Mark previous unused OTPs for this email+purpose as used
        await conn.execute(
            """
            UPDATE otps
            SET used_at = NOW()
            WHERE email = $1
              AND purpose = $2
              AND used_at IS NULL
              AND expires_at > NOW()
            """,
            email,
            purpose,
        )

        await conn.execute(
            """
            INSERT INTO otps (email, otp_hash, purpose, expires_at)
            VALUES ($1, $2, $3, $4)
            """,
            email,
            otp_hash,
            purpose,
            _expires_at(),
        )

    return otp


async def verify_otp(
    pool: asyncpg.Pool,
    email: str,
    otp: str,
    purpose: str,
) -> None:
    """
    Verify the OTP. Marks it as used on success.
    Raises HTTP 400 on invalid / expired / already-used OTP.
    """
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            SELECT id, otp_hash, expires_at, used_at
            FROM otps
            WHERE email   = $1
              AND purpose = $2
              AND used_at IS NULL
            ORDER BY created_at DESC
            LIMIT 1
            """,
            email,
            purpose,
        )

    if not row:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired OTP")

    if row["expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "OTP has expired")

    if not verify_otp_hash(otp, row["otp_hash"]):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid OTP")

    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE otps SET used_at = NOW() WHERE id = $1",
            row["id"],
        )
