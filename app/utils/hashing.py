import hashlib
import hmac
import secrets

from passlib.context import CryptContext

from app.config import settings

# ── Password hashing (bcrypt) ────────────────────────────────
_pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(plain: str) -> str:
    return _pwd_ctx.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    return _pwd_ctx.verify(plain, hashed)


# ── OTP generation ───────────────────────────────────────────
def generate_otp() -> str:
    """Return a cryptographically random 6-digit string."""
    return str(secrets.randbelow(1_000_000)).zfill(6)


# ── OTP hashing (HMAC-SHA256) ────────────────────────────────
def hash_otp(otp: str) -> str:
    return hmac.new(
        settings.otp_hmac_secret.encode(),
        otp.encode(),
        hashlib.sha256,
    ).hexdigest()


def verify_otp_hash(otp: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_otp(otp), stored_hash)


# ── Opaque token hashing (SHA-256) ───────────────────────────
def generate_opaque_token() -> str:
    """Return a URL-safe 64-byte random token."""
    return secrets.token_urlsafe(64)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
