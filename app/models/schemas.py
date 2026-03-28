from pydantic import BaseModel, EmailStr, field_validator
import re


# ── Shared ───────────────────────────────────────────────────
class MessageResponse(BaseModel):
    message: str


# ── Auth — Onboarder OTP ─────────────────────────────────────
class RequestOnboarderOTPRequest(BaseModel):
    email: EmailStr  # requester's email (tracked for audit)


# ── Auth — Signup ────────────────────────────────────────────
class SignupRequest(BaseModel):
    full_name: str
    phone: str
    email: EmailStr
    password: str
    onboarder_otp: str

    @field_validator("phone")
    @classmethod
    def validate_phone(cls, v: str) -> str:
        if not re.fullmatch(r"\d{10,15}", v):
            raise ValueError("Phone must be 10–15 digits")
        return v

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 6:
            raise ValueError("Password must be at least 6 characters")
        return v

    @field_validator("onboarder_otp")
    @classmethod
    def validate_onboarder_otp(cls, v: str) -> str:
        if not re.fullmatch(r"\d{6}", v):
            raise ValueError("Onboarder OTP must be exactly 6 digits")
        return v


# ── Auth — Verify Email OTP ──────────────────────────────────
class VerifyEmailOTPRequest(BaseModel):
    email: EmailStr
    otp: str


# ── Auth — Login ─────────────────────────────────────────────
class LoginRequest(BaseModel):
    email: EmailStr
    password: str


# ── Auth — Token refresh ─────────────────────────────────────
class RefreshTokenRequest(BaseModel):
    refresh_token: str


# ── Auth — Logout ─────────────────────────────────────────────
class LogoutRequest(BaseModel):
    refresh_token: str


# ── Auth — Forgot password ───────────────────────────────────
class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class VerifyForgotPasswordOTPRequest(BaseModel):
    email: EmailStr
    otp: str


class ResetPasswordRequest(BaseModel):
    reset_token: str
    new_password: str

    @field_validator("new_password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 6:
            raise ValueError("Password must be at least 6 characters")
        return v


# ── Responses ────────────────────────────────────────────────
class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class ResetTokenResponse(BaseModel):
    reset_token: str


class UserResponse(BaseModel):
    id: str
    full_name: str
    email: str
    phone: str
    is_email_verified: bool
    is_active: bool
