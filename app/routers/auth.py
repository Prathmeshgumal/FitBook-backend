from fastapi import APIRouter, Depends, HTTPException, status

from app.database import get_pool
from app.dependencies import get_current_user
from app.models.schemas import (
    ForgotPasswordRequest,
    LoginRequest,
    LogoutRequest,
    MessageResponse,
    RefreshTokenRequest,
    RequestOnboarderOTPRequest,
    ResetPasswordRequest,
    ResetTokenResponse,
    SignupRequest,
    TokenResponse,
    VerifyEmailOTPRequest,
    VerifyForgotPasswordOTPRequest,
)
from app.services import auth_service, otp_service
from app.services.email_service import (
    send_email_verification_otp,
    send_forgot_password_otp,
    send_login_otp,
    send_onboarder_otp_email,
)

router = APIRouter(prefix="/auth", tags=["Auth"])


# ── Onboarder OTP ─────────────────────────────────────────────
@router.post(
    "/signup/request-onboarder-otp",
    response_model=MessageResponse,
    summary="Request an Onboarder OTP (sent to admin email)",
)
async def request_onboarder_otp(body: RequestOnboarderOTPRequest):
    pool = get_pool()
    otp = await otp_service.create_otp(pool, body.email, "onboarder")
    await send_onboarder_otp_email(otp, requester_email=str(body.email))
    return {"message": "Onboarder OTP sent to admin. Ask your onboarder for the code."}


# ── Signup ────────────────────────────────────────────────────
@router.post(
    "/signup/register",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
async def register(body: SignupRequest):
    pool = get_pool()

    # 1. Validate Onboarder OTP
    await otp_service.verify_otp(pool, str(body.email), body.onboarder_otp, "onboarder")

    # 2. Create user (unverified)
    await auth_service.create_user(
        pool,
        full_name=body.full_name,
        email=str(body.email),
        phone=body.phone,
        password=body.password,
    )

    # 3. Send email verification OTP
    otp = await otp_service.create_otp(pool, str(body.email), "email_verification")
    await send_email_verification_otp(str(body.email), otp)

    return {"message": "Account created. Check your email for the verification code."}


@router.post(
    "/signup/verify-email",
    response_model=TokenResponse,
    summary="Verify email OTP and activate account",
)
async def verify_signup_email(body: VerifyEmailOTPRequest):
    pool = get_pool()
    await otp_service.verify_otp(pool, str(body.email), body.otp, "email_verification")
    await auth_service.mark_email_verified(pool, str(body.email))

    user = await auth_service.get_user_by_email(pool, str(body.email))
    access, refresh = await auth_service.issue_token_pair(pool, str(user["id"]))
    return {"access_token": access, "refresh_token": refresh}


# ── Login ─────────────────────────────────────────────────────
@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Login — validate credentials and return tokens",
)
async def login(body: LoginRequest):
    pool = get_pool()
    user = await auth_service.authenticate_user(pool, str(body.email), body.password)
    access, refresh = await auth_service.issue_token_pair(pool, str(user["id"]))
    return {"access_token": access, "refresh_token": refresh}


# ── Token management ──────────────────────────────────────────
@router.post(
    "/token/refresh",
    response_model=TokenResponse,
    summary="Rotate refresh token and get a new access token",
)
async def refresh(body: RefreshTokenRequest):
    pool = get_pool()
    access, new_refresh = await auth_service.refresh_token_pair(pool, body.refresh_token)
    return {"access_token": access, "refresh_token": new_refresh}


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Revoke refresh token (authenticated)",
    dependencies=[Depends(get_current_user)],
)
async def logout(body: LogoutRequest):
    pool = get_pool()
    await auth_service.revoke_refresh_token(pool, body.refresh_token)
    return {"message": "Logged out successfully"}


# ── Forgot password ───────────────────────────────────────────
@router.post(
    "/forgot-password/request",
    response_model=MessageResponse,
    summary="Send a forgot-password OTP to the user's email",
)
async def forgot_password_request(body: ForgotPasswordRequest):
    pool = get_pool()
    # Always return 200 to avoid email enumeration
    user = await auth_service.get_user_by_email(pool, str(body.email))
    if user:
        otp = await otp_service.create_otp(pool, str(body.email), "forgot_password")
        await send_forgot_password_otp(str(body.email), otp)
    return {"message": "If that email is registered, a reset code has been sent."}


@router.post(
    "/forgot-password/verify-otp",
    response_model=ResetTokenResponse,
    summary="Verify forgot-password OTP and receive a reset token",
)
async def forgot_password_verify_otp(body: VerifyForgotPasswordOTPRequest):
    pool = get_pool()
    await otp_service.verify_otp(pool, str(body.email), body.otp, "forgot_password")
    reset_token = await auth_service.issue_password_reset_token(pool, str(body.email))
    return {"reset_token": reset_token}


@router.post(
    "/forgot-password/reset",
    response_model=MessageResponse,
    summary="Reset password using the reset token",
)
async def forgot_password_reset(body: ResetPasswordRequest):
    pool = get_pool()
    await auth_service.reset_password(pool, body.reset_token, body.new_password)
    return {"message": "Password reset successfully. Please sign in."}
