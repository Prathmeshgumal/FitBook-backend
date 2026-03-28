import aiosmtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from app.config import settings


async def _send(to: str, subject: str, html: str) -> None:
    msg = MIMEMultipart("alternative")
    msg["From"] = settings.smtp_from_email
    msg["To"] = to
    msg["Subject"] = subject
    msg.attach(MIMEText(html, "html"))

    await aiosmtplib.send(
        msg,
        hostname=settings.smtp_host,
        port=settings.smtp_port,
        username=settings.smtp_username,
        password=settings.smtp_password,
        start_tls=True,
    )


async def send_onboarder_otp_email(otp: str, requester_email: str) -> None:
    await _send(
        to=settings.onboarder_email,
        subject="FitBook — New Signup Request",
        html=f"""
        <p>A new user is trying to sign up on FitBook.</p>
        <p><strong>Requester email:</strong> {requester_email}</p>
        <p>Share this one-time code with them if you approve their onboarding:</p>
        <h2 style="letter-spacing:8px;">{otp}</h2>
        <p>This code expires in {settings.otp_expire_minutes} minutes.</p>
        """,
    )


async def send_email_verification_otp(email: str, otp: str) -> None:
    await _send(
        to=email,
        subject="FitBook — Verify your email",
        html=f"""
        <p>Welcome to FitBook! Use the code below to verify your email address:</p>
        <h2 style="letter-spacing:8px;">{otp}</h2>
        <p>This code expires in {settings.otp_expire_minutes} minutes.</p>
        """,
    )


async def send_login_otp(email: str, otp: str) -> None:
    await _send(
        to=email,
        subject="FitBook — Your login code",
        html=f"""
        <p>Your FitBook login verification code is:</p>
        <h2 style="letter-spacing:8px;">{otp}</h2>
        <p>This code expires in {settings.otp_expire_minutes} minutes.</p>
        <p>If you did not request this, ignore this email.</p>
        """,
    )


async def send_forgot_password_otp(email: str, otp: str) -> None:
    await _send(
        to=email,
        subject="FitBook — Password reset code",
        html=f"""
        <p>Use the code below to reset your FitBook password:</p>
        <h2 style="letter-spacing:8px;">{otp}</h2>
        <p>This code expires in {settings.otp_expire_minutes} minutes.</p>
        <p>If you did not request this, ignore this email.</p>
        """,
    )
