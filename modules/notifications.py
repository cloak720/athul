"""Outgoing email (password reset links) over SMTP."""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

from config import get_settings

logger = logging.getLogger(__name__)


class EmailDeliveryError(Exception):
    pass


def smtp_configured() -> bool:
    return get_settings().smtp.is_configured()


def send_email(recipient: str, subject: str, body_text: str) -> None:
    smtp = get_settings().smtp
    if not smtp.is_configured():
        raise EmailDeliveryError("SMTP is not configured.")

    message = EmailMessage()
    message["From"] = smtp.sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body_text)

    context = ssl.create_default_context()
    try:
        if smtp.use_ssl:
            server = smtplib.SMTP_SSL(smtp.host, smtp.port, context=context, timeout=15)
        else:
            server = smtplib.SMTP(smtp.host, smtp.port, timeout=15)
        with server:
            if not smtp.use_ssl and smtp.use_tls:
                server.starttls(context=context)
            if smtp.username:
                server.login(smtp.username, smtp.password)
            server.send_message(message)
    except (smtplib.SMTPException, OSError) as exc:
        logger.error("Email delivery to %s failed: %s", recipient, exc)
        raise EmailDeliveryError("The email could not be sent. Check the SMTP settings.") from exc


def send_password_reset_email(recipient: str, full_name: str, reset_link: str, minutes: int) -> None:
    body = (
        f"Hello {full_name},\n\n"
        "A password reset was requested for your SENTINEL account.\n\n"
        f"Open this link within {minutes} minutes to choose a new password:\n"
        f"{reset_link}\n\n"
        "The link can be used only once. If you did not request a reset, ignore this "
        "email; your current password stays unchanged.\n\n"
        "SENTINEL - Authentication Monitoring & Intrusion Detection\n"
    )
    send_email(recipient, "SENTINEL password reset", body)
