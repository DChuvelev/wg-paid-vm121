"""Dormant personal mail transport adapter; no CLI, scheduler or DB mutation.

Only call from the accepted outbox dispatcher after a durable claim and policy
checks. The later dispatcher must serialize with B7. No implicit delivery.
"""
from __future__ import annotations

from email.message import EmailMessage
import re
from urllib.parse import quote

from app.services import mail_delivery
from app.services.domain_v2 import normalize_email
from app.services.personal_mail_worker import PilotClaim, pilot_message

PERSONAL_MAGIC_URL = "https://access.secret-studio.ru/auth/magic#personal="


def personal_magic_url(token: str) -> str:
    # auth_v2.secret_token uses token_urlsafe(32), currently 43 characters.
    if not isinstance(token, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None:
        raise mail_delivery.MailDeliveryError("personal magic token is invalid")
    return PERSONAL_MAGIC_URL + quote(token, safe="")


def pilot_transport_ready() -> bool:
    """Local configuration check only; no SMTP connection or secret output."""
    try:
        status = mail_delivery.smtp_delivery_status()
        return status["active"] is True and status["configured"] is True
    except Exception:
        return False


def deliver_pilot_claim(claim: PilotClaim) -> None:
    """Deliver one already-claimed Pilot message using the existing TLS sender.

    Return only on transport acceptance. All failures after invocation are
    conservatively handled as uncertain by the outbox worker; never retry here.
    """
    try:
        _host, _port, _security, _username, from_email, from_name, _timeout = (
            mail_delivery._delivery_settings()
        )
        recipient = normalize_email(claim.recipient)
        subject, body = pilot_message(personal_magic_url(claim.token))
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = f"{from_name} <{from_email}>"
        msg["To"] = recipient
        msg["Reply-To"] = mail_delivery.SUPPORT_EMAIL
        msg.set_content(body)
        mail_delivery._send_message(msg)
    except Exception:
        # Do not expose recipient, token, body or upstream exception payload.
        raise mail_delivery.MailDeliveryError("personal mail transport failed") from None
