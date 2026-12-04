"""Shared personal mail transport adapter; no scheduler or DB mutation.

Only call from the accepted outbox dispatcher after a durable claim and policy
checks. The later dispatcher must serialize with B7. No implicit delivery.
"""
from __future__ import annotations

from email.message import EmailMessage
from datetime import timezone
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


def deliver_personal_claim(claim: PilotClaim) -> None:
    """Deliver one already-claimed personal message using the existing TLS sender.

    Return only on transport acceptance. All failures after invocation are
    conservatively handled as uncertain by the outbox worker; never retry here.
    """
    try:
        _host, _port, _security, _username, from_email, from_name, _timeout = (
            mail_delivery._delivery_settings()
        )
        recipient = normalize_email(claim.recipient)
        subject, body = personal_message(claim, personal_magic_url(claim.token))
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


def deliver_pilot_claim(claim: PilotClaim) -> None:
    """Existing scoped Pilot canary cannot dispatch a commercial message."""
    if claim.kind != 'pilot_monthly':
        raise mail_delivery.MailDeliveryError('not a Pilot claim')
    deliver_personal_claim(claim)


def _dates(point):
    if point is None or point.tzinfo is None or point.utcoffset() is None:
        raise ValueError('missing coverage boundary')
    d = point.astimezone(timezone.utc)
    return (f'{d.day} {mail_delivery._RU_MONTHS[d.month]} {d.year} г. (UTC)',
            f'{mail_delivery._EN_MONTHS[d.month]} {d.day}, {d.year} (UTC)')


def personal_message(claim: PilotClaim, url: str) -> tuple[str, str]:
    if claim.kind == 'pilot_monthly':
        return pilot_message(url)
    p = claim.projection
    if p is None:
        raise ValueError('missing projection')
    if claim.kind == 'referral_reward':
        subject = 'Secret Studio — поздравляем с бонусным месяцем! / Congratulations on your bonus month!'
        name = claim.invitee_display_name
        who_ru = f'Приглашённый вами пользователь «{name}»' if name else 'Приглашённый вами пользователь'
        who_en = f'The user you invited, “{name}”,' if name else 'The user you invited'
        ru = (f'{who_ru} оплатил свой первый месяц подписки. Поздравляем! '
              'В благодарность за вашу рекомендацию мы дарим вам дополнительный месяц доступа к Secret Studio.\n\n')
        en = (f'{who_en} has paid for their first month. Congratulations! '
              'As a thank-you for your recommendation, you have earned an extra month of access to Secret Studio.\n\n')
        if p.state == 'covered':
            r, e = _dates(p.service_through)
            ru += f'Гарантированный доступ с учётом бонусов — до {r}.\n'
            en += f'Guaranteed access including bonus months — through {e}.\n'
            if p.paid_through is not None:
                r, e = _dates(p.paid_through)
                ru += f'Оплачено деньгами до {r}.\n'
                en += f'Paid in money through {e}.\n'
        elif p.state == 'inactive':
            ru += f'Накоплено бонусных месяцев: {p.available_months}.\nДля возобновления доступа необходимо оплатить один месяц. После него будут автоматически использованы накопленные бонусные месяцы.\n'
            en += f'Saved bonus months: {p.available_months}.\nTo restore access, pay for one month. Your saved bonus months will then be used automatically.\n'
        else:
            raise ValueError('unresolved reward coverage')
        ru += '\nСпасибо, что рекомендуете нас друзьям!\n'
        en += '\nThank you for recommending us to your friends!\n'
    elif claim.kind == 'renewal' and p.state == 'covered':
        subject = 'Secret Studio — напоминание о продлении / Renewal reminder'
        r,e = _dates(p.next_payment_due_at)
        ru = f'Гарантированный период вашего доступа к Secret Studio заканчивается {r}.\nДля продления доступа перейдите в личный кабинет. Если вы уже продлили доступ, дополнительных действий не требуется.\n'
        en = f'Your guaranteed access to Secret Studio ends on {e}.\nTo renew, open your account. If you have already renewed, no further action is required.\n'
        if claim.referral_allowed:
            ru += '\nВы также можете приглашать друзей через личный кабинет. Бонус начисляется после их первого успешного полного месячного платежа. Само приглашение не продлевает доступ.\n'
            en += '\nYou can also invite friends from your account. A bonus is earned after their first successful full monthly payment. An invitation alone does not extend access.\n'
    else:
        raise ValueError('invalid personal message kind or coverage')
    return subject, ('Здравствуйте!\n\n' + ru + '\n' + url +
        '\n\nСсылка действует 7 дней и предназначена только для вас. Если срок истёк, войдите в кабинет обычным способом.\n\n'
        '----------------------------------------\n\nHello!\n\n' + en + '\n' + url +
        '\n\nThis link is valid for 7 days and is for you only. If it expires, sign in as usual.\n')
