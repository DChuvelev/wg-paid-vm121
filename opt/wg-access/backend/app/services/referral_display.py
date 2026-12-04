"""Owner-approved referral display name; no email fallback or new persisted data."""
from unicodedata import category

from app.models import User


def referral_display_name(value: str | None) -> str | None:
    if not value:
        return None
    # User-supplied text, never an HTML fragment or a header. Collapse line breaks
    # and remove formatting/control characters so a name cannot spoof mail layout.
    cleaned = "".join(" " if ch.isspace() else "" if category(ch).startswith("C") else ch for ch in value)
    return " ".join(cleaned.split())[:160] or None


def invitee_name(db, user_id):
    user = db.get(User, user_id, populate_existing=True)
    if user is None or user.deletion_requested_at is not None:
        return None
    return referral_display_name(user.display_name)
