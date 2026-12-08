"""Own invitation outcome projection. No writes, no external calls, no recipient identifiers."""
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (AccessGrant, BillingAccount, BillingOffer, BillingPayment, Invite,
                        InviteRedemption, Plan, ReferralAttribution, ReferralMonthGrant, User)
from app.services.referral_analytics import first_full_payment
from app.services.referral_display import referral_display_name


class ReferralInviteOutcome(BaseModel):
    registration: Literal['not_registered', 'registered', 'unknown']
    registered_at: datetime | None = None
    invitee_display_name: str | None = None
    first_full_payment: Literal['not_applicable', 'paid', 'not_observed', 'unknown']
    bonus: Literal['not_applicable', 'earned', 'not_earned', 'unknown']


def own_invite_outcome(db: Session, *, owner_id: UUID, invite: Invite,
                       now: datetime, owner_commercial: bool) -> ReferralInviteOutcome:
    # The route scopes its query too; never project an unrelated row even if a future caller errs.
    if invite.created_by_kind != 'user' or invite.created_by_user_id != owner_id or invite.bulk_campaign_id is not None:
        raise ValueError('not an own user invitation')
    unknown = ReferralInviteOutcome(registration='unknown', first_full_payment='unknown',
                                    bonus='unknown' if owner_commercial else 'not_applicable')
    if invite.max_uses != 1:
        return unknown
    redemptions = db.scalars(select(InviteRedemption).where(InviteRedemption.invite_id == invite.id).limit(2)).all()
    marker = db.get(ReferralAttribution, invite.id)
    grants = db.scalars(select(ReferralMonthGrant).where(ReferralMonthGrant.invite_id == invite.id).limit(2)).all()
    if marker is not None and (marker.inviter_user_id != owner_id or marker.issued_at != invite.created_at):
        return unknown
    if not redemptions and invite.used_count == 0 and not grants and (marker is None or marker.registered_at is None):
        return ReferralInviteOutcome(registration='not_registered', first_full_payment='not_applicable',
                                     bonus='not_earned' if owner_commercial else 'not_applicable')
    if invite.used_count != 1 or len(redemptions) > 1:
        return unknown
    if redemptions:
        redemption = redemptions[0]
        recipient_id, registered_at = redemption.user_id, redemption.redeemed_at
        if recipient_id == owner_id or not invite.created_at <= registered_at <= now:
            return unknown
        # Any earlier or tied alternative redemption makes first-registration identity ambiguous.
        alternative = db.scalar(select(InviteRedemption.id).where(
            InviteRedemption.user_id == recipient_id, InviteRedemption.id != redemption.id,
            InviteRedemption.redeemed_at <= registered_at).limit(1))
        if alternative is not None:
            return unknown
        if marker is not None and (marker.invitee_user_id, marker.redemption_id, marker.registered_at) != (recipient_id, redemption.id, registered_at):
            return unknown
    elif marker is not None and marker.registered_at is not None and marker.invitee_user_id is not None:
        # Durable ledger can outlive deleted operational users/redemptions. No identity disclosure.
        recipient_id, registered_at = marker.invitee_user_id, marker.registered_at
        if recipient_id == owner_id or not invite.created_at <= registered_at <= now:
            return unknown
        if db.get(User, recipient_id) is not None:
            return unknown
    else:
        return unknown
    bonus = 'not_earned' if owner_commercial else 'not_applicable'
    if grants:
        if len(grants) != 1 or marker is None:
            return unknown
        grant = grants[0]
        if (grant.inviter_user_id, grant.inviter_account_id, grant.invitee_user_id, grant.invitee_account_id) != (
                owner_id, marker.inviter_account_id, recipient_id, marker.invitee_account_id):
            return unknown
        if not registered_at <= grant.captured_at <= grant.earned_at <= now:
            return unknown
        bonus = 'earned'
    result = ReferralInviteOutcome(registration='registered', registered_at=registered_at,
                                   first_full_payment='unknown', bonus=bonus)
    recipient = db.get(User, recipient_id)
    if recipient is None or recipient.deletion_requested_at is not None:
        return result
    result.invitee_display_name = referral_display_name(recipient.display_name)
    account = db.scalar(select(BillingAccount).where(BillingAccount.user_id == recipient_id))
    if account is None or account.billing_mode != 'manual':
        return result
    offer = db.get(BillingOffer, account.offer_id)
    grant = db.get(AccessGrant, account.access_grant_id)
    if (offer is None or offer.code != 'commercial-rub-v1' or grant is None or
            grant.user_id != recipient_id or grant.plan_id != offer.plan_id):
        return result
    if marker is not None and marker.invitee_account_id != account.id:
        return result
    review = db.scalar(select(AccessGrant.id).join(Plan, Plan.id == AccessGrant.plan_id).where(
        AccessGrant.user_id == recipient_id, Plan.code == 'yookassa-review').limit(1))
    if review is not None:
        return result
    payments = db.execute(select(BillingPayment, BillingOffer).join(BillingOffer, BillingOffer.id == account.offer_id).where(
        BillingPayment.billing_account_id == account.id, BillingPayment.status == 'succeeded',
        (BillingPayment.succeeded_at <= now) | BillingPayment.succeeded_at.is_(None))
        .order_by(BillingPayment.succeeded_at.asc().nulls_first(), BillingPayment.id))
    captured, ambiguous = first_full_payment(payments)
    if ambiguous or (captured is not None and captured < registered_at) or (captured is None and bonus == 'earned'):
        return result
    result.first_full_payment = 'paid' if captured is not None else 'not_observed'
    return result
