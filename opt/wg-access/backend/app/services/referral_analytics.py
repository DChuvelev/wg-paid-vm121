"""Private Admin read-only referral analytics; no causal claims or cash changes."""
from datetime import datetime, timedelta, timezone
from typing import Literal
from itertools import groupby
from pydantic import BaseModel
from sqlalchemy import select, func
from app.models import (BillingAccount, BillingOffer, BillingPayment, ReferralProgram,
    ReferralAttribution, ReferralMonthGrant, ReferralMonthConsumption, AccessGrant, Plan)
from app.services.billing import _referral_payment_shape


class FirstPaymentWeek(BaseModel):
    start_utc: datetime
    end_utc: datetime
    phase: Literal["before", "after", "mixed"]
    complete: bool
    first_full_paid_accounts: int


class ReferralAnalytics(BaseModel):
    activated_at: datetime | None
    awards_enabled: bool
    registered: int
    qualified_first_payments: int
    earned_months: int
    consumed_months: int
    available_months: int
    qualified_conversion: float | None
    first_payment_weeks: list[FirstPaymentWeek]
    unclassified_payment_accounts: int


def first_full_payment(rows):
    """Rows ordered by capture instant; ambiguous earlier/same-time evidence fails closed."""
    for captured, group in groupby(rows, key=lambda row: row[0].succeeded_at):
        if captured is None:
            return None, True
        shapes = {_referral_payment_shape(payment, offer) for payment, offer in group}
        if "unknown" in shapes:
            return None, True
        if "full" in shapes:
            return captured, False
    return None, False


def referral_analytics(db, *, now):
    point = now.astimezone(timezone.utc)
    program = db.get(ReferralProgram, 1)
    cutoff = program.activated_at if program else None
    registered = earned = consumed = 0
    if cutoff is not None:
        cohort = select(ReferralAttribution.invite_id).where(
            ReferralAttribution.issued_at >= cutoff, ReferralAttribution.registered_at >= cutoff,
            ReferralAttribution.registered_at <= point)
        registered = int(db.scalar(select(func.count()).select_from(cohort.subquery())) or 0)
        grants = select(ReferralMonthGrant.id).where(ReferralMonthGrant.invite_id.in_(cohort),
            ReferralMonthGrant.earned_at >= cutoff, ReferralMonthGrant.earned_at <= point)
        earned = int(db.scalar(select(func.count()).select_from(grants.subquery())) or 0)
        consumed = int(db.scalar(select(func.count()).select_from(ReferralMonthConsumption).where(
            ReferralMonthConsumption.grant_id.in_(grants), ReferralMonthConsumption.consumed_at <= point)) or 0)
    monday = (point - timedelta(days=point.weekday())).replace(hour=0,minute=0,second=0,microsecond=0)
    start = monday - timedelta(weeks=11)
    counts = [0]*12
    # Select accounts with a recorded success in this chart window. For those
    # accounts inspect all earlier retained successes to establish a true first full payment.
    # Unknown earlier/same-time evidence fails closed. Review excluded.
    chart_accounts = select(BillingPayment.billing_account_id).where(
        BillingPayment.status=="succeeded", BillingPayment.succeeded_at>=start,
        BillingPayment.succeeded_at<=point).distinct()
    rows = db.execute(select(BillingPayment, BillingOffer).join(BillingAccount, BillingAccount.id==BillingPayment.billing_account_id)
        .join(BillingOffer, BillingOffer.id==BillingAccount.offer_id)
        .where(BillingOffer.code=="commercial-rub-v1", BillingAccount.billing_mode=="manual",
            BillingPayment.billing_account_id.in_(chart_accounts), BillingPayment.status=="succeeded",
            (BillingPayment.succeeded_at<=point) | BillingPayment.succeeded_at.is_(None),
            ~select(AccessGrant.id).join(Plan, Plan.id==AccessGrant.plan_id).where(
                AccessGrant.user_id==BillingAccount.user_id, Plan.code=="yookassa-review").exists())
        .order_by(BillingPayment.billing_account_id, BillingPayment.succeeded_at.asc().nulls_first(), BillingPayment.id)
        .execution_options(yield_per=250))
    unknown_count = 0
    for _account_id, group in groupby(rows, key=lambda row: row[0].billing_account_id):
        captured, ambiguous = first_full_payment(group)
        if ambiguous:
            unknown_count += 1
        elif captured is not None and captured >= start:
            index = (captured-start).days//7
            if 0 <= index < 12:
                counts[index] += 1
    weeks = []
    for i, count in enumerate(counts):
        a = start + timedelta(weeks=i)
        b = a + timedelta(weeks=1)
        phase = "before" if cutoff is None or cutoff >= b else "after" if cutoff <= a else "mixed"
        weeks.append(FirstPaymentWeek(start_utc=a,end_utc=b,phase=phase,complete=b<=point,first_full_paid_accounts=count))
    return ReferralAnalytics(activated_at=cutoff,awards_enabled=bool(program and program.new_awards_enabled),
        registered=registered,qualified_first_payments=earned,earned_months=earned,consumed_months=consumed,
        available_months=earned-consumed,qualified_conversion=(earned/registered if registered else None),
        first_payment_weeks=weeks,unclassified_payment_accounts=unknown_count)
