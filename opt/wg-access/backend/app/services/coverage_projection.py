"""L4B1 candidate: read-only Commercial coverage projection.

Caller of enqueue/claim must hold the existing Commercial lifecycle guard
before reading account/user/ledger. This module does not acquire locks,
mutate entitlement, issue tokens, contact provider or send mail.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AccessGrant, BillingAccount, BillingOffer, BillingPayment, ReferralMonthConsumption
from app.services.billing import add_calendar_month, _referral_payment_shape
from app.services.referral_ledger import ReferralLedgerConflict, available_grants, utc_point

Source = Literal['paid', 'earned', 'trial']


@dataclass(frozen=True)
class CoverageProjection:
    paid_through: datetime | None
    service_through: datetime | None
    current_period_source: Source | None
    available_months: int
    next_payment_due_at: datetime | None
    settlement_blocked: bool
    state: str


def project_boundaries(*, now: datetime, status: str, quantity_start: datetime,
                       quantity_end: datetime, mirror_end: datetime,
                       source: Source | None, paid_through: datetime | None,
                       paid_successor: bool, available_months: int,
                       cancel_at_period_end: bool, settlement_blocked: bool,
                       evidence_valid: bool = True) -> CoverageProjection:
    """Pure kernel; evidence_valid and source are established by DB adapter.

    Paid successor precedes banked months. Project, never consume. If the
    current boundary needs reconciliation, do not issue payment advice.
    """
    now, start, end, mirror = map(utc_point, (now, quantity_start, quantity_end, mirror_end))
    if paid_through is not None:
        paid_through = utc_point(paid_through)
    if type(available_months) is not int or available_months < 0:
        raise ValueError('invalid available-month count')
    def result(state, *, service=None, period_source=None, due=None):
        return CoverageProjection(paid_through, service, period_source,
                                  available_months, due, settlement_blocked, state)
    if status not in {'trial', 'active_paid'}:
        return result('inactive')
    if (not evidence_valid or end <= start or mirror != (add_calendar_month(end) if paid_successor else end)
            or source not in {'trial', 'paid', 'earned'} or (status == 'trial' and (source != 'trial' or paid_successor))
            or (status == 'active_paid' and source == 'trial' and not paid_successor)
            or ((source == 'paid' or paid_successor) and (paid_through is None or paid_through != mirror))):
        return result('review_required')
    if not start <= now < end:
        return result('transition_pending')
    if settlement_blocked:
        return result('settlement_blocked', service=mirror, period_source=source)
    if cancel_at_period_end:
        return result('cancel_at_period_end', service=mirror, period_source=source)
    if source == 'trial' and not paid_successor:
        return result('trial', service=mirror, period_source=source)
    through = mirror
    try:
        for _ in range(available_months):
            through = add_calendar_month(through)
    except (ValueError, OverflowError):
        return result('review_required')
    return result('covered', service=through, period_source=source, due=through)


def coverage_projection(db: Session, *, account: BillingAccount, now: datetime) -> CoverageProjection:
    """Derive current period provenance from the L3 payment/consumption facts.

    A missing or ambiguous active-period proof fails closed. Historical full
    payment shape uses the same accepted classifier as L3; unknown history
    is not silently treated as cash. Use the existing ledger anti-join.
    """
    point = utc_point(now)
    offer = db.get(BillingOffer, account.offer_id, populate_existing=True)
    grant = db.get(AccessGrant, account.access_grant_id, populate_existing=True)
    payments = list(db.scalars(select(BillingPayment).where(
        BillingPayment.billing_account_id == account.id).execution_options(populate_existing=True)))
    credits = list(db.scalars(available_grants(db, account_id=account.id, at=point)
                              .execution_options(populate_existing=True)))
    consumptions = list(db.scalars(select(ReferralMonthConsumption).where(
        ReferralMonthConsumption.billing_account_id == account.id).execution_options(populate_existing=True)))
    blocked = any(p.status in {'created', 'pending'} for p in payments)
    start, end, mirror = map(utc_point, (account.quantity_period_start, account.quantity_period_end, account.current_period_end))
    succeeded = [p for p in payments if p.status == 'succeeded']
    full = [p for p in succeeded if offer is not None and p.succeeded_at is not None
            and p.succeeded_at <= point and _referral_payment_shape(p, offer) == 'full']
    paid_through = max((utc_point(p.target_period_end) for p in full), default=None)
    # Do not advertise a known older cash boundary as the latest if a newer
    # full-month candidate cannot be classified from retained frozen data.
    if any(p.kind in {'initial', 'manual_renewal', 'auto_renewal'} and p not in full
           and (p.target_period_end is None or paid_through is None or p.target_period_end > paid_through)
           for p in succeeded):
        paid_through = None
    def exact_full(a, b):
        return any(p.target_period_start == a and p.target_period_end == b for p in full)
    overlapping = [p for p in succeeded if p.target_period_start is not None and p.target_period_end is not None
                   and p.target_period_start < end and p.target_period_end > start]
    earned = [c for c in consumptions if c.period_start < end and c.period_end > start]
    exact_earned = (len(earned) == 1 and earned[0].period_start == start and earned[0].period_end == end
                    and earned[0].consumed_at <= point)
    # Trial-tail can be active_paid once the next month has been purchased.
    trial_origin = bool(grant and grant.source_type == 'commercial_trial'
                        and grant.valid_from == start and account.created_at == start)
    source: Source | None = None
    if exact_full(start, end) and not earned:
        source = 'paid'
    elif exact_earned and not overlapping:
        source = 'earned'
    elif trial_origin and not overlapping and not earned:
        source = 'trial'
    pending = (account.pending_slot_quantity, account.pending_period_start, account.pending_period_end)
    has_pending = all(v is not None for v in pending)
    pending_shape = (all(v is None for v in pending) or
                     (has_pending and pending[1] == end and pending[2] == mirror
                      and exact_full(end, mirror)
                      and not any(c.period_start < mirror and c.period_end > end for c in consumptions)))
    evidence = bool(offer and offer.active and offer.code == 'commercial-rub-v1'
                    and grant and grant.status == 'active' and grant.user_id == account.user_id
                    and grant.plan_id == offer.plan_id and grant.valid_until == mirror
                    and grant.valid_from <= start and account.billing_mode == 'manual'
                    and pending_shape and (paid_through is None or paid_through <= mirror)
                    and all(c.inviter_user_id == account.user_id for c in credits))
    return project_boundaries(now=point, status=account.status, quantity_start=start, quantity_end=end,
        mirror_end=mirror, source=source, paid_through=paid_through, paid_successor=has_pending,
        available_months=len(credits), cancel_at_period_end=account.cancel_at_period_end,
        settlement_blocked=blocked, evidence_valid=evidence)


def renewal_due(projection: CoverageProjection, *, now: datetime) -> bool:
    point = utc_point(now)
    due = projection.next_payment_due_at
    return bool(projection.state == 'covered' and projection.current_period_source in {'paid', 'earned'}
                and due is not None and point < due <= point + timedelta(days=3))


def renewal_dedupe_key(account_id, boundary: datetime) -> str:
    return f'renewal:{account_id}:{utc_point(boundary).isoformat()}'


def legacy_renewal_boundary(marker: str, account_id) -> datetime | None:
    """NEXT2 object_id is <account UUID>:<ISO timestamp>; never match by date alone."""
    prefix = f'{account_id}:'
    if not isinstance(marker, str) or not marker.startswith(prefix):
        return None
    try:
        return utc_point(datetime.fromisoformat(marker[len(prefix):].replace('Z', '+00:00')))
    except (ValueError, TypeError, OverflowError, ReferralLedgerConflict):
        return None
