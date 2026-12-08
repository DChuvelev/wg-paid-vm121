"""Private Admin user workspace. Read projections only; never issue credentials or reconcile payments."""
from datetime import datetime
from itertools import groupby
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth_v2 import (
    AdminUserSummary, AdminRuntimeConnectionsResponse, _admin_user_summary,
    _admin_registration_ranked_subquery, _require_admin, admin_runtime_connections, utcnow, _account_surface,
)
from app.api.admin_billing import (
    AccountDetailResponse, BillingPaymentRow, _headers, account_detail, _payment_query, _payment_row,
)
from app.config import settings
from app.db.session import get_db
from app.models import (
    AccessGrant, AuditEvent, BillingAccount, BillingOffer, BillingPayment,
    BulkInviteCampaign, ConnectionSlot, Invite, Plan, User,
)
from app.services.commercial_view import PersonalMailEvidence, user_mail_evidence
from app.services.referral_analytics import first_full_payment

router = APIRouter(prefix='/v2/admin', tags=['admin-user-workspace'], dependencies=[Depends(_require_admin)])
Origin = Literal['user', 'campaign']


class CohortResponse(BaseModel):
    as_of_utc: datetime
    origin: Origin
    source_id: UUID
    registered: int
    retained_configuration_evidence: int
    observed_connection: int
    no_connection_evidence: int
    active_now: int | None
    active_now_unknown: int
    first_full_paid: int
    first_full_payment_unknown: int
    commercial_accounts: int
    runtime_generated_at: datetime | None
    runtime_received_at: datetime | None
    runtime_stale: bool


class ActorEvent(BaseModel):
    occurred_at: datetime
    event_type: str
    actor_kind: str
    object_type: str | None


class UserWorkspace(BaseModel):
    as_of_utc: datetime
    user: AdminUserSummary
    account_surface: Literal["pilot", "commercial", "review"] | None
    retired_configuration_ids: list[UUID]
    runtime: AdminRuntimeConnectionsResponse
    billing: AccountDetailResponse | None
    payments: list[BillingPaymentRow]
    payments_truncated: bool
    payments_offset: int
    personal_mail: list[PersonalMailEvidence]
    personal_mail_truncated: bool
    mail_offset: int
    actor_events: list[ActorEvent]
    actor_events_truncated: bool
    events_offset: int
    direct_invitation_cohort: CohortResponse


def _fresh(runtime, now):
    # Receipt alone cannot make an old sample current.
    return (not runtime.stale and runtime.generated_at is not None
            and runtime.received_at is not None
            and runtime.generated_at.utcoffset() is not None and runtime.received_at.utcoffset() is not None
            and -30 <= (now - runtime.generated_at).total_seconds() <= max(1, int(settings.runtime_snapshot_stale_seconds))
            and -30 <= (now - runtime.received_at).total_seconds() <= max(1, int(settings.runtime_snapshot_stale_seconds)))


def _cohort_ids(origin: Origin, source_id: UUID):
    ranked = _admin_registration_ranked_subquery()
    stmt = (select(User.id).join(ranked, ranked.c.user_id == User.id)
            .join(Invite, Invite.id == ranked.c.invite_id)
            .where(ranked.c.registration_rank == 1))
    if origin == 'campaign':
        return stmt.where(Invite.bulk_campaign_id == source_id)
    return stmt.where(Invite.bulk_campaign_id.is_(None), Invite.created_by_kind == 'user',
                      Invite.created_by_user_id == source_id)


def _activity_counts(ids, runtime, now):
    observed, present, active = set(), set(), set()
    for row in runtime.rows:
        uid = row.user_id
        if uid not in ids:
            continue
        present.add(uid)
        if (row.active_now or row.last_active_at is not None or row.last_handshake_at is not None
                or row.rx_bytes > 0 or row.tx_bytes > 0):
            observed.add(uid)
        if row.active_now:
            active.add(uid)
    fresh = _fresh(runtime, now)
    return dict(observed_connection=len(observed), no_connection_evidence=len(ids-observed),
                active_now=len(active) if fresh else None,
                active_now_unknown=len(ids-present) if fresh else len(ids), runtime_stale=not fresh)


def _cohort(db, *, origin, source_id, runtime, now):
    ids_query = _cohort_ids(origin, source_id)
    ids = set(db.scalars(ids_query))
    configured = set(db.scalars(select(ConnectionSlot.user_id).where(
        ConnectionSlot.user_id.in_(ids_query)).distinct()))
    # Same ordinary-commercial scope and frozen first-full classifier as referral analytics.
    accounts_query = select(BillingAccount.id).join(BillingOffer, BillingOffer.id == BillingAccount.offer_id).where(
        BillingAccount.user_id.in_(ids_query), BillingOffer.code == 'commercial-rub-v1',
        BillingAccount.billing_mode == 'manual',
        ~select(AccessGrant.id).join(Plan, Plan.id == AccessGrant.plan_id).where(
            AccessGrant.user_id == BillingAccount.user_id, Plan.code == 'yookassa-review').exists())
    accounts = set(db.scalars(accounts_query))
    rows = db.execute(select(BillingPayment, BillingOffer)
        .join(BillingAccount, BillingAccount.id == BillingPayment.billing_account_id)
        .join(BillingOffer, BillingOffer.id == BillingAccount.offer_id)
        .where(BillingPayment.billing_account_id.in_(accounts_query), BillingPayment.status == 'succeeded',
               (BillingPayment.succeeded_at <= now) | BillingPayment.succeeded_at.is_(None))
        .order_by(BillingPayment.billing_account_id, BillingPayment.succeeded_at.asc().nulls_first(), BillingPayment.id)
        .execution_options(yield_per=250))
    paid = unknown = 0
    for _, group in groupby(rows, key=lambda row: row[0].billing_account_id):
        captured, ambiguous = first_full_payment(group)
        paid += int(captured is not None and not ambiguous)
        unknown += int(ambiguous)
    return CohortResponse(as_of_utc=now, origin=origin, source_id=source_id, registered=len(ids),
        retained_configuration_evidence=len(configured), first_full_paid=paid, first_full_payment_unknown=unknown,
        commercial_accounts=len(accounts), runtime_generated_at=runtime.generated_at, runtime_received_at=runtime.received_at,
        **_activity_counts(ids, runtime, now))


@router.get('/invitation-cohort', response_model=CohortResponse)
def invitation_cohort(origin: Origin, source_id: UUID, response: Response, db: Session = Depends(get_db)):
    _headers(response)
    if db.get(User if origin == 'user' else BulkInviteCampaign, source_id) is None:
        raise HTTPException(status_code=404, detail='invitation_source_not_found')
    runtime = admin_runtime_connections(db=db)
    return _cohort(db, origin=origin, source_id=source_id, runtime=runtime, now=utcnow())


@router.get('/users/{user_id}', response_model=UserWorkspace)
def user_workspace(user_id: UUID, response: Response, limit: int = Query(50, ge=1, le=100),
                   payments_offset: int = Query(0, ge=0), mail_offset: int = Query(0, ge=0),
                   events_offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    _headers(response)
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail='user_not_found')
    runtime = admin_runtime_connections(db=db)
    now = utcnow()
    account = db.scalar(select(BillingAccount).where(BillingAccount.user_id == user_id))
    billing = account_detail(account.id, response, limit=limit, db=db) if account is not None else None
    grants = list(db.scalars(select(AccessGrant).where(AccessGrant.user_id == user_id)))
    try:
        surface = _account_surface(db, user=user, grants=grants)
    except HTTPException as exc:
        if exc.status_code != 409:
            raise
        surface = None
    payments = db.execute(_payment_query('all').where(BillingAccount.user_id == user_id)
        .order_by(BillingPayment.created_at.desc(), BillingPayment.id.desc()).offset(payments_offset).limit(limit+1)).all() if account is not None else []
    mail, mail_truncated = user_mail_evidence(db, user_id=user_id, account=account, limit=limit, offset=mail_offset)
    events = db.execute(select(AuditEvent.occurred_at, AuditEvent.event_type, AuditEvent.actor_kind, AuditEvent.object_type)
        .where(AuditEvent.actor_user_id == user_id).order_by(AuditEvent.occurred_at.desc(), AuditEvent.id.desc())
        .offset(events_offset).limit(limit+1)).all()
    retired = list(db.scalars(select(ConnectionSlot.id).where(ConnectionSlot.user_id == user_id,
        ConnectionSlot.disabled_at.is_not(None)).order_by(ConnectionSlot.created_at, ConnectionSlot.id)))
    cohort = _cohort(db, origin='user', source_id=user_id, runtime=runtime, now=now)
    runtime = runtime.model_copy(update={'rows': [r for r in runtime.rows if r.user_id == user_id],
                                         'stale': not _fresh(runtime, now)})
    summary = _admin_user_summary(db, user=user, include_disabled=True)
    # Do not expose a cross-owner variant in a historically inconsistent slot.
    owned_profile_ids = {p.id for p in summary.profiles}
    for config in summary.configurations:
        config.variants = [v for v in config.variants if v.profile_id in owned_profile_ids]
    return UserWorkspace(as_of_utc=now, user=summary, account_surface=surface,
        retired_configuration_ids=retired, runtime=runtime, billing=billing,
        payments=[BillingPaymentRow(**_payment_row(row)) for row in payments[:limit]], payments_truncated=len(payments)>limit, payments_offset=payments_offset,
        personal_mail=mail, personal_mail_truncated=mail_truncated, mail_offset=mail_offset,
        actor_events=[ActorEvent(occurred_at=a, event_type=t, actor_kind=k, object_type=o) for a,t,k,o in events[:limit]],
        actor_events_truncated=len(events)>limit, events_offset=events_offset, direct_invitation_cohort=cohort)
