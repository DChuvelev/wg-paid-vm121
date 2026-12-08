"""L5 read-only views. Coverage arithmetic and payment/retirement authority stay in L3/L4."""
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from app.models import (BillingAccount, BillingOffer, BillingPayment, BillingScheduledRetirement,
    AccessGrant, AccessGrantProtocolLimit, ConnectionSlot, ConnectionProfile,
    ReferralProgram, ReferralAttribution, ReferralMonthGrant, ReferralMonthConsumption,
    PersonalMailOutbox, Invite, InviteRedemption, Plan, User)
from app.services.referral_display import referral_display_name
from app.services.coverage_projection import coverage_projection, CoverageProjection, legacy_renewal_boundary, renewal_dedupe_key


class CommercialView(BaseModel):
    paid_through: datetime | None
    service_through: datetime | None
    next_payment_due_at: datetime | None
    current_period_source: Literal["paid", "earned", "trial"] | None
    coverage_state: str
    available_months: int
    settlement_blocked: bool
    program_active: bool
    direct_registrations: int
    program_registrations: int
    earned_months_total: int
    consumed_months_total: int
    paid_reactivation_required: bool
    can_add_earned_devices_now: bool
    can_edit_earned_retirements: bool
    earned_retirement_configuration_ids: list[UUID]
    earned_retirement_effective_at: datetime | None
    earned_retirement_target_quantity: int | None


class SettlementView(BaseModel):
    boundary_at: datetime
    boundary_age_seconds: int
    severity: Literal["info", "warning", "critical"]
    boundary_due: bool
    unresolved_count: int
    unbound_count: int


class PersonalMailStateCount(BaseModel):
    kind: str
    state: str
    count: int


class PersonalMailEvidence(BaseModel):
    kind: str
    state: str
    attempt_count: int
    created_at: datetime
    claimed_at: datetime | None
    completed_at: datetime | None
    error_code: str | None
    grant_id: UUID | None = None
    boundary_at: datetime | None = None


class BonusHistoryRow(BaseModel):
    invitee_display_name: str | None
    earned_at: datetime
    consumed_at: datetime | None


class ReferralAuditRow(BaseModel):
    invitee_display_name: str | None = None
    invite_id: UUID
    invitee_user_id: UUID | None
    invitee_account_id: UUID | None
    registered_at: datetime | None
    issued_at: datetime
    grant_id: UUID | None
    qualifying_payment_id: UUID | None
    earned_at: datetime | None
    consumed_at: datetime | None
    period_start: datetime | None
    period_end: datetime | None


def ordinary_commercial(db, account, offer, user):
    return bool(offer.code == "commercial-rub-v1" and account.billing_mode == "manual"
                and user is not None and not db.scalar(select(AccessGrant.id).join(Plan, Plan.id == AccessGrant.plan_id)
                    .where(AccessGrant.user_id == user.id, Plan.code == "yookassa-review").limit(1)))


def _count(db, query):
    return int(db.scalar(query) or 0)


def _direct_registrations(db, account):
    # Same original-registration ranking used by Admin. Historical count is not award eligibility.
    ranked = select(InviteRedemption.user_id.label("uid"), InviteRedemption.invite_id.label("iid"),
        func.row_number().over(partition_by=InviteRedemption.user_id,
            order_by=(InviteRedemption.redeemed_at, InviteRedemption.id)).label("rank")).subquery()
    return _count(db, select(func.count()).select_from(ranked).join(Invite, Invite.id == ranked.c.iid)
        .join(BillingAccount, BillingAccount.user_id == ranked.c.uid)
        .join(BillingOffer, BillingOffer.id == BillingAccount.offer_id)
        .where(ranked.c.rank == 1, Invite.created_by_user_id == account.user_id,
            Invite.created_by_kind == "user", Invite.bulk_campaign_id.is_(None),
            ranked.c.uid != account.user_id, BillingOffer.code == "commercial-rub-v1",
            ~select(AccessGrant.id).join(Plan, Plan.id==AccessGrant.plan_id).where(
                AccessGrant.user_id==ranked.c.uid, Plan.code=="yookassa-review").exists()))


def _mirror_valid(db, account, grant):
    q = int(account.slot_quantity)
    slots = list(db.scalars(select(ConnectionSlot).where(
        ConnectionSlot.user_id == account.user_id, ConnectionSlot.access_grant_id == grant.id,
        ConnectionSlot.disabled_at.is_(None))))
    profiles = list(db.scalars(select(ConnectionProfile).where(
        ConnectionProfile.user_id == account.user_id, ConnectionProfile.access_grant_id == grant.id,
        ConnectionProfile.status != "disabled")))
    limits = list(db.scalars(select(AccessGrantProtocolLimit).where(AccessGrantProtocolLimit.access_grant_id == grant.id)))
    if not (1 <= q <= 3 and len(slots) == q and len(profiles) == 2*q
            and all(s.expires_at == grant.valid_until for s in slots)
            and {r.protocol: r.profile_limit for r in limits} == {"wireguard":q,"amneziawg":q}):
        return False, set()
    ids = {s.id for s in slots}
    return (all(p.connection_slot_id in ids and p.status in {"active","provisioning"}
                and p.expires_at == grant.valid_until for p in profiles)
            and all({p.protocol for p in profiles if p.connection_slot_id == sid} == {"wireguard","amneziawg"} for sid in ids)), ids


def commercial_view(db: Session, *, account, offer, user, grant, now,
                    projection: CoverageProjection | None = None) -> CommercialView | None:
    if not ordinary_commercial(db, account, offer, user):
        return None
    p = projection or coverage_projection(db, account=account, now=now)
    program = db.get(ReferralProgram, 1)
    rows = list(db.scalars(select(BillingScheduledRetirement).where(
        BillingScheduledRetirement.billing_account_id == account.id)
        .order_by(BillingScheduledRetirement.connection_slot_id)))
    earned = [r for r in rows if r.period_source == "earned"]
    earned_ids = [r.connection_slot_id for r in earned]
    dates = {r.effective_at for r in earned}
    earned_valid = not earned or (len(earned)==len(rows) and dates=={account.quantity_period_end}
                                 and len(earned)<account.slot_quantity and account.pending_slot_quantity is None)
    active_earned = bool(grant is not None and offer.active and not user.deletion_requested_at
                         and p.state=="covered" and p.current_period_source=="earned"
                         and not p.settlement_blocked and not account.cancel_at_period_end)
    mirror, slot_ids = _mirror_valid(db, account, grant) if active_earned else (False,set())
    active_earned = active_earned and mirror and earned_valid and set(earned_ids)<=slot_ids
    pending = account.pending_slot_quantity
    paid_schedule_ok = (not earned and
        (not rows if pending is None else
         len(rows)==max(0,account.slot_quantity-pending) and all(
             r.period_source=="paid" and r.effective_at==account.pending_period_start and r.connection_slot_id in slot_ids
             for r in rows)))
    return CommercialView(
        paid_through=p.paid_through, service_through=p.service_through, next_payment_due_at=p.next_payment_due_at,
        current_period_source=p.current_period_source, coverage_state=p.state, available_months=p.available_months,
        settlement_blocked=p.settlement_blocked,
        program_active=bool(program and program.new_awards_enabled and program.activated_at is not None),
        direct_registrations=_direct_registrations(db, account),
        program_registrations=_count(db, select(func.count(func.distinct(ReferralAttribution.invitee_user_id))).where(
            ReferralAttribution.inviter_account_id==account.id, ReferralAttribution.registered_at<=now)),
        earned_months_total=_count(db, select(func.count()).select_from(ReferralMonthGrant).where(
            ReferralMonthGrant.inviter_account_id==account.id, ReferralMonthGrant.earned_at<=now)),
        consumed_months_total=_count(db, select(func.count()).select_from(ReferralMonthConsumption).where(
            ReferralMonthConsumption.billing_account_id==account.id, ReferralMonthConsumption.consumed_at<=now)),
        paid_reactivation_required=account.status=="expired" and p.available_months>0,
        can_add_earned_devices_now=bool(active_earned and paid_schedule_ok and account.slot_quantity<offer.max_slot_quantity),
        can_edit_earned_retirements=bool(active_earned and pending is None and (account.slot_quantity>1 or earned)),
        earned_retirement_configuration_ids=earned_ids if earned_valid else [],
        earned_retirement_effective_at=next(iter(dates)) if earned_valid and earned else None,
        earned_retirement_target_quantity=account.slot_quantity-len(earned) if earned_valid and earned else None)


def settlement_severity(seconds: int) -> str:
    return "critical" if seconds>=86400 else "warning" if seconds>=900 else "info"


def settlement_view(db, *, account, now):
    rows = list(db.scalars(select(BillingPayment).where(BillingPayment.billing_account_id==account.id,
        BillingPayment.status.in_(("created","pending")))))
    if not rows:
        return None
    boundary_due = account.status in {"active_paid", "trial"} and now>=account.quantity_period_end
    age = max(0,int((now-account.quantity_period_end).total_seconds())) if boundary_due else 0
    return SettlementView(boundary_at=account.quantity_period_end,boundary_age_seconds=age,
        severity=settlement_severity(age),boundary_due=boundary_due,
        unresolved_count=len(rows),unbound_count=sum(not r.provider_payment_id for r in rows))


def personal_mail_counts(db, *, user_id):
    return [PersonalMailStateCount(kind=k,state=s,count=n) for k,s,n in db.execute(
        select(PersonalMailOutbox.kind,PersonalMailOutbox.state,func.count()).where(
            PersonalMailOutbox.user_id==user_id).group_by(PersonalMailOutbox.kind,PersonalMailOutbox.state)
        .order_by(PersonalMailOutbox.kind,PersonalMailOutbox.state))]


def renewal_boundary(row, account):
    if row.kind!="renewal" or row.user_id!=account.user_id or row.context_json!={"account_id":str(account.id)}:
        return None
    if not row.dedupe_key.startswith("renewal:"):
        return None
    boundary = legacy_renewal_boundary(row.dedupe_key.removeprefix("renewal:"),account.id)
    return boundary if boundary is not None and row.dedupe_key==renewal_dedupe_key(account.id,boundary) else None


def mail_evidence(db, *, account, limit=200):
    return user_mail_evidence(db, user_id=account.user_id, account=account, limit=limit)


def user_mail_evidence(db, *, user_id, account=None, limit=200, offset=0):
    if account is not None and account.user_id != user_id:
        raise ValueError("mail evidence account/user mismatch")
    rows=list(db.scalars(select(PersonalMailOutbox).where(PersonalMailOutbox.user_id==user_id)
        .order_by(PersonalMailOutbox.created_at.desc(),PersonalMailOutbox.id.desc()).offset(offset).limit(limit+1)))
    result=[]
    for row in rows[:limit]:
        gid=None
        if account is not None and row.kind=="referral_reward":
            try:
                candidate=UUID(row.context_json["grant_id"])
                grant=db.get(ReferralMonthGrant,candidate)
                if (grant is not None and grant.inviter_account_id==account.id
                    and grant.inviter_user_id==account.user_id and row.dedupe_key==f"reward:{candidate}"):
                    gid=candidate
            except (TypeError,KeyError,ValueError,AttributeError):
                pass
        result.append(PersonalMailEvidence(kind=row.kind,state=row.state,attempt_count=row.attempt_count,
            created_at=row.created_at,claimed_at=row.claimed_at,completed_at=row.completed_at,error_code=row.error_code,
            grant_id=gid,boundary_at=renewal_boundary(row,account) if account is not None else None))
    return result,len(rows)>limit


def referral_audit(db, *, account, limit=200):
    rows=db.execute(select(ReferralAttribution,ReferralMonthGrant,ReferralMonthConsumption,User.display_name,User.deletion_requested_at)
        .outerjoin(ReferralMonthGrant,ReferralMonthGrant.invite_id==ReferralAttribution.invite_id)
        .outerjoin(ReferralMonthConsumption,ReferralMonthConsumption.grant_id==ReferralMonthGrant.id)
        .outerjoin(User, User.id == ReferralAttribution.invitee_user_id)
        .where(ReferralAttribution.inviter_account_id==account.id, ReferralAttribution.inviter_user_id==account.user_id)
        .order_by(ReferralAttribution.issued_at.desc(),ReferralAttribution.invite_id.desc()).limit(limit+1)).all()
    return [ReferralAuditRow(invitee_display_name=referral_display_name(name) if deleted is None else None,
        invite_id=a.invite_id,invitee_user_id=a.invitee_user_id,
        invitee_account_id=a.invitee_account_id,registered_at=a.registered_at,issued_at=a.issued_at,
        grant_id=g.id if g else None,qualifying_payment_id=g.qualifying_payment_id if g else None,
        earned_at=g.earned_at if g else None,consumed_at=c.consumed_at if c else None,
        period_start=c.period_start if c else None,period_end=c.period_end if c else None) for a,g,c,name,deleted in rows[:limit]],len(rows)>limit


def bonus_history(db, *, account, now):
    """Owner-scoped durable awards only; no invitee IDs, emails or payment data."""
    rows = db.execute(select(ReferralMonthGrant.earned_at, ReferralMonthConsumption.consumed_at,
            User.display_name, User.deletion_requested_at)
        .select_from(ReferralMonthGrant)
        .outerjoin(ReferralMonthConsumption, (ReferralMonthConsumption.grant_id == ReferralMonthGrant.id) &
                   (ReferralMonthConsumption.billing_account_id == ReferralMonthGrant.inviter_account_id) &
                   (ReferralMonthConsumption.consumed_at <= now))
        .outerjoin(User, User.id == ReferralMonthGrant.invitee_user_id)
        .where(ReferralMonthGrant.inviter_account_id == account.id,
               ReferralMonthGrant.inviter_user_id == account.user_id,
               ReferralMonthGrant.earned_at <= now)
        .order_by(ReferralMonthGrant.earned_at.desc(), ReferralMonthGrant.id.desc()))
    return [BonusHistoryRow(invitee_display_name=referral_display_name(name) if deleted is None else None,
             earned_at=earned, consumed_at=consumed) for earned, consumed, name, deleted in rows]
