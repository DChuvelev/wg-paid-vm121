"""Durable noncash referral history; operational identity links are soft."""
from datetime import datetime
import uuid

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, Index, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ReferralAttribution(Base):
    __tablename__ = 'referral_attributions'
    __table_args__ = (
        CheckConstraint(
            '(invitee_user_id IS NULL AND invitee_account_id IS NULL AND redemption_id IS NULL AND registered_at IS NULL) OR '
            '(invitee_user_id IS NOT NULL AND invitee_account_id IS NOT NULL AND redemption_id IS NOT NULL AND registered_at IS NOT NULL '
            'AND registered_at >= issued_at AND invitee_user_id <> inviter_user_id AND invitee_account_id <> inviter_account_id)',
            name='referral_attribution_registration_shape',
        ),
        UniqueConstraint('invitee_user_id', name='uq_referral_attribution_invitee'),
        UniqueConstraint('invitee_account_id', name='uq_referral_attribution_account'),
        UniqueConstraint('redemption_id', name='uq_referral_attribution_redemption'),
        UniqueConstraint('invite_id', 'inviter_user_id', 'inviter_account_id', 'invitee_user_id', 'invitee_account_id', name='uq_referral_attribution_lineage'),
        Index('ix_referral_attribution_inviter', 'inviter_account_id', 'issued_at'),
    )
    invite_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    inviter_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    inviter_account_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    invitee_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    invitee_account_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    redemption_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    registered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ReferralMonthGrant(Base):
    __tablename__ = 'referral_month_grants'
    __table_args__ = (
        CheckConstraint('invitee_user_id <> inviter_user_id AND invitee_account_id <> inviter_account_id', name='referral_grant_not_self'),
        CheckConstraint('earned_at >= captured_at', name='referral_grant_time_order'),
        UniqueConstraint('invitee_user_id', name='uq_referral_grant_invitee'),
        UniqueConstraint('qualifying_payment_id', name='uq_referral_grant_payment'),
        UniqueConstraint('id', 'inviter_account_id', name='uq_referral_grant_account'),
        ForeignKeyConstraint(
            ['invite_id', 'inviter_user_id', 'inviter_account_id', 'invitee_user_id', 'invitee_account_id'],
            ['referral_attributions.invite_id', 'referral_attributions.inviter_user_id', 'referral_attributions.inviter_account_id', 'referral_attributions.invitee_user_id', 'referral_attributions.invitee_account_id'],
            name='fk_referral_grant_lineage', ondelete='RESTRICT',
        ),
        Index('ix_referral_grant_balance', 'inviter_account_id', 'earned_at', 'id'),
    )
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    invite_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    inviter_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    inviter_account_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    invitee_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    invitee_account_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    qualifying_payment_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    earned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ReferralMonthConsumption(Base):
    __tablename__ = 'referral_month_consumptions'
    __table_args__ = (
        CheckConstraint('period_end > period_start AND consumed_at >= period_start', name='referral_consumption_period_shape'),
        UniqueConstraint('billing_account_id', 'period_start', name='uq_referral_consumption_boundary'),
        ForeignKeyConstraint(['grant_id', 'billing_account_id'], ['referral_month_grants.id', 'referral_month_grants.inviter_account_id'], name='fk_referral_consumption_account', ondelete='RESTRICT'),
        Index('ix_referral_consumption_end', 'billing_account_id', 'period_end'),
    )
    grant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    billing_account_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
