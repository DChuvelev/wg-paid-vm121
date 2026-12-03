from datetime import datetime
import uuid

from sqlalchemy import Boolean, CheckConstraint, DateTime, Index, Integer, String, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ReferralProgram(Base):
    __tablename__ = 'referral_program'
    __table_args__ = (
        CheckConstraint('key = 1', name='referral_program_singleton'),
        CheckConstraint('NOT new_awards_enabled OR activated_at IS NOT NULL', name='referral_program_awards_require_activation'),
    )
    key: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    new_awards_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text('false'))
    pilot_send_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text('false'))
    personal_send_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text('false'))
    reward_send_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text('false'))
    renewal_send_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text('false'))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text('now()'))


class PersonalMailSuppression(Base):
    __tablename__ = 'personal_mail_suppressions'
    __table_args__ = (
        CheckConstraint("scope IN ('pilot','all')", name='personal_mail_suppression_scope_allowed'),
        CheckConstraint("reason_code IN ('owner','recipient_request','legal','other_policy')", name='personal_mail_suppression_reason_allowed'),
    )
    # Intentionally soft UUID, consistent with the accepted live users schema.
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    scope: Mapped[str] = mapped_column(String(8), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text('now()'))
    reason_code: Mapped[str] = mapped_column(String(48), nullable=False)


class PersonalMailOutbox(Base):
    __tablename__ = 'personal_mail_outbox'
    __table_args__ = (
        UniqueConstraint('dedupe_key', name='uq_personal_mail_dedupe_key'),
        CheckConstraint("kind IN ('pilot_monthly','referral_reward','renewal')", name='personal_mail_kind_allowed'),
        CheckConstraint("state IN ('queued','claimed','accepted','uncertain','suppressed','failed')", name='personal_mail_state_allowed'),
        CheckConstraint('attempt_count >= 0', name='personal_mail_attempt_count_nonnegative'),
        CheckConstraint("jsonb_typeof(context_json) = 'object' AND octet_length(context_json::text) <= 1024", name='personal_mail_context_bounded'),
        CheckConstraint("kind <> 'pilot_monthly' OR context_json = '{}'::jsonb", name='personal_mail_pilot_context_empty'),
        Index('ix_personal_mail_dispatch', 'state', 'not_before', 'id'),
        Index('ix_personal_mail_user', 'user_id'),
    )
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(160), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'queued'"))
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text('now()'))
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text('0'))
    token_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    error_code: Mapped[str | None] = mapped_column(String(48))
    context_json: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
