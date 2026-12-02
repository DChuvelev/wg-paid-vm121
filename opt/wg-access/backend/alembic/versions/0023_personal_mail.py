"""Dormant personal mail outbox and referral-program controls.

Revision ID: 0023_personal_mail
Revises: 0022_admin_diagnostics
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = '0023_personal_mail'
down_revision = '0022_admin_diagnostics'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'referral_program',
        sa.Column('key', sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column('activated_at', sa.DateTime(timezone=True)),
        sa.Column('new_awards_enabled', sa.Boolean(), nullable=False, server_default=sa.text('false')),
        sa.Column('pilot_send_enabled', sa.Boolean(), nullable=False, server_default=sa.text('false')),
        sa.Column('personal_send_enabled', sa.Boolean(), nullable=False, server_default=sa.text('false')),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.text('now()')),
        sa.CheckConstraint('key = 1', name='referral_program_singleton'),
        sa.CheckConstraint('NOT new_awards_enabled OR activated_at IS NOT NULL', name='referral_program_awards_require_activation'),
    )
    op.execute(sa.text('INSERT INTO referral_program (key) VALUES (1)'))
    op.create_table(
        'personal_mail_suppressions',
        sa.Column('user_id', UUID(as_uuid=True), primary_key=True),
        sa.Column('scope', sa.String(8), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.text('now()')),
        sa.Column('reason_code', sa.String(48), nullable=False),
        sa.CheckConstraint("scope IN ('pilot','all')", name='personal_mail_suppression_scope_allowed'),
        sa.CheckConstraint("reason_code IN ('owner','recipient_request','legal','other_policy')", name='personal_mail_suppression_reason_allowed'),
    )
    op.create_table(
        'personal_mail_outbox',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('kind', sa.String(20), nullable=False),
        sa.Column('user_id', UUID(as_uuid=True), nullable=False),
        sa.Column('dedupe_key', sa.String(160), nullable=False),
        sa.Column('state', sa.String(16), nullable=False, server_default=sa.text("'queued'")),
        sa.Column('not_before', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.text('now()')),
        sa.Column('claimed_at', sa.DateTime(timezone=True)),
        sa.Column('completed_at', sa.DateTime(timezone=True)),
        sa.Column('attempt_count', sa.Integer(), nullable=False, server_default=sa.text('0')),
        sa.Column('token_id', UUID(as_uuid=True)),
        sa.Column('error_code', sa.String(48)),
        sa.Column('context_json', JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.UniqueConstraint('dedupe_key', name='uq_personal_mail_dedupe_key'),
        sa.CheckConstraint("kind IN ('pilot_monthly','referral_reward','renewal')", name='personal_mail_kind_allowed'),
        sa.CheckConstraint("state IN ('queued','claimed','accepted','uncertain','suppressed','failed')", name='personal_mail_state_allowed'),
        sa.CheckConstraint('attempt_count >= 0', name='personal_mail_attempt_count_nonnegative'),
        sa.CheckConstraint("jsonb_typeof(context_json) = 'object' AND octet_length(context_json::text) <= 1024", name='personal_mail_context_bounded'),
        sa.CheckConstraint("kind <> 'pilot_monthly' OR context_json = '{}'::jsonb", name='personal_mail_pilot_context_empty'),
    )
    op.create_index('ix_personal_mail_dispatch', 'personal_mail_outbox', ['state', 'not_before', 'id'])
    op.create_index('ix_personal_mail_user', 'personal_mail_outbox', ['user_id'])


def downgrade() -> None:
    # Never silently erase queued/claimed/accepted mail or an activated program.
    op.execute(sa.text("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM personal_mail_outbox)
           OR EXISTS (SELECT 1 FROM personal_mail_suppressions)
           OR EXISTS (SELECT 1 FROM referral_program WHERE activated_at IS NOT NULL
                     OR new_awards_enabled OR pilot_send_enabled OR personal_send_enabled)
        THEN RAISE EXCEPTION 'personal mail downgrade requires explicit data preservation';
        END IF;
    END $$"""))
    op.drop_table('personal_mail_outbox')
    op.drop_table('personal_mail_suppressions')
    op.drop_table('referral_program')
