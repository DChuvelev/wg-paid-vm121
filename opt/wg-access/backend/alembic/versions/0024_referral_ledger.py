"""Dormant noncash referral ledger (no backfill or activation).

Revision ID: 0024_referral_ledger
Revises: 0023_personal_mail
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = '0024_referral_ledger'
down_revision = '0023_personal_mail'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'referral_attributions',
        sa.Column('invite_id', UUID(as_uuid=True), nullable=False, primary_key=True),
        sa.Column('inviter_user_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('inviter_account_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('issued_at', sa.DateTime(timezone=True), nullable=False, primary_key=False),
        sa.Column('invitee_user_id', UUID(as_uuid=True), nullable=True, primary_key=False),
        sa.Column('invitee_account_id', UUID(as_uuid=True), nullable=True, primary_key=False),
        sa.Column('redemption_id', UUID(as_uuid=True), nullable=True, primary_key=False),
        sa.Column('registered_at', sa.DateTime(timezone=True), nullable=True, primary_key=False),
        sa.CheckConstraint('(invitee_user_id IS NULL AND invitee_account_id IS NULL AND redemption_id IS NULL AND registered_at IS NULL) OR (invitee_user_id IS NOT NULL AND invitee_account_id IS NOT NULL AND redemption_id IS NOT NULL AND registered_at IS NOT NULL AND registered_at >= issued_at AND invitee_user_id <> inviter_user_id AND invitee_account_id <> inviter_account_id)', name='referral_attribution_registration_shape'),
        sa.UniqueConstraint('invitee_account_id', name='uq_referral_attribution_account'),
        sa.UniqueConstraint('invitee_user_id', name='uq_referral_attribution_invitee'),
        sa.UniqueConstraint('invite_id', 'inviter_user_id', 'inviter_account_id', 'invitee_user_id', 'invitee_account_id', name='uq_referral_attribution_lineage'),
        sa.UniqueConstraint('redemption_id', name='uq_referral_attribution_redemption'),
    )
    op.create_index('ix_referral_attribution_inviter', 'referral_attributions', ['inviter_account_id', 'issued_at'])
    op.create_table(
        'referral_month_grants',
        sa.Column('id', UUID(as_uuid=True), nullable=False, primary_key=True),
        sa.Column('invite_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('inviter_user_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('inviter_account_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('invitee_user_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('invitee_account_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('qualifying_payment_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('captured_at', sa.DateTime(timezone=True), nullable=False, primary_key=False),
        sa.Column('earned_at', sa.DateTime(timezone=True), nullable=False, primary_key=False),
        sa.ForeignKeyConstraint(['invite_id', 'inviter_user_id', 'inviter_account_id', 'invitee_user_id', 'invitee_account_id'], ['referral_attributions.invite_id', 'referral_attributions.inviter_user_id', 'referral_attributions.inviter_account_id', 'referral_attributions.invitee_user_id', 'referral_attributions.invitee_account_id'], name='fk_referral_grant_lineage', ondelete='RESTRICT'),
        sa.CheckConstraint('invitee_user_id <> inviter_user_id AND invitee_account_id <> inviter_account_id', name='referral_grant_not_self'),
        sa.CheckConstraint('earned_at >= captured_at', name='referral_grant_time_order'),
        sa.UniqueConstraint('id', 'inviter_account_id', name='uq_referral_grant_account'),
        sa.UniqueConstraint('invitee_user_id', name='uq_referral_grant_invitee'),
        sa.UniqueConstraint('qualifying_payment_id', name='uq_referral_grant_payment'),
    )
    op.create_index('ix_referral_grant_balance', 'referral_month_grants', ['inviter_account_id', 'earned_at', 'id'])
    op.create_table(
        'referral_month_consumptions',
        sa.Column('grant_id', UUID(as_uuid=True), nullable=False, primary_key=True),
        sa.Column('billing_account_id', UUID(as_uuid=True), nullable=False, primary_key=False),
        sa.Column('period_start', sa.DateTime(timezone=True), nullable=False, primary_key=False),
        sa.Column('period_end', sa.DateTime(timezone=True), nullable=False, primary_key=False),
        sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=False, primary_key=False),
        sa.ForeignKeyConstraint(['grant_id', 'billing_account_id'], ['referral_month_grants.id', 'referral_month_grants.inviter_account_id'], name='fk_referral_consumption_account', ondelete='RESTRICT'),
        sa.CheckConstraint('period_end > period_start AND consumed_at >= period_start', name='referral_consumption_period_shape'),
        sa.UniqueConstraint('billing_account_id', 'period_start', name='uq_referral_consumption_boundary'),
    )
    op.create_index('ix_referral_consumption_end', 'referral_month_consumptions', ['billing_account_id', 'period_end'])


def downgrade() -> None:
    # Never erase historical or promised service. Keep L1 Pilot flags intact.
    op.execute(sa.text("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM referral_month_consumptions)
           OR EXISTS (SELECT 1 FROM referral_month_grants)
           OR EXISTS (SELECT 1 FROM referral_attributions)
           OR EXISTS (SELECT 1 FROM referral_program WHERE activated_at IS NOT NULL OR new_awards_enabled)
        THEN RAISE EXCEPTION 'referral ledger downgrade requires explicit data preservation';
        END IF;
    END $$"""))
    op.drop_table('referral_month_consumptions')
    op.drop_table('referral_month_grants')
    op.drop_table('referral_attributions')
