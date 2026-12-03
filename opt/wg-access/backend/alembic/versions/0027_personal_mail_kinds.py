"""Independent dormant personal mail dispatch controls."""
from alembic import op
import sqlalchemy as sa
revision = '0027_personal_mail_kinds'
down_revision = '0026_retirement_source'
branch_labels = None
depends_on = None


def upgrade():
    for name in ('reward_send_enabled', 'renewal_send_enabled'):
        op.add_column('referral_program', sa.Column(name, sa.Boolean(), nullable=False,
                                                    server_default=sa.text('false')))


def downgrade():
    # Downgrade is only safe before either new kind has been enabled/attempted.
    # Full release rollback must ALSO verify the cutover/worker state.
    op.execute(sa.text("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM referral_program WHERE reward_send_enabled OR renewal_send_enabled)
           OR EXISTS (SELECT 1 FROM personal_mail_outbox WHERE kind IN ('referral_reward','renewal')
                      AND (attempt_count <> 0 OR claimed_at IS NOT NULL OR token_id IS NOT NULL
                           OR state IN ('claimed','accepted','uncertain')))
        THEN RAISE EXCEPTION 'personal mail downgrade requires explicit delivery reconciliation'; END IF;
    END $$"""))
    op.drop_column('referral_program', 'renewal_send_enabled')
    op.drop_column('referral_program', 'reward_send_enabled')
