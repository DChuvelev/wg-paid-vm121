"""Durable idempotence for free earned-period quantity changes."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSONB

revision = "0025_earned_quantity_ops"
down_revision = "0024_referral_ledger"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "billing_earned_quantity_ops",
        sa.Column("billing_account_id", UUID(as_uuid=True), sa.ForeignKey("billing_accounts.id", ondelete="CASCADE"), primary_key=True, nullable=False),
        sa.Column("idempotency_key", sa.String(64), primary_key=True, nullable=False),
        sa.Column("request_hash", sa.String(64), nullable=False),
        sa.Column("result_json", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("length(request_hash) = 64", name="billing_earned_quantity_ops_hash_length"),
    )


def downgrade():
    op.execute(sa.text("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM billing_earned_quantity_ops) THEN
            RAISE EXCEPTION 'earned quantity downgrade requires explicit data preservation';
        END IF;
    END $$"""))
    op.drop_table("billing_earned_quantity_ops")
