"""Distinguish purchased and earned retirement selections in the existing schedule."""
from alembic import op
import sqlalchemy as sa
revision = "0026_retirement_source"
down_revision = "0025_earned_quantity_ops"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("billing_scheduled_retirements", sa.Column("period_source", sa.String(8), server_default=sa.text("'paid'"), nullable=False))
    op.create_check_constraint("billing_retirement_period_source", "billing_scheduled_retirements", "period_source IN ('paid', 'earned')")

def downgrade():
    op.execute(sa.text("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM billing_scheduled_retirements WHERE period_source = 'earned') THEN RAISE EXCEPTION 'earned retirement downgrade requires explicit data preservation'; END IF; END $$"""))
    op.drop_constraint("billing_retirement_period_source", "billing_scheduled_retirements", type_="check")
    op.drop_column("billing_scheduled_retirements", "period_source")
