"""Persist the free logical configuration quantity of a bulk campaign."""
from alembic import op
import sqlalchemy as sa

revision = "0028_bulk_trial_quantity"
down_revision = "0027_personal_mail_kinds"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    op.execute(sa.text("LOCK TABLE public.bulk_invite_campaigns, public.invites IN ACCESS EXCLUSIVE MODE"))
    # Recheck under lock: read-only preflight alone does not freeze live rows.
    op.execute(sa.text("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM public.invites i
                   LEFT JOIN public.bulk_invite_campaigns c ON c.id = i.bulk_campaign_id
                   WHERE i.bulk_campaign_id IS NOT NULL AND
                     (i.wireguard_profile_limit IS DISTINCT FROM 1 OR c.id IS NULL
                      OR i.plan_id IS DISTINCT FROM c.plan_id))
        THEN RAISE EXCEPTION 'bulk trial upgrade requires existing child reconciliation'; END IF;
    END $$"""))
    op.add_column("bulk_invite_campaigns", sa.Column("wireguard_profile_limit", sa.Integer(),
                  nullable=False, server_default=sa.text("1")), schema="public")
    op.create_check_constraint("bulk_invite_campaigns_profile_limit_positive", "bulk_invite_campaigns",
                               "wireguard_profile_limit >= 1", schema="public")


def downgrade():
    op.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    op.execute(sa.text("LOCK TABLE public.bulk_invite_campaigns, public.invites IN ACCESS EXCLUSIVE MODE"))
    # Never erase a non-default promise or restore an old snapshot over live rows.
    op.execute(sa.text("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM public.bulk_invite_campaigns WHERE wireguard_profile_limit IS DISTINCT FROM 1)
           OR EXISTS (SELECT 1 FROM public.invites WHERE bulk_campaign_id IS NOT NULL
                      AND wireguard_profile_limit IS DISTINCT FROM 1)
        THEN RAISE EXCEPTION 'bulk trial downgrade requires explicit entitlement reconciliation'; END IF;
    END $$"""))
    op.drop_constraint("bulk_invite_campaigns_profile_limit_positive", "bulk_invite_campaigns",
                       type_="check", schema="public")
    op.drop_column("bulk_invite_campaigns", "wireguard_profile_limit", schema="public")
