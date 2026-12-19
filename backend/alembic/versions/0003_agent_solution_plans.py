"""Persist structured agent troubleshooting plans."""
from alembic import op
import sqlalchemy as sa

revision = "0003_agent_solution_plans"
down_revision = "0002_log_event_analysis"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("agent_findings", sa.Column("solution_plans", sa.JSON(), nullable=False, server_default=sa.text("'[]'")))
    op.add_column("investigation_reports", sa.Column("solution_plan", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("investigation_reports", "solution_plan")
    op.drop_column("agent_findings", "solution_plans")
