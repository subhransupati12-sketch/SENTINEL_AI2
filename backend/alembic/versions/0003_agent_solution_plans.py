"""Persist structured agent troubleshooting plans."""
from alembic import op
import sqlalchemy as sa

revision = "0003_agent_solution_plans"
down_revision = "0002_log_event_analysis"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    agent_finding_columns = {column["name"] for column in inspector.get_columns("agent_findings")}
    report_columns = {column["name"] for column in inspector.get_columns("investigation_reports")}

    if "solution_plans" not in agent_finding_columns:
        op.add_column("agent_findings", sa.Column("solution_plans", sa.JSON(), nullable=False, server_default=sa.text("'[]'")))
    if "solution_plan" not in report_columns:
        op.add_column("investigation_reports", sa.Column("solution_plan", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("investigation_reports", "solution_plan")
    op.drop_column("agent_findings", "solution_plans")
