"""Persist shared evidence and the collaborative incident report."""
from alembic import op
import sqlalchemy as sa


revision = "0004_shared_investigation"
down_revision = "0003_agent_solution_plans"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    finding_columns = {column["name"] for column in inspector.get_columns("agent_findings")}
    report_columns = {column["name"] for column in inspector.get_columns("investigation_reports")}

    for column in ("shared_evidence", "cross_agent_observations"):
        if column not in finding_columns:
            op.add_column("agent_findings", sa.Column(column, sa.JSON(), nullable=False, server_default=sa.text("'[]'")))
    if "incident_summary" not in report_columns:
        op.add_column("investigation_reports", sa.Column("incident_summary", sa.Text(), nullable=False, server_default=""))
    if "severity" not in report_columns:
        op.add_column("investigation_reports", sa.Column("severity", sa.String(length=16), nullable=False, server_default="LOW"))
    for column in ("supporting_evidence", "contributing_factors", "affected_services", "cross_agent_observations", "validation_steps", "rollback_guidance", "remaining_risks"):
        if column not in report_columns:
            op.add_column("investigation_reports", sa.Column(column, sa.JSON(), nullable=False, server_default=sa.text("'[]'")))


def downgrade():
    for column in ("remaining_risks", "rollback_guidance", "validation_steps", "cross_agent_observations", "affected_services", "contributing_factors", "supporting_evidence", "severity", "incident_summary"):
        op.drop_column("investigation_reports", column)
    op.drop_column("agent_findings", "cross_agent_observations")
    op.drop_column("agent_findings", "shared_evidence")
