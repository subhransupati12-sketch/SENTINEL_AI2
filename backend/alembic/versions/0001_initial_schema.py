"""Initial platform storage schema."""
from alembic import op

from backend.database.models import Base

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    original_tables = [Base.metadata.tables[name] for name in (
        "incidents", "monitoring_metrics", "monitoring_sources", "audit_logs",
        "incident_events", "agent_executions", "agent_findings", "investigation_reports",
    )]
    Base.metadata.create_all(bind=op.get_bind(), tables=original_tables)


def downgrade():
    original_tables = [Base.metadata.tables[name] for name in (
        "incidents", "monitoring_metrics", "monitoring_sources", "audit_logs",
        "incident_events", "agent_executions", "agent_findings", "investigation_reports",
    )]
    Base.metadata.drop_all(bind=op.get_bind(), tables=original_tables)
