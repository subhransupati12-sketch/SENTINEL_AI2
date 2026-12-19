"""Store and analyze each detected log event."""
from alembic import op

from backend.database.models import LogEvent

revision = "0002_log_event_analysis"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade():
    LogEvent.__table__.create(bind=op.get_bind(), checkfirst=True)


def downgrade():
    LogEvent.__table__.drop(bind=op.get_bind(), checkfirst=True)
