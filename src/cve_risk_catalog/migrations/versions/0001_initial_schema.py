"""Initial schema: products, versions, CVEs, CVSS, affected versions, CPE evidence, snapshots, ingestion runs.

Generated with ``alembic revision --autogenerate`` from the models in db.py.
Catalogs created before migrations existed are stamped at this revision by
``db.init_db``.

Revision ID: 0001
Revises:
Create Date: 2026-11-16 15:16:21.064364
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0001'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('dbms_product',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=32), nullable=False),
    sa.Column('cpe_vendor', sa.String(length=64), nullable=False),
    sa.Column('cpe_product', sa.String(length=64), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('name')
    )
    op.create_table('source_snapshot',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('source_kind', sa.String(length=16), nullable=False),
    sa.Column('source_ref', sa.String(length=512), nullable=False),
    sa.Column('retrieved_at', sa.String(length=32), nullable=False),
    sa.Column('nvd_timestamp', sa.String(length=32), nullable=True),
    sa.CheckConstraint("source_kind IN ('nvd_api', 'fixture')"),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('cve',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('cve_id', sa.String(length=32), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('nvd_url', sa.String(length=256), nullable=False),
    sa.Column('published_at', sa.String(length=32), nullable=True),
    sa.Column('last_modified_at', sa.String(length=32), nullable=True),
    sa.Column('raw_record_hash', sa.String(length=64), nullable=False),
    sa.Column('snapshot_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['snapshot_id'], ['source_snapshot.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('cve_id')
    )
    op.create_table('ingestion_run',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('dbms', sa.String(length=32), nullable=False),
    sa.Column('version', sa.String(length=32), nullable=False),
    sa.Column('source_kind', sa.String(length=16), nullable=False),
    sa.Column('source_ref', sa.String(length=512), nullable=False),
    sa.Column('snapshot_id', sa.Integer(), nullable=True),
    sa.Column('started_at', sa.String(length=32), nullable=False),
    sa.Column('finished_at', sa.String(length=32), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('processed_count', sa.Integer(), nullable=False),
    sa.Column('accepted_count', sa.Integer(), nullable=False),
    sa.Column('duplicate_count', sa.Integer(), nullable=False),
    sa.Column('rejected_count', sa.Integer(), nullable=False),
    sa.Column('flagged_count', sa.Integer(), nullable=False),
    sa.Column('failure_reason', sa.String(length=128), nullable=True),
    sa.CheckConstraint("status IN ('running', 'succeeded', 'failed')"),
    sa.ForeignKeyConstraint(['snapshot_id'], ['source_snapshot.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('product_version',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('product_id', sa.Integer(), nullable=False),
    sa.Column('version', sa.String(length=32), nullable=False),
    sa.ForeignKeyConstraint(['product_id'], ['dbms_product.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('product_id', 'version')
    )
    op.create_table('affected_version',
    sa.Column('cve_pk', sa.Integer(), nullable=False),
    sa.Column('version_pk', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['cve_pk'], ['cve.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['version_pk'], ['product_version.id'], ),
    sa.PrimaryKeyConstraint('cve_pk', 'version_pk')
    )
    with op.batch_alter_table('affected_version', schema=None) as batch_op:
        batch_op.create_index('ix_affected_version_version_pk', ['version_pk', 'cve_pk'], unique=False)

    op.create_table('cvss_assessment',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('cve_pk', sa.Integer(), nullable=False),
    sa.Column('cvss_version', sa.String(length=8), nullable=False),
    sa.Column('base_score', sa.Float(), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('vector', sa.String(length=256), nullable=True),
    sa.Column('source', sa.String(length=128), nullable=True),
    sa.Column('assessment_type', sa.String(length=32), nullable=True),
    sa.Column('is_canonical', sa.Boolean(), nullable=False),
    sa.CheckConstraint("cvss_version IN ('4.0', '3.1', '3.0', '2.0')"),
    sa.CheckConstraint("severity IN ('critical', 'high', 'medium', 'low')"),
    sa.CheckConstraint('base_score >= 0.0 AND base_score <= 10.0'),
    sa.ForeignKeyConstraint(['cve_pk'], ['cve.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('cvss_assessment', schema=None) as batch_op:
        batch_op.create_index('ix_cvss_assessment_cve_pk', ['cve_pk'], unique=False)
        batch_op.create_index('uq_cvss_assessment_canonical', ['cve_pk'], unique=True, sqlite_where=sa.text('is_canonical = 1'))

    op.create_table('ingestion_diagnostic',
    sa.Column('run_id', sa.Integer(), nullable=False),
    sa.Column('record_number', sa.Integer(), nullable=False),
    sa.Column('cve_id', sa.String(length=32), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('reason', sa.String(length=128), nullable=False),
    sa.CheckConstraint("status IN ('rejected', 'flagged')"),
    sa.ForeignKeyConstraint(['run_id'], ['ingestion_run.id'], ),
    sa.PrimaryKeyConstraint('run_id', 'record_number')
    )
    op.create_table('affected_cpe_match',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('cve_pk', sa.Integer(), nullable=False),
    sa.Column('version_pk', sa.Integer(), nullable=False),
    sa.Column('criteria', sa.String(length=256), nullable=False),
    sa.Column('vulnerable', sa.Boolean(), nullable=False),
    sa.Column('version_start_including', sa.String(length=32), nullable=True),
    sa.Column('version_start_excluding', sa.String(length=32), nullable=True),
    sa.Column('version_end_including', sa.String(length=32), nullable=True),
    sa.Column('version_end_excluding', sa.String(length=32), nullable=True),
    sa.ForeignKeyConstraint(['cve_pk', 'version_pk'], ['affected_version.cve_pk', 'affected_version.version_pk'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('affected_cpe_match', schema=None) as batch_op:
        batch_op.create_index('ix_affected_cpe_match_link', ['cve_pk', 'version_pk'], unique=False)



def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('affected_cpe_match', schema=None) as batch_op:
        batch_op.drop_index('ix_affected_cpe_match_link')

    op.drop_table('affected_cpe_match')
    op.drop_table('ingestion_diagnostic')
    with op.batch_alter_table('cvss_assessment', schema=None) as batch_op:
        batch_op.drop_index('uq_cvss_assessment_canonical', sqlite_where=sa.text('is_canonical = 1'))
        batch_op.drop_index('ix_cvss_assessment_cve_pk')

    op.drop_table('cvss_assessment')
    with op.batch_alter_table('affected_version', schema=None) as batch_op:
        batch_op.drop_index('ix_affected_version_version_pk')

    op.drop_table('affected_version')
    op.drop_table('product_version')
    op.drop_table('ingestion_run')
    op.drop_table('cve')
    op.drop_table('source_snapshot')
    op.drop_table('dbms_product')
