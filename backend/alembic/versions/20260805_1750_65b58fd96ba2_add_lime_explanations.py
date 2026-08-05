"""add_lime_explanations

Revision ID: 65b58fd96ba2
Revises: 001_full_baseline
Create Date: 2026-08-05 17:50:29.530957+00:00
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '65b58fd96ba2'
down_revision: Union[str, None] = '001_full_baseline'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Create lime_explanations table (check if exists first in case create_all has run)
    connection = op.get_bind()
    inspector = sa.inspect(connection)
    tables = inspector.get_table_names()
    
    if 'lime_explanations' not in tables:
        op.create_table(
            'lime_explanations',
            sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
            sa.Column('analysis_id', sa.UUID(), nullable=False),
            sa.Column('model_version_id', sa.UUID(), nullable=True),
            sa.Column('prediction', sa.String(length=20), nullable=False),
            sa.Column('reasons', sa.JSON(), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
            sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
            sa.ForeignKeyConstraint(['analysis_id'], ['url_analysis.id'], ondelete='CASCADE'),
            sa.ForeignKeyConstraint(['model_version_id'], ['model_versions.id'], ondelete='SET NULL'),
            sa.PrimaryKeyConstraint('id'),
            comment='LIME local explanation results per URL analysis'
        )
        op.create_index('ix_lime_analysis_id', 'lime_explanations', ['analysis_id'], unique=False)
    
    # Check and add new columns to url_features
    columns = [c['name'] for c in inspector.get_columns('url_features')]
    new_cols = [
        ('special_char_count', sa.Float()),
        ('login_keyword_count', sa.Float()),
        ('phishing_keyword_count', sa.Float()),
        ('brand_keyword_count', sa.Float()),
    ]
    for col_name, col_type in new_cols:
        if col_name not in columns:
            op.add_column('url_features', sa.Column(col_name, col_type, nullable=True))

    # Also include users email index if not exists
    try:
        op.create_index('ix_users_email_lower', 'users', [sa.text('lower(email)')], unique=False)
    except Exception:
        pass


def downgrade() -> None:
    # Drop new columns from url_features
    connection = op.get_bind()
    inspector = sa.inspect(connection)
    columns = [c['name'] for c in inspector.get_columns('url_features')]
    for col_name in ['special_char_count', 'login_keyword_count', 'phishing_keyword_count', 'brand_keyword_count']:
        if col_name in columns:
            op.drop_column('url_features', col_name)

    op.drop_index('ix_lime_analysis_id', table_name='lime_explanations')
    op.drop_table('lime_explanations')
    try:
        op.drop_index('ix_users_email_lower', table_name='users')
    except Exception:
        pass
