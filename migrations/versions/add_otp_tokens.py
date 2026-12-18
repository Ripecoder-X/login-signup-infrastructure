"""add otp_tokens table

Revision ID: add_otp_tokens
Revises: f198dc830195
Create Date: 2026-12-18 18:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'add_otp_tokens'
down_revision: Union[str, None] = 'f198dc830195'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'otp_tokens',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('token_hash', sa.String(length=255), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_otp_tokens_token_hash'), 'otp_tokens', ['token_hash'], unique=False)
    op.create_index(op.f('ix_otp_tokens_user_id'), 'otp_tokens', ['user_id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_otp_tokens_user_id'), table_name='otp_tokens')
    op.drop_index(op.f('ix_otp_tokens_token_hash'), table_name='otp_tokens')
    op.drop_table('otp_tokens')
