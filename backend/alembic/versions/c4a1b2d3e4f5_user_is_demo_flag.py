"""mark seeded demo accounts with is_demo flag

Revision ID: c4a1b2d3e4f5
Revises: b31c76915903
Create Date: 2026-12-25 08:40:00.000000
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c4a1b2d3e4f5'
down_revision: Union[str, None] = 'b31c76915903'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Demo-only login buttons must list seeded demo accounts only, never real users.
    op.add_column('users', sa.Column('is_demo', sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table('users') as batch_op:
        batch_op.drop_column('is_demo')
