
"""agregar tabla refresh tokens

Revision ID: d2cb5a888972
Revises: f3e422a2f037
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d2cb5a888972"
down_revision: Union[str, Sequence[str], None] = "f3e422a2f037"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Crear refresh_tokens si todavía no existe."""

    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "refresh_tokens" not in inspector.get_table_names():
        op.create_table(
            "refresh_tokens",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("session_id", sa.String(length=36), nullable=False),
            sa.Column("token_hash", sa.String(length=255), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.ForeignKeyConstraint(
                ["session_id"],
                ["sessions.id"],
                ondelete="CASCADE",
            ),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("token_hash"),
        )

    inspector = sa.inspect(bind)
    indexes = {
        index["name"]
        for index in inspector.get_indexes("refresh_tokens")
    }

    if "ix_refresh_tokens_session" not in indexes:
        op.create_index(
            "ix_refresh_tokens_session",
            "refresh_tokens",
            ["session_id"],
            unique=False,
        )


def downgrade() -> None:
    """Eliminar la tabla agregada por esta migración."""

    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "refresh_tokens" in inspector.get_table_names():
        op.drop_index(
            "ix_refresh_tokens_session",
            table_name="refresh_tokens",
        )
        op.drop_table("refresh_tokens")
