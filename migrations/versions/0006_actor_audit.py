"""真实 actor 审计：status_history 增加用户外键、用户名快照与变更摘要。

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-20

旧历史行保留 ``actor_id='local-dev'``，新增的 ``actor_user_id`` 与
``actor_username_snapshot`` 保持 NULL，``change_summary`` 为空串。
迁移不猜测、不回填旧操作者。
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | Sequence[str] | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _status_history_table(*, with_actor_audit: bool) -> sa.Table:
    """返回 batch 模式所需的完整表定义。

    SQLite batch 在离线 ``--sql`` 模式下不能反射数据库，必须通过
    ``copy_from`` 提供迁移前或迁移后的完整结构。
    """
    metadata = sa.MetaData()
    columns = [
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.Integer(), nullable=False),
        sa.Column("old_status", sa.VARCHAR(length=13), nullable=False),
        sa.Column("new_status", sa.VARCHAR(length=13), nullable=False),
        sa.Column("reason", sa.VARCHAR(length=1000), nullable=False),
        sa.Column("action", sa.VARCHAR(length=50), nullable=False),
        sa.Column("actor_id", sa.VARCHAR(length=64), nullable=False),
    ]
    constraints: list[sa.Constraint] = [
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(["event_id"], ["event.id"]),
    ]
    if with_actor_audit:
        columns.extend(
            [
                sa.Column("actor_user_id", sa.Integer(), nullable=True),
                sa.Column(
                    "actor_username_snapshot",
                    sa.VARCHAR(length=64),
                    nullable=True,
                ),
                sa.Column(
                    "change_summary",
                    sa.VARCHAR(length=1000),
                    nullable=False,
                    server_default="",
                ),
            ]
        )
        constraints.append(
            sa.ForeignKeyConstraint(
                ["actor_user_id"],
                ["app_user.id"],
                name="fk_status_history_actor_user_id_app_user",
            )
        )
    columns.append(sa.Column("changed_at", sa.DateTime(), nullable=False))
    table = sa.Table("status_history", metadata, *columns, *constraints)
    sa.Index("ix_status_history_event_id", table.c.event_id)
    if with_actor_audit:
        sa.Index("ix_status_history_actor_user_id", table.c.actor_user_id)
    return table


def upgrade() -> None:
    """给 status_history 增加真实 actor 字段与索引。

    SQLite 不能通过普通 ALTER TABLE 给新列追加外键约束，因此使用
    Alembic batch 模式重建表；原有历史行与 event 外键会被保留。
    """
    with op.batch_alter_table(
        "status_history",
        copy_from=_status_history_table(with_actor_audit=False),
    ) as batch_op:
        batch_op.add_column(sa.Column("actor_user_id", sa.Integer(), nullable=True))
        batch_op.add_column(
            sa.Column("actor_username_snapshot", sa.String(length=64), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "change_summary",
                sa.String(length=1000),
                nullable=False,
                server_default="",
            )
        )
        batch_op.create_foreign_key(
            "fk_status_history_actor_user_id_app_user",
            "app_user",
            ["actor_user_id"],
            ["id"],
        )
    op.create_index(
        "ix_status_history_actor_user_id",
        "status_history",
        ["actor_user_id"],
        unique=False,
    )


def downgrade() -> None:
    """移除真实 actor 字段；原有历史行与 local-dev 标识保留。"""
    with op.batch_alter_table(
        "status_history",
        copy_from=_status_history_table(with_actor_audit=True),
    ) as batch_op:
        batch_op.drop_index("ix_status_history_actor_user_id")
        batch_op.drop_column("change_summary")
        batch_op.drop_column("actor_username_snapshot")
        batch_op.drop_column("actor_user_id")
