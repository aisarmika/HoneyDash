from pathlib import Path

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from .config import settings

engine = create_async_engine(
    settings.database_url,
    echo=False,
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,
)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)

ALEMBIC_INI = Path(__file__).resolve().parent / "alembic.ini"


class Base(DeclarativeBase):
    pass


def _upgrade_to_head(sync_connection) -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["connection"] = sync_connection
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "head")


async def run_migrations() -> None:
    """Apply all pending Alembic migrations (called on startup)."""
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to_head)


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session
