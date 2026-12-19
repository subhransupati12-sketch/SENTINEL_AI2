from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from backend.config import get_settings


def normalize_postgres_url(url: str) -> str:
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


@lru_cache(maxsize=8)
def _make_engine(url: str, monitored: bool) -> Engine:
    url = normalize_postgres_url(url)
    settings = get_settings()
    connect_args = {"connect_timeout": settings.connection_timeout_seconds} if url.startswith("postgresql") else {}
    options = {"pool_pre_ping": True, "pool_recycle": 300, "connect_args": connect_args}
    if monitored:
        options.update(pool_size=2, max_overflow=0, pool_timeout=settings.connection_timeout_seconds)
    return create_engine(url, **options)


def make_engine(url: str, *, monitored: bool = False) -> Engine:
    return _make_engine(url, monitored)


def platform_engine() -> Engine:
    url = get_settings().platform_database_url
    if not url:
        raise RuntimeError("Platform storage is not configured. Set DATABASE_URL to a PostgreSQL URL.")
    return make_engine(normalize_postgres_url(url.get_secret_value()))


def monitored_engine() -> Engine:
    url = get_settings().monitored_database_url
    if not url:
        raise RuntimeError("Monitored PostgreSQL is not configured. Set MONITORED_DATABASE_URL.")
    return make_engine(normalize_postgres_url(url.get_secret_value()), monitored=True)
