from contextlib import contextmanager

from sqlalchemy.orm import Session, sessionmaker

from backend.database.connection import platform_engine


@contextmanager
def session_scope():
    engine = platform_engine()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session: Session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
