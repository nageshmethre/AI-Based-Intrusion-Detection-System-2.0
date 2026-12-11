"""SQLite Database connection and session management."""

import logging
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker, Session
from backend.app.config import settings
from backend.app.database.models import Base

logger = logging.getLogger("Database")

# Create engine with check_same_thread=False for FastAPI concurrency
engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False
)


@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Safe idempotent column additions for existing SQLite databases
_SCHEMA_MIGRATIONS = [
    ("network_events", "event_source", "VARCHAR(30) DEFAULT 'LIVE_NETWORK'"),
    ("network_events", "detection_latency_ms", "FLOAT DEFAULT 0.0"),
    ("threat_alerts", "event_source", "VARCHAR(30) DEFAULT 'LIVE_NETWORK'"),
    ("threat_alerts", "detection_latency_ms", "FLOAT DEFAULT 0.0"),
    ("threat_alerts", "mitigation_status", "VARCHAR(40) DEFAULT 'NONE'"),
    ("scan_history", "duration_seconds", "FLOAT DEFAULT 0.0"),
    ("scan_history", "error_message", "TEXT"),
    ("security_events", "event_source", "VARCHAR(30) DEFAULT 'WEB_APPLICATION'"),
    ("security_events", "confidence", "FLOAT"),
]

_REMOVED_LEGACY_TABLES = [
    "lms_lesson_completions",
    "lms_quiz_attempts",
    "lms_quizzes",
    "lms_lessons",
    "lms_enrollments",
    "lms_courses",
    "lms_users",
]


def _apply_safe_column_migrations():
    """Add new columns to pre-existing SQLite tables and drop deprecated LMS tables if present."""
    with engine.connect() as conn:
        for table_name, col_name, col_def in _SCHEMA_MIGRATIONS:
            try:
                cols = [
                    row[1]
                    for row in conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
                ]
                if cols and col_name not in cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"))
                    conn.commit()
                    logger.info(f"Migrated schema: added {table_name}.{col_name}")
            except Exception as exc:
                logger.warning(f"Schema migration skipped for {table_name}.{col_name}: {exc}")

        for legacy_tbl in _REMOVED_LEGACY_TABLES:
            try:
                conn.execute(text(f"DROP TABLE IF EXISTS {legacy_tbl}"))
                conn.commit()
            except Exception:
                pass


def init_db():
    """Create all SQLite database tables and apply safe column migrations."""
    try:
        Base.metadata.create_all(bind=engine)
        _apply_safe_column_migrations()
        logger.info("SQLite database tables initialized successfully.")
    except Exception as e:
        logger.error(f"Error creating database tables: {e}")


def get_db():
    """FastAPI dependency to provide a transactional database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
