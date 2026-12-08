"""Async database package exports for PhishLens AI backend."""

from app.database.crud import (
    MAX_PAGE_LIMIT,
    create_audit_event,
    create_feedback,
    create_scan,
    create_scan_detail,
    create_system_event,
    get_feedback_for_scan,
    get_scan_by_id,
    get_threat_cache,
    list_scans,
    upsert_threat_cache,
)
from app.database.models import (
    AuditLog,
    Base,
    Feedback,
    Scan,
    ScanDetail,
    SystemEvent,
    ThreatCache,
)
from app.database.session import (
    close_database,
    get_active_engine,
    get_db_session,
    get_session_factory,
    init_database,
    verify_database_health,
)

__all__ = [
    "AuditLog",
    "Base",
    "Feedback",
    "MAX_PAGE_LIMIT",
    "Scan",
    "ScanDetail",
    "SystemEvent",
    "ThreatCache",
    "close_database",
    "create_audit_event",
    "create_feedback",
    "create_scan",
    "create_scan_detail",
    "create_system_event",
    "get_active_engine",
    "get_db_session",
    "get_feedback_for_scan",
    "get_scan_by_id",
    "get_session_factory",
    "get_threat_cache",
    "init_database",
    "list_scans",
    "upsert_threat_cache",
    "verify_database_health",
]

# What we have coded so far: Exported ORM models, session DI, and CRUD in database/__init__.py.
