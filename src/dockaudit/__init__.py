"""dockaudit: Offline security and best-practice linter for Dockerfile and docker-compose."""

from .core import AuditReport, Finding, audit_compose_text, audit_dockerfile_text, audit_paths

__all__ = [
    "AuditReport",
    "Finding",
    "audit_compose_text",
    "audit_dockerfile_text",
    "audit_paths",
]
__version__ = "0.1.0"
