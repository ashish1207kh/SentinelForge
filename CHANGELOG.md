# Changelog

## [1.0.0] - 2026-12-25

### Added
- FastAPI backend with SQLAlchemy ORM (SQLite local default, PostgreSQL in Docker Compose).
- Optional Redis analytics caching with automatic in-memory fallback.
- PBKDF2-SHA256 authentication, HMAC-signed bearer tokens, and RBAC (`admin`, `analyst`, `viewer`).
- JSON, CSV, and RFC 3164/5424-style Syslog log ingestion and normalization.
- Rule-based correlation engine with threshold/window grouping and deduplication.
- Alerts & investigation workspace with status transitions, assignment, and analyst notes.
- Analytics summary endpoint with MTTA/MTTR calculation from actual alert timestamps.
- CSV export (events & alerts) and pure-Python executive PDF report generation.
- React + TypeScript + Vite + Tailwind CSS console with dark/light theme and Recharts visualizations.
- Non-root Dockerfile, Docker Compose stack, and GitHub Actions CI workflow.
