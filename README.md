# SentinelForge

<p align="left">
  <img src="frontend/public/favicon.svg" alt="SentinelForge logo" width="64" height="64" />
</p>

**Lightweight defensive SIEM platform for structured log ingestion, normalization, event correlation, and incident investigation.**

[![CI](https://github.com/ashish1207kh/SentinelForge/actions/workflows/ci.yml/badge.svg)](https://github.com/ashish1207kh/SentinelForge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-amber.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.11-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)
![React](https://img.shields.io/badge/React-18-61DAFB.svg)
![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6.svg)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED.svg)

---

## Table of Contents

- [Problem Statement](#problem-statement)
- [Features](#features)
- [Architecture](#architecture)
- [Data Flow](#data-flow)
- [Technology Stack](#technology-stack)
- [Quick Start](#quick-start)
- [Docker Deployment](#docker-deployment)
- [Configuration](#configuration)
- [API Overview](#api-overview)
- [Demo Accounts](#demo-accounts)
- [Testing](#testing)
- [Security Considerations](#security-considerations)
- [Known Limitations](#known-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Maintainer](#maintainer)

## Problem Statement

Security teams, students, and small SOCs often lack an accessible, self-hosted SIEM workspace to practice log normalization, threshold-based correlation, alert triage, and executive reporting without deploying heavy commercial infrastructure. **SentinelForge** provides a clean, fully functional, strictly defensive SIEM console built with modern full-stack engineering practices.

## Features

- **Multi-format log ingestion**: Structured JSON, CSV, and RFC 3164/5424-style Syslog line ingestion
- **Automatic log normalization**: Canonical schema extracting timestamps, host, source, IP addresses, usernames, action, outcome, severity, and category
- **Rule-based event correlation**: Configurable threshold & time-window rules grouped by `src_ip`, `host`, or `username` with automatic open-alert deduplication
- **Alert & incident investigation workspace**: Severity classification, workflow status (`open`, `investigating`, `resolved`, `false_positive`), assignment, and timestamped analyst notes
- **Search, filtering & timeline**: Paginated log explorer and chronological UTC event timeline
- **Role-based access control (RBAC)**: `admin`, `analyst`, and `viewer` roles with PBKDF2-SHA256 hashing and HMAC-signed bearer tokens
- **Analytics dashboard**: Interactive Recharts visualizations (severity breakdown, UTC ingestion trend, top sources/hosts) plus MTTA/MTTR computed from alert timestamps
- **Reports & exports**: One-click CSV exports (events & alerts) and valid executive summary PDF generation
- **Audit trail**: Logs authentication, ingestion, rule changes, alert triage, and report exports
- **Responsive dark/light UI**: Custom SVG branding, collapsible sidebar, mobile navigation, and keyboard-friendly controls

## Architecture

```mermaid
flowchart LR
  UI["React + TypeScript Console (Vite / Tailwind / Recharts)"] -->|"REST API + Bearer Token"| API["FastAPI Backend"]
  API --> NORM["Log Normalizer (JSON / CSV / Syslog)"]
  NORM --> DB[("PostgreSQL / SQLite via SQLAlchemy")]
  API --> CORR["Correlation Engine"]
  CORR --> DB
  API --> CACHE[("Redis Cache (optional, in-memory fallback)")]
  API --> REP["Report Generator (CSV & PDF)"]
```

## Data Flow

```mermaid
sequenceDiagram
  participant Analyst
  participant API as FastAPI
  participant Norm as Normalizer
  participant Corr as Correlation Engine
  participant DB as Database

  Analyst->>API: POST /api/ingest/json|csv|syslog
  API->>Norm: Parse & normalize fields
  Norm-->>API: Canonical SecurityEvent records
  API->>DB: Persist normalized events
  API->>Corr: Evaluate enabled rules in window
  Corr->>DB: Create/update deduplicated Alert
  Corr-->>API: Triggered alerts count
  API-->>Analyst: IngestResponse summary
```

## Technology Stack

- **Backend**: Python 3.11, FastAPI, SQLAlchemy 2, Pydantic v2, Uvicorn
- **Database & Cache**: PostgreSQL 16 (Docker Compose) / SQLite (local default), Redis 7 (optional)
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide React
- **DevOps**: Docker (non-root user), Docker Compose, GitHub Actions CI

## Quick Start

### 1. Backend

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

API interactive docs: `http://localhost:8000/docs`

### 2. Frontend

```bash
cd frontend
npm install
npm run dev
```

Console UI: `http://localhost:5173`

## Docker Deployment

```bash
cp .env.example .env
# Edit .env with strong local values
docker compose up --build -d
```

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///./sentinelforge.db` | SQLAlchemy connection string (PostgreSQL or SQLite) |
| `REDIS_URL` | `""` | Optional Redis URL for analytics caching |
| `SECRET_KEY` | ephemeral random | HMAC signing key (**set in production**) |
| `TOKEN_TTL_MINUTES` | `480` | Bearer token lifetime |
| `CORS_ORIGINS` | localhost dev origins | Comma-separated allowed CORS origins |
| `MAX_UPLOAD_BYTES` | `5242880` | Maximum ingestion payload size (5 MB) |
| `SEED_DEMO_DATA` | `true` | Seed synthetic demo users, rules, events, and alerts |

## API Overview

| Method | Endpoint | Roles | Description |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Public | Health check |
| `POST` | `/api/auth/login` | Public | Authenticate & receive bearer token |
| `GET` | `/api/events` | All | Search, filter, and paginate normalized events |
| `POST` | `/api/ingest/json` | Admin, Analyst | Ingest structured JSON logs |
| `POST` | `/api/ingest/csv` | Admin, Analyst | Ingest CSV log rows |
| `POST` | `/api/ingest/syslog` | Admin, Analyst | Ingest RFC 3164/5424-style syslog lines |
| `GET` | `/api/rules` | All | List correlation rules |
| `POST` | `/api/rules` | Admin, Analyst | Create custom correlation rule |
| `PATCH` | `/api/rules/{id}/toggle` | Admin, Analyst | Enable/disable correlation rule |
| `GET` | `/api/alerts` | All | List correlated alerts & notes |
| `PATCH` | `/api/alerts/{id}` | Admin, Analyst | Update status, assignee, or severity |
| `POST` | `/api/alerts/{id}/notes` | Admin, Analyst | Add investigation note |
| `GET` | `/api/analytics/summary` | All | KPIs, severity breakdown, trends, MTTA/MTTR |
| `GET` | `/api/reports/events.csv` | All | Export events as CSV |
| `GET` | `/api/reports/alerts.csv` | All | Export alerts as CSV |
| `GET` | `/api/reports/executive.pdf` | All | Export executive PDF report |
| `GET` | `/api/audit` | Admin, Analyst | View audit trail |

## Demo Accounts

Seeded automatically on startup when `SEED_DEMO_DATA=true`:

| Role | Email | Password |
| --- | --- | --- |
| Admin | `admin@sentinelforge.local` | `Admin@Sentinel2026!` |
| Analyst | `analyst@sentinelforge.local` | `Analyst@Sentinel2026!` |
| Viewer (read-only) | `viewer@sentinelforge.local` | `Viewer@Sentinel2026!` |

## Testing

```bash
cd backend
pip install -r requirements-dev.txt
pytest -v
```

```bash
cd frontend
npm run build
```

## Security Considerations

- Salted PBKDF2-SHA256 password hashing (200,000 iterations) with constant-time comparison.
- Parameterized SQLAlchemy queries prevent SQL injection.
- Security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
- Payload size validation and strict Pydantic input schemas.
- Non-root Docker container execution.
- Synthetic demonstration data uses RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Known Limitations

- Single-node architecture intended for labs, SOC training, and small-team evaluation rather than multi-region enterprise scale.
- Does not listen on raw UDP/TCP port 514 directly (uses local HTTP syslog line ingestion).
- Executive PDF report is a clean single-page Courier summary without embedded raster charts.

## Roadmap

See [ROADMAP.md](ROADMAP.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the [MIT License](LICENSE).

## Maintainer

**Ashish Nanda** — [github.com/ashish1207kh](https://github.com/ashish1207kh)

If SentinelForge is helpful for your security engineering learning or SOC workflow, consider starring the repository and following [@ashish1207kh](https://github.com/ashish1207kh) for more open-source defensive security projects.
