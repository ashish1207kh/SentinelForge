# Contributing to SentinelForge

Contributions are welcome! Good first contributions include:

- Additional synthetic log fixtures (JSON, CSV, Syslog)
- New defensive correlation rules mapped to MITRE ATT&CK
- Edge-case unit tests for log normalization and report export
- Accessibility and responsive UI improvements

## Workflow

1. Fork the repository and create a feature branch from `main`.
2. Run backend tests (`pytest -v` in `backend/`) and frontend build (`npm run build` in `frontend/`).
3. Submit a pull request explaining the defensive use case and test coverage.
