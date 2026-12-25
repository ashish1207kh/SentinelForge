# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting a Vulnerability

Please do not open a public issue for security vulnerabilities. Report suspected issues privately to the maintainer via GitHub security advisories on https://github.com/ashish1207kh/SentinelForge.

## Defensive Design Notes

- SentinelForge processes local/authorized log inputs only and performs no active scanning or offensive operations.
- Always configure a strong `SECRET_KEY`, database credentials, and restricted `CORS_ORIGINS` before deploying beyond localhost.
- Demo accounts seeded when `SEED_DEMO_DATA=true` are strictly for local evaluation. Disable demo seeding in production deployments.
