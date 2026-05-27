# MiniOutscan

A self-hosted vulnerability management backend inspired by [Outpost24 Outscan](https://outscan.outpost24.com).
Built with **FastAPI**, **Celery**, **PostgreSQL**, and **OWASP ZAP**.

---

## Features

| Module | Description |
|---|---|
| **NetSec** | Nmap-based host discovery, port scan, service/OS fingerprinting |
| **AppSec** | OWASP ZAP active scan — OWASP Top 10 (SQLi, XSS, CSRF…) |
| **Agent** | Lightweight Python agent for endpoint patch/software collection |
| **SLS** | Scanning-Less Scanning — daily CVE feed matching against known assets |
| **PCI DSS** | Full PCI DSS v4.0.1 compliance scanner (Req 1,2,4,6,7,8,11) |
| **Scoring** | Risk score = f(CVSS × NVD, EPSS × FIRST.org, asset criticality) |
| **Reporting** | Export to PDF (ReportLab), Excel (openpyxl), XML (lxml) |
| **Notifications** | Email (aiosmtplib) + Slack webhook |
| **Auth** | JWT access/refresh tokens, roles: admin / analyst / readonly |

---

## Quick Start

### 1. Clone and configure

```bash
git clone https://github.com/your-org/minioutscan
cd minioutscan
cp .env.example .env
# Edit .env with your SMTP, Slack, NVD API key, etc.
```

### 2. Start services

```bash
# Core services (API, worker, beat, DB, Redis)
docker compose up -d

# With OWASP ZAP for web scanning
docker compose --profile appsec up -d
```

### 3. Run database migrations

```bash
docker compose exec api alembic upgrade head
```

### 4. Create first admin user

```bash
docker compose exec api python -c "
import asyncio
from api.dependencies import AsyncSessionLocal
from models.user import User, UserRole
from api.routes.auth import hash_password

async def create_admin():
    async with AsyncSessionLocal() as db:
        user = User(
            email='admin@example.com',
            hashed_password=hash_password('changeme123!'),
            full_name='Admin',
            role=UserRole.ADMIN,
        )
        db.add(user)
        await db.commit()
        print('Admin user created.')

asyncio.run(create_admin())
"
```

### 5. Login and get tokens

```bash
curl -X POST http://localhost:8000/auth/login \
  -F "username=admin@example.com" \
  -F "password=changeme123!"
```

---

## API Reference

### Auth

| Method | Endpoint | Description |
|---|---|---|
| POST | `/auth/login` | Login → access + refresh token |
| POST | `/auth/refresh` | Refresh access token |
| GET | `/auth/me` | Profil utilisateur + rôle (JWT requis) |

### Assets

| Method | Endpoint | Description |
|---|---|---|
| GET | `/assets` | List assets (filter by criticality, CDE) |
| POST | `/assets` | Create asset |
| PUT | `/assets/{id}` | Update asset |
| DELETE | `/assets/{id}` | Delete asset |
| GET | `/assets/groups` | List asset groups |
| POST | `/assets/groups` | Create asset group |

### Scans

| Method | Endpoint | Description |
|---|---|---|
| POST | `/scans` | Launch scan (netsec/appsec/pci/agent) |
| GET | `/scans` | List all scans |
| GET | `/scans/{id}` | Scan detail |
| DELETE | `/scans/{id}` | Cancel scan |
| GET | `/scans/{id}/status` | Real-time SSE status stream |

**Example: Launch a NetSec scan**
```bash
curl -X POST http://localhost:8000/scans \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"scan_type": "netsec", "targets": ["192.168.1.0/24"]}'
```

### Vulnerabilities

| Method | Endpoint | Description |
|---|---|---|
| GET | `/vulnerabilities` | List (filter by severity, status, CVE, min_cvss) |
| GET | `/vulnerabilities/{id}` | Detail |
| PATCH | `/vulnerabilities/{id}/status` | Update status (fixed/accepted/false_positive) |

### PCI DSS

| Method | Endpoint | Description |
|---|---|---|
| POST | `/pci/scans` | Launch PCI DSS v4.0.1 scan |
| GET | `/pci/scans/{id}` | Results with per-requirement summary |
| POST | `/pci/scans/{id}/findings/{fid}/dispute` | Dispute a finding |
| GET | `/pci/requirements` | List all 12 PCI DSS requirements |
| GET | `/pci/scans/{id}/report/pdf` | Download PCI compliance PDF |

### Reports

| Method | Endpoint | Description |
|---|---|---|
| GET | `/reports/{scan_id}/pdf` | PDF report |
| GET | `/reports/{scan_id}/excel` | Excel workbook (4 sheets) |
| GET | `/reports/{scan_id}/xml` | Structured XML |

### Dashboard

| Method | Endpoint | Description |
|---|---|---|
| GET | `/dashboard` | Global stats: asset count, severity breakdown, PCI status, top-10 vulns |

### Agent

| Method | Endpoint | Description |
|---|---|---|
| POST | `/agent/report` | Receive agent endpoint report (X-Agent-Secret header) |

---

## Risk Scoring Formula

```
score = (CVSS_normalised × 0.5 + EPSS × 0.5) × asset_weight × 10

asset_weight:
  CRITICAL = 1.5
  HIGH     = 1.2
  MEDIUM   = 1.0
  LOW      = 0.7

Severity thresholds (0–100):
  CRITICAL ≥ 80
  HIGH     ≥ 60
  MEDIUM   ≥ 40
  LOW      ≥ 20
  INFO     < 20
```

CVSS data is fetched from the **NVD API v2** (free, optional API key for higher rate limits).  
EPSS data is fetched from the **FIRST.org EPSS API** (free, no key required).

---

## PCI DSS v4.0.1 Coverage

| Req | Title | Checks |
|---|---|---|
| 1 | Network Security Controls | Unnecessary open ports in CDE |
| 2 | Secure Configurations | Insecure protocols (Telnet, FTP, SNMP), default credentials |
| 4 | Cryptography in Transit | TLS < 1.2, expired/expiring certificates, HTTP without HTTPS |
| 6 | Secure Development | ZAP alerts (SQLi, XSS, CSRF), missing HTTP security headers |
| 7 | Restrict Access | Admin interfaces exposed (SSH, RDP, WinRM) |
| 8 | Identity & Authentication | SSHv1 detection, weak auth |
| 11 | Regular Testing | CVEs with CVSS ≥ threshold unpatched |

A single FAIL finding makes the overall scan result **FAIL**.  
Findings can be **disputed** (false positive + justification) by analysts.

---

## Endpoint Agent

Install the agent on managed endpoints:

```bash
pip install httpx psutil schedule
python agent/endpoint_agent.py \
  --api-url https://minioutscan.internal \
  --secret $AGENT_SECRET \
  --interval 86400
```

The agent collects:
- Installed software (dpkg/rpm/Windows registry)
- Missing Windows patches (WMI)
- Active services (systemd)
- Local user accounts

---

## Project Structure

```
minioutscan/
├── api/                  FastAPI app + routes
│   └── routes/           auth, assets, scans, vulns, pci, reports, dashboard
├── scanner/              nmap, ZAP, SLS, agent processor
├── pci/                  PCI DSS checks, scanner, report
├── scoring/              NVD + EPSS clients, risk scorer
├── models/               SQLAlchemy ORM models
├── tasks/                Celery tasks (scan, pci, sls)
├── reporting/            PDF, Excel, XML generators
├── notifications/        Email + Slack
├── agent/                Endpoint agent
├── alembic/              DB migrations
├── config.py             Pydantic settings
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

---

## Development

```bash
# Run tests
pytest tests/ -v

# Generate new migration
docker compose exec api alembic revision --autogenerate -m "description"

# Apply migrations
docker compose exec api alembic upgrade head

# Monitor Celery tasks
docker compose exec worker celery -A tasks.celery_app.celery_app inspect active
```

---

## License

MIT
