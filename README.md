# iSecNet EYE Pro
**AI-Powered Automated VAPT & Security Visibility Platform**

---

## Architecture

```
┌─────────────┐    ┌──────────────┐    ┌─────────────────────────────────┐
│  React +    │◄──►│  FastAPI     │◄──►│  Celery Workers                 │
│  TypeScript │    │  Backend     │    │  (Nmap · OpenVAS · ZAP ·        │
│  Tailwind   │    │  + WebSocket │    │   SSLyze · Wazuh)               │
└─────────────┘    └──────┬───────┘    └─────────────────────────────────┘
                          │
              ┌───────────┼───────────┐
              ▼           ▼           ▼
         PostgreSQL     Redis       Gemini AI
         (data)        (queue)     (fix advice)
```

## Quick Start

### 1. Prerequisites
- Docker Desktop installed and running
- Git

### 2. Clone & configure
```bash
git clone <your-repo>
cd isecnet-eye-pro
cp .env.example .env
# Edit .env — set GEMINI_API_KEY, SMTP credentials, Slack webhook
```

### 3. Launch everything
```bash
docker-compose up --build
```

| Service     | URL                        |
|-------------|----------------------------|
| Frontend    | http://localhost:3000      |
| Backend API | http://localhost:8000      |
| API Docs    | http://localhost:8000/docs |
| ZAP         | http://localhost:8080      |

### 4. Create your first admin account
Visit http://localhost:3000/register

---

## What Each Service Does

| Service          | Role                                                    |
|------------------|---------------------------------------------------------|
| `backend`        | FastAPI REST API + WebSocket server                     |
| `celery_worker`  | Runs actual scans (Nmap, ZAP, SSLyze, OpenVAS, Wazuh) |
| `celery_beat`    | Triggers scheduled scans & cert expiry checks daily    |
| `zap`            | OWASP ZAP headless container for web app scanning       |
| `frontend`       | React dashboard                                         |
| `db`             | PostgreSQL — all scan data, vulns, reports              |
| `redis`          | Celery broker + result backend                          |

---

## 5 Security Engines

### 1. Nmap — Network Discovery
- Scans IP/CIDR/domain for open ports
- Detects dangerous ports (RDP 3389, SMB 445, Telnet 23...)
- OS & service version fingerprinting

### 2. OWASP ZAP — Web App Scanner
- Spider + active scan for OWASP Top 10
- Detects SQL Injection, XSS, broken auth, CSRF...
- Proof-of-concept evidence per finding

### 3. SSLyze — SSL/TLS Checker
- Certificate expiry monitoring (alerts at 30 days)
- Weak cipher/protocol detection (SSLv2, TLS 1.0/1.1)
- Maps findings to RBI/SEBI/DPDP/IRDAI requirements

### 4. OpenVAS/GVM — CVE Scanner
- Deep CVE assessment from 50,000+ NVT database
- CVSS-scored findings with remediation guidance
- Requires GVM installation (see docs below)

### 5. Wazuh — Continuous Threat Detection
- Real-time agent-based monitoring on servers
- File integrity, login anomalies, malware detection
- Requires Wazuh agent installation on target servers

---

## Optional Integrations

### OpenVAS (GVM) Setup
```bash
# On Ubuntu/Debian
sudo apt install gvm
sudo gvm-setup
sudo gvm-start
# Default credentials: admin/admin
# Configure in .env: GVM_HOST, GVM_USER, GVM_PASSWORD
```

### Wazuh Agent (on target servers)
```bash
# Install Wazuh agent on monitored servers
curl -so wazuh-agent.deb https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/...
dpkg -i ./wazuh-agent.deb
# Configure to point to your Wazuh Manager
```

### Gemini AI (for fix recommendations)
1. Go to https://aistudio.google.com/app/apikey
2. Create API key
3. Add to `.env`: `GEMINI_API_KEY=your_key`

---

## API Documentation
Interactive Swagger UI: http://localhost:8000/docs

Key endpoints:
- `POST /api/auth/login` — Get JWT token
- `POST /api/targets/` — Add scan target
- `POST /api/scans/` — Start a scan
- `GET /api/dashboard/overview` — Risk score & summary
- `GET /api/vulnerabilities/` — All findings
- `POST /api/reports/` — Generate PDF report
- `WS /ws/{org_id}` — Real-time alerts

---

## Pricing Plans
| Plan         | Price           | Targets |
|--------------|-----------------|---------|
| Starter      | ₹15,000/month   | Up to 10 |
| Professional | ₹40,000/month   | Up to 50 |
| Enterprise   | ₹1,00,000+/month| Unlimited |

---

## Tech Stack
- **Frontend**: React 18 + TypeScript + Tailwind CSS + Recharts
- **Backend**: Python 3.11 + FastAPI + SQLAlchemy
- **Database**: PostgreSQL 15 + Redis 7
- **Queue**: Celery + Redis
- **AI**: Google Gemini 1.5 Flash
- **Reports**: ReportLab (PDF)
- **Alerts**: WebSocket + SMTP + Slack Webhooks
- **Deployment**: Docker Compose / AWS

---

*iSecNet Solutions Private Limited · ISO 27001:2022 · DPIIT Recognised · Warangal, Telangana*
