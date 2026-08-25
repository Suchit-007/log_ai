# ULPF — Universal Log Pre-processing Framework

> Enterprise-grade, AI-powered log intelligence platform for cybersecurity operations.

## Quick Start

### Option 1: Docker (Recommended)
```bash
docker-compose up --build
```
Open http://localhost:8000

### Option 2: Local Setup
```bash
# Install dependencies
cd backend && pip install -r requirements.txt

# Start the server
python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

### Option 3: Demo Script
```bash
bash scripts/run_demo.sh
```

## Features

- **Multi-format Ingestion**: Syslog, JSON, CSV, REST API — auto-detected
- **Unified Schema**: OCSF-inspired normalization across all sources
- **ML Anomaly Detection**: Isolation Forest + rule-based ensemble
- **Threat Scoring**: 0-100 composite threat impact score
- **XAI Explanations**: Plain-English alert explanations
- **Blockchain Audit Trail**: Merkle tree hash chain for tamper-proof logs
- **MITRE ATT&CK Mapping**: Every detection maps to a technique
- **Auto-Mitigation**: YAML rules engine with automated responses
- **Real-time Dashboard**: Threat map, alerts, compliance view

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/ingest` | Ingest a single log event |
| POST | `/api/v1/ingest/batch` | Ingest multiple events |
| GET | `/api/v1/events` | List events with filters |
| GET | `/api/v1/events/{id}` | Get event details |
| GET | `/api/v1/dashboard` | Dashboard aggregated data |
| GET | `/api/v1/dashboard/time-series` | Time series data |
| GET | `/health` | Health check |

## Example: Ingest a Log

```bash
curl -X POST http://localhost:8000/api/v1/ingest \
  -H "Content-Type: application/json" \
  -d '{"raw_data": "<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.42/52341 dst inside:10.0.1.5/443", "source_name": "fw-core-01"}'
```

## Architecture

See [docs/ulpf-architecture.html](docs/ulpf-architecture.html) for the full architecture document.

## Tech Stack

- **Backend**: Python 3.11+, FastAPI, SQLAlchemy, scikit-learn
- **Storage**: SQLite (prototype) / PostgreSQL + TimescaleDB (production)
- **ML**: Isolation Forest, rule-based ensemble
- **Blockchain**: Merkle tree, SHA-256 hash chain
- **Frontend**: Vanilla JS dashboard
- **Deploy**: Docker Compose, Kubernetes ready

## License

MIT
