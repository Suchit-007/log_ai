# ULFP — Universal Log Pre-processing Framework
## Architecture Document (2 Pages)

---

### Problem

Enterprise environments generate billions of daily events from dozens of source types (Syslog, JSON, XML, CSV, CEF, LEEF, proprietary formats). Security teams spend months building source-specific parsers. Existing SIEM tools (Splunk: $150–225/GB/day) are prohibitively expensive for Indian government agencies. CERT-In mandates compliance that most organizations cannot prove.

**ULFP** is a Made-in-India, CERT-In-native, air-gappable log intelligence platform that ingests, normalizes, and analyzes logs from any source — turning heterogeneous data into unified, analytics-ready, tamper-proof intelligence.

---

### Architecture — Nine Layers

```
┌─────────────────────────────────────────────────────────────────┐
│                    DATA SOURCES (Any Format)                     │
│   Syslog · REST API · Kafka · SNMP · NetFlow · AWS · Azure     │
└──────────────────────────┬──────────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────────┐
│  L1: INGESTION ENGINE                                           │
│  Multi-protocol gateway · Auto-format detection · 50+ parsers  │
│  Plugin SDK · Backpressure handling · Zero data loss            │
└──────────────────────────┬──────────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────────┐
│  L2: NORMALIZATION ENGINE                                       │
│  OCSF-inspired schema · Raw event preservation · Enrichment    │
│  GeoIP · WHOIS · Threat intel · Schema versioning              │
└──────────────────────────┬──────────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────────┐
│  L3: STORAGE TIER                                               │
│  TimescaleDB · Hot/Warm/Cold tiering · Bloom filter indexes    │
│  Auto-retention · SQL-compatible · Billion-row queries         │
└──────────────────────────┬──────────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────────┐
│  L4: DETECTION & INTELLIGENCE                                   │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐          │
│  │ Isolation    │  │ LSTM         │  │ Random       │          │
│  │ Forest       │  │ Autoencoder  │  │ Forest       │          │
│  └──────────────┘  └──────────────┘  └──────────────┘          │
│  Ensemble voting · Threat Score (0-100) · MITRE ATT&CK mapping │
│  Complex Event Processing · Sigma-format rules                  │
├─────────────────────────────────────────────────────────────────┤
│  L4b: EXPLAINABLE AI (XAI)                                      │
│  Feature importance · Plain-English alerts · Confidence scores  │
├─────────────────────────────────────────────────────────────────┤
│  L5: BLOCKCHAIN AUDIT TRAIL                                     │
│  Merkle tree · SHA-256 hashing · Tamper detection · Compliance  │
├─────────────────────────────────────────────────────────────────┤
│  L6: COMPLIANCE & REPORTING                                     │
│  CERT-In · PCI-DSS · ISO 27001 · SOC 2 · Auto PDF/CSV export  │
├─────────────────────────────────────────────────────────────────┤
│  L7: PROACTIVE DEFENSE (SOAR-lite)                              │
│  Auto-mitigation · IP throttling · Webhooks · Incident timeline │
├─────────────────────────────────────────────────────────────────┤
│  L8: DASHBOARD & VISUALIZATION                                  │
│  Threat map · MITRE matrix · Role-based views · Query builder   │
├─────────────────────────────────────────────────────────────────┤
│  L9: DEPLOYMENT & OPERATIONS                                    │
│  Docker Compose · Helm charts · Air-gapped · Multi-tenant · HA  │
└─────────────────────────────────────────────────────────────────┘
```

---

### Data Flow

```
Ingest → Auto-Detect → Parse → Normalize → Store → ML Detect →
Threat Score → MITRE Map → XAI Explain → Hash Chain → Alert → Dashboard
```

**Example:** Cisco ASA syslog arrives → auto-detected as Syslog → parsed → fields normalized to `source.ip`, `event.category`, etc. → stored in TimescaleDB → Isolation Forest detects 3σ deviation → score: 78/100 → mapped to MITRE T1190 → XAI explains in plain English → event hashed and chained → alert pushed to SOC dashboard + firewall API for IP block.

---

### Technology Stack

| Layer | Technology | Why |
|-------|-----------|-----|
| Backend | Python, FastAPI, Pydantic | Async performance, type safety |
| Storage | PostgreSQL + TimescaleDB | Time-series optimization, SQL |
| ML | scikit-learn, PyTorch, SHAP | Ensemble models, explainability |
| Blockchain | Merkle tree, SHA-256 | Efficient batch verification |
| Frontend | React, D3.js, WebSocket | Real-time visualization |
| Deploy | Docker, Kubernetes, Helm | Portability, scalability |

---

### Commercial Viability

**Market:** $12B SIEM market, 11.5% CAGR. Indian govt mandated to deploy SOC infrastructure.

| Tier | Price | Target |
|------|-------|--------|
| Community | Free (OSS) | Startups, colleges |
| Professional | ₹5–15L/yr | PSUs, state govt |
| Enterprise | ₹25–75L/yr | Central govt, defense |

**Channels:** GEM Portal, MeitY empanelment, CERT-In partnership, Smart City tenders.

**Competitive edge:** 10–50x cheaper than Splunk · Made in India · Air-gappable · CERT-In native · Open source core.

---

*ULPF — Universal Log Pre-processing Framework | SIH 2026*
