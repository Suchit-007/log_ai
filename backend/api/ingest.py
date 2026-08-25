"""Ingestion API endpoints."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from storage.database import get_session
from storage.repository import EventRepository
from ingestion.parsers import auto_detect
from normalization.mapper import mapper
from normalization.schema import UnifiedEvent
from detection.engine import DetectionEngine
from blockchain.chain import hash_chain
from xai.explainer import xai_explainer
from defense.rules_engine import rules_engine
from defense.webhooks import send_webhook
from utils.geoip import enrich_event as geoip_enrich
import uuid
import hashlib
import json
import random
from datetime import datetime

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])

detection_engine = DetectionEngine()
detection_engine.initialize()


class IngestRequest(BaseModel):
    raw_data: str
    source_type: Optional[str] = None
    source_name: Optional[str] = None


class IngestBatchRequest(BaseModel):
    events: list[IngestRequest]


def compute_hash(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


@router.post("")
async def ingest_event(req: IngestRequest, session: AsyncSession = Depends(get_session)):
    """Ingest a single log event."""
    parser = auto_detect(req.raw_data)
    if not parser:
        raise HTTPException(status_code=400, detail="Unable to parse log format")

    parsed = parser.parse(req.raw_data)
    if not parsed:
        raise HTTPException(status_code=400, detail="Failed to parse log data")

    source_type = req.source_type or parser.name
    canonical_fields = mapper.map_fields(parsed, source_type)

    event = UnifiedEvent(
        timestamp=datetime.utcnow(),
        source_ip=canonical_fields.get("source.ip") or parsed.get("src_ip"),
        source_port=canonical_fields.get("source.port") or parsed.get("src_port"),
        source_name=req.source_name or parsed.get("hostname"),
        source_type=source_type,
        dest_ip=canonical_fields.get("dest.ip") or parsed.get("dst_ip"),
        dest_port=canonical_fields.get("dest.port") or parsed.get("dst_port"),
        user_name=canonical_fields.get("user.name") or parsed.get("user"),
        event_category=_categorize_event(parsed),
        event_action=canonical_fields.get("event.action") or parsed.get("action"),
        event_outcome=_determine_outcome(parsed),
        severity=canonical_fields.get("severity") or parsed.get("severity", 0),
        protocol=canonical_fields.get("protocol") or parsed.get("protocol"),
        original_event=parsed,
        raw_format=parser.name,
        raw_source=req.source_name,
    )

    # GeoIP enrichment
    enriched = geoip_enrich({"source_ip": event.source_ip})
    event.geo_country = enriched.get("geo_country")
    event.geo_city = enriched.get("geo_city")
    event.geo_lat = enriched.get("geo_lat")
    event.geo_lon = enriched.get("geo_lon")

    event = detection_engine.analyze_event(event)
    event.event_hash = compute_hash(event.original_event)

    repo = EventRepository(session)
    await repo.save_event(event)
    hash_chain.add_event(event.event_hash)

    explanation = xai_explainer.explain(event)
    rules_result = rules_engine.evaluate(event)

    # Send webhook for high-threat events
    webhook_result = None
    if event.threat_score >= 60:
        webhook_result = send_webhook({
            "id": event.id,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "threat_score": event.threat_score,
            "source_ip": event.source_ip,
            "dest_ip": event.dest_ip,
            "event_action": event.event_action,
            "mitre_technique": event.mitre_technique,
            "mitre_tactic": event.mitre_tactic,
            "anomaly_flags": event.anomaly_flags,
            "xai_explanation": explanation,
        })

    return {
        "id": event.id,
        "status": "ingested",
        "threat_score": event.threat_score,
        "anomaly_flags": event.anomaly_flags,
        "mitre_technique": event.mitre_technique,
        "mitre_tactic": event.mitre_tactic,
        "xai_explanation": explanation,
        "mitigations": rules_result["mitigations"],
        "event_hash": event.event_hash,
        "geo_country": event.geo_country,
        "geo_city": event.geo_city,
        "webhook_sent": webhook_result is not None,
    }


@router.post("/batch")
async def ingest_batch(req: IngestBatchRequest, session: AsyncSession = Depends(get_session)):
    """Ingest a batch of log events."""
    results = []
    for event_req in req.events:
        try:
            result = await ingest_event(event_req, session)
            results.append(result)
        except Exception as e:
            results.append({"error": str(e), "status": "failed"})
    return {"ingested": len([r for r in results if r.get("status") == "ingested"]),
            "failed": len([r for r in results if r.get("status") == "failed"]),
            "results": results}


@router.post("/batch-demo")
async def ingest_demo_batch(session: AsyncSession = Depends(get_session)):
    """Generate and ingest 200 realistic demo events."""
    logs = _generate_demo_logs(200)
    results = []
    for raw in logs:
        try:
            req = IngestRequest(raw_data=raw, source_name="demo-generator")
            result = await ingest_event(req, session)
            results.append(result)
        except Exception:
            pass
    return {"ingested": len(results), "failed": 200 - len(results)}


def _generate_demo_logs(count: int) -> list[str]:
    """Generate realistic mixed-format logs."""
    logs = []
    EXTERNAL_IPS = ["203.0.113.42","198.51.100.17","45.33.32.156","185.220.101.34","104.244.72.115","77.88.8.8"]
    INTERNAL_IPS = ["10.0.1.5","10.0.1.10","10.0.1.15","10.0.2.20","192.168.1.100"]
    HOSTNAMES = ["fw-core-01","srv-web-01","srv-db-01","srv-app-01","srv-mail-01","srv-dc-01"]
    USERS = ["admin","root","jsmith","mwilson","akumar","svc_backup"]
    PORTS = [22,80,443,3306,5432,8080,3389,445]

    for _ in range(count):
        r = random.random()
        now = datetime.now()
        ts = now.strftime("%b %d %H:%M:%S")
        hostname = random.choice(HOSTNAMES)

        if r < 0.30:
            # Firewall deny (external)
            src = random.choice(EXTERNAL_IPS)
            dst = random.choice(INTERNAL_IPS)
            port = random.choice(PORTS)
            proto = random.choice(["tcp","udp"])
            logs.append(f"<134>{ts} {hostname} %ASA-4-106023: Deny {proto} src outside:{src}/{random.randint(1024,65535)} dst inside:{dst}/{port} by access-group outside_acl")
        elif r < 0.50:
            # SSH brute force
            src = random.choice(EXTERNAL_IPS)
            user = random.choice(USERS)
            logs.append(f"<134>{ts} {hostname} sshd[{random.randint(1000,9999)}]: Failed password for {user} from {src} port {random.randint(1024,65535)} ssh2")
        elif r < 0.60:
            # SSH success
            src = random.choice(INTERNAL_IPS)
            user = random.choice(USERS)
            logs.append(f"<134>{ts} {hostname} sshd[{random.randint(1000,9999)}]: Accepted password for {user} from {src} port {random.randint(1024,65535)} ssh2")
        elif r < 0.70:
            # Web request
            src = random.choice(EXTERNAL_IPS + INTERNAL_IPS)
            method = random.choice(["GET","POST","PUT","DELETE"])
            url = random.choice(["/api/v1/users","/login","/admin","/api/v1/data","/health"])
            status = random.choice([200,200,200,404,403,500])
            logs.append(f"<134>{ts} {hostname} apache2[{random.randint(1000,9999)}]: {src} - - \"{method} {url} HTTP/1.1\" {status}")
        elif r < 0.80:
            # AWS CloudTrail
            logs.append(json.dumps({
                "eventVersion":"1.05","eventTime":now.isoformat()+"Z",
                "eventSource":random.choice(["ec2.amazonaws.com","s3.amazonaws.com","iam.amazonaws.com"]),
                "eventName":random.choice(["RunInstances","TerminateInstances","AuthorizeSecurityGroupIngress","CreateKeyPair"]),
                "userIdentity":{"type":"IAMUser","principalId":f"AIDA{random.randint(10000,99999)}"},
                "sourceIPAddress":random.choice(EXTERNAL_IPS),
            }))
        elif r < 0.90:
            # Windows event
            eid = random.choice([4624,4625,4648,4720,4726])
            user = random.choice(USERS)
            src = random.choice(INTERNAL_IPS)
            logs.append(f"<134>{ts} {hostname} WinEventLog[Security]: EventID={eid} User={user} SourceIP={src}")
        else:
            # Docker
            logs.append(json.dumps({
                "log":random.choice(["Container started","Container stopped","OOM killed"]),
                "stream":random.choice(["stdout","stderr"]),
                "time":now.isoformat()+"Z",
                "container":{"name":random.choice(["nginx","redis","postgres","app"]),"id":hashlib.md5(str(random.random()).encode()).hexdigest()[:12]},
            }))
    return logs


def _categorize_event(parsed: dict) -> str:
    action = str(parsed.get("action", "")).lower()
    message = str(parsed.get("message", "")).lower()
    if any(w in action + message for w in ["login", "auth", "password", "credential"]):
        return "authentication"
    if any(w in action + message for w in ["deny", "block", "reject", "drop"]):
        return "network"
    if any(w in action + message for w in ["create", "delete", "modify", "write"]):
        return "system"
    if any(w in action + message for w in ["http", "url", "web", "get", "post"]):
        return "web"
    return "network"


def _determine_outcome(parsed: dict) -> str:
    action = str(parsed.get("action", "")).lower()
    if any(w in action for w in ["deny", "block", "fail", "error", "reject", "denied"]):
        return "failure"
    if any(w in action for w in ["success", "allow", "permit", "accept", "accepted"]):
        return "success"
    return "unknown"
