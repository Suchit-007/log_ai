"""API integration tests."""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))

import pytest
from httpx import AsyncClient, ASGITransport
from main import app
from storage.database import init_db

transport = ASGITransport(app=app)


@pytest.mark.asyncio
async def test_health():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/health")
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "healthy"
        assert data["service"] == "ULPF"


@pytest.mark.asyncio
async def test_ingest_syslog_firewall():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/api/v1/ingest", json={
            "raw_data": '<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.42/52341 dst inside:10.0.1.5/443 by access-group outside_acl',
            "source_name": "fw-core-01"
        })
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "ingested"
        assert data["id"] is not None
        assert "threat_score" in data
        assert "mitre_technique" in data
        assert "event_hash" in data


@pytest.mark.asyncio
async def test_ingest_ssh_failure():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/api/v1/ingest", json={
            "raw_data": '<134>Aug 23 10:20:32 srv-web-01 sshd[1234]: Failed password for admin from 198.51.100.17 port 42341 ssh2',
            "source_name": "srv-web-01"
        })
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "ingested"
        assert data["threat_score"] >= 40
        assert "auth_failure" in data["anomaly_flags"]


@pytest.mark.asyncio
async def test_ingest_json():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/api/v1/ingest", json={
            "raw_data": '{"eventVersion":"1.05","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","sourceIPAddress":"45.33.32.1","userIdentity":{"type":"IAMUser"}}',
            "source_name": "aws-cloudtrail"
        })
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "ingested"


@pytest.mark.asyncio
async def test_ingest_invalid_format():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/api/v1/ingest", json={
            "raw_data": "this is not a valid log format at all",
            "source_name": "test"
        })
        assert r.status_code == 400


@pytest.mark.asyncio
async def test_events_list():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/api/v1/events?limit=10")
        assert r.status_code == 200
        data = r.json()
        assert "events" in data
        assert "total" in data
        assert isinstance(data["events"], list)


@pytest.mark.asyncio
async def test_dashboard():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/api/v1/dashboard")
        assert r.status_code == 200
        data = r.json()
        assert "threat_stats" in data
        assert "by_category" in data
        assert "by_source" in data
        assert "audit_chain" in data
        assert "total" in data["threat_stats"]


@pytest.mark.asyncio
async def test_batch_ingest():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/api/v1/ingest/batch", json={
            "events": [
                {"raw_data": '<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.42/52341 dst inside:10.0.1.5/443', "source_name": "fw-core-01"},
                {"raw_data": '<134>Aug 23 10:20:32 srv-web-01 sshd[1234]: Failed password for admin from 198.51.100.17 port 42341 ssh2', "source_name": "srv-web-01"},
            ]
        })
        assert r.status_code == 200
        data = r.json()
        assert data["ingested"] >= 1


@pytest.mark.asyncio
async def test_dashboard_after_ingest():
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/api/v1/dashboard")
        assert r.status_code == 200
        data = r.json()
        assert data["threat_stats"]["total"] > 0
