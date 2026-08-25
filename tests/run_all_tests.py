"""ULPF Full Test Suite — runs all tests and reports results."""
import subprocess
import time
import sys
import os
import json

BACKEND_DIR = os.path.join(os.path.dirname(__file__), '..', 'backend')
RESULTS = {"passed": 0, "failed": 0, "tests": []}

def log(msg, status="INFO"):
    colors = {"PASS": "\033[92m", "FAIL": "\033[91m", "INFO": "\033[93m", "RESET": "\033[0m"}
    print(f"{colors.get(status, '')}{status}: {msg}{colors['RESET']}")

def run_test(name, func):
    try:
        func()
        RESULTS["passed"] += 1
        RESULTS["tests"].append({"name": name, "status": "PASS"})
        log(f"{name}", "PASS")
    except Exception as e:
        RESULTS["failed"] += 1
        RESULTS["tests"].append({"name": name, "status": "FAIL", "error": str(e)})
        log(f"{name}: {e}", "FAIL")

import httpx
BASE = "http://127.0.0.1:8000"

# ===== TEST FUNCTIONS =====

def test_health():
    r = httpx.get(f"{BASE}/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"

def test_ingest_firewall():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={
        "raw_data": '<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.42/52341 dst inside:10.0.1.5/443 by access-group outside_acl',
        "source_name": "fw-core-01"
    })
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "ingested"
    assert d["threat_score"] >= 0
    assert d["mitre_technique"] is not None
    assert d["event_hash"] is not None
    log(f"  Firewall: score={d['threat_score']}, MITRE={d['mitre_technique']}, hash={d['event_hash'][:16]}...")

def test_ingest_ssh_failure():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={
        "raw_data": '<134>Aug 23 10:20:32 srv-web-01 sshd[1234]: Failed password for admin from 198.51.100.17 port 42341 ssh2',
        "source_name": "srv-web-01"
    })
    assert r.status_code == 200
    d = r.json()
    assert d["threat_score"] >= 40, f"Expected score >= 40, got {d['threat_score']}"
    assert "auth_failure" in d["anomaly_flags"]
    assert d["mitre_technique"] == "T1110"
    log(f"  SSH Fail: score={d['threat_score']}, flags={d['anomaly_flags']}, MITRE={d['mitre_technique']}")

def test_ingest_json():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={
        "raw_data": '{"eventVersion":"1.05","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","sourceIPAddress":"45.33.32.1","userIdentity":{"type":"IAMUser"}}',
        "source_name": "aws-cloudtrail"
    })
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "ingested"
    log(f"  JSON/AWS: score={d['threat_score']}, MITRE={d['mitre_technique']}")

def test_ingest_nginx():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={
        "raw_data": '10.0.0.1 - - [23/Aug/2024:10:15:32 +0000] "GET /api/users HTTP/1.1" 200 1234 "-" "Mozilla/5.0"',
        "source_name": "nginx"
    })
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "ingested"
    log(f"  Nginx: score={d['threat_score']}")

def test_ingest_windows():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={
        "raw_data": 'EventID=4625 User=admin SourceIP=192.168.1.100',
        "source_name": "windows"
    })
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "ingested"
    log(f"  Windows: score={d['threat_score']}, MITRE={d['mitre_technique']}")

def test_ingest_invalid():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={
        "raw_data": "totally invalid garbage",
        "source_name": "test"
    })
    assert r.status_code == 400
    log(f"  Invalid: returned 400 as expected")

def test_events_list():
    r = httpx.get(f"{BASE}/api/v1/events?limit=10")
    assert r.status_code == 200
    d = r.json()
    assert "events" in d
    assert "total" in d
    assert d["total"] > 0
    log(f"  Events: {d['total']} total, showing {len(d['events'])}")

def test_dashboard():
    r = httpx.get(f"{BASE}/api/v1/dashboard")
    assert r.status_code == 200
    d = r.json()
    assert "threat_stats" in d
    assert "by_category" in d
    assert "by_source" in d
    assert "audit_chain" in d
    ts = d["threat_stats"]
    log(f"  Dashboard: total={ts['total']}, high={ts['high']}, medium={ts['medium']}, low={ts['low']}, clean={ts['clean']}")
    log(f"  Sources: {d['by_source']}")
    log(f"  Categories: {d['by_category']}")
    log(f"  Audit chain: {d['audit_chain']['total_blocks']} blocks, valid={d['audit_chain']['is_valid']}")

def test_batch_ingest():
    r = httpx.post(f"{BASE}/api/v1/ingest/batch", json={
        "events": [
            {"raw_data": '<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.99/52341 dst inside:10.0.1.5/443', "source_name": "fw-core-01"},
            {"raw_data": '<134>Aug 23 10:20:32 srv-web-01 sshd[9999]: Failed password for root from 45.33.32.1 port 33333 ssh2', "source_name": "srv-web-01"},
        ]
    })
    assert r.status_code == 200
    d = r.json()
    assert d["ingested"] >= 1
    log(f"  Batch: ingested={d['ingested']}, failed={d['failed']}")

def test_rapid_fire():
    count = 0
    for i in range(20):
        r = httpx.post(f"{BASE}/api/v1/ingest", json={
            "raw_data": f'<134>Aug 23 10:{i:02d}:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.{i}/52341 dst inside:10.0.1.5/443',
            "source_name": "fw-core-01"
        })
        if r.status_code == 200:
            count += 1
    assert count == 20, f"Expected 20, got {count}"
    log(f"  Rapid fire: {count}/20 ingested successfully")

def test_sql_injection():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={
        "raw_data": "<134>test admin' OR 1=1 --",
        "source_name": "hack"
    })
    # Should return 400 (can't parse) or 200 (parsed as benign)
    assert r.status_code in [200, 400]
    log(f"  SQL injection: returned {r.status_code} (safe)")

def test_oversized_payload():
    big_data = "A" * 50000
    r = httpx.post(f"{BASE}/api/v1/ingest", json={
        "raw_data": big_data,
        "source_name": "test"
    })
    assert r.status_code in [200, 400, 413, 422]
    log(f"  Oversized payload: returned {r.status_code} (safe)")

def test_api_docs():
    r = httpx.get(f"{BASE}/docs")
    assert r.status_code == 200
    assert "swagger" in r.text.lower() or "openapi" in r.text.lower()
    log(f"  API docs: accessible")

def test_final_dashboard():
    r = httpx.get(f"{BASE}/api/v1/dashboard")
    d = r.json()
    ts = d["threat_stats"]
    log(f"  FINAL STATE: {ts['total']} events | {ts['high']} high | {ts['medium']} medium | {ts['low']} low | {ts['clean']} clean")
    log(f"  Chain: {d['audit_chain']['total_blocks']} blocks, {d['audit_chain']['total_events']} events in chain")
    assert ts["total"] > 0

# ===== MAIN =====

if __name__ == "__main__":
    print("=" * 60)
    print("ULPF FULL TEST SUITE")
    print("=" * 60)

    print("\n--- SECTION 1: Core API Tests ---")
    run_test("Health Check", test_health)
    run_test("Ingest: Firewall Deny", test_ingest_firewall)
    run_test("Ingest: SSH Failure", test_ingest_ssh_failure)
    run_test("Ingest: JSON/AWS", test_ingest_json)
    run_test("Ingest: Nginx", test_ingest_nginx)
    run_test("Ingest: Windows Event", test_ingest_windows)
    run_test("Ingest: Invalid Format", test_ingest_invalid)
    run_test("Events List", test_events_list)
    run_test("Dashboard", test_dashboard)
    run_test("Batch Ingest", test_batch_ingest)

    print("\n--- SECTION 2: Stress Tests ---")
    run_test("Rapid Fire (20 events)", test_rapid_fire)

    print("\n--- SECTION 3: Security Tests ---")
    run_test("SQL Injection Attempt", test_sql_injection)
    run_test("Oversized Payload", test_oversized_payload)

    print("\n--- SECTION 4: UI & Docs ---")
    run_test("API Docs Accessible", test_api_docs)

    print("\n--- SECTION 5: Final State ---")
    run_test("Final Dashboard State", test_final_dashboard)

    print("\n" + "=" * 60)
    total = RESULTS["passed"] + RESULTS["failed"]
    print(f"RESULTS: {RESULTS['passed']}/{total} passed, {RESULTS['failed']} failed")
    print("=" * 60)

    if RESULTS["failed"] > 0:
        print("\nFAILED TESTS:")
        for t in RESULTS["tests"]:
            if t["status"] == "FAIL":
                print(f"  - {t['name']}: {t.get('error', 'unknown')}")

    sys.exit(0 if RESULTS["failed"] == 0 else 1)
