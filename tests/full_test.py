"""Full test suite — starts server, runs tests, reports results."""
import subprocess
import time
import sys
import os
import signal

BACKEND = os.path.join(os.path.dirname(__file__), '..', 'backend')
RESULTS = {"passed": 0, "failed": 0, "tests": []}

def log(msg, status="INFO"):
    icons = {"PASS": "[PASS]", "FAIL": "[FAIL]", "INFO": "[....]"}
    print(f"  {icons.get(status, '[....]')} {msg}")

def run_test(name, func):
    try:
        func()
        RESULTS["passed"] += 1
        RESULTS["tests"].append({"name": name, "status": "PASS"})
        log(name, "PASS")
    except Exception as e:
        RESULTS["failed"] += 1
        RESULTS["tests"].append({"name": name, "status": "FAIL", "error": str(e)})
        log(f"{name}: {e}", "FAIL")

import httpx
BASE = "http://127.0.0.1:8000"

# ===== TESTS =====
def test_health():
    r = httpx.get(f"{BASE}/health")
    assert r.status_code == 200 and r.json()["status"] == "healthy"

def test_ingest_firewall():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={"raw_data": '<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.42/52341 dst inside:10.0.1.5/443 by access-group outside_acl', "source_name": "fw-core-01"})
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "ingested"
    assert d["mitre_technique"] is not None
    assert d["event_hash"] is not None
    log(f"score={d['threat_score']}, MITRE={d['mitre_technique']}")

def test_ingest_ssh_failure():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={"raw_data": '<134>Aug 23 10:20:32 srv-web-01 sshd[1234]: Failed password for admin from 198.51.100.17 port 42341 ssh2', "source_name": "srv-web-01"})
    d = r.json()
    assert d["threat_score"] >= 40
    assert "auth_failure" in d["anomaly_flags"]
    assert d["mitre_technique"] == "T1110"
    log(f"score={d['threat_score']}, flags={d['anomaly_flags']}")

def test_ingest_json():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={"raw_data": '{"eventVersion":"1.05","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","sourceIPAddress":"45.33.32.1","userIdentity":{"type":"IAMUser"}}', "source_name": "aws"})
    assert r.status_code == 200 and r.json()["status"] == "ingested"
    log(f"score={r.json()['threat_score']}")

def test_ingest_nginx():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={"raw_data": '10.0.0.1 - - [23/Aug/2024:10:15:32 +0000] "GET /api/users HTTP/1.1" 200 1234 "-" "Mozilla/5.0"', "source_name": "nginx"})
    assert r.status_code == 200 and r.json()["status"] == "ingested"
    log(f"score={r.json()['threat_score']}")

def test_ingest_windows():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={"raw_data": 'EventID=4625 User=admin SourceIP=192.168.1.100', "source_name": "windows"})
    assert r.status_code == 200 and r.json()["status"] == "ingested"
    log(f"score={r.json()['threat_score']}")

def test_ingest_invalid():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={"raw_data": "garbage data", "source_name": "test"})
    assert r.status_code == 400

def test_events_list():
    r = httpx.get(f"{BASE}/api/v1/events?limit=10")
    d = r.json()
    assert d["total"] > 0
    log(f"total={d['total']}")

def test_dashboard():
    r = httpx.get(f"{BASE}/api/v1/dashboard")
    d = r.json()
    ts = d["threat_stats"]
    assert ts["total"] > 0
    log(f"total={ts['total']}, high={ts['high']}, med={ts['medium']}, chain={d['audit_chain']['total_blocks']} blocks")

def test_batch():
    r = httpx.post(f"{BASE}/api/v1/ingest/batch", json={"events": [
        {"raw_data": '<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.99/52341 dst inside:10.0.1.5/443', "source_name": "fw"},
        {"raw_data": '<134>Aug 23 10:20:32 srv sshd[9999]: Failed password for root from 45.33.32.1 port 33333 ssh2', "source_name": "srv"},
    ]})
    assert r.json()["ingested"] >= 1
    log(f"ingested={r.json()['ingested']}")

def test_rapid_fire():
    ok = sum(1 for i in range(20) if httpx.post(f"{BASE}/api/v1/ingest", json={"raw_data": f'<134>Aug 23 10:{i:02d}:32 fw %ASA-4-106023: Deny tcp src outside:203.0.113.{i}/52341 dst inside:10.0.1.5/443', "source_name": "fw"}).status_code == 200)
    assert ok == 20
    log(f"{ok}/20 ingested")

def test_sql_injection():
    r = httpx.post(f"{BASE}/api/v1/ingest", json={"raw_data": "<134>admin' OR 1=1 --", "source_name": "hack"})
    assert r.status_code in [200, 400]

def test_api_docs():
    r = httpx.get(f"{BASE}/docs")
    assert r.status_code == 200

def test_final():
    r = httpx.get(f"{BASE}/api/v1/dashboard")
    ts = r.json()["threat_stats"]
    log(f"FINAL: {ts['total']} events | {ts['high']} high | {ts['medium']} medium | {ts['low']+ts['clean']} clean")
    log(f"Chain: {r.json()['audit_chain']['total_blocks']} blocks, valid={r.json()['audit_chain']['is_valid']}")

# ===== MAIN =====
if __name__ == "__main__":
    print("=" * 60)
    print("   ULPF FULL TEST SUITE")
    print("=" * 60)

    # Start server
    print("\n[....] Starting server...")
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "main:app", "--port", "8000"],
        cwd=BACKEND, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(12)

    try:
        print("\n--- 1. CORE API TESTS ---")
        run_test("Health Check", test_health)
        run_test("Ingest: Firewall Deny", test_ingest_firewall)
        run_test("Ingest: SSH Failure", test_ingest_ssh_failure)
        run_test("Ingest: JSON/AWS", test_ingest_json)
        run_test("Ingest: Nginx", test_ingest_nginx)
        run_test("Ingest: Windows Event", test_ingest_windows)
        run_test("Ingest: Invalid Format", test_ingest_invalid)
        run_test("Events List", test_events_list)
        run_test("Dashboard", test_dashboard)
        run_test("Batch Ingest", test_batch)

        print("\n--- 2. STRESS TEST ---")
        run_test("Rapid Fire (20 events)", test_rapid_fire)

        print("\n--- 3. SECURITY TESTS ---")
        run_test("SQL Injection Attempt", test_sql_injection)
        run_test("API Docs Accessible", test_api_docs)

        print("\n--- 4. FINAL STATE ---")
        run_test("Final Dashboard", test_final)

    finally:
        server.terminate()
        server.wait()

    print("\n" + "=" * 60)
    total = RESULTS["passed"] + RESULTS["failed"]
    if RESULTS["failed"] == 0:
        print(f"   ALL {total} TESTS PASSED!")
    else:
        print(f"   {RESULTS['passed']}/{total} passed, {RESULTS['failed']} FAILED")
        for t in RESULTS["tests"]:
            if t["status"] == "FAIL":
                print(f"   FAIL: {t['name']}: {t.get('error','')}")
    print("=" * 60)
    sys.exit(0 if RESULTS["failed"] == 0 else 1)
