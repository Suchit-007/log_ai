"""Playwright integration test — verifies dashboard renders in browser."""
import subprocess
import time
import sys
import os

# Start server
server = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8099"],
    cwd=os.path.join(os.path.dirname(__file__), '..', 'backend'),
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
time.sleep(5)

try:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1400, "height": 900})

        # 1. Load dashboard
        page.goto("http://127.0.0.1:8099/")
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(2000)

        # Take screenshot
        page.screenshot(path=os.path.join(os.path.dirname(__file__), "..", "docs", "dashboard-screenshot.png"), full_page=True)
        print("PASS: Dashboard loaded successfully")

        # 2. Check stats are populated
        total = page.locator("#s-total").inner_text()
        print(f"  Total events: {total}")
        assert int(total) > 0, f"Expected >0 events, got {total}"
        print("PASS: Stats populated")

        # 3. Check alerts section
        alerts = page.locator("#alert-list li").count()
        print(f"  Alerts: {alerts}")

        # 4. Check MITRE grid
        mitre = page.locator("#mitre-grid .mitre-cell").count()
        print(f"  MITRE techniques: {mitre}")

        # 5. Navigate to Events tab
        page.click("text=Events")
        page.wait_for_timeout(1000)
        rows = page.locator("#event-tbody tr").count()
        print(f"  Event table rows: {rows}")
        assert rows > 0, "Expected events in table"
        print("PASS: Events tab works")

        # 6. Navigate to Ingest tab
        page.click("text=Ingest")
        page.wait_for_timeout(500)
        textarea = page.locator("#log-input")
        assert textarea.is_visible(), "Ingest textarea not visible"
        print("PASS: Ingest tab works")

        # 7. Test manual ingest
        textarea.fill('<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:185.220.101.34/52341 dst inside:10.0.1.5/22 by access-group outside_acl')
        page.click("text=Ingest")
        page.wait_for_timeout(2000)
        result = page.locator("#ingest-result").inner_text()
        print(f"  Ingest result: {result[:80]}...")
        assert "Ingested" in result or "ingested" in result.lower()
        print("PASS: Manual ingest works")

        # 8. Check dashboard updated
        page.click("text=Dashboard")
        page.wait_for_timeout(2000)
        new_total = page.locator("#s-total").inner_text()
        print(f"  New total: {new_total}")

        # Take final screenshot
        page.screenshot(path=os.path.join(os.path.dirname(__file__), "..", "docs", "dashboard-final.png"), full_page=True)
        print("PASS: Final screenshot saved")

        browser.close()
        print("\n=== ALL PLAYWRIGHT TESTS PASSED ===")

except Exception as e:
    print(f"FAIL: {e}")
    sys.exit(1)
finally:
    server.terminate()
    server.wait()
