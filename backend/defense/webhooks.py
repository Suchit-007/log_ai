"""Webhook integration for sending alerts to external systems."""
import json
import logging
import urllib.request
import urllib.error
from typing import Optional

logger = logging.getLogger(__name__)

# Configurable webhook endpoints
WEBHOOK_ENDPOINTS = [
    # Add your webhook URLs here:
    # {"name": "Slack", "url": "https://hooks.slack.com/services/xxx", "type": "slack"},
    # {"name": "SOAR", "url": "https://soar.example.com/api/alerts", "type": "generic"},
]


def send_webhook(alert: dict, endpoint: Optional[dict] = None) -> dict:
    """Send alert to a webhook endpoint.

    Returns:
        dict with status and response info
    """
    if not WEBHOOK_ENDPOINTS and not endpoint:
        return {"status": "no_endpoints", "message": "No webhook endpoints configured"}

    endpoints = [endpoint] if endpoint else WEBHOOK_ENDPOINTS
    results = []

    for ep in endpoints:
        try:
            payload = _format_payload(alert, ep.get("type", "generic"))
            data = json.dumps(payload).encode("utf-8")

            req = urllib.request.Request(
                ep["url"],
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )

            with urllib.request.urlopen(req, timeout=5) as resp:
                results.append({
                    "endpoint": ep["name"],
                    "status": "sent",
                    "response_code": resp.status,
                })
                logger.info(f"Webhook sent to {ep['name']}: {resp.status}")

        except urllib.error.URLError as e:
            results.append({
                "endpoint": ep["name"],
                "status": "failed",
                "error": str(e),
            })
            logger.warning(f"Webhook failed for {ep['name']}: {e}")
        except Exception as e:
            results.append({
                "endpoint": ep["name"],
                "status": "error",
                "error": str(e),
            })

    return {"results": results}


def _format_payload(alert: dict, webhook_type: str) -> dict:
    """Format alert payload for different webhook types."""
    if webhook_type == "slack":
        return {
            "text": f"🚨 *ULPF Alert*\n"
                    f"*Threat Score:* {alert.get('threat_score', 0)}/100\n"
                    f"*Source:* {alert.get('source_ip', 'unknown')}\n"
                    f"*MITRE:* {alert.get('mitre_technique', 'N/A')}\n"
                    f"*Action:* {alert.get('event_action', 'unknown')}\n"
                    f"*Explanation:* {alert.get('xai_explanation', '')}",
        }

    # Generic JSON payload
    return {
        "alert_id": alert.get("id"),
        "timestamp": alert.get("timestamp"),
        "threat_score": alert.get("threat_score"),
        "source_ip": alert.get("source_ip"),
        "dest_ip": alert.get("dest_ip"),
        "event_action": alert.get("event_action"),
        "mitre_technique": alert.get("mitre_technique"),
        "mitre_tactic": alert.get("mitre_tactic"),
        "anomaly_flags": alert.get("anomaly_flags", []),
        "xai_explanation": alert.get("xai_explanation"),
        "status": "active",
    }
