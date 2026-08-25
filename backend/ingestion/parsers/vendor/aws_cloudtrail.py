"""AWS CloudTrail log parser."""
import json
from ..base import BaseParser


class AWSCloudTrailParser(BaseParser):
    name = "aws_cloudtrail"
    supported_formats = ["cloudtrail", "aws"]

    def can_parse(self, raw_data: str) -> bool:
        try:
            data = json.loads(raw_data)
            return data.get("eventSource", "").endswith(".amazonaws.com") or \
                   data.get("eventVersion") == "1.05"
        except (json.JSONDecodeError, TypeError):
            return False

    def parse(self, raw_data: str) -> dict | None:
        try:
            data = json.loads(raw_data)
            identity = data.get("userIdentity", {})
            src_ip = data.get("sourceIPAddress", "")
            event_name = data.get("eventName", "")
            return {
                "event_source": data.get("eventSource", ""),
                "event_name": event_name,
                "event_time": data.get("eventTime", ""),
                "user_type": identity.get("type", ""),
                "user_id": identity.get("principalId", ""),
                "src_ip": src_ip,
                "user_agent": data.get("userAgent", ""),
                "region": data.get("awsRegion", ""),
                "request_parameters": data.get("requestParameters", {}),
                "user": identity.get("sessionContext", {}).get("sessionIssuer", {}).get("userName", ""),
                "action": event_name.lower().replace("_", " "),
                "message": f"AWS {data.get('eventSource', '')}: {event_name}",
            }
        except (json.JSONDecodeError, TypeError):
            return None
