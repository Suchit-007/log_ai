"""Windows Event Log parser."""
import re
from ..base import BaseParser


class WindowsEventParser(BaseParser):
    name = "windows"
    supported_formats = ["windows", "winevent"]

    # Windows Event Log pattern
    PATTERN = re.compile(
        r'EventID=(\d+).*?User=(\S+).*?(?:SourceIP|IpAddress)=(\S+)',
        re.DOTALL
    )

    # Event ID to action mapping
    EVENT_MAP = {
        4624: "login_success", 4625: "login_failed", 4648: "explicit_creds",
        4720: "user_created", 4726: "user_deleted", 4732: "member_added",
        4776: "credential_validation", 4688: "process_created",
        4697: "service_installed", 4719: "audit_policy_changed",
        1102: "audit_cleared",
    }

    def can_parse(self, raw_data: str) -> bool:
        return "EventID=" in raw_data and ("User=" in raw_data or "SubjectUserName=" in raw_data)

    def parse(self, raw_data: str) -> dict | None:
        match = self.PATTERN.search(raw_data)
        if not match:
            # Try alternate pattern
            event_id_match = re.search(r'EventID=(\d+)', raw_data)
            user_match = re.search(r'(?:SubjectUserName|TargetUserName)=(\S+)', raw_data)
            ip_match = re.search(r'(?:IpAddress|SourceNetworkAddress)=(\S+)', raw_data)
            if event_id_match:
                event_id = int(event_id_match.group(1))
                return {
                    "event_id": event_id,
                    "user": user_match.group(1) if user_match else "",
                    "src_ip": ip_match.group(1) if ip_match else "",
                    "action": self.EVENT_MAP.get(event_id, f"event_{event_id}"),
                    "message": f"Windows Event {event_id}: {self.EVENT_MAP.get(event_id, 'unknown')}",
                }
            return None

        event_id = int(match.group(1))
        return {
            "event_id": event_id,
            "user": match.group(2),
            "src_ip": match.group(3),
            "action": self.EVENT_MAP.get(event_id, f"event_{event_id}"),
            "message": f"Windows Event {event_id}: {self.EVENT_MAP.get(event_id, 'unknown')}",
        }
