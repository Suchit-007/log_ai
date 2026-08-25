"""Palo Alto Networks firewall log parser."""
import re
from ..base import BaseParser


class PaloAltoParser(BaseParser):
    name = "paloalto"
    supported_formats = ["paloalto"]

    # Palo Alto syslog format: hostname,logtype,timestamp,...field values...
    FIELD_MAP = {
        0: "hostname", 1: "receive_time", 2: "serial", 3: "type",
        4: "threat_content_type", 5: "config_version", 6: "vsys",
        7: "rule_name", 8: "source_zone", 9: "destination_zone",
        10: "source_ip", 11: "destination_ip", 12: "nat_source_ip",
        13: "nat_destination_ip", 14: "rule_name2", 15: "source_user",
        16: "destination_user", 17: "application", 18: "virtual_system",
        19: "source_zone2", 20: "destination_zone2", 21: "log_type",
        22: "time_generated", 23: "source_port", 24: "destination_port",
        25: "protocol", 26: "action", 27: "bytes", 28: "bytes_sent",
        29: "bytes_received", 30: "packets", 31: "start_time",
        32: "elapsed", 33: "category", 34: "sequence_number",
        35: "action_flags", 36: "session_id", 37: "destination_location",
        38: "source_location", 39: "packet_id", 40: "url_index",
        41: "action_reason", 42: "threat_id", 43: "threat_name",
    }

    def can_parse(self, raw_data: str) -> bool:
        parts = raw_data.split(",")
        return len(parts) > 20 and "PaloAlto" in raw_data or (
            len(parts) > 25 and parts[3].strip('"') in ("TRAFFIC", "THREAT", "SYSTEM", "AUTH")
        )

    def parse(self, raw_data: str) -> dict | None:
        parts = raw_data.split(",")
        if len(parts) < 20:
            return None
        result = {}
        for i, value in enumerate(parts):
            if i in self.FIELD_MAP:
                val = value.strip().strip('"')
                result[self.FIELD_MAP[i]] = val
        # Normalize common fields
        result["src_ip"] = result.get("source_ip", "")
        result["dst_ip"] = result.get("destination_ip", "")
        result["src_port"] = self._safe_int(result.get("source_port", "0"))
        result["dst_port"] = self._safe_int(result.get("destination_port", "0"))
        result["action"] = result.get("action", "").lower()
        result["user"] = result.get("source_user", "")
        result["message"] = f"Palo Alto {result.get('type', 'traffic')}: {result.get('action', '')}"
        return result

    def _safe_int(self, val: str) -> int:
        try:
            return int(val)
        except (ValueError, TypeError):
            return 0
