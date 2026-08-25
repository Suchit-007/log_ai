"""Fortinet FortiGate log parser."""
import re
from ..base import BaseParser


class FortinetParser(BaseParser):
    name = "fortinet"
    supported_formats = ["fortinet"]

    FIELD_PATTERN = re.compile(r'(\w+)=(\S+)')

    def can_parse(self, raw_data: str) -> bool:
        return "FortiGate" in raw_data or "logid=" in raw_data

    def parse(self, raw_data: str) -> dict | None:
        matches = self.FIELD_PATTERN.findall(raw_data)
        if not matches:
            return None
        result = dict(matches)
        result["src_ip"] = result.get("srcip", result.get("src", ""))
        result["dst_ip"] = result.get("dstip", result.get("dst", ""))
        result["src_port"] = self._safe_int(result.get("srcport", "0"))
        result["dst_port"] = self._safe_int(result.get("dstport", "0"))
        result["action"] = result.get("action", result.get("status", "")).lower()
        result["user"] = result.get("user", "")
        result["message"] = f"FortiGate {result.get('type', 'traffic')}: {result.get('action', '')}"
        return result

    def _safe_int(self, val: str) -> int:
        try:
            return int(val)
        except (ValueError, TypeError):
            return 0
