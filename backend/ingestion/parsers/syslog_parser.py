"""Syslog parser (RFC 3164 and RFC 5424)."""
import re
from .base import BaseParser


class SyslogParser(BaseParser):
    name = "syslog"
    supported_formats = ["syslog"]

    RFC3164_PATTERN = re.compile(
        r'<(\d+)>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)'
    )

    # Cisco ASA: "Deny tcp src outside:IP/PORT dst inside:IP/PORT"
    CISCO_ASA_PATTERN = re.compile(
        r'(Deny|Permit|Drop)\s+(\w+)\s+src\s+\w+:([\d.]+)/(\d+)\s+dst\s+\w+:([\d.]+)/(\d+)'
    )

    # SSH: "Failed password for USER from IP port PORT ssh2"
    SSH_PATTERN = re.compile(
        r'(Failed|Accepted)\s+password\s+for\s+(\S+)\s+from\s+([\d.]+)\s+port\s+(\d+)'
    )

    def can_parse(self, raw_data: str) -> bool:
        return raw_data.strip().startswith("<") and ">" in raw_data[:10]

    def parse(self, raw_data: str) -> dict | None:
        raw = raw_data.strip()
        match = self.RFC3164_PATTERN.match(raw)
        if not match:
            return None

        priority, timestamp_str, hostname, app, pid, message = match.groups()
        severity = int(priority) % 8
        facility = int(priority) // 8

        result = {
            "facility": facility,
            "severity": severity,
            "timestamp": timestamp_str,
            "hostname": hostname,
            "app_name": app,
            "process_id": int(pid) if pid else None,
            "message": message,
            "raw": raw,
        }

        # Cisco ASA
        asa_match = self.CISCO_ASA_PATTERN.search(message)
        if asa_match:
            action, protocol, src_ip, src_port, dst_ip, dst_port = asa_match.groups()
            result["action"] = action.lower()
            result["protocol"] = protocol
            result["src_ip"] = src_ip
            result["src_port"] = int(src_port)
            result["dst_ip"] = dst_ip
            result["dst_port"] = int(dst_port)
            return result

        # SSH
        ssh_match = self.SSH_PATTERN.search(message)
        if ssh_match:
            outcome, user, src_ip, src_port = ssh_match.groups()
            result["action"] = "login_failed" if outcome == "Failed" else "login_success"
            result["user"] = user
            result["src_ip"] = src_ip
            result["src_port"] = int(src_port)
            return result

        return result
