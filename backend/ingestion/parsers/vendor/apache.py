"""Apache access log parser."""
import re
from ..base import BaseParser


class ApacheParser(BaseParser):
    name = "apache"
    supported_formats = ["apache"]

    # Apache combined log format
    COMBINED_PATTERN = re.compile(
        r'(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+) \S+" (\d+) (\d+) "([^"]*)" "([^"]*)"'
    )

    def can_parse(self, raw_data: str) -> bool:
        return self.COMBINED_PATTERN.match(raw_data.strip()) is not None

    def parse(self, raw_data: str) -> dict | None:
        match = self.COMBINED_PATTERN.match(raw_data.strip())
        if not match:
            return None
        src_ip, user, timestamp, method, url, status, size, referer, ua = match.groups()
        status_code = int(status)
        action = "http_request"
        if status_code >= 400:
            action = "http_error"
        return {
            "src_ip": src_ip,
            "user": user if user != "-" else "",
            "http_method": method,
            "http_url": url,
            "http_status": status_code,
            "bytes": int(size) if size != "-" else 0,
            "user_agent": ua,
            "action": action,
            "message": f"Apache {method} {url} → {status}",
        }
