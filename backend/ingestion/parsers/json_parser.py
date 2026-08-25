"""JSON log parser."""
import json
from .base import BaseParser


class JSONParser(BaseParser):
    name = "json"
    supported_formats = ["json"]

    def can_parse(self, raw_data: str) -> bool:
        raw_data = raw_data.strip()
        return raw_data.startswith("{") or raw_data.startswith("[")

    def parse(self, raw_data: str) -> dict | None:
        try:
            data = json.loads(raw_data.strip())
            if isinstance(data, list) and len(data) > 0:
                data = data[0]
            return data if isinstance(data, dict) else None
        except (json.JSONDecodeError, IndexError):
            return None
