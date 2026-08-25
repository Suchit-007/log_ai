"""Docker container log parser."""
import json
from ..base import BaseParser


class DockerParser(BaseParser):
    name = "docker"
    supported_formats = ["docker"]

    def can_parse(self, raw_data: str) -> bool:
        try:
            data = json.loads(raw_data)
            return "container" in data or "container_id" in data or (
                "log" in data and "stream" in data
            )
        except (json.JSONDecodeError, TypeError):
            return False

    def parse(self, raw_data: str) -> dict | None:
        try:
            data = json.loads(raw_data)
            container = data.get("container", {})
            return {
                "container_name": container.get("name", data.get("container_name", "")),
                "container_id": container.get("id", data.get("container_id", "")),
                "log": data.get("log", data.get("message", "")),
                "stream": data.get("stream", "stdout"),
                "hostname": container.get("name", ""),
                "message": f"Docker {container.get('name', 'container')}: {data.get('log', '')}",
            }
        except (json.JSONDecodeError, TypeError):
            return None
