"""Field Mapping Engine — maps source fields to canonical schema."""
import yaml
from pathlib import Path
from typing import Any

MAPPINGS_DIR = Path(__file__).parent / "mappings"


class FieldMapper:
    """Maps source-specific field names to canonical OCSF fields."""

    def __init__(self):
        self.mappings = {}
        self._load_mappings()

    def _load_mappings(self):
        """Load all YAML mapping files."""
        for mapping_file in MAPPINGS_DIR.glob("*.yaml"):
            with open(mapping_file) as f:
                data = yaml.safe_load(f)
                if data and "field_map" in data:
                    source_type = data.get("source_type", mapping_file.stem)
                    self.mappings[source_type] = data["field_map"]

    def map_fields(self, raw_event: dict, source_type: str = "generic") -> dict:
        """Map raw event fields to canonical schema."""
        canonical = {}
        mapping = self.mappings.get(source_type, self.mappings.get("generic", {}))

        for source_field, target_field in mapping.items():
            value = self._extract_nested(raw_event, source_field)
            if value is not None:
                canonical[target_field] = value

        # Direct passthrough for unmapped fields
        for key, value in raw_event.items():
            if key not in [m.split(".")[-1] for m in mapping.keys()]:
                # Try to auto-map common field names
                auto_target = self._auto_map(key)
                if auto_target and auto_target not in canonical:
                    canonical[auto_target] = value

        return canonical

    def _extract_nested(self, data: dict, field_path: str) -> Any:
        """Extract value from nested dict using dot notation."""
        parts = field_path.split(".")
        current = data
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current

    def _auto_map(self, field_name: str) -> str | None:
        """Auto-map common field names to canonical equivalents."""
        auto_map = {
            "src_ip": "source.ip", "srcaddr": "source.ip", "sourceAddress": "source.ip",
            "src_port": "source.port", "srcport": "source.port",
            "dst_ip": "dest.ip", "dstaddr": "dest.ip", "destinationAddress": "dest.ip",
            "dst_port": "dest.port", "dstport": "dest.port",
            "user": "user.name", "username": "user.name", "userName": "user.name",
            "action": "event.action", "eventAction": "event.action",
            "severity": "severity", "severity_id": "severity",
            "protocol": "protocol", "proto": "protocol",
            "hostname": "source.name", "host": "source.name", "deviceName": "source.name",
        }
        return auto_map.get(field_name.lower())


# Singleton
mapper = FieldMapper()
