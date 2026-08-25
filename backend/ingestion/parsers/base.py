"""Base parser interface for log ingestion."""
from abc import ABC, abstractmethod
from typing import Any


class BaseParser(ABC):
    """Abstract base class for log parsers."""

    name: str = "base"
    supported_formats: list = []

    @abstractmethod
    def parse(self, raw_data: str) -> dict | None:
        """Parse raw log data into a normalized dict."""
        pass

    def can_parse(self, raw_data: str) -> bool:
        """Check if this parser can handle the given data."""
        return True
