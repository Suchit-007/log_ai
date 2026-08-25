"""CSV log parser."""
import csv
import io
from .base import BaseParser


class CSVParser(BaseParser):
    name = "csv"
    supported_formats = ["csv"]

    def can_parse(self, raw_data: str) -> bool:
        lines = raw_data.strip().split("\n")
        if len(lines) < 2:
            return False
        # Check if commas are consistent
        first_commas = lines[0].count(",")
        return first_commas > 0 and all(line.count(",") == first_commas for line in lines[:3])

    def parse(self, raw_data: str) -> dict | None:
        try:
            reader = csv.DictReader(io.StringIO(raw_data.strip()))
            row = next(reader)
            return dict(row)
        except (StopIteration, csv.Error):
            return None
