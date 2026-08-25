"""All available log parsers."""
from .json_parser import JSONParser
from .syslog_parser import SyslogParser
from .csv_parser import CSVParser
from .vendor.paloalto import PaloAltoParser
from .vendor.fortinet import FortinetParser
from .vendor.windows_event import WindowsEventParser
from .vendor.docker import DockerParser
from .vendor.aws_cloudtrail import AWSCloudTrailParser
from .vendor.nginx import NginxParser
from .vendor.apache import ApacheParser

PARSERS = [
    SyslogParser(),
    JSONParser(),
    CSVParser(),
    PaloAltoParser(),
    FortinetParser(),
    WindowsEventParser(),
    DockerParser(),
    AWSCloudTrailParser(),
    NginxParser(),
    ApacheParser(),
]


def get_parser(name: str):
    for parser in PARSERS:
        if parser.name == name:
            return parser
    return None


def auto_detect(raw_data: str):
    for parser in PARSERS:
        if parser.can_parse(raw_data):
            return parser
    return None
