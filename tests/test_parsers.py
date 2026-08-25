"""Tests for log parsers."""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))

from ingestion.parsers import auto_detect, get_parser, PARSERS
from ingestion.parsers.syslog_parser import SyslogParser
from ingestion.parsers.json_parser import JSONParser
from ingestion.parsers.csv_parser import CSVParser
from ingestion.parsers.vendor.paloalto import PaloAltoParser
from ingestion.parsers.vendor.fortinet import FortinetParser
from ingestion.parsers.vendor.windows_event import WindowsEventParser
from ingestion.parsers.vendor.docker import DockerParser
from ingestion.parsers.vendor.aws_cloudtrail import AWSCloudTrailParser
from ingestion.parsers.vendor.nginx import NginxParser
from ingestion.parsers.vendor.apache import ApacheParser


class TestSyslogParser:
    def setup_method(self):
        self.parser = SyslogParser()

    def test_parse_firewall_deny(self):
        raw = '<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.42/52341 dst inside:10.0.1.5/443 by access-group outside_acl'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["src_ip"] == "203.0.113.42"
        assert result["dst_ip"] == "10.0.1.5"
        assert result["src_port"] == 52341
        assert result["dst_port"] == 443
        assert result["action"] == "deny"
        assert result["protocol"] == "tcp"

    def test_parse_ssh_failure(self):
        raw = '<134>Aug 23 10:20:32 srv-web-01 sshd[1234]: Failed password for admin from 198.51.100.17 port 42341 ssh2'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["action"] == "login_failed"
        assert result["user"] == "admin"
        assert result["src_ip"] == "198.51.100.17"
        assert result["src_port"] == 42341

    def test_parse_ssh_success(self):
        raw = '<134>Aug 23 10:25:32 srv-web-01 sshd[5678]: Accepted password for jsmith from 10.0.1.10 port 54321 ssh2'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["action"] == "login_success"
        assert result["user"] == "jsmith"

    def test_can_parse_syslog(self):
        assert self.parser.can_parse('<134>Aug 23 10:15:32 host app: message')
        assert not self.parser.can_parse('not a syslog message')

    def test_auto_detect(self):
        raw = '<134>Aug 23 10:15:32 fw-core-01 %ASA-4-106023: Deny tcp src outside:203.0.113.42/52341 dst inside:10.0.1.5/443'
        parser = auto_detect(raw)
        assert parser is not None
        assert parser.name == "syslog"


class TestJSONParser:
    def setup_method(self):
        self.parser = JSONParser()

    def test_parse_json(self):
        raw = '{"eventVersion":"1.05","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","sourceIPAddress":"45.33.32.1"}'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["eventSource"] == "ec2.amazonaws.com"

    def test_parse_json_array(self):
        raw = '[{"key":"value"}]'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["key"] == "value"

    def test_can_parse_json(self):
        assert self.parser.can_parse('{"key":"value"}')
        assert self.parser.can_parse('[1,2,3]')
        assert not self.parser.can_parse('not json')


class TestCSVParser:
    def setup_method(self):
        self.parser = CSVParser()

    def test_parse_csv(self):
        raw = "src_ip,dst_ip,action\n10.0.0.1,10.0.0.2,deny\n10.0.0.3,10.0.0.4,permit"
        result = self.parser.parse(raw)
        assert result is not None
        assert result["src_ip"] == "10.0.0.1"

    def test_can_parse_csv(self):
        assert self.parser.can_parse("a,b,c\n1,2,3")
        assert not self.parser.can_parse("not csv")


class TestPaloAltoParser:
    def setup_method(self):
        self.parser = PaloAltoParser()

    def test_can_parse(self):
        assert self.parser.can_parse('"hostname","receive_time","serial","TRAFFIC","traffic-start",1,"vsys1","rule1","trust","untrust","10.0.0.1","10.0.0.2","0.0.0.0","0.0.0.0","rule1","","","web-browsing","vsys1","trust","untrust","traffic","2024-01-01","80","443","tcp","allow","100","50","50","10","2024-01-01","0","1","0","0","","","192.168.1.0","10.0.0.0","0","0","0","0","0","0","0","0",""')


class TestFortinetParser:
    def setup_method(self):
        self.parser = FortinetParser()

    def test_can_parse(self):
        assert self.parser.can_parse('logid=0102030405 type=traffic status=accept srcip=10.0.0.1 dstip=10.0.0.2 srcport=12345 dstport=80')
        assert not self.parser.can_parse('not a fortinet log')

    def test_parse(self):
        raw = 'logid=0102030405 type=traffic status=accept srcip=10.0.0.1 dstip=10.0.0.2 srcport=12345 dstport=80 action=allow'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["src_ip"] == "10.0.0.1"
        assert result["dst_ip"] == "10.0.0.2"


class TestWindowsEventParser:
    def setup_method(self):
        self.parser = WindowsEventParser()

    def test_parse_auth_failure(self):
        raw = 'EventID=4625 User=admin SourceIP=192.168.1.100'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["event_id"] == 4625
        assert result["action"] == "login_failed"
        assert result["user"] == "admin"

    def test_parse_user_created(self):
        raw = 'EventID=4720 User=newuser SourceIP=10.0.0.1'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["event_id"] == 4720
        assert result["action"] == "user_created"

    def test_can_parse(self):
        assert self.parser.can_parse('EventID=4625 User=admin SourceIP=10.0.0.1')
        assert not self.parser.can_parse('not windows')


class TestDockerParser:
    def setup_method(self):
        self.parser = DockerParser()

    def test_parse(self):
        raw = '{"log":"Container started","stream":"stdout","time":"2024-01-01T00:00:00Z","container":{"name":"nginx","id":"abc123"}}'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["container_name"] == "nginx"

    def test_can_parse(self):
        assert self.parser.can_parse('{"log":"test","container":{"name":"app"}}')
        assert not self.parser.can_parse('not docker')


class TestAWSCloudTrailParser:
    def setup_method(self):
        self.parser = AWSCloudTrailParser()

    def test_parse(self):
        raw = '{"eventVersion":"1.05","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","sourceIPAddress":"45.33.32.1","userIdentity":{"type":"IAMUser"}}'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["event_source"] == "ec2.amazonaws.com"
        assert result["src_ip"] == "45.33.32.1"

    def test_can_parse(self):
        assert self.parser.can_parse('{"eventVersion":"1.05","eventSource":"ec2.amazonaws.com"}')
        assert not self.parser.can_parse('not aws')


class TestNginxParser:
    def setup_method(self):
        self.parser = NginxParser()

    def test_parse(self):
        raw = '10.0.0.1 - - [23/Aug/2024:10:15:32 +0000] "GET /api/users HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["src_ip"] == "10.0.0.1"
        assert result["http_status"] == 200
        assert result["http_method"] == "GET"

    def test_parse_error(self):
        raw = '10.0.0.1 - - [23/Aug/2024:10:15:32 +0000] "GET /admin HTTP/1.1" 403 567 "-" "Mozilla/5.0"'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["http_status"] == 403
        assert result["action"] == "http_error"


class TestApacheParser:
    def setup_method(self):
        self.parser = ApacheParser()

    def test_parse(self):
        raw = '192.168.1.1 - jsmith [23/Aug/2024:10:15:32 +0000] "POST /login HTTP/1.1" 200 5678 "-" "Mozilla/5.0"'
        result = self.parser.parse(raw)
        assert result is not None
        assert result["src_ip"] == "192.168.1.1"
        assert result["user"] == "jsmith"
        assert result["http_status"] == 200


class TestAllParsersRegistered:
    def test_all_parsers_exist(self):
        assert len(PARSERS) >= 10

    def test_get_parser(self):
        assert get_parser("syslog") is not None
        assert get_parser("json") is not None
        assert get_parser("csv") is not None
        assert get_parser("nginx") is not None
        assert get_parser("apache") is not None
        assert get_parser("paloalto") is not None
        assert get_parser("fortinet") is not None
        assert get_parser("windows") is not None
        assert get_parser("docker") is not None
        assert get_parser("aws_cloudtrail") is not None
        assert get_parser("nonexistent") is None
