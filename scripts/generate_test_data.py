"""Generate realistic test log data for ULPF demo."""
import json
import random
import hashlib
from datetime import datetime, timedelta

# Realistic IP ranges
EXTERNAL_IPS = [
    "203.0.113.42", "198.51.100.17", "192.0.2.88", "45.33.32.156",
    "185.220.101.34", "104.244.72.115", "77.88.8.8", "8.8.8.8",
    "1.1.1.1", "104.16.132.229", "172.217.14.110", "52.94.236.248",
]

INTERNAL_IPS = [
    "10.0.1.5", "10.0.1.10", "10.0.1.15", "10.0.2.20", "10.0.2.25",
    "192.168.1.100", "192.168.1.101", "192.168.1.200", "172.16.0.50",
]

HOSTNAMES = ["fw-core-01", "srv-web-01", "srv-db-01", "srv-app-01", "srv-mail-01",
             "srv-dc-01", "srv-proxy-01", "srv-k8s-01", "srv-docker-01"]

USERS = ["admin", "root", "jsmith", "mwilson", "akumar", "svc_account", "sbackup", "null"]

DEST_PORTS = [22, 80, 443, 3306, 5432, 8080, 8443, 3389, 445, 135, 25, 53, 110, 143, 993, 995]


def generate_syslog(event_type: str = "firewall") -> str:
    """Generate a realistic syslog message."""
    now = datetime.now()
    timestamp = now.strftime("%b %d %H:%M:%S")
    hostname = random.choice(HOSTNAMES)

    if event_type == "firewall":
        src_ip = random.choice(EXTERNAL_IPS + INTERNAL_IPS)
        dst_ip = random.choice(INTERNAL_IPS)
        dst_port = random.choice(DEST_PORTS)
        action = random.choice(["Deny", "Deny", "Deny", "Permit"])
        protocol = random.choice(["tcp", "udp", "icmp"])
        return f"<134>{timestamp} {hostname} %ASA-4-106023: {action} {protocol} src outside:{src_ip}/{random.randint(1024,65535)} dst inside:{dst_ip}/{dst_port} by access-group \"outside_acl\""

    elif event_type == "auth":
        user = random.choice(USERS)
        src_ip = random.choice(EXTERNAL_IPS + INTERNAL_IPS)
        success = random.random() > 0.3
        if success:
            return f"<134>{timestamp} {hostname} sshd[{random.randint(1000,9999)}]: Accepted password for {user} from {src_ip} port {random.randint(1024,65535)} ssh2"
        else:
            return f"<134>{timestamp} {hostname} sshd[{random.randint(1000,9999)}]: Failed password for {user} from {src_ip} port {random.randint(1024,65535)} ssh2"

    elif event_type == "web":
        src_ip = random.choice(EXTERNAL_IPS + INTERNAL_IPS)
        method = random.choice(["GET", "POST", "PUT", "DELETE"])
        urls = ["/api/v1/users", "/login", "/admin", "/api/v1/data", "/health", "/api/v1/logs"]
        url = random.choice(urls)
        status = random.choice([200, 200, 200, 404, 403, 500, 301])
        return f'<134>{timestamp} {hostname} apache2[{random.randint(1000,9999)}]: {src_ip} - - "{method} {url} HTTP/1.1" {status}'

    elif event_type == "windows":
        event_id = random.choice([4624, 4625, 4648, 4720, 4726, 4732, 4776])
        user = random.choice(USERS)
        src_ip = random.choice(INTERNAL_IPS)
        return f"<134>{timestamp} {hostname} WinEventLog[Security]: EventID={event_id} User={user} SourceIP={src_ip}"

    return f"<134>{timestamp} {hostname} kernel: general event"


def generate_json(event_type: str = "cloud") -> str:
    """Generate a realistic JSON log."""
    now = datetime.utcnow().isoformat() + "Z"

    if event_type == "cloudtrail":
        return json.dumps({
            "eventVersion": "1.05",
            "eventTime": now,
            "eventSource": "ec2.amazonaws.com",
            "eventName": random.choice(["RunInstances", "TerminateInstances", "AuthorizeSecurityGroupIngress", "CreateKeyPair"]),
            "userIdentity": {"type": "IAMUser", "principalId": f"AIDA{random.randint(10000,99999)}"},
            "sourceIPAddress": random.choice(EXTERNAL_IPS),
            "userAgent": "console.amazonaws.com",
            "requestParameters": {"instanceType": "t3.micro"},
            "responseElements": {"instancesSet": {"items": [{"instanceId": f"i-{random.randint(100000,999999):06x}"}]}},
        })

    elif event_type == "docker":
        return json.dumps({
            "log": random.choice([
                "Container started",
                "Container stopped",
                "OOM killed",
                "Health check failed",
            ]),
            "stream": random.choice(["stdout", "stderr"]),
            "time": now,
            "container": {"name": random.choice(["nginx", "redis", "postgres", "app", "worker"]),
                          "id": hashlib.md5(str(random.random()).encode()).hexdigest()[:12]},
        })

    return json.dumps({
        "timestamp": now,
        "level": random.choice(["info", "warn", "error", "debug"]),
        "message": random.choice(["Request processed", "Connection timeout", "Cache miss", "Job completed"]),
        "service": random.choice(["api", "worker", "scheduler", "gateway"]),
    })


def generate_all_logs(count: int = 200) -> list[str]:
    """Generate a mix of realistic logs."""
    logs = []
    event_types = [
        ("syslog", "firewall", 0.35),
        ("syslog", "auth", 0.25),
        ("syslog", "web", 0.15),
        ("syslog", "windows", 0.10),
        ("json", "cloudtrail", 0.08),
        ("json", "docker", 0.07),
    ]

    for _ in range(count):
        # Weighted random selection
        r = random.random()
        cumulative = 0
        for fmt, etype, weight in event_types:
            cumulative += weight
            if r <= cumulative:
                if fmt == "syslog":
                    logs.append(generate_syslog(etype))
                else:
                    logs.append(generate_json(etype))
                break

    return logs


if __name__ == "__main__":
    import sys
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    logs = generate_all_logs(count)
    for log in logs:
        print(log)
