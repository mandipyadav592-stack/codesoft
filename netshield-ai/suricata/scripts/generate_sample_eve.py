"""Generate controlled sample Suricata EVE JSON events for testing & demos."""

import json
from datetime import datetime, timezone
from pathlib import Path


def build_sample_events() -> list[dict]:
    now = datetime.now(timezone.utc).isoformat()
    return [
        {
            "timestamp": now,
            "flow_id": 100001,
            "event_type": "flow",
            "src_ip": "192.168.1.50",
            "src_port": 51234,
            "dest_ip": "1.1.1.1",
            "dest_port": 443,
            "proto": "TCP",
        },
        {
            "timestamp": now,
            "flow_id": 100002,
            "event_type": "dns",
            "src_ip": "192.168.1.50",
            "src_port": 54321,
            "dest_ip": "8.8.8.8",
            "dest_port": 53,
            "proto": "UDP",
            "dns": {"type": "query", "rrname": "api.github.com", "rrtype": "A"},
        },
        {
            "timestamp": now,
            "flow_id": 100003,
            "event_type": "alert",
            "src_ip": "203.0.113.45",
            "src_port": 49112,
            "dest_ip": "192.168.1.10",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 9000003,
                "rev": 1,
                "signature": "NETSHIELD Repeated SSH Connection Attempts",
                "category": "Attempted Administrator Privilege Gain",
                "severity": 1,
            },
        },
        {
            "timestamp": now,
            "flow_id": 100004,
            "event_type": "alert",
            "src_ip": "198.51.100.22",
            "src_port": 60211,
            "dest_ip": "192.168.1.20",
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 9000004,
                "rev": 1,
                "signature": "NETSHIELD Suspicious HTTP Path Traversal Attempt",
                "category": "Web Application Attack",
                "severity": 1,
            },
            "http": {"hostname": "192.168.1.20", "url": "/../../etc/passwd", "http_method": "GET"},
        },
        {
            "timestamp": now,
            "flow_id": 100005,
            "event_type": "alert",
            "src_ip": "192.168.1.77",
            "src_port": 44510,
            "dest_ip": "198.51.100.99",
            "dest_port": 4444,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 9000008,
                "rev": 1,
                "signature": "NETSHIELD Unusual Outbound Connection to Port 4444",
                "category": "A Network Trojan was detected",
                "severity": 1,
            },
        },
    ]


def write_sample_eve(output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8") as f:
        for ev in build_sample_events():
            f.write(json.dumps(ev) + "\n")


if __name__ == "__main__":
    project_root = Path(__file__).resolve().parent.parent.parent
    target = project_root / "logs" / "eve.json"
    write_sample_eve(target)
    print(f"Appended {len(build_sample_events())} sample EVE events to {target}")
