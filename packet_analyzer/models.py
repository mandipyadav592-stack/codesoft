"""Data models for parsed network packets and capture summaries."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class PacketRecord:
    """Normalized representation of a captured or loaded network packet."""

    index: int
    timestamp: float
    length: int
    protocol: str
    src_ip: str = "-"
    dst_ip: str = "-"
    src_port: int | None = None
    dst_port: int | None = None
    src_mac: str = "-"
    dst_mac: str = "-"
    info: str = ""
    payload: bytes = b""
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def time_str(self) -> str:
        """Return human-readable local timestamp with milliseconds."""
        return datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S.%f")[:-3]

    @property
    def src_endpoint(self) -> str:
        """Return source IP (with port when available)."""
        if self.src_port is not None:
            return f"{self.src_ip}:{self.src_port}"
        return self.src_ip

    @property
    def dst_endpoint(self) -> str:
        """Return destination IP (with port when available)."""
        if self.dst_port is not None:
            return f"{self.dst_ip}:{self.dst_port}"
        return self.dst_ip

    def to_dict(self) -> dict[str, Any]:
        """Serialize the packet record to a JSON-friendly dictionary."""
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "time": self.time_str,
            "length": self.length,
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "info": self.info,
            "payload_size": len(self.payload),
            "payload_hex": self.payload.hex(),
            "details": self.details,
        }


@dataclass(slots=True)
class CaptureSummary:
    """Aggregated statistics across a collection of PacketRecord objects."""

    total_packets: int
    total_bytes: int
    duration_seconds: float
    protocol_counts: Counter[str]
    top_sources: list[tuple[str, int]]
    top_destinations: list[tuple[str, int]]
    top_ports: list[tuple[int, int]]

    @classmethod
    def from_records(cls, records: list[PacketRecord]) -> "CaptureSummary":
        """Compute summary statistics from a list of packet records."""
        total_packets = len(records)
        total_bytes = sum(r.length for r in records)

        if len(records) >= 2:
            timestamps = [r.timestamp for r in records]
            duration = max(0.0, max(timestamps) - min(timestamps))
        else:
            duration = 0.0

        protocol_counts: Counter[str] = Counter(r.protocol for r in records)
        src_counts: Counter[str] = Counter(r.src_ip for r in records if r.src_ip != "-")
        dst_counts: Counter[str] = Counter(r.dst_ip for r in records if r.dst_ip != "-")
        port_counts: Counter[int] = Counter()
        for r in records:
            if r.src_port is not None:
                port_counts[r.src_port] += 1
            if r.dst_port is not None:
                port_counts[r.dst_port] += 1

        return cls(
            total_packets=total_packets,
            total_bytes=total_bytes,
            duration_seconds=duration,
            protocol_counts=protocol_counts,
            top_sources=src_counts.most_common(5),
            top_destinations=dst_counts.most_common(5),
            top_ports=port_counts.most_common(5),
        )
