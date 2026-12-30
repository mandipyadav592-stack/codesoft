"""Organized terminal formatting and JSON/CSV export for captured packets."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .models import CaptureSummary, PacketRecord


def _truncate(text: str, width: int) -> str:
    """Truncate text to fit a fixed column width."""
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def format_hex_ascii(data: bytes, max_bytes: int = 128, bytes_per_line: int = 16) -> str:
    """Format raw payload bytes as a classic side-by-side hex and ASCII dump."""
    if not data:
        return "    <no payload>"

    shown = data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(shown), bytes_per_line):
        chunk = shown[offset : offset + bytes_per_line]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"    {offset:04x}  {hex_part:<{bytes_per_line * 3 - 1}}  |{ascii_part}|")

    if len(data) > max_bytes:
        lines.append(f"    ... ({len(data) - max_bytes} more bytes omitted)")
    return "\n".join(lines)


def format_packet_row(record: PacketRecord) -> str:
    """Format a single PacketRecord as one aligned table row."""
    return (
        f"{record.index:>4}  "
        f"{record.time_str:<12}  "
        f"{_truncate(record.protocol, 8):<8}  "
        f"{_truncate(record.src_endpoint, 22):<22}  "
        f"{_truncate(record.dst_endpoint, 22):<22}  "
        f"{record.length:>5}  "
        f"{_truncate(record.info, 56)}"
    )


def format_packet_table(records: list[PacketRecord]) -> str:
    """Format a list of PacketRecords as an aligned summary table."""
    if not records:
        return "No packets captured."

    header = (
        f"{'#':>4}  "
        f"{'Time':<12}  "
        f"{'Protocol':<8}  "
        f"{'Source':<22}  "
        f"{'Destination':<22}  "
        f"{'Bytes':>5}  "
        f"{'Info'}"
    )
    divider = "-" * len(header) + "-" * 40
    rows = [format_packet_row(r) for r in records]
    return "\n".join([header, divider, *rows])


def format_packet_detail(record: PacketRecord, show_payload: bool = True) -> str:
    """Format a multi-line inspection block for a single packet."""
    lines = [
        f"Packet #{record.index} | {record.time_str} | {record.protocol} | {record.length} bytes",
        f"  Network : {record.src_endpoint} -> {record.dst_endpoint}",
        f"  Link    : {record.src_mac} -> {record.dst_mac}",
        f"  Summary : {record.info}",
    ]
    if record.details:
        meta = ", ".join(f"{k}={v}" for k, v in record.details.items())
        lines.append(f"  Details : {meta}")
    if show_payload:
        lines.append(f"  Payload ({len(record.payload)} bytes):")
        lines.append(format_hex_ascii(record.payload))
    return "\n".join(lines)


def format_capture_summary(summary: CaptureSummary) -> str:
    """Format aggregated capture statistics for display."""
    lines = [
        "",
        "=== Capture Summary ===",
        f"Total Packets : {summary.total_packets}",
        f"Total Bytes   : {summary.total_bytes}",
        f"Duration      : {summary.duration_seconds:.3f}s",
    ]

    if summary.protocol_counts:
        lines.append("Protocols     :")
        for proto, count in summary.protocol_counts.most_common():
            pct = (count / summary.total_packets) * 100 if summary.total_packets else 0.0
            bar = "#" * max(1, int(pct // 5))
            lines.append(f"  - {proto:<8} {count:>4} ({pct:5.1f}%) {bar}")

    if summary.top_sources:
        lines.append("Top Sources   : " + ", ".join(f"{ip} ({cnt})" for ip, cnt in summary.top_sources))
    if summary.top_destinations:
        lines.append("Top Dest IPs  : " + ", ".join(f"{ip} ({cnt})" for ip, cnt in summary.top_destinations))
    if summary.top_ports:
        lines.append("Top Ports     : " + ", ".join(f"{port} ({cnt})" for port, cnt in summary.top_ports))

    return "\n".join(lines)


def export_json(records: list[PacketRecord], path: str | Path) -> Path:
    """Write captured packet records and summary to a JSON file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    summary = CaptureSummary.from_records(records)
    payload = {
        "summary": {
            "total_packets": summary.total_packets,
            "total_bytes": summary.total_bytes,
            "duration_seconds": round(summary.duration_seconds, 6),
            "protocols": dict(summary.protocol_counts),
        },
        "packets": [r.to_dict() for r in records],
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path


def export_csv(records: list[PacketRecord], path: str | Path) -> Path:
    """Write captured packet records to a CSV file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "index",
        "time",
        "protocol",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "src_mac",
        "dst_mac",
        "length",
        "payload_size",
        "info",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow(
                {
                    "index": r.index,
                    "time": r.time_str,
                    "protocol": r.protocol,
                    "src_ip": r.src_ip,
                    "src_port": r.src_port if r.src_port is not None else "",
                    "dst_ip": r.dst_ip,
                    "dst_port": r.dst_port if r.dst_port is not None else "",
                    "src_mac": r.src_mac,
                    "dst_mac": r.dst_mac,
                    "length": r.length,
                    "payload_size": len(r.payload),
                    "info": r.info,
                }
            )
    return out_path
