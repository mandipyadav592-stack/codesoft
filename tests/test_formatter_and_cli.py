"""Unit tests for formatting, PCAP round-trip, JSON/CSV export, and CLI."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from packet_analyzer.capture import capture_demo_packets, read_pcap_file
from packet_analyzer.cli import main
from packet_analyzer.formatter import (
    export_csv,
    export_json,
    format_capture_summary,
    format_hex_ascii,
    format_packet_detail,
    format_packet_table,
)
from packet_analyzer.models import CaptureSummary


def test_demo_packets_and_formatting() -> None:
    records = capture_demo_packets()
    assert len(records) == 11

    table = format_packet_table(records)
    assert "Protocol" in table
    assert "ARP" in table
    assert "DNS" in table
    assert "HTTP" in table
    assert "ICMP" in table

    detail = format_packet_detail(records[7], show_payload=True)
    assert "GET /index.html HTTP/1.1" in detail
    assert "Payload (" in detail

    hex_dump = format_hex_ascii(b"Hello\x00World")
    assert "48 65 6c 6c 6f 00 57 6f 72 6c 64" in hex_dump
    assert "|Hello.World|" in hex_dump

    summary = CaptureSummary.from_records(records)
    summary_text = format_capture_summary(summary)
    assert "Total Packets : 11" in summary_text
    assert "Protocols" in summary_text


def test_pcap_round_trip_and_exports(tmp_path: Path) -> None:
    pcap_file = tmp_path / "sample.pcap"
    json_file = tmp_path / "report.json"
    csv_file = tmp_path / "report.csv"

    demo_records = capture_demo_packets(save_pcap=pcap_file)
    assert pcap_file.exists()

    loaded_records = read_pcap_file(pcap_file)
    assert len(loaded_records) == len(demo_records)
    assert [r.protocol for r in loaded_records] == [r.protocol for r in demo_records]

    http_only = read_pcap_file(pcap_file, protocol_filter="HTTP")
    assert len(http_only) == 5
    assert all(r.protocol == "HTTP" for r in http_only)

    export_json(demo_records, json_file)
    data = json.loads(json_file.read_text(encoding="utf-8"))
    assert data["summary"]["total_packets"] == len(demo_records)
    assert len(data["packets"]) == len(demo_records)

    export_csv(demo_records, csv_file)
    with csv_file.open("r", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == len(demo_records)
    assert rows[0]["protocol"] == "ARP"


def test_cli_demo_and_read(tmp_path: Path, capsys) -> None:
    pcap_file = tmp_path / "cli_demo.pcap"
    json_file = tmp_path / "cli_out.json"
    csv_file = tmp_path / "cli_out.csv"

    rc = main(
        [
            "--demo",
            "--verbose",
            "--payload",
            "--save-pcap",
            str(pcap_file),
            "--export-json",
            str(json_file),
            "--export-csv",
            str(csv_file),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr().out
    assert "Capture Summary" in captured
    assert "Detailed Packet Inspection" in captured
    assert pcap_file.exists()
    assert json_file.exists()
    assert csv_file.exists()

    rc_read = main(["--read", str(pcap_file), "--protocol", "DNS"])
    assert rc_read == 0
    read_out = capsys.readouterr().out
    assert "Total Packets : 2" in read_out
