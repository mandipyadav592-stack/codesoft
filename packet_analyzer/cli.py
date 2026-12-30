"""Command-line interface for the Network Packet Analyzer."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .capture import (
    CaptureError,
    capture_demo_packets,
    capture_raw_socket,
    capture_scapy,
    list_interfaces,
    read_pcap_file,
)
from .formatter import (
    export_csv,
    export_json,
    format_capture_summary,
    format_packet_detail,
    format_packet_row,
    format_packet_table,
)
from .models import CaptureSummary, PacketRecord


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="packet-analyzer",
        description="Capture, dissect, and inspect network packets in a clear, organized format.",
    )
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument(
        "--demo",
        action="store_true",
        help="Generate and inspect realistic sample traffic (ARP, DNS, TCP/HTTP, ICMP) without root/Npcap.",
    )
    source_group.add_argument(
        "-r",
        "--read",
        metavar="PCAP",
        help="Read and analyze packets from an existing .pcap or .pcapng file.",
    )
    source_group.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List available network interfaces and exit.",
    )

    parser.add_argument(
        "-b",
        "--backend",
        choices=("scapy", "socket"),
        default="scapy",
        help="Live capture backend: 'scapy' (default, full L2/L3) or 'socket' (built-in raw IPv4 socket).",
    )
    parser.add_argument(
        "-i",
        "--interface",
        help="Network interface name (Scapy backend) or local IPv4 address (socket backend).",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=20,
        help="Maximum number of packets to capture/display (0 for unlimited in live/read mode; default: 20).",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=int,
        default=15,
        help="Live capture timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "-f",
        "--filter",
        dest="bpf_filter",
        help="BPF capture filter for Scapy backend (e.g. 'tcp port 80', 'icmp', 'udp port 53').",
    )
    parser.add_argument(
        "-p",
        "--protocol",
        help="Filter displayed packets by protocol (e.g. TCP, UDP, DNS, HTTP, HTTPS, ICMP, ARP).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show detailed per-packet header inspection in addition to the summary table.",
    )
    parser.add_argument(
        "--payload",
        action="store_true",
        help="Include hex + ASCII payload dump in detailed view.",
    )
    parser.add_argument(
        "--save-pcap",
        metavar="FILE",
        help="Save captured/demo packets to a .pcap file.",
    )
    parser.add_argument(
        "--export-json",
        metavar="FILE",
        help="Export parsed packet details and summary to a JSON file.",
    )
    parser.add_argument(
        "--export-csv",
        metavar="FILE",
        help="Export parsed packet table to a CSV file.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the Network Packet Analyzer CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        interfaces = list_interfaces()
        print("Available network interfaces:")
        for idx, iface in enumerate(interfaces, start=1):
            print(f"  {idx:>2}. {iface}")
        return 0

    records: list[PacketRecord] = []
    live_mode = not args.demo and not args.read

    if live_mode:
        print(
            f"Starting live capture (backend={args.backend}, count={args.count}, timeout={args.timeout}s)..."
        )
        print(
            f"{'#':>4}  {'Time':<12}  {'Protocol':<8}  {'Source':<22}  {'Destination':<22}  {'Bytes':>5}  {'Info'}"
        )
        print("-" * 118)

        def _stream_packet(rec: PacketRecord) -> None:
            print(format_packet_row(rec), flush=True)

        try:
            if args.backend == "socket":
                records = capture_raw_socket(
                    host_ip=args.interface,
                    count=args.count,
                    timeout=args.timeout,
                    protocol_filter=args.protocol,
                    on_packet=_stream_packet,
                )
            else:
                records = capture_scapy(
                    interface=args.interface,
                    bpf_filter=args.bpf_filter,
                    count=args.count,
                    timeout=args.timeout,
                    protocol_filter=args.protocol,
                    on_packet=_stream_packet,
                    save_pcap=args.save_pcap,
                )
        except CaptureError as exc:
            print(f"\n[Capture Error] {exc}", file=sys.stderr)
            return 2
        except KeyboardInterrupt:
            print("\nCapture interrupted by user.")
    elif args.demo:
        records = capture_demo_packets(
            count=args.count if args.count != 20 else 0,
            protocol_filter=args.protocol,
            save_pcap=args.save_pcap,
        )
        print(format_packet_table(records))
    else:
        try:
            records = read_pcap_file(
                args.read,
                count=args.count if args.count != 20 else 0,
                protocol_filter=args.protocol,
            )
        except FileNotFoundError as exc:
            print(f"[Error] {exc}", file=sys.stderr)
            return 2
        print(format_packet_table(records))

    if (args.verbose or args.payload) and records:
        print("\n=== Detailed Packet Inspection ===")
        for record in records:
            print(format_packet_detail(record, show_payload=args.payload))
            print("-" * 72)

    summary = CaptureSummary.from_records(records)
    print(format_capture_summary(summary))

    if args.export_json:
        json_path = export_json(records, args.export_json)
        print(f"Exported JSON report to: {json_path}")
    if args.export_csv:
        csv_path = export_csv(records, args.export_csv)
        print(f"Exported CSV report to : {csv_path}")

    return 0
