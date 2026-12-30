# Network Packet Analyzer

A Python CLI for sample traffic generation, authorized live capture, PCAP/PCAPNG inspection, protocol parsing, filtering, and JSON/CSV reporting.

## Features

- Demo mode with ARP, DNS, TCP/HTTP, and ICMP sample packets.
- Scapy live capture with interface and BPF filter options.
- Raw IPv4 socket capture backend where supported.
- Offline PCAP/PCAPNG parsing.
- Protocol/header summaries, optional packet detail and bounded payload display.
- PCAP, JSON, and CSV export options.

## Requirements and installation

- Python 3.10+
- Scapy (see packet_analyzer/requirements.txt)
- Npcap on Windows for Scapy live capture; elevated privileges may be required for live capture.

From the repository root:

    python -m pip install -r packet_analyzer/requirements.txt

## Usage

All examples run from the repository root. The entry point is main.py.

Show help:

    python main.py --help

Run demo traffic without capture privileges:

    python main.py --demo
    python main.py --demo --verbose --payload

List interfaces and capture live traffic (only on an authorized interface):

    python main.py --list-interfaces
    python main.py --backend scapy --count 25 --timeout 15 --filter "tcp or udp" --save-pcap capture.pcap

Use raw-socket capture (OS permissions and support vary):

    python main.py --backend socket --count 20 --timeout 10

Read an existing capture and export reports:

    python main.py --read capture.pcap --protocol HTTP --export-json report.json --export-csv report.csv

The default packet count is 20. Use --count 0 to process all matching packets. --filter is supported only by live Scapy capture. --save-pcap is supported in demo and live Scapy modes, not offline read or raw-socket mode.

## Tests

Install test and capture dependencies from the repository root:

    python -m pip install -r requirements-dev.txt -r packet_analyzer/requirements.txt
    python -m pytest tests -v

## Output

The CLI shows packet index, time, protocol, source/destination, bytes, and summary information. Verbose mode displays normalized headers. Payload mode shows a hex/ASCII view. JSON includes packet records and a summary; CSV contains flattened packet rows.

## Limitations and safe use

- HTTPS/TLS payloads remain encrypted; the analyzer does not decrypt TLS.
- Protocol recognition by port/payload prefix is heuristic.
- The raw socket parser covers IPv4 and common transports; Scapy provides broader layer support.
- Packet contents can contain private data. Capture only systems and networks you own or are permitted to monitor.
