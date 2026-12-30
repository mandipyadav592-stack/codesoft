# Network Packet Analyzer

A modular Python application to capture, dissect, and inspect network packets in a clear, organized format using **Scapy** and Python's built-in **Socket** library.

## Features

- **Dual Live Capture Backends**:
  - **Scapy (`--backend scapy`)**: Full Layer 2/3/4/7 dissection (`Ether`, `ARP`, `IP`, `IPv6`, `TCP`, `UDP`, `DNS`, `ICMP`, `HTTP`, `HTTPS`) with BPF filter support (`--filter`).
  - **Raw Python Socket (`--backend socket`)**: Built-in `AF_INET` / `SOCK_RAW` IPv4 capture with `struct`-based header parsing.
- **Offline `.pcap` / `.pcapng` Analysis (`--read`)**: Load and inspect saved packet captures.
- **Built-in Demo Mode (`--demo`)**: Generate and inspect realistic sample traffic (ARP, DNS, TCP 3-way handshake, HTTP GET/200, ICMP echo) without needing root privileges or Npcap.
- **Organized Output & Reporting**:
  - Aligned packet summary table (`#`, `Time`, `Protocol`, `Source`, `Destination`, `Bytes`, `Info`)
  - Detailed per-packet header inspection (`--verbose`)
  - Side-by-side Hex + ASCII payload dump (`--payload`)
  - Capture summary with protocol breakdown, top IPs, and top ports
  - Export to `.pcap` (`--save-pcap`), JSON (`--export-json`), and CSV (`--export-csv`)

## Project Structure

```text
codesoft/
├── main.py
├── README.md
├── packet_analyzer/
│   ├── __init__.py
│   ├── models.py       # PacketRecord & CaptureSummary dataclasses
│   ├── parser.py       # Scapy & raw-socket IPv4/TCP/UDP/ICMP/DNS/ARP/HTTP dissection
│   ├── capture.py      # Scapy sniff, raw socket, PCAP read/write, and demo traffic
│   ├── formatter.py    # Table, detailed view, hex/ASCII dump, summary, JSON/CSV export
│   └── cli.py          # Command-line interface
└── tests/
    ├── test_parser.py
    └── test_formatter_and_cli.py
```

## Requirements

- Python 3.10+
- `scapy` (`pip install scapy`)
- For **live packet capture**:
  - **Windows**: Run your terminal as **Administrator**. For `--backend scapy`, [Npcap](https://npcap.com/) is required; otherwise use `--backend socket` (IPv4) or `--demo` / `--read`.
  - **Linux / macOS**: Run with `sudo` (or grant `CAP_NET_RAW` / `CAP_NET_ADMIN`).

## Usage

### 1. Run Built-in Demo (No Admin / Npcap Required)
```bash
python main.py --demo
```

### 2. Detailed Inspection with Payload Hex/ASCII Dump
```bash
python main.py --demo --verbose --payload
```

### 3. Live Packet Capture (Scapy Backend)
```bash
python main.py --list-interfaces
python main.py --count 25 --timeout 15 --filter "tcp or udp" --save-pcap capture.pcap
```

### 4. Live Packet Capture (Raw Socket Backend)
```bash
python main.py --backend socket --count 20 --timeout 10
```

### 5. Analyze an Existing PCAP File & Export Reports
```bash
python main.py --read capture.pcap --protocol HTTP --export-json report.json --export-csv report.csv
```

## Running Tests

```bash
pytest -v
```
