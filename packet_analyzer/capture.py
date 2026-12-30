"""Packet capturing backends (Scapy, raw Python socket, PCAP files, and demo traffic)."""

from __future__ import annotations

import os
import socket
import time
from collections.abc import Callable
from pathlib import Path

from scapy.all import get_if_list, rdpcap, sniff, wrpcap
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

from .models import PacketRecord
from .parser import parse_raw_ipv4_packet, parse_scapy_packet

PacketCallback = Callable[[PacketRecord], None]


class CaptureError(RuntimeError):
    """Raised when live packet capture cannot start or fails."""


def list_interfaces() -> list[str]:
    """Return available network interface names discovered by Scapy."""
    return [str(iface) for iface in get_if_list()]


def capture_scapy(
    interface: str | None = None,
    bpf_filter: str | None = None,
    count: int = 20,
    timeout: int | None = 15,
    protocol_filter: str | None = None,
    on_packet: PacketCallback | None = None,
    save_pcap: str | Path | None = None,
) -> list[PacketRecord]:
    """Capture live packets using Scapy's sniff()."""
    records: list[PacketRecord] = []
    raw_packets: list[Packet] = []
    proto_target = protocol_filter.upper() if protocol_filter else None

    def _handle(pkt: Packet) -> None:
        record = parse_scapy_packet(pkt, len(records) + 1)
        if proto_target and record.protocol.upper() != proto_target:
            return
        raw_packets.append(pkt)
        records.append(record)
        if on_packet is not None:
            on_packet(record)

    sniff_kwargs: dict[str, object] = {
        "prn": _handle,
        "store": False,
        "count": count if count > 0 else 0,
    }
    if interface:
        sniff_kwargs["iface"] = interface
    if bpf_filter:
        sniff_kwargs["filter"] = bpf_filter
    if timeout is not None and timeout > 0:
        sniff_kwargs["timeout"] = timeout

    try:
        sniff(**sniff_kwargs)
    except PermissionError as exc:
        raise CaptureError(
            "Permission denied for live packet capture. Run as Administrator (Windows) or with sudo/root (Linux/macOS)."
        ) from exc
    except OSError as exc:
        raise CaptureError(
            f"Scapy live capture failed ({exc}). On Windows, ensure Npcap is installed or try '--backend socket' as Administrator."
        ) from exc
    except RuntimeError as exc:
        raise CaptureError(
            f"Scapy capture unavailable ({exc}). Try '--demo' or '--read <file.pcap>' for offline inspection."
        ) from exc

    if save_pcap and raw_packets:
        wrpcap(str(save_pcap), raw_packets)

    return records


def _resolve_bind_ip(host_ip: str | None) -> str:
    """Resolve a local IPv4 address for raw socket binding."""
    if host_ip:
        return host_ip
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("8.8.8.8", 80))
            return str(probe.getsockname()[0])
    except OSError:
        return socket.gethostbyname(socket.gethostname())


def capture_raw_socket(
    host_ip: str | None = None,
    count: int = 20,
    timeout: int | None = 15,
    protocol_filter: str | None = None,
    on_packet: PacketCallback | None = None,
) -> list[PacketRecord]:
    """Capture live IPv4 packets using Python's built-in raw socket."""
    bind_ip = _resolve_bind_ip(host_ip)
    proto_target = protocol_filter.upper() if protocol_filter else None
    is_windows = os.name == "nt"
    records: list[PacketRecord] = []

    try:
        sock_proto = socket.IPPROTO_IP if is_windows else socket.IPPROTO_TCP
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, sock_proto)
    except PermissionError as exc:
        raise CaptureError(
            "Permission denied opening raw socket. Run your terminal as Administrator (Windows) or root (Linux/macOS)."
        ) from exc
    except OSError as exc:
        raise CaptureError(f"Failed to create raw socket: {exc}") from exc

    promiscuous_enabled = False
    try:
        sniffer.bind((bind_ip, 0))
        sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        if is_windows and hasattr(socket, "SIO_RCVALL"):
            sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            promiscuous_enabled = True

        sniffer.settimeout(1.0)
        deadline = (time.monotonic() + timeout) if (timeout is not None and timeout > 0) else None

        while count <= 0 or len(records) < count:
            if deadline is not None and time.monotonic() >= deadline:
                break
            try:
                raw_data, _addr = sniffer.recvfrom(65535)
            except TimeoutError:
                continue
            except socket.timeout:
                continue

            record = parse_raw_ipv4_packet(raw_data, len(records) + 1)
            if proto_target and record.protocol.upper() != proto_target:
                continue
            records.append(record)
            if on_packet is not None:
                on_packet(record)
    except PermissionError as exc:
        raise CaptureError(
            "Permission denied enabling promiscuous mode. Run as Administrator."
        ) from exc
    except OSError as exc:
        raise CaptureError(f"Raw socket capture error on {bind_ip}: {exc}") from exc
    finally:
        if promiscuous_enabled and hasattr(socket, "SIO_RCVALL"):
            try:
                sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
        sniffer.close()

    return records


def read_pcap_file(
    path: str | Path,
    count: int = 0,
    protocol_filter: str | None = None,
) -> list[PacketRecord]:
    """Read and dissect packets from a .pcap or .pcapng file."""
    pcap_path = Path(path)
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    packets = rdpcap(str(pcap_path))
    proto_target = protocol_filter.upper() if protocol_filter else None
    records: list[PacketRecord] = []

    for pkt in packets:
        record = parse_scapy_packet(pkt, len(records) + 1)
        if proto_target and record.protocol.upper() != proto_target:
            continue
        records.append(record)
        if count > 0 and len(records) >= count:
            break

    return records


def write_pcap_file(path: str | Path, packets: list[Packet]) -> Path:
    """Write Scapy packets to a .pcap file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(out_path), packets)
    return out_path


def build_demo_scapy_packets(base_time: float | None = None) -> list[Packet]:
    """Construct a realistic sequence of network packets for demo and testing."""
    t0 = base_time if base_time is not None else time.time()
    client_mac = "aa:bb:cc:dd:ee:01"
    gateway_mac = "aa:bb:cc:dd:ee:fe"
    broadcast_mac = "ff:ff:ff:ff:ff:ff"
    client_ip = "192.168.1.42"
    gateway_ip = "192.168.1.1"
    dns_ip = "8.8.8.8"
    web_ip = "93.184.216.34"

    packets: list[Packet] = [
        Ether(src=client_mac, dst=broadcast_mac)
        / ARP(op=1, hwsrc=client_mac, psrc=client_ip, hwdst="00:00:00:00:00:00", pdst=gateway_ip),
        Ether(src=gateway_mac, dst=client_mac)
        / ARP(op=2, hwsrc=gateway_mac, psrc=gateway_ip, hwdst=client_mac, pdst=client_ip),
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src=client_ip, dst=dns_ip, ttl=64)
        / UDP(sport=53512, dport=53)
        / DNS(id=0x1A2B, rd=1, qd=DNSQR(qname="example.com")),
        Ether(src=gateway_mac, dst=client_mac)
        / IP(src=dns_ip, dst=client_ip, ttl=57)
        / UDP(sport=53, dport=53512)
        / DNS(
            id=0x1A2B,
            qr=1,
            aa=1,
            qd=DNSQR(qname="example.com"),
            an=DNSRR(rrname="example.com", ttl=300, rdata=web_ip),
        ),
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src=client_ip, dst=web_ip, ttl=64)
        / TCP(sport=54120, dport=80, flags="S", seq=1000, ack=0, window=64240),
        Ether(src=gateway_mac, dst=client_mac)
        / IP(src=web_ip, dst=client_ip, ttl=56)
        / TCP(sport=80, dport=54120, flags="SA", seq=5000, ack=1001, window=65535),
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src=client_ip, dst=web_ip, ttl=64)
        / TCP(sport=54120, dport=80, flags="A", seq=1001, ack=5001, window=64240),
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src=client_ip, dst=web_ip, ttl=64)
        / TCP(sport=54120, dport=80, flags="PA", seq=1001, ack=5001, window=64240)
        / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PacketAnalyzer/1.0\r\n\r\n"),
        Ether(src=gateway_mac, dst=client_mac)
        / IP(src=web_ip, dst=client_ip, ttl=56)
        / TCP(sport=80, dport=54120, flags="PA", seq=5080, ack=1080, window=65535)
        / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\nHello, World!"),
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src=client_ip, dst=gateway_ip, ttl=64)
        / ICMP(type=8, code=0)
        / Raw(load=b"ping-payload-01"),
        Ether(src=gateway_mac, dst=client_mac)
        / IP(src=gateway_ip, dst=client_ip, ttl=64)
        / ICMP(type=0, code=0)
        / Raw(load=b"ping-payload-01"),
    ]

    for idx, pkt in enumerate(packets):
        pkt.time = t0 + idx * 0.045

    return packets


def capture_demo_packets(
    count: int = 0,
    protocol_filter: str | None = None,
    save_pcap: str | Path | None = None,
) -> list[PacketRecord]:
    """Generate and dissect realistic demo packets without needing root or Npcap."""
    raw_packets = build_demo_scapy_packets()
    if save_pcap:
        write_pcap_file(save_pcap, raw_packets)

    proto_target = protocol_filter.upper() if protocol_filter else None
    records: list[PacketRecord] = []
    for pkt in raw_packets:
        record = parse_scapy_packet(pkt, len(records) + 1)
        if proto_target and record.protocol.upper() != proto_target:
            continue
        records.append(record)
        if count > 0 and len(records) >= count:
            break
    return records
