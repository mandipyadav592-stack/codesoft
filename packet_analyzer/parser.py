"""Packet dissection and protocol inspection for Scapy and raw IPv4 packets."""

from __future__ import annotations

import struct
import time
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

from .models import PacketRecord

_TCP_FLAG_NAMES = (
    ("F", 0x01, "FIN"),
    ("S", 0x02, "SYN"),
    ("R", 0x04, "RST"),
    ("P", 0x08, "PSH"),
    ("A", 0x10, "ACK"),
    ("U", 0x20, "URG"),
    ("E", 0x40, "ECE"),
    ("C", 0x80, "CWR"),
)

_IP_PROTO_NAMES = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
}

_ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
}

_WELL_KNOWN_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SUBMISSION",
    993: "IMAPS",
    3306: "MYSQL",
    5432: "POSTGRES",
    6379: "REDIS",
    8080: "HTTP-ALT",
}


def format_tcp_flags(flags_value: int | str) -> str:
    """Convert TCP flags bitmask or Scapy FlagValue into readable flag names."""
    if isinstance(flags_value, str):
        mapping = {short: full for short, _, full in _TCP_FLAG_NAMES}
        names = [mapping.get(ch, ch) for ch in flags_value if ch in mapping]
        return ",".join(names) if names else flags_value

    int_val = int(flags_value)
    names = [full for _, mask, full in _TCP_FLAG_NAMES if int_val & mask]
    return ",".join(names) if names else "NONE"


def _detect_app_protocol(
    transport_proto: str,
    src_port: int | None,
    dst_port: int | None,
    payload: bytes,
) -> str:
    """Infer higher-level application protocol from ports or payload prefix."""
    ports = {p for p in (src_port, dst_port) if p is not None}
    if 53 in ports:
        return "DNS"
    if 443 in ports:
        return "HTTPS"
    if 80 in ports or 8080 in ports:
        if payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"HTTP/")):
            return "HTTP"
        return "HTTP"
    if 22 in ports:
        return "SSH"
    if 21 in ports or 20 in ports:
        return "FTP"
    if 25 in ports or 587 in ports:
        return "SMTP"
    if 123 in ports:
        return "NTP"
    return transport_proto


def _extract_http_summary(payload: bytes) -> str | None:
    """Extract first request/status line from HTTP-like payload if present."""
    if not payload:
        return None
    prefixes = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"HTTP/")
    if not payload.startswith(prefixes):
        return None
    first_line = payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
    return first_line.decode("utf-8", errors="replace")[:100]


def _extract_dns_info(dns_layer: DNS) -> tuple[str, dict[str, Any]]:
    """Build a concise DNS summary and metadata dictionary."""
    is_response = bool(dns_layer.qr)
    qd_list = dns_layer.qd if isinstance(dns_layer.qd, (list, tuple)) else ([dns_layer.qd] if dns_layer.qd is not None else [])
    an_list = dns_layer.an if isinstance(dns_layer.an, (list, tuple)) else ([dns_layer.an] if dns_layer.an is not None else [])

    details: dict[str, Any] = {
        "dns_id": int(dns_layer.id or 0),
        "qr": "response" if is_response else "query",
        "qdcount": int(dns_layer.qdcount) if dns_layer.qdcount is not None else len(qd_list),
        "ancount": int(dns_layer.ancount) if dns_layer.ancount is not None else len(an_list),
    }

    qname = ""
    if qd_list and isinstance(qd_list[0], DNSQR):
        raw_qname = qd_list[0].qname
        qname = raw_qname.decode("utf-8", errors="replace").rstrip(".") if isinstance(raw_qname, bytes) else str(raw_qname).rstrip(".")
        details["qname"] = qname

    if is_response:
        answers: list[str] = []
        for entry in an_list:
            rr = entry
            while rr is not None and isinstance(rr, DNSRR):
                rdata = rr.rdata.decode("utf-8", errors="replace") if isinstance(rr.rdata, bytes) else str(rr.rdata)
                answers.append(rdata)
                rr = rr.payload if isinstance(rr.payload, DNSRR) else None
        if answers:
            details["answers"] = answers
            return f"Response {qname} -> {', '.join(answers[:3])}", details
        return f"Response {qname}".strip(), details

    return f"Query {qname}".strip(), details


def parse_scapy_packet(pkt: Packet, index: int) -> PacketRecord:
    """Dissect a Scapy Packet into a normalized PacketRecord."""
    ts = float(getattr(pkt, "time", time.time()))
    length = len(pkt)
    src_mac = "-"
    dst_mac = "-"
    src_ip = "-"
    dst_ip = "-"
    src_port: int | None = None
    dst_port: int | None = None
    protocol = "OTHER"
    info_parts: list[str] = []
    details: dict[str, Any] = {}

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        src_mac = str(eth.src)
        dst_mac = str(eth.dst)
        details["eth_type"] = hex(int(eth.type))

    payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        protocol = "ARP"
        src_ip = str(arp.psrc)
        dst_ip = str(arp.pdst)
        src_mac = str(arp.hwsrc)
        dst_mac = str(arp.hwdst)
        op_name = "Request" if int(arp.op) == 1 else "Reply" if int(arp.op) == 2 else f"Op={arp.op}"
        details["arp_op"] = op_name
        info_parts.append(f"{op_name}: Who has {dst_ip}? Tell {src_ip}" if int(arp.op) == 1 else f"{op_name}: {src_ip} is at {src_mac}")
    else:
        if pkt.haslayer(IP):
            ip = pkt[IP]
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            protocol = _IP_PROTO_NAMES.get(int(ip.proto), f"IP({ip.proto})")
            details["ip_version"] = 4
            details["ttl"] = int(ip.ttl)
            details["ip_id"] = int(ip.id)
        elif pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            src_ip = str(ip6.src)
            dst_ip = str(ip6.dst)
            protocol = _IP_PROTO_NAMES.get(int(ip6.nh), f"IPv6({ip6.nh})")
            details["ip_version"] = 6
            details["hop_limit"] = int(ip6.hlim)

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            flags_str = format_tcp_flags(int(tcp.flags))
            protocol = _detect_app_protocol("TCP", src_port, dst_port, payload)
            details["flags"] = flags_str
            details["seq"] = int(tcp.seq)
            details["ack"] = int(tcp.ack)
            details["window"] = int(tcp.window)
            info_parts.append(f"[{flags_str}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window}")
            http_line = _extract_http_summary(payload)
            if http_line:
                protocol = "HTTP"
                info_parts.append(http_line)
                details["http_line"] = http_line

        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            protocol = _detect_app_protocol("UDP", src_port, dst_port, payload)
            details["udp_len"] = int(udp.len) if udp.len is not None else len(bytes(udp))
            if pkt.haslayer(DNS):
                protocol = "DNS"
                dns_info, dns_details = _extract_dns_info(pkt[DNS])
                details.update(dns_details)
                info_parts.append(dns_info)
            else:
                service = _WELL_KNOWN_PORTS.get(dst_port) or _WELL_KNOWN_PORTS.get(src_port)
                if service:
                    info_parts.append(f"{service} Len={len(payload)}")
                else:
                    info_parts.append(f"Len={len(payload)}")

        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            protocol = "ICMP"
            icmp_type = int(icmp.type)
            icmp_code = int(icmp.code)
            type_name = _ICMP_TYPES.get(icmp_type, f"Type {icmp_type}")
            details["icmp_type"] = icmp_type
            details["icmp_code"] = icmp_code
            info_parts.append(f"{type_name} (type={icmp_type}, code={icmp_code})")

        elif pkt.haslayer(ICMPv6EchoRequest):
            protocol = "ICMPv6"
            info_parts.append("Echo Request")
        elif pkt.haslayer(ICMPv6EchoReply):
            protocol = "ICMPv6"
            info_parts.append("Echo Reply")

    if not info_parts:
        info_parts.append(f"{protocol} {length} bytes")

    return PacketRecord(
        index=index,
        timestamp=ts,
        length=length,
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        src_mac=src_mac,
        dst_mac=dst_mac,
        info=" | ".join(info_parts),
        payload=payload,
        details=details,
    )


def _format_ipv4(raw_addr: bytes) -> str:
    """Format 4 raw bytes as dotted-decimal IPv4 address."""
    return ".".join(str(b) for b in raw_addr)


def parse_raw_ipv4_packet(raw_bytes: bytes, index: int, timestamp: float | None = None) -> PacketRecord:
    """Dissect a raw IPv4 packet (from Python raw socket) using struct."""
    ts = timestamp if timestamp is not None else time.time()
    if len(raw_bytes) < 20:
        return PacketRecord(
            index=index,
            timestamp=ts,
            length=len(raw_bytes),
            protocol="MALFORMED",
            info=f"Truncated IPv4 packet ({len(raw_bytes)} bytes)",
            payload=raw_bytes,
        )

    ver_ihl, _tos, total_len, ip_id, _flags_frag, ttl, proto_num, _checksum, src_raw, dst_raw = struct.unpack(
        "!BBHHHBBH4s4s", raw_bytes[:20]
    )
    ihl = (ver_ihl & 0x0F) * 4
    src_ip = _format_ipv4(src_raw)
    dst_ip = _format_ipv4(dst_raw)
    protocol = _IP_PROTO_NAMES.get(proto_num, f"IP({proto_num})")
    details: dict[str, Any] = {
        "ip_version": ver_ihl >> 4,
        "ttl": ttl,
        "ip_id": ip_id,
        "total_len": total_len,
    }

    body = raw_bytes[ihl:]
    src_port: int | None = None
    dst_port: int | None = None
    payload = body
    info = f"{protocol} {len(raw_bytes)} bytes"

    if proto_num == 6 and len(body) >= 20:
        src_port, dst_port, seq, ack, offset_reserved, flags, window = struct.unpack("!HHIIBBH", body[:16])
        data_offset = (offset_reserved >> 4) * 4
        payload = body[data_offset:] if data_offset <= len(body) else b""
        flags_str = format_tcp_flags(flags)
        protocol = _detect_app_protocol("TCP", src_port, dst_port, payload)
        details.update({"flags": flags_str, "seq": seq, "ack": ack, "window": window})
        info = f"[{flags_str}] Seq={seq} Ack={ack} Win={window}"
        http_line = _extract_http_summary(payload)
        if http_line:
            protocol = "HTTP"
            info = f"{info} | {http_line}"
            details["http_line"] = http_line

    elif proto_num == 17 and len(body) >= 8:
        src_port, dst_port, udp_len, _udp_chk = struct.unpack("!HHHH", body[:8])
        payload = body[8:]
        protocol = _detect_app_protocol("UDP", src_port, dst_port, payload)
        details["udp_len"] = udp_len
        info = f"{protocol} Len={len(payload)}"

    elif proto_num == 1 and len(body) >= 4:
        icmp_type, icmp_code, _icmp_chk = struct.unpack("!BBH", body[:4])
        payload = body[4:]
        protocol = "ICMP"
        type_name = _ICMP_TYPES.get(icmp_type, f"Type {icmp_type}")
        details.update({"icmp_type": icmp_type, "icmp_code": icmp_code})
        info = f"{type_name} (type={icmp_type}, code={icmp_code})"

    return PacketRecord(
        index=index,
        timestamp=ts,
        length=len(raw_bytes),
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        info=info,
        payload=payload,
        details=details,
    )
