"""Unit tests for Scapy and raw-socket packet dissection."""

from __future__ import annotations

import socket
import struct

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from packet_analyzer.parser import format_tcp_flags, parse_raw_ipv4_packet, parse_scapy_packet


def test_parse_scapy_tcp_http_packet() -> None:
    pkt = (
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / IP(src="10.0.0.2", dst="93.184.216.34", ttl=64)
        / TCP(sport=51234, dport=80, flags="PA", seq=10, ack=20, window=4096)
        / Raw(load=b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    record = parse_scapy_packet(pkt, index=1)

    assert record.index == 1
    assert record.protocol == "HTTP"
    assert record.src_ip == "10.0.0.2"
    assert record.dst_ip == "93.184.216.34"
    assert record.src_port == 51234
    assert record.dst_port == 80
    assert record.src_mac == "00:11:22:33:44:55"
    assert record.dst_mac == "66:77:88:99:aa:bb"
    assert "PSH,ACK" in record.info
    assert "GET /hello HTTP/1.1" in record.info
    assert record.payload.startswith(b"GET /hello")


def test_parse_scapy_dns_packet() -> None:
    pkt = (
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=44444, dport=53)
        / DNS(id=0x1234, rd=1, qd=DNSQR(qname="openai.com"))
    )
    record = parse_scapy_packet(pkt, index=2)

    assert record.protocol == "DNS"
    assert record.src_port == 44444
    assert record.dst_port == 53
    assert "Query openai.com" in record.info
    assert record.details["qname"] == "openai.com"


def test_parse_scapy_arp_and_icmp_and_ipv6() -> None:
    arp_pkt = Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1, psrc="192.168.1.5", pdst="192.168.1.1"
    )
    arp_rec = parse_scapy_packet(arp_pkt, 1)
    assert arp_rec.protocol == "ARP"
    assert arp_rec.src_ip == "192.168.1.5"
    assert arp_rec.dst_ip == "192.168.1.1"
    assert "Who has 192.168.1.1" in arp_rec.info

    icmp_pkt = Ether() / IP(src="192.168.1.5", dst="1.1.1.1") / ICMP(type=8, code=0)
    icmp_rec = parse_scapy_packet(icmp_pkt, 2)
    assert icmp_rec.protocol == "ICMP"
    assert "Echo Request" in icmp_rec.info

    ipv6_pkt = (
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / ICMPv6EchoRequest()
    )
    ipv6_rec = parse_scapy_packet(ipv6_pkt, 3)
    assert ipv6_rec.protocol == "ICMPv6"
    assert ipv6_rec.src_ip == "2001:db8::1"
    assert ipv6_rec.dst_ip == "2001:db8::2"


def test_parse_raw_ipv4_tcp_packet() -> None:
    payload = b"GET / HTTP/1.1\r\n"
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + 20 + len(payload),
        1234,
        0,
        64,
        6,
        0,
        socket.inet_aton("192.168.0.10"),
        socket.inet_aton("93.184.216.34"),
    )
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        50000,
        80,
        100,
        200,
        (5 << 4),
        0x18,  # PSH + ACK
        65535,
        0,
        0,
    )
    rec = parse_raw_ipv4_packet(ip_header + tcp_header + payload, index=1, timestamp=1700000000.0)

    assert rec.protocol == "HTTP"
    assert rec.src_ip == "192.168.0.10"
    assert rec.dst_ip == "93.184.216.34"
    assert rec.src_port == 50000
    assert rec.dst_port == 80
    assert rec.details["flags"] == "PSH,ACK"
    assert rec.payload == payload


def test_parse_raw_ipv4_udp_and_truncated() -> None:
    udp_header = struct.pack("!HHHH", 12345, 53, 8 + 4, 0)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + 12,
        1,
        0,
        64,
        17,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("8.8.4.4"),
    )
    rec = parse_raw_ipv4_packet(ip_header + udp_header + b"test", index=2, timestamp=1700000001.0)
    assert rec.protocol == "DNS"
    assert rec.src_port == 12345
    assert rec.dst_port == 53
    assert rec.payload == b"test"

    malformed = parse_raw_ipv4_packet(b"\x45\x00\x00", index=3, timestamp=1700000002.0)
    assert malformed.protocol == "MALFORMED"


def test_format_tcp_flags() -> None:
    assert format_tcp_flags(0x12) == "SYN,ACK"
    assert format_tcp_flags("SA") == "SYN,ACK"
    assert format_tcp_flags(0) == "NONE"
