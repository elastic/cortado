# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

# Name: Potential On-Path Relay in a TCP Flow
# RTA: network_potential_on_path_relay_in_tcp_flow.py
# Description: Emits three Ethernet views of one synthetic IPv4 TCP flow. The
#              first view travels directly from MAC A to MAC B. Six seconds
#              later, the same IP five-tuple appears on the A-to-relay and
#              relay-to-B Ethernet legs, emulating a path change caused by ARP
#              cache poisoning.
#
#              The two IP endpoints use RFC 2544 benchmarking addresses and all
#              Ethernet addresses are locally administered. Requires CAP_NET_RAW
#              and a Packetbeat flow sensor on the selected interface. Set
#              CORTADO_NETWORK_INTERFACE when the default-route interface is not
#              the monitored interface.

import logging
import socket
import struct
import time

from . import OSType, RuleMetadata, register_code_rta
from ._synthetic_tcp import SyntheticTcpError, configured_interface, emit_frames

log = logging.getLogger(__name__)

PEER_A_IP = "198.18.0.10"
PEER_B_IP = "198.18.0.20"
SOURCE_PORT = 41000
DESTINATION_PORT = 443

PEER_A_MAC = bytes.fromhex("02000000000a")
PEER_B_MAC = bytes.fromhex("02000000000b")
RELAY_MAC = bytes.fromhex("020000000066")

ETHERTYPE_IPV4 = 0x0800
DIRECT_PATH_AGE_SECONDS = 6.0
FRAME_INTERVAL_SECONDS = 0.05

TCP_SYN = 0x02
TCP_ACK = 0x10


def _ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _build_frame(
    *,
    source_mac: bytes,
    destination_mac: bytes,
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    sequence: int,
    acknowledgement: int,
    flags: int,
    identification: int,
) -> bytes:
    """Build one Ethernet/IPv4/TCP frame for a synthetic path leg."""
    source_ip_bytes = socket.inet_aton(source_ip)
    destination_ip_bytes = socket.inet_aton(destination_ip)

    tcp_header = struct.pack(
        "!HHIIBBHHH",
        source_port,
        destination_port,
        sequence,
        acknowledgement,
        5 << 4,
        flags,
        64240,
        0,
        0,
    )
    pseudo_header = struct.pack(
        "!4s4sBBH",
        source_ip_bytes,
        destination_ip_bytes,
        0,
        socket.IPPROTO_TCP,
        len(tcp_header),
    )
    tcp_checksum = _ones_complement_checksum(pseudo_header + tcp_header)
    tcp_header = tcp_header[:16] + struct.pack("!H", tcp_checksum) + tcp_header[18:]

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp_header),
        identification,
        0x4000,
        64,
        socket.IPPROTO_TCP,
        0,
        source_ip_bytes,
        destination_ip_bytes,
    )
    ip_checksum = _ones_complement_checksum(ip_header)
    ip_header = ip_header[:10] + struct.pack("!H", ip_checksum) + ip_header[12:]

    ethernet_header = destination_mac + source_mac + struct.pack("!H", ETHERTYPE_IPV4)
    return ethernet_header + ip_header + tcp_header


def _build_leg(source_mac: bytes, destination_mac: bytes, identification: int) -> tuple[bytes, ...]:
    """Build a TCP handshake observed across one Ethernet leg."""
    client_sequence = 0x10203040
    server_sequence = 0x50607080
    return (
        _build_frame(
            source_mac=source_mac,
            destination_mac=destination_mac,
            source_ip=PEER_A_IP,
            destination_ip=PEER_B_IP,
            source_port=SOURCE_PORT,
            destination_port=DESTINATION_PORT,
            sequence=client_sequence,
            acknowledgement=0,
            flags=TCP_SYN,
            identification=identification,
        ),
        _build_frame(
            source_mac=destination_mac,
            destination_mac=source_mac,
            source_ip=PEER_B_IP,
            destination_ip=PEER_A_IP,
            source_port=DESTINATION_PORT,
            destination_port=SOURCE_PORT,
            sequence=server_sequence,
            acknowledgement=client_sequence + 1,
            flags=TCP_SYN | TCP_ACK,
            identification=identification + 1,
        ),
        _build_frame(
            source_mac=source_mac,
            destination_mac=destination_mac,
            source_ip=PEER_A_IP,
            destination_ip=PEER_B_IP,
            source_port=SOURCE_PORT,
            destination_port=DESTINATION_PORT,
            sequence=client_sequence + 1,
            acknowledgement=server_sequence + 1,
            flags=TCP_ACK,
            identification=identification + 2,
        ),
    )


@register_code_rta(
    id="0b14d392-d848-4ef9-9f7d-5e86a43c74b0",
    name="network_potential_on_path_relay_in_tcp_flow",
    platforms=[OSType.LINUX],
    endpoint_rules=[],
    siem_rules=[
        RuleMetadata(
            id="afd05c1d-8e53-4dc5-94c3-fd8ba0b3bf21",
            name="Potential On-Path Relay in a TCP Flow",
        )
    ],
    techniques=["T1557", "T1557.002"],
)
def main() -> None:
    """Emit a direct TCP path followed by two legs through a relay MAC."""
    try:
        interface = configured_interface()
        direct_frames = _build_leg(PEER_A_MAC, PEER_B_MAC, 0x4000)
        relay_frames = (
            *_build_leg(PEER_A_MAC, RELAY_MAC, 0x5000),
            *_build_leg(RELAY_MAC, PEER_B_MAC, 0x6000),
        )

        log.info(
            "Emitting direct path %s -> %s on %s, then relay path through %s",
            PEER_A_MAC.hex(":"),
            PEER_B_MAC.hex(":"),
            interface,
            RELAY_MAC.hex(":"),
        )
        emit_frames(direct_frames, interface=interface, interval_seconds=FRAME_INTERVAL_SECONDS)
        time.sleep(DIRECT_PATH_AGE_SECONDS)
        emit_frames(relay_frames, interface=interface, interval_seconds=FRAME_INTERVAL_SECONDS)
    except SyntheticTcpError as error:
        log.error("Unable to emit potential on-path relay flow: %s", error)
