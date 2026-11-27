# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

# Name: Potential DNS Zone Authority Discovery via Dynamic Updates
# RTA: network_dns_update_probes_multiple_zones.py
# Description: Emits three RFC 2136 DNS UPDATE transactions from one synthetic
#              client to one server. Each request names a different zone and
#              receives a NOTAUTH response, satisfying the distinct-zone
#              threshold without contacting a DNS server.
#
#              Requires CAP_NET_RAW and Network Packet Capture DNS decoding.
#              The frames are addressed back to the selected adapter.

import logging
import random
import socket
import struct

from . import OSType, RuleMetadata, register_code_rta
from ._synthetic_tcp import SyntheticTcpError, configured_interface, emit_frames, interface_mac_address

log = logging.getLogger(__name__)

CLIENT_IP = "10.20.30.40"
DNS_SERVER_IP = "10.10.10.10"
DNS_PORT = 53
ZONE_NAMES = ("finance.rta.example", "engineering.rta.example", "support.rta.example")

ETHERTYPE_IPV4 = 0x0800
DNS_TYPE_SOA = 6
DNS_CLASS_IN = 1
DNS_UPDATE_QUERY_FLAGS = 5 << 11
DNS_UPDATE_NOTAUTH_FLAGS = 0x8000 | (5 << 11) | 9


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _encode_dns_name(name: str) -> bytes:
    encoded = bytearray()
    for label in name.rstrip(".").split("."):
        label_bytes = label.encode("ascii")
        encoded.append(len(label_bytes))
        encoded.extend(label_bytes)
    encoded.append(0)
    return bytes(encoded)


def _dns_update_message(message_id: int, flags: int, zone_name: str) -> bytes:
    # RFC 2136 reuses the DNS question section as the Zone section.
    header = struct.pack("!HHHHHH", message_id, flags, 1, 0, 0, 0)
    zone = _encode_dns_name(zone_name) + struct.pack("!HH", DNS_TYPE_SOA, DNS_CLASS_IN)
    return header + zone


def _udp_frame(
    *,
    mac_address: bytes,
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    payload: bytes,
    identification: int,
) -> bytes:
    source_ip_bytes = socket.inet_aton(source_ip)
    destination_ip_bytes = socket.inet_aton(destination_ip)

    udp_length = 8 + len(payload)
    udp_header = struct.pack("!HHHH", source_port, destination_port, udp_length, 0)
    pseudo_header = struct.pack(
        "!4s4sBBH",
        source_ip_bytes,
        destination_ip_bytes,
        0,
        socket.IPPROTO_UDP,
        udp_length,
    )
    udp_checksum = _checksum(pseudo_header + udp_header + payload) or 0xFFFF
    udp_header = struct.pack("!HHHH", source_port, destination_port, udp_length, udp_checksum)

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + udp_length,
        identification,
        0x4000,
        64,
        socket.IPPROTO_UDP,
        0,
        source_ip_bytes,
        destination_ip_bytes,
    )
    ip_checksum = _checksum(ip_header)
    ip_header = ip_header[:10] + struct.pack("!H", ip_checksum) + ip_header[12:]

    ethernet_header = mac_address + mac_address + struct.pack("!H", ETHERTYPE_IPV4)
    return ethernet_header + ip_header + udp_header + payload


@register_code_rta(
    id="6dca9444-70e0-458e-a23f-e94332dc3453",
    name="network_dns_update_probes_multiple_zones",
    platforms=[OSType.LINUX],
    endpoint_rules=[],
    siem_rules=[
        RuleMetadata(
            id="0cb65e55-5458-489c-9674-0b8e5005d8bd",
            name="Potential DNS Zone Authority Discovery via Dynamic Updates",
        )
    ],
    techniques=["T1016"],
)
def main() -> None:
    """Emit NOTAUTH responses to DNS UPDATE probes for three zones."""
    try:
        interface = configured_interface()
        mac_address = interface_mac_address(interface)
        client_port = random.randint(32768, 60000)
        base_message_id = random.randint(1, 0xFFFF - len(ZONE_NAMES))
        frames: list[bytes] = []

        for index, zone_name in enumerate(ZONE_NAMES):
            message_id = base_message_id + index
            query = _dns_update_message(message_id, DNS_UPDATE_QUERY_FLAGS, zone_name)
            response = _dns_update_message(message_id, DNS_UPDATE_NOTAUTH_FLAGS, zone_name)
            frames.append(
                _udp_frame(
                    mac_address=mac_address,
                    source_ip=CLIENT_IP,
                    destination_ip=DNS_SERVER_IP,
                    source_port=client_port,
                    destination_port=DNS_PORT,
                    payload=query,
                    identification=0x6000 + (index * 2),
                )
            )
            frames.append(
                _udp_frame(
                    mac_address=mac_address,
                    source_ip=DNS_SERVER_IP,
                    destination_ip=CLIENT_IP,
                    source_port=DNS_PORT,
                    destination_port=client_port,
                    payload=response,
                    identification=0x6001 + (index * 2),
                )
            )

        log.info("Emitting DNS UPDATE NOTAUTH probes for %d zones on %s", len(ZONE_NAMES), interface)
        emit_frames(frames, interface=interface, interval_seconds=0.02)
    except SyntheticTcpError as error:
        log.error("Unable to emit DNS UPDATE probes: %s", error)
