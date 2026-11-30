# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

# Name: FortiGate Administrator Login from Multiple IP Addresses
# RTA: fortigate_administrator_login_from_multiple_ip_addresses.py
# Description: Sends two successful FortiGate administrator login events for
#              the same account and appliance from distinct source IP
#              addresses. Point this RTA at an Elastic Agent Fortinet FortiGate
#              integration listener; the listener selects the
#              fortinet_fortigate.log data stream.

from datetime import UTC, datetime, timedelta

from . import OSType, RuleMetadata, register_code_rta
from ._syslog import config_from_environment, send_syslog

DEFAULT_FORTIGATE_SYSLOG_PORT = 9004
APPLIANCE_NAME = "fortigate-rta"
DEVICE_ID = "FGVMTM0000000001"
ADMIN_USER = "rta-admin"
ADMIN_SOURCE_IPS = ("198.51.100.10", "198.51.100.11")
DEVICE_IP = "192.0.2.1"
EVENT_CODE = "0100032001"


def build_fortigate_admin_login_message(source_ip: str, timestamp: datetime) -> str:
    """Build a successful FortiGate administrator login event."""
    event_time = timestamp.astimezone(UTC)
    event_nanoseconds = int(event_time.timestamp() * 1_000_000_000)
    session_number = int(event_time.timestamp())
    return (
        f"<190>date={event_time:%Y-%m-%d} time={event_time:%H:%M:%S} "
        f'devname="{APPLIANCE_NAME}" devid="{DEVICE_ID}" eventtime={event_nanoseconds} tz="+0000" '
        f'logid="{EVENT_CODE}" type="event" subtype="system" level="information" vd="root" '
        f'logdesc="Admin login successful" sn="{session_number}" user="{ADMIN_USER}" '
        f'ui="https({source_ip})" method="https" srcip={source_ip} dstip={DEVICE_IP} '
        f'action="login" status="success" reason="none" profile="super_admin" '
        f'msg="Administrator {ADMIN_USER} logged in successfully from https({source_ip})"'
    )


def build_fortigate_admin_login_messages(timestamp: datetime | None = None) -> tuple[str, str]:
    """Build two recent logins from distinct IPs for one account and device."""
    second_login_time = (timestamp or datetime.now(UTC)).astimezone(UTC)
    first_login_time = second_login_time - timedelta(minutes=1)
    return (
        build_fortigate_admin_login_message(ADMIN_SOURCE_IPS[0], first_login_time),
        build_fortigate_admin_login_message(ADMIN_SOURCE_IPS[1], second_login_time),
    )


@register_code_rta(
    id="4eae889c-9c6f-4f3d-b450-30d3bc78da32",
    name="fortigate_administrator_login_from_multiple_ip_addresses",
    platforms=[OSType.WINDOWS, OSType.LINUX, OSType.MACOS],
    endpoint_rules=[],
    siem_rules=[
        RuleMetadata(
            id="8a556117-3f05-430e-b2eb-7df0100b4e3b",
            name="FortiGate Administrator Login from Multiple IP Addresses",
        )
    ],
    techniques=["T1078"],
)
def main() -> None:
    """Send two successful administrator logins from distinct source IPs."""
    config = config_from_environment(default_port=DEFAULT_FORTIGATE_SYSLOG_PORT)
    send_syslog(build_fortigate_admin_login_messages(), config)
