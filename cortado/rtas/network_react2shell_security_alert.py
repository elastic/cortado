# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

# Name: React2Shell Network Security Alert
# RTA: network_react2shell_security_alert.py
# Description: Sends a synthetic PAN-OS vulnerability threat event for a React
#              Server Components remote code execution attempt. Point this RTA
#              at an Elastic Agent Palo Alto Next-Gen Firewall integration
#              syslog listener; the listener selects the panw.panos data stream.
#
#              After PAN-OS ingest processing, the event has:
#                - event.action = "exploit_detected"
#                - panw.panos.threat.name containing "React Server"
#
#              This exercises the PAN-OS branch of the React2Shell Network
#              Security Alert rule without requiring a Palo Alto firewall or a
#              vulnerable React application.

from datetime import UTC, datetime

from . import OSType, RuleMetadata, register_code_rta
from ._syslog import config_from_environment, send_syslog

DEFAULT_PANOS_SYSLOG_PORT = 9001
SYSLOG_PRIORITY = 14
APPLIANCE_SERIAL = "RTA-PAN-001"
OBSERVER_HOSTNAME = "rta-panos"
SOURCE_IP = "198.51.100.66"
DESTINATION_IP = "192.0.2.80"
THREAT_ID = "9999999"
THREAT_NAME = f"React Server Components Remote Code Execution Attempt ({THREAT_ID})"

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _syslog_timestamp(timestamp: datetime) -> str:
    return f"{_MONTHS[timestamp.month - 1]} {timestamp.day:2d} {timestamp:%H:%M:%S}"


def build_react2shell_panos_message(timestamp: datetime | None = None) -> str:
    """Build a PAN-OS THREAT CSV event consumed by the panw.panos pipeline."""
    event_time = (timestamp or datetime.now(UTC)).astimezone(UTC)
    panos_timestamp = event_time.strftime("%Y/%m/%d %H:%M:%S")

    threat_fields = [
        SOURCE_IP,
        DESTINATION_IP,
        "",
        "",
        "allow-web",
        "",
        "",
        "web-browsing",
        "vsys1",
        "untrust",
        "dmz",
        "ethernet1/1",
        "ethernet1/2",
        "cortado",
        panos_timestamp,
        "1000001",
        "1",
        "54321",
        "443",
        "0",
        "0",
        "0x0",
        "tcp",
        "reset-both",
        "react.example.com/_next/server-action",
        THREAT_NAME,
        "computer-and-internet-info",
        "critical",
        "client-to-server",
        "1000002",
        "0x0",
        "United States",
        "Private",
    ]

    return (
        f"<{SYSLOG_PRIORITY}>{_syslog_timestamp(event_time)} {OBSERVER_HOSTNAME} "
        f"1,{panos_timestamp},{APPLIANCE_SERIAL},THREAT,vulnerability,2305,{panos_timestamp}," + ",".join(threat_fields)
    )


@register_code_rta(
    id="d164454c-df2d-49dc-a0f6-8662c7a6ebcc",
    name="network_react2shell_security_alert",
    platforms=[OSType.WINDOWS, OSType.LINUX, OSType.MACOS],
    endpoint_rules=[],
    siem_rules=[
        RuleMetadata(
            id="1aefed68-eecd-47cc-9044-4a394b60061d",
            name="React2Shell Network Security Alert",
        )
    ],
    techniques=["T1190", "T1059", "T1059.007"],
)
def main() -> None:
    """Send one synthetic React2Shell PAN-OS threat event."""
    config = config_from_environment(default_port=DEFAULT_PANOS_SYSLOG_PORT)
    send_syslog([build_react2shell_panos_message()], config)
