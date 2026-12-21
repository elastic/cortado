# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

from . import OSType, RuleMetadata, register_code_rta
from ._redis_log_fixtures import FixtureEvent, write_fixture

NAME = "redis_replication_redirected_to_public_address"


@register_code_rta(
    id="b644d538-bae0-4164-bd72-3be568e056c6",
    name=NAME,
    platforms=[OSType.LINUX],
    siem_rules=[
        RuleMetadata(id="6a1a2e8a-e3d9-4cd7-8b78-39a4e7e112e4", name="Redis Replication Redirected to a Public Address")
    ],
    techniques=["T1565.001"],
)
def main() -> None:
    """Write two matching public IP notices and two excluded notices; make no connections."""
    client = "id=42 addr=192.0.2.10:43210 laddr=192.0.2.20:6379"
    addresses = (
        "1.1.1.1",  # Public IPv4
        "2606:4700:4700::1111",  # Public IPv6
        "10.0.0.2",  # Private IPv4
        "2001:db8::2",  # Documentation IPv6
    )
    write_fixture(
        NAME,
        "redis.log",
        (
            FixtureEvent(
                {
                    "message": f"REPLICAOF {address}:6379 enabled (user request from '{client}')",
                    "redis": {"log": {"role": "slave"}},
                    "log": {"level": "notice"},
                    "process": {"pid": 1234},
                }
            )
            for address in addresses
        ),
    )
