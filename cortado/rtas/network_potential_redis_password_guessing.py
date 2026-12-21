# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

from . import OSType, RuleMetadata, register_code_rta
from ._redis_log_fixtures import FixtureEvent, write_fixture

NAME = "network_potential_redis_password_guessing"


@register_code_rta(
    id="0f3f958b-2efd-44d5-99f1-400726154ac6",
    name=NAME,
    platforms=[OSType.LINUX],
    siem_rules=[RuleMetadata(id="35f6b7bd-74cb-4756-9ff1-8b2f74eb8719", name="Potential Redis Password Guessing")],
    techniques=["T1110.001"],
)
def main() -> None:
    """Write one matching group (4 failures, 3 distinct arguments) and one nonmatching group."""
    transactions = (
        ("192.0.2.10", "fixture-placeholder-a", True),
        ("192.0.2.10", "fixture-user fixture-placeholder-b", True),
        ("192.0.2.10", "fixture-placeholder-c", True),
        ("192.0.2.10", "fixture-placeholder-a", True),
        ("192.0.2.11", "fixture-placeholder-a", True),
        ("192.0.2.11", "fixture-placeholder-a", True),
        ("192.0.2.11", "fixture-placeholder-b", True),
        ("192.0.2.11", "fixture-placeholder-c", False),
    )
    write_fixture(
        NAME,
        "network_traffic.redis",
        (
            FixtureEvent(
                {
                    "source": {"ip": source_ip, "port": source_port},
                    "destination": {"ip": "192.0.2.20", "port": 6379},
                    "network": {"transport": "tcp", "protocol": "redis"},
                    "network_traffic": {
                        "redis": {
                            "method": "AUTH",
                            "query": f"AUTH {arguments}",
                            **(
                                {"error": "WRONGPASS invalid username-password pair or user is disabled."}
                                if failed
                                else {"return_value": "OK"}
                            ),
                        },
                        "status": "Error" if failed else "OK",
                    },
                },
                event={"category": ["network"], "action": "redis.auth", "outcome": "failure" if failed else "success"},
            )
            for source_port, (source_ip, arguments, failed) in enumerate(transactions, start=43100)
        ),
    )
