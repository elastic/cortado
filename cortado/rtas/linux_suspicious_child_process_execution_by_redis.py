# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

from . import OSType, RuleMetadata, register_code_rta
from ._redis_log_fixtures import FixtureEvent, write_fixture

NAME = "linux_suspicious_child_process_execution_by_redis"


@register_code_rta(
    id="eeb5d714-e6ce-491e-aafd-03e91d5e452c",
    name=NAME,
    platforms=[OSType.LINUX],
    siem_rules=[
        RuleMetadata(id="e5c3654b-6fa7-4c76-b989-838c100df118", name="Suspicious Child Process Execution by Redis")
    ],
    techniques=["T1059.004", "T1059.006"],
)
def main() -> None:
    """Write two matching process starts and one nonmatching redis-check-rdb invocation."""
    parents = (
        ("redis-server", "/usr/bin/redis-server 127.0.0.1:6379"),
        ("redis-check-rdb", "/usr/bin/redis-sentinel 127.0.0.1:26379"),
        ("redis-check-rdb", "/usr/bin/redis-check-rdb dump.rdb"),
    )
    write_fixture(
        NAME,
        "endpoint.events.process",
        (
            FixtureEvent(
                {
                    "host": {"id": "cortado-redis-fixture", "name": "cortado-redis-fixture", "os": {"type": "linux"}},
                    "user": {"name": "redis"},
                    "process": {
                        "entity_id": f"redis-fixture-child-{number}",
                        "name": "bash",
                        "executable": "/usr/bin/bash",
                        "args": ["/usr/bin/bash", "--version"],
                        "command_line": "/usr/bin/bash --version",
                        "parent": {
                            "entity_id": f"redis-fixture-parent-{number}",
                            "name": parent_name,
                            "executable": f"/usr/bin/{parent_name}",
                            "command_line": parent_command_line,
                        },
                    },
                },
                event={"category": ["process"], "type": ["start"], "action": ["exec"]},
            )
            for number, (parent_name, parent_command_line) in enumerate(parents, start=1)
        ),
    )
