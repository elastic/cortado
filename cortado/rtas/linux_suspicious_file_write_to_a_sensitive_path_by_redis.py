# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

from pathlib import PurePosixPath

from . import OSType, RuleMetadata, register_code_rta
from ._redis_log_fixtures import FixtureEvent, write_fixture

NAME = "linux_suspicious_file_write_to_a_sensitive_path_by_redis"


@register_code_rta(
    id="6876df6a-f9e0-4025-b0b3-fe8bdf25f9e3",
    name=NAME,
    platforms=[OSType.LINUX],
    siem_rules=[
        RuleMetadata(
            id="253ffc1a-be99-4ca3-922c-4653ea7b586f", name="Suspicious File Write to a Sensitive Path by Redis"
        )
    ],
    techniques=["T1053.003", "T1098.004", "T1543.002", "T1546.004"],
)
def main() -> None:
    """Write one matching rename and two negative controls without touching the modeled paths."""
    write_fixture(
        NAME,
        "endpoint.events.file",
        (
            FixtureEvent(
                {
                    "host": {"id": "cortado-redis-fixture", "name": "cortado-redis-fixture", "os": {"type": "linux"}},
                    "user": {"name": "redis"},
                    "process": {
                        "entity_id": "redis-fixture-parent-1",
                        "name": "redis-server",
                        "executable": "/usr/bin/redis-server",
                    },
                    "file": {"path": path, "name": PurePosixPath(path).name, **extension},
                },
                event={
                    "category": ["file"],
                    "action": [action],
                    "type": ["change" if action == "rename" else "creation"],
                },
            )
            for action, path, extension in (
                (
                    "rename",
                    "/var/www/html/cortado-fixture.rdb",
                    {"Ext": {"original": {"path": "/var/www/html/temp-1234.rdb"}}},
                ),
                ("creation", "/var/www/html/temp-1234.rdb", {}),
                ("creation", "/var/lib/redis/dump.rdb", {}),
            )
        ),
    )
