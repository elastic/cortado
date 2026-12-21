# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

from . import OSType, RuleMetadata, register_code_rta
from ._redis_log_fixtures import FixtureEvent, write_fixture

NAME = "redis_module_loaded_from_temporary_directory"


@register_code_rta(
    id="eaed7f5c-8aa7-4628-89f6-0b3e4fca8757",
    name=NAME,
    platforms=[OSType.LINUX],
    siem_rules=[
        RuleMetadata(id="1ccf60cd-517c-4654-afcb-ead424dac635", name="Redis Module Loaded from a Temporary Directory")
    ],
    techniques=["T1505"],
)
def main() -> None:
    """Write three matching temporary-path notices and one nonmatching install-path notice."""
    write_fixture(
        NAME,
        "redis.log",
        (
            FixtureEvent(
                {
                    "message": f"Module 'cortado_fixture' loaded from {directory}/cortado_fixture.so",
                    "redis": {"log": {"role": "master"}},
                    "log": {"level": "notice"},
                    "process": {"pid": 1234},
                }
            )
            for directory in ("/tmp", "/var/tmp", "/dev/shm", "/usr/lib/redis/modules")
        ),
    )
