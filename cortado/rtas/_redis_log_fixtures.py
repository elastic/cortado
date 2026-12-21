# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Write post-ingest Redis detection fixtures as local Elasticsearch Bulk NDJSON.

These RTAs exercise rule queries, not the collectors. For a rule test, load the
file into an isolated test stack with the integration mappings for the named
streams. Use ``pipeline=_none`` to skip the default pipeline for these already
parsed events, and ensure the test streams have no final pipeline that rewrites
the fixture fields. Use freshly generated fixtures within the rule's lookback.
"""

import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from tempfile import NamedTemporaryFile

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class FixtureEvent:
    fields: dict[str, object]
    event: dict[str, object] = field(default_factory=dict[str, object])


def write_fixture(name: str, dataset: str, events: Iterable[FixtureEvent]) -> None:
    namespace = "cortado_fixture"
    timestamp = datetime.now(UTC).isoformat(timespec="milliseconds")
    action = json.dumps({"create": {"_index": f"logs-{dataset}-{namespace}"}})
    lines: list[str] = []
    for event in events:
        document = {
            **event.fields,
            "@timestamp": timestamp,
            "data_stream": {"type": "logs", "dataset": dataset, "namespace": namespace},
            "event": {"kind": "event", "dataset": dataset, "ingested": timestamp, **event.event},
            "tags": ["cortado_fixture"],
        }
        lines.extend((action, json.dumps(document)))

    with NamedTemporaryFile(mode="w", encoding="utf-8", prefix=f"{name}-", suffix=".ndjson", delete=False) as fixture:
        _ = fixture.write("\n".join(lines) + "\n")
    log.info("Wrote %d synthetic %s events to %s", len(lines) // 2, dataset, fixture.name)
