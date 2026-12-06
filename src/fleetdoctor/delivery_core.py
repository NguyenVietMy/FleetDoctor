"""Bounded delivery policy shared across agent transports."""

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from fleetdoctor.schema import Delivery, Sample

Outcome = Literal["accepted", "duplicate", "superseded", "ineligible", "rejected", "retry"]
MAX_COUNT = 60
MAX_BYTES = 2_000_000
MAX_BODY = 65_536
MAX_RESPONSE = 16_384
MAX_TOTAL = 2**64 - 1
BACKOFF = (1, 2, 4, 5)
ACKNOWLEDGEMENT_HEADER = "X-FleetDoctor-Acknowledgement"
ACKNOWLEDGEMENT_VERSION = "checkpoints-v1"


@dataclass(frozen=True)
class Batch:
    ordinal: int
    body: bytes
    observed_at: datetime


class Queue:
    def __init__(self, max_count: int = MAX_COUNT, max_bytes: int = MAX_BYTES) -> None:
        if max_count < 1 or max_bytes < 1:
            raise ValueError("positive queue bounds required")
        self.max_count, self.max_bytes = max_count, max_bytes
        self.entries: list[Batch] = []
        self.inflight: Batch | None = None
        self.discard_total = 0
        self.reasons: dict[str, int] = {}
        self.ordinal = 0

    @property
    def size(self) -> int:
        return sum(len(entry.body) for entry in self.entries)

    def drop(self, entry: Batch | None, reason: str) -> None:
        if entry is not None:
            self.entries.remove(entry)
        self.discard_total = min(MAX_TOTAL, self.discard_total + 1)
        self.reasons[reason] = min(MAX_TOTAL, self.reasons.get(reason, 0) + 1)

    def prune(self, now: datetime) -> None:
        for entry in self.entries[:]:
            if entry is not self.inflight and (now - entry.observed_at).total_seconds() > 10:
                self.drop(entry, "expired")

    def enqueue(self, sample: Sample, now: datetime) -> Batch | None:
        self.prune(now)
        snapshot = sample.model_copy(
            update={"delivery": Delivery(discard_total=self.discard_total)}
        )
        body = snapshot.model_dump_json().encode("utf-8")
        if len(body) > MAX_BODY or len(body) > self.max_bytes:
            self.drop(None, "oversize")
            return None
        while len(self.entries) >= self.max_count or self.size + len(body) > self.max_bytes:
            victim = next((e for e in self.entries if e is not self.inflight), None)
            if victim is None:
                self.drop(None, "capacity")
                return None
            self.drop(victim, "capacity")
        entry = Batch(self.ordinal, body, sample.observed_at)
        self.ordinal += 1
        self.entries.append(entry)
        return entry

    def select(self, now: datetime) -> Batch | None:
        self.prune(now)
        if self.inflight is not None:
            raise RuntimeError("one upload already in flight")
        self.inflight = self.entries[-1] if self.entries else None
        return self.inflight

    def complete(self, entry: Batch, outcome: Outcome, now: datetime) -> None:
        if self.inflight is not entry:
            raise RuntimeError("completion must match attempted batch")
        self.inflight = None
        if outcome in ("accepted", "duplicate"):
            self.entries.remove(entry)
            for older in self.entries[:]:
                if older.ordinal < entry.ordinal:
                    self.drop(older, "superseded")
        elif outcome != "retry":
            self.drop(entry, outcome)
        self.prune(now)


def acknowledgement(body: bytes, sent: bytes, *, negotiation_requested: bool = False) -> Outcome:
    try:
        value = json.loads(body)
    except RecursionError as exc:
        raise ValueError("ingest acknowledgement nesting exceeds parser limit") from exc
    if not isinstance(value, dict):
        raise ValueError("invalid acknowledgement shape")
    keys = set(value)
    legacy = {"status", "durable", "incidents_durable"}
    negotiated = legacy | {"checkpoint_durable", "identity"}
    if keys not in (legacy, legacy | {"identity"}) and not (
        negotiation_requested and keys == negotiated
    ):
        raise ValueError("invalid acknowledgement shape")
    status = value.get("status")
    if status not in ("accepted", "duplicate", "superseded", "ineligible"):
        raise ValueError("unknown acknowledgement status")
    if value.get("durable") is not False or value.get("incidents_durable") is not True:
        raise ValueError("invalid durability acknowledgement")
    if keys == negotiated and value.get("checkpoint_durable") is not (
        status in ("accepted", "duplicate")
    ):
        raise ValueError("inconsistent checkpoint durability acknowledgement")
    if "identity" in value:
        sample = json.loads(sent)
        expected = {
            k: sample[k]
            for k in ("node_id", "boot_id", "agent_session_id", "sequence", "observed_at")
        }
        identity = value["identity"]
        if (
            not isinstance(identity, dict)
            or identity != expected
            or type(identity.get("sequence")) is not int
        ):
            raise ValueError("acknowledgement identity mismatch")
    return status  # type: ignore[no-any-return]
