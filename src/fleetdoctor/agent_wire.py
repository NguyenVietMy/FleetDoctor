"""Agent configuration and bounded telemetry serialization."""

from datetime import UTC, datetime
from uuid import UUID

from fleetdoctor.delivery_core import MAX_BODY, MAX_TOTAL
from fleetdoctor.schema import (
    UNITS,
    UNITS_V2,
    UNITS_V3,
    UNITS_V4,
    UNITS_V5,
    UNITS_V6,
    UNITS_V7,
    CpuObservation,
    Delivery,
    DnsObservation,
    FdObservation,
    FdProcessObservation,
    Filesystem,
    IoObservation,
    MemoryObservation,
    NetworkObservation,
    Sample,
)


class PayloadTooLarge(ValueError):
    """A valid sample whose required telemetry cannot fit the delivery request."""


def configured_cpu_pids(raw: str) -> tuple[int, ...]:
    if not raw:
        return ()
    values = raw.split(",")
    if len(values) > 16 or any(not value.isdigit() for value in values):
        raise ValueError("FLEETDOCTOR_CPU_PIDS requires at most 16 comma-separated numeric PIDs")
    result = tuple(int(value) for value in values)
    if len(set(result)) != len(result) or any(value < 1 or value > 2**31 - 1 for value in result):
        raise ValueError("FLEETDOCTOR_CPU_PIDS requires unique positive PIDs")
    return result


def make_sample(
    node: str,
    boot: UUID,
    session: UUID,
    sequence: int,
    filesystems: list[Filesystem],
    observed_at: datetime | None = None,
    cpu: CpuObservation | None = None,
    memory: MemoryObservation | None = None,
    fd: FdObservation | None = None,
    network: NetworkObservation | None = None,
    dns: DnsObservation | None = None,
    io: IoObservation | None = None,
) -> Sample:
    if io is not None and (
        dns is None or network is None or fd is None or memory is None or cpu is None
    ):
        raise ValueError("schema v7 I/O samples require all schema v6 telemetry")
    if dns is not None and (network is None or fd is None or memory is None or cpu is None):
        raise ValueError("schema v6 DNS samples require CPU, memory, FD, and network telemetry")
    if network is not None and (fd is None or memory is None or cpu is None):
        raise ValueError("schema v5 network samples require CPU, memory, and FD telemetry")
    if fd is not None and (memory is None or cpu is None):
        raise ValueError("schema v4 FD samples require CPU and memory telemetry")
    if memory is not None and cpu is None:
        raise ValueError("schema v3 memory samples require CPU telemetry")
    return Sample(
        schema_version=7
        if io is not None
        else 6
        if dns is not None
        else 5
        if network is not None
        else 4
        if fd is not None
        else (3 if memory is not None else (2 if cpu is not None else 1)),
        node_id=node,
        boot_id=boot,
        agent_session_id=session,
        sequence=sequence,
        observed_at=observed_at or datetime.now(UTC),
        units=UNITS_V7
        if io is not None
        else UNITS_V6
        if dns is not None
        else UNITS_V5
        if network is not None
        else UNITS_V4
        if fd is not None
        else (UNITS_V3 if memory is not None else (UNITS_V2 if cpu is not None else UNITS)),
        filesystems=filesystems,
        cpu=cpu,
        memory=memory,
        fd=fd,
        network=network,
        dns=dns,
        io=io,
    )


def _max_enveloped_payload_size(sample: Sample) -> int:
    """Return the wire size after reserving the largest valid delivery counter."""
    snapshot = sample.model_copy(update={"delivery": Delivery(discard_total=MAX_TOTAL)})
    return len(snapshot.model_dump_json().encode("utf-8"))


def payload_bounded_sample(sample: Sample) -> Sample:
    if _max_enveloped_payload_size(sample) <= MAX_BODY:
        return sample
    if sample.network is not None:
        network = sample.network.model_copy(deep=True)
        network.interfaces = []
        network.interface_coverage = "partial"
        network.context_trimmed = True
        network.tcp.state_counts = {}
        network.tcp.state_inventory = "partial"
        network.errors = [error for error in network.errors if error != "payload_budget"][:7]
        network.errors.append("payload_budget")
        sample = sample.model_copy(update={"network": network})
        if _max_enveloped_payload_size(sample) <= MAX_BODY:
            return sample
    if sample.fd is None:
        raise PayloadTooLarge("sample exceeds 64KiB without optional FD context")
    retained = []
    for item in sample.fd.observations:
        if not item.watched:
            continue
        retained.append(
            FdProcessObservation(
                identity=item.identity,
                status=item.status,
                watched=True,
                configured=item.configured,
                descriptor_count=item.descriptor_count,
                soft_limit=item.soft_limit,
                limit_unlimited=item.limit_unlimited,
                pressure_ratio=item.pressure_ratio,
                errors=item.errors,
            )
        )
    errors = [*sample.fd.errors]
    if "payload_budget" not in errors:
        errors.append("payload_budget")
    fd = FdObservation(
        observations=retained,
        watch_coverage=sample.fd.watch_coverage,
        watch_revision=sample.fd.watch_revision,
        selected_identities=sample.fd.selected_identities,
        configured_pids=sample.fd.configured_pids,
        context_trimmed=True,
        errors=errors[:8],
    )
    compact = sample.model_copy(update={"fd": fd})
    if _max_enveloped_payload_size(compact) <= MAX_BODY:
        return compact
    if compact.io is not None:
        io = compact.io.model_copy(deep=True)
        io.processes = []
        io.pressure = []
        io.process_coverage = "compacted"
        io.pressure_coverage = "compacted"
        io.context_trimmed = True
        io.errors = [error for error in io.errors if error != "payload_budget"][:7]
        io.errors.append("payload_budget")
        compact = compact.model_copy(update={"io": io})
    if _max_enveloped_payload_size(compact) > MAX_BODY:
        raise PayloadTooLarge("required sample telemetry exceeds 64KiB")
    return compact
