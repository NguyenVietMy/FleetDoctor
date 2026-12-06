"""Unprivileged host agent with independent collection and bounded delivery."""

import argparse
import asyncio
import logging
import os
import signal
import time
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID, uuid4

import httpx
from pydantic import SecretStr, ValidationError

from fleetdoctor.agent_wire import (
    PayloadTooLarge as PayloadTooLarge,
)
from fleetdoctor.agent_wire import (
    configured_cpu_pids as configured_cpu_pids,
)
from fleetdoctor.agent_wire import (
    make_sample as make_sample,
)
from fleetdoctor.agent_wire import (
    payload_bounded_sample as payload_bounded_sample,
)
from fleetdoctor.collection import CollectionWorker
from fleetdoctor.cpu import CpuCollectionWorker
from fleetdoctor.delivery import DeliveryQueue, Outcome, send, uploader
from fleetdoctor.dns import (
    DnsBaselineHistory,
    DnsCollector,
    configured_hostname,
    require_private_numeric_ingest,
)
from fleetdoctor.fd import (
    MAX_WATCH_RESPONSE,
    FdCollectionWorker,
    WatchIdentity,
    WatchResponse,
)
from fleetdoctor.io import configured_io_mounts, configured_io_pids
from fleetdoctor.memory import MemoryCollectionWorker, validate_cgroup_paths
from fleetdoctor.network import NetworkCollectionWorker, configured_target
from fleetdoctor.schema import (
    CpuObservation,
    DnsObservation,
    FdObservation,
    Filesystem,
    IoObservation,
    MemoryObservation,
    NetworkObservation,
    Sample,
)
from fleetdoctor.supervisor import CollectionSupervisor

LOG = logging.getLogger(__name__)


async def fetch_fd_watch(
    client: httpx.AsyncClient, url: str, node: str, token: SecretStr
) -> WatchResponse:
    async def bounded_fetch() -> WatchResponse:
        base = url[: -len("/ingest")] if url.endswith("/ingest") else url.rstrip("/")
        async with client.stream(
            "GET",
            f"{base}/nodes/{node}/fd-watch",
            headers={"Authorization": "Bearer " + token.get_secret_value()},
            timeout=1,
        ) as response:
            response.raise_for_status()
            body = bytearray()
            async for chunk in response.aiter_bytes():
                if len(body) + len(chunk) > MAX_WATCH_RESPONSE:
                    raise ValueError("FD watch response exceeds 16KiB")
                body.extend(chunk)
        result = WatchResponse.model_validate_json(body)
        if result.node_id != node or not result.complete:
            raise ValueError("FD watch response identity mismatch")
        return result

    return await asyncio.wait_for(bounded_fetch(), timeout=1)


async def refresh_fd_watch(
    client: httpx.AsyncClient,
    url: str,
    node: str,
    token: SecretStr,
    cached: WatchResponse | None,
) -> tuple[
    WatchResponse | None,
    Literal["available", "degraded", "unavailable"],
    str | None,
]:
    try:
        return await fetch_fd_watch(client, url, node, token), "available", None
    except (httpx.HTTPError, TimeoutError, ValueError, ValidationError) as exc:
        return (
            cached,
            "degraded" if cached is not None else "unavailable",
            f"watch_{type(exc).__name__}",
        )


def enqueue_bounded_sample(queue: DeliveryQueue, sample: Sample, now: datetime) -> None:
    """Compact optional FD context, or let the queue count an unavoidable oversize drop."""
    try:
        bounded = payload_bounded_sample(sample)
    except PayloadTooLarge as exc:
        if queue.enqueue(sample, now) is None:
            LOG.warning("delivery dropped oversized sample: %s", exc)
    else:
        queue.enqueue(bounded, now)


async def upload(
    client: httpx.AsyncClient, url: str, token: SecretStr, sample: Sample, deadline: float = 2.0
) -> Outcome:
    return await send(client, url, token, sample.model_dump_json().encode("utf-8"), deadline)


def next_tick(scheduled: float, now: float, interval: float = 5.0) -> float:
    candidate = scheduled + interval
    return candidate if candidate > now else now + interval


async def _drain_collection_tasks(tasks: list[asyncio.Task[Any]]) -> None:
    """Keep worker calls alive until bounded completion before their owners may close."""
    if tasks:
        await asyncio.gather(*(asyncio.shield(task) for task in tasks), return_exceptions=True)


async def run(node: str, url: str, token: SecretStr, paths: tuple[str, ...], once: bool) -> None:
    boot = UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    session = uuid4()
    worker = CollectionWorker()
    cpu_worker = CpuCollectionWorker() if os.name == "posix" else None
    memory_worker = MemoryCollectionWorker() if os.name == "posix" else None
    fd_worker = FdCollectionWorker() if os.name == "posix" else None
    network_worker = NetworkCollectionWorker() if os.name == "posix" else None
    dns_collector = DnsCollector() if os.name == "posix" else None
    supervisor = CollectionSupervisor() if os.name == "posix" else None
    if supervisor is not None:
        cpu_worker = memory_worker = fd_worker = network_worker = None
    target = configured_target(
        os.getenv("FLEETDOCTOR_NETWORK_TARGET", ""),
        url,
        allow_loopback=os.getenv("FLEETDOCTOR_ALLOW_LOOPBACK_NETWORK_TARGET") == "1",
    )
    hostname = configured_hostname(os.getenv("FLEETDOCTOR_DNS_HOSTNAME", ""))
    if hostname is not None:
        if target is None:
            raise ValueError("DNS monitoring requires FLEETDOCTOR_NETWORK_TARGET")
        require_private_numeric_ingest(
            url, allow_loopback=os.getenv("FLEETDOCTOR_ALLOW_LOOPBACK_DNS_INGEST") == "1"
        )
    dns_history = DnsBaselineHistory()
    io_mounts = configured_io_mounts(os.getenv("FLEETDOCTOR_IO_MOUNTS", ""))
    io_pids = configured_io_pids(os.getenv("FLEETDOCTOR_IO_PIDS", ""))
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stopped.set)
    try:
        await collect_loop(
            node,
            boot,
            session,
            worker,
            url,
            token,
            paths,
            once,
            stopped,
            cpu_worker=cpu_worker,
            memory_worker=memory_worker,
            fd_worker=fd_worker,
            network_worker=network_worker,
            network_target=target,
            dns_collector=dns_collector,
            dns_hostname=hostname,
            dns_history=dns_history,
            supervisor=supervisor,
            io_mounts=io_mounts,
            io_pids=io_pids,
        )
    finally:
        worker.close()
        if cpu_worker is not None:
            cpu_worker.close()
        if memory_worker is not None:
            memory_worker.close()
        if fd_worker is not None:
            fd_worker.close()
        if network_worker is not None:
            network_worker.close()
        if supervisor is not None:
            supervisor.close()


async def collect_loop(
    node: str,
    boot: UUID,
    session: UUID,
    worker: CollectionWorker,
    url: str,
    token: SecretStr,
    paths: tuple[str, ...],
    once: bool,
    stopped: asyncio.Event,
    *,
    cpu_worker: CpuCollectionWorker | None = None,
    memory_worker: MemoryCollectionWorker | None = None,
    fd_worker: FdCollectionWorker | None = None,
    network_worker: NetworkCollectionWorker | None = None,
    network_target: str | None = None,
    dns_collector: DnsCollector | None = None,
    dns_hostname: str | None = None,
    dns_history: DnsBaselineHistory | None = None,
    supervisor: CollectionSupervisor | None = None,
    io_mounts: tuple[str, ...] = (),
    io_pids: tuple[int, ...] = (),
) -> None:
    """Also used by the service proof with an ordinary synthetic collection worker."""
    sequence = 0
    queue = DeliveryQueue()
    async with httpx.AsyncClient(
        timeout=2,
        follow_redirects=False,
        trust_env=False,
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=1, keepalive_expiry=2),
    ) as client:
        tick = time.monotonic()
        upload_task = None if once else asyncio.create_task(uploader(queue, client, url, token))
        watch_cache: WatchResponse | None = None
        watch_client = (
            httpx.AsyncClient(
                timeout=1,
                follow_redirects=False,
                trust_env=False,
                limits=httpx.Limits(
                    max_connections=1, max_keepalive_connections=1, keepalive_expiry=2
                ),
            )
            if fd_worker is not None or supervisor is not None
            else None
        )
        try:
            while not stopped.is_set():
                watch_coverage: Literal["available", "degraded", "unavailable"] = "unavailable"
                watch_error = None
                if fd_worker is not None or supervisor is not None:
                    assert watch_client is not None
                    watch_cache, watch_coverage, watch_error = await refresh_fd_watch(
                        watch_client, url, node, token, watch_cache
                    )
                observed_at = datetime.now(UTC)
                configured = configured_cpu_pids(os.getenv("FLEETDOCTOR_CPU_PIDS", ""))
                cgroups = validate_cgroup_paths(os.getenv("FLEETDOCTOR_CGROUPS", ""))
                cached_watches: tuple[WatchIdentity, ...] = (
                    tuple(watch_cache.watches) if watch_cache is not None else ()
                )
                filesystems: list[Filesystem]
                cpu: CpuObservation | None
                memory: MemoryObservation | None
                fd: FdObservation | None
                network: NetworkObservation | None
                dns: DnsObservation | None
                io: IoObservation | None = None
                if supervisor is not None:
                    supervisor_collection = asyncio.create_task(
                        asyncio.to_thread(
                            supervisor.collect_all,
                            boot,
                            session,
                            sequence,
                            paths,
                            configured,
                            cgroups,
                            cached_watches,
                            watch_coverage,
                            watch_cache.revision if watch_cache is not None else None,
                            watch_error,
                            network_target,
                            dns_hostname,
                            io_mounts,
                            io_pids,
                        )
                    )
                    try:
                        collected = await asyncio.shield(supervisor_collection)
                    except BaseException:
                        await _drain_collection_tasks([supervisor_collection])
                        raise
                    filesystems = collected.filesystems
                    cpu, memory, fd, network, dns, io = (
                        collected.cpu,
                        collected.memory,
                        collected.fd,
                        collected.network,
                        collected.dns,
                        collected.io,
                    )
                else:
                    filesystem_collection = asyncio.create_task(
                        asyncio.to_thread(worker.collect, paths)
                    )
                    cpu_collection = (
                        asyncio.create_task(asyncio.to_thread(cpu_worker.collect, configured))
                        if cpu_worker is not None
                        else None
                    )
                    memory_collection = (
                        asyncio.create_task(asyncio.to_thread(memory_worker.collect, cgroups))
                        if memory_worker is not None
                        else None
                    )
                    network_collection = (
                        asyncio.create_task(
                            asyncio.to_thread(network_worker.collect, network_target)
                        )
                        if network_worker is not None
                        else None
                    )
                    dns_collection = (
                        asyncio.create_task(
                            asyncio.to_thread(dns_collector.collect, dns_hostname, network_target)
                        )
                        if dns_collector is not None
                        else None
                    )
                    launched: list[asyncio.Task[Any]] = [
                        task
                        for task in (
                            filesystem_collection,
                            cpu_collection,
                            memory_collection,
                            network_collection,
                            dns_collection,
                        )
                        if task is not None
                    ]
                    try:
                        filesystems = await asyncio.shield(filesystem_collection)
                        cpu = await asyncio.shield(cpu_collection) if cpu_collection else None
                        memory = (
                            await asyncio.shield(memory_collection) if memory_collection else None
                        )
                        fd = None
                        if fd_worker is not None and cpu is not None:
                            fd_collection = asyncio.create_task(
                                asyncio.to_thread(
                                    fd_worker.collect,
                                    boot,
                                    cpu,
                                    configured,
                                    cached_watches,
                                    watch_coverage,
                                    watch_cache.revision if watch_cache is not None else None,
                                    watch_error,
                                )
                            )
                            launched.append(fd_collection)
                            fd = await asyncio.shield(fd_collection)
                        network = (
                            await asyncio.shield(network_collection) if network_collection else None
                        )
                        dns = await asyncio.shield(dns_collection) if dns_collection else None
                    except BaseException:
                        await _drain_collection_tasks(launched)
                        raise
                if dns is not None and network is not None:
                    history = dns_history or DnsBaselineHistory()
                    dns = history.attach(
                        dns,
                        node_id=node,
                        boot_id=boot,
                        agent_session_id=session,
                        sequence=sequence,
                        observed_at=observed_at,
                        direct_ip_probe=network.probe,
                    )
                    if dns_history is None:
                        dns_history = history
                if io is not None and dns is None:
                    dns = DnsObservation.unavailable(
                        None, None, "dns_monitoring_disabled_for_schema_v7"
                    )
                sample = make_sample(
                    node,
                    boot,
                    session,
                    sequence,
                    filesystems,
                    observed_at,
                    cpu=cpu,
                    memory=memory,
                    fd=fd,
                    network=network,
                    dns=dns,
                    io=io,
                )
                enqueue_bounded_sample(queue, sample, datetime.now(UTC))
                if once:
                    entry = queue.select(datetime.now(UTC))
                    if entry is not None:
                        try:
                            result = await send(client, url, token, entry.body)
                        except (httpx.HTTPError, TimeoutError, ValueError) as exc:
                            LOG.warning("upload failed: %s", type(exc).__name__)
                            result = "retry"
                        queue.complete(entry, result, datetime.now(UTC))
                    return
                sequence += 1
                tick = next_tick(tick, time.monotonic())
                try:
                    await asyncio.wait_for(stopped.wait(), timeout=max(0, tick - time.monotonic()))
                except TimeoutError:
                    pass
        finally:
            if watch_client is not None:
                await watch_client.aclose()
            if upload_task is not None:
                upload_task.cancel()
                with suppress(asyncio.CancelledError):
                    await upload_task


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    node = os.environ["FLEETDOCTOR_NODE_ID"]
    url = os.environ["FLEETDOCTOR_COLLECTOR_URL"].rstrip("/")
    credential = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "ingest-token"
    token = SecretStr(credential.read_text().strip())
    paths = tuple(os.environ.get("FLEETDOCTOR_FILESYSTEMS", "/").split(","))
    if not token.get_secret_value() or not url.startswith("http://"):
        raise ValueError("configure a token and private-IP HTTP collector URL")
    configured_cpu_pids(os.getenv("FLEETDOCTOR_CPU_PIDS", ""))
    validate_cgroup_paths(os.getenv("FLEETDOCTOR_CGROUPS", ""))
    configured_target(
        os.getenv("FLEETDOCTOR_NETWORK_TARGET", ""),
        url,
        allow_loopback=os.getenv("FLEETDOCTOR_ALLOW_LOOPBACK_NETWORK_TARGET") == "1",
    )
    hostname = configured_hostname(os.getenv("FLEETDOCTOR_DNS_HOSTNAME", ""))
    if hostname is not None:
        require_private_numeric_ingest(
            url, allow_loopback=os.getenv("FLEETDOCTOR_ALLOW_LOOPBACK_DNS_INGEST") == "1"
        )
    make_sample(
        node,
        uuid4(),
        uuid4(),
        0,
        [Filesystem(mountpoint=p, errors=["initializing"]) for p in paths],
    )
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run(node, url, token, paths, args.once))


if __name__ == "__main__":
    from fleetdoctor.launcher import main as launch

    launch()
