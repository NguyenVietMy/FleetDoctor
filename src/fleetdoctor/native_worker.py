"""Installed Python collection and delivery policy under the Linux controller."""

from __future__ import annotations

import json
import logging
import os
import struct
import sys
import time
from datetime import UTC, datetime
from multiprocessing.connection import Connection
from pathlib import Path
from threading import Condition, Thread
from typing import Any, Literal
from uuid import UUID

from typing_extensions import Buffer

from fleetdoctor.agent_state import StateSlot
from fleetdoctor.model_api import use_compact_models

if __name__ == "__main__":
    use_compact_models()

from fleetdoctor.agent_wire import (  # noqa: E402
    PayloadTooLarge,
    configured_cpu_pids,
    make_sample,
    payload_bounded_sample,
)
from fleetdoctor.delivery_core import BACKOFF, MAX_BYTES, Batch, Outcome, Queue, acknowledgement  # noqa: E402
from fleetdoctor.dns import (  # noqa: E402
    DnsBaselineHistory,
    configured_hostname,
    require_private_numeric_ingest,
)
from fleetdoctor.fd import WatchIdentity, WatchResponse  # noqa: E402
from fleetdoctor.io import configured_io_mounts, configured_io_pids  # noqa: E402
from fleetdoctor.memory import validate_cgroup_paths  # noqa: E402
from fleetdoctor.native_client import http_request  # noqa: E402
from fleetdoctor.network import configured_target  # noqa: E402
from fleetdoctor.schema import DnsObservation, Filesystem, Sample  # noqa: E402
from fleetdoctor.supervisor import (  # noqa: E402
    FRAME_LIMIT,
    CollectionSupervisor,
    _supervisor_worker,
)

LOG = logging.getLogger(__name__)
_U64 = struct.Struct("!Q")
_WATCH_CAPACITY = 16384 + 256
_DELIVERY_CAPACITY = 2 * MAX_BYTES + 16384
_HISTORY_OFFSET = 2 * (16 + _WATCH_CAPACITY) + 2 * (16 + _DELIVERY_CAPACITY)
_RESULTS = ("filesystem", "cpu", "memory", "network", "fd", "dns", "io")


class NativeDelivery:
    """Use the same queue and acknowledgement policy as the portable uploader."""

    def __init__(self, url: str, token: str, slot: StateSlot, *, once: bool) -> None:
        self.url, self.token, self.slot, self.once = url, token, slot, once
        self.queue = Queue()
        self.changed = Condition()
        self.finished = False
        self.published: int | None = None
        self.failures = 0
        self.retry_at = 0.0
        if saved := slot.load():
            self.queue.entries = [
                Batch(ordinal, body.encode(), datetime.fromisoformat(observed_at))
                for ordinal, body, observed_at in saved["entries"]
            ]
            self.queue.ordinal = saved["ordinal"]
            self.queue.discard_total = saved["discard_total"]
            self.queue.reasons = saved["reasons"]
            self.failures = saved["failures"]
            self.retry_at = saved["retry_at"]
            self.published = saved["published"]
            self.finished = once and self.published is not None and not self.queue.entries
        self.thread = Thread(target=self._work, daemon=True, name="fleetdoctor-delivery")
        self.thread.start()

    def _save(self) -> None:
        self.slot.save(
            {
                "entries": [
                    (entry.ordinal, entry.body.decode(), entry.observed_at.isoformat())
                    for entry in self.queue.entries
                ],
                "ordinal": self.queue.ordinal,
                "discard_total": self.queue.discard_total,
                "reasons": self.queue.reasons,
                "failures": self.failures,
                "retry_at": self.retry_at,
                "published": self.published,
            }
        )

    def enqueue(self, sample: Sample) -> None:
        with self.changed:
            try:
                bounded = payload_bounded_sample(sample)
            except PayloadTooLarge:
                bounded = sample
            self.queue.enqueue(bounded, datetime.now(UTC))
            self.published = sample.sequence
            self._save()
            self.finished = self.once and not self.queue.entries
            self.changed.notify_all()

    def await_once(self) -> None:
        with self.changed:
            self.changed.wait_for(lambda: self.finished, timeout=2.2)

    def _send(self, entry: Batch) -> Outcome:
        try:
            status, data = http_request(self.url, self.token, entry.body)
            if status in (408, 429) or status >= 500:
                return "retry"
            if 400 <= status < 500:
                LOG.warning("terminal ingest HTTP rejection: %d", status)
                return "rejected"
            if not 200 <= status < 300:
                raise ValueError("unexpected ingest HTTP status")
            return acknowledgement(data, entry.body, negotiation_requested=True)
        except (OSError, ValueError) as exc:
            LOG.warning("upload failed: %s", type(exc).__name__)
            return "retry"

    def _work(self) -> None:
        while True:
            with self.changed:
                delay = self.retry_at - time.monotonic()
                if delay > 0:
                    self.changed.wait(timeout=max(delay, 0.02))
                    continue
                entry = self.queue.select(datetime.now(UTC))
                if entry is None:
                    self.changed.wait()
                    continue
                self._save()
            outcome = self._send(entry)
            with self.changed:
                self.queue.complete(entry, outcome, datetime.now(UTC))
                if outcome == "retry":
                    self.retry_at = time.monotonic() + BACKOFF[min(self.failures, len(BACKOFF) - 1)]
                    self.failures = min(self.failures + 1, len(BACKOFF))
                else:
                    self.retry_at, self.failures = 0.0, 0
                self._save()
                if self.once:
                    self.finished = True
                    self.changed.notify_all()
                    return


class NativeBridge(Connection):
    """Retain facts as they complete and use the same fallback when a worker dies."""

    def __init__(self, fd: int, state_fd: int, boot: UUID, session: UUID, *, once: bool) -> None:
        super().__init__(fd)
        self.boot, self.session, self.once = boot, session, once
        self.node = os.environ["FLEETDOCTOR_NODE_ID"]
        url = os.environ["FLEETDOCTOR_COLLECTOR_URL"].rstrip("/")
        token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "ingest-token").read_text().strip()
        if not token or not url.startswith("http://"):
            raise ValueError("configure a token and private-IP HTTP collector URL")
        self.token = token
        watch_base = url.removesuffix("/ingest") if url.endswith("/ingest") else url
        self.watch_url = watch_base + f"/nodes/{self.node}/fd-watch"
        self.paths = tuple(os.environ.get("FLEETDOCTOR_FILESYSTEMS", "/").split(","))
        make_sample(
            self.node,
            boot,
            session,
            0,
            [Filesystem(mountpoint=path, errors=["initializing"]) for path in self.paths],
        )
        self.configured = configured_cpu_pids(os.getenv("FLEETDOCTOR_CPU_PIDS", ""))
        self.cgroups = validate_cgroup_paths(os.getenv("FLEETDOCTOR_CGROUPS", ""))
        self.target = configured_target(
            os.getenv("FLEETDOCTOR_NETWORK_TARGET", ""),
            url,
            allow_loopback=os.getenv("FLEETDOCTOR_ALLOW_LOOPBACK_NETWORK_TARGET") == "1",
        )
        self.hostname = configured_hostname(os.getenv("FLEETDOCTOR_DNS_HOSTNAME", ""))
        if self.hostname is not None:
            if self.target is None:
                raise ValueError("DNS monitoring requires FLEETDOCTOR_NETWORK_TARGET")
            require_private_numeric_ingest(
                url, allow_loopback=os.getenv("FLEETDOCTOR_ALLOW_LOOPBACK_DNS_INGEST") == "1"
            )
        self.mounts = configured_io_mounts(os.getenv("FLEETDOCTOR_IO_MOUNTS", ""))
        self.io_pids = configured_io_pids(os.getenv("FLEETDOCTOR_IO_PIDS", ""))
        self.watch_slot = StateSlot(state_fd, 0, _WATCH_CAPACITY)
        self.watch: WatchResponse | None = None
        self.watch_error: str | None = None
        self.watch_coverage: Literal["available", "degraded", "unavailable"] = "unavailable"
        if cached := self.watch_slot.load():
            if cached["watch"] is not None:
                self.watch = WatchResponse.model_validate(cached["watch"])
            self.watch_error = cached["error"]
            self.watch_coverage = cached["coverage"]
        self.history = DnsBaselineHistory()
        self.history.enable_checkpoint(state_fd, _HISTORY_OFFSET)
        self.delivery = NativeDelivery(
            url + "/ingest",
            token,
            StateSlot(state_fd, 2 * (16 + _WATCH_CAPACITY), _DELIVERY_CAPACITY),
            once=once,
        )
        self.results: dict[str, Any] = {}
        self.sequence = 0
        self.observed_at = datetime.now(UTC)

    @property
    def watches(self) -> tuple[WatchIdentity, ...]:
        return tuple(self.watch.watches) if self.watch is not None else ()

    def _refresh_watch(self) -> None:
        try:
            status, body = http_request(self.watch_url, self.token)
            if not 200 <= status < 300:
                raise OSError("FD watch HTTP response")
            response = WatchResponse.model_validate_json(body)
            if response.node_id != self.node or not response.complete:
                raise ValueError("FD watch response identity mismatch")
            self.watch = response
            self.watch_coverage = "available"
            self.watch_error = None
        except (OSError, ValueError) as exc:
            self.watch_coverage = "degraded" if self.watch is not None else "unavailable"
            self.watch_error = f"watch_{type(exc).__name__}"
        self.watch_slot.save(
            {
                "watch": self.watch.model_dump(mode="json") if self.watch is not None else None,
                "coverage": self.watch_coverage,
                "error": self.watch_error,
            }
        )

    def _probe_request(self, deadline: float) -> bytes:
        return json.dumps(
            {
                "token": {
                    "boot": str(self.boot),
                    "session": str(self.session),
                    "sequence": self.sequence,
                },
                "response_deadline": deadline,
                "boot": str(self.boot),
                "paths": self.paths,
                "configured_pids": self.configured,
                "cgroups": self.cgroups,
                "watches": [item.model_dump(mode="json") for item in self.watches],
                "watch_coverage": self.watch_coverage,
                "watch_revision": self.watch.revision if self.watch is not None else None,
                "watch_error": self.watch_error,
                "network_target": self.target,
                "dns_hostname": self.hostname,
                "io_mounts": self.mounts,
                "io_pids": self.io_pids,
            },
            separators=(",", ":"),
        ).encode()

    def _publish(self, error: str) -> None:
        if self.delivery.published == self.sequence:
            self._published()
            return
        results = self.results
        required = (
            _RESULTS if self.hostname is not None else tuple(k for k in _RESULTS if k != "dns")
        )
        if any(kind not in results for kind in required):
            fallback = CollectionSupervisor._fallback(
                self.paths,
                self.cgroups,
                self.watches,
                self.configured,
                self.watch.revision if self.watch is not None else None,
                self.watch_error,
                self.target,
                self.hostname,
                self.mounts,
                error,
            )
            if "cpu" not in results:
                from fleetdoctor.fd import FdCollectionWorker

                results["fd"] = FdCollectionWorker.unavailable(
                    self.watches,
                    self.configured,
                    self.watch.revision if self.watch is not None else None,
                    self.watch_error,
                    "fd_cpu_dependency_unavailable",
                )
            if (fd := results.get("fd", fallback.fd)).watch_coverage == "unavailable" and (
                self.watch_coverage == "degraded" and self.watch is not None
            ):
                results["fd"] = fd.model_copy(update={"watch_coverage": "degraded"})
            results.setdefault("filesystem", fallback.filesystems)
            results.setdefault("cpu", fallback.cpu)
            results.setdefault("memory", fallback.memory)
            results.setdefault("fd", fallback.fd)
            results.setdefault("network", fallback.network)
            results.setdefault("dns", fallback.dns)
            results.setdefault("io", fallback.io)
        network = results["network"]
        dns = results.get("dns")
        if dns is not None:
            dns = self.history.attach(
                dns,
                node_id=self.node,
                boot_id=self.boot,
                agent_session_id=self.session,
                sequence=self.sequence,
                observed_at=self.observed_at,
                direct_ip_probe=network.probe,
            )
        else:
            dns = DnsObservation.unavailable(None, None, "dns_monitoring_disabled_for_schema_v7")
        self.delivery.enqueue(
            make_sample(
                self.node,
                self.boot,
                self.session,
                self.sequence,
                results["filesystem"],
                self.observed_at,
                cpu=results["cpu"],
                memory=results["memory"],
                fd=results["fd"],
                network=network,
                dns=dns,
                io=results["io"],
            )
        )
        self._published()

    def _published(self) -> None:
        super().send_bytes(b"D")
        if self.once:
            self.delivery.await_once()
            super().send_bytes(b"O")

    def recv_bytes(self, maxlength: int | None = None) -> bytes:
        while True:
            control = super().recv_bytes(FRAME_LIMIT)
            self.results = {}
            self.sequence = _U64.unpack_from(control, 1)[0]
            if control[:1] == b"C" and len(control) == 9:
                self._refresh_watch()
                self.observed_at = datetime.now(UTC)
                super().send_bytes(b"B" + _U64.pack(int(self.observed_at.timestamp() * 1_000_000)))
                deadline = super().recv_bytes(9)
                if deadline[:1] != b"T" or len(deadline) != 9:
                    raise ValueError("invalid collection deadline")
                return self._probe_request(_U64.unpack_from(deadline, 1)[0] / 1_000_000_000)
            if control[:1] not in (b"R", b"S", b"W") or len(control) != 17:
                raise ValueError("invalid native controller request")
            self.observed_at = datetime.fromtimestamp(_U64.unpack_from(control, 9)[0] / 1e6, UTC)
            for _ in _RESULTS:
                result = super().recv_bytes(FRAME_LIMIT)
                if not result:
                    continue
                kind = _RESULTS[result[0]]
                self.results[kind] = CollectionSupervisor._validate(kind, json.loads(result[1:]))
            error = "collection_supervisor_timeout"
            if control[:1] != b"R":
                error = (
                    "collection_supervisor_starting"
                    if control[:1] == b"S"
                    else "collection_watch_interrupted"
                )
                self.watch_coverage = "degraded" if self.watch is not None else "unavailable"
                self.watch_error = "watch_worker_unavailable"
            self._publish(error)

    def send_bytes(
        self,
        buf: Buffer,
        offset: int = 0,
        size: int | None = None,
    ) -> None:
        view = memoryview(buf)
        raw = bytes(view[offset:] if size is None else view[offset : offset + size])
        message = json.loads(raw)
        kind = message.get("kind")
        if message.get("ready") is True:
            super().send_bytes(b"I")
        elif kind == "result":
            result_kind = message["result_kind"]
            self.results[result_kind] = CollectionSupervisor._validate(
                result_kind, message["payload"]
            )
            encoded = json.dumps(
                message["payload"], separators=(",", ":"), allow_nan=False
            ).encode()
            super().send_bytes(bytes([_RESULTS.index(result_kind)]) + encoded)
        elif kind == "complete":
            self._publish("collection_supervisor_timeout")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    bridge = NativeBridge(
        int(sys.argv[1]),
        int(sys.argv[2]),
        UUID(sys.argv[3]),
        UUID(sys.argv[4]),
        once=sys.argv[5] == "once",
    )
    _supervisor_worker(bridge, native=True)
