"""Async HTTP delivery for the portable agent."""

import asyncio
import logging
import time
from datetime import UTC, datetime

import httpx
from pydantic import SecretStr

from fleetdoctor.delivery_core import (
    ACKNOWLEDGEMENT_HEADER as ACKNOWLEDGEMENT_HEADER,
)
from fleetdoctor.delivery_core import (
    ACKNOWLEDGEMENT_VERSION as ACKNOWLEDGEMENT_VERSION,
)
from fleetdoctor.delivery_core import (
    BACKOFF as BACKOFF,
)
from fleetdoctor.delivery_core import (
    MAX_BODY as MAX_BODY,
)
from fleetdoctor.delivery_core import (
    MAX_BYTES as MAX_BYTES,
)
from fleetdoctor.delivery_core import (
    MAX_COUNT as MAX_COUNT,
)
from fleetdoctor.delivery_core import (
    MAX_RESPONSE as MAX_RESPONSE,
)
from fleetdoctor.delivery_core import (
    MAX_TOTAL as MAX_TOTAL,
)
from fleetdoctor.delivery_core import (
    Batch as Batch,
)
from fleetdoctor.delivery_core import (
    Outcome as Outcome,
)
from fleetdoctor.delivery_core import (
    Queue,
)
from fleetdoctor.delivery_core import (
    acknowledgement as acknowledgement,
)
from fleetdoctor.schema import Sample

LOG = logging.getLogger(__name__)


class DeliveryQueue(Queue):
    def __init__(self, max_count: int = MAX_COUNT, max_bytes: int = MAX_BYTES) -> None:
        super().__init__(max_count, max_bytes)
        self.changed = asyncio.Event()

    def enqueue(self, sample: Sample, now: datetime) -> Batch | None:
        entry = super().enqueue(sample, now)
        if entry is not None:
            self.changed.set()
        return entry


async def send(
    client: httpx.AsyncClient, url: str, token: SecretStr, body: bytes, deadline: float = 2
) -> Outcome:
    async def request() -> Outcome:
        async with client.stream(
            "POST",
            url + "/ingest",
            content=body,
            headers={
                "Authorization": "Bearer " + token.get_secret_value(),
                "Content-Type": "application/json",
                ACKNOWLEDGEMENT_HEADER: ACKNOWLEDGEMENT_VERSION,
            },
        ) as response:
            if response.status_code in (408, 429) or response.status_code >= 500:
                return "retry"
            if 400 <= response.status_code < 500:
                LOG.warning("terminal ingest HTTP rejection: %d", response.status_code)
                return "rejected"
            if not 200 <= response.status_code < 300:
                raise ValueError("unexpected ingest HTTP status")
            content = bytearray()
            async for chunk in response.aiter_bytes():
                if len(content) + len(chunk) > MAX_RESPONSE:
                    raise ValueError("ingest response too large")
                content.extend(chunk)
            return acknowledgement(bytes(content), body, negotiation_requested=True)

    return await asyncio.wait_for(request(), timeout=deadline)


async def uploader(
    queue: DeliveryQueue, client: httpx.AsyncClient, url: str, token: SecretStr
) -> None:
    failures = 0
    retry_at = 0.0
    minimum_wait = max(0.02, 2 * time.get_clock_info("monotonic").resolution)
    while True:
        # Enqueue can wake an idle uploader, never shorten a transport retry deadline.
        # Timers may wake early. Recheck the deadline and yield beyond clock
        # resolution rather than repeatedly scheduling near-zero waits.
        while (delay := retry_at - time.monotonic()) > 0:
            await asyncio.sleep(max(delay, minimum_wait))
        queue.changed.clear()
        entry = queue.select(datetime.now(UTC))
        if entry is None:
            await queue.changed.wait()
            continue
        try:
            result = await send(client, url, token, entry.body)
        except (httpx.HTTPError, TimeoutError, ValueError) as exc:
            LOG.warning("upload failed: %s", type(exc).__name__)
            result = "retry"
        except asyncio.CancelledError:
            queue.complete(entry, "retry", datetime.now(UTC))
            raise
        queue.complete(entry, result, datetime.now(UTC))
        if result == "retry":
            retry_at = time.monotonic() + BACKOFF[min(failures, len(BACKOFF) - 1)]
            failures = min(failures + 1, len(BACKOFF))
        else:
            failures = 0
            retry_at = 0
