"""Ticket 15 lab agent ingress and container-local admission control."""

import argparse
import asyncio
import hmac
import json
import os
import re
import socket
import sys
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

import httpx
import uvicorn
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictInt, StringConstraints
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from fleetdoctor.delivery import (
    ACKNOWLEDGEMENT_HEADER,
    ACKNOWLEDGEMENT_VERSION,
    MAX_BODY,
    MAX_RESPONSE,
    MAX_TOTAL,
    acknowledgement,
)
from fleetdoctor.fd import MAX_WATCH_RESPONSE, WatchResponse
from fleetdoctor.schema import Sample

Producer = Literal["ordinary", "temporary"]
Node = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
Operation = Literal["status", "close", "drain", "open", "recover"]
CONTROL_SOCKET = Path("/run/fleetdoctor-relay/control.sock")
CONTROL_LIMIT = 8192
DRAIN_SECONDS = 3
UPSTREAM_SECONDS = 5
MAX_IN_FLIGHT = 4
NO_WRITE = {
    403: {"node identity not authorized"},
    408: {"sample upload deadline exceeded"},
    409: {"conflicting sample identity"},
    413: {"sample exceeds 64KiB"},
    422: {
        "invalid sample schema or units",
        "sample must cover exactly the configured filesystems",
        "memory sample must cover exactly the configured workload cgroups",
        "unsupported acknowledgement version",
    },
}


class ControlModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Identity(ControlModel):
    node_id: Node
    boot_id: UUID
    agent_session_id: UUID
    sequence: Annotated[StrictInt, Field(ge=0, le=MAX_TOTAL)]
    observed_at: AwareDatetime

    @classmethod
    def from_sample(cls, sample: Sample) -> "Identity":
        return cls(
            node_id=sample.node_id,
            boot_id=sample.boot_id,
            agent_session_id=sample.agent_session_id,
            sequence=sample.sequence,
            observed_at=sample.observed_at,
        )


class CheckpointEvidence(ControlModel):
    revision: Annotated[StrictInt, Field(ge=1)]
    identity: Identity


class Command(ControlModel):
    operation: Operation
    node: Node
    producer: Producer | None = None
    fence: UUID | None = None
    checkpoint: CheckpointEvidence | None = None
    quiescence: (
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)]
        | None
    ) = None


class ControlError(ValueError):
    pass


@dataclass(frozen=True, repr=False)
class Credentials:
    ordinary: str
    temporary: str
    upstream: str


def credentials_from_env() -> dict[str, Credentials]:
    try:
        upstream = json.loads(os.environ["FLEETDOCTOR_NODE_TOKENS"])
        producers = json.loads(os.environ["FLEETDOCTOR_LAB_PRODUCER_TOKENS"])
        if not isinstance(upstream, dict) or not isinstance(producers, dict):
            raise ValueError
        if len(upstream) != 2 or upstream.keys() != producers.keys():
            raise ValueError
        tokens: list[str] = []
        result = {}
        for node, private in upstream.items():
            enrolled = producers[node]
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", node) or not isinstance(enrolled, dict):
                raise ValueError
            if enrolled.keys() != {"ordinary", "temporary"}:
                raise ValueError
            candidate = [enrolled["ordinary"], enrolled["temporary"], private]
            if any(
                not isinstance(token, str) or not re.fullmatch(r"[!-~]{32,256}", token)
                for token in candidate
            ):
                raise ValueError
            tokens.extend(candidate)
            result[node] = Credentials(*candidate)
        if len(set(tokens)) != len(tokens):
            raise ValueError
        return result
    except (KeyError, ValueError, RecursionError):
        raise ValueError(
            "configure two nodes with six distinct relay and collector tokens"
        ) from None


@dataclass(frozen=True)
class Admission:
    producer: Producer
    route: Literal["ingest", "fd-watch"]
    identity: Identity | None

    def record(self, number: int) -> dict[str, object]:
        return {
            "request_id": number,
            "producer": self.producer,
            "route": self.route,
            "identity": self.identity.model_dump(mode="json") if self.identity else None,
        }


@dataclass
class Lane:
    credentials: Credentials
    producer: Producer | None = None
    fence: UUID = field(default_factory=uuid4)
    hold: Literal["process_start", "uncertain_upstream"] | None = "process_start"
    admitted: int = 0
    pending: dict[int, Admission] = field(default_factory=dict)
    uncertain: dict[int, tuple[Admission, str]] = field(default_factory=dict)
    possible_writes: dict[int, Identity] = field(default_factory=dict)
    outcomes: Counter[str] = field(default_factory=Counter)
    expected_revision: int = 0
    latest: Identity | None = None
    idle: asyncio.Event = field(default_factory=asyncio.Event)

    def close(self) -> None:
        if self.producer is not None:
            self.producer = None
            self.fence = uuid4()

    def admit(self, admission: Admission) -> int:
        self.admitted += 1
        self.pending[self.admitted] = admission
        identity = admission.identity
        if identity is not None and (
            self.latest is None or identity.observed_at > self.latest.observed_at
        ):
            self.possible_writes[self.admitted] = identity
        self.idle.clear()
        return self.admitted

    def complete(self, request_id: int, outcome: str | None, uncertainty: str) -> None:
        admission = self.pending.pop(request_id)
        if outcome is None:
            self.close()
            self.hold = "uncertain_upstream"
            self.uncertain[request_id] = (admission, uncertainty)
        else:
            self.possible_writes.pop(request_id, None)
            self.outcomes[f"{admission.route}:{outcome}"] += 1
            if outcome == "accepted":
                identity = admission.identity
                assert identity is not None
                self.expected_revision += 1
                if self.latest is None or identity.observed_at > self.latest.observed_at:
                    self.latest = identity
                # A collector checkpoint can advance only once at a given observation time.
                self.possible_writes = {
                    number: candidate
                    for number, candidate in self.possible_writes.items()
                    if candidate.observed_at != identity.observed_at
                }
        if not self.pending:
            self.idle.set()

    def status(self) -> dict[str, object]:
        return {
            "producer": self.producer,
            "fence": str(self.fence) if self.producer is None and not self.pending else None,
            "hold": self.hold,
            "admitted": self.admitted,
            "in_flight": len(self.pending),
            "outstanding": len(self.pending) + len(self.uncertain),
            "pending": [item.record(number) for number, item in self.pending.items()],
            "uncertain": [
                dict(item.record(number), reason=reason)
                for number, (item, reason) in self.uncertain.items()
            ],
            "outcomes": dict(self.outcomes),
            "expected_revision": self.expected_revision,
            "expected_latest": self.latest.model_dump(mode="json") if self.latest else None,
        }

    def explains_checkpoint_gap(self, gap: int, final: Identity) -> bool:
        if final != self.latest and (
            final not in self.possible_writes.values()
            or (self.latest is not None and final.observed_at <= self.latest.observed_at)
        ):
            return False
        # Every missing acceptance must come from an unresolved write at or before the final one.
        candidate_times = {
            candidate.observed_at
            for candidate in self.possible_writes.values()
            if candidate.observed_at <= final.observed_at
        }
        return gap <= len(candidate_times)

    def open(self, command: Command) -> None:
        if self.producer is not None or self.pending:
            raise ControlError("close the lane and wait for all in-flight requests")
        if command.fence != self.fence or "checkpoint" not in command.model_fields_set:
            raise ControlError("supply the current fence and a durable checkpoint observation")
        evidence = command.checkpoint
        revision = evidence.revision if evidence else 0
        identity = evidence.identity if evidence else None
        if identity is not None and identity.node_id != command.node:
            raise ControlError("checkpoint belongs to another node")
        if revision < self.expected_revision or (
            revision == self.expected_revision and identity != self.latest
        ):
            raise ControlError("checkpoint is behind definitive collector outcomes")
        if command.operation == "recover":
            if not self.hold or not command.quiescence or command.producer != "ordinary":
                raise ControlError(
                    "recovery requires a hold, quiescence evidence and ordinary producer"
                )
            gap = revision - self.expected_revision
            if (
                self.hold == "uncertain_upstream"
                and gap
                and (identity is None or not self.explains_checkpoint_gap(gap, identity))
            ):
                raise ControlError("checkpoint advancement does not match unresolved requests")
        elif self.hold or revision != self.expected_revision or command.producer is None:
            raise ControlError("open requires a settled lane and its exact final checkpoint")
        self.expected_revision = revision
        self.latest = identity
        self.hold = None
        self.uncertain.clear()
        self.possible_writes.clear()
        self.producer = command.producer
        self.fence = uuid4()


class Relay:
    def __init__(self, credentials: dict[str, Credentials], client: httpx.AsyncClient) -> None:
        self.lanes = {node: Lane(tokens) for node, tokens in credentials.items()}
        self.client = client
        self.work: set[asyncio.Task[Response]] = set()

    async def control(self, command: Command) -> dict[str, object]:
        lane = self.lanes.get(command.node)
        if lane is None:
            raise ControlError("unknown node")
        if command.operation == "close":
            lane.close()
        elif command.operation == "drain":
            if lane.producer is not None:
                raise ControlError("close the lane before draining")
            fence = lane.fence
            if lane.pending:
                try:
                    await asyncio.wait_for(lane.idle.wait(), DRAIN_SECONDS)
                except TimeoutError:
                    pass
            if lane.fence != fence or lane.producer is not None:
                raise ControlError("lane changed while draining")
        elif command.operation in ("open", "recover"):
            lane.open(command)
        return {"node": command.node, **lane.status()}

    async def ingest(self, request: Request) -> Response:
        try:
            body = await asyncio.wait_for(read_sample(request), 2)
            sample = Sample.model_validate_json(body)
        except BodyTooLarge:
            return error(413, "sample exceeds 64KiB")
        except (ValueError, ClientDisconnect):
            return error(422, "invalid sample")
        except TimeoutError:
            return error(408, "sample upload deadline exceeded")
        if request.headers.getlist(ACKNOWLEDGEMENT_HEADER) != [ACKNOWLEDGEMENT_VERSION]:
            return error(422, "checkpoints-v1 acknowledgement required")
        return await self.forward(request, sample.node_id, Identity.from_sample(sample), body)

    async def watch(self, request: Request) -> Response:
        return await self.forward(request, request.path_params["node"], None, b"")

    async def forward(
        self, request: Request, node: str, identity: Identity | None, body: bytes
    ) -> Response:
        lane = self.lanes.get(node)
        auth = request.headers.getlist("authorization")
        if not lane or len(auth) != 1:
            return error(403, "producer not authorized")
        bearer = auth[0].encode()
        ordinary = hmac.compare_digest(bearer, ("Bearer " + lane.credentials.ordinary).encode())
        temporary = hmac.compare_digest(bearer, ("Bearer " + lane.credentials.temporary).encode())
        if not (ordinary or temporary):
            return error(403, "producer not authorized")
        producer: Producer = "ordinary" if ordinary else "temporary"
        if lane.producer is None:
            return error(503, "admission unavailable")
        if lane.producer != producer:
            return error(403, "producer not authorized")
        if len(lane.pending) >= MAX_IN_FLIGHT:
            return error(503, "admission unavailable")
        admission = Admission(producer, "ingest" if identity else "fd-watch", identity)
        request_id = lane.admit(admission)
        task = asyncio.create_task(self.exchange(node, lane, request_id, body, identity))
        self.work.add(task)
        task.add_done_callback(self.work.discard)
        return await asyncio.shield(task)

    async def exchange(
        self, node: str, lane: Lane, request_id: int, body: bytes, identity: Identity | None
    ) -> Response:
        outcome = None
        uncertainty = "interrupted"
        try:
            headers = {
                "Authorization": "Bearer " + lane.credentials.upstream,
                "Accept-Encoding": "identity",
            }
            if identity is not None:
                method, path, limit = "POST", "/ingest", MAX_RESPONSE
                headers[ACKNOWLEDGEMENT_HEADER] = ACKNOWLEDGEMENT_VERSION
                headers["Content-Type"] = "application/json"
            else:
                method, path, limit = "GET", f"/nodes/{node}/fd-watch", MAX_WATCH_RESPONSE
            async with (
                asyncio.timeout(UPSTREAM_SECONDS),
                self.client.stream(method, path, content=body, headers=headers) as upstream,
            ):
                if upstream.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError("unexpected upstream encoding")
                content = bytearray()
                async for chunk in upstream.aiter_bytes():
                    if len(content) + len(chunk) > limit:
                        raise ValueError("upstream response too large")
                    content.extend(chunk)
                payload = bytes(content)
                status = upstream.status_code
            outcome = definitive(status, payload, node, identity)
            uncertainty = f"http_{status}"
            if outcome is None and 200 <= status < 300:
                return error(502, "invalid collector acknowledgement")
            return Response(payload, status, media_type="application/json")
        except (TimeoutError, httpx.TimeoutException):
            uncertainty = "timeout"
            return error(504, "collector outcome uncertain")
        except httpx.HTTPError:
            uncertainty = "transport"
            return error(502, "collector outcome uncertain")
        except (ValueError, RecursionError):
            uncertainty = "invalid_reply"
            return error(502, "collector outcome uncertain")
        finally:
            lane.complete(request_id, outcome, uncertainty)


def definitive(status: int, body: bytes, node: str, identity: Identity | None) -> str | None:
    if status == 200:
        if identity is None:
            return "ok" if WatchResponse.model_validate_json(body).node_id == node else None
        reply = json.loads(body, object_pairs_hook=unique_keys)
        if not isinstance(reply, dict) or "checkpoint_durable" not in reply:
            return None
        return acknowledgement(
            body, identity.model_dump_json().encode(), negotiation_requested=True
        )
    if status in (NO_WRITE if identity is not None else {403}):
        reply = json.loads(body, object_pairs_hook=unique_keys)
        if (
            isinstance(reply, dict)
            and reply.keys() == {"detail"}
            and isinstance(reply["detail"], str)
            and reply["detail"] in NO_WRITE[status]
        ):
            return f"http_{status}"
    return None


def unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON keys")
    return result


def error(status: int, detail: str) -> Response:
    return JSONResponse({"detail": detail}, status_code=status)


class BodyTooLarge(ValueError):
    pass


async def read_sample(request: Request) -> bytes:
    lengths = request.headers.getlist("content-length")
    if lengths:
        digits = lengths[0].lstrip("0") or "0"
        if (
            len(lengths) != 1
            or not lengths[0].isascii()
            or not lengths[0].isdigit()
            or len(digits) > len(str(MAX_BODY))
            or int(digits) > MAX_BODY
        ):
            raise BodyTooLarge
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY:
            raise BodyTooLarge
        body.extend(chunk)
    return bytes(body)


async def control_connection(
    relay: Relay, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    try:
        try:
            raw = await asyncio.wait_for(reader.readline(), 2)
            command = Command.model_validate_json(raw)
            result = await relay.control(command)
        except ControlError as exc:
            result = {"error": str(exc)}
        except (ValueError, TimeoutError):
            result = {"error": "invalid control request"}
        writer.write(json.dumps(result).encode() + b"\n")
        await asyncio.wait_for(writer.drain(), 2)
    except (OSError, TimeoutError):
        pass
    finally:
        writer.close()


def create_app(relay: Relay, control_socket: Path | None = None) -> Starlette:
    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        async with relay.client:
            server = None
            if control_socket is not None:
                server = await asyncio.start_unix_server(
                    lambda reader, writer: control_connection(relay, reader, writer),
                    path=control_socket,
                    limit=CONTROL_LIMIT,
                )
                control_socket.chmod(0o600)
            try:
                yield
            finally:
                if server is not None and control_socket is not None:
                    server.close()
                    await server.wait_closed()
                    control_socket.unlink(missing_ok=True)
                if relay.work:
                    await asyncio.gather(*relay.work, return_exceptions=True)

    return Starlette(
        routes=[
            Route("/ingest", relay.ingest, methods=["POST"]),
            Route("/nodes/{node}/fd-watch", relay.watch, methods=["GET"]),
        ],
        lifespan=lifespan,
    )


def send_command(command: Command) -> dict[str, object]:
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(8)
        client.connect(str(CONTROL_SOCKET))
        client.sendall(command.model_dump_json(exclude_unset=True).encode() + b"\n")
        with client.makefile("rb") as reply:
            result: dict[str, object] = json.loads(reply.readline(CONTROL_LIMIT + 1))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    sub.add_parser("serve")
    for name in ("status", "close", "drain"):
        sub.add_parser(name).add_argument("node")
    for name in ("open", "recover"):
        cmd = sub.add_parser(name, help="read durable checkpoint evidence as JSON from stdin")
        cmd.add_argument("node")
        cmd.add_argument("--fence", required=True)
        if name == "open":
            cmd.add_argument("producer", choices=("ordinary", "temporary"))
        else:
            cmd.add_argument("--quiescence", required=True)
    args = parser.parse_args()
    if args.operation == "serve":
        client = httpx.AsyncClient(base_url="http://collector:8000", trust_env=False)
        relay = Relay(credentials_from_env(), client)
        uvicorn.run(
            create_app(relay, CONTROL_SOCKET),
            host="0.0.0.0",
            port=8000,
            workers=1,
            proxy_headers=False,
            access_log=False,
        )
        return 0
    values = vars(args)
    try:
        if args.operation in ("open", "recover"):
            raw = sys.stdin.buffer.read(CONTROL_LIMIT + 1)
            if len(raw) > CONTROL_LIMIT:
                raise ValueError("checkpoint evidence too large")
            values["checkpoint"] = json.loads(raw, object_pairs_hook=unique_keys)
        if args.operation == "recover":
            values["producer"] = "ordinary"
        result = send_command(Command.model_validate(values))
    except (OSError, ValueError, RecursionError):
        result = {"error": "control unavailable or invalid evidence"}
    print(json.dumps(result))
    return int(
        "error" in result
        or (args.operation == "drain" and bool(result.get("in_flight") or result.get("hold")))
    )


if __name__ == "__main__":
    raise SystemExit(main())
