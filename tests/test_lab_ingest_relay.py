import asyncio
import json
import os
import stat
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from lab_ingest_relay import (
    Command,
    ControlError,
    Credentials,
    Identity,
    Producer,
    Relay,
    create_app,
    credentials_from_env,
)
from pydantic import SecretStr

from fleetdoctor.agent import make_sample
from fleetdoctor.checkpoint import Checkpoint
from fleetdoctor.collector import create_app as create_collector
from fleetdoctor.delivery import ACKNOWLEDGEMENT_HEADER, ACKNOWLEDGEMENT_VERSION, MAX_BODY
from fleetdoctor.incidents import Incident
from fleetdoctor.schema import Filesystem, Sample
from fleetdoctor.store import FixtureStore, StoreError

TARGET, REFERENCE = "node-a", "node-b"
TOKENS = {
    TARGET: Credentials("a" * 40, "b" * 40, "c" * 40),
    REFERENCE: Credentials("d" * 40, "e" * 40, "f" * 40),
}
NOW = datetime(2026, 11, 29, 18, tzinfo=UTC)
BOOTS = {node: uuid4() for node in TOKENS}
SESSIONS = {(node, lane): uuid4() for node in TOKENS for lane in ("ordinary", "temporary")}
AfterReply = Callable[[httpx.Request, httpx.Response], Awaitable[httpx.Response]]


def sample(node: str = TARGET, sequence: int = 1, producer: Producer = "ordinary") -> Sample:
    return make_sample(
        node,
        BOOTS[node],
        SESSIONS[node, producer],
        sequence,
        [Filesystem(mountpoint="/", errors=["fixture"])],
        NOW + timedelta(seconds=sequence - 6),
    )


def bearer(node: str = TARGET, producer: Producer = "ordinary") -> dict[str, str]:
    return {
        "Authorization": "Bearer " + getattr(TOKENS[node], producer),
        ACKNOWLEDGEMENT_HEADER: ACKNOWLEDGEMENT_VERSION,
    }


class Lab:
    def __init__(self, after_reply: AfterReply | None, store: FixtureStore) -> None:
        self.store = store
        self.requests: list[httpx.Request] = []
        upstream = create_collector(
            {node: SecretStr(tokens.upstream) for node, tokens in TOKENS.items()},
            clock=lambda: NOW,
            store=store,
        )
        collector = httpx.ASGITransport(app=upstream)

        async def collector_exchange(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            response = await collector.handle_async_request(request)
            if after_reply is not None:
                return await after_reply(request, response)
            return response

        self.relay = Relay(
            TOKENS,
            httpx.AsyncClient(
                base_url="http://collector:8000", transport=httpx.MockTransport(collector_exchange)
            ),
        )

    def checkpoint(self, node: str) -> dict[str, object] | None:
        checkpoint = self.store.snapshot({node}).checkpoints.get(node)
        if checkpoint is None:
            return None
        return {
            "revision": checkpoint.revision,
            "identity": Identity.from_sample(checkpoint.latest).model_dump(mode="json"),
        }

    async def control(
        self, operation: str, node: str = TARGET, **options: object
    ) -> dict[str, object]:
        return await self.relay.control(
            Command.model_validate({"operation": operation, "node": node, **options})
        )

    async def recover(self, node: str) -> None:
        state = await self.control("status", node)
        await self.control(
            "recover",
            node,
            producer="ordinary",
            fence=state["fence"],
            checkpoint=self.checkpoint(node),
            quiescence="Fixture collector has completed all prior requests",
        )


@asynccontextmanager
async def lab_session(
    after_reply: AfterReply | None = None,
    *,
    store: FixtureStore | None = None,
    control_socket: Path | None = None,
    start_open: bool = True,
) -> AsyncIterator[tuple[Lab, httpx.AsyncClient]]:
    lab = Lab(after_reply, store if store is not None else FixtureStore())
    app = create_app(lab.relay, control_socket)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(base_url="http://guest", transport=httpx.ASGITransport(app=app)) as guest,
    ):
        if start_open:
            for node in TOKENS:
                await lab.recover(node)
        yield lab, guest


async def post(
    guest: httpx.AsyncClient, value: Sample, headers: dict[str, str] | None = None
) -> httpx.Response:
    return await guest.post(
        "/ingest",
        content=value.model_dump_json(),
        headers=bearer(value.node_id) if headers is None else headers,
    )


@pytest.mark.parametrize("target,reference", [(TARGET, REFERENCE), (REFERENCE, TARGET)])
def test_target_response_hold_survives_guest_cancellation_and_reference_advances(
    target: str, reference: str
) -> None:
    async def scenario() -> None:
        committed = asyncio.Event()
        release = asyncio.Event()
        first = sample(target)

        async def hold_reply(request: httpx.Request, response: httpx.Response) -> httpx.Response:
            if request.content == first.model_dump_json().encode():
                committed.set()
                await release.wait()
            return response

        async with lab_session(hold_reply) as (lab, guest):
            held = asyncio.create_task(post(guest, first))
            try:
                await asyncio.wait_for(committed.wait(), 2)
                assert lab.checkpoint(target) == {
                    "revision": 1,
                    "identity": Identity.from_sample(first).model_dump(mode="json"),
                }
                held.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await held
                closed = await lab.control("close", target)
                assert closed["in_flight"] == closed["outstanding"] == 1
                assert closed["outcomes"] == {}
                draining = asyncio.create_task(lab.control("drain", target))
                assert (await post(guest, sample(target, 2))).status_code == 503
                with pytest.raises(ControlError, match="in-flight"):
                    await lab.control(
                        "open",
                        target,
                        producer="temporary",
                        fence=closed["fence"],
                        checkpoint=lab.checkpoint(target),
                    )
                assert (await post(guest, sample(reference))).json()["status"] == "accepted"
                assert (await post(guest, sample(reference, 2))).json()["status"] == "accepted"
                checkpoint = lab.checkpoint(reference)
                assert checkpoint is not None and checkpoint["revision"] == 2
                assert [r.content for r in lab.requests] == [
                    v.model_dump_json().encode()
                    for v in (first, sample(reference), sample(reference, 2))
                ]
                assert not draining.done()
            finally:
                release.set()
            drained = await asyncio.wait_for(draining, 2)
            assert drained["outstanding"] == 0 and drained["outcomes"] == {"ingest:accepted": 1}
            assert drained["expected_latest"] == Identity.from_sample(first).model_dump(mode="json")
            with pytest.raises(ControlError, match="behind"):
                await lab.control(
                    "open", target, producer="temporary", fence=drained["fence"], checkpoint=None
                )
            await lab.control(
                "open",
                target,
                producer="temporary",
                fence=drained["fence"],
                checkpoint=lab.checkpoint(target),
            )
            assert (await post(guest, sample(target, 2))).status_code == 403
            temporary = sample(target, 2, "temporary")
            response = await post(guest, temporary, bearer(target, "temporary"))
            assert response.json()["identity"] == Identity.from_sample(temporary).model_dump(
                mode="json"
            )
            assert lab.requests[-1].headers["Authorization"] == "Bearer " + TOKENS[target].upstream
            closed = await lab.control("close", target)
            await lab.control(
                "open",
                target,
                producer="ordinary",
                fence=closed["fence"],
                checkpoint=lab.checkpoint(target),
            )
            assert (await post(guest, temporary, bearer(target, "temporary"))).status_code == 403
            fresh_ordinary = sample(target, 3).model_copy(update={"agent_session_id": uuid4()})
            assert (await post(guest, fresh_ordinary)).json()["status"] == "accepted"

    asyncio.run(scenario())


def test_auth_bounds_watch_and_definitive_collector_outcomes() -> None:
    async def scenario() -> None:
        async with lab_session() as (lab, guest):
            for headers in (
                bearer(REFERENCE),
                bearer(TARGET, "temporary"),
                bearer() | {"Authorization": "Bearer " + TOKENS[TARGET].upstream},
                bearer() | {"Authorization": "Bearer " + "z" * 40},
            ):
                assert (await post(guest, sample(), headers)).status_code == 403
                assert (
                    await guest.get("/nodes/node-a/fd-watch", headers=headers)
                ).status_code == 403
            assert (
                await post(guest, sample(), {"Authorization": bearer()["Authorization"]})
            ).status_code == 422
            assert (
                await guest.post("/ingest", content=b"x" * (MAX_BODY + 1), headers=bearer())
            ).status_code == 413

            async def chunks() -> AsyncIterator[bytes]:
                yield b"x" * MAX_BODY
                yield b"x"

            assert (
                await guest.post("/ingest", content=chunks(), headers=bearer())
            ).status_code == 413
            assert (
                await guest.post("/control", json={"operation": "close"}, headers=bearer())
            ).status_code == 404
            assert (await guest.get("/configuration")).status_code == 404
            assert not lab.requests
            watch = await guest.get("/nodes/node-a/fd-watch", headers=bearer())
            assert watch.status_code == 200 and watch.json()["node_id"] == TARGET
            first = sample()
            assert (await post(guest, first)).json()["checkpoint_durable"] is True
            assert (await post(guest, first)).json()["status"] == "duplicate"
            conflict = first.model_copy(update={"observed_at": NOW})
            assert (await post(guest, conflict)).status_code == 409
            stale = sample(sequence=2).model_copy(
                update={"observed_at": NOW - timedelta(seconds=30)}
            )
            rejected = (await post(guest, stale)).json()
            assert rejected["status"] == "ineligible" and rejected["checkpoint_durable"] is False
            assert [r.headers["Authorization"] for r in lab.requests] == [
                "Bearer " + TOKENS[TARGET].upstream
            ] * 5
            assert lab.requests[1].headers[ACKNOWLEDGEMENT_HEADER] == ACKNOWLEDGEMENT_VERSION
            closed = await lab.control("close")
            assert closed["admitted"] == 5 and closed["outstanding"] == 0
            assert closed["expected_revision"] == 1
            assert closed["outcomes"] == {
                "fd-watch:ok": 1,
                "ingest:accepted": 1,
                "ingest:duplicate": 1,
                "ingest:http_409": 1,
                "ingest:ineligible": 1,
            }

    asyncio.run(scenario())


def test_overlapping_acceptances_keep_the_newest_checkpoint_when_replies_reverse() -> None:
    async def scenario() -> None:
        reached = asyncio.Event()
        release = asyncio.Event()
        first, second = sample(), sample(sequence=2)

        async def hold_first(request: httpx.Request, response: httpx.Response) -> httpx.Response:
            if request.content == first.model_dump_json().encode():
                reached.set()
                await release.wait()
            return response

        async with lab_session(hold_first) as (lab, guest):
            pending = asyncio.create_task(post(guest, first))
            try:
                await asyncio.wait_for(reached.wait(), 2)
                assert (await post(guest, second)).json()["status"] == "accepted"
                closed = await lab.control("close")
                assert closed["in_flight"] == 1 and closed["fence"] is None
            finally:
                release.set()
            assert (await pending).json()["status"] == "accepted"
            drained = await lab.control("drain")
            assert drained["outcomes"] == {"ingest:accepted": 2}
            assert drained["expected_revision"] == 2
            assert drained["expected_latest"] == Identity.from_sample(second).model_dump(
                mode="json"
            )
            await lab.control(
                "open",
                producer="temporary",
                fence=drained["fence"],
                checkpoint=lab.checkpoint(TARGET),
            )

    asyncio.run(scenario())


@pytest.mark.parametrize("target,reference", [(TARGET, REFERENCE), (REFERENCE, TARGET)])
@pytest.mark.parametrize("lost_reply_first", [True, False], ids=["lost-first", "definitive-first"])
def test_recovery_counts_older_uncertain_commit_with_newer_definitive_checkpoint(
    target: str, reference: str, lost_reply_first: bool
) -> None:
    async def scenario() -> None:
        older, newer = sample(target), sample(target, 2)
        committed = {value.sequence: asyncio.Event() for value in (older, newer)}
        release = {value.sequence: asyncio.Event() for value in (older, newer)}

        async def hold_replies(request: httpx.Request, response: httpx.Response) -> httpx.Response:
            for value in (older, newer):
                if request.content != value.model_dump_json().encode():
                    continue
                committed[value.sequence].set()
                await release[value.sequence].wait()
                if value == older:
                    raise httpx.ReadError("connection lost after commit", request=request)
            return response

        async with lab_session(hold_replies) as (lab, guest), asyncio.TaskGroup() as tasks:
            old_response = tasks.create_task(post(guest, older))
            try:
                await asyncio.wait_for(committed[older.sequence].wait(), 2)
                new_response = tasks.create_task(post(guest, newer))
                await asyncio.wait_for(committed[newer.sequence].wait(), 2)
                order = (older, newer) if lost_reply_first else (newer, older)
                responses = {older.sequence: old_response, newer.sequence: new_response}
                for value in order:
                    release[value.sequence].set()
                    response = await responses[value.sequence]
                    if value == older:
                        assert response.status_code == 502
                    else:
                        assert response.json()["status"] == "accepted"
            finally:
                for event in release.values():
                    event.set()

            state = await lab.control("drain", target)
            checkpoint = lab.checkpoint(target)
            assert checkpoint == {
                "revision": 2,
                "identity": Identity.from_sample(newer).model_dump(mode="json"),
            }
            assert (
                state["expected_revision"] == 1
                and state["expected_latest"] == checkpoint["identity"]
            )
            assert state["hold"] == "uncertain_upstream" and state["outstanding"] == 1
            assert state["in_flight"] == 0 and state["outcomes"] == {"ingest:accepted": 1}
            assert (await post(guest, sample(target, 3))).status_code == 503
            assert (await post(guest, sample(reference))).json()["status"] == "accepted"

            for invalid in (
                checkpoint | {"revision": 3},
                checkpoint | {"identity": Identity.from_sample(older).model_dump(mode="json")},
                checkpoint
                | {"identity": Identity.from_sample(sample(target, 3)).model_dump(mode="json")},
            ):
                with pytest.raises(ControlError, match="unresolved requests"):
                    await lab.control(
                        "recover",
                        target,
                        producer="ordinary",
                        fence=state["fence"],
                        checkpoint=invalid,
                        quiescence="Fixture collector completed both requests",
                    )
            await lab.recover(target)
            recovered = await lab.control("status", target)
            assert recovered["expected_revision"] == 2 and recovered["outstanding"] == 0
            assert (await post(guest, sample(target, 3))).json()["status"] == "accepted"
            assert (await post(guest, sample(reference, 2))).json()["status"] == "accepted"

    asyncio.run(scenario())


@pytest.mark.parametrize("case", ["before-floor", "after-final", "same-time", "duplicate"])
def test_recovery_rejects_revisions_from_ineligible_or_repeated_requests(case: str) -> None:
    async def scenario() -> None:
        latest = sample(sequence=2)
        uncertain = sample(sequence=1 if case == "before-floor" else 20)
        if case == "same-time":
            uncertain = uncertain.model_copy(update={"observed_at": latest.observed_at})
        elif case == "duplicate":
            uncertain = latest
        committed = asyncio.Event()
        copies_answered: asyncio.Queue[None] = asyncio.Queue()
        release = asyncio.Event()

        async def lose_reply(request: httpx.Request, response: httpx.Response) -> httpx.Response:
            if request.content == uncertain.model_dump_json().encode():
                if case == "duplicate":
                    copies_answered.put_nowait(None)
                    await release.wait()
                raise httpx.ReadError("connection lost", request=request)
            if case == "same-time":
                committed.set()
                await release.wait()
            return response

        async with lab_session(lose_reply) as (lab, guest), asyncio.TaskGroup() as tasks:
            if case == "same-time":
                definitive = tasks.create_task(post(guest, latest))
                try:
                    await asyncio.wait_for(committed.wait(), 2)
                    assert (await post(guest, uncertain)).status_code == 502
                finally:
                    release.set()
                assert (await definitive).json()["status"] == "accepted"
            elif case == "duplicate":
                first = tasks.create_task(post(guest, latest))
                try:
                    await asyncio.wait_for(copies_answered.get(), 2)
                    duplicate = tasks.create_task(post(guest, latest))
                    await asyncio.wait_for(copies_answered.get(), 2)
                finally:
                    release.set()
                assert (await first).status_code == (await duplicate).status_code == 502
            else:
                assert (await post(guest, latest)).json()["status"] == "accepted"
                assert (await post(guest, uncertain)).status_code == 502

            state = await lab.control("drain")
            checkpoint = lab.checkpoint(TARGET)
            assert checkpoint is not None and checkpoint["revision"] == 1
            assert (state["outstanding"], state["expected_revision"]) == (
                (2, 0) if case == "duplicate" else (1, 1)
            )
            with pytest.raises(ControlError, match="unresolved requests"):
                await lab.control(
                    "recover",
                    producer="ordinary",
                    fence=state["fence"],
                    checkpoint=checkpoint | {"revision": 2},
                    quiescence="Fixture collector completed both requests",
                )
            await lab.recover(TARGET)
            assert (await post(guest, sample(sequence=3))).json()["status"] == "accepted"

    asyncio.run(scenario())


class LostCommitReplyStore(FixtureStore):
    def commit(self, changes: list[Incident], checkpoint: Checkpoint) -> None:
        super().commit(changes, checkpoint)
        if checkpoint.node_id == TARGET and checkpoint.revision == 1:
            raise StoreError("fixture lost the commit reply")


@pytest.mark.parametrize("failure", ["transport", "timeout", "503", "legacy", "wrong_identity"])
def test_uncertain_result_keeps_lane_closed_until_recovery(
    failure: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if failure == "timeout":
        monkeypatch.setattr("lab_ingest_relay.UPSTREAM_SECONDS", 0.5)

    async def scenario() -> None:
        first = sample()

        async def fail_target(request: httpx.Request, response: httpx.Response) -> httpx.Response:
            if request.content != first.model_dump_json().encode() or failure == "503":
                return response
            if failure == "transport":
                raise httpx.ReadError("connection lost after commit", request=request)
            if failure == "timeout":
                await asyncio.Future()
            await response.aread()
            reply = response.json()
            if failure == "legacy":
                del reply["checkpoint_durable"]
                del reply["identity"]
            else:
                reply["identity"]["sequence"] += 1
            return httpx.Response(200, json=reply)

        store = LostCommitReplyStore() if failure == "503" else FixtureStore()
        async with lab_session(fail_target, store=store) as (lab, guest):
            response = await post(guest, first)
            assert response.status_code == {"503": 503, "timeout": 504}.get(failure, 502)
            if failure == "503":
                assert response.json() == {"detail": "incident storage unavailable"}
            state = await lab.control("drain")
            assert state["in_flight"] == 0 and state["outstanding"] == 1
            assert state["hold"] == "uncertain_upstream" and state["outcomes"] == {}
            checkpoint = lab.checkpoint(TARGET)
            assert checkpoint is not None and checkpoint["revision"] == 1
            assert state["uncertain"] == [
                {
                    "request_id": 1,
                    "producer": "ordinary",
                    "route": "ingest",
                    "identity": checkpoint["identity"],
                    "reason": {
                        "503": "http_503",
                        "legacy": "http_200",
                        "wrong_identity": "invalid_reply",
                    }.get(failure, failure),
                }
            ]
            assert (await post(guest, sample(sequence=2))).status_code == 503
            assert (await post(guest, sample(REFERENCE))).json()["status"] == "accepted"
            with pytest.raises(ControlError, match="settled"):
                await lab.control(
                    "open", producer="temporary", fence=state["fence"], checkpoint=checkpoint
                )
            with pytest.raises(ControlError, match="quiescence"):
                await lab.control(
                    "recover", producer="ordinary", fence=state["fence"], checkpoint=checkpoint
                )
            with pytest.raises(ControlError, match="unresolved requests"):
                await lab.control(
                    "recover",
                    producer="ordinary",
                    fence=state["fence"],
                    checkpoint=checkpoint | {"revision": 2},
                    quiescence="Fixture collector has completed all prior requests",
                )
            await lab.recover(TARGET)
            assert (await post(guest, sample(sequence=2))).json()["status"] == "accepted"

    asyncio.run(scenario())


def test_process_reset_requires_new_fence_and_explicit_checkpoint_evidence() -> None:
    async def scenario() -> None:
        store = FixtureStore()
        async with lab_session(store=store) as (lab, guest):
            assert (await post(guest, sample())).json()["status"] == "accepted"
            before = await lab.control("close")
        async with lab_session(store=store, start_open=False) as (lab, guest):
            assert (await post(guest, sample(sequence=2))).status_code == 503
            after = await lab.control("status")
            assert after["hold"] == "process_start" and before["fence"] != after["fence"]
            with pytest.raises(ControlError, match="current fence"):
                await lab.control(
                    "recover",
                    producer="ordinary",
                    fence=before["fence"],
                    checkpoint=lab.checkpoint(TARGET),
                    quiescence="Fixture stopped",
                )
            with pytest.raises(ControlError, match="checkpoint observation"):
                await lab.control(
                    "recover",
                    producer="ordinary",
                    fence=after["fence"],
                    quiescence="Fixture stopped",
                )
            with pytest.raises(ControlError, match="another node"):
                await lab.control(
                    "recover",
                    producer="ordinary",
                    fence=after["fence"],
                    checkpoint={
                        "revision": 1,
                        "identity": Identity.from_sample(sample(REFERENCE)).model_dump(mode="json"),
                    },
                    quiescence="Fixture stopped",
                )
            await lab.recover(TARGET)
            assert (await post(guest, sample(sequence=2))).json()["status"] == "accepted"
            assert (await post(guest, sample(REFERENCE))).status_code == 503

    asyncio.run(scenario())


@pytest.mark.skipif(os.name == "nt", reason="container control requires a Linux Unix socket")
def test_private_socket_control_survives_an_abandoned_drain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("lab_ingest_relay.DRAIN_SECONDS", 0.1)
    path = tmp_path / "relay.sock"

    async def call(operation: str, *, abandon: bool = False) -> dict[str, object]:
        reader, writer = await asyncio.open_unix_connection(path)
        writer.write(json.dumps({"operation": operation, "node": TARGET}).encode() + b"\n")
        await writer.drain()
        try:
            if abandon:
                return {}
            result: dict[str, object] = json.loads(await asyncio.wait_for(reader.readline(), 2))
            return result
        finally:
            writer.close()
            await writer.wait_closed()

    async def scenario() -> None:
        held = asyncio.Event()
        release = asyncio.Event()

        async def hold_target(request: httpx.Request, response: httpx.Response) -> httpx.Response:
            if request.content == sample().model_dump_json().encode():
                held.set()
                await release.wait()
            return response

        async with lab_session(hold_target, control_socket=path) as (lab, guest):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
            delivery = asyncio.create_task(post(guest, sample()))
            try:
                await asyncio.wait_for(held.wait(), 2)
                closed = await call("close")
                assert closed["producer"] is None and closed["in_flight"] == 1
                await call("drain", abandon=True)
                assert (await call("drain"))["outstanding"] == 1
                assert (await post(guest, sample(REFERENCE))).status_code == 200
                assert (await post(guest, sample(sequence=2))).status_code == 503
            finally:
                release.set()
            assert (await delivery).status_code == 200
            assert (await call("drain"))["outstanding"] == 0
            assert len(lab.requests) == 2
        assert not path.exists()

    asyncio.run(scenario())


def test_configuration_rejects_reused_producer_or_private_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private = {node: tokens.upstream for node, tokens in TOKENS.items()}
    producers = {
        node: {"ordinary": tokens.ordinary, "temporary": tokens.temporary}
        for node, tokens in TOKENS.items()
    }
    monkeypatch.setenv("FLEETDOCTOR_NODE_TOKENS", json.dumps(private))
    monkeypatch.setenv("FLEETDOCTOR_LAB_PRODUCER_TOKENS", json.dumps(producers))
    assert credentials_from_env() == TOKENS
    producers[REFERENCE]["temporary"] = private[TARGET]
    monkeypatch.setenv("FLEETDOCTOR_LAB_PRODUCER_TOKENS", json.dumps(producers))
    with pytest.raises(ValueError, match="six distinct"):
        credentials_from_env()
