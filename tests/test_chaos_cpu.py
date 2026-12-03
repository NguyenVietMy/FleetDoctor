import json
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import chaos_cpu
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from test_cpu import cpu, filesystem

from fleetdoctor.agent import make_sample
from fleetdoctor.collector import create_app
from fleetdoctor.incidents import CpuConfig
from fleetdoctor.store import FixtureStore

CONFIG = CpuConfig(trigger_busy_percent=92).model_dump()
EPOCH = datetime(2026, 1, 1, tzinfo=UTC)


def sample(node: str, sequence: int, observed: int, busy: float, runnable: int) -> dict[str, Any]:
    return {
        "node_id": node,
        "boot_id": f"{node}-boot",
        "agent_session_id": f"{node}-session",
        "sequence": sequence,
        "observed_at": (EPOCH + timedelta(seconds=observed)).isoformat(),
        "cpu_available": True,
        "cpu": {"busy_percent": busy, "runnable_processes": runnable, "logical_cores": 2},
    }


def metrics(observation: dict[str, Any], *, fresh: bool = True) -> dict[str, Any]:
    return {
        "node_id": observation["node_id"],
        "fresh": fresh,
        "sample": observation,
        "cpu": observation["cpu"],
        "cpu_coverage": dict.fromkeys(("host_rates", "runnable", "logical_cores"), "available"),
        "active_incident_count": 0,
        "active_incident_counts": {"cpu_saturation": 0},
    }


class CpuLab:
    def __init__(self) -> None:
        self.now = 0.0
        self.cleaned = False
        self.report_path: Path
        self.pending: Callable[[], None] | None = None
        self.ack_at = 10.0
        self.opening_sequence: int | None = None
        self.target_samples = [
            (1, 0, 30, 1, True),
            (2, 5, 96, 2, True),
            (3, 6, 91, 4, True),
            (4, 7, 92, 3, True),
            (5, 8, 96, 4, True),
            (6, 9, 96, 4, True),
        ]

    def utcnow(self, tz: object) -> datetime:
        assert tz == UTC
        return EPOCH + timedelta(seconds=self.now)

    def advance(self, delay: float) -> None:
        end = self.now + delay
        if self.pending is not None and end >= self.ack_at:
            self.now = self.ack_at
            pending, self.pending = self.pending, None
            pending()
        self.now = end

    def executor(self, max_workers: int) -> SimpleNamespace:
        assert max_workers == 1

        def submit(task: Callable[[], Any]) -> Future[Any]:
            future: Future[Any] = Future()

            def complete() -> None:
                try:
                    future.set_result(task())
                except Exception as exc:
                    future.set_exception(exc)

            self.pending = complete
            return future

        def shutdown() -> None:
            if self.pending is not None:
                self.advance(max(0, self.ack_at - self.now))

        return SimpleNamespace(submit=submit, shutdown=shutdown)

    def helper(
        self, path: Path, action: str, token: str, workers: int = 0, seconds: int = 0
    ) -> dict[str, Any]:
        unit = f"fleetdoctor-cpu-{token}.service"
        if action == "start":
            return {"token": token, "unit": unit}
        assert action == "cleanup"
        assert self.pending is None
        self.advance(2)
        self.cleaned = True
        return {"token": token, "unit": unit, "owned": True, "cleaned": True}

    def request(self, url: str, token: str) -> dict[str, Any]:
        path = url.removeprefix("http://collector")
        if path == "/configuration":
            self.advance(4)
            return {"cpu_rule": CONFIG}
        if path == "/nodes/target/metrics":
            seq, observed, busy, runnable, fresh = next(
                row for row in reversed(self.target_samples) if row[1] <= self.now
            )
            return metrics(sample("target", seq, observed, busy, runnable), fresh=fresh)
        if path == "/nodes/reference/metrics":
            bucket = int(self.now // 5)
            return metrics(sample("reference", bucket + 1, bucket * 5, 30, 1))
        common = {
            "id": "cpu-incident",
            "node_id": "target",
            "rule": "cpu_saturation",
            "resource": "cpu",
            "status": "active",
        }
        opening = next(
            (row for row in self.target_samples if row[0] == self.opening_sequence),
            self.target_samples[-1],
        )
        if path == "/diagnoses?node=target&rule=cpu_saturation&status=active":
            if self.now < opening[1]:
                return {"diagnoses": []}
            self.advance(1.5)
            return {"diagnoses": [common]}
        assert path == "/diagnoses/cpu-incident"
        self.advance(2.5)
        detail = common | {
            "configuration": CONFIG,
            "evidence_fresh": True,
            "opening_evidence": sample("target", *opening[:4]),
        }
        if self.cleaned:
            detail.update(
                status="resolved",
                latest_evidence=sample("target", 10, int(self.now), 50, 1),
                resolved_at=self.utcnow(UTC).isoformat(),
            )
        return detail

    def report(self) -> dict[str, Any]:
        value: dict[str, Any] = json.loads(self.report_path.read_text(encoding="utf-8"))
        return value


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CpuLab:
    lab = CpuLab()
    lab.report_path = tmp_path / "cpu.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "chaos_cpu.py",
            "--base-url",
            "http://collector",
            "--api-token",
            "fixture",
            "--node",
            "target",
            "--reference-node",
            "reference",
            "--workers",
            "4",
            "--output",
            str(lab.report_path),
        ],
    )
    monkeypatch.setattr(
        chaos_cpu, "time", SimpleNamespace(monotonic=lambda: lab.now, sleep=lab.advance)
    )
    monkeypatch.setattr(
        chaos_cpu, "datetime", SimpleNamespace(now=lab.utcnow, fromisoformat=datetime.fromisoformat)
    )
    monkeypatch.setattr("chaos_cpu.os.cpu_count", lambda: 2)
    monkeypatch.setattr(chaos_cpu, "source_manifest", lambda: {"revision": "fixture"})
    monkeypatch.setattr(chaos_cpu, "api", lab.request)
    monkeypatch.setattr(chaos_cpu, "helper", lab.helper)
    monkeypatch.setattr(chaos_cpu, "ThreadPoolExecutor", lab.executor)
    return lab


def test_cpu_scores_first_fresh_rule_match_through_detail_receipt(lab: CpuLab) -> None:
    chaos_cpu.main()

    report = lab.report()
    assert report["status"] == "passed"
    assert report["trigger_to_diagnosis_seconds"] == 6
    assert report["injection_to_diagnosis_seconds"] == 9
    assert report["trigger_observation"]["sample"]["sequence"] == 4
    assert report["events"]["injection_start"]["monotonic_seconds"] == 4
    assert report["events"]["threshold_observed"]["monotonic_seconds"] == 7
    assert report["events"]["injection_acknowledged"]["monotonic_seconds"] == 10
    assert report["events"]["api_diagnosis"]["monotonic_seconds"] == 13
    assert report["target_coverage"]["opening_window_sequences"] == [4, 5, 6]
    assert report["target_coverage"]["post_ack_sequence"] == 6
    assert report["target_coverage"]["status"] == "proven"
    assert report["cleanup"]["unit"] == report["injection"]["unit"]
    assert report["recovery"]["id"] == report["incident"]["id"]


def test_cpu_rejects_later_opening_after_the_first_threshold_window_resets(lab: CpuLab) -> None:
    lab.target_samples = [
        (1, 0, 30, 1, True),
        (2, 10, 96, 4, True),
        (3, 11, 30, 4, True),
        (4, 12, 96, 4, True),
        (5, 13, 96, 4, True),
        (6, 14, 96, 4, True),
    ]

    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["status"] == "failed"
    assert report["target_coverage"]["failure"] == "threshold_window_reset"
    assert report["target_coverage"]["window_disposition"] == "abandoned"
    assert report["trigger_observation"]["sample"]["sequence"] == 2
    assert report["observations"][-1]["metrics"]["sample"]["sequence"] == 3
    assert "trigger_to_diagnosis_seconds" not in report
    assert report["cleanup"]["cleaned"] is True


def test_cpu_rejects_unobserved_samples_through_helper_acknowledgement(lab: CpuLab) -> None:
    lab.target_samples = [(1, 0, 30, 1, True), (4, 9, 96, 4, True)]

    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["status"] == "failed"
    assert report["target_coverage"]["failure"] == "sequence_gap"
    assert report["target_coverage"]["expected_sequence"] == 2
    assert report["events"]["injection_acknowledged"]["monotonic_seconds"] == 10
    assert report["observations"][-1]["metrics"]["sample"]["sequence"] == 4
    assert "trigger_to_diagnosis_seconds" not in report
    assert report["cleanup"]["cleaned"] is True


def test_cpu_rejects_pre_injection_threshold_delivered_after_start(
    lab: CpuLab, monkeypatch: pytest.MonkeyPatch
) -> None:
    def request(url: str, token: str) -> dict[str, Any]:
        if url.endswith("/nodes/target/metrics") and lab.now == 5:
            return metrics(sample("target", 2, 3, 96, 4))
        return lab.request(url, token)

    monkeypatch.setattr(chaos_cpu, "api", request)
    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["target_coverage"]["failure"] == "pre_injection_threshold"
    assert "threshold_observed" not in report["events"]
    assert report["cleanup"]["cleaned"] is True


@pytest.mark.parametrize(
    ("observed", "fresh", "override", "reason"),
    [
        (8, False, {}, "stale_or_uncovered_sample"),
        (8, True, {"cpu_coverage": {}, "cpu": None}, "stale_or_uncovered_sample"),
        (18, True, {}, "observation_gap"),
    ],
)
def test_cpu_abandons_window_with_unusable_samples_or_excessive_time_gap(
    lab: CpuLab,
    monkeypatch: pytest.MonkeyPatch,
    observed: int,
    fresh: bool,
    override: dict[str, Any],
    reason: str,
) -> None:
    lab.target_samples = [(1, 0, 30, 1, True), (2, 7, 96, 4, True), (3, observed, 96, 4, fresh)]

    def request(url: str, token: str) -> dict[str, Any]:
        view = lab.request(url, token)
        if url.endswith("/nodes/target/metrics") and view["sample"]["sequence"] == 3:
            view.update(override)
        return view

    monkeypatch.setattr(chaos_cpu, "api", request)
    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["target_coverage"]["failure"] == reason
    assert report["target_coverage"]["window_disposition"] == "abandoned"
    assert report["target_coverage"]["opening_window_sequences"] == [2]
    assert "trigger_to_diagnosis_seconds" not in report
    assert report["cleanup"]["cleaned"] is True


@pytest.mark.parametrize("opening_override", [{"sequence": 7}, {"cpu": {"busy_percent": 100}}])
def test_cpu_requires_the_exact_observed_opening_sample(
    lab: CpuLab, monkeypatch: pytest.MonkeyPatch, opening_override: dict[str, Any]
) -> None:
    def request(url: str, token: str) -> dict[str, Any]:
        view = lab.request(url, token)
        if url.endswith("/diagnoses/cpu-incident"):
            view["opening_evidence"].update(opening_override)
        return view

    monkeypatch.setattr(chaos_cpu, "api", request)
    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["target_coverage"]["failure"] == "opening_window_mismatch"
    assert report["target_coverage"]["opening_window_sequences"] == [4, 5, 6]
    assert "trigger_to_diagnosis_seconds" not in report
    assert report["cleanup"]["cleaned"] is True


def test_cpu_cannot_score_a_matching_response_before_proving_coverage_through_ack(
    lab: CpuLab,
) -> None:
    lab.ack_at = 15
    lab.opening_sequence = 6
    lab.target_samples.extend([(7, 11, 96, 4, True), (8, 12, 96, 4, True)])

    # The CLI gets a genuine window match while the start command is pending; only the next
    # latest metrics poll exposes the gap crossed during the diagnosis API waits.
    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["events"]["api_diagnosis"]["monotonic_seconds"] == 13
    assert report["events"]["injection_acknowledged"]["monotonic_seconds"] == 15
    assert report["target_coverage"]["failure"] == "sequence_gap"
    assert "trigger_to_diagnosis_seconds" not in report
    assert report["cleanup"]["cleaned"] is True


def test_cpu_matches_native_collector_window_and_resolution_with_start_in_flight(
    lab: CpuLab, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = "a" * 40
    app = create_app(
        {node: SecretStr(key) for node in ("target", "reference")},
        store=FixtureStore(),
        clock=lambda: lab.utcnow(UTC),
        cpu_config=CpuConfig.model_validate(CONFIG),
    )
    start_allowed, start_finished = Event(), Event()
    diagnosis_returned = False
    cleanup_completed: float | None = None
    published = {"target": 0, "reference": 0}

    def helper(
        path: Path, action: str, token: str, workers: int = 0, seconds: int = 0
    ) -> dict[str, Any]:
        nonlocal cleanup_completed
        if action == "start":
            assert start_allowed.wait(5)
        else:
            assert start_finished.is_set()
        result = lab.helper(path, action, token, workers, seconds)
        if action == "cleanup":
            cleanup_completed = lab.now
        return result

    def sleep(delay: float) -> None:
        lab.advance(delay)
        if diagnosis_returned and not start_allowed.is_set():
            start_allowed.set()
            assert start_finished.wait(5)

    with TestClient(app) as client, ThreadPoolExecutor(max_workers=1) as executor:

        def submit(task: Callable[[], Any]) -> Future[Any]:
            future = executor.submit(task)
            future.add_done_callback(lambda _: start_finished.set())
            return future

        def publish(node: str, sequence: int, observed: float, busy: float, runnable: int) -> None:
            if sequence <= published[node] or observed > lab.now:
                return
            identity = 1 if node == "target" else 3
            data = make_sample(
                node,
                UUID(int=identity),
                UUID(int=identity + 1),
                sequence,
                [filesystem()],
                EPOCH + timedelta(seconds=observed),
                cpu=cpu(busy, runnable=runnable),
            )
            response = client.post(
                "/ingest",
                content=data.model_dump_json(),
                headers={"Authorization": f"Bearer {key}"},
            )
            assert response.status_code == 200, response.text
            published[node] = sequence

        def get(url: str, token: str) -> dict[str, Any]:
            nonlocal diagnosis_returned
            path = url.removeprefix("http://collector")
            if path == "/configuration":
                lab.advance(4)
            if path.startswith("/diagnoses?"):
                lab.advance(1.5)
            if path.startswith("/diagnoses/") and not lab.cleaned:
                lab.advance(2.5)

            for sequence, observed, busy, runnable, _ in lab.target_samples:
                publish("target", sequence, observed, busy, runnable)
            if cleanup_completed is not None:
                for index in range(1, 4):
                    publish("target", 6 + index, cleanup_completed + index, 50, 1)
            for index in range(int(lab.now) // 5 + 1):
                publish("reference", index + 1, index * 5, 30, 1)

            response = client.get(path)
            assert response.status_code == 200, response.text
            value: dict[str, Any] = response.json()
            if path.startswith("/diagnoses/") and value["status"] == "active" and not lab.cleaned:
                assert not start_finished.is_set()
                diagnosis_returned = True
            return value

        monkeypatch.setattr(
            chaos_cpu,
            "ThreadPoolExecutor",
            lambda **_: SimpleNamespace(submit=submit, shutdown=executor.shutdown),
        )
        monkeypatch.setattr(chaos_cpu, "api", get)
        monkeypatch.setattr(chaos_cpu, "helper", helper)
        monkeypatch.setattr(
            chaos_cpu, "time", SimpleNamespace(monotonic=lambda: lab.now, sleep=sleep)
        )
        chaos_cpu.main()

    report = lab.report()
    events = report["events"]
    assert report["status"] == "passed"
    assert report["target_coverage"]["opening_window_sequences"] == [4, 5, 6]
    assert report["trigger_to_diagnosis_seconds"] == 6
    assert events["api_diagnosis"]["monotonic_seconds"] == 13
    assert events["injection_acknowledged"]["monotonic_seconds"] == 14
    assert events["target_observed_after_acknowledgement"]["monotonic_seconds"] == 14
    assert report["incident"]["opening_evidence"]["sequence"] == 6
    assert report["recovery"]["latest_evidence"]["sequence"] == 9


@pytest.mark.parametrize(
    ("at", "override", "phase", "cleaned"),
    [
        (4, {"fresh": False}, "preflight", False),
        (5, {"active_incident_count": 1}, "diagnosis", True),
        (13, {"fresh": False}, "diagnosis", True),
        (18.5, {"cpu_coverage": {}}, "recovery", True),
    ],
)
def test_cpu_invalidates_attempt_if_reference_health_is_lost(
    lab: CpuLab,
    monkeypatch: pytest.MonkeyPatch,
    at: float,
    override: dict[str, Any],
    phase: str,
    cleaned: bool,
) -> None:
    def request(url: str, token: str) -> dict[str, Any]:
        view = lab.request(url, token)
        if url.endswith("/nodes/reference/metrics") and lab.now == at:
            view.update(override)
        return view

    monkeypatch.setattr(chaos_cpu, "api", request)
    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["status"] == "failed"
    assert "reference CPU telemetry" in report["failure"]
    assert f"during {phase}" in report["failure"]
    assert phase in [poll["phase"] for poll in report["reference_observations"]]
    assert lab.cleaned is cleaned
    assert (report["cleanup"] is not None) is cleaned


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("id", "some-other-incident", "same incident"),
        ("evidence_fresh", False, "fresh post-cleanup"),
        ("latest_evidence", sample("target", 10, 15, 50, 1), "fresh post-cleanup"),
    ],
)
def test_cpu_retains_cleanup_and_rejects_unproven_resolution(
    lab: CpuLab,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    value: Any,
    expected: str,
) -> None:
    def request(url: str, token: str) -> dict[str, Any]:
        view = lab.request(url, token)
        if view.get("status") == "resolved":
            view[field] = value
        return view

    monkeypatch.setattr(chaos_cpu, "api", request)
    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["status"] == "failed"
    assert expected in report["recovery_error"]
    assert report["cleanup"]["cleaned"] is True
    assert report["recovery_observations"][-1]["detail"][field] == value
    assert "api_resolution" not in report["events"]


def test_cpu_retains_late_diagnosis_and_cleans_up_without_scoring(
    lab: CpuLab, monkeypatch: pytest.MonkeyPatch
) -> None:
    def request(url: str, token: str) -> dict[str, Any]:
        view = lab.request(url, token)
        if url.endswith("/diagnoses/cpu-incident"):
            lab.advance(140)
        return view

    monkeypatch.setattr(chaos_cpu, "api", request)
    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["error"] == "TimeoutError"
    assert report["observations"][-1]["detail"]["id"] == "cpu-incident"
    assert "trigger_to_diagnosis_seconds" not in report
    assert report["cleanup"]["cleaned"] is True


def test_cpu_requires_cleanup_to_confirm_the_started_workload(
    lab: CpuLab, monkeypatch: pytest.MonkeyPatch
) -> None:
    def helper(
        path: Path, action: str, token: str, workers: int = 0, seconds: int = 0
    ) -> dict[str, Any]:
        result = lab.helper(path, action, token, workers, seconds)
        if action == "cleanup":
            result["unit"] = "different.service"
        return result

    monkeypatch.setattr(chaos_cpu, "helper", helper)
    with pytest.raises(RuntimeError, match="retained report"):
        chaos_cpu.main()

    report = lab.report()
    assert report["status"] == "failed"
    assert "cleanup of the owned workload" in report["failure"]
    assert report["cleanup"]["unit"] == "different.service"
    assert "cleanup_complete" not in report["events"]
    assert not report["recovery_observations"]
