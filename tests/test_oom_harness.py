import io
import json
import subprocess
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request

import chaos_oom
import oom_helper_integration
import oom_smoke
import psycopg
import pytest


@pytest.mark.parametrize("pending_suffix", [".json", ".gate"])
def test_helper_expiry_waits_for_automatic_cleanup_before_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pending_suffix: str
) -> None:
    token = "a" * 32
    pending = tmp_path / (token + pending_suffix)
    pending.write_text("pending cleanup")
    clock = [0.0]
    calls: list[str] = []

    def status(*args: object) -> dict[str, Any]:
        assert not pending.exists(), "status polled a cgroup during automatic teardown"
        calls.append("status")
        return {"state": "absent"}

    def sleep(seconds: float) -> None:
        clock[0] += seconds
        pending.unlink()

    monkeypatch.setattr(oom_helper_integration, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(oom_helper_integration, "helper", status)
    monkeypatch.setattr("oom_helper_integration.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("oom_helper_integration.time.sleep", sleep)

    assert oom_helper_integration.wait_expired(Path("helper"), token, 1.0) == {"state": "absent"}
    assert calls == ["status"]


def test_helper_expiry_still_times_out_when_automatic_cleanup_stalls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "b" * 32
    pending = tmp_path / (token + ".json")
    pending.write_text("cleanup stalled")
    clock = [0.0]

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(oom_helper_integration, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(
        oom_helper_integration, "helper", lambda *args: pytest.fail("pending state must not pass")
    )
    monkeypatch.setattr("oom_helper_integration.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("oom_helper_integration.time.sleep", sleep)

    with pytest.raises(TimeoutError, match="controller-independent limit"):
        oom_helper_integration.wait_expired(Path("helper"), token, 0.25)
    assert pending.exists()


def test_native_smoke_waits_for_tcp_and_authenticated_dsn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands: list[list[str]] = []
    connect_attempts = 0

    def command(argv: list[str], timeout: float = 30) -> subprocess.CompletedProcess[str]:
        commands.append(argv)
        return subprocess.CompletedProcess(argv, 0, "accepting connections", "")

    class Connection:
        def __enter__(self) -> "Connection":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def execute(self, query: str) -> "Connection":
            assert query == "SELECT 1"
            return self

        def fetchone(self) -> tuple[int]:
            return (1,)

    def connect(dsn: str, *, connect_timeout: int) -> Connection:
        nonlocal connect_attempts
        assert dsn == "host=127.0.0.1 port=54321"
        assert connect_timeout == 2
        connect_attempts += 1
        if connect_attempts == 1:
            raise psycopg.OperationalError("final TCP server not ready")
        return Connection()

    ticks = iter((0.0, 0.1, 0.2))
    monkeypatch.setattr(oom_smoke, "command", command)
    monkeypatch.setattr("oom_smoke.time.monotonic", lambda: next(ticks))
    monkeypatch.setattr("oom_smoke.time.sleep", lambda seconds: None)
    monkeypatch.setattr(psycopg, "connect", connect)

    oom_smoke.wait_postgres("proof-postgres", "host=127.0.0.1 port=54321")

    assert connect_attempts == 2
    assert len(commands) == 2
    assert all(command[4:8] == ["-h", "127.0.0.1", "-p", "5432"] for command in commands)


def test_api_and_helper_enforce_after_call_deadlines(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter((0.0, 2.0))
    monkeypatch.setattr("chaos_oom.time.monotonic", lambda: next(ticks))
    monkeypatch.setattr(chaos_oom, "urlopen", lambda request, timeout: io.BytesIO(b"{}"))
    with pytest.raises(TimeoutError, match="after-call"):
        chaos_oom.api("http://fixture", "token", 1.0)

    ticks = iter((0.0, 2.0))
    monkeypatch.setattr("chaos_oom.time.monotonic", lambda: next(ticks))
    monkeypatch.setattr(
        "chaos_oom.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="{}", stderr=""),
    )
    with pytest.raises(TimeoutError, match="after-call"):
        chaos_oom.helper(Path("helper"), "status", "a" * 16, 1.0)


def test_reference_allows_baseline_old_generations_but_rejects_new_incidents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows: list[dict[str, Any]] = [{"id": "old-generation"}]

    def api(url: str, token: str, deadline: float) -> dict[str, Any]:
        if "/metrics" in url:
            return {"fresh": True, "memory_coverage": {"host": "available"}}
        return {"diagnoses": rows}

    monkeypatch.setattr(chaos_oom, "api", api)
    chaos_oom.assert_reference("http://fixture", "token", "node-b", {"old-generation"}, 10)
    rows.append({"id": "new-generation"})
    with pytest.raises(RuntimeError, match="opened a new"):
        chaos_oom.assert_reference("http://fixture", "token", "node-b", {"old-generation"}, 10)


def test_recovery_counts_only_three_distinct_post_stop_eligible_samples() -> None:
    identities: set[tuple[str, str, int, str]] = set()
    before = ("boot", "session", 1, "before")
    observed = {
        "events_stable": True,
        "max_bytes": 100,
        "usage_ratio": 0.79,
    }
    assert not chaos_oom.add_recovery_sample(
        identities, before, before, observed, (1, 1), (1, 1), 80
    )
    for sequence in range(2, 5):
        identity = ("boot", "session", sequence, str(sequence))
        assert chaos_oom.add_recovery_sample(
            identities, identity, before, observed, (1, 1), (1, 1), 80
        )
        assert not chaos_oom.add_recovery_sample(
            identities, identity, before, observed, (1, 1), (1, 1), 80
        )
    assert len(identities) == 3
    assert not chaos_oom.add_recovery_sample(
        identities,
        ("boot", "session", 5, "5"),
        before,
        observed,
        (2, 1),
        (1, 1),
        80,
    )


class OomReplay:
    """Offline CLI replay of the slot 34 ordering with a controllable receipt clock."""

    token = "fac454acba804b7f8dbab2ab0e0af8c7"
    cgroup = f"/system.slice/fleetdoctor-oom-{token}.service/workload"
    generation = {
        "boot_id": "3a15c84c-4f68-4767-ba08-2c149231e348",
        "st_dev": 28,
        "st_ino": 77524,
    }
    session = "51decfe3-a857-41e6-b358-becab8f02b96"
    identifier = "0d928229-d097-4aea-87cd-53c653ac5061"
    resource = chaos_oom.generation_key(cgroup, generation)
    configuration = {
        "consecutive_samples": 3,
        "max_gap_seconds": 10,
        "recovery_percent": 80,
        "severity": "critical",
    }

    def __init__(self) -> None:
        self.clock = 0.0
        self.target_reads = 0
        self.recovery_reads = 0
        self.started = self.stopped = False
        self.target_listed = False
        self.list_before_trigger = True
        self.listed_resource = self.resource
        self.fail_reference = False
        self.fail_release = False
        self.receipt_delay = 0.25
        self.detail_delay = 0.125
        self.recovery_detail_delay = 0.125
        self.calls: list[tuple[str, float]] = []
        self.baseline = self.sample(68, 0, 0)
        self.trigger = self.sample(69, 1, 1)
        self.detail: dict[str, Any] = {
            "id": self.identifier,
            "status": "active",
            "node_id": "node-b",
            "rule": "workload_oom",
            "resource": self.resource,
            "opened_at": "2026-11-29T20:27:35.245908Z",
            "configuration": self.configuration,
            "opening_evidence": self.trigger["sample"]
            | {
                "observed_at": "2026-11-29T20:27:34.610466+00:00",
                "node_id": "node-b",
                "resource": self.resource,
                "event_delta": {"oom": 1, "oom_kill": 1},
                "cgroup_path": self.cgroup,
                "generation": self.generation,
            },
        }

    def sample(self, sequence: int, oom: int, kill: int) -> dict[str, Any]:
        baseline_at = datetime.fromisoformat("2026-11-29T20:27:29.610549Z")
        observed_at = baseline_at + timedelta(seconds=5 * (sequence - 68), microseconds=-83)
        return {
            "fresh": True,
            "sample": {
                "node_id": "node-b",
                "boot_id": self.generation["boot_id"],
                "agent_session_id": self.session,
                "sequence": sequence,
                "observed_at": (baseline_at if sequence == 68 else observed_at)
                .isoformat()
                .replace("+00:00", "Z"),
            },
            "memory": {
                "workloads": [
                    self.generation
                    | {
                        "cgroup_path": self.cgroup,
                        "events_stable": True,
                        "max_bytes": 48 * 1024 * 1024,
                        "usage_ratio": 0,
                        "events": {"oom": oom, "oom_kill": kill},
                    }
                ]
            },
        }

    def sleep(self, seconds: float) -> None:
        self.calls.append(("sleep", self.clock))
        self.clock += seconds

    def urlopen(self, request: Request, timeout: float) -> io.BytesIO:
        url = urlsplit(request.full_url)
        path = url.path
        delay = 0.125
        if path == "/nodes/node-b/metrics":
            if self.stopped:
                self.recovery_reads += 1
                response = self.sample(69 + self.recovery_reads, 1, 1)
            elif self.started:
                response = self.trigger if self.target_listed else self.baseline
                if response is self.trigger:
                    delay = self.receipt_delay
            else:
                response = deepcopy(self.baseline)
                if self.target_reads == 0:
                    response["sample"] = self.sample(67, 0, 0)["sample"]
                self.target_reads += 1
            path += f" sample {response['sample']['sequence']}"
        elif path == "/nodes/node-a/metrics":
            response = {
                "fresh": not (self.target_listed and self.fail_reference),
                "memory_coverage": {"host": "available"},
            }
        elif path == "/diagnoses":
            node = parse_qs(url.query)["node"][0]
            path += f" {node}"
            rows = []
            if node == "node-b" and self.started:
                if self.list_before_trigger or self.target_listed:
                    rows.append({"id": self.identifier, "resource": self.listed_resource})
                self.target_listed = True
            response = {"diagnoses": rows}
        elif path == f"/diagnoses/{self.identifier}":
            assert self.target_listed
            response = self.detail | {"status": "resolved"} if self.stopped else self.detail
            delay = self.recovery_detail_delay if self.stopped else self.detail_delay
        else:
            assert path == "/configuration"
            response = {"oom_rule": self.configuration}
        self.clock += delay
        self.calls.append((path, self.clock))
        return io.BytesIO(json.dumps(response).encode())

    def helper(
        self, path: Path, action: str, token: str, deadline: float, *extra: str
    ) -> dict[str, Any]:
        assert token == self.token
        self.calls.append((action, self.clock))
        if action == "start":
            self.started = True
            return {
                "limits": {
                    "memory.max": str(48 * 1024 * 1024),
                    "memory.swap.max": "0",
                    "pids.max": "4",
                }
            }
        if action == "stop":
            self.stopped = True
            return {"phase": "stopped"}
        if action == "release":
            if self.fail_release:
                raise RuntimeError("fixture release failed")
            return {"released": True}
        assert action == "status"
        return {
            "phase": "prepared",
            "leaf_path": self.cgroup,
            "boot_id": self.generation["boot_id"],
            "generation": {"st_dev": 28, "st_ino": 77524},
            "processes": [],
            "events": {"oom_kill": int(self.started)},
        }

    def run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, passes: bool
    ) -> dict[str, Any]:
        output = tmp_path / "report.json"
        monkeypatch.setattr(chaos_oom, "urlopen", self.urlopen)
        monkeypatch.setattr(chaos_oom, "helper", self.helper)
        monkeypatch.setattr(chaos_oom, "source_manifest", dict)
        monkeypatch.setattr(
            chaos_oom, "time", SimpleNamespace(monotonic=lambda: self.clock, sleep=self.sleep)
        )
        monkeypatch.setattr(
            "sys.argv",
            [
                "chaos_oom.py",
                "--base-url",
                "http://fixture",
                "--api-token",
                "unused",
                "--node",
                "node-b",
                "--reference-node",
                "node-a",
                "--token",
                self.token,
                "--cgroup",
                self.cgroup,
                "--output",
                str(output),
            ],
        )
        if passes:
            chaos_oom.main()
        else:
            with pytest.raises(RuntimeError, match="retained report"):
                chaos_oom.main()
        report = json.loads(output.read_text())
        assert isinstance(report, dict)
        assert report["status"] == ("passed" if passes else "failed")
        return report


@pytest.mark.parametrize(
    ("early_list", "stable"),
    [(True, True), (False, True), (True, False)],
    ids=["early-list", "metrics-first", "unstable-event-bracket"],
)
def test_measured_oom_retry_times_exact_opening_from_response_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, early_list: bool, stable: bool
) -> None:
    replay = OomReplay()
    replay.list_before_trigger = early_list
    replay.trigger["memory"]["workloads"][0]["events_stable"] = stable
    report = replay.run(tmp_path, monkeypatch, passes=True)

    trigger_call = next(i for i, (name, _) in enumerate(replay.calls) if name.endswith("sample 69"))
    if early_list:
        assert replay.calls[trigger_call - 1][0] == "/diagnoses node-b"
    receipt = replay.calls[trigger_call][1]
    detail_receipt = next(
        t for name, t in replay.calls if name == f"/diagnoses/{replay.identifier}"
    )
    assert report["ordinary_trigger_samples"][0]["observed_by_harness_monotonic"] == receipt
    assert report["diagnosis_received_monotonic"] == detail_receipt
    assert report["trigger_to_diagnosis_seconds"] == detail_receipt - receipt
    assert report["ordinary_trigger_samples"][0]["identity"][2:] == [
        69,
        "2026-11-29T20:27:34.610466Z",
    ]
    assert len(report["ordinary_trigger_samples"]) == 1
    assert report["incident"]["id"] == replay.identifier
    assert report["real_kill_status"]["allocator_absent_before_stop"] is True
    assert report["recovery_distinct_sample_count"] == 3
    assert report["release"]["released"] is True


@pytest.mark.parametrize(
    ("scope", "field", "value"),
    [
        ("detail", "id", "another-incident"),
        ("detail", "rule", "cpu_saturation"),
        ("detail", "node_id", "node-a"),
        ("detail", "resource", "another-cgroup"),
        ("detail", "status", "resolved"),
        ("opening", "boot_id", "another-boot"),
        ("opening", "agent_session_id", "another-session"),
        ("opening", "sequence", 68),
        ("opening", "sequence", 70),
        ("opening", "observed_at", "2026-11-29T20:27:34.610465Z"),
        ("opening", "event_delta", {"oom": 1, "oom_kill": 0}),
        ("opening", "generation", {"st_dev": 28, "st_ino": 99}),
    ],
)
def test_measured_oom_rejects_mismatched_opening_detail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scope: str, field: str, value: object
) -> None:
    replay = OomReplay()
    detail = replay.detail if scope == "detail" else replay.detail["opening_evidence"]
    detail[field] = value
    report = replay.run(tmp_path, monkeypatch, passes=False)

    assert len(report["ordinary_trigger_samples"]) == 1
    assert "trigger_to_diagnosis_seconds" not in report
    assert "incident" not in report
    assert [name for name, _ in replay.calls[-2:]] == ["stop", "release"]


@pytest.mark.parametrize(
    "condition",
    [
        "list-only",
        "oom-only",
        "stale",
        "generation",
        "boot",
        "session",
        "sequence-gap",
        "time-gap",
        "counter-reset",
        "duplicate-changed",
        "late-metrics",
        "reference",
    ],
)
def test_measured_oom_cannot_score_without_eligible_ordinary_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, condition: str
) -> None:
    replay = OomReplay()
    if condition == "list-only":
        replay.trigger = replay.baseline
    elif condition == "oom-only":
        replay.trigger = replay.sample(69, 1, 0)
    elif condition == "stale":
        replay.trigger["fresh"] = False
    elif condition == "generation":
        replay.trigger["memory"]["workloads"][0]["st_ino"] += 1
    elif condition == "boot":
        replay.trigger["sample"]["boot_id"] = "new-boot"
    elif condition == "session":
        replay.trigger["sample"]["agent_session_id"] = "new-session"
    elif condition == "sequence-gap":
        replay.trigger = replay.sample(70, 1, 1)
        replay.detail["opening_evidence"].update(replay.trigger["sample"])
    elif condition == "time-gap":
        replay.trigger["sample"]["observed_at"] = "2026-11-29T20:27:44.610466Z"
        replay.detail["opening_evidence"].update(replay.trigger["sample"])
    elif condition == "counter-reset":
        replay.baseline = replay.sample(68, 2, 0)
    elif condition == "duplicate-changed":
        replay.trigger = replay.sample(68, 1, 1)
    elif condition == "late-metrics":
        replay.receipt_delay = 60
    else:
        replay.fail_reference = True
    report = replay.run(tmp_path, monkeypatch, passes=False)

    if condition != "reference":
        assert report["ordinary_trigger_samples"] == []
    assert not any(name.startswith("/diagnoses/") for name, _ in replay.calls)
    assert "trigger_to_diagnosis_seconds" not in report
    assert [name for name, _ in replay.calls[-2:]] == ["stop", "release"]


def test_measured_oom_ignores_list_match_for_an_old_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replay = OomReplay()
    replay.listed_resource = replay.resource.rsplit("|", 1)[0] + "|77523"
    report = replay.run(tmp_path, monkeypatch, passes=False)

    assert len(report["ordinary_trigger_samples"]) == 1
    assert not any(name.startswith("/diagnoses/") for name, _ in replay.calls)
    assert "trigger_to_diagnosis_seconds" not in report
    assert [name for name, _ in replay.calls[-2:]] == ["stop", "release"]


def test_measured_oom_late_detail_does_not_score(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replay = OomReplay()
    replay.detail_delay = 60
    report = replay.run(tmp_path, monkeypatch, passes=False)

    assert "after-call deadline" in report["error"]
    assert len(report["ordinary_trigger_samples"]) == 1
    assert "trigger_to_diagnosis_seconds" not in report
    assert [name for name, _ in replay.calls[-2:]] == ["stop", "release"]


def test_measured_oom_late_recovery_detail_still_releases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replay = OomReplay()
    replay.recovery_detail_delay = 60
    report = replay.run(tmp_path, monkeypatch, passes=False)

    assert "after-call deadline" in report["error"]
    assert "recovery" not in report
    assert sum(name == "stop" for name, _ in replay.calls) == 1
    assert report["release"]["released"] is True


def test_measured_oom_failed_release_invalidates_completed_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replay = OomReplay()
    replay.fail_release = True
    report = replay.run(tmp_path, monkeypatch, passes=False)

    assert report["recovery_distinct_sample_count"] == 3
    assert "fixture release failed" in report["release_error"]
    assert sum(name == "stop" for name, _ in replay.calls) == 1
    assert replay.calls[-1][0] == "release"
