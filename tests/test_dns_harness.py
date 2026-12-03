from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from dns_harness import DnsHarness, aggregate

NOW = datetime(2026, 10, 27, tzinfo=UTC)
CONFIG: dict[str, Any] = {
    "direct_ip_rtt_max_ms": 150.0,
    "consecutive_samples": 3,
    "max_gap_seconds": 10.0,
    "severity": "warning",
}
SCOPE = ("baseline.fleetdoctor.test.", "10.0.0.10")


def identity(sequence: int, *, boot: str = "boot-a") -> dict[str, Any]:
    return {
        "boot_id": boot,
        "agent_session_id": "session-a",
        "sequence": sequence,
        "observed_at": (NOW + timedelta(seconds=sequence * 5)).isoformat(),
    }


def dns(status: str = "failure") -> dict[str, Any]:
    return {
        "hostname": SCOPE[0],
        "direct_ip_target": SCOPE[1],
        "query": {"status": status},
    }


def network() -> dict[str, Any]:
    return {
        "probe": {
            "status": "available",
            "target": SCOPE[1],
            "sent": 3,
            "received": 3,
            "lost": 0,
            "median_rtt_ms": 20.0,
        }
    }


def run(index: int = 0) -> dict[str, Any]:
    scenario = {
        "status": "passed",
        "node": "node-a",
        "reference_node": "node-b",
        "configuration": CONFIG,
        "trigger": {"dns": dns()},
        "injection": {"original": {"entry_type": "regular"}},
        "diagnosis_seconds": float(index + 1),
    }
    return {
        "status": "passed",
        "scenario": scenario,
        "source_manifest": {"source_sha256": "a" * 64},
        "environment_metadata": {"image": "fixture@sha256:" + "b" * 64},
        "topology": "two-node-owned-linux",
    }


def test_aggregate_retains_five_attempts_and_enforces_comparability_and_strict_median() -> None:
    value = aggregate([run(index) for index in range(5)])
    assert value["status"] == "passed"
    assert value["complete_runs"] == 5
    assert value["diagnosis_median_seconds"] == 3.0
    incomplete = aggregate([run(index) for index in range(4)])
    assert incomplete["status"] == "failed" and len(incomplete["attempts"]) == 4
    changed = [run(index) for index in range(5)]
    changed[-1]["scenario"]["trigger"]["dns"]["hostname"] = "different.fleetdoctor.test."
    assert "not source/config" in aggregate(changed)["failure"]
    slow = [run(index) for index in range(5)]
    for item, timing in zip(slow, [1.0, 2.0, 30.0, 31.0, 32.0], strict=True):
        item["scenario"]["diagnosis_seconds"] = timing
    result = aggregate(slow)
    assert result["status"] == "failed"
    assert result["diagnosis_median_seconds"] == 30.0
    assert result["slow_or_failed_attempts"] == [2, 3, 4]


def test_first_qualifying_trigger_is_immutable_and_response_completed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = DnsHarness("http://127.0.0.1:8000", "node-a", "node-b", monotonic=lambda: 1)
    monkeypatch.setattr(
        harness,
        "_admin_and_reference",
        lambda _config: {
            "response_completed_monotonic": 1.0,
            "admin_response_completed_monotonic": 1.0,
        },
    )
    views = iter(
        [
            (
                {
                    "fresh": True,
                    "sample": identity(1),
                    "dns": dns(),
                    "network": network(),
                },
                2.0,
                "2026-10-27T00:00:02+00:00",
            ),
            (
                {
                    "fresh": True,
                    "sample": identity(2),
                    "dns": dns(),
                    "network": network(),
                },
                7.0,
                "2026-10-27T00:00:07+00:00",
            ),
        ]
    )
    monkeypatch.setattr(harness, "_get", lambda *_args, **_kwargs: next(views))
    trace: dict[str, Any] = {"limit": 32, "observations": [], "truncated_observations": 0}
    trigger = harness._qualifying_trigger(identity(0), SCOPE, CONFIG, 60.0, trace)
    assert trigger["identity"]["sequence"] == 1
    assert trigger["response_completed_monotonic"] == 2.0
    assert len(trace["observations"]) == 1


def test_trigger_and_healthy_response_cuts_reject_completion_after_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = DnsHarness("http://127.0.0.1:8000", "node-a", "node-b", monotonic=lambda: 1)
    monkeypatch.setattr(
        harness,
        "_admin_and_reference",
        lambda _config: {
            "response_completed_monotonic": 101.0,
            "admin_response_completed_monotonic": 101.0,
        },
    )
    monkeypatch.setattr(
        harness,
        "_get",
        lambda *_args, **_kwargs: (
            {"fresh": True, "sample": identity(1), "dns": dns(), "network": network()},
            101.0,
            "late",
        ),
    )
    trace = {"limit": 32, "observations": [], "truncated_observations": 0}
    with pytest.raises(TimeoutError, match="completed after deadline"):
        harness._qualifying_trigger(identity(0), SCOPE, CONFIG, 100.0, trace)


def test_three_healthy_requires_same_scope_identity_and_strict_sequence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = DnsHarness("http://127.0.0.1:8000", "node-a", "node-b", monotonic=lambda: 1)
    values = iter([identity(1), identity(2), identity(3)])

    def healthy(_node: str, _threshold: float) -> dict[str, Any]:
        current = next(values)
        return {
            "identity": current,
            "dns": dns("success"),
            "network": network(),
            "response_completed_monotonic": float(current["sequence"]),
            "response_completed_utc": "fixture",
        }

    monkeypatch.setattr(harness, "_healthy", healthy)
    monkeypatch.setattr(
        harness,
        "_admin_and_reference",
        lambda _config: {
            "response_completed_monotonic": 0.0,
            "admin_response_completed_monotonic": 0.0,
        },
    )
    accepted = harness._three_healthy(identity(0), SCOPE, CONFIG, 100.0)
    assert [item["identity"]["sequence"] for item in accepted] == [1, 2, 3]


@pytest.mark.parametrize(
    ("restart_after_gap", "samples", "expected"),
    [
        pytest.param(False, [(3, {}), (4, {}), (5, {})], [], id="baseline-anchor-gap"),
        pytest.param(True, [(1, {}), (4, {}), (5, {})], [], id="gap-breaks-recovery-window"),
        pytest.param(
            True, [(1, {}), (4, {}), (6, {}), (7, {})], [4, 6, 7], id="gap-starts-new-window"
        ),
        pytest.param(True, [(3, {}), (3, {}), (4, {}), (4, {})], [], id="duplicate-cannot-count"),
        pytest.param(
            True, [(3, {}), (3, {}), (4, {}), (4, {}), (5, {})], [3, 4, 5], id="duplicate-poll"
        ),
        pytest.param(
            True,
            [(0, {"observed_at": identity(2)["observed_at"]}), (3, {}), (4, {}), (5, {})],
            [3, 4, 5],
            id="sequence-must-follow-anchor",
        ),
        pytest.param(
            True,
            [(1, {"observed_at": identity(0)["observed_at"]}), (2, {}), (3, {}), (4, {})],
            [2, 3, 4],
            id="observation-time-must-follow-anchor",
        ),
        pytest.param(
            True,
            [(3, {}), (3, {"observed_at": identity(4)["observed_at"]}), (4, {}), (5, {}), (6, {})],
            [4, 5, 6],
            id="sequence-must-advance",
        ),
        pytest.param(
            True,
            [(3, {}), (4, {"observed_at": identity(3)["observed_at"]}), (4, {}), (5, {}), (6, {})],
            [4, 5, 6],
            id="observation-time-must-advance",
        ),
        *[
            pytest.param(
                True, [(3, {}), (4, override), (5, {}), (6, {}), (7, {})], [5, 6, 7], id=fence
            )
            for fence, override in [
                ("boot", {"boot_id": "boot-b"}),
                ("session", {"agent_session_id": "session-b"}),
                ("hostname", {"hostname": "other.fleetdoctor.test."}),
                ("direct-ip-target", {"direct_ip_target": "10.0.0.11"}),
                ("freshness", {"fresh": False}),
                ("dns-success", {"query": {"status": "failure"}}),
            ]
        ],
    ],
)
def test_healthy_window_recovery_fences(
    monkeypatch: pytest.MonkeyPatch,
    restart_after_gap: bool,
    samples: list[tuple[int, dict[str, Any]]],
    expected: list[int],
) -> None:
    polled = 0

    def get(path: str) -> tuple[dict[str, Any], float, str]:
        nonlocal polled
        if path == "/health":
            return {"status": "ok"}, float(polled), "fixture"
        if path == "/nodes/node-a/metrics":
            sequence, override = samples[polled]
            polled += 1
        else:
            assert path == "/nodes/node-b/metrics"
            sequence, override = polled, {}
        sample_identity = {
            key: override.get(key, value) for key, value in identity(sequence).items()
        }
        sample_dns = {key: override.get(key, value) for key, value in dns("success").items()}
        view = {
            "fresh": override.get("fresh", True),
            "sample": sample_identity,
            "dns": sample_dns,
            "network": {"probe": {**network()["probe"], "target": sample_dns["direct_ip_target"]}},
        }
        return view, float(polled), "fixture"

    harness = DnsHarness(
        "http://127.0.0.1:8000", "node-a", "node-b", monotonic=lambda: float(polled)
    )
    monkeypatch.setattr(harness, "_get", get)
    monkeypatch.setattr("dns_harness.time.sleep", lambda _seconds: None)

    def collect() -> list[dict[str, Any]]:
        return harness._three_healthy(
            identity(0), SCOPE, CONFIG, float(len(samples)), restart_after_gap=restart_after_gap
        )

    if expected:
        assert [item["identity"]["sequence"] for item in collect()] == expected
    else:
        with pytest.raises(TimeoutError, match="healthy confirmations missed deadline"):
            collect()
    assert polled == len(samples)


@pytest.mark.parametrize("outcome", ["complete", "incomplete", "error", "late-resolution"])
def test_run_recovery_after_deployed_cleanup_gap(
    monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    # dns-node-a-r2.json records the opening and cleanup times. Recovery
    # observations were not retained, so replay a five-second sample cadence.
    opening_at = "2026-11-29T19:05:13.495821+00:00"
    cleanup_utc = datetime.fromisoformat("2026-11-29T19:05:26.138613+00:00")
    cleanup_completed = 435549.921
    recovery_deadline = cleanup_completed + 60
    first_recovery_at = datetime.fromisoformat("2026-11-29T19:05:28.500000+00:00")
    cleanup_gap = (cleanup_utc - datetime.fromisoformat(opening_at)).total_seconds()
    assert cleanup_gap > CONFIG["max_gap_seconds"]
    monotonic = cleanup_completed - 40
    readings: list[str] = []
    events: dict[str, dict[str, Any]] = {}
    phase = "baseline"
    baseline_samples = iter(range(3, 7))
    recovery_samples = iter([12, 13, 14])
    incident_id = "80a86f25-0856-4b3d-b3e8-406a611d22db"
    resource = f"dns:{SCOPE[0]}|ipv4:{SCOPE[1]}"
    detail = {
        "id": incident_id,
        "status": "active",
        "node_id": "node-a",
        "rule": "dns_resolution_failure",
        "resource": resource,
        "severity": CONFIG["severity"],
        "configuration": CONFIG,
        "opening_evidence": {
            "node_id": "node-a",
            **identity(9),
            "observed_at": opening_at,
            **dns(),
            "direct_ip_probe": network()["probe"],
        },
    }

    def sample(sequence: int) -> dict[str, Any]:
        observed_at = (
            first_recovery_at + timedelta(seconds=(sequence - 12) * 5)
            if phase == "recovery"
            else datetime.fromisoformat("2026-11-29T19:05:03.499236+00:00")
            + timedelta(seconds=(sequence - 7) * 5)
        )
        status = "failure" if phase == "injection" else "success"
        return {
            "fresh": True,
            "sample": {**identity(sequence), "observed_at": observed_at.isoformat()},
            "dns": dns(status),
            "network": network(),
        }

    def get(path: str, **params: Any) -> tuple[dict[str, Any], float, str]:
        nonlocal monotonic
        payload: dict[str, Any]
        if phase == "recovery":
            readings.append(path)
        if path == "/configuration":
            payload = {"dns_rule": CONFIG}
        elif path == "/nodes/node-a/metrics":
            if phase == "baseline":
                sequence = next(baseline_samples)
            elif phase == "injection":
                sequence = 7
                monotonic = 435528.921
            else:
                sequence = next(recovery_samples, 14)
            payload = sample(sequence)
            if phase == "recovery":
                observed = datetime.fromisoformat(payload["sample"]["observed_at"])
                monotonic = max(
                    monotonic, cleanup_completed + (observed - cleanup_utc).total_seconds()
                )
        elif path == "/nodes/node-b/metrics":
            payload = {**sample(1), "dns": dns("success")}
        elif path == "/health":
            payload = {"status": "ok"}
        elif path == "/diagnoses":
            assert params == {
                "node": "node-a",
                "rule": "dns_resolution_failure",
                "status": "active",
                "limit": 100,
            }
            matches = [{"id": incident_id, "resource": resource}] if phase == "injection" else []
            payload = {"diagnoses": matches, "total": len(matches)}
        else:
            assert path == f"/diagnoses/{incident_id}"
            if phase == "injection":
                monotonic = 435539.093
            elif outcome == "late-resolution":
                monotonic = recovery_deadline + 0.001
            payload = {**detail, "status": "resolved" if phase == "recovery" else "active"}
        return payload, monotonic, cleanup_utc.isoformat()

    def helper(action: str, _token: str, _invalid: str, _duration: int) -> dict[str, Any]:
        nonlocal phase, monotonic
        if action == "start":
            phase = "injection"
            return {}
        assert action == "cleanup"
        phase = "recovery"
        monotonic = cleanup_completed
        if outcome == "error":
            raise RuntimeError("cleanup transport failed")
        if outcome == "incomplete":
            return {"cleanup_complete": False, "cleanup_phase": "restoring"}
        return {"cleanup_complete": True, "cleanup_phase": "complete"}

    def sleep(seconds: float) -> None:
        nonlocal monotonic
        monotonic += seconds

    harness = DnsHarness(
        "http://127.0.0.1:8000",
        "node-a",
        "node-b",
        helper=helper,
        recorder=lambda event, value: events.update({event: value.copy()}),
        monotonic=lambda: monotonic,
        utcnow=lambda: cleanup_utc,
    )
    monkeypatch.setattr(harness, "_get", get)
    monkeypatch.setattr("dns_harness.time.sleep", sleep)
    if outcome in {"incomplete", "error"}:
        with pytest.raises(RuntimeError, match="cleanup"):
            harness.run()
        assert events["scenario"]["status"] == "failed"
        assert "cleanup_failure" in events["scenario"]
        assert readings == []
        return
    if outcome == "late-resolution":
        with pytest.raises(RuntimeError, match="resolution response completed after shared"):
            harness.run()
        assert events["scenario"]["status"] == "failed"
        assert len(events["scenario"]["recovery"]) == 3
        assert events["scenario"]["recovery_deadline_monotonic"] == recovery_deadline
        return

    result = harness.run()
    assert result["status"] == "passed"
    assert result["diagnosis_seconds"] == pytest.approx(10.172)
    assert result["cleanup_response_completed_utc"] == cleanup_utc.isoformat()
    assert result["recovery_deadline_monotonic"] == recovery_deadline
    assert [item["identity"]["sequence"] for item in result["recovery"]] == [12, 13, 14]
    assert result["resolution"]["detail"]["id"] == incident_id
    assert result["resolution"]["detail"]["status"] == "resolved"
    assert readings == [
        *["/nodes/node-a/metrics", "/health", "/nodes/node-b/metrics"] * 3,
        "/health",
        "/nodes/node-b/metrics",
        f"/diagnoses/{incident_id}",
        "/health",
        "/nodes/node-b/metrics",
    ]


def test_incident_binding_requires_frozen_config_scope_and_nonpredating_opening() -> None:
    harness = DnsHarness("http://127.0.0.1:8000", "node-a", "node-b")
    trigger = {"identity": identity(1), "dns": dns(), "network": network()}
    opening = {
        "node_id": "node-a",
        **identity(3),
        **dns(),
        "direct_ip_probe": network()["probe"],
    }
    detail = {
        "node_id": "node-a",
        "rule": "dns_resolution_failure",
        "resource": f"dns:{SCOPE[0]}|ipv4:{SCOPE[1]}",
        "severity": "warning",
        "configuration": CONFIG,
        "opening_evidence": opening,
    }
    harness._assert_incident(detail, CONFIG, SCOPE, trigger)
    detail["opening_evidence"] = {**opening, **identity(0)}
    with pytest.raises(ValueError, match="predates"):
        harness._assert_incident(detail, CONFIG, SCOPE, trigger)


def test_harness_rejects_named_api_and_allows_explicit_local_surrogate() -> None:
    with pytest.raises(ValueError):
        DnsHarness("http://collector.example:8000", "node-a", "node-b")
    DnsHarness("http://127.0.0.1:8000", "node-a", "node-b")
