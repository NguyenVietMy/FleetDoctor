import subprocess
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from chaos_network import aggregate
from chaos_network import main as chaos_network_main
from network_harness import NetworkHarness
from network_helper_integration import (
    INTERRUPTION_WATCHDOG_DURATION_SECONDS,
    collector_base_url,
    configure_owned_ping_group_range,
    network_prepare_argv,
    validate_interruption_barrier,
    validate_interruption_timing,
)

from fleetdoctor.incidents import Incident

CONFIG = {
    "loss_trigger_packets": 1,
    "rtt_trigger_ms": 200.0,
    "recovery_rtt_ms": 150.0,
    "consecutive_samples": 3,
    "max_gap_seconds": 10.0,
    "severity": "warning",
}
IDENTITY = {
    "boot_id": "00000000-0000-0000-0000-000000000001",
    "agent_session_id": "00000000-0000-0000-0000-000000000002",
    "sequence": 10,
    "observed_at": "2026-10-19T12:00:00+00:00",
}


def test_native_agent_uses_collector_base_url_not_ingest_endpoint() -> None:
    assert collector_base_url("192.0.2.10") == "http://192.0.2.10:8000"


def test_network_preparer_invokes_mode_0644_repository_script_through_shell() -> None:
    assert network_prepare_argv("owned-anchor", Path("owned-sysctl"), "owned-image") == [
        "docker",
        "run",
        "--rm",
        "--network",
        "container:owned-anchor",
        "--privileged",
        "--user",
        "0:0",
        "-v",
        "owned-sysctl:/etc/sysctl.d",
        "owned-image",
        "/bin/sh",
        "/app/deploy/network_prepare.sh",
        "fleetdoctor",
    ]


def test_interrupted_setup_barrier_requires_real_durable_partial_mutation() -> None:
    token = "a" * 32
    record = {
        "token": token,
        "interface": "eth0",
        "setup_state": "starting",
        "completed_steps": 1,
        "parent_pid": 42,
        "parent_start": "8001",
        "watchdog_pid": 43,
        "watchdog_start": "9001",
        "commands": [
            {
                "argv": [
                    "/usr/sbin/tc",
                    "qdisc",
                    "add",
                    "dev",
                    "eth0",
                    "root",
                    "handle",
                    "1:",
                    "prio",
                ],
                "returncode": 0,
            }
        ],
    }
    barrier = {
        "attribution": "test_driver_after_first_durable_tc_command",
        "token": token,
        "driver_pid": 42,
        "driver_start": "8001",
        "watchdog_pid": 43,
        "watchdog_start": "9001",
        "setup_state": "starting",
        "completed_steps": 1,
    }
    kernel = [{"kind": "prio", "handle": "1:", "root": True}]

    assert validate_interruption_barrier(token, barrier, record, kernel) == (42, "8001")
    with pytest.raises(ValueError, match="durable barrier"):
        validate_interruption_barrier(token, {**barrier, "completed_steps": 0}, record, kernel)
    with pytest.raises(ValueError, match="durable barrier"):
        validate_interruption_barrier(token, barrier, {**record, "parent_pid": 44}, kernel)
    with pytest.raises(ValueError, match="durable barrier"):
        validate_interruption_barrier(token, barrier, {**record, "parent_start": "8002"}, kernel)
    with pytest.raises(ValueError, match="partial tc mutation"):
        validate_interruption_barrier(
            token, barrier, record, [{"kind": "noqueue", "handle": "0:", "root": True}]
        )


def test_interrupted_setup_watchdog_outlasts_all_bounded_pre_kill_work() -> None:
    assert validate_interruption_timing(INTERRUPTION_WATCHDOG_DURATION_SECONDS, 8) == 15
    with pytest.raises(ValueError, match="pre-kill margin"):
        validate_interruption_timing(19, 8)
    with pytest.raises(ValueError, match="timing values"):
        validate_interruption_timing(INTERRUPTION_WATCHDOG_DURATION_SECONDS, float("nan"))


def test_owned_ping_permission_preparer_is_namespace_scoped_and_readback_verified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    outputs = iter(
        [
            "10001\t10001\n",
            "net.ipv4.ping_group_range = 20000 20000\n",
            "20000 20000\n",
        ]
    )

    def fake_run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, next(outputs), "")

    monkeypatch.setattr("network_helper_integration.run", fake_run)
    result = configure_owned_ping_group_range("owned-anchor", "owned-image", "20000 20000")

    prefix = [
        "docker",
        "run",
        "--rm",
        "--network",
        "container:owned-anchor",
        "--privileged",
        "--user",
        "0:0",
        "owned-image",
    ]
    assert result["before"] == "10001 10001"
    assert result["after"] == "20000 20000"
    assert all(command[:9] == prefix for command in calls)
    assert calls[1][-2:] == ["-w", "net.ipv4.ping_group_range=20000 20000"]


def test_owned_ping_permission_preparer_rejects_failed_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outputs = iter(["10001 10001\n", "written\n", "10001 10001\n"])

    def fake_run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 0, next(outputs), "")

    monkeypatch.setattr("network_helper_integration.run", fake_run)
    with pytest.raises(RuntimeError, match="does not match"):
        configure_owned_ping_group_range("owned-anchor", "owned-image", "20000 20000")


def healthy(route_status: str, route_error: str | None, interface: str | None) -> dict[str, Any]:
    return {
        "identity": IDENTITY,
        "probe": {
            "status": "available",
            "target": "192.0.2.10",
            "lost": 0,
            "median_rtt_ms": 20,
            "route_status": route_status,
            "route_error": route_error,
            "interface": interface,
        },
        "tcp": {"retrans_segs": 1, "rate_status": "available"},
        "interfaces": [{"rate_status": {"rx_errors": "available"}}],
    }


@pytest.mark.parametrize(
    ("route_status", "route_error", "interface", "expected"),
    [
        ("available", None, "eth0", "available_attribution"),
        ("unavailable", "route_netlink_denied", None, "netlink_denied_unknown_interface"),
    ],
)
def test_harness_accepts_only_the_two_approved_attribution_branches(
    monkeypatch: pytest.MonkeyPatch,
    route_status: str,
    route_error: str | None,
    interface: str | None,
    expected: str,
) -> None:
    harness = NetworkHarness("http://api", "node-a", "node-b", "192.0.2.10", "http://x")
    value = healthy(route_status, route_error, interface)
    monkeypatch.setattr(harness, "_healthy", lambda node, config: value)
    monkeypatch.setattr(harness, "_admin_and_reference", lambda config: value)
    assert harness._preflight(CONFIG)["branch"] == expected


def test_phase_attempts_cleanup_even_when_start_acknowledgement_is_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def helper(action: str, token: str, profile: str, duration: int) -> dict[str, Any]:
        calls.append(action)
        if action == "start":
            raise TimeoutError("lost acknowledgement")
        baseline: dict[str, Any] = {"qdiscs": [], "classes": [], "filters": []}
        return {
            "cleanup_complete": True,
            "cleanup_phase": "complete",
            "route_before": {"interface": "eth0"},
            "route_after": {"interface": "eth0"},
            "prestate": baseline,
            "restored_state": baseline,
        }

    harness = NetworkHarness(
        "http://api", "node-a", "node-b", "192.0.2.10", "http://x", helper=helper
    )
    preflight = {
        "branch": "available_attribution",
        "target": healthy("available", None, "eth0"),
        "reference": {},
        "configuration": CONFIG,
    }
    monkeypatch.setattr(harness, "_preflight", lambda config: preflight)
    monkeypatch.setattr(harness, "_healthy_confirmations", lambda after, deadline, config, **kw: [])
    monkeypatch.setattr(harness, "_incident_ids", lambda: set())
    monkeypatch.setattr(harness, "_admin_and_reference", lambda config: {})
    with pytest.raises(RuntimeError, match="lost acknowledgement"):
        harness.run_phase("loss", CONFIG)
    assert calls == ["start", "cleanup"]


def test_repeated_polls_do_not_clear_healthy_or_trigger_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("network_harness.time.sleep", lambda _seconds: None)
    harness = NetworkHarness("http://api", "node-a", "node-b", "192.0.2.10", "http://x")

    def identity(sequence: int) -> dict[str, Any]:
        return {
            **IDENTITY,
            "sequence": sequence,
            "observed_at": f"2026-10-19T12:00:{sequence * 5:02d}+00:00",
        }

    healthy_values = iter([identity(1), identity(1), identity(2), identity(2), identity(3)])
    monkeypatch.setattr(
        harness,
        "_healthy",
        lambda node, config: {
            "identity": next(healthy_values),
            "response_completed_monotonic": 1.0,
        },
    )
    reference = {
        "response_completed_monotonic": 1.0,
        "admin_response_completed_monotonic": 1.0,
    }
    monkeypatch.setattr(harness, "_admin_and_reference", lambda config: reference)
    confirmations = harness._healthy_confirmations(
        {**IDENTITY, "sequence": 0, "observed_at": "2026-10-19T12:00:00+00:00"},
        harness.monotonic() + 10,
        CONFIG,
    )
    assert [item["identity"]["sequence"] for item in confirmations] == [1, 2, 3]

    trigger_values = iter([identity(1), identity(1), identity(2), identity(2), identity(3)])

    def node(_node: str) -> tuple[dict[str, Any], float, str]:
        current = next(trigger_values)
        return (
            {
                "fresh": True,
                "sample": current,
                "network": {
                    "probe": {
                        "status": "available",
                        "target": "192.0.2.10",
                        "lost": 1,
                        "median_rtt_ms": 20,
                    }
                },
            },
            1.0,
            "2026-10-19T12:00:00+00:00",
        )

    monkeypatch.setattr(harness, "_node", node)
    trigger = harness._qualifying_trigger(
        "loss",
        {**IDENTITY, "sequence": 0, "observed_at": "2026-10-19T12:00:00+00:00"},
        CONFIG,
        harness.monotonic() + 10,
    )
    assert [item["identity"]["sequence"] for item in trigger["qualifying_observations"]] == [1]


def test_trigger_trace_retains_each_new_identity_and_predicate_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("network_harness.time.sleep", lambda _seconds: None)
    harness = NetworkHarness("http://api", "node-a", "node-b", "192.0.2.10", "http://x")
    values = iter(
        [
            (11, 20.0),
            (11, 20.0),
            (12, 250.0),
        ]
    )

    def node(_node: str) -> tuple[dict[str, Any], float, str]:
        sequence, rtt = next(values)
        observed = f"2026-10-19T12:00:{(sequence - 10) * 5:02d}+00:00"
        return (
            {
                "fresh": True,
                "sample": {**IDENTITY, "sequence": sequence, "observed_at": observed},
                "network": {
                    "probe": {
                        "status": "available",
                        "target": "192.0.2.10",
                        "sent": 3,
                        "received": 3,
                        "lost": 0,
                        "loss_ratio": 0,
                        "median_rtt_ms": rtt,
                        "route_status": "unavailable",
                        "route_error": "route_netlink_denied",
                        "errors": [],
                    }
                },
            },
            float(sequence),
            observed,
        )

    monkeypatch.setattr(harness, "_node", node)
    monkeypatch.setattr(
        harness,
        "_admin_and_reference",
        lambda config: {
            "response_completed_monotonic": 1.0,
            "admin_response_completed_monotonic": 1.0,
        },
    )
    trace: dict[str, Any] = {"observations": [], "truncated_observations": 0}
    trigger = harness._qualifying_trigger(
        "latency", IDENTITY, CONFIG, harness.monotonic() + 10, trace
    )
    assert [item["identity"]["sequence"] for item in trace["observations"]] == [11, 12]
    assert [item["predicate_reason"] for item in trace["observations"]] == [
        "latency_below_threshold",
        "qualifies",
    ]
    assert trace["last_observation"] == trace["observations"][-1]
    assert trigger["identity"]["sequence"] == 12


@pytest.fixture
def recorded_network_recovery() -> dict[str, Any]:
    # Node A latency, 2026-11-29 R2. Times and observed evidence age are from the
    # report. Use fixture IDs, addresses, and just the fields the replay needs.
    target, node = "192.0.2.10", "node-a"
    samples = [
        (12, "2026-11-29T19:14:28.547759Z", 436093.187, 436093.218),
        (13, "2026-11-29T19:14:33.547011Z", 436098.156, 436098.203),
        (14, "2026-11-29T19:14:38.540991Z", 436103.093, 436103.140),
    ]
    opening = {
        **IDENTITY,
        "sequence": 9,
        "observed_at": "2026-11-29T19:14:13.546449Z",
        "node_id": node,
        "network_available": True,
        "probe": {"target": target, "median_rtt_ms": 250.0},
    }
    resolved_at = "2026-11-29T19:14:29.198342Z"
    resolved = {
        "id": "00000000-0000-0000-0000-000000000003",
        "node_id": node,
        "resource": f"ipv4:{target}",
        "status": "resolved",
        "rule": "network_path_degradation",
        "severity": CONFIG["severity"],
        "configuration": CONFIG,
        "diagnosis": "Sustained network latency",
        "opening_evidence": opening,
        "latest_evidence": {
            **opening,
            "sequence": samples[0][0],
            "observed_at": samples[0][1],
            "probe": {"target": target, "median_rtt_ms": 20.0},
        },
        "opened_at": "2026-11-29T19:14:14.447209Z",
        "observed_at": samples[0][1],
        "evaluated_at": resolved_at,
        "updated_at": resolved_at,
        "resolved_at": resolved_at,
        "investigation_steps": ["Inspect the path"],
    }
    route = {"interface": "eth0"}
    baseline: dict[str, Any] = {"qdisc": [], "class": [], "filter_root": []}
    return {
        "profile": "latency",
        "preflight": {
            "branch": "netlink_denied_unknown_interface",
            "target": {
                "identity": {
                    **IDENTITY,
                    "sequence": 6,
                    "observed_at": "2026-11-29T19:13:58.544977Z",
                },
                "probe": {},
            },
        },
        "injection_started_monotonic": 436063.453,
        "helper_status": {"route_before": route, "route_active": route},
        "helper_cleanup": {
            "cleanup_complete": True,
            "cleanup_phase": "complete",
            "route_before": route,
            "route_after": route,
            "prestate": baseline,
            "restored_state": baseline,
        },
        "trigger_observation": {
            "identity": {**IDENTITY, "sequence": 7, "observed_at": "2026-11-29T19:14:03.545185Z"},
            "response_completed_monotonic": 436068.437,
        },
        "diagnosis_list_response_completed_monotonic": 436078.375,
        "diagnosis_detail_response_completed_monotonic": 436078.390,
        "diagnosis_detail": {
            **resolved,
            "status": "active",
            "resolved_at": None,
            "evidence_fresh": True,
            "evidence_available": True,
        },
        "recovery_started_monotonic": 436078.734,
        "recovery_deadline_monotonic": 436138.734,
        "healthy_confirmations": [
            {
                "identity": {**IDENTITY, "sequence": seq, "observed_at": observed},
                "response_completed_monotonic": completed,
                "reference": {
                    "response_completed_monotonic": reference,
                    "admin_response_completed_monotonic": reference,
                },
            }
            for seq, observed, completed, reference in samples
        ],
        "last_recovery_detail": {**resolved, "evidence_age_seconds": 10.958914},
        "recovery_response_completed_monotonic": 436103.203,
        "recovery_response_completed_utc": "2026-11-29T19:14:39.424322+00:00",
        "reference_final": {
            "response_completed_monotonic": 436103.234,
            "admin_response_completed_monotonic": 436103.234,
        },
    }


def replay_network_recovery(
    monkeypatch: pytest.MonkeyPatch,
    recorded: dict[str, Any],
    result: dict[str, Any],
    *,
    case: str = "fresh",
) -> dict[str, Any]:
    opening = recorded["diagnosis_detail"]
    late_detail = recorded["last_recovery_detail"]
    incident = Incident.model_validate(
        {name: late_detail[name] for name in Incident.model_fields if name in late_detail}
    )
    resolved_at = incident.resolved_at
    assert resolved_at is not None
    helper_status: dict[str, Any] = recorded["helper_status"]
    helper_cleanup: dict[str, Any] = recorded["helper_cleanup"]
    old_completion = recorded["recovery_response_completed_monotonic"]
    deadline = recorded["recovery_deadline_monotonic"]
    old_collector_time = incident.observed_at + timedelta(
        seconds=late_detail["evidence_age_seconds"]
    )
    old_completion_utc = datetime.fromisoformat(recorded["recovery_response_completed_utc"])
    clock = float(recorded["injection_started_monotonic"])
    recovering = False
    confirmations = deepcopy(recorded["healthy_confirmations"])
    if case == "health_blocked":
        for row in confirmations:
            row["identity"]["observed_at"] = (
                datetime.fromisoformat(row["identity"]["observed_at"]) + timedelta(seconds=11)
            ).isoformat()
            row["response_completed_monotonic"] += 11
            row["reference"]["response_completed_monotonic"] += 11
            row["reference"]["admin_response_completed_monotonic"] += 11
    if case == "missing_third":
        confirmations.pop()
    remaining = iter(confirmations)
    next_confirmation = next(remaining, None)
    current_confirmation: dict[str, Any] | None = None
    detail_polls = 0
    final_sample_checks = 0

    def sleep(seconds: float) -> None:
        nonlocal clock
        clock += seconds

    def helper(action: str, token: str, profile: str, duration: int) -> dict[str, Any]:
        nonlocal clock, recovering
        if action != "cleanup":
            return helper_status
        clock = recorded["recovery_started_monotonic"]
        recovering = True
        if case == "cleanup_failed":
            raise TimeoutError("cleanup acknowledgement unavailable")
        if case == "cleanup_unknown":
            return {"cleanup_complete": True, "cleanup_phase": "complete"}
        if case == "cleanup_empty":
            return {
                **helper_cleanup,
                "route_before": {},
                "route_after": {},
                "prestate": {},
                "restored_state": {},
            }
        return helper_cleanup

    def get(path: str, **params: Any) -> tuple[dict[str, Any], float, str]:
        nonlocal clock, detail_polls
        if path == "/diagnoses":
            clock = recorded["diagnosis_list_response_completed_monotonic"]
            return {"diagnoses": [opening]}, clock, "fixture"
        assert path == f"/diagnoses/{incident.id}"
        if not recovering:
            clock = recorded["diagnosis_detail_response_completed_monotonic"]
            return opening, clock, "fixture"
        detail_polls += 1
        clock += 0.04
        collector_time = old_collector_time + timedelta(seconds=clock - old_completion)
        completed_utc = (old_completion_utc + timedelta(seconds=clock - old_completion)).isoformat()
        if collector_time < resolved_at:
            return opening, clock, completed_utc
        detail = incident.view(collector_time, detail=True, reloaded=case == "stale_only")
        if case == "unavailable":
            detail["evidence_available"] = False
        elif case == "wrong_id":
            detail["id"] = "wrong-incident"
        elif case == "wrong_node":
            detail["node_id"] = "wrong-node"
        elif case == "wrong_resource":
            detail["resource"] = "ipv4:192.0.2.11"
        elif case == "wrong_session":
            detail["latest_evidence"]["agent_session_id"] = "wrong-session"
        elif case == "late_detail":
            clock = deadline + 0.001
        return detail, clock, completed_utc

    def healthy(node: str, config: dict[str, Any]) -> dict[str, Any]:
        nonlocal current_confirmation, next_confirmation
        while next_confirmation and clock >= next_confirmation["response_completed_monotonic"]:
            current_confirmation = next_confirmation
            next_confirmation = next(remaining, None)
        if current_confirmation is None:
            raise ValueError("target temporarily lacks healthy telemetry")
        return current_confirmation

    def reference(config: dict[str, Any]) -> dict[str, Any]:
        nonlocal clock, final_sample_checks
        assert current_confirmation is not None
        if current_confirmation is confirmations[-1]:
            final_sample_checks += 1
            if final_sample_checks == 2 and case == "late_reference":
                clock = deadline + 0.001
                return {
                    "response_completed_monotonic": clock,
                    "admin_response_completed_monotonic": clock,
                }
        observation: dict[str, Any] = current_confirmation["reference"]
        return observation

    def record(profile: str, phase: dict[str, Any]) -> None:
        result.update(phase, detail_polls=detail_polls)

    harness = NetworkHarness(
        "http://api",
        incident.node_id,
        "reference",
        incident.resource.removeprefix("ipv4:"),
        "http://surrogate",
        helper=helper,
        surrogate=lambda: {"status_code": 200},
        monotonic=lambda: clock,
        recorder=record,
    )
    confirm = harness._healthy_confirmations
    monkeypatch.setattr(
        harness,
        "_healthy_confirmations",
        lambda *args, **kwargs: confirm(*args, **kwargs) if recovering else [],
    )
    monkeypatch.setattr(harness, "_preflight", lambda config: deepcopy(recorded["preflight"]))
    monkeypatch.setattr(harness, "_incident_ids", lambda: set())
    monkeypatch.setattr(
        harness, "_qualifying_trigger", lambda *args: deepcopy(recorded["trigger_observation"])
    )
    monkeypatch.setattr(harness, "_get", get)
    monkeypatch.setattr(harness, "_healthy", healthy)
    monkeypatch.setattr(harness, "_admin_and_reference", reference)
    monkeypatch.setattr("network_harness.time.sleep", sleep)
    return harness.run_phase(recorded["profile"], opening["configuration"])


@pytest.mark.parametrize("case", ["fresh", "health_blocked"])
def test_network_recovery_retains_fresh_resolution_before_third_confirmation(
    monkeypatch: pytest.MonkeyPatch,
    recorded_network_recovery: dict[str, Any],
    case: str,
) -> None:
    phase = replay_network_recovery(monkeypatch, recorded_network_recovery, {}, case=case)
    detail = phase["last_recovery_detail"]
    assert detail["evidence_fresh"] is True, detail["evidence_age_seconds"]
    assert detail["evidence_available"] is True
    assert phase["incident_id"] == detail["id"]
    confirmations = phase["healthy_confirmations"]
    assert [row["identity"]["sequence"] for row in confirmations] == [12, 13, 14]
    assert phase["recovery_started_monotonic"] == 436078.734
    assert phase["recovery_deadline_monotonic"] == 436138.734
    assert (
        phase["recovery_response_completed_monotonic"]
        < confirmations[-1]["response_completed_monotonic"]
    )
    if case == "health_blocked":
        assert (
            phase["recovery_response_completed_monotonic"]
            < confirmations[0]["response_completed_monotonic"]
        )
    completed = datetime.fromisoformat(phase["recovery_response_completed_utc"])
    assert datetime.fromisoformat(detail["resolved_at"]) <= completed
    assert phase["trigger_to_diagnosis_seconds"] == pytest.approx(9.953)


@pytest.mark.parametrize(
    ("case", "failure"),
    [
        ("stale_only", "did not resolve with fresh available evidence"),
        ("unavailable", "did not resolve with fresh available evidence"),
        ("wrong_id", "recovery detail incident ID mismatch"),
        ("wrong_node", "recovery detail incident identity"),
        ("wrong_resource", "recovery detail incident identity"),
        ("wrong_session", "recovery evidence identity"),
        ("late_detail", "recovery detail completed after deadline"),
        ("missing_third", "healthy confirmations missed deadline"),
        ("late_reference", "final recovery health response completed after deadline"),
        ("cleanup_failed", "cleanup acknowledgement unavailable"),
        ("cleanup_unknown", "helper did not prove exact cleanup restoration"),
        ("cleanup_empty", "helper did not prove exact cleanup restoration"),
    ],
)
def test_network_recovery_still_requires_all_evidence(
    monkeypatch: pytest.MonkeyPatch,
    recorded_network_recovery: dict[str, Any],
    case: str,
    failure: str,
) -> None:
    result: dict[str, Any] = {}
    with pytest.raises(RuntimeError, match=failure):
        replay_network_recovery(monkeypatch, recorded_network_recovery, result, case=case)
    assert result["status"] == "failed"
    if case.startswith("cleanup"):
        assert result["detail_polls"] == 0
    if case in {"missing_third", "late_reference"}:
        assert result["last_recovery_detail"]["evidence_fresh"] is True
    else:
        assert "recovery_response_completed_monotonic" not in result


def test_incident_assertion_binds_detail_and_opening_to_faulted_node() -> None:
    harness = NetworkHarness("http://api", "node-a", "node-b", "192.0.2.10", "http://x")
    trigger = {"identity": IDENTITY}
    detail: dict[str, Any] = {
        "node_id": "node-b",
        "rule": "network_path_degradation",
        "resource": "ipv4:192.0.2.10",
        "severity": "warning",
        "configuration": CONFIG,
        "opening_evidence": {
            **IDENTITY,
            "node_id": "node-b",
            "probe": {"target": "192.0.2.10", "lost": 1, "median_rtt_ms": 20},
        },
    }
    with pytest.raises(ValueError, match="identity"):
        harness._assert_incident(detail, "loss", "192.0.2.10", CONFIG, trigger)


def test_incident_opening_may_follow_trigger_but_may_not_precede_or_change_session() -> None:
    harness = NetworkHarness("http://api", "node-a", "node-b", "192.0.2.10", "http://x")
    trigger = {"identity": IDENTITY}
    detail: dict[str, Any] = {
        "node_id": "node-a",
        "rule": "network_path_degradation",
        "resource": "ipv4:192.0.2.10",
        "severity": "warning",
        "configuration": CONFIG,
        "opening_evidence": {
            **IDENTITY,
            "node_id": "node-a",
            "sequence": 12,
            "observed_at": "2026-10-19T12:00:10+00:00",
            "probe": {"target": "192.0.2.10", "lost": 1, "median_rtt_ms": 20},
        },
    }
    harness._assert_incident(detail, "loss", "192.0.2.10", CONFIG, trigger)
    detail["opening_evidence"]["sequence"] = 9
    with pytest.raises(ValueError, match="predates"):
        harness._assert_incident(detail, "loss", "192.0.2.10", CONFIG, trigger)
    detail["opening_evidence"]["sequence"] = 12
    detail["opening_evidence"]["agent_session_id"] = "00000000-0000-0000-0000-000000000099"
    with pytest.raises(ValueError, match="identity"):
        harness._assert_incident(detail, "loss", "192.0.2.10", CONFIG, trigger)


def test_five_run_aggregate_rejects_incomplete_attempts(tmp_path: Path) -> None:
    paths = []
    for index in range(5):
        path = tmp_path / f"attempt-{index}.json"
        path.write_text('{"status":"failed"}', encoding="utf-8")
        paths.append(path)
    result = aggregate(paths)
    assert result["status"] == "failed"
    assert result["required_runs"] == 5
    with pytest.raises(ValueError, match="exactly five"):
        aggregate(paths[:4])


def test_five_run_aggregate_accepts_two_faulted_node_orientations(tmp_path: Path) -> None:
    paths = []
    timings = [10, 20, 25, 35, 40]
    for index in range(5):
        node, reference = ("node-a", "node-b") if index % 2 == 0 else ("node-b", "node-a")
        attempt = {
            "status": "passed",
            "source_manifest": {"revision": "abc", "sha256": {"a": "b"}},
            "environment_metadata": {"label": "lab", "topology": "two-node"},
            "scenario": {
                "status": "passed",
                "node": node,
                "reference_node": reference,
                "target": "192.0.2.10",
                "configuration": CONFIG,
                "latency": {
                    "status": "passed",
                    "trigger_to_diagnosis_seconds": timings[index],
                },
                "loss": {"status": "passed", "trigger_to_diagnosis_seconds": timings[index]},
            },
        }
        path = tmp_path / f"complete-{index}.json"
        path.write_text(__import__("json").dumps(attempt), encoding="utf-8")
        paths.append(path)
    result = aggregate(paths)
    assert result["status"] == "passed"
    assert set(result["faulted_nodes"]) == {"node-a", "node-b"}
    assert result["phase_latency_acceptance"] and result["phase_loss_acceptance"]
    assert result["latency_phase_median_seconds"] == 25
    assert result["latency_under_30_seconds"] == [True, True, True, False, False]


def test_five_run_aggregate_rejects_profile_median_at_thirty(tmp_path: Path) -> None:
    paths = []
    for index, timing in enumerate([10, 29, 30, 35, 40]):
        attempt = {
            "status": "passed",
            "source_manifest": {"revision": "abc", "sha256": {"a": "b"}},
            "environment_metadata": {"label": "lab", "topology": "two-node"},
            "scenario": {
                "status": "passed",
                "node": "node-a",
                "reference_node": "node-b",
                "target": "192.0.2.10",
                "configuration": CONFIG,
                "latency": {"status": "passed", "trigger_to_diagnosis_seconds": timing},
                "loss": {"status": "passed", "trigger_to_diagnosis_seconds": 10},
            },
        }
        path = tmp_path / f"median-fail-{index}.json"
        path.write_text(__import__("json").dumps(attempt), encoding="utf-8")
        paths.append(path)
    result = aggregate(paths)
    assert result["status"] == "failed"
    assert result["latency_phase_median_seconds"] == 30
    assert not result["phase_latency_acceptance"]
    assert result["phase_loss_acceptance"]


@pytest.mark.parametrize("middle", [29.9, 30, 31])
def test_five_run_aggregate_applies_strict_median_to_paired_maxima(
    tmp_path: Path, middle: float
) -> None:
    paths = []
    for index, (latency, loss) in enumerate([(40, 15), (26, 20), (21, 40), (22, middle), (23, 24)]):
        attempt = {
            "status": "passed",
            "source_manifest": {"revision": "abc"},
            "environment_metadata": {"label": "lab", "topology": "two-node"},
            "scenario": {
                "status": "passed",
                "node": "node-a" if index % 2 == 0 else "node-b",
                "reference_node": "node-b" if index % 2 == 0 else "node-a",
                "target": "192.0.2.10",
                "configuration": CONFIG,
                "latency": {"status": "passed", "trigger_to_diagnosis_seconds": latency},
                "loss": {"status": "passed", "trigger_to_diagnosis_seconds": loss},
            },
        }
        path = tmp_path / f"paired-{index}.json"
        path.write_text(__import__("json").dumps(attempt), encoding="utf-8")
        paths.append(path)

    result = aggregate(paths)
    assert result["status"] == ("passed" if middle < 30 else "failed")
    assert result["phase_latency_acceptance"] and result["phase_loss_acceptance"]
    assert result["latency_phase_median_seconds"] == 23
    assert result["loss_phase_median_seconds"] == 24
    assert result["slower_per_run_seconds"] == [40, 26, 40, middle, 24]
    assert result["slower_per_run_median_seconds"] == middle
    assert result["slower_per_run_acceptance"] == (middle < 30)


def test_single_complete_slow_run_is_retained_for_later_median(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    output = tmp_path / "slow-complete.json"
    scenario = {
        "status": "passed",
        "latency": {"status": "passed", "trigger_to_diagnosis_seconds": 35},
        "loss": {"status": "passed", "trigger_to_diagnosis_seconds": 20},
    }

    class Harness:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def run(self) -> dict[str, Any]:
            return scenario

    monkeypatch.setattr("chaos_network.NetworkHarness", Harness)
    monkeypatch.setattr(
        "chaos_network.source_manifest",
        lambda: {"revision": "fixture", "dirty": False, "sha256": {}},
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "chaos_network.py",
            "--api",
            "http://api",
            "--node",
            "node-a",
            "--reference-node",
            "node-b",
            "--target",
            "192.0.2.10",
            "--surrogate-url",
            "http://surrogate",
            "--output",
            str(output),
        ],
    )
    chaos_network_main()
    result = __import__("json").loads(output.read_text(encoding="utf-8"))
    assert result["status"] == "passed"
    assert result["scenario"]["latency"]["diagnosis_under_30_seconds"] is False
    assert result["scenario"]["loss"]["diagnosis_under_30_seconds"] is True
