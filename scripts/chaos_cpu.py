#!/usr/bin/env python3
"""Bounded CPU saturation harness using ordinary FleetDoctor telemetry."""

import argparse
import hashlib
import json
import os
import subprocess
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple, Never, cast
from urllib.request import Request, urlopen

from chaos_harness import source_manifest, write_report

from fleetdoctor.incidents import CpuConfig

RULE = "cpu_saturation"
REQUIRED_COVERAGE = ("host_rates", "runnable", "logical_cores")
Timestamp = tuple[float, datetime]


class SampleIdentity(NamedTuple):
    generation: tuple[str, str]
    sequence: int
    observed_at: datetime

    @classmethod
    def from_sample(cls, sample: dict[str, Any], node: str) -> "SampleIdentity":
        if (
            sample.get("node_id") != node
            or not sample.get("boot_id")
            or not sample.get("agent_session_id")
        ):
            raise RuntimeError(f"{node} CPU sample lacks the expected node and generation")
        return cls(
            (sample["boot_id"], sample["agent_session_id"]),
            sample["sequence"],
            datetime.fromisoformat(sample["observed_at"]),
        )

    def follows(self, previous: "SampleIdentity") -> bool:
        return (
            self.generation == previous.generation
            and self.sequence > previous.sequence
            and self.observed_at > previous.observed_at
        )


def fresh_cpu(view: dict[str, Any]) -> bool:
    return view.get("fresh") is True and all(
        view.get("cpu_coverage", {}).get(name) == "available" for name in REQUIRED_COVERAGE
    )


def triggered(cpu: dict[str, Any], config: CpuConfig) -> bool:
    busy, runnable, cores = (
        cpu.get("busy_percent"),
        cpu.get("runnable_processes"),
        cpu.get("logical_cores"),
    )
    return (
        busy is not None
        and runnable is not None
        and cores is not None
        and busy >= config.trigger_busy_percent
        and runnable > cores
    )


class TargetWindow:
    def __init__(
        self, node: str, config: CpuConfig, baseline: SampleIdentity, injection_utc: datetime
    ) -> None:
        self.node, self.config, self.injection_utc = node, config, injection_utc
        self.previous = baseline
        self.opening: tuple[SampleIdentity, dict[str, Any]] | None = None
        self.sequences: list[int] = []
        self.evidence: dict[str, Any] = {
            "status": "unproven",
            "source": "latest ordinary node metrics",
            "baseline_sequence": baseline.sequence,
            "last_contiguous_sequence": baseline.sequence,
            "opening_window_sequences": self.sequences,
            "required_samples": config.consecutive_samples,
            "max_gap_seconds": config.max_gap_seconds,
            "continuity_contract": "Consecutive sequences and advancing sample timestamps tie the preflight baseline to the opening window and a poll started after helper acknowledgement. A sequence gap cannot distinguish missing publication from a sample overwritten between polls.",
            "clock_contract": "Elapsed time uses metrics and incident response receipts. Sample UTC orders observations against injection; it cannot establish an earlier controller receipt.",
        }

    def fail(self, reason: str, **details: Any) -> Never:
        self.evidence.update(status="failed", failure=reason, **details)
        self.evidence["window_disposition"] = "abandoned" if self.sequences else "not_observed"
        raise RuntimeError(f"target CPU coverage failed: {reason}")

    def observe(self, target: dict[str, Any]) -> bool:
        """Return whether this is the first qualifying observation of the attempt."""
        if not fresh_cpu(target) or target.get("sample") is None or target.get("cpu") is None:
            self.fail("stale_or_uncovered_sample")
        current = SampleIdentity.from_sample(target["sample"], self.node)
        if current == self.previous:
            return False
        if current.generation != self.previous.generation:
            self.fail("generation_changed")
        if current.sequence > self.previous.sequence + 1:
            self.fail(
                "sequence_gap",
                expected_sequence=self.previous.sequence + 1,
                observed_sequence=current.sequence,
            )
        if not current.follows(self.previous):
            self.fail("sequence_or_timestamp_regression")
        gap = (current.observed_at - self.previous.observed_at).total_seconds()
        if gap > self.config.max_gap_seconds:
            self.fail("observation_gap", observed_gap_seconds=gap)
        self.previous = current
        self.evidence["last_contiguous_sequence"] = current.sequence

        if not triggered(target["cpu"], self.config):
            if self.sequences and self.opening is None:
                self.fail("threshold_window_reset", reset_sequence=current.sequence)
            return False
        if current.observed_at < self.injection_utc:
            self.fail("pre_injection_threshold", observed_sequence=current.sequence)
        if self.opening is not None:
            return False

        self.sequences.append(current.sequence)
        if len(self.sequences) == self.config.consecutive_samples:
            self.opening = current, target["cpu"]
            self.evidence["expected_opening_sequence"] = current.sequence
        return len(self.sequences) == 1


def matches_cpu_incident(row: dict[str, Any], node: str) -> bool:
    return row.get("node_id") == node and row.get("rule") == RULE and row.get("resource") == "cpu"


def validate_opening(
    detail: dict[str, Any],
    incident_id: str,
    window: TargetWindow,
    expected: tuple[SampleIdentity, dict[str, Any]],
) -> SampleIdentity:
    evidence = detail["opening_evidence"]
    opening = SampleIdentity.from_sample(evidence, window.node)
    if (
        detail.get("id") != incident_id
        or not matches_cpu_incident(detail, window.node)
        or detail.get("status") != "active"
        or detail.get("evidence_fresh") is not True
        or detail.get("configuration") != window.config.model_dump()
        or opening != expected[0]
        or evidence.get("cpu_available") is not True
        or evidence.get("cpu") != expected[1]
    ):
        window.fail("opening_window_mismatch", observed_opening_sequence=opening.sequence)
    return opening


def validate_recovery(
    detail: dict[str, Any],
    incident: dict[str, Any],
    opening: SampleIdentity,
    cleanup_utc: datetime,
    config: CpuConfig,
) -> bool:
    if (
        detail.get("id") != incident["id"]
        or not matches_cpu_incident(detail, incident["node_id"])
        or detail.get("configuration") != incident["configuration"]
        or detail.get("opening_evidence") != incident["opening_evidence"]
        or detail.get("status") not in ("active", "resolved")
    ):
        raise RuntimeError("CPU recovery did not retain the same incident")
    if detail["status"] == "active":
        return False
    latest = detail["latest_evidence"]
    recovered = SampleIdentity.from_sample(latest, incident["node_id"])
    busy = (latest.get("cpu") or {}).get("busy_percent")
    if (
        detail.get("evidence_fresh") is not True
        or not detail.get("resolved_at")
        or not recovered.follows(opening)
        or recovered.observed_at <= cleanup_utc
        or latest.get("cpu_available") is not True
        or busy is None
        or busy >= config.recovery_busy_percent
    ):
        raise RuntimeError("CPU resolution lacks fresh post-cleanup recovery evidence")
    return True


def timestamp() -> Timestamp:
    return time.monotonic(), datetime.now(UTC)


def api(url: str, token: str) -> dict[str, Any]:
    request = Request(url, headers={"Authorization": "Bearer " + token})
    with urlopen(request, timeout=2) as response:
        return cast(dict[str, Any], json.load(response))


def helper(
    path: Path, action: str, token: str, workers: int = 0, seconds: int = 0
) -> dict[str, Any]:
    argv = ["sudo", str(path), action, "--token", token]
    if action == "start":
        argv += ["--workers", str(workers), "--seconds", str(seconds)]
    result = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError("CPU helper " + action + " failed")
    return cast(dict[str, Any], json.loads(result.stdout))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--api-token", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--reference-node", required=True)
    parser.add_argument("--helper", type=Path, default=Path("deploy/cpu_resource.py"))
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--seconds", type=int, choices=range(15, 181), default=60)
    parser.add_argument("--timeout", type=int, choices=range(30, 301), default=180)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError("refusing to overwrite CPU harness report")
    if args.node == args.reference_node:
        raise ValueError("CPU target and reference must differ")
    online = os.cpu_count() or 0
    expected = min(64, 2 * online)
    if args.workers != expected or online < 1:
        raise ValueError("host saturation requires exactly min(64, 2*online logical CPUs) workers")
    token = hashlib.sha256(os.urandom(32)).hexdigest()[:24]
    started = time.monotonic()
    report: dict[str, Any] = {
        "status": "failed",
        "scenario": RULE,
        "node": args.node,
        "reference_node": args.reference_node,
        "token": token,
        "started_at": datetime.now(UTC).isoformat(),
        "workers": args.workers,
        "seconds": args.seconds,
        "observations": [],
        "reference_observations": [],
        "recovery_observations": [],
        "events": {},
        "cleanup": None,
        "source_manifest": source_manifest(),
        "environment": {
            "uname": list(os.uname()) if hasattr(os, "uname") else None,
            "online_logical_cores": online,
            "affinity": sorted(os.sched_getaffinity(0))
            if hasattr(os, "sched_getaffinity")
            else None,
            "scope": "host",
        },
    }

    def event(name: str, observed: Timestamp | None = None) -> Timestamp:
        completed, utc = timestamp() if observed is None else observed
        report["events"][name] = {"monotonic_seconds": completed, "utc": utc.isoformat()}
        return completed, utc

    def get(path: str) -> dict[str, Any]:
        return api(args.base_url + path, args.api_token)

    def metrics(node: str) -> dict[str, Any]:
        return get(f"/nodes/{node}/metrics")

    reference_sample: SampleIdentity | None = None

    def check_reference(phase: str, config: CpuConfig) -> dict[str, Any]:
        nonlocal reference_sample
        view = metrics(args.reference_node)
        report["reference_observations"].append(
            {"phase": phase, "monotonic_seconds": time.monotonic(), "metrics": view}
        )
        busy = (view.get("cpu") or {}).get("busy_percent")
        if (
            not fresh_cpu(view)
            or view.get("active_incident_count") != 0
            or busy is None
            or busy >= config.recovery_busy_percent
        ):
            raise RuntimeError(
                f"reference CPU telemetry is stale, uncovered, or unhealthy during {phase}"
            )
        current = SampleIdentity.from_sample(view["sample"], args.reference_node)
        if (
            reference_sample is not None
            and current != reference_sample
            and (
                not current.follows(reference_sample)
                or (current.observed_at - reference_sample.observed_at).total_seconds()
                > config.max_gap_seconds
            )
        ):
            raise RuntimeError(f"reference CPU telemetry lost continuity during {phase}")
        reference_sample = current
        return view

    failure: BaseException | None = None
    executor = ThreadPoolExecutor(max_workers=1)
    pending_start: Future[tuple[dict[str, Any], Timestamp]] | None = None
    window: TargetWindow | None = None
    opening: SampleIdentity | None = None
    incident: dict[str, Any] | None = None

    def start_workload() -> tuple[dict[str, Any], Timestamp]:
        result = helper(args.helper, "start", token, args.workers, args.seconds)
        return result, timestamp()

    def acknowledge_start(pending: Future[tuple[dict[str, Any], Timestamp]]) -> None:
        injection, received = pending.result()
        report["injection"] = injection
        event("injection_acknowledged", received)
        if injection.get("token") != token or not injection.get("unit"):
            raise RuntimeError("CPU helper start lacks workload ownership evidence")

    try:
        report["configuration"] = get("/configuration")
        config = CpuConfig.model_validate(report["configuration"]["cpu_rule"])
        report["configuration_sha256"] = hashlib.sha256(
            json.dumps(report["configuration"], sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        before = metrics(args.node)
        report["preflight"] = {"target": before}
        if (
            not fresh_cpu(before)
            or (before.get("active_incident_counts") or {}).get(RULE) != 0
            or triggered(before["cpu"], config)
        ):
            raise RuntimeError(
                "target preflight requires fresh, incident-free, below-trigger CPU telemetry"
            )
        baseline = SampleIdentity.from_sample(before["sample"], args.node)
        report["preflight"]["reference"] = check_reference("preflight", config)

        deadline = started + args.timeout - 30
        if time.monotonic() >= deadline:
            raise TimeoutError("CPU preflight exhausted the injection budget")
        injection_started, injection_utc = event("injection_start")
        pending_start = executor.submit(start_workload)
        window = TargetWindow(args.node, config, baseline, injection_utc)
        report["target_coverage"] = window.evidence

        while time.monotonic() < deadline:
            if pending_start.done() and "injection_acknowledged" not in report["events"]:
                acknowledge_start(pending_start)
            after_ack = "injection_acknowledged" in report["events"]
            target = metrics(args.node)
            target_received = timestamp()
            poll: dict[str, Any] = {
                "monotonic_seconds": target_received[0],
                "after_helper_acknowledgement": after_ack,
                "metrics": target,
            }
            report["observations"].append(poll)
            if window.observe(target):
                report["trigger_observation"] = target
                event("threshold_observed", target_received)
            if after_ack and "post_ack_sequence" not in window.evidence:
                window.evidence["post_ack_sequence"] = window.previous.sequence
                event("target_observed_after_acknowledgement", target_received)

            if window.opening is not None and incident is None:
                rows = get(f"/diagnoses?node={args.node}&rule={RULE}&status=active")
                poll["diagnoses"] = rows
                match = next(
                    (
                        row
                        for row in rows["diagnoses"]
                        if row.get("status") == "active" and matches_cpu_incident(row, args.node)
                    ),
                    None,
                )
                if match is not None:
                    detail = get("/diagnoses/" + match["id"])
                    detail_received = timestamp()
                    poll["detail"] = detail
                    if detail_received[0] > deadline:
                        raise TimeoutError(
                            "CPU diagnosis response arrived after the cleanup reserve"
                        )
                    opening = validate_opening(detail, match["id"], window, window.opening)
                    incident = detail
                    report["incident"] = detail
                    event("api_diagnosis", detail_received)

            check_reference("diagnosis", config)
            if incident is not None and after_ack:
                events = report["events"]
                diagnosis_time = events["api_diagnosis"]["monotonic_seconds"]
                report["trigger_to_diagnosis_seconds"] = (
                    diagnosis_time - events["threshold_observed"]["monotonic_seconds"]
                )
                report["injection_to_diagnosis_seconds"] = diagnosis_time - injection_started
                window.evidence.update(status="proven", window_disposition="matched")
                break
            time.sleep(1)
        else:
            raise TimeoutError(
                "fresh CPU trigger and matching incident did not arrive before cleanup reserve"
            )
    except BaseException as exc:
        failure = exc
    finally:
        # Settle the bounded start command before any cleanup so they cannot race.
        try:
            executor.shutdown()
        except KeyboardInterrupt as exc:
            failure = failure or exc
            if pending_start is None:
                executor.shutdown()
        if "injection_start" in report["events"]:
            while pending_start is not None and "injection_acknowledged" not in report["events"]:
                try:
                    acknowledge_start(pending_start)
                except KeyboardInterrupt as exc:
                    failure = failure or exc
                    if pending_start.done():
                        report["injection_error"] = str(exc)
                        break
                except BaseException as exc:
                    report["injection_error"] = str(exc)
                    failure = failure or exc
                    break
            if window is not None and window.evidence["status"] == "unproven":
                window.evidence.update(
                    status="failed",
                    failure="incomplete_observation",
                    window_disposition="abandoned" if window.sequences else "not_observed",
                )
            try:
                event("cleanup_start")
                cleanup = helper(args.helper, "cleanup", token)
                cleanup_received = timestamp()
                report["cleanup"] = cleanup
                injection = report.get("injection")
                if (
                    cleanup.get("cleaned") is not True
                    or cleanup.get("token") != token
                    or (
                        injection is not None
                        and (
                            cleanup.get("owned") is not True
                            or cleanup.get("unit") != injection.get("unit")
                        )
                    )
                ):
                    raise RuntimeError("CPU helper did not confirm cleanup of the owned workload")
                cleanup_completed, cleanup_utc = event("cleanup_complete", cleanup_received)
            except BaseException as exc:
                if report["cleanup"] is None:
                    report["cleanup"] = {"cleaned": False, "error": type(exc).__name__}
                report["cleanup_error"] = str(exc)
                failure = failure or exc
            else:
                try:
                    check_reference("cleanup", config)
                    if incident is not None and opening is not None:
                        recovery_deadline = cleanup_completed + 30
                        while time.monotonic() < recovery_deadline:
                            detail = get("/diagnoses/" + incident["id"])
                            received = timestamp()
                            report["recovery_observations"].append(
                                {"monotonic_seconds": received[0], "detail": detail}
                            )
                            check_reference("recovery", config)
                            if received[0] > recovery_deadline:
                                raise TimeoutError(
                                    "CPU recovery response arrived after its deadline"
                                )
                            if validate_recovery(detail, incident, opening, cleanup_utc, config):
                                report["recovery"] = detail
                                event("api_resolution", received)
                                break
                            time.sleep(1)
                        else:
                            raise TimeoutError("fresh CPU recovery did not complete")
                except BaseException as exc:
                    report["recovery_error"] = str(exc)
                    failure = failure or exc
        report["finished_at"] = datetime.now(UTC).isoformat()
        report["source_manifest_after"] = source_manifest()
        if report["source_manifest"] != report["source_manifest_after"] and failure is None:
            failure = RuntimeError("source changed during CPU harness")
        if failure is not None:
            report["error"] = type(failure).__name__
            report["failure"] = str(failure)
        else:
            report["status"] = "passed"
        write_report(args.output, report)
    if failure is not None:
        raise RuntimeError("CPU harness failed; retained report: " + str(args.output)) from failure


if __name__ == "__main__":
    main()
