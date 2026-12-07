# Workload OOM

**Agent factual review complete. Pending owner (author) acceptance.**

Ticket 15 accepted slot 6. Incident `4cd6f7d1-4a17-4d0f-bcdd-50ccbc0258b5` on `node-b` monitored `/system.slice/fleetdoctor-oom-0798ea555567426d85664015c700ae4b.service/workload|3a15c84c-4f68-4767-ba08-2c149231e348|28|87666`. Reference node was `node-a`. FleetDoctor recorded `workload_oom` at critical severity. [1](evidence.json#/scenario/configuration/accepted_slot) [2](evidence.json#/incident/id) [3](evidence.json#/incident/node_id) [4](evidence.json#/incident/resource) [5](evidence.json#/scenario/reference) [6](evidence.json#/incident/rule) [7](evidence.json#/incident/severity)

## Trigger, diagnosis and recovery

The opening sample was sequence 18 at 2026-11-29T20:44:44.046998+00:00. The collector opened the incident at 2026-11-29T20:44:44.699776Z. Its latest sample was sequence 21 at 2026-11-29T20:44:59.036371+00:00, and the same incident was resolved at 2026-11-29T20:44:59.620650Z. Sample observation, collector state and controller receipts are separate events. [1](evidence.json#/incident/opening_evidence/sequence) [2](evidence.json#/incident/opening_evidence/observed_at) [3](evidence.json#/incident/opened_at) [4](evidence.json#/incident/latest_evidence/sequence) [5](evidence.json#/incident/latest_evidence/observed_at) [6](evidence.json#/incident/resolved_at) [7](evidence.json#/incident/status)

The accepted trigger-to-diagnosis interval was 0.078 s. Its endpoints were local_oom_event_observed_by_harness to diagnosis_detail_receipt on the measurement controller's monotonic clock. The accepted injection-to-diagnosis interval was 4.734 s. Its endpoints were injection_start to diagnosis_detail_receipt on the measurement controller's monotonic clock. [1](evidence.json#/scenario/trigger_to_diagnosis_seconds) [2](evidence.json#/scenario/timing/trigger_to_diagnosis_seconds_definition) [3](evidence.json#/scenario/injection_to_diagnosis_seconds) [4](evidence.json#/scenario/timing/injection_to_diagnosis_seconds_definition)

The controller recorded stop_acknowledged at monotonic 441510.046 s and resolved_detail_receipt at 441524.265 s. [1](evidence.json#/scenario/events/stop_acknowledged/monotonic_seconds) [2](evidence.json#/scenario/events/resolved_detail_receipt/monotonic_seconds)

## Evidence findings

Opening evidence recorded a one-event increase in the local OOM-kill counter on the named cgroup generation and a configured 48 MiB workload memory limit. Current usage was sampled after the event. The scoped counter supports the recorded kill diagnosis. Victim identity and the exact limiting mechanism remain unestablished. [1](evidence.json#/incident/opening_evidence/event_delta/oom_kill) [2](evidence.json#/incident/opening_evidence/workload/max_bytes) [3](evidence.json#/incident/opening_evidence/workload/current_bytes) [4](evidence.json#/incident/opening_evidence/generation/st_dev) [5](evidence.json#/incident/opening_evidence/generation/st_ino) [6](evidence.json#/scenario/trigger_observation/kernel_local_oom_kill_advanced)

The drill received a stop acknowledgement, kept the cgroup generation available for recovery, then released it after the matching resolution receipt. The post-release boundary found the unit and leaf absent. [1](evidence.json#/scenario/events/stop_acknowledged/monotonic_seconds) [2](evidence.json#/scenario/events/resolved_detail_receipt/monotonic_seconds) [3](evidence.json#/scenario/events/cgroup_release_acknowledged/monotonic_seconds) [4](evidence.json#/scenario/cleanup/cgroup_released) [5](evidence.json#/scenario/cleanup/post_release/node-b/leaf_and_state_files_absent)

The three confirmations retained the same cgroup generation with zero current workload bytes and a cumulative OOM-kill counter of one. The latest detail recorded no additional OOM-kill delta. [1](evidence.json#/incident/latest_evidence/workload/current_bytes) [2](evidence.json#/incident/latest_evidence/event_delta/oom_kill) [3](evidence.json#/scenario/recovery_observation/confirmations/0/workload/events/oom_kill) [4](evidence.json#/scenario/recovery_observation/confirmations/1/workload/events/oom_kill) [5](evidence.json#/scenario/recovery_observation/confirmations/2/workload/events/oom_kill)

The selected report contained 1 checked fresh reference views with zero active incidents. The view is from preflight. [1](evidence.json#/scenario/original_observation/reference_points_checked) [2](evidence.json#/scenario/original_observation/reference_first/fresh) [3](evidence.json#/scenario/original_observation/reference_last/active_incident_count) [4](evidence.json#/scenario/cleanup/ordinary_samples_after/node-a/observed_at)

The retained rule guidance describes investigation options. The findings above identify the actions verified by the drill records.

See the [claim review receipt](review-receipt.json) and [verbatim model draft](draft.md).
