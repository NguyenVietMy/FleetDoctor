# CPU saturation

**Agent factual review complete. Pending owner (author) acceptance.**

Ticket 15 accepted slot 3. Incident `c367a34c-9073-451d-822e-d87d2c0ada93` on `node-a` monitored `cpu`. Reference node was `node-b`. FleetDoctor recorded `cpu_saturation` at warning severity. [1](evidence.json#/scenario/configuration/accepted_slot) [2](evidence.json#/incident/id) [3](evidence.json#/incident/node_id) [4](evidence.json#/incident/resource) [5](evidence.json#/scenario/reference) [6](evidence.json#/incident/rule) [7](evidence.json#/incident/severity)

## Trigger, diagnosis and recovery

The opening sample was sequence 123 at 2026-11-29T20:41:23.402409+00:00. The collector opened the incident at 2026-11-29T20:41:24.057190Z. Its latest sample was sequence 126 at 2026-11-29T20:41:38.401233+00:00, and the same incident was resolved at 2026-11-29T20:41:38.976089Z. Sample observation, collector state and controller receipts are separate events. [1](evidence.json#/incident/opening_evidence/sequence) [2](evidence.json#/incident/opening_evidence/observed_at) [3](evidence.json#/incident/opened_at) [4](evidence.json#/incident/latest_evidence/sequence) [5](evidence.json#/incident/latest_evidence/observed_at) [6](evidence.json#/incident/resolved_at) [7](evidence.json#/incident/status)

The accepted trigger-to-diagnosis interval was 9.339 s. Its endpoints were threshold_observed to api_diagnosis on the measurement controller's monotonic clock. The accepted injection-to-diagnosis interval was 18.686 s. Its endpoints were injection_start to api_diagnosis on the measurement controller's monotonic clock. [1](evidence.json#/scenario/trigger_to_diagnosis_seconds) [2](evidence.json#/scenario/timing/trigger_to_diagnosis_seconds_definition) [3](evidence.json#/scenario/injection_to_diagnosis_seconds) [4](evidence.json#/scenario/timing/injection_to_diagnosis_seconds_definition)

The controller recorded cleanup_complete at monotonic 7969.476 s and api_resolution at 7985.000 s. [1](evidence.json#/scenario/events/cleanup_complete/monotonic_seconds) [2](evidence.json#/scenario/events/api_resolution/monotonic_seconds)

## Evidence findings

Opening evidence recorded 100% busy CPU with 7 runnable processes and 2 logical cores. The bounded drill recorded a worker count separately. Runnable demand and CPU utilization describe the host interval. Attribution to a sole process is unsupported. [1](evidence.json#/incident/opening_evidence/cpu/busy_percent) [2](evidence.json#/incident/opening_evidence/cpu/runnable_processes) [3](evidence.json#/incident/opening_evidence/cpu/logical_cores) [4](evidence.json#/scenario/trigger_observation/worker_count)

The owned workload cleanup reported success and the wrapper verified that the worker was absent. [1](evidence.json#/scenario/cleanup/helper/cleaned) [2](evidence.json#/scenario/cleanup/worker_state_after)

Latest busy CPU was 0.903%, below the 80% recovery threshold. The latest runnable count was 3, so the evidence supports recovered CPU busy percentage with some runnable work still observed. [1](evidence.json#/incident/latest_evidence/cpu/busy_percent) [2](evidence.json#/incident/latest_evidence/cpu/runnable_processes) [3](evidence.json#/incident/configuration/recovery_busy_percent)

The selected report contained 37 checked fresh reference views with zero active incidents. [1](evidence.json#/scenario/original_observation/reference_points_checked) [2](evidence.json#/scenario/original_observation/reference_first/fresh) [3](evidence.json#/scenario/original_observation/reference_last/active_incident_count) [4](evidence.json#/scenario/cleanup/ordinary_samples_after/node-b/observed_at)

The retained rule guidance describes investigation options. The findings above identify the actions verified by the drill records.

See the [claim review receipt](review-receipt.json) and [verbatim model draft](draft.md).
