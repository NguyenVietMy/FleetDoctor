# Device I/O bottleneck

**Agent factual review complete. Pending owner (author) acceptance.**

Ticket 15 accepted slot 4. Incident `696dfc16-8034-48fc-81d5-7b575ad4dbd6` on `node-b` monitored `io:6970f7c459350be126a18ad312b5d59b`. Reference node was `node-a`. FleetDoctor recorded `io_bottleneck` at warning severity. [1](evidence.json#/scenario/configuration/accepted_slot) [2](evidence.json#/incident/id) [3](evidence.json#/incident/node_id) [4](evidence.json#/incident/resource) [5](evidence.json#/scenario/reference) [6](evidence.json#/incident/rule) [7](evidence.json#/incident/severity)

## Trigger, diagnosis and recovery

The opening sample was sequence 7 at 2026-11-29T20:42:36.640446+00:00. The collector opened the incident at 2026-11-29T20:42:36.640446Z. Its latest sample was sequence 14 at 2026-11-29T20:43:11.646957+00:00, and the same incident was resolved at 2026-11-29T20:43:11.646957Z. Sample observation, collector state and controller receipts are separate events. [1](evidence.json#/incident/opening_evidence/sequence) [2](evidence.json#/incident/opening_evidence/observed_at) [3](evidence.json#/incident/opened_at) [4](evidence.json#/incident/latest_evidence/sequence) [5](evidence.json#/incident/latest_evidence/observed_at) [6](evidence.json#/incident/resolved_at) [7](evidence.json#/incident/status)

The accepted trigger-to-diagnosis interval was 10.534 s. Its endpoints were first_trigger_response_complete to diagnosis_detail_complete on the measurement controller's monotonic clock. The accepted injection-to-diagnosis interval was 18.434 s. Its endpoints were injection_requested to diagnosis_detail_complete on the measurement controller's monotonic clock. [1](evidence.json#/scenario/trigger_to_diagnosis_seconds) [2](evidence.json#/scenario/timing/trigger_to_diagnosis_seconds_definition) [3](evidence.json#/scenario/injection_to_diagnosis_seconds) [4](evidence.json#/scenario/timing/injection_to_diagnosis_seconds_definition)

The controller recorded cleanup_complete at monotonic 8436.488 s and resolved_detail_complete at 8471.215 s. [1](evidence.json#/scenario/events/cleanup_complete/monotonic_seconds) [2](evidence.json#/scenario/events/resolved_detail_complete/monotonic_seconds)

## Evidence findings

Opening completion latency was 43.392 ms and average outstanding I/O was 1.925. Both exceeded the configured 20 ms and 1.0 thresholds. The reference used a distinct device binding. These measurements localize pressure to the monitored device. Attribution to any process or a physical device failure is unsupported. [1](evidence.json#/incident/opening_evidence/device/completion_latency_ms) [2](evidence.json#/incident/opening_evidence/device/average_outstanding) [3](evidence.json#/incident/configuration/trigger_latency_ms) [4](evidence.json#/incident/configuration/trigger_outstanding) [5](evidence.json#/scenario/original_observation/reference_device)

The workload cleanup succeeded. After the retained mapping recovered, the wrapper recorded disposal of both temporary mappings and restoration of ordinary reporting. [1](evidence.json#/scenario/cleanup/workload_cleanup_complete) [2](evidence.json#/scenario/cleanup/mapping_disposal/node-a/phase) [3](evidence.json#/scenario/cleanup/mapping_disposal/node-b/phase) [4](evidence.json#/scenario/cleanup/ordinary_reporting_restored)

The latest interval was confirmed idle, with zero average outstanding I/O and an unavailable completion latency because there were no completions. Three same-resource confirmation rows retained that idle pattern. [1](evidence.json#/incident/latest_evidence/device/confirmed_idle) [2](evidence.json#/incident/latest_evidence/device/average_outstanding) [3](evidence.json#/incident/latest_evidence/device/completion_latency_ms) [4](evidence.json#/incident/latest_evidence/device/completion_count) [5](evidence.json#/scenario/recovery_observation/confirmations/0/device/confirmed_idle) [6](evidence.json#/scenario/recovery_observation/confirmations/1/device/confirmed_idle) [7](evidence.json#/scenario/recovery_observation/confirmations/2/device/confirmed_idle)

The selected report contained 3 checked fresh reference views with zero active incidents. Those views are scoped healthy baselines. [1](evidence.json#/scenario/original_observation/reference_points_checked) [2](evidence.json#/scenario/original_observation/reference_first/fresh) [3](evidence.json#/scenario/original_observation/reference_last/active_incident_count) [4](evidence.json#/scenario/cleanup/ordinary_samples_after/node-a/observed_at)

The retained rule guidance describes investigation options. The findings above identify the actions verified by the drill records.

See the [claim review receipt](review-receipt.json) and [verbatim model draft](draft.md).
