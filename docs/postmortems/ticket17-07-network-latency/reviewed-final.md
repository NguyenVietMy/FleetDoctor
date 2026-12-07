# Network delay

**Agent factual review complete. Pending owner (author) acceptance.**

Ticket 15 accepted slot 7. Incident `721444f7-caa8-423d-8f24-9fbdea4df461` on `node-a` monitored `ipv4:10.15.0.1`. Reference node was `node-b`. FleetDoctor recorded `network_path_degradation` at warning severity. [1](evidence.json#/scenario/configuration/accepted_slot) [2](evidence.json#/incident/id) [3](evidence.json#/incident/node_id) [4](evidence.json#/incident/resource) [5](evidence.json#/scenario/reference) [6](evidence.json#/incident/rule) [7](evidence.json#/incident/severity)

## Trigger, diagnosis and recovery

The opening sample was sequence 9 at 2026-11-29T20:46:12.930946+00:00. The collector opened the incident at 2026-11-29T20:46:13.828220Z. Its latest sample was sequence 12 at 2026-11-29T20:46:27.921432+00:00, and the same incident was resolved at 2026-11-29T20:46:28.504916Z. Sample observation, collector state and controller receipts are separate events. [1](evidence.json#/incident/opening_evidence/sequence) [2](evidence.json#/incident/opening_evidence/observed_at) [3](evidence.json#/incident/opened_at) [4](evidence.json#/incident/latest_evidence/sequence) [5](evidence.json#/incident/latest_evidence/observed_at) [6](evidence.json#/incident/resolved_at) [7](evidence.json#/incident/status)

The accepted trigger-to-diagnosis interval was 10.141 s. Its endpoints were trigger_probe_http_receipt to diagnosis_detail_receipt on the measurement controller's monotonic clock. The accepted injection-to-diagnosis interval was 15.204 s. Its endpoints were injection_started to diagnosis_detail_receipt on the measurement controller's monotonic clock. [1](evidence.json#/scenario/trigger_to_diagnosis_seconds) [2](evidence.json#/scenario/timing/trigger_to_diagnosis_seconds_definition) [3](evidence.json#/scenario/injection_to_diagnosis_seconds) [4](evidence.json#/scenario/timing/injection_to_diagnosis_seconds_definition)

The controller recorded recovery_window_start_after_cleanup at monotonic 441598.312 s and resolved_detail_receipt at 441612.406 s. [1](evidence.json#/scenario/events/recovery_window_start_after_cleanup/monotonic_seconds) [2](evidence.json#/scenario/events/resolved_detail_receipt/monotonic_seconds)

## Evidence findings

The delay profile opened at 250 ms median RTT with all three packets returned, exceeding the 200 ms RTT trigger. This is path evidence from a bounded probe, with no established interface-level cause or application impact. [1](evidence.json#/incident/opening_evidence/probe/median_rtt_ms) [2](evidence.json#/incident/opening_evidence/probe/lost) [3](evidence.json#/incident/opening_evidence/probe/sent) [4](evidence.json#/incident/configuration/rtt_trigger_ms) [5](evidence.json#/scenario/configuration/profile)

The helper recorded complete cleanup before the controller started the recovery window. The handoff verified restored ordinary reporting. [1](evidence.json#/scenario/cleanup/helper/cleanup_complete) [2](evidence.json#/scenario/events/recovery_window_start_after_cleanup/monotonic_seconds) [3](evidence.json#/scenario/cleanup/ordinary_handoff_status) [4](evidence.json#/scenario/cleanup/ordinary_reporting_restored)

Three fresh zero-loss confirmations had medians of 0.148, 0.030 and 0.053 ms, below the 150 ms recovery threshold. The incident's latest evidence was the first of these confirmations. [1](evidence.json#/incident/latest_evidence/probe/median_rtt_ms) [2](evidence.json#/incident/configuration/recovery_rtt_ms) [3](evidence.json#/scenario/recovery_observation/confirmations/0/probe/lost) [4](evidence.json#/scenario/recovery_observation/confirmations/0/probe/median_rtt_ms) [5](evidence.json#/scenario/recovery_observation/confirmations/1/probe/lost) [6](evidence.json#/scenario/recovery_observation/confirmations/1/probe/median_rtt_ms) [7](evidence.json#/scenario/recovery_observation/confirmations/2/probe/lost) [8](evidence.json#/scenario/recovery_observation/confirmations/2/probe/median_rtt_ms)

The retained reference checks cover baseline, trigger, three recovery confirmations and final readback. All 6 retained reference probe readbacks were zero-loss. [1](evidence.json#/scenario/original_observation/reference/0/probe/lost) [2](evidence.json#/scenario/original_observation/reference/0/probe/received) [3](evidence.json#/scenario/original_observation/reference/1/probe/lost) [4](evidence.json#/scenario/original_observation/reference/1/probe/received) [5](evidence.json#/scenario/original_observation/reference/2/probe/lost) [6](evidence.json#/scenario/original_observation/reference/2/probe/received) [7](evidence.json#/scenario/original_observation/reference/3/probe/lost) [8](evidence.json#/scenario/original_observation/reference/3/probe/received) [9](evidence.json#/scenario/original_observation/reference/4/probe/lost) [10](evidence.json#/scenario/original_observation/reference/4/probe/received) [11](evidence.json#/scenario/original_observation/reference/5/probe/lost) [12](evidence.json#/scenario/original_observation/reference/5/probe/received)

The retained rule guidance describes investigation options. The findings above identify the actions verified by the drill records.

See the [claim review receipt](review-receipt.json) and [verbatim model draft](draft.md).
