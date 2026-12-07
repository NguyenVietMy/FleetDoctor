# Network packet loss

**Agent factual review complete. Pending owner (author) acceptance.**

Ticket 15 accepted slot 7. Incident `a1f686d3-9019-4a8d-b435-4ef07b62a3c9` on `node-a` monitored `ipv4:10.15.0.1`. Reference node was `node-b`. FleetDoctor recorded `network_path_degradation` at warning severity. [1](evidence.json#/scenario/configuration/accepted_slot) [2](evidence.json#/incident/id) [3](evidence.json#/incident/node_id) [4](evidence.json#/incident/resource) [5](evidence.json#/scenario/reference) [6](evidence.json#/incident/rule) [7](evidence.json#/incident/severity)

## Trigger, diagnosis and recovery

The opening sample was sequence 20 at 2026-11-29T20:47:07.916593+00:00. The collector opened the incident at 2026-11-29T20:47:09.504250Z. Its latest sample was sequence 23 at 2026-11-29T20:47:22.921924+00:00, and the same incident was resolved at 2026-11-29T20:47:23.605957Z. Sample observation, collector state and controller receipts are separate events. [1](evidence.json#/incident/opening_evidence/sequence) [2](evidence.json#/incident/opening_evidence/observed_at) [3](evidence.json#/incident/opened_at) [4](evidence.json#/incident/latest_evidence/sequence) [5](evidence.json#/incident/latest_evidence/observed_at) [6](evidence.json#/incident/resolved_at) [7](evidence.json#/incident/status)

The accepted trigger-to-diagnosis interval was 9.906 s. Its endpoints were trigger_probe_http_receipt to diagnosis_detail_receipt on the measurement controller's monotonic clock. The accepted injection-to-diagnosis interval was 15.609 s. Its endpoints were injection_started to diagnosis_detail_receipt on the measurement controller's monotonic clock. [1](evidence.json#/scenario/trigger_to_diagnosis_seconds) [2](evidence.json#/scenario/timing/trigger_to_diagnosis_seconds_definition) [3](evidence.json#/scenario/injection_to_diagnosis_seconds) [4](evidence.json#/scenario/timing/injection_to_diagnosis_seconds_definition)

The controller recorded recovery_window_start_after_cleanup at monotonic 441654.015 s and resolved_detail_receipt at 441667.531 s. [1](evidence.json#/scenario/events/recovery_window_start_after_cleanup/monotonic_seconds) [2](evidence.json#/scenario/events/resolved_detail_receipt/monotonic_seconds)

## Evidence findings

The packet-loss profile opened after all three packets were lost, exceeding the one-packet trigger. Median RTT was unavailable with zero replies. The probe localizes the observed path symptom. Application impact and an interface-level cause remain unestablished. [1](evidence.json#/incident/opening_evidence/probe/lost) [2](evidence.json#/incident/opening_evidence/probe/sent) [3](evidence.json#/incident/opening_evidence/probe/received) [4](evidence.json#/incident/opening_evidence/probe/median_rtt_ms) [5](evidence.json#/incident/configuration/loss_trigger_packets) [6](evidence.json#/scenario/configuration/profile)

The helper recorded complete cleanup before the controller started the recovery window. The handoff verified restored ordinary reporting. [1](evidence.json#/scenario/cleanup/helper/cleanup_complete) [2](evidence.json#/scenario/events/recovery_window_start_after_cleanup/monotonic_seconds) [3](evidence.json#/scenario/cleanup/ordinary_handoff_status) [4](evidence.json#/scenario/cleanup/ordinary_reporting_restored)

Three fresh zero-loss confirmations had medians of 0.135, 0.034 and 0.027 ms, below the 150 ms recovery threshold. The incident's latest evidence was the first of these confirmations. [1](evidence.json#/incident/latest_evidence/probe/median_rtt_ms) [2](evidence.json#/incident/configuration/recovery_rtt_ms) [3](evidence.json#/scenario/recovery_observation/confirmations/0/probe/lost) [4](evidence.json#/scenario/recovery_observation/confirmations/0/probe/median_rtt_ms) [5](evidence.json#/scenario/recovery_observation/confirmations/1/probe/lost) [6](evidence.json#/scenario/recovery_observation/confirmations/1/probe/median_rtt_ms) [7](evidence.json#/scenario/recovery_observation/confirmations/2/probe/lost) [8](evidence.json#/scenario/recovery_observation/confirmations/2/probe/median_rtt_ms)

The retained reference checks cover baseline, trigger, three recovery confirmations and final readback. All 6 retained reference probe readbacks were zero-loss. [1](evidence.json#/scenario/original_observation/reference/0/probe/lost) [2](evidence.json#/scenario/original_observation/reference/0/probe/received) [3](evidence.json#/scenario/original_observation/reference/1/probe/lost) [4](evidence.json#/scenario/original_observation/reference/1/probe/received) [5](evidence.json#/scenario/original_observation/reference/2/probe/lost) [6](evidence.json#/scenario/original_observation/reference/2/probe/received) [7](evidence.json#/scenario/original_observation/reference/3/probe/lost) [8](evidence.json#/scenario/original_observation/reference/3/probe/received) [9](evidence.json#/scenario/original_observation/reference/4/probe/lost) [10](evidence.json#/scenario/original_observation/reference/4/probe/received) [11](evidence.json#/scenario/original_observation/reference/5/probe/lost) [12](evidence.json#/scenario/original_observation/reference/5/probe/received)

The retained rule guidance describes investigation options. The findings above identify the actions verified by the drill records.

See the [claim review receipt](review-receipt.json) and [verbatim model draft](draft.md).
