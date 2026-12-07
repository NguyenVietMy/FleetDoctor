# File descriptor pressure

**Agent factual review complete. Pending owner (author) acceptance.**

Ticket 15 accepted slot 5. Incident `6464c904-ac5e-47ff-bbc7-ff26e125f882` on `node-a` monitored `boot:6f41df68-0cdf-4196-bf08-67550c7d4b3d/pid:60718/start:808788`. Reference node was `node-b`. FleetDoctor recorded `fd_pressure` at warning severity. [1](evidence.json#/scenario/configuration/accepted_slot) [2](evidence.json#/incident/id) [3](evidence.json#/incident/node_id) [4](evidence.json#/incident/resource) [5](evidence.json#/scenario/reference) [6](evidence.json#/incident/rule) [7](evidence.json#/incident/severity)

## Trigger, diagnosis and recovery

The opening sample was sequence 6 at 2026-11-29T20:43:53.150907+00:00. The collector opened the incident at 2026-11-29T20:43:53.729944Z. Its latest sample was sequence 9 at 2026-11-29T20:44:08.153903+00:00, and the same incident was resolved at 2026-11-29T20:44:08.822963Z. Sample observation, collector state and controller receipts are separate events. [1](evidence.json#/incident/opening_evidence/sequence) [2](evidence.json#/incident/opening_evidence/observed_at) [3](evidence.json#/incident/opened_at) [4](evidence.json#/incident/latest_evidence/sequence) [5](evidence.json#/incident/latest_evidence/observed_at) [6](evidence.json#/incident/resolved_at) [7](evidence.json#/incident/status)

The accepted trigger-to-diagnosis interval was 12.187 s. Its endpoints were actual_resource_trigger_observed to matching_incident_observed on the measurement controller's monotonic clock. The accepted injection-to-diagnosis interval was 22.688 s. Its endpoints were wrapper_pressure_requested to matching_detail_http_receipt on the measurement controller's monotonic clock. [1](evidence.json#/scenario/trigger_to_diagnosis_seconds) [2](evidence.json#/scenario/timing/trigger_to_diagnosis_seconds_definition) [3](evidence.json#/scenario/injection_to_diagnosis_seconds) [4](evidence.json#/scenario/timing/injection_to_diagnosis_seconds_definition)

The accepted FD intervals use distinct end marks: the wrapper interval ends at the matching detail HTTP receipt, and the trigger interval ends at the stock matching-incident mark. Lifecycle recovery is captured by the matching recovery mark and cleanup by the owned release and boundary readback. [1](evidence.json#/scenario/events/matching_detail_http_receipt/monotonic_seconds) [2](evidence.json#/scenario/events/matching_incident_observed/monotonic_seconds) [3](evidence.json#/scenario/events/matching_recovery_observed/monotonic_seconds) [4](evidence.json#/scenario/cleanup/descriptors_released) [5](evidence.json#/scenario/cleanup/worker_cleaned)

## Evidence findings

Opening evidence recorded 120 descriptors against a soft limit of 128 (93.75%), above the configured 90% trigger. The watched identity binds the process to boot, PID and start time. The diagnosis reports sustained pressure. Both selected detail samples recorded zero descriptor growth and suspected_leak=false. Application-level cause remains unestablished. [1](evidence.json#/incident/opening_evidence/observation/descriptor_count) [2](evidence.json#/incident/opening_evidence/observation/soft_limit) [3](evidence.json#/incident/opening_evidence/observation/pressure_ratio) [4](evidence.json#/incident/opening_evidence/identity/pid) [5](evidence.json#/incident/opening_evidence/identity/starttime_ticks) [6](evidence.json#/incident/opening_evidence/suspected_leak) [7](evidence.json#/incident/opening_evidence/observation/growth_per_second) [8](evidence.json#/incident/latest_evidence/suspected_leak) [9](evidence.json#/incident/latest_evidence/observation/growth_per_second) [10](evidence.json#/incident/configuration/trigger_percent)

The helper acknowledged descriptor release. The boundary later recorded worker cleanup, the absent worker state and restoration of the original agent configuration. [1](evidence.json#/scenario/cleanup/descriptors_released) [2](evidence.json#/scenario/cleanup/worker_cleaned) [3](evidence.json#/scenario/cleanup/worker_state_after) [4](evidence.json#/scenario/cleanup/original_agent_configuration_restored)

The latest detail for the same watched process recorded 63 of 128 descriptors (49.219%), below the configured 80% recovery threshold. The recorded resolution reason was descriptor release. [1](evidence.json#/incident/latest_evidence/observation/descriptor_count) [2](evidence.json#/incident/latest_evidence/observation/soft_limit) [3](evidence.json#/incident/latest_evidence/observation/pressure_ratio) [4](evidence.json#/incident/resolution_reason) [5](evidence.json#/incident/configuration/recovery_percent)

The FD harness retained a reference metrics receipt and the boundary retained the reference's advancing ordinary sample. The FD summary has no reference descriptor count for the watched process. [1](evidence.json#/scenario/original_observation/reference_metrics_receipt_monotonic) [2](evidence.json#/scenario/cleanup/ordinary_samples_after/node-b/observed_at)

The retained rule guidance describes investigation options. The findings above identify the actions verified by the drill records.

See the [claim review receipt](review-receipt.json) and [verbatim model draft](draft.md).
