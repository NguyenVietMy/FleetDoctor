# Disk space exhaustion

**Agent factual review complete. Pending owner (author) acceptance.**

Ticket 15 accepted slot 1. Incident `e882cc59-d0dc-468e-8606-5df9de550482` on `node-a` monitored `/var/lib/fleetdoctor/chaos/disk`. Reference node was `node-b`. FleetDoctor recorded `disk_block_exhaustion` at critical severity. [1](evidence.json#/scenario/configuration/accepted_slot) [2](evidence.json#/incident/id) [3](evidence.json#/incident/node_id) [4](evidence.json#/incident/resource) [5](evidence.json#/scenario/reference) [6](evidence.json#/incident/rule) [7](evidence.json#/incident/severity)

## Trigger, diagnosis and recovery

The opening sample was sequence 101 at 2026-11-29T20:39:33.401578+00:00. The collector opened the incident at 2026-11-29T20:39:33.992053Z. Its latest sample was sequence 105 at 2026-11-29T20:39:53.411239+00:00, and the same incident was resolved at 2026-11-29T20:39:54.076996Z. Sample observation, collector state and controller receipts are separate events. [1](evidence.json#/incident/opening_evidence/sequence) [2](evidence.json#/incident/opening_evidence/observed_at) [3](evidence.json#/incident/opened_at) [4](evidence.json#/incident/latest_evidence/sequence) [5](evidence.json#/incident/latest_evidence/observed_at) [6](evidence.json#/incident/resolved_at) [7](evidence.json#/incident/status)

The accepted trigger-to-diagnosis interval was 10.187 s. Its endpoints were threshold_observed to api_diagnosis on the measurement controller's monotonic clock. The accepted injection-to-diagnosis interval was 15.500 s. Its endpoints were injection_start to api_diagnosis on the measurement controller's monotonic clock. [1](evidence.json#/scenario/trigger_to_diagnosis_seconds) [2](evidence.json#/scenario/timing/trigger_to_diagnosis_seconds_definition) [3](evidence.json#/scenario/injection_to_diagnosis_seconds) [4](evidence.json#/scenario/timing/injection_to_diagnosis_seconds_definition)

The controller recorded cleanup_complete at monotonic 441202.421 s and api_resolution at 441218.859 s. [1](evidence.json#/scenario/events/cleanup_complete/monotonic_seconds) [2](evidence.json#/scenario/events/api_resolution/monotonic_seconds)

## Evidence findings

Opening sample used 97.271% of block space (367,026,176 bytes), above the configured 95% trigger. Inode usage was 4.167%. [1](evidence.json#/incident/opening_evidence/filesystem/block_usage_percent) [2](evidence.json#/incident/opening_evidence/filesystem/used_bytes) [3](evidence.json#/incident/opening_evidence/filesystem/inode_usage_percent) [4](evidence.json#/incident/configuration/trigger_percent)

The owned cleanup completed and the wrapper verified the mount mapping and backing inode were unchanged. [1](evidence.json#/scenario/cleanup/helper/cleanup_complete) [2](evidence.json#/scenario/cleanup/mount_and_backing_inode_unchanged)

Latest usage was 0.007% (24,576 bytes), below the configured 90% recovery threshold. Capacity telemetry establishes the condition of this mount. Writer identity and application-level impact are unmeasured here. [1](evidence.json#/incident/latest_evidence/filesystem/block_usage_percent) [2](evidence.json#/incident/latest_evidence/filesystem/used_bytes) [3](evidence.json#/incident/configuration/recovery_percent)

The selected report contained 34 checked fresh reference views with zero active incidents. [1](evidence.json#/scenario/original_observation/reference_points_checked) [2](evidence.json#/scenario/original_observation/reference_first/fresh) [3](evidence.json#/scenario/original_observation/reference_last/active_incident_count) [4](evidence.json#/scenario/cleanup/ordinary_samples_after/node-b/observed_at)

The retained rule guidance describes investigation options. The findings above identify the actions verified by the drill records.

See the [claim review receipt](review-receipt.json) and [verbatim model draft](draft.md).
