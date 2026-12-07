# Inode exhaustion

**Agent factual review complete. Pending owner (author) acceptance.**

Ticket 15 accepted slot 2. Incident `d024695e-3d2d-4456-8524-c68a5a69bc88` on `node-b` monitored `/var/lib/fleetdoctor/chaos/disk`. Reference node was `node-a`. FleetDoctor recorded `inode_exhaustion` at critical severity. [1](evidence.json#/scenario/configuration/accepted_slot) [2](evidence.json#/incident/id) [3](evidence.json#/incident/node_id) [4](evidence.json#/incident/resource) [5](evidence.json#/scenario/reference) [6](evidence.json#/incident/rule) [7](evidence.json#/incident/severity)

## Trigger, diagnosis and recovery

The opening sample was sequence 111 at 2026-11-29T20:40:25.292069+00:00. The collector opened the incident at 2026-11-29T20:40:25.954047Z. Its latest sample was sequence 116 at 2026-11-29T20:40:50.300508+00:00, and the same incident was resolved at 2026-11-29T20:40:50.940112Z. Sample observation, collector state and controller receipts are separate events. [1](evidence.json#/incident/opening_evidence/sequence) [2](evidence.json#/incident/opening_evidence/observed_at) [3](evidence.json#/incident/opened_at) [4](evidence.json#/incident/latest_evidence/sequence) [5](evidence.json#/incident/latest_evidence/observed_at) [6](evidence.json#/incident/resolved_at) [7](evidence.json#/incident/status)

The accepted trigger-to-diagnosis interval was 10.453 s. Its endpoints were threshold_observed to api_diagnosis on the measurement controller's monotonic clock. The accepted injection-to-diagnosis interval was 16.766 s. Its endpoints were injection_start to api_diagnosis on the measurement controller's monotonic clock. [1](evidence.json#/scenario/trigger_to_diagnosis_seconds) [2](evidence.json#/scenario/timing/trigger_to_diagnosis_seconds_definition) [3](evidence.json#/scenario/injection_to_diagnosis_seconds) [4](evidence.json#/scenario/timing/injection_to_diagnosis_seconds_definition)

The controller recorded cleanup_complete at monotonic 441262.062 s and api_resolution at 441275.515 s. [1](evidence.json#/scenario/events/cleanup_complete/monotonic_seconds) [2](evidence.json#/scenario/events/api_resolution/monotonic_seconds)

## Evidence findings

Opening inode usage was 97.222%, with 8 inodes free. Block usage was 0.010%, below the effective 95% block guard. The diagnosis concerns inode pressure on the named mount. [1](evidence.json#/incident/opening_evidence/filesystem/inode_usage_percent) [2](evidence.json#/incident/opening_evidence/filesystem/inodes_free) [3](evidence.json#/incident/opening_evidence/filesystem/block_usage_percent) [4](evidence.json#/incident/opening_evidence/effective_block_guard_percent)

The owned cleanup completed and the wrapper verified the mount mapping and backing inode were unchanged. [1](evidence.json#/scenario/cleanup/helper/cleanup_complete) [2](evidence.json#/scenario/cleanup/mount_and_backing_inode_unchanged)

Latest inode usage was 3.819%, with 277 inodes free, below the configured 90% recovery threshold. The counters identify the affected mount. Per-directory attribution and application impact are unmeasured here. [1](evidence.json#/incident/latest_evidence/filesystem/inode_usage_percent) [2](evidence.json#/incident/latest_evidence/filesystem/inodes_free) [3](evidence.json#/incident/configuration/recovery_percent)

The selected report contained 32 checked fresh reference views with zero active incidents. [1](evidence.json#/scenario/original_observation/reference_points_checked) [2](evidence.json#/scenario/original_observation/reference_first/fresh) [3](evidence.json#/scenario/original_observation/reference_last/active_incident_count) [4](evidence.json#/scenario/cleanup/ordinary_samples_after/node-a/observed_at)

The retained rule guidance describes investigation options. The findings above identify the actions verified by the drill records.

See the [claim review receipt](review-receipt.json) and [verbatim model draft](draft.md).
