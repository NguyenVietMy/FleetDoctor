# 09: Run the official 40 AWS measurements

Parent: [Ticket 15](../../fleetdoctor/issues/15-chaos-measurement-validation.md)
Blocked by: [02](02-qualify-cpu-on-aws.md), [03](03-qualify-io-on-aws.md), [04](04-qualify-fd-pressure-on-aws.md), [05](05-qualify-oom-recovery-on-aws.md), [07](07-qualify-network-delay-and-loss-on-aws.md), [08](08-qualify-dns-failure-on-aws.md)
Status: ready-for-agent

## What to build

Run the acceptance batch for all eight scenarios and publish a machine-readable acceptance decision in the local evidence. Incorporate the existing disk and inode qualifications in admission.

## Acceptance criteria

- [ ] Freeze the code, rules, environment and role schedule. Execute five measured runs for each of the eight scenarios, with one fault active at a time.
- [ ] Verify correct diagnosis, healthy reference telemetry, recovery and cleanup for every run. Retain failed and superseded attempts and link each result to its incident and raw timing evidence.
- [ ] Report every scenario median and both network profile medians. Use the slower profile to score each network pair and require every applicable median to be strictly below 30 seconds.

## Progress

The frozen scheduler generates 40 slots, five for each scenario. Its 44 offline tests passed. The filesystem evidence replay verified four historical qualifications in the immutable AWS journal and preserved an earlier timed-out disk preflight. Fresh Astra inspection approved the evidence assembly. Batch admission still needs native registrations, batch-specific qualification evidence and fresh readiness receipts. Official runs completed: 0 of 40.

The offline evidence replay now verifies six historical AWS qualifications across disk, inode and CPU, including the two CPU receipts and their independent cleanup proofs. Fresh Astra inspection approved the assembly. The batch-specific CPU admission gates remain open until the native entry point and receipts are registered for the official batch.


The local adapter work order identifies the exact disk, inode, and CPU code to bring into the official scheduler. Its replay checked all 40 slot identities and the batch qualification receipt format. The frozen scheduler still needs a native dispatcher and a reviewed registration for each scenario. The six earlier AWS results remain qualification evidence. Official runs completed: 0 of 40.


The first local scheduler integration passed 24 fixture tests. Astra reproduced cases where recovery after a restart could accept a stale or future sample, and where raw restoration evidence could contradict the reported result. A separate revision will bind recovery to the actual cleanup time and validate the raw receipt. The local integration has no physical AWS adapter or official registration.


The corrected disk transport passed 107 independent offline checks, including malformed telemetry, lost start responses and recovery across successive slots. An independent synthetic SQLite replay also verified 100,000 journal rows and rejected 100,001, within the existing 128 MiB file limit. The current AWS owners still use the smaller reader until a successor is verified. The disk transport still needs installation and AWS qualification. Official measurements remain 0/40.


Astra approved the CPU adapter and the corrected inode transport for offline use. The inode replay now proves no workload started when the request never reached the guest, seals that attempt, and rejects a delayed start. The scheduler timing fix passed all 47 tests in one isolated run and in each of two concurrent runs. The timing fix and the final source review still need independent verification before AWS admission.

Independent replay verified the timing fix. A separate selector review confirmed that the successor route accepts JSON integer `1` and rejects `true` and `1.0`, with all three 108-test runs passing. The source candidate still needs enrollment and approval before AWS admission. Official measurements remain 0/40.

The combined disk, inode, and CPU candidate and the strict selector candidate both match all 45 proposed source hashes. The seven original hashes remain in the review record. A search of the seven named paths in local Git references and reflogs did not recover those original file bytes.

Astra independently replayed the combined disk, inode, and CPU candidate. The 154 component cases, 13 mixed cases, and seven recovery timing cases passed. The guarded replay excluded four cases that require archived paths. The result covers synthetic scheduling only.

An independent review verified that applying the selector patch preserves all 45 source hashes. Each of three replay schedules passed 106 cases and failed two older fixture cases. Both failures also occurred before the patch. Both cases passed with the current combined fixture. The selector still rejects a record for the combined parent, which needs its own source decision before enrollment.
