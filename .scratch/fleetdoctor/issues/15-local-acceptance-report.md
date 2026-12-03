# Ticket 15 local acceptance report

**Passed on December 3, 2026.** The local batch verified 40 measured runs, five per scenario, with 20 target slots on each node. All diagnoses identified the intended node and resource. Every run retained evidence, kept the reference healthy, cleaned up the fault and resolved the matching incident from fresh healthy observations. The scorer replayed 45 distinct incidents because each network slot exercises both profiles.

## Diagnosis latency

Times are seconds from the first validated trigger observation to the matching incident response from the collector API. The scorer applied the strict 30-second median limit to full-precision values. The table rounds to three decimals. The network row takes the slower profile in each slot before calculating the median. The separate delay and loss profile medians were 10.141 and 10.375 seconds. The OOM median was 0.078 seconds after the kernel event was observed. Time from injection to diagnosis had a median of 4.750 seconds for OOM.

| Scenario | Five measured times in schedule order | Median | Result |
| --- | --- | ---: | --- |
| Disk space | 10.187, 10.125, 10.125, 10.172, 10.266 | 10.172 | Passed |
| Inode exhaustion | 10.453, 10.422, 11.984, 10.468, 10.406 | 10.453 | Passed |
| CPU pressure | 9.339, 10.386, 10.387, 9.361, 10.426 | 10.386 | Passed |
| I/O bottleneck | 10.534, 9.501, 10.554, 10.512, 9.504 | 10.512 | Passed |
| File descriptor pressure | 12.187, 13.969, 11.844, 11.828, 11.922 | 11.922 | Passed |
| Workload OOM | 0.078, 0.047, 0.094, 0.062, 0.078 | 0.078 | Passed |
| Network delay and loss | 10.141, 10.312, 10.469, 10.375, 10.438 | 10.375 | Passed |
| DNS failure | 9.875, 10.406, 10.047, 10.312, 10.016 | 10.047 | Passed |

## Lab and recovery

Both Ubuntu 24.04 Q35/KVM guests used two vCPUs, 2 GiB RAM, a 16 GiB boot overlay and a separate 6 GiB scratch disk. The real FleetDoctor agents reported to the repository collector and PostgreSQL through the local admission relay. The score binds the source inventory to base commit `1b34a5d1abb364431c12860c1253e2f3b51af479` and the frozen collector configuration SHA-256 `7f3c2946053b15e3614a9532546956de2ee5af7f53ecf0c75af480449fc9627c`.

Local qualification passed all eight scenarios with either guest as target. The live collector recorded which agent sent each sample. Handoff passed in both orientations, including an in-flight request drain before temporary reporting. A separate interruption trial restored ordinary reporting after the Node A handoff controller was terminated.

The accepted batch spans three boot pairs. After each interruption, the next manifest pinned the new boots and preserved the prior measurements, frozen test configuration, disks, collector, network and PostgreSQL volume. The scorer verified each attempt with its own manifest, boot and agent identities.

| Accepted slots | Result directory relative to the evidence directory | Manifest SHA-256 |
| --- | --- | --- |
| 1–13 | `official-batch-2` | `2da42def919d026f27911d579721ed00381354cde4c2bb3093c98bf0cfbd48bd` |
| 14–15 | `continuation-tools/measured-20261130-segment-01` | `bb334cf654f9f656f4fe4a6e36cfbd4bff9a36df5de96659da65d18e5145bbec` |
| 16–40 | `continuation-tools-20261203/measured-20261203-segment-01` | `cc20bb9345b9c89da826b4038d6c7dd3476c6cdc508ce86e5b57ca26b20a2854` |

The first official batch stopped after 33 passes because of an OOM observation race. The independently inspected fix passed the replacement batch. An earlier continuation stopped before injection at slot 14 after losing its host processes. Other continuation attempts stopped on the launcher or cleanup checks and remain archived. The accepted November 30 continuation ended between slots 15 and 16. The December 3 continuation completed the last 25 slots in 37 minutes and 14 seconds.

Final readback verified the collector’s health and frozen configuration, ordinary reporting, three fresh durable samples from each guest, and zero active incidents on both nodes. The cleanup checks found no active fault lease, scoped agent or test I/O mapping. Both guests remained available. The original failed batch’s PostgreSQL volume was preserved.

## Retained evidence

The evidence archive on the laptop is `%LOCALAPPDATA%/FleetDoctor-archives/ticket-15-local-acceptance`. The paths below are inside `ticket15-local-evidence.zip` under `ticket15-local-20261129/`. The combined score and final health report also have standalone copies in the archive directory. That directory holds the historical AWS evidence archive, the compressed VM state, and both verified PostgreSQL dumps. The [Ticket 15 checklist](15-chaos-measurement-validation.md) records the sequence of decisions and recoveries.

| Artifact | Evidence |
| --- | --- |
| `continuation-tools-20261203/measured-20261203-segment-01/combined-score.json` | Machine-readable score with all 40 attempts, incident IDs, raw report links, trigger and injection timing, manifest references and recovery evidence. SHA-256 `7a94ad1d969a1db3f22f13cd2064f68b26e712a216751f2f49905679bb6d6501`. |
| `continuation-tools-20261203/measured-20261203-segment-01/segment-seal.json` | Hash inventory for the completed 25-slot continuation. SHA-256 `f022ed0ad285027829621c8ea76246d59b02e96c9491daf7f2b75fecce16d861`. |
| `FINAL-LOCAL-ACCEPTANCE-HEALTH-20261203.json` | Post-batch collector, guest, relay and PostgreSQL readback. SHA-256 `43274fffa2c1213f0895fc61536c0ffefd0ad46d931634806e579c4db600a68d`. |
| `BUILD-RESUME-MEASUREMENTS-20261203.json` and `INSPECT-RESUME-MEASUREMENTS-20261203-R2.json` | Exact launcher and scorer proof with a fresh Astra inspection and 36 passing offline tests. The build receipt SHA-256 is `f5dab0a2999b5ef70362b9e8f70f7e08bc78533252187aedfdf65919c4d58382`. |
| `qualification/handoff-node-a.json`, `qualification/handoff-node-b.json` and `qualification/handoff-node-a-interrupt.json` | Raw collector attribution and ordinary-to-temporary-to-ordinary handoff proof. |
| `OFFICIAL-LOCAL-BATCH-1-CLOSURE.json`, `interrupted-batch-2`, `interrupted-r4-20261203` and the three stopped directories under `continuation-tools` | Preserved failures, superseded measurements, interrupted ledgers, recovery decisions, and original lock evidence. |
