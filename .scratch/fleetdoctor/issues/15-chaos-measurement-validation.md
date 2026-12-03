# 15: Chaos measurement validation

**What to build:** A local acceptance batch establishes diagnosis, cleanup, recovery, and latency for all eight scenarios. Use two separately booted Linux VMs running real FleetDoctor agents and the real collector and database.

**Blocked by:** 14: Full CI validation

**Status:** complete on December 3, 2026. All 40 local measured runs passed, and all eight scenario medians were below 30 seconds. [Acceptance report](15-local-acceptance-report.md) · [Local execution plan](15-local-lab-plan.md) · [Historical AWS qualification](../../ticket15-aws-qualification/issues/)

- [x] Freeze code/rules and record the lab manifest; execute five runs per scenario across both monitored nodes, one fault at a time, for 40 measured runs.
- [x] Every run must identify the correct node/resource, retain evidence, clean up, and resolve from fresh healthy observations within the declared timeouts.
- [x] Each scenario median trigger-to-API-diagnosis must be below 30 seconds. Each network run includes both profiles, with the slower phase defining scenario latency and both profile medians reported.
- [x] Retain machine-readable incident-linked results, full injection timing, failures, configuration/environment, and any superseded batches.

## Local bringup

On November 29, both Ubuntu 24.04 KVM guests booted simultaneously with separate boot disks and scratch disks. The actual Compose collector and PostgreSQL passed health checks, and each systemd agent supplied three fresh advancing samples in the durable collector checkpoints. Node A rebooted and supplied three samples from a new boot and agent session. Node B retained the same service and session while six reference sample IDs were observed. The local smoke report has SHA-256 `dc8e0619f22070b40083c25fb551f55fcf9aacd66e443026fa3c1bedee9ec454`. This is setup evidence. The fault qualifications and official batch have their own results.

Disk space, inode exhaustion, file descriptor pressure and I/O passed local qualification with each VM serving as target. Each run retained its incident, clean teardown and restored telemetry. Two initial disk attempts stopped before fault injection and their reports were retained. These eight successful qualifications are separate from the official 40-run batch.

Contained workload OOM passed on each VM. The Linux cgroup reported a real workload OOM kill, and the collector recorded diagnosis and recovery for that workload generation. Both cgroup configurations and the original collector settings were restored after each run. Both VMs also reached their own private ICMP and HTTP test peer with the supported baseline qdisc. Network and DNS fault qualifications remain pending.

CPU pressure passed on both VMs with four workers on two guest vCPUs. The first qualifying sample to diagnosis response took 10.324 seconds on Node A and 10.327 seconds on Node B. The controller stopped the same workload and verified recovery with fresh ordinary telemetry. The CPU results and the independent timing inspection are retained with the local lab evidence.

The local relay took over ingestion, and durable checkpoints continued to identify the guest boot and active agent session. Handoff passed with either VM as target. In each direction, the relay fenced one in-flight ordinary request, waited for its final outcome, verified exclusive temporary reporting and restored a fresh ordinary session. The peer continued reporting from the same boot and session. A separate Node A trial terminated the handoff controller while temporary reporting was active. A new process recovered ordinary reporting while Node B continued advancing. All three handoff reports are retained.

The first local network trial retained a failure when Ubuntu's traffic-control tool returned text for the active class hierarchy. The lab recovery used the retained lease and exact hierarchy to restore the test interface and resolve the incident. Both ordinary agents resumed healthy reporting. The network qualification still requires a successful retry with the inspected compatibility fix.

The first injected DNS trial recorded the expected diagnosis and the collector resolved the same incident after the helper restored the original resolver inode and contents. The test controller timed out because its maximum sample gap included the interval across fault cleanup. This attempt remains a failed qualification pending a retry with corrected recovery-window timing.

The inspected fixes passed the retries. Both network profiles diagnosed and recovered on each VM, and both DNS trials restored the original resolver and resolved their matching incidents. Every scoped run handed reporting back to the ordinary agent. All eight scenarios now have successful local qualification in both node orientations. The failed attempts remain in the evidence ledger.

The production batch scorer accepted the final network and DNS qualification records. The official batch started with manifest SHA-256 `29e8de58615ed53b6e36a973754967373ad8db7355f77bc0b2176483c61abce2`. The frozen schedule gives each VM 20 target slots. Qualification runs remain separate.

The first batch stopped at slot 34. The collector recorded the native OOM kill on Node B in sample 69. It opened the matching incident between the harness's preceding telemetry read and incident-list read. The harness rejected those observations and released the owned cgroups. Both ordinary agents resumed fresh reporting. The failed incident remains active in the original PostgreSQL volume because the harness did not observe recovery on the same cgroup generation. The first batch and its database are retained.

The inspected OOM timing fix passed qualification with each VM as target. The replacement batch began with a fresh PostgreSQL volume, fresh OOM scope identifiers and manifest SHA-256 `2da42def919d026f27911d579721ed00381354cde4c2bb3093c98bf0cfbd48bd`. Its ledger references the first batch, and the first volume remains available to inspect the failed incident.

The replacement batch finished slots 1–13 before the laptop’s WSL processes stopped. Slot 14 had drained the ordinary target lane and did not reach fault injection. The interrupted ledger and original boot records are retained. Recovery restored both VMs to their original Q35 hardware layout with the same storage and allocations. The collector resumed fresh ordinary reporting on both new boots against the same database.

An offline replay matched every retained result to its raw report. The 13 passing slots contain 14 distinct incidents because each network slot measures both profiles. Independent plan review approved carrying these slots into a continuation under the same frozen settings, with separate manifests for the two sets of boot IDs.

An initial continuation stopped before injection because its Windows admission check rejected the virtual-environment launcher. The next attempt stopped at disk cleanup because the check counted a detached watchdog whose protected run record already confirmed cleanup. Both attempts are archived. The inspected watchdog check passed the next live disk run.

That continuation passed slots 14–18 and stopped at slot 19. The FD harness diagnosed and resolved the expected incident, then cleaned up its worker and watchdog. The outer runner rejected the intentionally retained FD authority file. Readback confirmed its cleaned phase, ordinary reporting, and zero active incidents on either node. The stopped continuation and raw reports remain archived separately from the accepted prefix.

The inspected repair accepts the protected FD record only when it matches an independently verified cleanup report for the exact boot and both recorded process generations are gone. Both guests passed read-only admission before the continuation restarted at slot 14.

The next continuation completed slots 14 and 15. The journal and attempt directories show that slot 16 had yet to start when the runner stopped. After the Windows restart, offline replay verified all 15 results against their original manifests and checked the final two cleanup snapshots. The partial continuation, prior boot records and stale lock are retained.

On December 3 the restored guests passed admission with the same disks, resource allocations, collector and database. The independently inspected scorer replayed the first 15 runs from their original manifests. The new runner started at slot 16 with the same scenario schedule and collector settings.

Slots 16–40 passed and the offline scorer verified the full batch and 45 distinct incident IDs. All eight scenario medians and both network profile medians passed the strict limit. The final readback showed normal reporting and zero active incidents on both nodes. [Acceptance report](15-local-acceptance-report.md)
