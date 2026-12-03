# 05: Qualify out-of-memory recovery on AWS

Parent: [Ticket 15](../../fleetdoctor/issues/15-chaos-measurement-validation.md)
Blocked by: None
Status: ready-for-agent

## What to build

Qualify diagnosis of a contained test workload that reaches its own memory limit and recovers on each target.

## Acceptance criteria

- [ ] Verify a supported way to activate and roll back the common collector and agent registration while retaining accepted reference samples.
- [ ] Record diagnosis and recovery for the same test workload generation. Independently verify removal of test resources and restoration of the collector and both agents.

## Progress

The original 24 sequential rollout and rollback cases each rejected an intermediate reference sample with HTTP 422. The new fixture path associates each queued sample with the configuration used to collect it and tests authenticated acceptance throughout both transitions. The laptop rerun passed 122 tests, and fresh Astra inspection approved the offline code after 128. The real services still need configuration activation and rollback that preserve reference continuity, followed by same-generation AWS diagnosis and recovery.

An atomic configuration fixture exposed a restart gap. The corrected build rejects queued frames from ended processes and requires fresh samples from both current processes before reporting convergence. It passed 159 local tests, and a fresh Astra inspection approved the correction for offline use.

A local Linux replay exercised activation and rollback across real test process restarts over an authenticated Unix socket. It passed 14 assertion groups and reaped all 14 owned processes. The matching Windows replay accepted 11 collector and checkpoint cases. Independent inspection found that a buffered sample from an exited or disconnected process could still count toward convergence. The deployed services still need to prove activation, rollback, and same-generation recovery on AWS.

The corrected local process check passed all 34 lifecycle cases, including the 11 failures reproduced against the original. Astra approved the corrected fixture.

The AWS collector reported zero registered OOM paths and eight free slots for the five planned paths. It accepted fresh memory samples from both nodes. Independent verification confirmed the native read and exact cleanup. The live activation, reference continuity during rollout and rollback, and same-generation recovery still need proof.

A loopback rehearsal used separate collector and producer processes and a disposable PostgreSQL database. Rollout took 42.154 seconds and interrupted rollback took 52.749 seconds, both beyond the 30-second limit. The longest gap between reference samples was about 10.005 seconds, and each collector restart initially marked both nodes stale. All 21 owned processes were reaped and the original settings were restored. The rollout still needs a way to change one node's registration while the same collector keeps accepting the reference samples.

The single-collector candidate's first local rehearsal completed rollout in 19.331 seconds and rollback within 15.745 seconds on both clocks. It checked reference freshness, restored the original settings, and reaped all 12 owned processes. A fresh host replay stopped before timing either phase because the two nodes' first checkpoints arrived at different times. It reaped all four processes it started.

The corrected checker retries incomplete startup views within the original deadline. A fresh replay delayed node B and completed rollout within 20.405 seconds and rollback within 12.916 seconds on both clocks. With node B withheld, the checker timed out before either phase and reaped all three test processes. Astra approved the corrected local evidence. Native rollout still needs to verify the agents on both remote nodes.

An independent local replay used the ordinary five-second agent loop and a disposable collector and database. Both roles' two-second leases expired before the next ordinary sample. A separate fixture responder renewed the lease using bodies the collector had already seen. Astra confirmed the local expiry result and found final observation gaps of about 5.9 seconds on both roles, above the retained monitor's 5.5-second limit. The AWS agents still need an authenticated path to obtain a grant for the exact sample before sending it, plus fresh monitor evidence within the accepted interval.

The next local fixture proved the exact body before forwarding it to the collector. A fresh host replay recorded four accepted samples per role, less than 0.31 seconds of pre-ingest delay, and the expected refusal after revocation. Its observation gaps passed the monitor interval, while an earlier replay of the same build preserved a clock jump and a held interval result. Remote peer identity, the installed agent integration, and native OOM qualification remain open.


The first native synthetic challenge exceeded the two-second read deadline on node A during a fresh SSH connection. Node B did not start. The two local SSH processes reaped, the temporary key expired, and the original stopped lab state was verified independently. The next fixture opens a fixed authenticated channel before starting the same two-second challenge clock. Its physical timing and remote cleanup still need proof.


The fixed standing-channel check passed on both retained AWS nodes. Each authenticated challenge was validated 0.203 seconds after dispatch, and each result was recorded 0.219 seconds after dispatch. SSH setup took 2.343 seconds on node A and 2.000 seconds on node B, outside the challenge clock. Both signed remote receipts confirmed the test process exited. Independent verification recorded two local process reaps, temporary SSH key expiry, and release `8892` with all three instances stopped and the original firewall rules restored. The production activation and OOM recovery tests remain open.


The read-only AWS preflight verified eight free registration slots for the five planned scopes, the expected OOM rule, and fresh advancing samples from both agents. Both agents reported kernel log coverage as unavailable. Independent verification recorded release `9544` with the temporary key expired, all three instances stopped, and the original firewall rules restored. The effective agent settings, serving collector and writer, and physical activation and OOM recovery remain open.


On AWS, both ordinary agent processes matched the expected service generation and installed files. Fresh collector samples matched the current boot of each node. Both samples reported unavailable kernel-log coverage and a generic journal failure. The exact cause and the link between uploader session and process remain open. Independent verification recorded release `10156`, 70-second temporary access expiry, all three instances stopped, and the original four ingress rules. OOM pressure and recovery remain unmeasured.
