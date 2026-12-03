# 01: Fix the AWS collector probe

Parent: [Ticket 15](../../fleetdoctor/issues/15-chaos-measurement-validation.md)
Blocked by: None
Status: done

## What to build

Restore a bounded read-only probe of the retained lab. Use the collector access path proven in the disk and inode qualifications where it meets the current trust contract. Verify the installed CPU helper on both nodes.

## Acceptance criteria

- [x] Identify SSH transport, HTTP status or response framing, JSON decoding, and collector health failures separately. Keep credentials and response bodies out of diagnostic logs.
- [x] Verify fresh ordinary samples from both nodes on AWS and record the installed CPU helper digest against the frozen source for each node.
- [x] Retain the failed predecessor evidence and independently verify the original stopped state, protected ingress, and temporary access expiry after the attempt.

## Progress

The AWS probe released at sequence 5088 read the configuration and twelve successful `/nodes` responses. It verified four consecutive fresh, healthy samples from each node. The first CPU helper read failed after AWS accepted temporary SSH access for node-a. The guest transport produced a generic error.

The subsequent probe released at sequence 5319. AWS accepted the temporary monitor key, but the monitor tunnel failed to open before either helper read. The lab returned to the stopped baseline.

The final read-only probe released at sequence 5591 after verifying both helper digests and correlating four consecutive healthy samples per node to the same boots. Both nodes use the older helper `0144b0f6…`. The frozen source is `c627b14a…`. The independent checks verified three temporary key sends expired, two checksum jobs and the monitor tunnel were reaped, and all three instances stopped with the four original ingress rules restored. CPU workload qualification continues in [02](02-qualify-cpu-on-aws.md).
