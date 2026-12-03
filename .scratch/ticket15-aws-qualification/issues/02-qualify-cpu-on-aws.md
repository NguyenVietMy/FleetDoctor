# 02: Qualify CPU on AWS

Parent: [Ticket 15](../../fleetdoctor/issues/15-chaos-measurement-validation.md)
Blocked by: [01](01-fix-aws-collector-probe.md)
Status: done

## What to build

Run one supervised CPU qualification in each orientation on the retained lab.

## Acceptance criteria

- [x] Use the verified CPU helper and a bounded workload owned by the target node with a healthy reference node.
- [x] Record the correct diagnosis and independently verify same-incident recovery from fresh target samples, exact unit cleanup, and restoration after each run.

## Progress

The supervised node-a attempt stopped at temporary helper setup before any CPU pressure. The independent readback verified that the temporary bundle was absent, SSH access expired, and the lab was restored.

Ticket 01 verified that both nodes use the same older helper. Both AWS qualifications used the reviewed frozen helper in a temporary test bundle. Diagnosis arrived in 9.797 seconds with node-a as target and 9.912 seconds with node-b as target. Independent readback in each run confirmed healthy reference telemetry, resolution of the same incident after three fresh target samples, exact CPU unit and cgroup removal, and removal of both bundles.

Each run verified that all temporary SSH sends expired and all three instances stopped with the original ingress rules restored. The canonical qualification markers are 5841 and 6087. Official runs completed: 0 of 40.
