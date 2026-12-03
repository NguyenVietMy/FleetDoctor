# 07: Qualify network delay and loss on AWS

Parent: [Ticket 15](../../fleetdoctor/issues/15-chaos-measurement-validation.md)
Blocked by: [06](06-verify-isolated-agent-handoff-on-aws.md)
Status: ready-for-agent

## What to build

Qualify both network impairment profiles against the lab-owned test path, with each retained node serving as target.

## Acceptance criteria

- [ ] Verify the dedicated path and independently healthy reference. Keep management and collector connectivity healthy.
- [ ] Record diagnosis and recovery for each profile, with verified recovery between profiles. Independently verify exact path restoration and a fresh ordinary agent session.

## Progress

The focused local network and DNS suites passed 95 tests on Windows. The isolated Linux replay passed 174 tests, and the separate non-root run passed the one ownership check skipped in the first Linux run. The live test still depends on ticket 06 and needs the exact AWS test path and a healthy reference.
