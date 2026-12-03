# 08: Qualify DNS failure on AWS

Parent: [Ticket 15](../../fleetdoctor/issues/15-chaos-measurement-validation.md)
Blocked by: [06](06-verify-isolated-agent-handoff-on-aws.md)
Status: ready-for-agent

## What to build

Qualify a resolver failure and recovery inside the isolated test scope in both target orientations.

## Acceptance criteria

- [ ] Verify the lab-owned test resolver, healthy numeric control, protected collector route, and independent reference telemetry.
- [ ] Record correct diagnosis and recovery for the same scoped producer. Independently verify exact resolver restoration and a fresh ordinary agent session.

## Progress

The focused local DNS and network suites passed 95 tests on Windows and 174 tests in an isolated Linux namespace. The live test still depends on ticket 06 and needs the isolated resolver and direct-IP control on AWS.
