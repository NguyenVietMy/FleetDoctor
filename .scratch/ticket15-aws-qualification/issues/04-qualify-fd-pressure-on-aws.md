# 04: Qualify file-descriptor pressure on AWS

Parent: [Ticket 15](../../fleetdoctor/issues/15-chaos-measurement-validation.md)
Blocked by: None
Status: ready-for-agent

## What to build

Qualify bounded file-descriptor pressure and recovery using one prepared test worker on each target in turn.

## Acceptance criteria

- [ ] Register only the exact prepared worker on the target and verify that the reference node keeps reporting healthy samples.
- [ ] Record diagnosis and release recovery for the same process. Independently verify worker cleanup and restoration of the original target configuration.

## Progress

Offline checks bind registration to the exact prepared worker and watchdog, and independently verify process identity before accepting the configuration change. The laptop rerun passed 28 Linux fixture tests. A fresh Astra inspection accepted the offline checks after 74 tests, including six additional cases for changes during readback. Native service execution, AWS process identity and recovery remain open.

A separate local Linux proof fed actual kernel records from two owned fixture children into the verifier. It accepted the live child records, rejected the watchdog’s exited state, and reaped both children. Fresh Astra inspection accepted the local proof. The AWS guest service and live recovery still need qualification.

The service preflight passed 62 local cases for unit identity, configuration provenance and available PID capacity. The guest adapter passed 74 supplied Windows and Linux cases. Fresh Astra inspections approved both for offline use. The frozen agent supplies no activation record tying the on-disk selection to the running process.

The AWS probe verified that both nodes run the exact `systemctl` binary from the Amazon-signed `systemd-252.23-14.amzn2023.x86_64` package. Both reads observed service account UID `993`, and same-boot monitor samples confirmed healthy agents. The run verified SSH key expiry, stopped all three instances and restored the original four firewall rules. The live capability check still needs to verify the service identity and existing permission for the exact read command before reading protected settings.

Independent inspection held a proposed sudo policy probe because the unprivileged parent could not guarantee termination of a hung sudo process. The revised probe ran without sudo and verified both nodes’ installed Python and `timeout` against Amazon-signed package contents.

The follow-up AWS probe verified that both installed service files exactly match the frozen CRLF checkout. It matched the running services and healthy monitor samples on both nodes. Both guest observations reported UID `993`. The independent verification recorded release `7042` after SSH key expiry and restoration of the stopped baseline and original firewall rules. Protected settings, activation, and file-descriptor pressure and recovery remain open.

Both AWS guests also reported cgroup v2, a delegated user manager, and the expected Amazon-signed `systemd-run` binary. Independent verification recorded release `7268` after SSH key expiry and restoration of the same stopped baseline.

A read-only follow-up authenticated both user managers. Each manager had five file-backed objects outside the signed inventory. The read grouped executable and data mappings together and could not confirm the applicable policy for the proposed temporary unit. Independent verification recorded release `7520`, SSH key expiry, all three instances stopped, and the original firewall rules restored. The next read distinguishes the mapping types and checks why the launch policy was held.

The narrower AWS read found two executable objects on each node among the five unknown mappings. It identified `libbpf.so.1` as a candidate for one executable on each node and traced the policy hold to a directory symlink. Independent verification recorded release `7999` after temporary SSH key expiry and confirmed all three instances stopped with the original firewall rules. The remaining executable, the installed identity of the library, and the exact symlink policy still need verification.


A fresh AWS read identified the stock systemd directory alias on both nodes and verified that the planned unit names were absent. Node A had five additional file mappings. Two were executable, with public names matching libelf and libbpf, and three were data only. The check used metadata, so the installed library bytes still need verification. Node B's mappings changed during its read, so its runtime result remains open. Independent verification recorded release `8672`, including temporary SSH key expiry, all three instances stopped, and the original four firewall rules. No FD pressure was applied.


The signed runtime read passed on both AWS nodes. Each had 28 executable backing files whose bytes matched the signed Amazon Linux packages. Both had stable mappings, zero unknown executable files, and a matching installed `systemd-run`. Independent verification recorded release `9162` with all three instances stopped and the original firewall rules restored. The manager environment, starting and cleaning up a transient unit, and both FD recovery orientations remain open.


A read-only AWS check found an execution-capable private runtime directory on each node. The queried external executor path was absent on both. The signed runtime and unit-policy checks passed again. Independent verification recorded release `9774` with all three instances stopped, the temporary keys expired, and the original firewall rules restored. Starting and cleaning up a harmless transient unit still requires proof of the manager’s actual launch path and safe delivery of the fixed executable.


Independent review reproduced and verified the fix for the read-only descriptor negotiation wrapper. It now preserves the default for the unit selector when it creates the peer reader. The local replay exercised wrong-peer rejection, boot drift, timeout, refusal and socket cleanup. AWS still needs to prove the real manager accepts the negotiation and can safely run and remove the canary.


On node A, the ordinary systemd manager authenticated and negotiated Unix file-descriptor transfer. The 28 expected signed executable files matched. Independent verification recorded release `10364`, temporary access expiry after 70 seconds, all three AWS instances stopped, and the original four ingress rules. The canary and FD pressure recovery still need live verification.

Astra verified the offline reply decoder and pipe reader with 53 wire cases, 260 truncated prefixes, 14 Linux pipe cases, and 11 additional checks. The reader requires the exact marker followed by EOF. Live descriptor delivery and teardown still need their own evidence.
