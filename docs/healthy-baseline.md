# Ticket 16 healthy baseline

The dedicated two-VM lab recorded 3,602.000 seconds on its common host monotonic clock. This run left ticket 16 open. The [remediation rerun](healthy-baseline-remediation.md) records the subsequent measurements.

| Node | CPU upper bound, percent of one core | Agent RSS lower bound from one process, bytes | Sequential agent RSS estimate, bytes | Workload peak RSS, bytes | Durable samples with guards |
| --- | ---: | ---: | ---: | ---: | ---: |
| node-a | 0.903841% | 50,409,472 | 150,859,776 | 23,957,504 | 753 |
| node-b | 0.918827% | 50,376,704 | 151,072,768 | 23,961,600 | 753 |

The durable incident history contained 58 archived records at the opening guard and 58 at the final query. Both nodes had zero new incidents across all eight diagnosis types and zero pre-existing active incidents.

## Acceptance gates

- Both nodes passed the CPU, workload, durable reporting and 15-second stale checks. The main agent process on each node exceeded the 50,000,000-byte service limit in an individual in-window RSS reading.
- Node-a passed the full resource coverage checks. Node-b's accepted revision 4119 had host CPU rates and an available FD watch, alongside an empty CPU process inventory and no FD process observations. Both process sources returned in revision 4120.
- For node-b's fully eligible observations, the upper bound for the next publication fell 0.539 seconds after the preceding observation's 10-second freshness guarantee. Durable reporting and collector freshness passed independently. The evidence establishes the source loss without establishing its cause.

## Measurement

- The worktree base was `c033ce558bfc2c240a69e391b39165a3d290b5db`. Each restored Q35/KVM guest had two vCPUs and 2 GiB of configured RAM. The collector source and the restored agent wheel, installed modules and helpers were checked against their recorded provenance.
- One WSL monotonic interval governed both guests. SSH clock exchanges bracketed guest observations, including the start and end guards. The recording forwarder retained the wire bytes and timed each post-commit acknowledgement. Postgres recorded the corresponding checkpoint revision in the same transaction. The replay matched both identities and payloads.
- Cgroup CPU usage included the main service, its supervisor and short-lived children. The counter endpoints bracketed the common window. The largest individual process RSS reading within each node's measured window establishes its service peak lower bound. The sequential estimate sums each member's smaller RSS across two reads with matching membership and counts shared pages per mapping. The exact simultaneous service peak remains unknown.
- Each workload ran independently as the guest login user. It alternated idle periods, 128 KiB file operations, and two brief 2 MiB bursts. Each guest completed all 720 scheduled iterations. The file operations wrote, synced, read and checked the SHA-256 of a bounded file on the root filesystem. Linux recorded the workload process high-water RSS separately.
- The run explicitly configured I/O collection for the root filesystem and used the restored rules unchanged. The private DNS peer returned the known A record, and the ICMP peer replied on the lab link. Both configured filesystems, host CPU and memory, FD watch, and root block I/O were checked on every eligible observation.
- The hardened service reported denied route attribution and unavailable kernel logs. The five archived OOM cgroups were absent by design. No fixed per-process CPU, FD or I/O workload targets were configured. The scorer records partial supplemental process scans separately from host CPU rule inputs.

## Evidence and replay

The evidence is under `%LOCALAPPDATA%\FleetDoctor\ticket16-healthy`, including `build-result.json`, raw and redacted observations, and SHA-256 inventories. These PowerShell commands work from either checkout. The replay returns exit code 1 for the measured acceptance failures. The scorer self-test returns 0.

```powershell
$fleetDoctorRun = Join-Path $env:LOCALAPPDATA 'FleetDoctor\ticket16-healthy'
$fleetDoctorScorer = Join-Path $fleetDoctorRun 'score.py'
$fleetDoctorRaw = Join-Path $fleetDoctorRun 'raw'
uv run --no-project --offline --python 3.12 python "$fleetDoctorScorer" "$fleetDoctorRaw"
uv run --no-project --offline --python 3.12 python "$fleetDoctorScorer" --self-test
```

Both guests, the recording forwarder, the collector and Postgres were stopped. The restored copies and archived evidence were retained.
