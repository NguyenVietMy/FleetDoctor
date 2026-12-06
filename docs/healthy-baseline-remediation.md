# Ticket 16 healthy-baseline rerun

On December 6, 2026 UTC, the corrected Linux wheel ran on both restored KVM guests for 3,606 seconds without fault injection. The collector opened zero incidents across all eight rules. The durable incident history held 58 archived incidents at the start and 58 at the end.

## Agent overhead

| Node | CPU upper bound, % of one core | Peak agent RSS upper bound | Workload peak RSS | Guarded samples |
| --- | ---: | ---: | ---: | ---: |
| node-a | 0.6055% | 48,582,656 bytes | 24,076,288 bytes | 767 |
| node-b | 0.5806% | 48,685,056 bytes | 23,965,696 bytes | 767 |

Each agent had to stay below 2% of one logical core on average and below 50,000,000 bytes at peak. The workload ran outside the agent’s service cgroup.

## Observability and coverage

- **node-a** completed 720 iterations (220 idle, 488 light and 12 brief transients). Its wall-time handoff upper bound was 9.3100 s against a strict 10 s limit. The FD check reconciled 12,261 selected process observations, with 1,047 readable and 11,214 explicitly limited. The supplemental inventory was partial in 18 guarded samples.
- **node-b** completed 720 iterations (220 idle, 488 light and 12 brief transients). Its wall-time handoff upper bound was 9.3360 s against a strict 10 s limit. The FD check reconciled 12,296 selected process observations, with 1,049 readable and 11,247 explicitly limited. The supplemental inventory was partial in 17 guarded samples.

The guests had no configured PID targets or active watched processes. The measurements include the unprivileged agent’s route and kernel-log permission limits and absent inactive OOM target cgroups. Active watch targets and privileged kernel-log access require separate coverage.

The recorder obtained 736 paired collector and PostgreSQL clock observations. The original whole-run clock comparator returned **pass**. Windows and WSL independently reproduced both scoring methods.

## Implementation and verification

The native helper now preserves the C locale requested by network probes that parse command output. The installed-wheel regression exercises a localized parent and the fallback through the broker. The preceding wheel ignored that override.

The measured wheel has SHA-256 `72cb57690cf2e3d9363cee7086bd9a7d4ffbff42042e860715e8175304312a1c`. The source patch against `c033ce558bfc2c240a69e391b39165a3d290b5db` has SHA-256 `7ad7731d464a2ae60bd8e2b9214a696b5a029b20a3428d0d7f66ca1a441f86c9`.

On the corrected source, 981 Linux tests passed and 116 were skipped. All 16 installed-wheel tests passed, including the two locale cases. The Docker test image passed 1,074 tests as root (23 skipped) and 977 as nonroot (120 skipped). On Windows, 114 focused tests passed and three were skipped. Ruff, formatting and mypy checks passed. The source and installed binary bindings are recorded in `product-r6-result.json`.

The Linux wheel launches a native controller and one Python collection worker. The controller runs bounded HTTP transfers and short-lived helpers. If the worker stalls or exits, the controller replaces it and preserves the delivery queue, agent session and observation history. The native launcher supplies glibc allocation defaults and respects explicit local overrides. The deployer stages the measured Linux wheel with its SHA-256. Use `--agent-wheel` and `--agent-wheel-sha256` for that path, or `--portable-agent` for a portable build. The collector accepts the same observation and acknowledgement formats. [Build and deployment instructions](aws-lab.md#deploy-and-view)

CPU collection now reserves time for the process scan and preserves partial results when enumeration stops early. FD collection uses the sample’s configured, selected and watched process identities. Route and DNS checks retain distinct permission errors and bounded TCP retry for truncated UDP responses.

The replacement agent shares compiled validation schemas and uses a smaller lossless index for DNS history across worker restarts.

## How the gates were measured

Each KVM guest had two x86-64 vCPUs, 2 GiB of RAM and Ubuntu kernel 6.8.0-147-generic. The ordinary systemd agent and the workload ran in separate processes. Each workload alternated idle periods, small reads and writes, and brief larger bursts. Both guests shared a guarded WSL monotonic interval. CPU covers all processes in the agent service and is expressed as a percentage of one logical core. Workload RSS is independent of service RSS.

A kernel observer on each guest tracked the service cgroup, process and thread lifetimes, and address-space changes across forks and execs. Replay added conservative RSS bounds for processes whose lifetimes could overlap. The result is an upper bound on peak service RSS. The observer was qualified on the pinned guest kernel with overlapping allocations, a high-water allocation before exec, and deliberate event loss. The scorer reconciles guest and host event counts independently.

The wire recorder retained accepted observation bytes and post-commit replies. Replay matched them to database revisions and checked freshness, process identities, and all eight diagnosis rules. The FD check reconciles each configured, selected and watched identity with its observation and validates readable counts and explicit source limitations. Replaying that check against the original run still rejects node B revision 4119.

The collector and database can occupy different Linux time namespaces. Their clock queries were timestamped before send and after receipt in WSL. A read-only timer and a trace of timekeeper adjustments recorded when wall time could change discontinuously. Replay uses the narrower wall-time bound only for handoffs covered by a verified interval. Other handoffs retain the original whole-run allowance. Both scoring methods use the same strict 10-second threshold. The evidence contract was fixed before the run.

The 126-second pilot used the same wheel on both nodes. Its peak RSS upper bounds were 47,792,128 bytes on node A and 47,972,352 on node B.

## Earlier measurements

The [original 3,602-second baseline](healthy-baseline.md) recorded a peak RSS breach on each node and a missing process inventory on node B.

An earlier rerun, hour-02, stopped before its closing guards. The Windows supervisor used a fixed timeout while the WSL measurement clock advanced more slowly. The incomplete attempt is retained separately. The supervisor was corrected to wait for measurement progress and the closing records. The next 3,606-second hour completed with zero new incidents. Its RSS upper bounds of 50,040,832 and 50,061,312 bytes left acceptance indeterminate. The replacement agent then passed CPU and RSS over a full hour on both nodes. That attempt, `hour-04`, retained a failed wall-clock freshness bound on node B. The scorer added a 2.181-second clock allowance to a 7.886-second handoff. The 10.067-second upper bound exceeded the 10-second limit. All 241 collector polls for node B were fresh.

The preceding wheel passed the 3,606-second hour-05 with zero new incidents and both clock methods passing. Its CPU upper bounds were 0.7164% and 0.6686% of one core. Peak RSS was bounded at 48,414,720 and 48,422,912 bytes. Independent review then reproduced the separate locale defect through that installed broker. Its evidence and artifact remain under `lab-attempts/hour-05` and `candidate-r5.json`.

## Evidence and replay

The private evidence root is `%LOCALAPPDATA%\FleetDoctor\ticket16-remediation`. The release record `pilot-release-r6.json` identifies the pinned wheel and source. The pilot and full-hour records are in `lab-attempts/pilot-05` and `lab-attempts/hour-06`. Each attempt retains its launch commands, raw data, checksums and replay outputs. The recorder qualification is in `lab-evidence/rss-witness-method.md`.

After capture, both guest VMs shut down and the run-owned collector, database and forwarding process stopped. The cleanup receipt is `lab-evidence/hour06-final-cleanup.json`. The hour-06 manifest covers 63 raw files and has SHA-256 `09bb036072bfa19c7561ae11f2bd734373212f625d53c798a6fbf4ae0c3131aa`.

```powershell
$run = Join-Path $env:LOCALAPPDATA 'FleetDoctor\ticket16-remediation'
$raw = Join-Path $run 'lab-attempts\hour-06\raw'
$pilot = Join-Path $run 'lab-attempts\pilot-05\raw'
uv run --no-project --offline --python 3.12 python "$run\score.py" --self-test
uv run --no-project --offline --python 3.12 python "$run\lab-tools\test-hour05-clock-proof.py"
uv run --no-project --offline --python 3.12 python "$run\lab-tools\score-r6.py" --pilot "$pilot"
uv run --no-project --offline --python 3.12 python "$run\lab-tools\score-r6.py" "$raw"
uv run --no-project --offline --python 3.12 python "$run\score.py" "$raw"
```
