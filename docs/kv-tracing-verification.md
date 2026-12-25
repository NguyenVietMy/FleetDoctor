# Ticket 18 KV tracing verification

**Technical verification complete (three of three criteria met).** The December 23, 2026
recovery enabled an offline audit of the original AWS workload and three historical WSL runs.
The recovered artifacts support all 64 semantic PUT/GET results, the representative traced
flows, and the published AWS and local-build2 numeric metric ranges. Full-phase packet
coverage is unmet in all four runs. Owner sign-off is pending.

## Acceptance criteria

The [FleetDoctor PRD](../FleetDoctor%20PRD.md#functional-requirements) calls for a
"representative read/write flow." The [Ticket 18 checklist](../.scratch/fleetdoctor/issues/18-kv-tracing-verification.md)
asks whether the timestamped captures are usable and "support the cited flow," with
corresponding FleetDoctor metric ranges. Packet verification applies to that cited flow.
The workload result check covers all 64 pairs.

| [Ticket 18 criterion](../.scratch/fleetdoctor/issues/18-kv-tracing-verification.md) | Verdict |
| --- | --- |
| Successful read/write outputs, revision, topology, placement, setup and cleanup | **Met.** All 16 AWS pairs and 48 local pairs passed raw reply checks. The frozen archive, ordered localhost peer commands, owned identities, listener checks, gate, reference observations, clean controller shutdown, and retained follow-up restoration and port-bind receipts agree. |
| Usable timestamped strace and tcpdump supporting the cited flow and FleetDoctor ranges | **Met.** The timestamped AWS and local-build2 first-pair evidence corroborates the leader PUT, replication, PUT reply, GET request and GET reply. The syscall traces show the leader and follower writes and syncs, and the corresponding FleetDoctor ranges reproduce. |
| Review excerpts, claims, tool/workload metadata and tracing limitations | **Met.** The corrected probe description matches all 12 ordinary AWS phase samples. Missing historical records and the unmet full-phase coverage are documented below. |

## Recovery and provenance

The prior December 8 custody search found no primary bundles. The supplied recovery ZIP
`ticket13-recovery-20261223.zip` (SHA-256
`e899ce10fbc98abc9a5f7cead2b84eefa92b71e7078535c55aa9904572ff913f`) contains 300 files,
including its 299-entry SHA-256 inventory. Every indexed member matched after rehashing and
the ZIP CRC check passed. Both native AWS TAR exports agree file-for-file, including their
native manifest. The coordinator's differently serialized manifest parses to the same object.
Twenty-one of the 29 published SHA-256 pins match actual recovered file bytes, including all
four manifest hashes in the [ledger](task13-evidence.md). The remaining eight identify fix1/fix2
code and tests, the historical source snapshot, the configuration backup and the two native
binaries. Their identities are retained in hash-bound receipts. Those individual byte payloads
are absent from the recovery.
The two pinned PCAPs, AWS/local-build2 decodes, observations, local-build2 direct samples,
fixed histories and published semantic/restoration audits match their recorded SHA-256 values.
The recovered source archive `dkv-source-a22cf751.tar` matches
`2a024a69840f1ece82b92be448c9431113ca663c1126b89bd5a9a7e04fb5fd36`, including its Git archive
revision tag `a22cf751799cf0f44a6bfe7a168c78a0ea6e52fb` and all 81 source-file inventory hashes.
The fix3 controller matches Git at the audit base `ac771c8c53a2a13a7861f283ce75b8e4ba36063d`.

## Workload, placement and lifecycle

- The AWS native manifest `b35c52a7ccecdd6ca0101e42c0fe2560bb76e8fb49ca24f77f6f4944b75ed23a`
  binds run `aws-ticket13-20261111T033338Z`. All three node commands list ports 9101, 9102 and
  9103 in order, with loopback listeners on node-a. The three PID/start-time identities
  (2351/6656, 2352/6658, 2353/6659) have UID 993 and stable listener ownership at the startup,
  post-gate and pre-traced checks. Node2 is leader in term 1 at the four STATUS snapshots.
- The 23 prelaunch and postrun runtime hash-list entries agree, including the native binary
  pins in the ledger, the controller and KV archive. All 19 installed module hashes on each
  of the three roles match the historical Ticket 13 Git source with deployed CRLF bytes.
  The prelaunch audit records 5,201 protected entries and three interpreter symlinks.
  Both nested AWS exports also contain matching backup metadata, scoped configuration
  receipts (all three CPU/I/O PIDs and mount /), restoration records and a post-stage
  runtime audit. The original config bytes are absent.
- The readiness digest matches the released gate. Ordinary target samples 2 and 3 have
  complete intended PID/start-time CPU/RSS/FD/I/O observations before the first phase.
  Node-b is fresh with zero active incidents at all 24 operator polls.
- The paired workload JSONL logs and manifests agree for four runs, eight pairs per phase.
  The audit checked unique request IDs and keys, ordered client arguments, zero exit codes,
  exact commit replies and request-ID stderr, and exact GET values including the newline.
  All three native Raft logs in both AWS exports also contain each of the 16 keys, values and
  binary request IDs. The untraced/traced AWS UTC windows reproduce 15.450570/15.858736 s
  elapsed (wall versus monotonic spans differ by 19/21 microseconds).
- The manifest records deliberate SIGINT capture stops without escalation, clean owned
  cleanup, disarmed watchdog and port release. The initial AWS restore receipt reports the
  configuration hash and active service restored at 03:35:57.105774 UTC. Its operator result
  remains failed. The pinned independent follow-up audit confirms matching configuration
  bytes/metadata, service properties, original active state, changed boot and independently
  bindable ports. The raw post-restore observations show five consecutive fresh healthy
  sequences per host over about 20 seconds of sample timestamps. The final receipt records
  shutdown at 03:43:29.050135 UTC, without a second workload.
- Local-build3/4 postrun audits corroborate dead owned identities, independently bindable
  ports, 23 unchanged staged hashes and 1,965 protected runtime entries. The three local
  controller receipts preserve the respective fix1/fix2/fix3 hashes and WSL scope.

## Trace and packet results

The audit independently parsed all 30,481 little-endian Ethernet PCAP records and checked
record bounds, original/captured sizes, Unix timestamps, loopback IPv4/TCP addresses, ports,
payload lengths and correspondence with the retained numeric decode (UTC for AWS, EST for
WSL). The capture and trace diagnostics reproduce the following counts. All tcpdump logs
report zero kernel drops, every recorded packet has equal captured/original length, all four
runs stay below their packet limit, and all 76 strace files are present.

| Bundle | PCAP records / bytes | Successful timestamped syscall lines / trace bytes |
| --- | --- | --- |
| aws-live1 | 7,590 / 697,463 | 5,510 / 1,141,476 |
| local-build2 | 7,695 / 707,450 | 5,545 / 1,160,794 |
| local-build3 | 7,520 / 690,999 | 5,661 / 1,187,400 |
| local-build4 | 7,676 / 704,555 | 5,734 / 1,198,936 |

Fresh WSL tcpdump decodes of all four PCAPs match both the retained native numeric decode
and the separately retained independent decode byte-for-byte, including
`local-build3-independent-decode.log`. The results establish structurally valid captures.
Reassembling contiguous TCP sequence ranges independently and matching the actual strace
payloads, request IDs, addresses and times exposes missing tails.

| Bundle | Last captured packet (UTC) | Final traced pair (index 7), missing from PCAP |
| --- | --- | --- |
| aws-live1 | 03:35:53.501737 | GET reply at syscall epoch 1794368153.505742 |
| local-build2 | 18:40:52.833496 | GET reply at epoch 1794249652.835957 |
| local-build3 | 19:25:25.160320 | Leader PUT, GET and GET reply (PUT send 1794252325.379451, GET reply 1794252325.554505) |
| local-build4 | 20:40:50.733896 | Leader PUT, GET and GET reply (PUT send 1794256850.853584, GET reply 1794256851.027135) |

The dates are November 11 UTC for AWS and November 9 UTC for WSL. For indices 0-6, the
leader PUT, GET and GET reply payloads are present in each capture. For index 7, the AWS and
local-build2 PUT and GET request payloads are present. Their GET reply payloads are absent
even after checking the full streams. All four final GET traces contain the exact value and
a zero exit. **Full-phase packet coverage is unmet** in all four runs under the
investigation's historical
[partial-capture rule](distributedkvstore-investigation.md#local-attempts-and-capture-verdict).
The zero-drop reports and deliberate stops leave the cause of the missing tail unresolved.

The investigation's [AWS first-pair anchors](distributedkvstore-investigation.md#one-traced-write-and-read)
match the original client, leader and follower strace lines and packet decode lines 141-144.
The client routes from port 9101 to 9102, the leader receives the matching request at
1794368137.755136, writes 110 bytes at offset 951 at 1794368137.755250 and completes a successful
sync in 0.002212 s. Both followers write and sync, and the leader reply precedes the subsequent
GET value at 1794368137.888369. The [local-build2 first-pair anchors](distributedkvstore-investigation.md#first-traced-put)
also match, including epochs 1794249636.812031/1794249636.812267 and the two 180-byte replication
payloads at decode lines 193/200. The archived source actually contains the cited write,
replication, persistence, apply/reply and read-barrier paths
(`src/raft_server.cpp:281-307,408-521`, `src/raft_leader.cpp:86-106`,
`src/persistent_log.cpp:187-222`, and the read-barrier/majority checks in `src/raft_node.cpp`).
The GET traces support the source's read-barrier interpretation. Power-loss durability and
an exhaustive absence of GET storage calls are beyond the observed flow.

## Metric verification

All numeric ranges in the [AWS table and accompanying text](distributedkvstore-investigation.md#ordinary-deployed-measurements)
and [local-build2 table](distributedkvstore-investigation.md#direct-fleetdoctor-observations)
reproduce at the stated precision. The audit joined CPU/RSS/FD and process-I/O by PID/start
time, mount and device, deduplicated ordinary samples by agent session/sequence, and grouped
by recorded UTC phase boundaries. The ordinary AWS sequences are target 4-6/7-9 and
reference 17-19/20-22, with three samples per host per phase. The native direct sampler has
11 records, three per phase. Each WSL bundle has seven records. Local-build2 includes its
untraced baseline plus three further untraced and three traced records, retaining null
baseline rates. Local-build3/4 have a startup baseline outside the phases and three per phase.

- AWS process CPU, exact RSS and FD counts, physical read/write counters and rates,
  `nvme0n1p1` latency/outstanding I/O, and both hosts' zero TCP retransmission rates agree.
  Node-a busy CPU is 3.116-5.195% untraced and 8.167-11.607% traced. Node-b is
  0.301-0.500% and 0.400-0.500%. The first target rate intervals cross their phase starts
  (about 03:35:18.5-23.5 and 03:35:33.5-38.5 UTC).
- The fixed-query history contains 9/10/10/9/9 node-a points for CPU, memory, FD,
  device read/write and 13/13/13/0/0 node-b points. All corresponding workload samples
  match the later five-second query points, with CPU percent converted to ratio and
  FD count taken from the observation with highest pressure ratio (13 during the window).
  The history extends beyond the retained ordinary poll window. Those extra points have
  no corresponding ordinary observation in this recovery. Node-b I/O is disabled/unconfigured
  and its two empty series are expected.
- Local-build2 host CPU, available memory, node2 CPU/RSS/FD, cumulative physical writes
  and write rates, shared `sdd` (8:48, mount /) read/write rates and completion latency,
  and host TCP counters/rates all agree. The first traced sample at 18:40:40.982399 UTC
  summarizes a rate interval beginning around 18:40:35.98, before the traced phase.
  WSL and AWS controller direct sampling leave the active probe unconfigured. The ordinary
  deployed AWS samples on **both** hosts have probe status `available`,
  a configured common target, three sends and three replies per sample and unavailable
  route information (`route_netlink_denied`). The corrected
  [ordinary deployed measurements](distributedkvstore-investigation.md#ordinary-deployed-measurements)
  describe this host-path probe.

The peers share CPU, page cache, device and loopback, and host/interface observations cover
other activity. RSS and host available memory are distinct. Counts, cumulative bytes and
rates retain their own units. The elapsed pair also includes pacing and tracing effects.
The evidence supports the descriptive shared-host investigation within the recorded phases.

## Metadata, remaining evidence and disposition

The WSL manifest and preflight tool output corroborate Linux 6.6.87.2, Python 3.14.4,
strace 6.19, tcpdump 4.99.6 and libpcap 1.10.6, with the retained EST offset. The AWS
manifest records AL2023 kernel 6.18.51-120.163.amzn2023.x86_64, Python 3.11.16
(built with GCC 11.5.0), glibc 2.34, strace 6.12, tcpdump 4.99.1 and libpcap 1.10.7.
Both nested AWS `aws-evidence.tar.gz` exports contain the same 2,297-byte
`native-toolchain.log` (audit-computed SHA-256
`16dd49e0961ebd2bb65c6f6f098f48e84d502520e49cf96ed75550e5a46af71d`).
The 02:48:27 UTC record independently corroborates the native kernel, g++ 11.5.0,
CMake 3.22.2, GNU libc ldd 2.34, strace, tcpdump and libpcap versions. It includes
two native dynamic-linkage listings and the exact client, node and source archive
hashes, which match the manifest and the prelaunch/postrun runtime inventories.
The compile/configure command transcripts, standalone binary and configuration backup
bytes, upstream-ahead comparison, original AWS startup-failure logs, local-build1
raw attempt, and private store exports are absent from this recovery. Their published
details remain historical claims or receipt-level evidence. The original failed AWS
operator receipt, subsequent passing restoration/health receipt, retained prerequisite
records and protected-runtime audits are present. Local-build1's earlier 7,000-packet
ceiling remains the reported failed/partial attempt. Local-build3/4 were ungated protected
runs with deliberate stops. Timer expiry, injected signals and rendered dashboards
remain outside the live evidence.

Original PCAPs containing the missing final-pair exchanges would allow reassessment
of full-phase coverage. The [Ticket 13 evidence ledger](task13-evidence.md) records the original
artifact pins and run classifications. Owner sign-off on Ticket 18 is pending.

The replay scripts, hash inventory, raw comparison results and independent host proof
are retained externally with the recovered archive. The tracked report contains logical
artifact identifiers and audit findings only.
