# Ticket 17 drafting attempts

The existing `claude-cli` subscription adapter requested `claude-opus-5-5`. The historical planning allowance was $0.20 equivalent per call, or $1.80 for nine calls. Actual billed cost is unknown.

| Attempt | Case | Outcome | Observed model | Input | Cache creation | Cache read | Output | Thinking within output | Provider equivalent |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Disk space exhaustion | Structured draft received / dispatched | claude-opus-5-5 | 2 | 26,599 | 0 | 7,602 | 1,537 | $0.364840 |
| 2 | Inode exhaustion | Structured draft received / dispatched | claude-opus-5-5 | 2 | 24,626 | 2,548 | 7,186 | 1,661 | $0.341246 |
| 3 | CPU saturation | Structured draft received / dispatched | claude-opus-5-5 | 2 | 23,525 | 2,548 | 7,522 | 1,820 | $0.339158 |
| 4 | Device I/O bottleneck | Structured draft received / dispatched | claude-opus-5-5 | 2 | 33,044 | 2,548 | 8,572 | 1,465 | $0.436310 |
| 5 | File descriptor pressure | Structured draft received / dispatched | claude-opus-5-5 | 2 | 22,497 | 2,548 | 6,038 | 1,150 | $0.301254 |
| 6 | Workload OOM | Structured draft received / dispatched | claude-opus-5-5 | 2 | 35,047 | 2,548 | 11,567 | 3,671 | $0.512234 |
| 7 | Network delay | Structured draft received / dispatched | claude-opus-5-5 | 2 | 39,152 | 2,548 | 15,684 | 6,683 | $0.627414 |
| 8 | Network packet loss | Failed / dispatched | claude-opus-5-5 | 2 | 40,114 | 2,548 | 8,218 | 2,103 | $0.485790 |
| 9 | Network packet loss | Structured draft received / dispatched | claude-opus-5-5 | 2 | 392 | 42,270 | 14,392 | 6,353 | $0.299438 |
| 10 | DNS resolution failure | Structured draft received / dispatched | claude-opus-5-5 | 2 | 44,623 | 2,548 | 12,773 | 4,968 | $0.612962 |

The drafter rejected attempt 8 (Network packet loss) during response validation. The reported equivalent remains part of the attempt total.

Pre-dispatch failures: **0**. Dispatched attempts with a provider equivalent: **10**. Dispatched attempts with unknown equivalent: **0**.
The sum of reported equivalents is **$4.320643**. Billing remains unknown without a billing record.
