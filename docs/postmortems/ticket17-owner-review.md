# Ticket 17 owner review

**VietM approved all eight scenarios on December 6, 2026, including both network profiles. This sign-off covers all nine reviewed accounts.**

The evidence is from the first eight accepted Ticket 15 local slots. Slot 7 contains two separate incidents on the same monitored path. The trigger interval starts at the measured trigger mark and the injection interval starts at the measured injection mark. Each reviewed account identifies its endpoint and distinguishes the controller clock from sample and collector times. [Attempt costs](ticket17-attempt-costs.md)

| Slot | Scenario | Reviewed evidence | Trigger / injection | Reported equivalent | Owner decision |
| --- | --- | --- | ---: | ---: | --- |
| 1 | Disk space exhaustion | [Reviewed account](ticket17-01-disk/reviewed-final.md), [draft](ticket17-01-disk/draft.md) | 10.187 / 15.500 s | $0.364840 | Accepted the block-exhaustion account and its writer-attribution limit. |
| 2 | Inode exhaustion | [Reviewed account](ticket17-02-inode/reviewed-final.md), [draft](ticket17-02-inode/draft.md) | 10.453 / 16.766 s | $0.341246 | Accepted the inode diagnosis with block space independently available. |
| 3 | CPU saturation | [Reviewed account](ticket17-03-cpu/reviewed-final.md), [draft](ticket17-03-cpu/draft.md) | 9.339 / 18.686 s | $0.339158 | Accepted the host-level diagnosis and the limit on process attribution. |
| 4 | Device I/O bottleneck | [Reviewed account](ticket17-04-io/reviewed-final.md), [draft](ticket17-04-io/draft.md) | 10.534 / 18.434 s | $0.436310 | Accepted confirmed-idle recovery with completion latency unavailable. |
| 5 | File descriptor pressure | [Reviewed account](ticket17-05-fd/reviewed-final.md), [draft](ticket17-05-fd/draft.md) | 12.187 / 22.688 s | $0.301254 | Accepted the separate wrapper and stock time origins and the leak-attribution limit. |
| 6 | Workload OOM | [Reviewed account](ticket17-06-oom/reviewed-final.md), [draft](ticket17-06-oom/draft.md) | 0.078 / 4.734 s | $0.512234 | Accepted the scoped OOM-kill account and the limit on attributing the victim or memory cap. |
| 7 | Network delay and loss | Delay: [Reviewed account](ticket17-07-network-latency/reviewed-final.md), [draft](ticket17-07-network-latency/draft.md)<br>Loss: [Reviewed account](ticket17-07-network-loss/reviewed-final.md), [draft](ticket17-07-network-loss/draft.md) | Delay: 10.141 / 15.204 s<br>Loss: 9.906 / 15.609 s | Delay: $0.627414<br>Loss: $0.785228 | Accepted both accounts and the profile comparison below. |
| 8 | DNS resolution failure | [Reviewed account](ticket17-08-dns/reviewed-final.md), [draft](ticket17-08-dns/draft.md) | 9.875 / 15.954 s | $0.612962 | Accepted resolver failure with healthy direct IP and exact resolver restoration. |

## Slot 7 profile comparison

Both profiles targeted node-a and used node-b as the reference. The delay incident opened with 250 ms median RTT and zero packet loss. The loss incident opened with three of three packets lost and no median RTT. Both profiles had owned cleanup and three fresh zero-loss confirmations below the recovery threshold. The paired score uses the slower trigger-to-diagnosis interval, 10.141 s.

[Delay incident](ticket17-07-network-latency/reviewed-final.md) · [Loss incident](ticket17-07-network-loss/reviewed-final.md)

## Author sign-off

VietM confirmed approval in this conversation on December 6, 2026. The archived accounts and review receipts preserve their status at the time of agent review. The hashes below identify the exact accounts covered by this later approval.

| Accepted account | SHA-256 of reviewed-final.md |
| --- | --- |
| [ticket17-01-disk](ticket17-01-disk/reviewed-final.md) | `5ac9165f67779d239842e99fcc895ac233ae974c2949d536176d789543f16040` |
| [ticket17-02-inode](ticket17-02-inode/reviewed-final.md) | `6a530f2ebd9bbae640bc713124b5cdaf9fe49b1eddc92d1a813fc58c74217b94` |
| [ticket17-03-cpu](ticket17-03-cpu/reviewed-final.md) | `50dd28b9b37053eaba4170d9c783be3d7ad3f5c5c4ce67d766d6c7f493e44cfe` |
| [ticket17-04-io](ticket17-04-io/reviewed-final.md) | `58cad5e9360d0d35dc1b5bbab933e38cca970cd23e3944a7cdce38301b4b6f77` |
| [ticket17-05-fd](ticket17-05-fd/reviewed-final.md) | `6e6fca9e9629e835409f49a751daadf2619f59f5cdfceee6bca604970a6d06cd` |
| [ticket17-06-oom](ticket17-06-oom/reviewed-final.md) | `4cfda86391728e50bbf3de410f19399550336b78ba7b354f326b0fb28efb66c5` |
| [ticket17-07-network-latency](ticket17-07-network-latency/reviewed-final.md) | `38ef093049dc08f44fdc40a97cca86e03e3e891fcddb76a1c5805afa3e32baee` |
| [ticket17-07-network-loss](ticket17-07-network-loss/reviewed-final.md) | `1be0dd6d63397311dec54bfebcefcc05b8b793816f8847e6989fd6a962a76fdb` |
| [ticket17-08-dns](ticket17-08-dns/reviewed-final.md) | `cf6c425f758ce9679ad71667155c18806eb1150d3b2b3d1965482a0ad9a4871d` |
