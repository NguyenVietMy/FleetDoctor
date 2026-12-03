# 03: Qualify I/O on AWS

Parent: [Ticket 15](../../fleetdoctor/issues/15-chaos-measurement-validation.md)
Blocked by: None
Status: ready-for-agent

## What to build

Qualify I/O diagnosis and recovery with each retained node serving as the target.

## Acceptance criteria

- [ ] Verify a dedicated, uniquely owned test mapping and backing device on each node and keep the reference mapping healthy.
- [ ] Record target diagnosis and same-device recovery in both orientations. Independently verify mapping disposal and exact configuration restoration, including after partial setup.

## Progress

Offline acquisition checks agree on the declared device inventory, verify the owned mapping and reject competing loop associations. The laptop rerun passed 156 fixture tests. A fresh Astra inspection accepted the offline checks after 226 tests, including 53 new inspection cases and 17 harness regressions. The native reader, its independent AWS attachment proof, and live recovery in both orientations remain open.

A direct AWS inventory check confirmed each stopped node has one root volume and no non-root volume attached. The next package will independently verify ownership and placement of any dedicated test volume before the guest uses it.

The attachment checks passed 225 tests in the laptop rerun and were independently approved for offline use. They require agreeing cloud and guest evidence for the exact test volume and reject root, shared, stale or unmounted storage. Actual dedicated volume setup and both recovery qualifications remain open.

The corrected volume lifecycle refuses a provider identity change during an active run and refuses an older journal that would reopen provisioning after cleanup. The laptop rerun passed 359 fixture tests, and a fresh Astra inspection approved the corrected lifecycle for offline use.

AWS DryRun reported create permission for the two planned encrypted 1 GiB gp3 requests. The reviewed adapter and independent operation witness passed fixture checks for lost replies and cleanup. Live provisioning still needs an authenticated source that can tie each issued volume ID to its exact create request and corroborate later attachment and deletion results.

The guarded AWS inventory passed 12 read-only checks and verified the two retained roots before and after the read. AWS reported each root's creation time roughly one second after its attachment time. The receipt records both exact observations, and a fresh Astra review verified that the exception applies only to those two existing roots. The next candidate will rehearse creation and cleanup for one dedicated scratch volume before either node uses a test volume.

The protected runner tied one real AWS identity response to the exact approved request, CLI process, and reaped Windows job. Independent detached verification matched the saved receipt. This read-only proof supports the next scratch-volume pilot. Creating, attaching, and removing a dedicated volume and qualifying both I/O orientations remain open.

The AWS pilot created and removed one empty, encrypted 1 GiB gp3 volume. AWS returned the creation time at whole-second precision on create and millisecond precision on readback, so the original cleanup guard stopped. A separately reviewed recovery matched the original creation receipt and both exact timestamp values before deleting the unattached volume. Two cleanup reads and a separate AWS check confirmed the volume was gone, and both retained root volumes matched their original records. Live attachment, owned mapping, and both I/O recovery orientations remain open.

The local bridge held the lab lock across three harmless Windows jobs and verified all processes were reaped. Astra found that changing a supplied readiness digest could still start a fixture job. The next revision must evaluate the evidence under the same lock and bind it to the current journal position before the bridge can be used for an AWS attachment.


A fresh local test verified that the I/O bridge refuses to resume after releasing and reacquiring the lab lock, even when the journal position stays the same. Astra approved the fix for the local fixture. An AWS DryRun for the exact one-role request separately confirmed create permission. The runner held on an unfamiliar AWS CLI response format, and Astra matched the saved response to the original request and owned process. The DryRun left no volume. The next physical step is independently proving creation and deletion of an unattached test volume.


Astra found that losing the terminal record after a create or delete could block all later cleanup, even with the original request or response still available. The AWS create is held while a separate recovery path is built for those cases. The existing account and regional AWS-managed EBS key checks passed. No new volume was created.


The independently reviewed I/O recovery chain passed 100 offline checks. The new reader, unattached recovery chain and prospective create sources are staged in the protected host directories. A separate System32 subprocess verified the exact reader and chain against the original 2,608-file baseline. The protected staging made no AWS requests. The next live step still needs fresh account and key evidence and an exact create review.


The protected I/O controller refused to start before taking the lab lease. It incorrectly rejected eight empty files from the pinned standard Python dependencies. A local diagnostic verified the file hashes and reproduced the failure before any AWS volume action. The fix will preserve the exact checks for the other files.


AWS created the new 1 GiB encrypted scratch volume for node A, and the host verified the exact create intent, provider response, and reaped helper. The following cleanup stopped before opening a delete and released its lease. The AWS login expired in that window. The exact volume still needs current AWS readback, deletion, and separate absence confirmation.

The cleanup-only successor passed 71 offline checks and its protected stage verified all 154 expected files. It starts from the original volume's verified birth and checks that the prior cleanup has no active helpers or delete records. Both browser sign-in attempts timed out. The AWS CLI still reports that its session expired. The cleanup stage has made no AWS requests.

Astra also verified the fallback for a timestamp precision mismatch with 16 offline tests and 68 probes. The fallback requires a newly observed mismatch and a separate exact review under that same cleanup session.

The next browser sign-in succeeded. A fresh AWS read verified that the exact scratch volume was still unattached, both original node disks matched, and all three instances were stopped with the original firewall rules. The cleanup supervisor released its lease before issuing a delete request. Its check for files from the earlier attempt rejected an AWS CLI cache folder. The cache was preserved and checked by metadata only.

The reviewed cache fix recognized that folder. The fresh cleanup paused because AWS reported the creation timestamp at different precisions. Independent review verified that both reports referred to the same volume. AWS acknowledged one deletion, and a separate read-only phase confirmed absence and closed the lease. Two independent AWS reads then confirmed the exact volume was gone. Both original node disks, all three stopped instances, and the original four firewall rules matched. This verifies creation and cleanup of the unattached scratch volume. The I/O workload and recovery still need AWS qualification.
