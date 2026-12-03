# Ticket 15 local ingestion relay

The lab override runs the stock collector and PostgreSQL on the project network. It removes the collector's host publication and publishes the relay at `127.0.0.1:18080`. The QEMU user-network URL is `http://10.0.2.2:18080`. Guest HTTP serves `POST /ingest` and `GET /nodes/{node}/fd-watch`. Host control uses `docker compose exec` to reach a Unix socket inside the relay container. The socket directory is private to the container user and the socket has mode `0600`. Keep Docker access on the host.

Use a private Compose env file outside the checkout with the existing collector and PostgreSQL settings. Keep `FLEETDOCTOR_NODE_TOKENS` as the collector's node-to-token JSON object. Add `FLEETDOCTOR_LAB_PRODUCER_TOKENS` with the same two node IDs, each mapped to an object with `ordinary` and `temporary` token strings. Use six distinct credentials, each 32 to 256 printable ASCII characters without spaces. Set each guest's `FLEETDOCTOR_COLLECTOR_URL` to `http://10.0.2.2:18080` and provide only that guest's selected producer credential through the service's `ingest-token`. The relay replaces that bearer with the node's private collector bearer and forwards the stock agent body and `checkpoints-v1` negotiation. Keep env files, raw container inspection output and tokens out of retained evidence.

## Launch and check the bind

From the relay checkout, use PowerShell. Set `$EnvFile` to the private lab file. Use the exact project from the ownership manifest. Confirm the existing project, its collector and PostgreSQL volume belong to this lab before applying the override.

```powershell
$EnvFile = 'C:/Users/VietM/AppData/Local/FleetDoctor/ticket15-local-20261129/relay.env'
function Invoke-LabCompose {
    $input | docker --context desktop-linux compose -p fleetdoctor-local-20261129 --env-file $EnvFile -f compose.yaml -f compose.lab-relay.yaml @args
    if ($LASTEXITCODE) { throw "Lab Compose command failed ($LASTEXITCODE)" }
}
function Invoke-RelayControl {
    $input | Invoke-LabCompose exec -T relay /app/.venv/bin/python /lab/lab_ingest_relay.py @args
}
Invoke-LabCompose config --quiet
Invoke-LabCompose up -d --build --wait collector relay
Invoke-LabCompose ps collector postgres relay
Invoke-LabCompose port relay 8000
```

Check that `ps` shows a host port only for the relay and `port relay 8000` prints `127.0.0.1:18080`. When replacing a directly published collector, verify the previous container generation has exited. Read collector APIs from inside its container using `http://127.0.0.1:8000`. From each guest verify the relay route with the enrolled credential and verify that admin HTTP is unavailable and the stock collector has no direct guest route. The relay starts both lanes closed on every process start.

## Read the durable checkpoint

Use the database query below from the host after the lane is closed and its in-flight count is zero. The command returns a single JSON object with the revision and latest identity, or JSON `null` for an absent row. It reads only the enrolled node's durable checkpoint.

```powershell
function Read-LabCheckpoint([string]$Node) {
    @'
SELECT COALESCE((
    SELECT jsonb_build_object(
        'revision', revision,
        'identity', (
            SELECT jsonb_object_agg(key, value)
            FROM jsonb_each(record -> 'latest')
            WHERE key IN ('node_id', 'boot_id', 'agent_session_id', 'sequence', 'observed_at')
        )
    )
    FROM ingestion_checkpoints WHERE node_id = :'node'
), 'null'::jsonb);
'@ | Invoke-LabCompose exec -T postgres psql -X -qAt -U fleetdoctor -d fleetdoctor -v ON_ERROR_STOP=1 -v "node=$Node"
}
```

## Control one node

Substitute the enrolled ID for `node-a`. At first enrollment, use `status` to get the current fence, verify that no requests from an earlier collector or relay generation can still write, then read the checkpoint and use `recover` to open ordinary reporting. Repeat for the other node. Record the actual quiescence evidence in the lab trial record and supply its reference in `--quiescence`.

```powershell
$Node = 'node-a'
$State = Invoke-RelayControl status $Node | ConvertFrom-Json
$Checkpoint = Read-LabCheckpoint $Node
$Checkpoint | Invoke-RelayControl recover $Node --fence $State.fence --quiescence 'REPLACE WITH THE VERIFIED QUIESCENCE EVIDENCE REFERENCE'
```

For a normal switch, close and drain the target lane. Keep the reference lane open. Complete the target's service configuration change while its lane is closed. Read the target's durable checkpoint after the drain. The relay checks the revision and identity against its definitive outcomes before admitting the selected producer.

```powershell
Invoke-RelayControl close $Node
$Drained = Invoke-RelayControl drain $Node | ConvertFrom-Json
$Checkpoint = Read-LabCheckpoint $Node
$Checkpoint | Invoke-RelayControl open $Node temporary --fence $Drained.fence
```

Use the same sequence with `ordinary` after restoring the original guest service configuration. A fence is available only when a lane is closed and all live requests have ended. The drain command waits up to three seconds and exits nonzero while requests remain outstanding or a hold exists. Its status reports `in_flight`, `outstanding`, pending and uncertain request IDs and identities, definitive outcome counts, and the expected checkpoint. Save this status before recovering. An in-flight request keeps its admission after a guest disconnect. A collector exchange has a five-second deadline. A lost response, malformed acknowledgement or possible post-commit error closes the affected lane. Bounded collector replies are forwarded, with invalid success replies returned as a retryable 502.

## Recover and clean up

If the controller exits, use the same private commands from a fresh host shell. Close the target, drain it and restore its original guest service configuration. After a definitive drain, read the checkpoint and use `open ... ordinary`. This path keeps the reference reporting during the recovery trial.

For an uncertainty or process-start hold, leave admission closed. A checkpoint read alone cannot show that an earlier upstream request has stopped. Obtain independent evidence that every earlier upstream attempt has ended, then take the database snapshot and use the current fence with `recover`. The host operator vouches for the quiescence evidence. The relay opens ordinary only. When recovery shows extra revisions, eligible unresolved requests must account for those revisions. The exact latest identity may be the newest definitive acceptance or a newer unresolved request. A process reset discards in-memory counters and requires fresh evidence for both nodes. Save any available prior relay status with the failed trial.

If upstream quiescence cannot be shown for only the affected node, pause the trial, close both lanes and verify that `in_flight` is zero on both. Stop the exact project collector with `Invoke-LabCompose stop --timeout 30 collector` and verify that the previous generation exited. PostgreSQL stays up for checkpoint reads. Restore ordinary configuration, read and record each checkpoint, then use `Invoke-LabCompose up -d --wait collector`. Reopen with fresh fences and checkpoint evidence, using `recover` for held lanes and `open ... ordinary` for settled lanes. This fallback suspends reference ingestion and counts as a failed handoff trial. Verify fresh ordinary samples from both nodes before resuming.

At cleanup, close the two lanes and retain the final relay status and checkpoint evidence. Stop the relay with `Invoke-LabCompose stop relay`. For a full lab teardown, gracefully stop the named guest agents and VMs under the ownership manifest and use `Invoke-LabCompose down` to remove the project's containers and network. Preserve the database volume, guest disks and retained evidence for resumption.

## Fixture and later live proof

Run `uv run --all-extras pytest -q tests/test_lab_ingest_relay.py`. The fixtures use the stock collector app and its in-memory store. They hold the target response after its checkpoint is recorded, let the reference advance, reject wrong producers and verify definitive drain and fail-closed recovery. Linux also exercises the real private socket after an abandoned drain command.

The later live gate uses both KVM orientations and the stock PostgreSQL collector. Verify guest reachability and ingress exclusivity, a handoff with an outstanding target request, and a separate controller-interruption trial with uninterrupted reference cadence. Retain the final durable checkpoint at each switch. Verify the unchanged target boot with distinct temporary and fresh ordinary sessions, reference boot and session continuity, and restored service, resolver, and route state. Require fresh samples from both guests and establish the new DNS baseline before the live network and DNS scenarios.
