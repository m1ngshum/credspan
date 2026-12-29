# Your first membership credential

Use the [local sandbox setup](getting-started.md) through API startup, then run the SDK example from the checkout root. It creates a synthetic membership, delivers it to an independent wallet, and checks the verifier's decision before and after revocation.

```mermaid
flowchart LR
  Issuer["Issuer · Credspan API"] -->|Issues a signed membership| Wallet["Holder · walt.id wallet"]
  Verifier["Verifier · Credspan API"] -->|Requests memberId| Wallet
  Wallet -->|Presents proof with memberId| Verifier
```

The issuer signs the claims, the holder stores the credential and presents selected claims, and the verifier evaluates proof, trust, expiry and status. Credspan runs both issuer and verifier roles in the same API. The wallet runs as its own service.

## Run the SDK example

Paste this entire block in a POSIX-compatible shell. The existing operations helper starts the wallet in the same Compose project and discovers its assigned loopback port. The bounded retry only polls the wallet's read-only liveness endpoint. The block stops on failure and keeps the connection variables scoped to the example.

The liveness check retries silently during startup. It requires curl to succeed with a final HTTP 2xx response. A redirect stops the block before doctor or issuance. See [troubleshooting](#troubleshooting) if the block exits with an error.

```sh
(
set -eu
wallet_endpoint=$(node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import { compose, load, withLock } from './ops/local.mjs';

const project = await load('./ops/local-state');
await withLock(project, 'start', async () => {
  compose(project, ['--profile', 'holder', 'up', '-d', '--wait', 'wallet']);
  const endpoint = compose(project, ['--profile', 'holder', 'port', 'wallet', '7006']);
  assert.match(endpoint, /^127\.0\.0\.1:[0-9]+$/, 'Expected a loopback wallet endpoint');
  console.log(endpoint);
});
JS
)
wallet_status=$(curl --disable --noproxy '*' --fail --silent --output /dev/null --write-out '%{http_code}' \
  --retry 30 --retry-all-errors --retry-delay 1 --retry-max-time 30 --max-time 2 \
  "http://${wallet_endpoint}/livez") || exit 1
case "$wallet_status" in
  2[0-9][0-9]) ;;
  *) exit 1 ;;
esac

export CREDSPAN_API_URL=http://127.0.0.1:8080
export CREDSPAN_WALLET_URL="http://${wallet_endpoint}"
export CREDSPAN_HOSTED_SANDBOX=0
export MANAGEMENT_API_KEY_FILE="$PWD/ops/local-state/secrets/management_key"
pnpm run doctor
pnpm example
)
```

Check for these successful doctor lines. Docker reports your installed server version in place of `<server version>`.

```text
Node: v26.13.1
Docker: <server version>
Modified wallet peer: reviewed patch and OS package labels present
Local API: management contract reachable
```

The example ends with one JSON line. This sample uses a made-up credential ID. Your ID will differ.

```json
{
  "credentialId": "urn:uuid:00000000-0000-4000-8000-000000000001",
  "issued": true,
  "acceptedBeforeRevocation": true,
  "acceptedAfterRevocation": false,
  "historicalProofPreserved": true
}
```

## Follow the lifecycle

The [example source](../examples/membership.mjs) uses the generated SDK for the authenticated Credspan calls and calls the wallet API for holder operations.

1. **Issue.** `POST /api/issuance-sessions` takes `{"name":"Synthetic Example","memberId":"example-member"}`. Credspan assigns the credential ID and expiry and returns a separate issuance session ID and a short-lived offer URL. Keep the URL private.
2. **Hold.** The example creates a wallet and holder key, then gives the wallet the unchanged offer URL so it can receive and store the credential. `GET /api/issuance-sessions/{id}` must show `"state":"Completed"`, `"tokenConsumed":true` and `"credentialAttempted":true` with the original credential ID and expiry.
3. **Present and verify.** `POST /api/presentation-requests` takes `{}` and returns a session ID, a request URL and an expiry. The wallet uses that URL to present only the requested `memberId`. The example checks `GET /api/presentation-requests/{id}/result` for the expected member and credential IDs and current acceptance.
4. **Revoke.** `POST /api/credentials/{id}/revoke` takes `{}`, with the stable credential ID in the path. The example checks for that same `credentialId` and `"revoked":true`.
5. **Recheck the same presentation.** The example reads the same result URL again without submitting another proof. The verifier denies current acceptance and omits the credential attributes. The original proof time and authorization deadline stay fixed.

These illustrative result excerpts use the same synthetic presentation ID. The first read records acceptance at `checkedAt`.

```json
{
  "id": "00000000-0000-4000-8000-000000000002",
  "accepted": true,
  "verifiedAt": "2000-01-01T00:00:01.000Z",
  "checkedAt": "2000-01-01T00:00:02.000Z",
  "authorizationExpiresAt": "2000-01-01T00:05:00.000Z",
  "credentialId": "urn:uuid:00000000-0000-4000-8000-000000000001",
  "memberId": "example-member",
  "expiresAt": "2000-01-01T01:00:00.000Z"
}
```

After revocation, `accepted` is false even though `verifiedAt` still records when the proof originally passed. Reading the result again changes the check time without renewing authorization.

```json
{
  "id": "00000000-0000-4000-8000-000000000002",
  "accepted": false,
  "verifiedAt": "2000-01-01T00:00:01.000Z",
  "checkedAt": "2000-01-01T00:00:03.000Z",
  "authorizationExpiresAt": "2000-01-01T00:05:00.000Z"
}
```

See the [issuance API](issuance.md) and [verification API](verification.md) for the full contract and failure semantics.

## Explore the console

The SDK example runs without browser input. To explore the manual interface separately, open `http://127.0.0.1:8080/console/` in a trusted browser and enter the key from `ops/local-state/secrets/management_key`. The console keeps it in memory. **Create offer** starts issuance, **Create request** starts verification, and **Revoke issued credential** uses the stable credential ID. Give any offer or request you create to the wallet yourself, then use the console's status and result buttons. Disconnect when finished. [Manual console workflow](developer-experience.md)

![Disconnected Credspan console with fields for issuing synthetic membership, requesting verification and revoking a credential.](../apps/site/console.png)

## Troubleshooting

- **Init or startup fails.** Check Docker access, port 8080 and ownership of the default project. If the wallet image labels fail preflight on a fresh setup, rebuild the modified peer. For an existing project, keep its state and pinned image IDs. Use the [operations runbook](operations.md#native-provisioning-permissions-and-upgrades) for provisioning or recovery failures.
- **Wallet readiness or doctor fails.** Confirm API startup completed and run the whole example block from the checkout root again so it discovers the wallet port. Use `pnpm run doctor` for Credspan diagnostics. Its API check uses the URL set inside the block.
- **The example fails after startup.** It prints `Example failed. Check the API/wallet configuration, key, native PostgreSQL state and one-attempt policy. No raw request or credential is printed.` Check the private key file, loopback endpoints and unchanged canonical URLs. Once you fix the cause, rerun the whole block for a fresh offer and presentation request. Each may have consumed its single attempt even when a response was lost. A generic denial alone does not identify revocation.

## Stop the sandbox

From the checkout root, stop the API, edge, database and wallet together.

```sh
node ops/local.mjs down ./ops/local-state --apply
```

Expect `Local services stopped; volumes retained.` The private local state and volumes stay in place, including revocations. On your next visit, [start the API again](getting-started.md#4-start-the-api) using the same project and rerun the example block to start the wallet.

## Automated tutorial check

Full CI runs `pnpm test:tutorial` after building the modified wallet peer. It checks out the same commit with `umask 077`, installs from the frozen lockfile, builds the API and runs the CLI sequence above with disposable private state. It checks the console manifest through the edge, all four doctor results, issuance, acceptance, denial after revocation and preserved proof history. Dependency and wallet caches can contribute, so this run does not measure cold setup time.

Run this check only on an exclusive local Docker host with the qualified peer, a clean checkout with dependencies installed, free port 8080, no `credspan-local` resources and no `credspan-api:local` tag. The check verifies that `down` stops services and retains volumes, then removes its own test volumes and temporary files. It leaves the new API image for the operations tests. If cleanup fails, inspect ownership before retrying.
