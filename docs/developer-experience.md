# Console, contract and generated SDK

Use the pinned Node 26.13.1 / pnpm 12.18.0. The console serves a single-administrator synthetic sandbox, locally or in the private hosted profile. For hosted access, follow the [hosted runbook](hosted-sandbox.md); the local setup below remains available. The console does not add user accounts, tenant isolation, wallet custody or production readiness.

```sh
pnpm install --frozen-lockfile
pnpm -r build
pnpm check
```

Prefer the [local Compose operations helper](operations.md) for explicit native provisioning and private runtime secrets. Open `http://127.0.0.1:8080/console/` after Compose startup, or follow the [Compose SDK walkthrough](#from-the-local-compose-sandbox). The API serves the built console and `/openapi.json` from the same origin; no wildcard CORS or arbitrary server-origin input is enabled. A manually started local API on port 3000 serves its console at `http://127.0.0.1:3000/console/`. For Vite development with that API, explicitly set `CONSOLE_DEV_ORIGIN=http://127.0.0.1:5173`. Then `pnpm --filter @credspan/console dev` binds loopback and proxies `/api` to port 3000. Use the API-served build for the complete documented/browser-tested journey.

Enter the management key manually. It stays in memory and is checked on the first request; the console never embeds a key in a build variable, URL, cookie, browser storage or logs. Disconnect clears the client credential callback, aborts requests and clears session/capability/result state. Request identities fence late successes and errors across reconnects and overlapping result reads. Credentials are sent only to the same-origin management API with redirect following disabled. This reduces accidental exposure; it is not protection against malicious extensions or an XSS compromise. Use a trusted isolated machine.

Create a synthetic membership offer, copy its capability URL to your independent wallet, and check issuance status. Then create a memberId-only presentation request, give that exact URL to the wallet, and check the result. The console does not receive/present on the wallet's behalf or treat copying as completion. Offer/request URLs are short-lived capabilities: do not share them publicly. Revocation uses the stable issued credential ID and asks for confirmation; it is permanent and idempotent.

The console checks the issuance session ID, credential ID and expiry against the offer. It checks each presentation result against the request ID and original deadline. The wallet can present a different eligible credential from the one shown in the issuance panel.

A green result says **Accepted at last check**, with the check time, original proof time and fixed authorization deadline. It is never continuously fresh status or a fresh sign-in. The display stops showing accepted attributes when either known authorization/credential deadline passes. Refresh clears stale success before requesting a new result. A generic **Not accepted** does not identify its cause; it can reflect pending, denied, expired, revoked or unavailable state. A successful local revoke operation can separately say revoked. Historical proof time never changes during a refresh. Persisted receipt timestamps must be valid and bound to the original stored request deadline or the API fails closed.

## Independent Docker wallet URLs

For a wallet container, `localhost` refers to the container itself. Configure the API's canonical `PUBLIC_URL=http://host.docker.internal:3000` and `HOST=0.0.0.0` on an isolated test machine, preserving the same URL/store identity across restarts. Add `--add-host host.docker.internal:host-gateway` when starting the wallet; configure its network fetch guard to trust that exact hostname. The browser opens `http://127.0.0.1:3000/console/` and talks to same-origin `/api`; it only copies the returned protocol URLs. The wallet dereferences their unchanged canonical hostname. No URL/audience/nonce rewriting is involved. Do not reuse an existing store provisioned under a different `PUBLIC_URL`.

The reproducible browser fixture below starts the pinned modified wallet and PostgreSQL with this configuration and proves the actual journey. Host-published wallet/database ports remain loopback. Binding the API to all interfaces is not network isolation: keep this setup off shared/untrusted networks. Unmodified walt.id 1.2.1 still requires the separately documented [parser compatibility patch](../vendor/waltid/README.md).

```sh
node vendor/waltid/build-peer.mjs
pnpm --filter @credspan/api exec playwright install chromium
pnpm test:browser
```

The interoperability journey uses actual Chromium, the API and independent wallet without mocked protocol responses. Separate reconnect race controls simulate only delayed old HTTP responses to prove they cannot replace or disconnect a new connection; those controls are not interoperability evidence. It checks real input bounds/errors against the management contract, selective wallet presentation, acceptance/revocation, immutable proof time, receipt corruption denial, desktop/narrow accessibility, keyboard navigation, empty browser storage/cookies and disconnect clearing. It also executes [the real SDK example](../examples/membership.mjs). `CREDSPAN_SCREENSHOTS=/private/tmp/credspan-console-review pnpm test:browser` optionally saves masked desktop/mobile screenshots outside the repository. Capabilities are masked, keys absent/cleared; traces/videos are not enabled. Firefox/Safari and physical mobile devices are not qualified by this Chromium run.

## Contract and SDK maintenance

`/openapi.json` describes the actual management controllers, stable operation IDs, bearer requirement, bounded inputs, HTTP 201 creation responses, distinct middleware 401 and Nest error bodies, and the pending/historical-denied/accepted result union. Manual runtime validators remain authoritative; Swagger decorators do not enforce validation. Name limits now consistently count Unicode code points, with ASCII controls and whitespace-only names rejected. Contract tests exercise real requests/responses, including 100/101 ASCII and astral-character boundaries and additional fields.

The offline exporter scans the same controller metadata without starting a listener, agent or database and writes `packages/sdk/openapi.json`. The actual runtime document is compared against it in the real browser fixture. Exact-pinned Hey API generates Fetch operations and types under `packages/sdk/src/generated`; the console and example consume those operations. Fetch is bundled with the generator; the deprecated standalone Fetch package is not installed. No hosted generation service is used.

```sh
pnpm generate
pnpm check:generated
```

Commit both contract and generated changes. `pnpm check` regenerates into a temporary workspace and compares the files byte for byte. Missing, changed or extra artifacts fail the check and your files stay in place. Run `pnpm generate` to refresh the artifacts explicitly, including when they are missing. Generation runs TypeScript builds so the generator's permissive exit behavior cannot silently admit missing SDK output. The generated code may include unused generic Fetch support templates; those are upstream generated artifacts, not claims of corresponding Credspan APIs.

## Example and diagnostics

### From the local Compose sandbox

Follow [Build, check and explicitly apply](operations.md#build-check-and-explicitly-apply) through `up` using the default `./ops/local-state` project. The Compose edge serves the API on loopback port 8080. The SDK example requires the modified wallet. Start its optional service in the same project and discover its assigned loopback port. Run these commands from the repository root with `curl` 7.71.0 or later:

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
curl --noproxy '*' --fail --silent --show-error --output /dev/null \
  --retry 30 --retry-all-errors --retry-delay 1 --retry-max-time 30 --max-time 2 \
  "http://${wallet_endpoint}/livez"

export CREDSPAN_API_URL=http://127.0.0.1:8080
export CREDSPAN_WALLET_URL="http://${wallet_endpoint}"
export CREDSPAN_HOSTED_SANDBOX=0
export MANAGEMENT_API_KEY_FILE="$PWD/ops/local-state/secrets/management_key"
pnpm run doctor
pnpm example
)
```

The example checks the wallet receipt and presentation, the completed issuance and the accepted member and credential IDs. It then checks revocation of that credential and denial for the same presentation with the original proof time and deadline. Look for `acceptedBeforeRevocation: true`, `acceptedAfterRevocation: false`, and `historicalProofPreserved: true` in the JSON result. The Compose wallet follows the returned canonical URLs through its network alias. Keep those URLs unchanged and leave the key in its private file.

When finished, run `node ops/local.mjs down ./ops/local-state --apply` to stop the API, edge, database and optional wallet. The command retains the state and volumes.

### From a manually started API and wallet

With both services running on loopback ports 3000 and 7006:

```sh
# MANAGEMENT_API_KEY is supplied in the environment, never a CLI argument.
pnpm run doctor
pnpm example
```

Use `pnpm run doctor` to select the project's diagnostic script; `pnpm doctor` runs pnpm's own health checks instead.

Optional `CREDSPAN_API_URL` and `CREDSPAN_WALLET_URL` select loopback origins for the example. It creates synthetic membership through the generated SDK, has the independent wallet receive/present exact returned URLs, checks the result, revokes and confirms denial with preserved proof time. It prints only a stable credential ID and sanitized assertions; failures do not dump raw requests, credentials or keys. The example still requires correct canonical API URLs for the wallet. `pnpm run doctor` reports pinned Node, Docker engine, the peer's reviewed patch and OS package labels, and the loopback API contract (port 3000 by default, or `CREDSPAN_API_URL`); it never reads/prints database or management secrets.

After building the SDK, `pnpm check` also runs the example against synthetic responses, including mismatched sessions, missing proof times and unsuccessful revocations. Hosted CI runs the real browser journey with the rebuilt peer and requires the aggregate `ci` check.

Code generation accepts local JSON and internal references only. The [generator patch](dependency-patches.md) addressed three js-yaml advisories during its original qualification. See the [dated advisory reviews](dependency-patches.md#npm-and-upstream-advisory-coverage) and [dependency risks](compatibility.md#dependency-risks) for subsequent findings and their scope.
