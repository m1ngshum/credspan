# Running the local synthetic lane

Use the exact Node/pnpm versions from the root README. From the repository root, follow [Build, check and explicitly apply](operations.md#build-check-and-explicitly-apply) through `up`, starting with the frozen workspace install. The helper generates independent synthetic management/store/database secrets, explicitly provisions native Askar once, then runs the API as a nonowner runtime role behind a loopback edge. Keep real subject data and keys out of this environment.

To run the synthetic SDK walkthrough, [start the optional Compose wallet and run the example](developer-experience.md#from-the-local-compose-sandbox).

The canonical protocol URL and external generation are persisted boundaries. Do not pre-create an empty Askar database or silently regenerate a missing identity. Runtime opens only a provisioned store and requires private `CONTROL_DIRECTORY` state. Additional workers may open the same initialized store/key; parallel first provisioning is not supported. Upgrade/recovery is explicit and disruptive, as described in the operations runbook. The older root development Compose database fixture is not the restricted deployment profile.

`POST /api/roundtrips` with exactly `{}` and `Authorization: Bearer <management-key>` returns a synthetic credential offer, a fixed final OID4VP/DCQL request URI, and an opaque verification-session ID. `GET /api/roundtrips/{id}` requires the same management key and returns cryptographic state/version only for sessions belonging to the configured active verifier; unknown sessions and sessions outside the active verifier return 404, and unavailable storage returns a sanitized 503. Treat returned offer/request URLs as short-lived capabilities. No caller-supplied subjects, query profiles, draft versions or credential formats are accepted. The local API has no request-rate quota. Roundtrips and direct issuance share [1,024 status slots per cohort](verification.md), one per offer. Slots are never reused within a cohort. Expose the API only locally and discard the sandbox store when finished.

Protocol `/issuer` and `/verifier` endpoints are public to the holder and authenticate through the credential protocol, rather than using the management key. The compatibility route uses synthetic membership claims; [the real issuance API](issuance.md) accepts bounded membership attributes with server-controlled ID/expiry, bound to one ES256 holder key. The verifier trusts only this store's local issuer DID and requests `memberId` without the name. Use the [authenticated presentation result API](verification.md) for current acceptance; the compatibility route's raw cryptographic state is not an acceptance decision.

Run the automated holder demonstration from the repository root. It starts its own services.

```sh
pnpm install --frozen-lockfile
node vendor/waltid/build-peer.mjs
pnpm test:integration
```

The command runs two Docker suites. The modified walt.id 1.2.1 regression starts temporary PostgreSQL and a wallet, generates a holder key, stores a signed credential and checks the API's cryptographic result after an encrypted presentation. The [separate unmodified 1.3.1 suite](compatibility.md#unmodified-waltid-131-qualification) tests wallet restart, selective presentation and revocation with Credspan and the pinned walt.id verifier. Both suites use synthetic data.

Verification sessions are **one attempt**. Once a stored session reaches the cryptographic boundary, an immutable native Askar insert claims it before verification. Concurrent duplicate submissions, later duplicates, storage failure and crashes fail closed. An invalid proof or failed/deferred outcome never releases the claim. Request a fresh session after any failure; retrying the same response is unsupported. Losing the response after successful verification is ambiguous: inspect authenticated cryptographic state, then start a fresh session if needed. This policy trades availability for simple durable replay protection and is not a complete product consent/acceptance policy.

The integration API must bind to `0.0.0.0` temporarily for container-to-host access (`host.docker.internal`). This flag and `CREDSPAN_SANDBOX=1` are not isolation controls. Host-published wallet/database ports remain `127.0.0.1`; run the suite on an isolated trusted machine/network and never expose this setup to the Internet. The modified wallet's local fetch exception names only `host.docker.internal`. The unmodified wallet fixture also allows `verifier.internal` on its isolated Docker network. Do not reuse the test network configuration for production.

Stop the local deployment with `node ops/local.mjs down ./ops/local-state --apply`; data volumes remain. Destructive test cleanup applies only to exact disposable fixture resources.
