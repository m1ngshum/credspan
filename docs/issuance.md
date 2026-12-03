# Membership issuance API

This is a real authenticated issuer surface in the local and private hosted synthetic sandboxes. It remains a single configured administrator and active issuer, with the modified-wallet compatibility limits documented separately. The [console, OpenAPI and generated SDK](developer-experience.md) use these endpoints.

`POST /api/issuance-sessions` requires `Authorization: Bearer <management-key>` and exactly:

```json
{"name":"Synthetic Member","memberId":"member-42"}
```

`name` is trimmed, nonempty, at most 100 Unicode code points and contains no ASCII control characters. `memberId` is 1–64 ASCII letters/digits/dot/underscore/hyphen, starting with a letter or digit. Unknown fields, caller credential IDs, expiry, issuer selection and holder identities are rejected. Use synthetic data only in this release.

The response has `id`, the short-lived `offer` URI, a stable server-generated `credentialId` (`urn:uuid:…`), and ISO `expiresAt`. Name/member ID and those server values are persisted together before returning the offer. Redemption signs the exact identifier as `jti`, the exact server expiry as `exp`, and the validated membership attributes, bound to one ES256 holder key. Credentials last one hour from session creation; expiry is rechecked immediately before signing. One offer issues at most one credential. The preauthorized grant expires separately under Credo's short-lived offer policy.

`GET /api/issuance-sessions/{id}` requires the same bearer key. It returns only `id`, `state`, `credentialId`, `expiresAt`, `tokenConsumed` and `credentialAttempted`. It never returns member attributes, grant secrets, bearer tokens, keys or raw credentials. Unknown sessions and sessions outside the configured active issuer return 404; unavailable storage returns a sanitized 503 rather than pretending the session is missing. This is single-admin authorization, not a multitenant ownership model. Status reads remain usable after credential expiry. The managed cohort now has [signed status and authenticated revocation](verification.md).

## Atomic consumption and failures

Use the advertised `nonce_endpoint` with `POST` to obtain `c_nonce` for the JWT proof. The nonce response uses `Cache-Control: no-store`. Credo 0.7.5 also returns legacy nonce fields in the token response. [OpenID4VCI 1.0 §7](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7)

The credential proof uses `typ: openid4vci-proof+jwt`, `alg: ES256` and an embedded public P-256 JWK. The issuer accepts `iat` up to 60 seconds old and up to 5 seconds ahead of the server clock. The protected header supports only `typ`, `alg` and `jwk`. Credo verifies the signature, audience and signed nonce after the issuer claims the attempt.

Omitting `proofs` from an otherwise valid membership request returns `invalid_proof` before the issuer claims the attempt. The wallet can submit a proof with the same token. An invalid proof JWT or missing nonce returns `invalid_proof` after the claim. A rejected nonce value returns `invalid_nonce` after the claim. Create a fresh offer after a post-claim failure. [OpenID4VCI 1.0 §8.3.1.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2)

`POST /issuer/{issuerId}/token` checks the active issuer first (`404` `unknown_issuer` for unknown or inactive `issuerId`, including case and trailing-slash aliases, even when `Content-Type` is malformed, non-UTF-8, or multi-field, or when the form body is malformed). Active-issuer token requests must send a single `Content-Type: application/x-www-form-urlencoded` header with either an omitted `charset` or a single case-insensitive `charset=utf-8`, and a strictly UTF-8 percent-decoded form body with no duplicate parameter names (including percent-encoded equivalents and `__proto__`). Missing or non-urlencoded `Content-Type`, multiple `Content-Type` fields, malformed `Content-Type` parameters, empty/repeated/non-UTF-8 charsets (`iso-8859-1`, `utf-16`, `utf-32`), malformed UTF-8 bytes or invalid percent-encoding, duplicate parameter names, unsupported preauthorized parameters, and malformed `application/json` return `400` (`invalid_request`) with `Cache-Control: no-store` and `Referrer-Policy: no-referrer` without consuming the pre-authorized grant. Bodies above the 32 KiB limit return `413` (`invalid_body`). Other valid grant types return `400` (`unsupported_grant_type`), and an invalid preauthorized grant returns `400` (`invalid_grant`). The deployment recovery test uses `application/x-www-form-urlencoded` both when redeeming a grant and when checking that the retired issuer rejects it. [Deployment recovery test](../ops/deployment.test.mjs)

Send unencrypted credential requests to `/issuer/{issuerId}/credential` as UTF-8 `application/json` in a single `Content-Type` field. Omit `charset` or specify a single case-insensitive `charset=utf-8`. A leading UTF-8 BOM is tolerated. Multiple `Content-Type` fields, malformed `Content-Type` parameters, empty, repeated, or non-UTF-8 charset declarations, malformed UTF-8 bytes, and repeated JSON member names at the top level or inside `proofs` return `400` (`invalid_credential_request`). Bodies above the 32 KiB limit return `413` (`invalid_body`).

The protocol accepts only final preauthorized issuance for `membership`, with one JWT proof. Authorization-code/refresh grants, PIN, client assertions/attestations, DPoP, batching, deferred response options and profile changes are unsupported. The guards use the same Express matchers as Credo, so case and trailing-slash aliases cannot bypass validation. Both the canonical root discovery routes (`/.well-known/openid-credential-issuer/issuer/{issuerId}` and `/.well-known/oauth-authorization-server/issuer/{issuerId}`) and the `/issuer/{issuerId}/.well-known/*` aliases are restricted to the configured active issuer; inactive and unknown issuer IDs return `404` (`unknown_issuer`). Existing-but-inactive issuer records cannot redeem the active issuer's grant.

Two independent immutable native Askar inserts protect redemption:

1. A token claim is inserted after Credo validates the grant secret and any supported protocol checks, immediately before `AccessTokenRequested`. Wrong secrets and malformed/unsupported requests do not burn the offer. Claiming at this transition also prevents a stale losing token request from overwriting the winner's state.
2. A credential claim is inserted after the endpoint verifies the bearer signature/audience/subject and parses the allowed request shape, before proof verification/signing. Invalid token or malformed profile requests do not burn it. A structurally valid request with a bad cryptographic proof **does consume** the credential attempt.

Claims survive workers, process/database restart, exceptions and lost responses. A post-claim error is never rolled back: create a fresh issuance session. The transient losing-request WeakSet only prevents Credo's endpoint catch from writing stale `Error` over a winner's `Completed`; it is not the distributed security boundary. Durable native insertion provides that boundary. Offer/request GET observation transitions are deliberately not persisted, because delayed reads could otherwise overwrite completed sessions; the upstream allowed-state and expiry checks still run. Lifecycle state may remain `OfferCreated`/`RequestCreated` until an actual protocol attempt.

## Stable identity and provisioning

The dedicated store contains an immutable identity configuration with signer DID/key reference, issuer/verifier identifiers, profile version and public URL. Startup verifies referenced records and signing-key possession instead of picking the first record returned from an array. Adding unrelated keys/issuers does not change identity. Missing configuration/referenced keys, incompatible profile or changed public URL fails closed, without silently replacing keys or identifiers.

Initial database/schema provisioning remains a one-process operation. A unique native provisioning claim then protects identity creation; a crash leaves an incomplete claim that is not stolen automatically. PR2 stores without this configuration are not auto-migrated. Never delete records to force regeneration. [Local operations](operations.md) now provides explicit v1→v2 upgrade, disruptive cohort retirement/recovery and separate store rekey; these require downtime/reissue where documented. Quotas and production provisioning remain future work. Never restore old consumption records and reopen traffic without invalidating outstanding sessions.

## Verification

The Docker-backed suite exercises the actual authenticated APIs and independently implemented wallet; two separate API processes race the same token grant and credential request, and exactly one wins each stage. It checks identifier/expiry persistence, database/application restart, wrong-secret/no-burn requests, existing wrong issuer, malformed and route-alias rejection, post-claim failure semantics, missing identity/key startup rejection, and delayed real GETs that cannot regress completed state. No raw credentials or tokens are logged or committed.

Each new offer now reserves a permanent bounded status index and stable credential mapping before returning the offer. Signing includes a nonselective signed status-list reference; allocation failure or list exhaustion prevents offer delivery/signing. Authenticated revocation uses the stable credential ID; see [verification and status semantics](verification.md).
