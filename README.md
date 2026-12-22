<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/logo-dark.svg"><img src="docs/assets/brand/logo.svg" alt="Credspan: an open C with a separate square" width="160"></picture></p>

# Credspan

**Your data. Your proof. Your choice.**

People should hold their own credentials and choose what to share. Open standards should let anyone verify those shared proofs without paying a platform for permission.

*Open credentials. Built to run.*

![Credspan — Open credentials. Built to run.](docs/assets/brand/banner.png)

Credspan is an open-source credential platform in developer preview for local development with synthetic data. The [hosted sandbox](docs/hosted-sandbox.md) is private, restricted to its single owner and limited to synthetic data. Credspan is not a general-purpose holder app or ready for production. The **synthetic membership** lane uses NestJS/Express, Credo and native Askar backed by PostgreSQL to demonstrate OID4VCI 1.0 issuance and OID4VP 1.0 DCQL presentation verification.

## Quick start

[Start the local sandbox](docs/getting-started.md), then [issue, verify and revoke your first synthetic membership credential](docs/tutorial.md) with the TypeScript SDK and modified walt.id Wallet API v2 1.2.1.

## Capabilities and compatibility

The local qualification uses digest-pinned, unmodified `waltid/wallet-api2:1.3.1` and `waltid/verifier-api2:1.3.1`. The isolated Docker fixture configures loopback HTTP, fetch guard host allowlists, wallet SQLite persistence and single-attempt encrypted verifier sessions with explicit issuer, credential status and proof policies. The wallet receives a Credspan-issued credential and discloses `memberId` without `name` when presenting to Credspan and to the configured walt.id verifier. Both verifiers reject the revoked credential. See the [exact image digests, configuration, test results and limits](docs/compatibility.md#unmodified-waltid-131-qualification). The [modified walt.id Wallet API v2 1.2.1 peer](vendor/waltid/README.md) remains covered by a separate regression suite.

The sandbox now exposes [authenticated membership issuance APIs](docs/issuance.md) with bounded attributes, stable credential IDs, server-controlled expiry and durable one-attempt redemption. The fixed profile now includes [authenticated presentation requests/results and signed status/revocation](docs/verification.md) for the local managed membership cohort. A [local React console, management OpenAPI contract and generated TypeScript SDK](docs/developer-experience.md) exercise those same APIs. A [bounded local Compose/Caddy operations slice](docs/operations.md) adds explicit provisioning, restricted runtime roles, encrypted backup/recovery and cohort retirement. An [optional bounded local MCP slice](docs/local-mcp.md) adds diagnostics, nonsecret proposals and explicitly opted-in isolated synthetic tests; production MCP remains later work. The hosted profile adds Cloudflare Access, private Railway ingress and native TLS PostgreSQL on Supabase; its [residual image findings and acceptance limits](SECURITY.md) remain explicit. No private third-party implementation is included.

Credspan's verifier requires its local managed issuer and local status allocation. The qualification covers the listed versions and configuration only. General wallet interoperability, HAIP conformance, OpenID Foundation certification and national-ecosystem conformance are outside its scope.

The [public homepage](https://credspan.m1ngshum.com/) introduces the project; [homepage operations](docs/homepage.md) document its separate static deployment.

## Development

To check changes to Credspan itself, use Node.js **26.13.1** and pnpm **12.18.0**.

```sh
pnpm install --frozen-lockfile
pnpm check
node vendor/waltid/build-peer.mjs
pnpm test:integration
```

The peer build runs the modified wallet's upstream JVM tests. `pnpm test:integration` runs the modified `1.2.1` regression and the unmodified `1.3.1` wallet and verifier qualification in isolated Docker services, with replay, restart and negative protocol checks. The [sandbox runbook](docs/sandbox.md) explains manual startup, trust boundaries, provisioning and one-attempt failure semantics. Never put real subject data or production keys in this slice.

See [compatibility evidence and limits](docs/compatibility.md), [the roadmap](ROADMAP.md), [contribution workflow](CONTRIBUTING.md), [agent roles](AGENTS.md), [security policy](SECURITY.md), and [threat model](docs/threat-model.md).

## License

[Apache License 2.0](LICENSE). Branding is included under the same license unless explicitly marked otherwise. Upstream wallet attribution is retained in [vendor/waltid/NOTICE.md](vendor/waltid/NOTICE.md); dependency licenses remain their own.
