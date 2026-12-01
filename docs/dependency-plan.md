# Dependency compatibility targets

The table records pre-implementation candidates checked on 2026-11-12. Use the package manifests for declared pins and the [workspace lockfile](../pnpm-lock.yaml) for resolved versions, and the [compatibility record](compatibility.md) for current runtime evidence and known limits.

Public npm metadata was checked on 2026-11-12. These are implementation candidates, not installed dependencies or tested interoperability. Recheck peer dependencies and security advisories when adding each package. The foundation-only stage used Node's standard library; the API workspace now installs the runtime packages selected below.

| Component | Exact candidate | Constraint/evidence |
| --- | --- | --- |
| Node.js | 26.13.1 | Foundation runtime pin; local runtime checked |
| pnpm | 12.18.0 | Public registry latest at check time |
| TypeScript | 6.0.3 | Candidate selected for Swagger compatibility; revalidate its actual peer range in PR2 |
| NestJS core | 12.4.2 | Public registry version exists |
| Express | 5.3.0 | Public registry version exists |
| Credo packages | 0.7.4 | Align all selected Credo packages; recheck each before install |
| drizzle-orm | 0.44.7 | @credo-ts/drizzle-storage@0.7.4 requires ^0.44.6 |
| @openwallet-foundation/askar-nodejs | 0.6.1 | Public registry version exists |
| @openwallet-foundation/askar-shared | 0.6.1 | @credo-ts/askar@0.7.4 permits ^0.4.3, ^0.5.0, or ^0.6.0; excludes 0.7 |
| PostgreSQL | 18.6 | Planned server target; container and integration validation deferred to PR2 |
| React | 19.3.1 | Public registry version exists |
| Vite | 8.3.8 | Public registry version exists |

Use the current `@openwallet-foundation` Askar packages, not the old `@hyperledger/aries-askar-nodejs` package name. walt.id Wallet API v2 is an external contract: verify the chosen deployment/version and API schema in PR2 rather than assuming compatibility from package versions.

## Candidate security blockers

A disposable npm audit on 2026-11-12 of Credo core/node/askar/openid4vc/drizzle-storage 0.7.4, Drizzle 0.44.7 and OpenWallet Foundation Askar 0.6.1 reported known advisories. None of these packages is installed in this foundation:

- Drizzle 0.44.7 is affected by [SQL identifier injection](https://github.com/advisories/GHSA-gpj5-g38j-94v9). The patched 0.45.2 version falls outside the Credo adapter's `^0.44.6` peer range.
- Transitive `@sd-jwt/decode` versions are affected by [silently dropped tampered disclosures](https://github.com/advisories/GHSA-f9j6-8p6x-r9j6).
- The graph also includes an affected esbuild development-server dependency ([advisory](https://github.com/advisories/GHSA-67mh-4wv8-2f99)).

The audit offered no fix within that candidate graph. Runtime reachability has not been established. PR2 must resolve the dependency selection and verify affected paths before treating the stack as accepted; peer compatibility and a successful install alone are insufficient. Do not force an incompatible override to make the audit quiet.

## Implementation decisions

The initial API selected native Askar PostgreSQL storage in place of Drizzle and drizzle-kit. The OpenID4VC adapter and API share `@openid4vc/oauth2` **0.6.0**. The newer 0.9.x error classes have a distinct runtime identity, which breaks Credo's `instanceof` protocol-error handling.

The SDK generator uses a parser-specific `js-yaml` override. See [dependency patch provenance](dependency-patches.md) for its scope, validation and retirement criteria. The MCP server and Zod are direct runtime dependencies. The MCP client is test-only and MCP core is transitive.

The API pins dev-only jose 6.2.19 to construct encrypted JARM negative-test responses. Registry metadata checked on 2026-12-02 (HKT) records publication at `2026-11-30T18:06:07.075Z`. The workspace’s 24-hour minimum release age elapsed at `2026-12-01T18:06:07.075Z`. The release rejects boxed audience options during JWT claim validation. The JARM fixture decodes the request JWT and uses `importJWK` and `CompactEncrypt` for the response, with no audience validation options. [Registry metadata](https://registry.npmjs.org/jose) · [6.2.19 release notes](https://github.com/panva/jose/releases/tag/v6.2.19)

Native build scripts are explicitly allowed only for Askar, koffi and cbor-extract. See [compatibility limits](compatibility.md) for residual installed advisories.

On 2026-11-28, the [Credo 0.7.5 release](https://github.com/openwallet-foundation/credo-ts/releases/tag/v0.7.5) and npm package metadata were checked. OpenID4VC 0.7.5 requires Core 0.7.5 exactly, so the API updates Core, Node, Askar and OpenID4VC together. OAuth2 remains pinned to 0.6.0 and both OWF Askar packages remain pinned to 0.6.1.
