# Getting started with Credspan

Set up Credspan on your machine, then use the SDK to issue a synthetic membership credential to a separate wallet and see how revocation changes the verifier's decision. Use a trusted machine and synthetic data throughout.

## 1. Check your tools

- Git, `tar`, **Node.js 26.13.1**, **pnpm 12.18.0** and **curl 7.71.0 or later**.
- A running local Docker Engine with the `docker compose` plugin and support for `up --wait`. Use a local Unix socket and a non-root shell that can access it. Docker Desktop on macOS can provide this endpoint. Have loopback port **8080** free for the API and console. Docker assigns a separate free loopback port to the wallet.
- Network access for dependencies, upstream wallet source and container images. Allow several GB of temporary disk space and enough Docker memory for the wallet build. Its Gradle daemon can use 4 GiB, with additional memory needed for tests and native processes. [Wallet build details](../vendor/waltid/README.md)

```sh
node --version
pnpm --version
curl --version
tar --version
docker version
docker compose version
```

Expect `v26.13.1` and `12.18.0` for Node and pnpm, and a Docker **Server** section as well as the client information.

## 2. Clone and build

Start in a parent directory with no existing `credspan` entry. Use a simple full path without spaces or characters that need URL escaping, such as `#` or `%`. Paste the block into a POSIX-compatible shell. It changes into the new checkout and builds only if Git successfully reports a clean tree, because the API image records the exact Git revision.

```sh
git clone https://github.com/m1ngshum/credspan.git &&
  cd credspan &&
  checkout_status=$(git status --porcelain) &&
  test -z "$checkout_status" &&
  pnpm install --frozen-lockfile &&
  node vendor/waltid/build-peer.mjs &&
  node ops/build.mjs
```

If the block stops at the clean-checkout check, inspect `git status --short` from the checkout root. The wallet build tests and packages the **modified walt.id Wallet API v2 1.2.1** as `credspan-wallet-peer:1.2.1-preauth`. The API build prints JSON with `image`, `source` and `"interim":false`. Both images stay on your machine. If a command fails, resolve it before moving on.

**If the Askar download times out.** The `@openwallet-foundation/askar-nodejs` install step fetches a native binary from GitHub Releases, even after pnpm has downloaded the workspace packages. If you see `UND_ERR_CONNECT_TIMEOUT` there, check connectivity to GitHub Releases. In the checkout you just cloned, retry the block above from `checkout_status=` through `node ops/build.mjs`. Skip the clone and `cd` lines. Stop if the download still fails. Keep the frozen lockfile and install scripts enabled.

## 3. Initialize and provision once

Use these commands for a fresh default `credspan-local` project. If you already initialized this checkout, use its existing state and go to [Start the API](#4-start-the-api) once provisioning has succeeded.

```sh
node ops/local.mjs init ./ops/local-state --apply &&
  node ops/local.mjs check ./ops/local-state &&
  node ops/local.mjs provision ./ops/local-state --apply
```

Look for `"initialized":true`, then `"valid":true`, then `Local native store provisioned; runtime has no owner credentials.` The helper pins the local images, creates private secrets and provisions the PostgreSQL-backed credential store. Leave `ops/local-state/secrets/management_key` owned by your user with mode `0600`. The SDK example reads this file directly. Keep the key and capability URLs out of shell history, logs and screenshots. [Operations runbook](operations.md#build-check-and-explicitly-apply)

## 4. Start the API

Run this step again when returning to the same provisioned checkout after a stop.

```sh
node ops/local.mjs up ./ops/local-state --apply
```

The helper waits for the API container's readiness check and prints `Local console: http://127.0.0.1:8080/console/`. Use that loopback address in your browser. Inside Compose, the wallet resolves the canonical origin `http://host.docker.internal:8080` through the edge's network alias. Forward the returned offer and request URLs unchanged so the wallet reaches the same issuer and verifier configured at provisioning.

[Run the first credential tutorial](tutorial.md#run-the-sdk-example) to start the wallet, check both endpoints and run the lifecycle. See [troubleshooting](tutorial.md#troubleshooting) or [stop the sandbox](tutorial.md#stop-the-sandbox) if you need to pause.
