import { provision } from './provision.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile, rm, mkdir } from 'node:fs/promises';
import { createServer as createHttpServer } from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { DidKey, Kms } from '@credo-ts/core';
import { createApplication } from '../src/app.js';
import { readConfig } from '../src/config.js';
import { PREAUTHORIZED } from '../src/runtime.js';

const exec = promisify(execFile);
const PG = 'postgres:18.6@sha256:e3d24f6906d0760bf4da0dae872415391ededefad23fd471c47dc53b0ddf3c42';
const WALLET_131 = 'waltid/wallet-api2:1.3.1@sha256:3ec756cbdfb007681a31400760081ff865178aff2357e64e59d4747b092a8c9d';
const VERIFIER_131 = 'waltid/verifier-api2:1.3.1@sha256:6ebd6a0beebf019ea2e386090c409890054fe6ae4c2508e575c455a58bf52eae';
const OTHER_DID = new DidKey(Kms.PublicJwk.fromFingerprint('z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK')).did;

async function docker(...args: string[]) {
  return (await exec('docker', args, { maxBuffer: 4_000_000 })).stdout.trim();
}

async function ensureImage(ref: string) {
  try {
    await docker('image', 'inspect', ref);
  } catch {
    await docker('pull', ref);
  }
}

async function freePort() {
  const server = createServer();
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;
  await new Promise<void>(resolve => server.close(() => resolve()));
  return port;
}

async function waitFor(check: () => Promise<boolean>) {
  for (let i = 0; i < 120; i++) {
    try {
      if (await check()) return;
    } catch {}
    await delay(250);
  }
  throw Error('Service readiness timed out');
}

async function postJson(url: string, body: unknown, headers: Record<string, string> = {}) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  return { response, text: await response.text() };
}

test('unmodified walt.id 1.3.1 wallet and verifier2 qualification against Credspan', { timeout: 360_000 }, async t => {
  const label = `credspan-walt131-${randomBytes(4).toString('hex')}`;
  const directory = await mkdtemp(join(tmpdir(), 'credspan-walt131-'));
  const walletConfig = join(directory, 'wallet-config');
  const verifierConfig = join(directory, 'verifier-config');
  await mkdir(walletConfig, { mode: 0o755 });
  await mkdir(verifierConfig, { mode: 0o755 });

  const apiPort = await freePort();
  const pgPassword = randomBytes(24).toString('hex');
  const apiKey = randomBytes(32).toString('hex');
  const walletVolume = `${label}-wallet-data`;
  const networkName = `${label}-net`;
  let application: Awaited<ReturnType<typeof createApplication>> | undefined;

  try {
    await ensureImage(PG);
    await ensureImage(WALLET_131);
    await ensureImage(VERIFIER_131);

    await writeFile(join(walletConfig, '_features.conf'), 'enabledFeatures = [wallet2-persistence]\ndisabledFeatures = []\n');
    await writeFile(join(walletConfig, 'web.conf'), 'webHost = "0.0.0.0"\nwebPort = 7006\n');
    await writeFile(join(walletConfig, 'wallet2-persistence.conf'), 'jdbcUrl = "jdbc:sqlite:data/wallet2.db"\ndriverClassName = "org.sqlite.JDBC"\n');
    await writeFile(join(walletConfig, 'wallet-service.conf'), 'publicBaseUrl = "http://localhost:7006"\n');
    await writeFile(join(walletConfig, 'network-fetch-guard.conf'), 'allowLoopback = false\nallowPrivateNetworks = false\ntrustedHostSuffixes = ["host.docker.internal", "verifier.internal"]\n');

    await writeFile(join(verifierConfig, '_features.conf'), 'enabledFeatures = []\ndisabledFeatures = []\n');
    await writeFile(join(verifierConfig, 'web.conf'), 'webHost = "0.0.0.0"\nwebPort = 7004\n');
    await writeFile(
      join(verifierConfig, 'verifier-service.conf'),
      'clientMetadata: { client_name: "Verifier2" }\nurlPrefix: "http://verifier.internal:7004/verification-session"\nurlHost: "openid4vp://authorize"\n',
    );
    await writeFile(join(verifierConfig, 'network-fetch-guard.conf'), 'allowLoopback = false\nallowPrivateNetworks = false\ntrustedHostSuffixes = ["host.docker.internal"]\n');

    await docker('network', 'create', networkName);
    await docker('run', '-d', '--name', `${label}-pg`, '-p', '127.0.0.1::5432', '-e', `POSTGRES_PASSWORD=${pgPassword}`, '-e', 'POSTGRES_USER=credspan', PG);
    const pgPort = (await docker('port', `${label}-pg`, '5432/tcp')).split(':').at(-1)!;
    await waitFor(async () => (await docker('exec', `${label}-pg`, 'pg_isready', '-U', 'credspan')).includes('accepting'));

    await docker('volume', 'create', walletVolume);
    const startWallet = (port = '') =>
      docker(
        'run',
        '-d',
        '--name',
        `${label}-wallet`,
        '--network',
        networkName,
        '-p',
        `127.0.0.1:${port}:7006`,
        '--add-host',
        'host.docker.internal:host-gateway',
        '--mount',
        `type=bind,source=${walletConfig},target=/waltid-wallet-api2/config,readonly`,
        '--mount',
        `type=volume,source=${walletVolume},target=/waltid-wallet-api2/data`,
        WALLET_131,
      );
    await startWallet();
    const walletPort = (await docker('port', `${label}-wallet`, '7006/tcp')).split(':').at(-1)!;
    const walletOrigin = `http://127.0.0.1:${walletPort}`;
    await waitFor(async () => (await fetch(`${walletOrigin}/livez`)).ok);

    await docker(
      'run',
      '-d',
      '--name',
      `${label}-verifier`,
      '--network',
      networkName,
      '--network-alias',
      'verifier.internal',
      '-p',
      '127.0.0.1::7004',
      '--add-host',
      'host.docker.internal:host-gateway',
      '--mount',
      `type=bind,source=${verifierConfig},target=/waltid-verifier-api2/config,readonly`,
      VERIFIER_131,
    );
    const verifierPort = (await docker('port', `${label}-verifier`, '7004/tcp')).split(':').at(-1)!;
    const verifierOrigin = `http://127.0.0.1:${verifierPort}`;
    await waitFor(async () => (await fetch(`${verifierOrigin}/livez`)).ok);

    const configEnv = {
      ...process.env,
      CONTROL_DIRECTORY: directory,
      CREDSPAN_SANDBOX: '1',
      PUBLIC_URL: `http://host.docker.internal:${apiPort}`,
      PORT: String(apiPort),
      HOST: '0.0.0.0',
      MANAGEMENT_API_KEY: apiKey,
      ASKAR_STORE_ID: 'credspan_walt131',
      ASKAR_STORE_KEY: randomBytes(32).toString('hex'),
      POSTGRES_HOST: `127.0.0.1:${pgPort}`,
      POSTGRES_USER: 'credspan',
      POSTGRES_PASSWORD: pgPassword,
    };
    await provision(readConfig(configEnv));
    application = await createApplication(readConfig(configEnv));
    await application.app.listen(apiPort, '0.0.0.0');

    const apiOrigin = `http://127.0.0.1:${apiPort}`;
    const management = { authorization: `Bearer ${apiKey}` };

    const walletCreate = await postJson(`${walletOrigin}/wallet`, {});
    assert.ok(walletCreate.response.ok, walletCreate.text);
    const { walletId } = JSON.parse(walletCreate.text) as { walletId: string };

    const keyCreate = await postJson(`${walletOrigin}/wallet/${walletId}/keys/generate`, { backend: 'jwk', keyType: 'secp256r1' });
    assert.ok(keyCreate.response.ok, keyCreate.text);
    const { keyId } = JSON.parse(keyCreate.text) as { keyId: string };

    let credentialId = '';
    let initialPresentationId = '';
    let initialVerifiedAt = '';

    await t.test('unmodified wallet 1.3.1 accepts preauthorized-only metadata, survives restart, and presents selectively to Credspan', async () => {
      const issuedRes = await postJson(
        `${apiOrigin}/api/issuance-sessions`,
        { name: 'Synthetic Walt131 Member', memberId: 'walt131-member-1' },
        management,
      );
      assert.equal(issuedRes.response.status, 201, issuedRes.text);
      const issued = JSON.parse(issuedRes.text) as { id: string; offer: string; credentialId: string };
      credentialId = issued.credentialId;

      const offerUri = new URL(issued.offer).searchParams.get('credential_offer_uri')!;
      const offerPayload = await (await fetch(offerUri.replace(configEnv.PUBLIC_URL, apiOrigin))).json() as { credential_issuer: string };
      const issuerPath = new URL(offerPayload.credential_issuer).pathname;
      const asMetadata = await (await fetch(`${apiOrigin}/.well-known/oauth-authorization-server${issuerPath}`)).json() as Record<string, unknown>;
      assert.deepEqual(asMetadata.grant_types_supported, [PREAUTHORIZED]);
      assert.equal('response_types_supported' in asMetadata, false);
      assert.equal(asMetadata['pre-authorized_grant_anonymous_access_supported'], true);

      const received = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/receive`, { offerUrl: issued.offer, keyId });
      assert.equal(received.response.status, 200, received.text);
      const receivedBody = JSON.parse(received.text) as { credentialIds: string[] };
      assert.equal(receivedBody.credentialIds.length, 1);

      const issuanceStatus = await (await fetch(`${apiOrigin}/api/issuance-sessions/${issued.id}`, { headers: management })).json() as {
        tokenConsumed: boolean;
        credentialAttempted: boolean;
      };
      assert.equal(issuanceStatus.tokenConsumed, true);
      assert.equal(issuanceStatus.credentialAttempted, true);

      await docker('stop', `${label}-wallet`);
      await docker('rm', `${label}-wallet`);
      await startWallet(walletPort);
      await waitFor(async () => (await fetch(`${walletOrigin}/livez`)).ok);

      const reqRes = await postJson(`${apiOrigin}/api/presentation-requests`, {}, management);
      assert.equal(reqRes.response.status, 201, reqRes.text);
      const req = JSON.parse(reqRes.text) as { id: string; request: string };
      initialPresentationId = req.id;

      const presented = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/present`, { requestUrl: req.request });
      assert.equal(presented.response.status, 200, presented.text);
      assert.equal((JSON.parse(presented.text) as { transmission_success: boolean }).transmission_success, true);

      const resultRes = await fetch(`${apiOrigin}/api/presentation-requests/${req.id}/result`, { headers: management });
      assert.equal(resultRes.status, 200);
      const result = await resultRes.json() as {
        accepted: boolean;
        verifiedAt: string;
        credentialId: string;
        memberId: string;
        name?: string;
      };
      assert.equal(result.accepted, true);
      assert.equal(result.credentialId, credentialId);
      assert.equal(result.memberId, 'walt131-member-1');
      assert.equal('name' in result, false);
      initialVerifiedAt = result.verifiedAt;
    });

    await t.test('unmodified wallet 1.3.1 rejects malformed and mixed preauthorized metadata without response_types_supported', async () => {
      const metaPort = await freePort();
      let currentMetadata: Record<string, unknown> = {};
      const metadataServer = createHttpServer((req, res) => {
        if (req.url === '/offer') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              credential_issuer: `http://host.docker.internal:${metaPort}`,
              credential_configuration_ids: ['membership'],
              grants: { [PREAUTHORIZED]: { 'pre-authorized_code': 'synthetic-metadata-check' } },
            }),
          );
        } else if (req.url === '/.well-known/openid-credential-issuer') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              credential_issuer: `http://host.docker.internal:${metaPort}`,
              credential_endpoint: `http://host.docker.internal:${metaPort}/credential`,
              authorization_servers: [`http://host.docker.internal:${metaPort}`],
              credential_configurations_supported: {
                membership: { format: 'dc+sd-jwt', vct: 'urn:credspan:sandbox-membership' },
              },
            }),
          );
        } else if (req.url === '/.well-known/oauth-authorization-server') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify(currentMetadata));
        } else {
          res.writeHead(404);
          res.end();
        }
      });
      await new Promise<void>(resolve => metadataServer.listen(metaPort, '0.0.0.0', resolve));
      try {
        const base = `http://host.docker.internal:${metaPort}`;
        const offerUrl = 'openid-credential-offer://?credential_offer_uri=' + encodeURIComponent(`${base}/offer`);
        const invalidCases: Array<[string, Record<string, unknown>]> = [
          ['absent grant_types_supported and response_types_supported', { issuer: base, token_endpoint: `${base}/token` }],
          ['authorization_code without response_types_supported', { issuer: base, token_endpoint: `${base}/token`, grant_types_supported: ['authorization_code'] }],
          ['mixed preauthorized_code and authorization_code without response_types_supported', { issuer: base, token_endpoint: `${base}/token`, grant_types_supported: [PREAUTHORIZED, 'authorization_code'] }],
          ['empty grant_types_supported without response_types_supported', { issuer: base, token_endpoint: `${base}/token`, grant_types_supported: [] }],
          ['explicit empty response_types_supported', { issuer: base, token_endpoint: `${base}/token`, grant_types_supported: [PREAUTHORIZED], response_types_supported: [] }],
        ];
        for (const [labelCase, metadata] of invalidCases) {
          currentMetadata = metadata;
          const res = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/receive`, { offerUrl, keyId });
          assert.equal(res.response.ok, false, `Expected failure for ${labelCase}, got ${res.response.status}: ${res.text}`);
          assert.match(res.text, /response_types_supported/, labelCase);
        }
      } finally {
        await new Promise<void>(resolve => metadataServer.close(() => resolve()));
      }
    });

    const createVerifier2Session = async (allowedIssuer: string, vct = 'urn:credspan:sandbox-membership') => {
      const setup = {
        flow_type: 'cross_device',
        core_flow: {
          dcql_query: {
            credentials: [
              {
                id: 'membership',
                format: 'dc+sd-jwt',
                meta: { vct_values: [vct] },
                claims: [{ path: ['memberId'] }],
              },
            ],
          },
          encrypted_response: true,
          session_usage: 'single_attempt',
          policies: {
            vc_policies: [
              { policy: 'signature' },
              { policy: 'expiration', requireField: true },
              { policy: 'not-before', requireField: true },
              { policy: 'allowed-issuer', allowed_issuer: [allowedIssuer] },
              { policy: 'credential-status', argument: { discriminator: 'ietf', value: 0 } },
            ],
            vp_policies: {
              jwt_vc_json: [],
              'dc+sd-jwt': [
                'dc+sd-jwt/audience-check',
                'dc+sd-jwt/kb-jwt_signature',
                'dc+sd-jwt/nonce-check',
                'dc+sd-jwt/sd_hash-check',
                'dc+sd-jwt/exp-check',
                'dc+sd-jwt/kb-jwt_iat-check',
              ],
              mso_mdoc: [],
            },
          },
        },
      };
      const created = await postJson(`${verifierOrigin}/verification-session/create`, setup);
      assert.equal(created.response.status, 200, created.text);
      return JSON.parse(created.text) as { sessionId: string; fullAuthorizationRequestUrl: string };
    };

    type Verifier2Info = {
      status: string;
      policy_results?: {
        overallSuccess: boolean;
        vc_policies: Array<{ policy: { policy: string }; success: boolean; error?: string }>;
        vp_policies?: Record<string, Record<string, { success: boolean }>>;
      };
      presented_credentials?: {
        membership?: Array<{
          credentialData?: Record<string, unknown>;
          disclosures?: Array<{ name: string; value: unknown }>;
        }>;
      };
    };

    let replayTargetUrl = '';

    await t.test('unmodified wallet 1.3.1 presents Credspan credential selectively to unmodified verifier-api2 1.3.1', async () => {
      const session = await createVerifier2Session(application!.runtime.identity.did);
      replayTargetUrl = session.fullAuthorizationRequestUrl;

      const presented = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/present`, { requestUrl: session.fullAuthorizationRequestUrl });
      assert.equal(presented.response.status, 200, presented.text);
      assert.equal((JSON.parse(presented.text) as { transmission_success: boolean }).transmission_success, true);

      const info = await (await fetch(`${verifierOrigin}/verification-session/${session.sessionId}/info`)).json() as Verifier2Info;
      assert.equal(info.status, 'SUCCESSFUL');
      assert.equal(info.policy_results?.overallSuccess, true);
      for (const vcPolicy of info.policy_results?.vc_policies ?? []) {
        assert.equal(vcPolicy.success, true, `Expected VC policy ${vcPolicy.policy.policy} to pass`);
      }
      assert.equal(info.policy_results?.vc_policies.length, 5);
      const vpMembership = info.policy_results?.vp_policies?.membership ?? {};
      assert.equal(Object.keys(vpMembership).length, 6);
      for (const [policyName, result] of Object.entries(vpMembership)) {
        assert.equal(result.success, true, `Expected VP policy ${policyName} to pass`);
      }
      const disclosed = info.presented_credentials?.membership?.[0]?.credentialData;
      assert.equal(disclosed?.memberId, 'walt131-member-1');
      assert.equal('name' in (disclosed ?? {}), false);
    });

    await t.test('unmodified verifier-api2 1.3.1 rejects single-attempt replay, untrusted issuer, and unmatched vct', async () => {
      const replayed = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/present`, { requestUrl: replayTargetUrl });
      assert.equal(replayed.response.status, 200, replayed.text);
      const replayBody = JSON.parse(replayed.text) as {
        transmission_success: boolean;
        verifier_response: { id?: string; code?: string };
      };
      assert.equal(replayBody.transmission_success, false);
      assert.equal(replayBody.verifier_response.id, 'VerificationSessionAlreadyUsedException');
      assert.equal(replayBody.verifier_response.code, '409');

      assert.notEqual(OTHER_DID, application!.runtime.identity.did);
      const untrustedSession = await createVerifier2Session(OTHER_DID);
      const untrustedPresented = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/present`, {
        requestUrl: untrustedSession.fullAuthorizationRequestUrl,
      });
      assert.equal(untrustedPresented.response.status, 200, untrustedPresented.text);
      assert.equal((JSON.parse(untrustedPresented.text) as { transmission_success: boolean }).transmission_success, false);
      const untrustedInfo = await (await fetch(`${verifierOrigin}/verification-session/${untrustedSession.sessionId}/info`)).json() as Verifier2Info;
      assert.equal(untrustedInfo.status, 'FAILED');
      assert.equal(untrustedInfo.policy_results?.overallSuccess, false);
      const allowedIssuerResult = untrustedInfo.policy_results?.vc_policies.find(p => p.policy.policy === 'allowed-issuer');
      assert.equal(allowedIssuerResult?.success, false);

      const wrongVctSession = await createVerifier2Session(application!.runtime.identity.did, 'urn:credspan:other-profile');
      const wrongVctPresented = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/present`, {
        requestUrl: wrongVctSession.fullAuthorizationRequestUrl,
      });
      assert.equal(wrongVctPresented.response.status, 200, wrongVctPresented.text);
      const wrongVctBody = JSON.parse(wrongVctPresented.text) as { verifier_response?: { status?: string } };
      assert.equal(wrongVctBody.verifier_response?.status, 'acknowledged');
      const wrongVctInfo = await (await fetch(`${verifierOrigin}/verification-session/${wrongVctSession.sessionId}/info`)).json() as Verifier2Info;
      assert.equal(wrongVctInfo.status, 'FAILED');
      assert.equal(wrongVctInfo.presented_credentials, undefined);
    });

    await t.test('Credspan revocation is enforced by both Credspan verifier and unmodified verifier-api2 1.3.1', async () => {
      const revoked = await postJson(`${apiOrigin}/api/credentials/${credentialId}/revoke`, {}, management);
      assert.equal(revoked.response.status, 201, revoked.text);

      const historical = await (await fetch(`${apiOrigin}/api/presentation-requests/${initialPresentationId}/result`, { headers: management })).json() as {
        accepted: boolean;
        verifiedAt: string;
      };
      assert.equal(historical.accepted, false);
      assert.equal(historical.verifiedAt, initialVerifiedAt);

      const freshCredspanReq = JSON.parse((await postJson(`${apiOrigin}/api/presentation-requests`, {}, management)).text) as { id: string; request: string };
      const credspanPresent = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/present`, { requestUrl: freshCredspanReq.request });
      assert.equal(credspanPresent.response.status, 200, credspanPresent.text);
      assert.equal((JSON.parse(credspanPresent.text) as { transmission_success: boolean }).transmission_success, false);
      const credspanRevokedResult = await (await fetch(`${apiOrigin}/api/presentation-requests/${freshCredspanReq.id}/result`, { headers: management })).json() as {
        accepted: boolean;
      };
      assert.equal(credspanRevokedResult.accepted, false);

      const v2Session = await createVerifier2Session(application!.runtime.identity.did);
      const v2Present = await postJson(`${walletOrigin}/wallet/${walletId}/credentials/present`, { requestUrl: v2Session.fullAuthorizationRequestUrl });
      assert.equal(v2Present.response.status, 200, v2Present.text);
      assert.equal((JSON.parse(v2Present.text) as { transmission_success: boolean }).transmission_success, false);
      const v2Info = await (await fetch(`${verifierOrigin}/verification-session/${v2Session.sessionId}/info`)).json() as Verifier2Info;
      assert.equal(v2Info.status, 'FAILED');
      assert.equal(v2Info.policy_results?.overallSuccess, false);
      const statusResult = v2Info.policy_results?.vc_policies.find(p => p.policy.policy === 'credential-status');
      assert.equal(statusResult?.success, false);
      assert.match(statusResult?.error ?? '', /got 1/);
      for (const policyName of ['signature', 'expiration', 'not-before', 'allowed-issuer']) {
        assert.equal(v2Info.policy_results?.vc_policies.find(p => p.policy.policy === policyName)?.success, true, policyName);
      }
    });

    await t.test('unmodified wallet 1.3.1 retains permissive CORS (hosted Origin WAF gate remains required)', async () => {
      const response = await fetch(`${walletOrigin}/livez`, { headers: { origin: 'https://untrusted.example' } });
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('access-control-allow-origin'), 'https://untrusted.example');
    });
  } finally {
    if (application) await application.close();
    await docker('rm', '-f', '-v', `${label}-wallet`, `${label}-verifier`, `${label}-pg`).catch(() => {});
    await docker('volume', 'rm', walletVolume).catch(() => {});
    await docker('network', 'rm', networkName).catch(() => {});
    await rm(directory, { recursive: true, force: true });
  }
});
