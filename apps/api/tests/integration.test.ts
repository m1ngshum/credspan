import { provision } from './provision.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID, generateKeyPairSync, createHash, sign } from 'node:crypto';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { promisify } from 'node:util';
import { once } from 'node:events';
import { mkdtemp, writeFile, rename, rm, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { inflateSync } from 'node:zlib';
import { request as httpRequest, createServer as createHttpServer, type IncomingMessage } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { CompactEncrypt, decodeJwt, importJWK, SignJWT, type JWK } from 'jose';
import { createClient, getIssuanceStatus } from '@credspan/sdk';
import { DifPresentationExchangeService, Kms, WebDidResolver, type AgentContext, type SdJwtVcApi } from '@credo-ts/core';
import { createApplication } from '../src/app.js';
import { readConfig } from '../src/config.js';
import { OpenId4VcIssuerService, OpenId4VpVerifierService, OpenId4VcIssuanceSessionRepository, OpenId4VcVerificationSessionRepository } from '@credo-ts/openid4vc';
import { claimVerification, DCQL, IDENTITY_RECORD, PREAUTHORIZED } from '../src/runtime.js';

const exec = promisify(execFile);
const PG = 'postgres:18.6@sha256:e3d24f6906d0760bf4da0dae872415391ededefad23fd471c47dc53b0ddf3c42';
const PATCH = 'ed059fd9f91f8b371c2c35839ed5a350185ebea16d346054d286db83e05e73aa';
const image = process.env.WALLET_IMAGE ?? 'credspan-wallet-peer:1.2.1-preauth';
const previousImage = process.env.PREVIOUS_WALLET_IMAGE;
if (previousImage) assert.match(previousImage, /^sha256:[a-f0-9]{64}$/);
async function docker(...args: string[]) { return (await exec('docker', args, { maxBuffer: 2_000_000 })).stdout.trim(); }
async function freePort() { const server = createServer(); await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve)); const port = (server.address() as { port: number }).port; await new Promise<void>(resolve => server.close(() => resolve())); return port; }
async function waitFor(check: () => Promise<boolean>) { for (let i = 0; i < 100; i++) { try { if (await check()) return; } catch {} await delay(200); } throw Error('Service readiness timed out'); }
function assertPrivateHeaders(response: Response) {
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
}

test('real modified-wallet roundtrip and durable single-attempt verifier', { timeout: 240_000 }, async t => {
  const label = `credspan-probe-${randomBytes(4).toString('hex')}`;
  const directory = await mkdtemp(join(tmpdir(), 'credspan-integration-'));
  const configDirectory = join(directory, 'wallet-config');
  await mkdir(configDirectory, { mode: 0o755 });
  const apiPort = await freePort(), secondPort = await freePort();
  const pgPassword = randomBytes(24).toString('hex'), apiKey = randomBytes(32).toString('hex');
  let application: Awaited<ReturnType<typeof createApplication>> | undefined;
  let second: ChildProcess | undefined;
  const pex = DifPresentationExchangeService.prototype as unknown as Record<string, unknown>;
  const originals = Object.fromEntries(['validatePresentation', 'validatePresentationDefinition', 'validatePresentationSubmission'].map(name => [name, pex[name]]));
  let pexCalls = 0;
  for (const name of Object.keys(originals)) pex[name] = () => { pexCalls++; throw Error('PEX sentinel executed'); };
  const management = { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` };
  const origin = `http://127.0.0.1:${apiPort}`;
  async function post(path: string, body: unknown, headers: Record<string, string> = management) { return fetch(origin + path, { method: 'POST', headers, body: JSON.stringify(body) }); }
  async function create() { const res = await post('/api/roundtrips', {}); assert.equal(res.status, 201); assertPrivateHeaders(res); return await res.json() as { offer: string; request: string; sessionId: string }; }
  async function status(id: string) { const res = await fetch(`${origin}/api/roundtrips/${id}`, { headers: management }); assert.equal(res.status, 200); return await res.json() as { cryptographicState: string }; }
  async function stopSecond() {
    const child = second;
    second = undefined;
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    const exited = once(child, 'exit');
    child.kill('SIGTERM');
    await exited;
  }
  try {
    await t.test('cleanup handles an already exited worker', async () => {
      second = spawn(process.execPath, ['-e', ''], { stdio: 'ignore' });
      await once(second, 'exit');
      await stopSecond();
      assert.equal(second, undefined);
    });
    assert.equal(await docker('image', 'inspect', image, '--format', '{{index .Config.Labels "credspan.dependencies.patch.sha256"}}'), '32cb0096a32693e17674038caa316605822c4b879e9cf5fad41008ea50b33041', 'Build the current dependency-qualified wallet distribution first');
    assert.equal(await docker('image', 'inspect', image, '--format', '{{index .Config.Labels "credspan.probe.patch.sha256"}}'), PATCH, 'Build the exact reviewed modified wallet peer first');
    await writeFile(join(configDirectory, '_features.conf'), 'enabledFeatures = [wallet2-persistence]\ndisabledFeatures = []\n');
    await writeFile(join(configDirectory, 'web.conf'), 'webHost = "0.0.0.0"\nwebPort = 7006\n');
    await writeFile(join(configDirectory, 'wallet2-persistence.conf'), 'jdbcUrl = "jdbc:sqlite:data/wallet2.db"\ndriverClassName = "org.sqlite.JDBC"\n');
    await writeFile(join(configDirectory, 'wallet-service.conf'), 'publicBaseUrl = "http://localhost:7006"\n');
    await writeFile(join(configDirectory, 'network-fetch-guard.conf'), 'allowLoopback = false\nallowPrivateNetworks = false\ntrustedHostSuffixes = ["host.docker.internal"]\n');
    await docker('run', '-d', '--name', `${label}-pg`, '-p', '127.0.0.1::5432', '-e', `POSTGRES_PASSWORD=${pgPassword}`, '-e', 'POSTGRES_USER=credspan', PG);
    const pgPort = (await docker('port', `${label}-pg`, '5432/tcp')).split(':').at(-1)!;
    await waitFor(async () => (await docker('exec', `${label}-pg`, 'pg_isready', '-U', 'credspan')).includes('accepting'));
    const walletVolume = `${label}-wallet-data`, cloneVolume = `${label}-wallet-clone`;
    for (const volume of [walletVolume, cloneVolume]) await docker('volume', 'create', volume);
    const startWallet = (selected: string, volume: string, port = '') => docker('run', '-d', '--name', `${label}-wallet`, '-p', `127.0.0.1:${port}:7006`, '--add-host', 'host.docker.internal:host-gateway', '--mount', `type=bind,source=${configDirectory},target=/waltid-wallet-api2/config,readonly`, '--mount', `type=volume,source=${volume},target=/waltid-wallet-api2/data`, '-e', 'CREDSPAN_ACCESS_ORIGIN=https://credspan-sandbox.m1ngshum.com', '-e', 'CF_ACCESS_CLIENT_ID=synthetic-integration-id', '-e', 'CF_ACCESS_CLIENT_SECRET=synthetic-integration-secret', selected);
    await startWallet(previousImage ?? image, walletVolume);
    const walletPort = (await docker('port', `${label}-wallet`, '7006/tcp')).split(':').at(-1)!;
    const walletOrigin = `http://127.0.0.1:${walletPort}`;
    await waitFor(async () => (await fetch(walletOrigin + '/livez')).ok);
    const configEnv = { ...process.env, CONTROL_DIRECTORY: directory, CREDSPAN_SANDBOX: '1', PUBLIC_URL: `http://host.docker.internal:${apiPort}`, PORT: String(apiPort), HOST: '0.0.0.0', MANAGEMENT_API_KEY: apiKey, ASKAR_STORE_ID: 'credspan_test', ASKAR_STORE_KEY: randomBytes(32).toString('hex'), POSTGRES_HOST: `127.0.0.1:${pgPort}`, POSTGRES_USER: 'credspan', POSTGRES_PASSWORD: pgPassword };
    await provision(readConfig(configEnv));
    application = await createApplication(readConfig(configEnv));
    await application.app.listen(apiPort, '0.0.0.0');
    const walletPost = async (path: string, body: unknown) => { const res = await fetch(walletOrigin + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }); assert.ok(res.ok, `Wallet ${path} returned ${res.status}`); return await res.json() as Record<string, any>; };
    const { walletId } = await walletPost('/wallet', {});
    const { keyId } = await walletPost(`/wallet/${walletId}/keys/generate`, { backend: 'jwk', keyType: 'secp256r1' });
    const first = await create();
    let credentialIds: string[] = [];
    let issuedSessionForOutage = '';
    let presentationForOutage = '';
    await t.test('SDK preserves redirect policy on authenticated management requests', async t => {
      const issued = await post('/api/issuance-sessions', { name: 'Synthetic Member', memberId: 'sdk-member' });
      assert.equal(issued.status, 201);
      const { id }: { id: string } = await issued.json();
      for (const useCustomClient of [true, false]) {
        await t.test(useCustomClient ? 'exported createClient' : 'generated default client', async () => {
          const cases: Pick<RequestInit, 'redirect'>[] = [{}, { redirect: undefined }, { redirect: 'manual' }];
          for (const redirectOptions of cases) {
            const request: typeof fetch = (input) => {
              assert.ok(input instanceof Request);
              assert.equal(input.redirect, redirectOptions.redirect ?? 'error');
              return fetch(input);
            };
            const connection = { baseUrl: origin, auth: apiKey, fetch: request };
            const options = useCustomClient ? { client: createClient(connection) } : connection;
            const { data, response } = await getIssuanceStatus({ ...options, ...redirectOptions, path: { id }, throwOnError: true });
            assert.equal(response.status, 200);
            assert.equal(data.id, id);
          }
        });
      }
    });
    await t.test('management auth and strict fixed profile', async () => {
      const resultUrl = `${origin}/api/roundtrips/${first.sessionId}`;
      for (const authorization of [undefined, '', apiKey, `Basic ${apiKey}`, 'Bearer ', `Bearer ${apiKey} extra`, `Bearer x${apiKey.slice(1)}`, `Bearer ${apiKey}, Bearer ${apiKey}`]) {
        const response = await fetch(resultUrl, { headers: authorization === undefined ? {} : { authorization } });
        assert.equal(response.status, 401);
        assert.equal(response.headers.get('www-authenticate'), 'Bearer realm="credspan-management"');
        assert.deepEqual(await response.json(), { error: 'unauthorized' });
      }
      for (const authorization of [`bEaReR ${apiKey}`, `Bearer   ${apiKey}`]) {
        const response = await fetch(resultUrl, { headers: { authorization } });
        assert.equal(response.status, 200);
        assert.equal(response.headers.get('www-authenticate'), null);
        await response.text();
      }
      const duplicateStatus = await new Promise<number>(resolve => { const req = httpRequest(`${origin}/api/roundtrips`, { method: 'POST', headers: ['Authorization', `Bearer ${apiKey}`, 'Authorization', `Bearer ${apiKey}`, 'Content-Type', 'application/json', 'Content-Length', '2'] }, res => { res.resume(); resolve(res.statusCode!); }); req.end('{}'); });
      assert.ok([400, 401].includes(duplicateStatus), 'Duplicate authorization must be rejected by the HTTP parser or authentication boundary');
      const oversizedManagementBody = JSON.stringify({ padding: 'x'.repeat(33 * 1024) });
      for (const [path, headers, body] of [
        ['/api/presentation-requests', { 'content-type': 'application/json' }, '{'],
        ['/API/issuance-sessions', { 'content-type': 'application/json; charset=iso-8859-1' }, '{}'],
        ['/api/presentation-requests', { 'content-type': 'application/json' }, oversizedManagementBody],
        ['/api/presentation-requests', { 'content-type': 'application/json', authorization: `Bearer x${apiKey.slice(1)}` }, '{'],
      ] as const) {
        const response = await fetch(origin + path, { method: 'POST', headers, body });
        assert.equal(response.status, 401, path);
        assert.equal(response.headers.get('www-authenticate'), 'Bearer realm="credspan-management"');
        assertPrivateHeaders(response);
        assert.deepEqual(await response.json(), { error: 'unauthorized' });
      }
      for (const [contentType, body] of [
        ['application/json', '{'],
        ['application/json; charset=iso-8859-1', '{}'],
      ] as const) {
        const badBody = await fetch(`${origin}/api/presentation-requests`, {
          method: 'POST',
          headers: { authorization: `Bearer ${apiKey}`, 'content-type': contentType },
          body,
        });
        assert.equal(badBody.status, 400, contentType);
        assertPrivateHeaders(badBody);
        assert.deepEqual(await badBody.json(), { error: 'invalid_body' });
      }
      const oversizedManagement = await fetch(`${origin}/api/presentation-requests`, {
        method: 'POST',
        headers: management,
        body: oversizedManagementBody,
      });
      assert.equal(oversizedManagement.status, 413);
      assertPrivateHeaders(oversizedManagement);
      assert.deepEqual(await oversizedManagement.json(), { error: 'invalid_body' });
      for (const body of [{ version: 'v1.draft21' }, { presentationExchange: {} }, { format: 'jwt_vc_json' }, { name: 'real subject' }, []]) assert.equal((await post('/api/roundtrips', body)).status, 400);
    });
    await t.test('credential endpoint requires UTF-8 JSON for unencrypted requests', async () => {
      const path = `/issuer/${application!.runtime.identity.issuerId}/credential`;
      const body = { credential_configuration_id: 'membership' };
      const nonAsciiText = JSON.stringify({ ...body, wallet_extension: { label: 'café 🚀' } });
      const form = await fetch(origin + path, { method: 'POST', body: new URLSearchParams(body) });
      assert.equal(form.status, 400);
      assertPrivateHeaders(form);
      assert.deepEqual(await form.json(), { error: 'invalid_credential_request' });

      for (const [contentType, rawBody] of [
        ['application/json', Buffer.from(nonAsciiText, 'utf8')],
        ['application/json; charset=utf-8', Buffer.from(nonAsciiText, 'utf8')],
        ['application/json; charset=UTF-8', Buffer.from(nonAsciiText, 'utf8')],
        ['application/json', Buffer.from('\uFEFF' + nonAsciiText, 'utf8')],
        ['application/json; charset=utf-8', Buffer.from('\uFEFF' + nonAsciiText, 'utf8')],
      ] as const) {
        const json = await fetch(origin + path, { method: 'POST', headers: { 'content-type': contentType }, body: rawBody });
        assert.equal(json.status, 400, contentType);
        assertPrivateHeaders(json);
        assert.deepEqual(await json.json(), { error: 'invalid_proof' });
      }

      const malformedUtf8 = Buffer.concat([
        Buffer.from('{"credential_configuration_id":"membership","wallet_extension":{"label":"'),
        Buffer.from([0xc3, 0x28]),
        Buffer.from('"}}'),
      ]);
      for (const [contentType, rawBody] of [
        ['application/json; charset=utf-16', Buffer.from(nonAsciiText, 'utf16le')],
        ['application/json; charset=utf-32', Buffer.from(JSON.stringify(body), 'utf8')],
        ['application/json; charset=iso-8859-1', Buffer.from(JSON.stringify(body), 'utf8')],
        ['application/json', malformedUtf8],
        ['application/json; charset=utf-8', malformedUtf8],
      ] as const) {
        const rejected = await fetch(origin + path, { method: 'POST', headers: { 'content-type': contentType }, body: rawBody });
        assert.equal(rejected.status, 400, contentType);
        assertPrivateHeaders(rejected);
        assert.deepEqual(await rejected.json(), { error: 'invalid_credential_request' });
      }
    });
    await t.test('credential endpoint ignores unrecognized request members', async () => {
      const path = `/issuer/${application!.runtime.identity.issuerId}/credential`;
      const body = { credential_configuration_id: 'membership', wallet_extension: { version: 1 } };
      const headers = { 'content-type': 'application/json' };
      for (const rawBody of [
        JSON.stringify(body),
        '{"credential_configuration_id":"membership","wallet_extension":{"version":1,"version":2}}',
      ]) {
        const response = await fetch(origin + path, { method: 'POST', headers, body: rawBody });
        assert.equal(response.status, 400);
        assert.deepEqual(await response.json(), { error: 'invalid_proof' });
      }
      for (const parameter of ['credential_identifier', 'credential_response_encryption']) {
        const unsupported = await post(path, { ...body, [parameter]: 'unsupported' }, headers);
        assert.equal(unsupported.status, 400);
        assert.deepEqual(await unsupported.json(), { error: 'invalid_credential_request' });
      }
    });
    await t.test('credential endpoint rejects repeated JSON parameters', async () => {
      const path = `/issuer/${application!.runtime.identity.issuerId}/credential`;
      const headers = { 'content-type': 'application/json' };
      for (const rawBody of [
        '{"credential_configuration_id":"membership","credential_configuration_id":"membership"}',
        '{"credential_configuration_id":"other","\\u0063redential_configuration_id":"other"}',
        '{"credential_configuration_id":"membership","proofs":{"jwt":["p"]},"proofs":{"jwt":["q"]}}',
        '{"credential_configuration_id":"membership","proofs":{"jwt":["p"],"jwt":["q"]}}',
        '{"credential_configuration_id":"membership","wallet_extension":1,"wallet_extension":2}',
        '{"credential_configuration_id":"membership","__proto__":1,"\\u005f_proto__":2}',
      ]) {
        const response = await fetch(origin + path, { method: 'POST', headers, body: rawBody });
        assert.equal(response.status, 400, rawBody);
        assertPrivateHeaders(response);
        assert.deepEqual(await response.json(), { error: 'invalid_credential_request' });
      }
      const separateObjects = await fetch(origin + path, {
        method: 'POST', headers,
        body: '{"credential_configuration_id":"membership","wallet_extension":{"version":1},"other":{"version":2}}',
      });
      assert.equal(separateObjects.status, 400);
      assert.deepEqual(await separateObjects.json(), { error: 'invalid_proof' });
      const oversized = await fetch(origin + path, {
        method: 'POST', headers,
        body: JSON.stringify({ credential_configuration_id: 'membership', padding: 'x'.repeat(32 * 1024) }),
      });
      assert.equal(oversized.status, 413);
      assert.deepEqual(await oversized.json(), { error: 'invalid_body' });
    });
    await t.test('credential endpoint accepts case-insensitive Bearer with one or more spaces', async credentialTest => {
      const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const jwk = publicKey.export({ format: 'jwk' });
      for (const prefix of ['Bearer ', 'bearer ', 'bEaReR   ']) {
        const { offer: offerUrl } = await create();
        const offerUri = new URL(offerUrl).searchParams.get('credential_offer_uri')!;
        const offerResponse = await fetch(offerUri.replace(configEnv.PUBLIC_URL, origin));
        assert.equal(offerResponse.status, 200);
        const offer = await offerResponse.json();
        const issuer = new URL(offer.credential_issuer);
        const tokenResponse = await fetch(`${origin}${issuer.pathname}/token`, {
          method: 'POST', body: new URLSearchParams({
            grant_type: PREAUTHORIZED, 'pre-authorized_code': offer.grants[PREAUTHORIZED]['pre-authorized_code'],
          }),
        });
        assert.equal(tokenResponse.status, 200);
        const { access_token } = await tokenResponse.json();
        const nonceResponse = await fetch(`${origin}${issuer.pathname}/nonce`, { method: 'POST' });
        assert.equal(nonceResponse.status, 200);
        const { c_nonce } = await nonceResponse.json();
        const proof = await new SignJWT({ nonce: c_nonce })
          .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk })
          .setAudience(issuer.href).setIssuedAt().sign(privateKey);
        const path = `${issuer.pathname}/credential`;
        const body = {
          credential_configuration_id: 'membership', proofs: { jwt: [proof] },
        };
        if (prefix === 'Bearer ') {
          await credentialTest.test('challenges a credential request without authentication', async () => {
            const response = await post(path, body, { 'content-type': 'application/json' });
            assert.equal(response.status, 401);
            assert.equal(response.headers.get('www-authenticate'), 'Bearer realm="credspan-credential"');
            assertPrivateHeaders(response);
            assert.equal(await response.text(), '');
          });
        }
        if (prefix === 'bEaReR   ') {
          await credentialTest.test('rejects duplicate Authorization fields with a valid token and proof', async () => {
            const url = new URL(path, origin);
            const payload = JSON.stringify(body);
            const response = await new Promise<IncomingMessage>((resolve, reject) => {
              const request = httpRequest(url, { method: 'POST', headers: [
                'Host', url.host,
                'Authorization', prefix + access_token, 'authorization', `Bearer ${access_token}`,
                'Content-Type', 'application/json', 'Content-Length', String(Buffer.byteLength(payload)),
              ] }, resolve);
              request.on('error', reject);
              request.end(payload);
            });
            const chunks: Buffer[] = [];
            for await (const chunk of response) chunks.push(chunk);
            assert.equal(response.statusCode, 400);
            assert.deepEqual(JSON.parse(Buffer.concat(chunks).toString()), { error: 'invalid_request' });
          });
        }
        const response = await post(path, { ...body, wallet_extension: { version: 1 } }, {
          'content-type': 'application/json', authorization: prefix + access_token,
        });
        assert.equal(response.status, 200, JSON.stringify(prefix));
        assertPrivateHeaders(response);
        assert.equal((await response.json()).credentials.length, 1);
      }
    });

    await t.test('credential endpoint rejects trailing Bearer tokens, DPoP headers, and unsupported schemes without consuming the attempt', async () => {
      const issuedResponse = await post('/api/issuance-sessions', { name: 'Synthetic Member', memberId: 'bearer-boundary-member' });
      assert.equal(issuedResponse.status, 201);
      const issued = await issuedResponse.json() as { id: string; offer: string };
      const offerUri = new URL(issued.offer).searchParams.get('credential_offer_uri')!;
      const offerResponse = await fetch(offerUri.replace(configEnv.PUBLIC_URL, origin));
      assert.equal(offerResponse.status, 200);
      const offer = await offerResponse.json();
      const issuer = new URL(offer.credential_issuer);
      const tokenResponse = await fetch(`${origin}${issuer.pathname}/token`, {
        method: 'POST',
        body: new URLSearchParams({
          grant_type: PREAUTHORIZED,
          'pre-authorized_code': offer.grants[PREAUTHORIZED]['pre-authorized_code'],
        }),
      });
      assert.equal(tokenResponse.status, 200);
      const { access_token } = await tokenResponse.json() as { access_token: string };
      const nonceResponse = await fetch(`${origin}${issuer.pathname}/nonce`, { method: 'POST' });
      assert.equal(nonceResponse.status, 200);
      const { c_nonce } = await nonceResponse.json() as { c_nonce: string };
      const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const jwk = publicKey.export({ format: 'jwk' });
      const proof = await new SignJWT({ nonce: c_nonce })
        .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk })
        .setAudience(issuer.href)
        .setIssuedAt()
        .sign(privateKey);
      const path = `${issuer.pathname}/credential`;
      const body = { credential_configuration_id: 'membership', proofs: { jwt: [proof] } };

      const trailingToken = await post(path, body, {
        'content-type': 'application/json',
        authorization: `Bearer ${access_token} extra`,
      });
      assert.equal(trailingToken.status, 401);
      assert.equal(trailingToken.headers.get('www-authenticate'), 'Bearer error="invalid_token"');
      assertPrivateHeaders(trailingToken);
      assert.equal(await trailingToken.text(), '');

      const bearerWithDpop = await post(path, body, {
        'content-type': 'application/json',
        authorization: `Bearer ${access_token}`,
        dpop: 'synthetic-dpop',
      });
      assert.equal(bearerWithDpop.status, 400);
      assertPrivateHeaders(bearerWithDpop);
      assert.deepEqual(await bearerWithDpop.json(), { error: 'invalid_request' });

      for (const authorization of ['Basic synthetic-creds', `DPoP ${access_token}`, 'synthetic-token']) {
        const unsupportedScheme = await post(path, body, {
          'content-type': 'application/json',
          authorization,
        });
        assert.equal(unsupportedScheme.status, 401, authorization);
        assert.equal(unsupportedScheme.headers.get('www-authenticate'), 'Bearer realm="credspan-credential"', authorization);
        assertPrivateHeaders(unsupportedScheme);
        assert.equal(await unsupportedScheme.text(), '');
      }

      for (const emptyBearer of ['Bearer', 'Bearer   ']) {
        const payload = JSON.stringify(body);
        const url = new URL(path, origin);
        const emptyResponse = await new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }>((resolve, reject) => {
          const req = httpRequest(url, {
            method: 'POST',
            headers: [
              'Host', url.host,
              'Content-Type', 'application/json',
              'Content-Length', String(Buffer.byteLength(payload)),
              'Authorization', emptyBearer,
            ],
          }, async res => {
            const chunks: Buffer[] = [];
            for await (const chunk of res) chunks.push(chunk);
            resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks).toString() });
          });
          req.on('error', reject);
          req.end(payload);
        });
        assert.equal(emptyResponse.status, 401, JSON.stringify(emptyBearer));
        assert.equal(emptyResponse.headers['www-authenticate'], 'Bearer error="invalid_token"', JSON.stringify(emptyBearer));
        assert.equal(emptyResponse.headers['cache-control'], 'no-store');
        assert.equal(emptyResponse.headers['referrer-policy'], 'no-referrer');
        assert.equal(emptyResponse.body, '');
      }

      const statusBeforeValid = await fetch(`${origin}/api/issuance-sessions/${issued.id}`, { headers: management });
      assert.equal(statusBeforeValid.status, 200);
      assert.equal((await statusBeforeValid.json()).credentialAttempted, false);

      const redeemed = await post(path, body, {
        'content-type': 'application/json',
        authorization: `Bearer ${access_token}`,
      });
      assert.equal(redeemed.status, 200);
      assertPrivateHeaders(redeemed);
      assert.equal((await redeemed.json()).credentials.length, 1);

      const statusAfterValid = await fetch(`${origin}/api/issuance-sessions/${issued.id}`, { headers: management });
      assert.equal(statusAfterValid.status, 200);
      assert.equal((await statusAfterValid.json()).credentialAttempted, true);
    });

    await t.test('token and credential endpoints reject query parameters without consuming the grant or attempt', async () => {
      const issuedResponse = await post('/api/issuance-sessions', { name: 'Synthetic Member', memberId: 'query-boundary-member' });
      assert.equal(issuedResponse.status, 201);
      const issued = await issuedResponse.json() as { id: string; offer: string };
      const offerUri = new URL(issued.offer).searchParams.get('credential_offer_uri')!;
      const offerResponse = await fetch(offerUri.replace(configEnv.PUBLIC_URL, origin));
      assert.equal(offerResponse.status, 200);
      const offer = await offerResponse.json();
      const issuer = new URL(offer.credential_issuer);
      const code = offer.grants[PREAUTHORIZED]['pre-authorized_code'] as string;
      const tokenForm = new URLSearchParams({ grant_type: PREAUTHORIZED, 'pre-authorized_code': code });

      for (const [alias, query] of [
        ['token', '?'],
        ['token', '?&'],
        ['token', '?foo=bar'],
        ['token', `?pre-authorized_code=${encodeURIComponent(code)}`],
        ['token', '?access_token=synthetic-token'],
        ['TOKEN/', `?pre-authorized_code=${encodeURIComponent(code)}`],
      ] as const) {
        const rejectedToken = await fetch(`${origin}${issuer.pathname}/${alias}${query}`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: tokenForm,
        });
        assert.equal(rejectedToken.status, 400, `${alias}${query}`);
        assertPrivateHeaders(rejectedToken);
        assert.deepEqual(await rejectedToken.json(), { error: 'invalid_request' }, `${alias}${query}`);
      }

      const statusBeforeToken = await fetch(`${origin}/api/issuance-sessions/${issued.id}`, { headers: management });
      assert.equal(statusBeforeToken.status, 200);
      const beforeTokenJson = await statusBeforeToken.json() as { tokenConsumed: boolean; credentialAttempted: boolean };
      assert.equal(beforeTokenJson.tokenConsumed, false);
      assert.equal(beforeTokenJson.credentialAttempted, false);

      const tokenResponse = await fetch(`${origin}${issuer.pathname}/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: tokenForm,
      });
      assert.equal(tokenResponse.status, 200);
      assertPrivateHeaders(tokenResponse);
      const { access_token } = await tokenResponse.json() as { access_token: string };

      const nonceResponse = await fetch(`${origin}${issuer.pathname}/nonce`, { method: 'POST' });
      assert.equal(nonceResponse.status, 200);
      const { c_nonce } = await nonceResponse.json() as { c_nonce: string };
      const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const jwk = publicKey.export({ format: 'jwk' });
      const proof = await new SignJWT({ nonce: c_nonce })
        .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk })
        .setAudience(issuer.href)
        .setIssuedAt()
        .sign(privateKey);
      const credentialBody = { credential_configuration_id: 'membership', proofs: { jwt: [proof] } };

      const credentialQueryHeaderCases: Array<Record<string, string>> = [
        { 'content-type': 'application/json', authorization: `Bearer ${access_token}` },
        { 'content-type': 'application/json' },
      ];
      for (const [alias, query] of [
        ['credential', '?'],
        ['credential', '?&'],
        ['credential', '?foo=bar'],
        ['credential', `?access_token=${encodeURIComponent(access_token)}`],
        ['credential', `?pre-authorized_code=${encodeURIComponent(code)}`],
        ['CREDENTIAL/', `?access_token=${encodeURIComponent(access_token)}`],
      ] as const) {
        for (const headers of credentialQueryHeaderCases) {
          const rejectedCredential = await post(`${issuer.pathname}/${alias}${query}`, credentialBody, headers);
          assert.equal(rejectedCredential.status, 400, `${alias}${query}`);
          assert.equal(rejectedCredential.headers.get('www-authenticate'), null, `${alias}${query}`);
          assertPrivateHeaders(rejectedCredential);
          assert.deepEqual(await rejectedCredential.json(), { error: 'invalid_request' }, `${alias}${query}`);
        }
      }

      const statusBeforeCredential = await fetch(`${origin}/api/issuance-sessions/${issued.id}`, { headers: management });
      assert.equal(statusBeforeCredential.status, 200);
      const beforeCredentialJson = await statusBeforeCredential.json() as { tokenConsumed: boolean; credentialAttempted: boolean };
      assert.equal(beforeCredentialJson.tokenConsumed, true);
      assert.equal(beforeCredentialJson.credentialAttempted, false);

      const redeemed = await post(`${issuer.pathname}/credential`, credentialBody, {
        'content-type': 'application/json',
        authorization: `Bearer ${access_token}`,
      });
      assert.equal(redeemed.status, 200);
      assertPrivateHeaders(redeemed);
      assert.equal((await redeemed.json()).credentials.length, 1);

      const statusAfterCredential = await fetch(`${origin}/api/issuance-sessions/${issued.id}`, { headers: management });
      assert.equal(statusAfterCredential.status, 200);
      assert.equal((await statusAfterCredential.json()).credentialAttempted, true);
    });

    await t.test('token endpoint reports unsupported grants with their standard parameters', async () => {
      const issuerPath = `/issuer/${application!.runtime.identity.issuerId}`;
      const metadata = await (await fetch(`${origin}/.well-known/oauth-authorization-server${issuerPath}`)).json();
      const endpoint = origin + new URL(metadata.token_endpoint).pathname;
      for (const [form, error] of [
        [{ grant_type: 'refresh_token', refresh_token: 'unused-refresh-value' }, 'unsupported_grant_type'],
        [{ grant_type: 'authorization_code', code: 'unused-code-value', redirect_uri: 'https://wallet.example/callback' }, 'unsupported_grant_type'],
        [{ grant_type: 'urn:example:extension-grant' }, 'unsupported_grant_type'],
        ['grant_type=refresh+token&refresh_token=unused', 'invalid_request'],
        ['grant_type=refresh_token&refresh_token=one&refresh_token=two', 'invalid_request'],
        ['grant_type=refresh_token&grant_type=authorization_code', 'invalid_request'],
        [{ grant_type: PREAUTHORIZED, 'pre-authorized_code': 'unused-code-value', tx_code: '1234' }, 'invalid_request'],
        [{ grant_type: PREAUTHORIZED, 'pre-authorized_code': 'unused-code-value', scope: 'membership' }, 'invalid_request'],
      ] as const) {
        const response = await fetch(endpoint, { method: 'POST', body: new URLSearchParams(form) });
        assert.equal(response.status, 400);
        assertPrivateHeaders(response);
        assert.deepEqual(await response.json(), { error });
      }
    });

    await t.test('token endpoint treats valueless optional parameters as omitted', async () => {
      for (const parameter of ['client_id', 'scope']) {
        const flow = await create();
        const offerUrl = new URL(flow.offer).searchParams.get('credential_offer_uri')!;
        const offer = await (await fetch(origin + new URL(offerUrl).pathname)).json();
        const issuerPath = new URL(offer.credential_issuer).pathname;
        const metadata = await (await fetch(`${origin}/.well-known/oauth-authorization-server${issuerPath}`)).json();
        const endpoint = origin + new URL(metadata.token_endpoint).pathname;
        const body = new URLSearchParams({
          grant_type: PREAUTHORIZED,
          'pre-authorized_code': offer.grants[PREAUTHORIZED]['pre-authorized_code'],
          [parameter]: '',
        });
        const duplicate = new URLSearchParams(body);
        duplicate.append(parameter, '');
        const rejected = await fetch(endpoint, { method: 'POST', body: duplicate });
        assert.equal(rejected.status, 400, `repeated ${parameter}`);
        assert.deepEqual(await rejected.json(), { error: 'invalid_request' });
        const response = await fetch(endpoint, { method: 'POST', body });
        assert.equal(response.status, 200, `empty ${parameter}`);
        assertPrivateHeaders(response);
        assert.equal(response.headers.get('pragma'), 'no-cache');
        assert.equal(typeof (await response.json()).access_token, 'string');
      }
    });

    await t.test('token endpoint ignores an unrecognized request parameter', async () => {
      const flow = await create();
      const offerUrl = new URL(flow.offer).searchParams.get('credential_offer_uri')!;
      const offer = await (await fetch(origin + new URL(offerUrl).pathname)).json();
      const endpoint = origin + new URL(offer.credential_issuer).pathname + '/token';
      const body = new URLSearchParams({
        grant_type: PREAUTHORIZED,
        'pre-authorized_code': offer.grants[PREAUTHORIZED]['pre-authorized_code'],
        wallet_extension: 'example',
      });
      const duplicate = new URLSearchParams(body);
      duplicate.append('wallet_extension', 'another-value');
      const rejected = await fetch(endpoint, { method: 'POST', body: duplicate });
      assert.equal(rejected.status, 400);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' });
      const duplicateDiscardedName = await fetch(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: `${body}&__proto__=one&%5F_proto__=two`,
      });
      assert.equal(duplicateDiscardedName.status, 400);
      assert.deepEqual(await duplicateDiscardedName.json(), { error: 'invalid_request' });
      const valuedScope = await fetch(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: `${body}&scope=membership]=detail`,
      });
      assert.equal(valuedScope.status, 400, 'scope remains unsupported when its value contains a literal ]=');
      assert.deepEqual(await valuedScope.json(), { error: 'invalid_request' });
      const response = await fetch(endpoint, { method: 'POST', body });
      assert.equal(response.status, 200);
      assertPrivateHeaders(response);
      assert.equal(typeof (await response.json()).access_token, 'string');
    });
    await t.test('truthful preauthorized metadata and actual external holder roundtrip', async () => {
      const offerUri = new URL(first.offer).searchParams.get('credential_offer_uri')!;
      const offerResponse = await fetch(offerUri.replace(configEnv.PUBLIC_URL, origin));
      assert.equal(offerResponse.status, 200);
      assertPrivateHeaders(offerResponse);
      const offer = await offerResponse.json();
      const issuerPath = new URL(offer.credential_issuer).pathname;
      const metadata = await (await fetch(`${origin}/.well-known/oauth-authorization-server${issuerPath}`)).json();
      assert.deepEqual(metadata.grant_types_supported, ['urn:ietf:params:oauth:grant-type:pre-authorized_code']);
      for (const name of ['response_types_supported', 'authorization_endpoint', 'authorization_challenge_endpoint', 'challenge_endpoint', 'pushed_authorization_request_endpoint', 'require_pushed_authorization_requests', 'code_challenge_methods_supported', 'authorization_response_iss_parameter_supported']) assert.equal(name in metadata, false);
      const issuerMetadata = await (await fetch(`${origin}/.well-known/openid-credential-issuer${issuerPath}`)).json();
      assert.equal('deferred_credential_endpoint' in issuerMetadata, false);
      for (const [path, contentType] of [
        [`/.well-known/openid-credential-issuer${issuerPath}`, 'application/json'],
        [`${issuerPath}/.WELL-KNOWN/openid-credential-issuer/`, 'application/json'],
        [new URL(metadata.jwks_uri).pathname, 'application/jwk-set+json'],
      ]) {
        const publicResponse = await fetch(origin + path);
        assert.equal(publicResponse.status, 200, path);
        assert.equal(publicResponse.headers.get('content-type')?.split(';')[0], contentType);
        assert.equal(publicResponse.headers.get('cache-control'), null, path);
        assert.equal(publicResponse.headers.get('referrer-policy'), null, path);
        await publicResponse.text();
      }
      const received = await walletPost(`/wallet/${walletId}/credentials/receive`, { offerUrl: first.offer, keyId });
      assert.equal(received.credentialIds.length, 1);
      credentialIds = received.credentialIds;
      // Clone only synthetic stopped state; preserve the original for compatibility comparison.
      await docker('stop', `${label}-wallet`);
      await docker('run', '--rm', '--network', 'none', '--entrypoint', 'sh', '--mount', `type=volume,source=${walletVolume},target=/source,readonly`, '--mount', `type=volume,source=${cloneVolume},target=/clone`, previousImage ?? image, '-c', 'cp -a /source/. /clone/');
      await docker('rm', `${label}-wallet`);
      await startWallet(image, cloneVolume, walletPort);
      await waitFor(async () => (await fetch(walletOrigin + '/livez')).ok);
      const presented = await walletPost(`/wallet/${walletId}/credentials/present`, { requestUrl: first.request });
      assert.equal(presented.transmission_success, true);
      assert.equal((await status(first.sessionId)).cryptographicState, 'ResponseVerified');
      assert.deepEqual(metadata.token_endpoint_auth_methods_supported, ['none']);
      assert.equal(metadata['pre-authorized_grant_anonymous_access_supported'], true);
    });
    if (/^[a-f0-9]{64}$/.test(await docker('image', 'inspect', image, '--format', '{{index .Config.Labels "credspan.access.patch.sha256"}}'))) {
      await t.test('actual hosted wallet transport strips foreign-origin Access headers and refuses redirects', async () => {
        const requests: string[] = [], leakedHeaders: unknown[] = [];
        const server = createHttpServer((request, response) => {
          leakedHeaders.push(request.headers['cf-access-client-id'], request.headers['cf-access-client-secret']);
          requests.push(request.url!);
          response.writeHead(302, { location: '/redirect-target' }); response.end();
        });
        await new Promise<void>(resolve => server.listen(0, '0.0.0.0', resolve));
        try {
          const port = (server.address() as { port: number }).port;
          const offerUrl = 'openid-credential-offer://?credential_offer_uri=' + encodeURIComponent(`http://host.docker.internal:${port}/redirect`);
          const result = await fetch(walletOrigin + `/wallet/${walletId}/credentials/receive`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ offerUrl, keyId }) });
          assert.ok(result.status >= 400);
          assert.deepEqual(requests, ['/redirect']);
          assert.deepEqual(leakedHeaders, [undefined, undefined]);
          const logs = await exec('docker', ['logs', `${label}-wallet`], { maxBuffer: 2_000_000 });
          for (const secret of ['synthetic-integration-id', 'synthetic-integration-secret']) assert.equal((logs.stdout + logs.stderr).includes(secret), false);
        } finally { await new Promise<void>(resolve => server.close(() => resolve())); }
      });
    }
    async function requestData(flow: Awaited<ReturnType<typeof create>>) {
      const uri = new URL(flow.request).searchParams.get('request_uri')!;
      const response = await fetch(uri.replace(configEnv.PUBLIC_URL, origin));
      assert.equal(response.status, 200);
      assertPrivateHeaders(response);
      const jwt = await response.text();
      return decodeJwt(jwt) as { nonce: string; state: string; client_id: string; response_uri: string; client_metadata: { jwks: { keys: JWK[] }; vp_formats_supported?: unknown } };
    }
    await t.test('signed membership requests advertise the supported holder proof algorithm', async () => {
      const request = await requestData(await create());
      assert.deepEqual(request.client_metadata.vp_formats_supported, {
        'dc+sd-jwt': { 'kb-jwt_alg_values': ['ES256'] },
      });
    });
    async function envelope(request: Awaited<ReturnType<typeof requestData>>, payload: Record<string, unknown>) {
      const jwk = request.client_metadata.jwks.keys[0];
      return new CompactEncrypt(Buffer.from(JSON.stringify(payload))).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: jwk.kid, apv: Buffer.from(request.nonce).toString('base64url') }).encrypt(await importJWK(jwk, 'ECDH-ES'));
    }
    async function submit(uri: string, response: string, port = apiPort) { return fetch(uri.replace(configEnv.PUBLIC_URL, `http://127.0.0.1:${port}`), { method: 'POST', body: new URLSearchParams({ response }) }); }
    await t.test('credential route errors retain privacy headers before auth, parsing and fencing', async () => {
      const flow = await create();
      const offer = new URL(new URL(flow.offer).searchParams.get('credential_offer_uri')!);
      const request = await requestData(flow);
      const callback = new URL(request.response_uri);
      const issuerPath = offer.pathname.split('/').slice(0, 3).join('/');
      const invalidJson = { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{' };
      for (const [path, init, status, error] of [
        ['/API/roundtrips/', {}, 401, 'unauthorized'],
        [offer.pathname, { headers: { origin: 'https://invalid.example' } }, 403, 'invalid_origin'],
        [`${issuerPath}/ToKeN/`, invalidJson, 400, 'invalid_request'],
        [`${issuerPath}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, body: 'grant_type=refresh_token' }, 400, 'invalid_request'],
        [`${issuerPath}/token`, { method: 'POST', body: new URLSearchParams({ grant_type: 'a'.repeat(32 * 1024) }) }, 413, 'invalid_body'],
        [`${issuerPath}/CrEdEnTiAl/`, invalidJson, 400, 'invalid_credential_request'],
        [callback.pathname + callback.search, invalidJson, 400, 'invalid_body'],
      ] as const) {
        const response = await fetch(origin + path, init);
        assert.equal(response.status, status, path);
        assertPrivateHeaders(response);
        assert.deepEqual(await response.json(), { error });
      }
      for (const [host, status] of [[offer.host, 200], ['invalid.example', 421]] as const) {
        const response = await new Promise<IncomingMessage>((resolve, reject) => {
          const request = httpRequest(origin + offer.pathname, { headers: { host } }, resolve);
          request.on('error', reject);
          request.end();
        });
        response.resume();
        assert.equal(response.statusCode, status);
        assert.equal(response.headers['cache-control'], 'no-store');
        assert.equal(response.headers['referrer-policy'], 'no-referrer');
      }
      const setFence = async (state: 'active' | 'fenced') => {
        const pending = join(directory, 'generation.json.next');
        await writeFile(pending, JSON.stringify({ generation: application!.runtime.fence.generation, state }), { mode: 0o600 });
        await rename(pending, join(directory, 'generation.json'));
      };
      await setFence('fenced');
      try {
        const response = await fetch(origin + offer.pathname);
        assert.equal(response.status, 503);
        assertPrivateHeaders(response);
        assert.deepEqual(await response.json(), { error: 'deployment_fenced' });
        for (const fencedDiscoveryPath of [
          `/.well-known/openid-credential-issuer${issuerPath}`,
          `/.WELL-KNOWN/openid-credential-issuer${issuerPath}/`,
          `/.well-known/oauth-authorization-server${issuerPath}`,
          `${issuerPath}/.well-known/openid-credential-issuer`,
          `${issuerPath}/.well-known/oauth-authorization-server`,
          `${issuerPath}/jwks`,
        ]) {
          const fencedDiscovery = await fetch(origin + fencedDiscoveryPath);
          assert.equal(fencedDiscovery.status, 503, fencedDiscoveryPath);
          assert.equal(fencedDiscovery.headers.get('cache-control'), 'no-store', fencedDiscoveryPath);
          assert.deepEqual(await fencedDiscovery.json(), { error: 'deployment_fenced' }, fencedDiscoveryPath);
        }
        const fencedStatus = await fetch(origin + new URL(application!.runtime.policy.uri).pathname);
        assert.equal(fencedStatus.status, 503);
        assert.equal(fencedStatus.headers.get('cache-control'), 'no-store');
        assert.deepEqual(await fencedStatus.json(), { error: 'deployment_fenced' });
      } finally { await setFence('active'); }
      const unfencedDiscovery = await fetch(`${origin}/.well-known/openid-credential-issuer${issuerPath}`);
      assert.equal(unfencedDiscovery.status, 200);
      assert.equal(unfencedDiscovery.headers.get('cache-control'), null);
    });
    await t.test('malformed boundaries create no arbitrary claims; encrypted PEX cannot reach sentinel', async () => {
      const flow = await create();
      const before = (await application!.runtime.agent.genericRecords.getAll()).length;
      const verificationSessions = application!.runtime.agent.dependencyManager.resolve(OpenId4VcVerificationSessionRepository);
      const sessionsBefore = (await verificationSessions.getAll(application!.runtime.agent.context)).length;
      assert.equal((await submit(`${origin}/verifier/${randomUUID()}/authorize?session=${randomUUID()}`, 'garbage')).status, 404);
      for (const alias of ['authorize', 'AUTHORIZE/']) {
        for (const [headers, body] of [
          [{ 'content-type': 'application/json' }, '{'],
          [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
          [{ 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' }, 'response=placeholder'],
        ] as const) {
          const unknownJson = await fetch(`${origin}/verifier/${randomUUID()}/${alias}?session=${randomUUID()}`, { method: 'POST', headers, body });
          assert.equal(unknownJson.status, 404, alias);
          assertPrivateHeaders(unknownJson);
          assert.deepEqual(await unknownJson.json(), { error: 'unknown_verifier' });
        }
      }
      assert.equal((await verificationSessions.getAll(application!.runtime.agent.context)).length, sessionsBefore);
      const request = await requestData(flow);
      assert.equal((await fetch(request.response_uri.replace(configEnv.PUBLIC_URL, origin), { method: 'POST', body: new URLSearchParams({ presentation_submission: '{}', vp_token: '{}' }) })).status, 400);
      assert.equal((await submit(request.response_uri, 'x'.repeat(33_000))).status, 413);
      assert.equal((await application!.runtime.agent.genericRecords.getAll()).length, before);
      const response = await envelope(request, { state: request.state, vp_token: { membership: ['not-a-credential'] }, presentation_submission: { id: 'pex', definition_id: 'legacy', descriptor_map: [] } });
      assert.equal((await submit(request.response_uri, response)).status, 400);
      assert.equal(pexCalls, 0);
      assert.equal((await submit(request.response_uri, response)).status, 400, 'A failed cryptographic attempt stays consumed');
    });
    const startSecond = async (overrides: Record<string, string> = {}) => {
      await stopSecond();
      second = spawn(process.execPath, [new URL('../src/main.js', import.meta.url).pathname], { env: { ...configEnv, PORT: String(secondPort), ...overrides }, stdio: ['ignore', 'ignore', 'ignore'] });
      await waitFor(async () => (await fetch(`http://127.0.0.1:${secondPort}/api/roundtrips/${first.sessionId}`, { headers: management })).ok);
    };
    await t.test('direct_post.jwt rejects invalid envelopes without consuming the presentation attempt', async () => {
      const flow = await create(), request = await requestData(flow);
      const built = await walletPost(`/wallet/${walletId}/credentials/present/build-vp-token`, { requestUrl: flow.request, selectedCredentialIds: { membership: credentialIds } });
      const vpToken = typeof built.vpToken === 'string' ? JSON.parse(built.vpToken) : built.vpToken;
      const response = await envelope(request, { state: request.state, vp_token: vpToken });
      const callback = new URL(request.response_uri);
      const rejected = await post(callback.pathname + callback.search, { response }, { 'content-type': 'application/json' });
      assert.equal(rejected.status, 400);
      assertPrivateHeaders(rejected);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' });
      for (const [label, path, headers, body] of [
        ['iso-8859-1 charset', callback.pathname + callback.search, { 'content-type': 'application/x-www-form-urlencoded; charset=iso-8859-1' }, 'response=hdr..iv.ct.tag'],
        ['utf-16 charset', callback.pathname + callback.search, { 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, 'response=hdr..iv.ct.tag'],
        ['__proto__ extra field', callback.pathname + callback.search, { 'content-type': 'application/x-www-form-urlencoded' }, 'response=hdr..iv.ct.tag&__proto__=def'],
        ['duplicate response field', callback.pathname + callback.search, { 'content-type': 'application/x-www-form-urlencoded' }, 'response=hdr..iv.ct.tag&response=hdr..iv.ct.tag'],
        ['extra query parameter', `${callback.pathname}${callback.search}&extra=1`, { 'content-type': 'application/x-www-form-urlencoded' }, 'response=hdr..iv.ct.tag'],
        ['invalid percent encoding', callback.pathname + callback.search, { 'content-type': 'application/x-www-form-urlencoded' }, 'response=%ZZ'],
        ['malformed UTF-8 bytes', callback.pathname + callback.search, { 'content-type': 'application/x-www-form-urlencoded' }, Buffer.concat([Buffer.from('response='), Buffer.from([0xc3, 0x28])])],
        ['empty response', callback.pathname + callback.search, { 'content-type': 'application/x-www-form-urlencoded' }, 'response='],
        ['unencrypted 3-part compact', callback.pathname + callback.search, { 'content-type': 'application/x-www-form-urlencoded' }, 'response=hdr.payload.sig'],
      ] as const) {
        const badEnvelope = await fetch(origin + path, { method: 'POST', headers, body });
        assert.equal(badEnvelope.status, 400, label);
        assertPrivateHeaders(badEnvelope);
        assert.deepEqual(await badEnvelope.json(), { error: 'invalid_request' }, label);
      }
      assert.equal((await submit(request.response_uri, response)).status, 200);
      assert.equal((await status(flow.sessionId)).cryptographicState, 'ResponseVerified');
    });
    await t.test('two independent processes admit one concurrent response; restart preserves claim', async () => {
      await startSecond();
      const flow = await create(), request = await requestData(flow);
      const built = await walletPost(`/wallet/${walletId}/credentials/present/build-vp-token`, { requestUrl: flow.request, selectedCredentialIds: { membership: credentialIds } });
      const vpToken = typeof built.vpToken === 'string' ? JSON.parse(built.vpToken) : built.vpToken;
      const response = await envelope(request, { state: request.state, vp_token: vpToken });
      const results = await Promise.all([submit(request.response_uri, response), submit(request.response_uri, response, secondPort)]);
      assert.deepEqual(results.map(r => r.status).sort(), [200, 400]);
      assert.equal((await status(flow.sessionId)).cryptographicState, 'ResponseVerified');
      await stopSecond(); await startSecond();
      assert.equal((await submit(request.response_uri, response, secondPort)).status, 400);
      await stopSecond();
    });
    await t.test('authenticated membership issuance APIs validate input and return sanitized stable metadata', async () => {
      assert.equal((await post('/api/issuance-sessions', { name: 'Synthetic', memberId: 'test' }, { 'content-type': 'application/json' })).status, 401);
      for (const body of [{}, [], { name: 'x', memberId: 'a', expiresAt: 1 }, { name: 'x', memberId: 'a', issuerId: 'forged' }, { name: 'x'.repeat(101), memberId: 'a' }, { name: 'x', memberId: '../a' }]) assert.equal((await post('/api/issuance-sessions', body)).status, 400);
      const response = await post('/api/issuance-sessions', { name: 'Synthetic Member', memberId: 'member-42' });
      assert.equal(response.status, 201);
      const issued = await response.json();
      issuedSessionForOutage = issued.id;
      assert.match(issued.credentialId, /^urn:uuid:/);
      assert.ok(Date.parse(issued.expiresAt) > Date.now() + 3500_000);
      const info = await (await fetch(`${origin}/api/issuance-sessions/${issued.id}`, { headers: management })).json();
      assert.deepEqual(Object.keys(info).sort(), ['credentialAttempted', 'credentialId', 'expiresAt', 'id', 'state', 'tokenConsumed']);
      assert.equal(info.credentialId, issued.credentialId);
      assert.equal(info.expiresAt, issued.expiresAt);
      assert.equal(info.tokenConsumed, false);
      assert.equal(info.credentialAttempted, false);
      assert.equal((await fetch(`${origin}/api/issuance-sessions/${issued.id}`)).status, 401);
      assert.equal((await fetch(`${origin}/api/issuance-sessions/${randomUUID()}`, { headers: management })).status, 404);
    });
    await t.test('atomic grant and credential redemption across workers preserves winning state', async issuanceTest => {
      await startSecond();
      const issue = async () => { const response = await post('/api/issuance-sessions', { name: 'Synthetic Issued Member', memberId: 'race-member' }); assert.equal(response.status, 201); return await response.json() as { id: string; offer: string; credentialId: string; expiresAt: string }; };
      const info = async (id: string) => await (await fetch(`${origin}/api/issuance-sessions/${id}`, { headers: management })).json();
      const resolve = async (offer: string) => await (await fetch(new URL(offer).searchParams.get('credential_offer_uri')!.replace(configEnv.PUBLIC_URL, origin))).json();
      const token = async (issuer: string, code: string, port = apiPort, extra: Record<string, string> = {}) => fetch(`${issuer}/token`.replace(configEnv.PUBLIC_URL, `http://127.0.0.1:${port}`), { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code', 'pre-authorized_code': code, ...extra }) });
      const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const jwk = publicKey.export({ format: 'jwk' });
      const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
      const proof = (issuer: string, nonce: string, claims: Record<string, unknown> = {}, headers: Record<string, unknown> = {}) => {
        const header = encode({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk, ...headers });
        const payload = encode({ aud: issuer, nonce, iat: Math.floor(Date.now() / 1000), ...claims });
        const input = `${header}.${payload}`;
        return `${input}.${sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
      };
      const credential = async (issuer: string, accessToken: string, body: unknown, port = apiPort) => fetch(`${issuer}/credential`.replace(configEnv.PUBLIC_URL, `http://127.0.0.1:${port}`), { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${accessToken}` }, body: JSON.stringify(body) });
      const issued = await issue();
      const issuerService = application!.runtime.agent.dependencyManager.resolve(OpenId4VcIssuerService);
      const update = issuerService.updateState.bind(issuerService);
      let releaseOffer!: () => void, signalOffer!: () => void;
      const offerPause = new Promise<void>(resolve => { releaseOffer = resolve; });
      const offerStarted = new Promise<void>(resolve => { signalOffer = resolve; });
      let pauseFirst = true;
      issuerService.updateState = async (...args) => { if (args[2] === 'OfferUriRetrieved' && pauseFirst) { pauseFirst = false; signalOffer(); await offerPause; } return update(...args); };
      const delayedOffer = resolve(issued.offer);
      issuanceTest.after(async () => { releaseOffer(); issuerService.updateState = update; await delayedOffer.catch(() => {}); });
      await offerStarted;
      const offer = (await application!.runtime.agent.openid4vc.issuer.getIssuanceSessionById(issued.id)).credentialOfferPayload;
      const grant = offer.grants?.['urn:ietf:params:oauth:grant-type:pre-authorized_code']; assert.ok(grant);
      const issuer: string = offer.credential_issuer, code: string = grant['pre-authorized_code'];
      const issuerPath = new URL(issuer).pathname;
      const metadata = await (await fetch(`${origin}/.well-known/openid-credential-issuer${issuerPath}`)).json();
      const getNonce = async () => {
        const response = await fetch(metadata.nonce_endpoint.replace(configEnv.PUBLIC_URL, origin), { method: 'POST' });
        assert.equal(response.status, 200);
        assertPrivateHeaders(response);
        const { c_nonce } = await response.json();
        assert.equal(typeof c_nonce, 'string');
        return c_nonce as string;
      };
      for (const [method, path] of [
        ['GET', 'authorize'], ['GET', 'redirect'], ['POST', 'par'], ['POST', 'challenge'],
        ['POST', 'client-attestation-challenge'], ['POST', 'deferred-credential'],
      ]) {
        for (const alias of [path, path.toUpperCase() + '/']) {
          const response = await fetch(`${origin}${issuerPath}/${alias}`, { method, redirect: 'manual' });
          assert.equal(response.status, 404);
          assert.deepEqual(await response.json(), { error: 'unsupported_issuer_endpoint' });
        }
        for (const [headers, body] of [
          [{ 'content-type': 'application/json' }, '{'],
          [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
          [{ 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, 'a=%ZZ'],
        ] as const) {
          const malformedDisabled = await fetch(`${origin}${issuerPath}/${path}`, { method: 'POST', headers, body, redirect: 'manual' });
          assert.equal(malformedDisabled.status, 404, `active disabled POST ${path}`);
          assert.deepEqual(await malformedDisabled.json(), { error: 'unsupported_issuer_endpoint' });
        }
      }
      const wrongCode = await token(issuer, 'wrong-code');
      assert.equal(wrongCode.status, 400);
      assert.equal((await wrongCode.json()).error, 'invalid_grant');
      for (const [name, value] of [['tx_code', 'unsupported'], ['client_assertion', 'unsupported'], ['pre-authorized_code', '']]) {
        const response = await token(issuer, code, apiPort, { [name]: value });
        assert.equal(response.status, 400);
        assert.deepEqual(await response.json(), { error: 'invalid_request' });
      }
      const tokenBody = { grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code', 'pre-authorized_code': code };
      for (const headers of [
        { 'content-type': 'application/json' },
        ...['authorization', 'dpop', 'oauth-client-attestation', 'oauth-client-attestation-pop'].map(name => ({ 'content-type': 'application/x-www-form-urlencoded', [name]: 'unsupported' })),
      ]) {
        const body = headers['content-type'] === 'application/json' ? JSON.stringify(tokenBody) : new URLSearchParams(tokenBody);
        const response = await fetch(`${origin}${issuerPath}/token`, { method: 'POST', headers, body });
        assert.equal(response.status, 400);
        assert.deepEqual(await response.json(), { error: 'invalid_request' });
      }
      const activeIssuer = await application!.runtime.agent.openid4vc.issuer.getIssuerByIssuerId(application!.runtime.identity.issuerId);
      const alternate = await application!.runtime.agent.openid4vc.issuer.createIssuer({ credentialConfigurationsSupported: activeIssuer.credentialConfigurationsSupported });
      const alternateOffer = await application!.runtime.agent.openid4vc.issuer.createCredentialOffer({ issuerId: alternate.issuerId, credentialConfigurationIds: ['membership'], version: 'v1', preAuthorizedCodeFlowConfig: {} });
      assert.equal((await fetch(`${origin}/api/issuance-sessions/${alternateOffer.issuanceSession.id}`, { headers: management })).status, 404);
      assert.equal((await token(`${configEnv.PUBLIC_URL}/issuer/${alternate.issuerId}`, code)).status, 404, 'An existing but inactive issuer cannot redeem the active issuer grant');
      for (const candidateIssuerId of [alternate.issuerId, randomUUID()]) {
        for (const disabledPath of ['authorize', 'par', 'challenge', 'client-attestation-challenge', 'deferred-credential', 'redirect']) {
          for (const [headers, body] of [
            [{ 'content-type': 'application/json' }, '{'],
            [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
            [{ 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, 'a=%ZZ'],
          ] as const) {
            const rejected = await fetch(`${origin}/issuer/${candidateIssuerId}/${disabledPath}`, { method: 'POST', headers, body, redirect: 'manual' });
            assert.equal(rejected.status, 404, `${candidateIssuerId}/${disabledPath}`);
            assert.equal(rejected.headers.get('cache-control'), 'no-store');
            assert.deepEqual(await rejected.json(), { error: 'unknown_issuer' });
          }
        }
        for (const discoveryPath of [
          `/.well-known/openid-credential-issuer/issuer/${candidateIssuerId}`,
          `/.WELL-KNOWN/openid-credential-issuer/ISSUER/${candidateIssuerId}/`,
          `/.well-known/oauth-authorization-server/issuer/${candidateIssuerId}`,
          `/.WELL-KNOWN/oauth-authorization-server/ISSUER/${candidateIssuerId}/`,
          `/issuer/${candidateIssuerId}/.well-known/openid-credential-issuer`,
          `/issuer/${candidateIssuerId}/.WELL-KNOWN/openid-credential-issuer/`,
          `/issuer/${candidateIssuerId}/.well-known/oauth-authorization-server`,
          `/issuer/${candidateIssuerId}/.WELL-KNOWN/oauth-authorization-server/`,
        ]) {
          const response = await fetch(`${origin}${discoveryPath}`);
          assert.equal(response.status, 404, discoveryPath);
          assert.deepEqual(await response.json(), { error: 'unknown_issuer' }, discoveryPath);
          assert.equal(response.headers.get('cache-control'), 'no-store', discoveryPath);
        }
      }
      const getWithBody = (path: string, contentType: string, body: string) => new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; text: string }>((resolve, reject) => {
        const req = httpRequest(`${origin}${path}`, {
          method: 'GET',
          headers: ['Host', new URL(origin).host, 'Content-Type', contentType, 'Content-Length', String(Buffer.byteLength(body))],
        }, async res => {
          const chunks: Buffer[] = [];
          for await (const chunk of res) chunks.push(chunk);
          resolve({ status: res.statusCode!, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') });
        });
        req.on('error', reject);
        req.end(body);
      });
      for (const activeDiscoveryPath of [
        `/.well-known/openid-credential-issuer${issuerPath}`,
        `/.WELL-KNOWN/openid-credential-issuer${issuerPath}/`,
        `/.well-known/oauth-authorization-server${issuerPath}`,
        `/.WELL-KNOWN/oauth-authorization-server${issuerPath}/`,
        `${issuerPath}/.well-known/openid-credential-issuer`,
        `${issuerPath}/.WELL-KNOWN/openid-credential-issuer/`,
        `${issuerPath}/.well-known/oauth-authorization-server`,
        `${issuerPath}/.WELL-KNOWN/oauth-authorization-server/`,
      ]) {
        const response = await fetch(`${origin}${activeDiscoveryPath}`);
        assert.equal(response.status, 200, activeDiscoveryPath);
        assert.equal(response.headers.get('cache-control'), null, activeDiscoveryPath);
        await response.json();
        for (const [contentType, body] of [
          ['application/json', '{'],
          ['application/json; charset=utf-16', '{}'],
          ['application/x-www-form-urlencoded; charset=utf-16', 'a=%ZZ'],
        ] as const) {
          const withUnexpectedBody = await getWithBody(activeDiscoveryPath, contentType, body);
          assert.equal(withUnexpectedBody.status, 200, `${activeDiscoveryPath} ${contentType}`);
          assert.equal(withUnexpectedBody.headers['cache-control'], undefined, activeDiscoveryPath);
        }
      }
      for (const [contentType, body] of [
        ['application/json', '{'],
        ['application/json; charset=utf-16', '{}'],
        ['application/x-www-form-urlencoded; charset=utf-16', 'a=%ZZ'],
      ] as const) {
        const jwksWithBody = await getWithBody(`${issuerPath}/jwks`, contentType, body);
        assert.equal(jwksWithBody.status, 200, `jwks ${contentType}`);
        assert.equal(jwksWithBody.headers['cache-control'], undefined);
        const statusWithBody = await getWithBody(`/status-lists/${application!.runtime.identity.cohortId}`, contentType, body);
        assert.equal(statusWithBody.status, 200, `status-list ${contentType}`);
        assert.equal(statusWithBody.headers['cache-control'], 'no-store');
        const unknownStatusWithBody = await getWithBody('/status-lists/unknown-cohort', contentType, body);
        assert.equal(unknownStatusWithBody.status, 404, `unknown status-list ${contentType}`);
        assert.equal(unknownStatusWithBody.headers['cache-control'], 'no-store');
        assert.deepEqual(JSON.parse(unknownStatusWithBody.text), { error: 'unknown_cohort' });
      }
      const oversizedMountBody = 'x'.repeat(33 * 1024);
      const sendMountRequest = (method: string, path: string, contentType: string, body: string) =>
        new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; text: string }>((resolve, reject) => {
          const req = httpRequest(`${origin}${path}`, {
            method,
            headers: ['Host', new URL(origin).host, 'Content-Type', contentType, 'Content-Length', String(Buffer.byteLength(body))],
          }, async res => {
            const chunks: Buffer[] = [];
            for await (const chunk of res) chunks.push(chunk);
            resolve({ status: res.statusCode!, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') });
          });
          req.on('error', reject);
          req.end(body);
        });
      for (const [contentType, body] of [
        ['application/json', '{'],
        ['application/json; charset=utf-16', '{}'],
        ['application/x-www-form-urlencoded; charset=utf-16', 'a=%ZZ'],
        ['application/json', oversizedMountBody],
      ] as const) {
        for (const method of ['GET', 'POST']) {
          for (const path of ['/issuer', '/issuer/', '/issuer//jwks', '/issuer//token']) {
            const rejected = await sendMountRequest(method, path, contentType, body);
            assert.equal(rejected.status, 404, `${method} ${path} ${contentType}`);
            assert.equal(rejected.headers['cache-control'], 'no-store', `${method} ${path}`);
            assert.deepEqual(JSON.parse(rejected.text), { error: 'unknown_issuer' });
          }
          for (const path of ['/verifier', '/verifier/']) {
            const rejected = await sendMountRequest(method, path, contentType, body);
            assert.equal(rejected.status, 404, `${method} ${path} ${contentType}`);
            assert.equal(rejected.headers['cache-control'], 'no-store', `${method} ${path}`);
            assert.equal(rejected.headers['referrer-policy'], 'no-referrer', `${method} ${path}`);
            assert.deepEqual(JSON.parse(rejected.text), { error: 'unknown_verifier' });
          }
        }
      }
      const foreignGrant = alternateOffer.issuanceSession.credentialOfferPayload.grants?.['urn:ietf:params:oauth:grant-type:pre-authorized_code']; assert.ok(foreignGrant);
      const foreignResponse = await token(issuer, foreignGrant['pre-authorized_code']);
      assert.equal(foreignResponse.status, 400, 'A foreign issuer grant at the active endpoint is a protocol rejection');
      assert.equal((await foreignResponse.json()).error, 'invalid_grant');
      assert.equal((await application!.runtime.agent.openid4vc.issuer.getIssuanceSessionById(alternateOffer.issuanceSession.id)).state, 'OfferCreated');
      for (const claimedIssuer of [alternate.issuerId, application!.runtime.identity.issuerId]) assert.equal(await application!.runtime.agent.genericRecords.findById(`credspan:token-attempt:${claimedIssuer}:${alternateOffer.issuanceSession.id}`), null, 'Foreign grants must not burn either issuer claim');

      for (const suffix of ['token', 'TOKEN', 'token/', 'ToKeN/']) {
        const response = await fetch(`${origin}${issuerPath}/${suffix}`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...tokenBody, grant_type: 'refresh_token' }) });
        assert.equal(response.status, 400);
        assert.deepEqual(await response.json(), { error: 'unsupported_grant_type' });
      }
      const encodedValidForm = new URLSearchParams(tokenBody).toString();
      const issuanceSessions = application!.runtime.agent.dependencyManager.resolve(OpenId4VcIssuanceSessionRepository);
      const issuanceSessionsBefore = (await issuanceSessions.getAll(application!.runtime.agent.context)).length;
      const recordsBeforeUnknownIssuer = (await application!.runtime.agent.genericRecords.getAll()).length;
      // Unknown/inactive issuer aliases must return 404 unknown_issuer even on bad charsets, JSON payloads, or multiple Content-Type headers.
      for (const [label, path, headers, body] of [
        ['inactive bad charset', `/issuer/${alternate.issuerId}/ToKeN/`, { 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, encodedValidForm],
        ['unknown invalid percent', `/issuer/${randomUUID()}/token`, { 'content-type': 'application/x-www-form-urlencoded' }, 'grant_type=%ZZ'],
        ['inactive token json', `/issuer/${alternate.issuerId}/ToKeN/`, { 'content-type': 'application/json' }, '{'],
        ['unknown token json utf-16', `/issuer/${randomUUID()}/token`, { 'content-type': 'application/json; charset=utf-16' }, '{}'],
        ['inactive token gzip header', `/issuer/${alternate.issuerId}/ToKeN/`, { 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' }, encodedValidForm],
        ['unknown token gzip header', `/issuer/${randomUUID()}/token`, { 'content-type': 'application/json', 'content-encoding': 'gzip' }, '{}'],
      ] as const) {
        const rejected = await fetch(`${origin}${path}`, { method: 'POST', headers, body });
        assert.equal(rejected.status, 404, label);
        assertPrivateHeaders(rejected);
        assert.deepEqual(await rejected.json(), { error: 'unknown_issuer' }, label);
      }
      const malformedCredentialUtf8 = Buffer.concat([
        Buffer.from('{"credential_configuration_id":"membership","wallet_extension":{"label":"'),
        Buffer.from([0xc3, 0x28]),
        Buffer.from('"}}'),
      ]);
      for (const candidateIssuerId of [alternate.issuerId, randomUUID()]) {
        for (const alias of ['credential', 'CREDENTIAL', 'credential/', 'CrEdEnTiAl/']) {
          for (const [label, headers, body] of [
            ['malformed json', { 'content-type': 'application/json' }, '{'],
            ['utf-16 charset', { 'content-type': 'application/json; charset=utf-16' }, '{}'],
            ['malformed utf-8 bytes', { 'content-type': 'application/json' }, malformedCredentialUtf8],
            ['duplicate json keys', { 'content-type': 'application/json' }, '{"credential_configuration_id":"membership","credential_configuration_id":"membership"}'],
            ['gzip content-encoding', { 'content-type': 'application/json', 'content-encoding': 'gzip' }, '{}'],
          ] as const) {
            const rejected = await fetch(`${origin}/issuer/${candidateIssuerId}/${alias}`, { method: 'POST', headers, body });
            assert.equal(rejected.status, 404, `${candidateIssuerId} ${alias} ${label}`);
            assertPrivateHeaders(rejected);
            assert.deepEqual(await rejected.json(), { error: 'unknown_issuer' });
          }
          const multiCtCredential = await new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
            const req = httpRequest(`${origin}/issuer/${candidateIssuerId}/${alias}`, {
              method: 'POST',
              headers: [
                'Host', new URL(origin).host,
                'Content-Type', 'application/json; charset=utf-8',
                'Content-Type', 'application/json; charset=utf-16',
              ],
            }, async res => {
              const chunks: Buffer[] = [];
              for await (const chunk of res) chunks.push(chunk);
              resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
            });
            req.on('error', reject);
            req.end('{}');
          });
          assert.equal(multiCtCredential.status, 404, `${candidateIssuerId} ${alias} multi-ct`);
          assert.equal(multiCtCredential.headers['cache-control'], 'no-store');
          assert.equal(multiCtCredential.headers['referrer-policy'], 'no-referrer');
          assert.deepEqual(multiCtCredential.body, { error: 'unknown_issuer' });
        }
      }
      assert.equal((await issuanceSessions.getAll(application!.runtime.agent.context)).length, issuanceSessionsBefore);
      assert.equal((await application!.runtime.agent.genericRecords.getAll()).length, recordsBeforeUnknownIssuer);
      const inactiveMultiCt = await new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
        const req = httpRequest(`${origin}/issuer/${alternate.issuerId}/token`, {
          method: 'POST',
          headers: [
            'Host', new URL(origin).host,
            'Content-Type', 'application/x-www-form-urlencoded; charset=utf-8',
            'Content-Type', 'application/x-www-form-urlencoded; charset=utf-16',
          ],
        }, async res => {
          const chunks: Buffer[] = [];
          for await (const chunk of res) chunks.push(chunk);
          resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
        });
        req.on('error', reject);
        req.end(encodedValidForm);
      });
      assert.equal(inactiveMultiCt.status, 404);
      assert.equal(inactiveMultiCt.headers['cache-control'], 'no-store');
      assert.equal(inactiveMultiCt.headers['referrer-policy'], 'no-referrer');
      assert.deepEqual(inactiveMultiCt.body, { error: 'unknown_issuer' });

      // Rejected token envelopes on the active issuer must return 400 invalid_request without burning the pre-authorized grant.
      for (const [label, headers, body] of [
        ['iso-8859-1 charset', { 'content-type': 'application/x-www-form-urlencoded; charset=iso-8859-1' }, encodedValidForm],
        ['utf-16 charset', { 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, encodedValidForm],
        ['empty charset', { 'content-type': 'application/x-www-form-urlencoded; charset=' }, encodedValidForm],
        ['repeated charset', { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8; charset=utf-8' }, encodedValidForm],
        ['malformed content-type param', { 'content-type': 'application/x-www-form-urlencoded; foo' }, encodedValidForm],
        ['invalid percent encoding', { 'content-type': 'application/x-www-form-urlencoded' }, `${encodedValidForm}&wallet_extension=%ZZ`],
        ['percent invalid utf-8', { 'content-type': 'application/x-www-form-urlencoded' }, `${encodedValidForm}&wallet_extension=%C3%28`],
        ['raw malformed utf-8 bytes', { 'content-type': 'application/x-www-form-urlencoded' }, Buffer.concat([Buffer.from(`${encodedValidForm}&wallet_extension=`), Buffer.from([0xc3, 0x28])])],
        ['encoded duplicate pre-authorized_code', { 'content-type': 'application/x-www-form-urlencoded' }, `${encodedValidForm}&%70re-authorized_code=${encodeURIComponent(code)}`],
        ['encoded duplicate __proto__', { 'content-type': 'application/x-www-form-urlencoded' }, `${encodedValidForm}&__proto__=one&%5F_proto__=two`],
      ] as const) {
        const rejected = await fetch(`${origin}${issuerPath}/token`, { method: 'POST', headers, body });
        assert.equal(rejected.status, 400, label);
        assertPrivateHeaders(rejected);
        assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, label);
      }
      const activeMultiCt = await new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
        const req = httpRequest(`${origin}${issuerPath}/token`, {
          method: 'POST',
          headers: [
            'Host', new URL(origin).host,
            'Content-Type', 'application/x-www-form-urlencoded; charset=utf-8',
            'Content-Type', 'application/x-www-form-urlencoded; charset=utf-16',
          ],
        }, async res => {
          const chunks: Buffer[] = [];
          for await (const chunk of res) chunks.push(chunk);
          resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
        });
        req.on('error', reject);
        req.end(encodedValidForm);
      });
      assert.equal(activeMultiCt.status, 400);
      assert.equal(activeMultiCt.headers['cache-control'], 'no-store');
      assert.equal(activeMultiCt.headers['referrer-policy'], 'no-referrer');
      assert.deepEqual(activeMultiCt.body, { error: 'invalid_request' });

      // Live PostgreSQL active/inactive issuer checks on /nonce aliases before Credo's createNonce runs.
      const trackedCreateNonce = issuerService.createNonce.bind(issuerService);
      let nonceCalls = 0;
      issuerService.createNonce = async (...args) => {
        nonceCalls++;
        return trackedCreateNonce(...args);
      };
      try {
        for (const candidateIssuerId of [alternate.issuerId, randomUUID()]) {
          for (const alias of ['nonce', 'NONCE', 'nonce/', 'NoNcE/']) {
            for (const [label, headers, body] of [
              ['malformed json', { 'content-type': 'application/json' }, '{'],
              ['non-empty json', { 'content-type': 'application/json' }, '{}'],
              ['utf-16 charset', { 'content-type': 'application/json; charset=utf-16' }, ''],
              ['non-empty text', { 'content-type': 'text/plain' }, 'hello'],
              ['gzip content-encoding', { 'content-type': 'application/json', 'content-encoding': 'gzip' }, '{}'],
            ] as const) {
              const rejected = await fetch(`${origin}/issuer/${candidateIssuerId}/${alias}`, { method: 'POST', headers, body });
              assert.equal(rejected.status, 404, `${candidateIssuerId} ${alias} ${label}`);
              assertPrivateHeaders(rejected);
              assert.deepEqual(await rejected.json(), { error: 'unknown_issuer' });
            }
            const rejectedQuery = await fetch(`${origin}/issuer/${candidateIssuerId}/${alias}?unexpected=1`, { method: 'POST' });
            assert.equal(rejectedQuery.status, 404, `${candidateIssuerId} ${alias} query`);
            assertPrivateHeaders(rejectedQuery);
            assert.deepEqual(await rejectedQuery.json(), { error: 'unknown_issuer' });

            const multiCtNonce = await new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
              const req = httpRequest(`${origin}/issuer/${candidateIssuerId}/${alias}`, {
                method: 'POST',
                headers: [
                  'Host', new URL(origin).host,
                  'Content-Type', 'application/json; charset=utf-8',
                  'Content-Type', 'application/json; charset=utf-16',
                ],
              }, async res => {
                const chunks: Buffer[] = [];
                for await (const chunk of res) chunks.push(chunk);
                resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
              });
              req.on('error', reject);
              req.end('{}');
            });
            assert.equal(multiCtNonce.status, 404, `${candidateIssuerId} ${alias} multi-ct`);
            assert.equal(multiCtNonce.headers['cache-control'], 'no-store');
            assert.equal(multiCtNonce.headers['referrer-policy'], 'no-referrer');
            assert.deepEqual(multiCtNonce.body, { error: 'unknown_issuer' });
          }
        }
        const oversizedNonce = await fetch(`${origin}${issuerPath}/nonce`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: 'x'.repeat(33 * 1024),
        });
        assert.equal(oversizedNonce.status, 413);
        assertPrivateHeaders(oversizedNonce);
        assert.deepEqual(await oversizedNonce.json(), { error: 'invalid_body' });

        for (const [label, path, headers, body] of [
          ['non-empty json', `${issuerPath}/nonce`, { 'content-type': 'application/json' }, '{}'],
          ['malformed json', `${issuerPath}/NONCE/`, { 'content-type': 'application/json' }, '{'],
          ['non-empty form', `${issuerPath}/nonce`, { 'content-type': 'application/x-www-form-urlencoded' }, 'a=b'],
          ['non-empty text', `${issuerPath}/nonce`, { 'content-type': 'text/plain' }, 'hello'],
          ['utf-16 charset', `${issuerPath}/nonce`, { 'content-type': 'application/json; charset=utf-16' }, ''],
          ['empty charset', `${issuerPath}/nonce`, { 'content-type': 'application/json; charset=' }, ''],
          ['unexpected query', `${issuerPath}/nonce?unexpected=1`, {}, ''],
          ['gzip content-encoding', `${issuerPath}/nonce`, { 'content-type': 'application/json', 'content-encoding': 'gzip' }, '{}'],
        ] as const) {
          const rejected = await fetch(`${origin}${path}`, { method: 'POST', headers, body });
          assert.equal(rejected.status, 400, label);
          assertPrivateHeaders(rejected);
          assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, label);
        }
        const activeNonceMultiCt = await new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
          const req = httpRequest(`${origin}${issuerPath}/nonce`, {
            method: 'POST',
            headers: [
              'Host', new URL(origin).host,
              'Content-Type', 'application/json; charset=utf-8',
              'Content-Type', 'application/json; charset=utf-16',
            ],
          }, async res => {
            const chunks: Buffer[] = [];
            for await (const chunk of res) chunks.push(chunk);
            resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
          });
          req.on('error', reject);
          req.end();
        });
        assert.equal(activeNonceMultiCt.status, 400);
        assert.equal(activeNonceMultiCt.headers['cache-control'], 'no-store');
        assert.equal(activeNonceMultiCt.headers['referrer-policy'], 'no-referrer');
        assert.deepEqual(activeNonceMultiCt.body, { error: 'invalid_request' });
        assert.equal(nonceCalls, 0);

        const validNonceCases: Array<[string, Record<string, string>]> = [
          [new URL(metadata.nonce_endpoint).pathname, {}],
          [`${issuerPath}/NONCE`, {}],
          [`${issuerPath}/nonce/`, {}],
          [`${issuerPath}/NoNcE/`, { 'content-type': 'application/json; charset=utf-8' }],
        ];
        for (const [path, headers] of validNonceCases) {
          const okNonce = await fetch(`${origin}${path}`, { method: 'POST', headers });
          assert.equal(okNonce.status, 200, path);
          assertPrivateHeaders(okNonce);
          assert.equal(okNonce.headers.get('pragma'), 'no-cache');
          const noncePayload = await okNonce.json() as { c_nonce: unknown };
          assert.equal(typeof noncePayload.c_nonce, 'string');
          assert.ok((noncePayload.c_nonce as string).length > 0);
        }
        assert.equal(nonceCalls, validNonceCases.length);
      } finally {
        issuerService.createNonce = trackedCreateNonce;
      }

      assert.equal((await info(issued.id)).tokenConsumed, false);
      const responses = await Promise.all([token(issuer, code), token(issuer, code, secondPort)]);
      assert.deepEqual(responses.map(response => response.status).sort(), [200, 400]);
      responses.forEach(assertPrivateHeaders);
      const tokenResponse = await responses.find(response => response.ok)!.json();
      assert.equal((await info(issued.id)).state, 'AccessTokenCreated');
      const malformedJson = await fetch(`${origin}${issuerPath}/credential`, {
        method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokenResponse.access_token}` }, body: '{',
      });
      assert.equal(malformedJson.status, 400);
      assertPrivateHeaders(malformedJson);
      assert.deepEqual(await malformedJson.json(), { error: 'invalid_credential_request' });
      const body = { credential_configuration_id: 'membership', proofs: { jwt: [proof(issuer, await getNonce())] } };
      const unknownConfiguration = await credential(issuer, tokenResponse.access_token, { ...body, credential_configuration_id: 'other-membership' });
      assert.equal(unknownConfiguration.status, 400);
      assertPrivateHeaders(unknownConfiguration);
      assert.deepEqual(await unknownConfiguration.json(), { error: 'unknown_credential_configuration' });
      for (const credential_configuration_id of [undefined, '', 42]) {
        const malformed = await credential(issuer, tokenResponse.access_token, { ...body, credential_configuration_id });
        assert.equal(malformed.status, 400);
        assert.deepEqual(await malformed.json(), { error: 'invalid_credential_request' });
      }
      const invalidToken = await credential(issuer, 'invalid-token', body);
      assert.equal(invalidToken.status, 401);
      assert.match(invalidToken.headers.get('www-authenticate') ?? '', /^Bearer error="invalid_token"(?:,|$)/);
      assertPrivateHeaders(invalidToken);
      const missingProof = await credential(issuer, tokenResponse.access_token, { credential_configuration_id: 'membership' });
      assert.equal(missingProof.status, 400);
      assertPrivateHeaders(missingProof);
      assert.deepEqual(await missingProof.json(), { error: 'invalid_proof' });
      const unsupportedIdentifier = { ...body, credential_identifier: 'unsupported' };
      const invalidIdentifier = await credential(issuer, tokenResponse.access_token, unsupportedIdentifier);
      assert.equal(invalidIdentifier.status, 400);
      assert.deepEqual(await invalidIdentifier.json(), { error: 'invalid_credential_request' });
      assert.equal((await credential(issuer, tokenResponse.access_token, { credential_configuration_id: 'membership', proofs: { jwt: [body.proofs.jwt[0], body.proofs.jwt[0]] } })).status, 400);
      for (const suffix of ['CREDENTIAL', 'credential/', 'CrEdEnTiAl/']) assert.equal((await fetch(`${issuer}/${suffix}`.replace(configEnv.PUBLIC_URL, origin), { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokenResponse.access_token}` }, body: JSON.stringify(unsupportedIdentifier) })).status, 400);
      const proofToken = JSON.stringify(body.proofs.jwt[0]);
      for (const rawDuplicate of [
        `{"credential_configuration_id":"membership","credential_configuration_id":"membership","proofs":{"jwt":[${proofToken}]}}`,
        `{"credential_configuration_id":"membership","proofs":{"jwt":[${proofToken}],"jwt":[${proofToken}]}}`,
      ]) {
        const duplicateResponse = await fetch(`${origin}${issuerPath}/credential`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${tokenResponse.access_token}` },
          body: rawDuplicate,
        });
        assert.equal(duplicateResponse.status, 400);
        assertPrivateHeaders(duplicateResponse);
        assert.deepEqual(await duplicateResponse.json(), { error: 'invalid_credential_request' });
      }
      assert.equal((await info(issued.id)).credentialAttempted, false);
      const extendedBody = { ...body, credentialId: 'forged' };
      const credentials = await Promise.all([credential(issuer, tokenResponse.access_token, extendedBody), credential(issuer, tokenResponse.access_token, extendedBody, secondPort)]);
      assert.deepEqual(credentials.map(response => response.status).sort(), [200, 400]);
      credentials.forEach(assertPrivateHeaders);
      const result = await credentials.find(response => response.ok)!.json();
      assert.equal(result.credentials.length, 1);
      const compact = result.credentials[0].credential as string;
      const payload = decodeJwt(compact.split('~')[0]);
      assert.equal(payload.jti, issued.credentialId);
      assert.equal(new Date(Number(payload.exp) * 1000).toISOString(), issued.expiresAt);
      const disclosures = compact.split('~').slice(1).filter(Boolean).map(value => JSON.parse(Buffer.from(value, 'base64url').toString()));
      assert.ok(disclosures.some(value => value[1] === 'memberId' && value[2] === 'race-member'));
      assert.equal((await info(issued.id)).state, 'Completed', 'A stale losing endpoint catch must not overwrite the winning state');
      releaseOffer(); await delayedOffer; issuerService.updateState = update;
      assert.equal((await info(issued.id)).state, 'Completed', 'A delayed offer GET cannot overwrite a completed issuance');
      await stopSecond(); await startSecond();
      assert.equal((await token(issuer, code, secondPort)).status, 400);
      assert.equal((await credential(issuer, tokenResponse.access_token, body, secondPort)).status, 400);
      assert.equal((await info(issued.id)).state, 'Completed');
      const identityBefore = application!.runtime.identity;
      await stopSecond(); await application!.close(); application = undefined;
      await docker('restart', `${label}-pg`);
      await waitFor(async () => (await docker('exec', `${label}-pg`, 'pg_isready', '-U', 'credspan')).includes('accepting'));
      configEnv.POSTGRES_HOST = `127.0.0.1:${(await docker('port', `${label}-pg`, '5432/tcp')).split(':').at(-1)!}`;
      application = await createApplication(readConfig(configEnv));
      await application.app.listen(apiPort, '0.0.0.0');
      assert.deepEqual(application.runtime.identity, identityBefore);
      assert.equal((await info(issued.id)).credentialId, issued.credentialId);
      assert.equal((await info(issued.id)).tokenConsumed, true);
      assert.equal((await info(issued.id)).credentialAttempted, true);
      assert.equal((await token(issuer, code)).status, 400);
      assert.equal((await credential(issuer, tokenResponse.access_token, body)).status, 400);
      assert.equal((await info(issued.id)).state, 'Completed');
      const expired = await issue(), expiredOffer = await resolve(expired.offer);
      const expiredTokenResponse = await token(issuer, expiredOffer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code']);
      assert.equal(expiredTokenResponse.status, 200); const expiredToken = await expiredTokenResponse.json();
      const expiredSession = await application.runtime.agent.openid4vc.issuer.getIssuanceSessionById(expired.id);
      expiredSession.issuanceMetadata!.expiresAt = Math.floor(Date.now() / 1000) - 1;
      await application.runtime.agent.dependencyManager.resolve(OpenId4VcIssuanceSessionRepository).update(application.runtime.agent.context, expiredSession);
      assert.equal((await credential(issuer, expiredToken.access_token, { credential_configuration_id: 'membership', proofs: { jwt: [proof(issuer, expiredToken.c_nonce)] } })).status, 400);
      assert.ok(Date.parse((await info(expired.id)).expiresAt) < Date.now());
      const failed = await issue(), failedOffer = await resolve(failed.offer);
      const failedCode = failedOffer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'];
      const failedTokenResponse = await token(issuer, failedCode); assert.equal(failedTokenResponse.status, 200);
      const failedToken = await failedTokenResponse.json();
      const goodProof = proof(issuer, failedToken.c_nonce);
      const pieces = goodProof.split('.'); pieces[2] = (pieces[2][0] === 'A' ? 'B' : 'A') + pieces[2].slice(1);
      const invalidSignature = await credential(issuer, failedToken.access_token, { credential_configuration_id: 'membership', proofs: { jwt: [pieces.join('.')] } });
      assert.equal(invalidSignature.status, 400);
      assert.equal((await invalidSignature.json()).error, 'invalid_proof');
      assert.equal((await info(failed.id)).credentialAttempted, true);
      assert.equal((await credential(issuer, failedToken.access_token, { credential_configuration_id: 'membership', proofs: { jwt: [goodProof] } })).status, 400, 'Post-claim proof failure requires a fresh issuance offer');
      const now = Math.floor(Date.now() / 1000);
      const rejectedProofs: [string, Record<string, unknown>, Record<string, unknown>, string][] = [
        ['missing creation time', { iat: undefined }, {}, 'invalid_proof'],
        ['stale creation time', { iat: now - 120 }, {}, 'invalid_proof'],
        ['future creation time', { iat: now + 120 }, {}, 'invalid_proof'],
        ['missing nonce', { nonce: undefined }, {}, 'invalid_proof'],
        ['invalid nonce', { nonce: 'invalid' }, {}, 'invalid_nonce'],
        ['wrong audience', { aud: 'https://other-issuer.example' }, {}, 'invalid_proof'],
        ['unsupported algorithm', {}, { alg: 'ES384' }, 'invalid_proof'],
        ['wrong proof type', {}, { typ: 'JWT' }, 'invalid_proof'],
        ['unsupported curve', {}, { jwk: { ...jwk, crv: 'P-384' } }, 'invalid_proof'],
        ['alternate key source', {}, { kid: 'unexpected-key' }, 'invalid_proof'],
        ['key attestation header', {}, { key_attestation: 'unsupported' }, 'invalid_proof'],
        ['critical header', {}, { crit: ['custom'], custom: true }, 'invalid_proof'],
      ];
      const redeem = (accessToken: string, jwt: string) => credential(issuer, accessToken, { credential_configuration_id: 'membership', proofs: { jwt: [jwt] } });
      for (const [label, claims, headers, error] of rejectedProofs) {
        const session = await issue(), offer = await resolve(session.offer);
        const response = await token(issuer, offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code']);
        assert.equal(response.status, 200);
        const { access_token } = await response.json();
        const nonce = await getNonce();
        const rejected = await redeem(access_token, proof(issuer, nonce, claims, headers));
        assert.equal(rejected.status, 400, label);
        assert.deepEqual(await rejected.json(), { error, error_description: 'Credential proof rejected; create a fresh offer' }, label);
        const retry = await redeem(access_token, proof(issuer, nonce));
        assert.equal(retry.status, 400, label);
        assert.equal((await retry.json()).error, 'credential_request_denied', label);
        const state = await info(session.id);
        assert.equal(state.credentialAttempted, true, label);
        assert.equal(state.state, 'Error', label);
      }
      const backendFailure = await issue(), backendOffer = await resolve(backendFailure.offer);
      const backendToken = await token(issuer, backendOffer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code']);
      assert.equal(backendToken.status, 200);
      const { access_token } = await backendToken.json();
      const backendProof = proof(issuer, await getNonce());
      const backendService = application.runtime.agent.dependencyManager.resolve(OpenId4VcIssuerService);
      const originalCreateNonce = backendService.createNonce;
      backendService.createNonce = async () => { throw Error('Synthetic credential backend failure'); };
      try {
        const response = await redeem(access_token, backendProof);
        assert.equal(response.status, 500);
        assert.deepEqual(await response.json(), { error: 'server_error' });
      } finally { backendService.createNonce = originalCreateNonce; }
      assert.equal((await info(backendFailure.id)).credentialAttempted, true);
      assert.equal((await redeem(access_token, backendProof)).status, 400);
      const ambiguous = await issue(), ambiguousOffer = await resolve(ambiguous.offer);
      const service = application!.runtime.agent.dependencyManager.resolve(OpenId4VcIssuerService);
      const nonce = service.createNonce;
      service.createNonce = async () => { throw Error('Synthetic failure after token claim'); };
      try { assert.equal((await token(issuer, ambiguousOffer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'])).status, 500); } finally { service.createNonce = nonce; }
      assert.equal((await info(ambiguous.id)).tokenConsumed, true);
      assert.equal((await token(issuer, ambiguousOffer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'])).status, 400);
      await stopSecond();
    });
    await t.test('delayed presentation-request GET cannot overwrite ResponseVerified', async requestTest => {
      const flow = await create();
      const service = application!.runtime.agent.dependencyManager.resolve(OpenId4VpVerifierService);
      const update = service.updateState.bind(service);
      let release!: () => void, started!: () => void;
      const pause = new Promise<void>(resolve => { release = resolve; });
      const reached = new Promise<void>(resolve => { started = resolve; });
      let first = true;
      service.updateState = async (...args) => { if (args[2] === 'RequestUriRetrieved' && first) { first = false; started(); await pause; } return update(...args); };
      const pending = fetch(new URL(flow.request).searchParams.get('request_uri')!.replace(configEnv.PUBLIC_URL, origin));
      requestTest.after(async () => { release(); service.updateState = update; await pending.catch(() => {}); });
      await reached;
      assert.equal((await walletPost(`/wallet/${walletId}/credentials/present`, { requestUrl: flow.request })).transmission_success, true);
      release(); assert.equal((await pending).status, 200); service.updateState = update;
      assert.equal((await status(flow.sessionId)).cryptographicState, 'ResponseVerified');
    });
    await t.test('HTTP rejects holder-resigned disclosure attacks, wrong binding, expiry and unknown issuer', async () => {
      const agent = application!.runtime.agent;
      const [own] = await agent.dids.getCreatedDids({ method: 'key' });
      const ownDocument = await agent.dids.resolveDidDocument(own.did);
      const issuerKid = ownDocument.verificationMethod![0].id;
      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const publicJwk = publicKey.export({ format: 'jwk' });
      const holder = Kms.PublicJwk.fromPublicJwk({ kty: 'EC', crv: 'P-256', x: publicJwk.x!, y: publicJwk.y! });
      const credentialId = `urn:uuid:${randomUUID()}`;
      const index = await application!.runtime.policy.allocate(credentialId);
      const profile = { vct: 'urn:credspan:sandbox-membership', memberId: 'sandbox-member', jti: credentialId, exp: Math.floor(Date.now() / 1000) + 3600, status: { status_list: { idx: index, uri: application!.runtime.policy.uri } } };
      const credential = await agent.sdJwtVc.sign({ payload: { ...profile, name: 'Synthetic Member', optional: 'omit me' }, holder: { method: 'jwk', jwk: holder }, issuer: { method: 'did', didUrl: issuerKid }, disclosureFrame: { _sd: ['name', 'optional'] } });
      const parts = credential.compact.split('~').filter(Boolean);
      const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
      const disclosure = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
      const nameDisclosure = parts.slice(1).find(value => JSON.parse(Buffer.from(value, 'base64url').toString())[1] === 'name')!;
      async function attempt(name: string, pieces: string[], accepted: boolean, binding: Record<string, unknown> = {}) {
        const flow = await create(), request = await requestData(flow);
        const sd = [...pieces, ''].join('~');
        const header = encode({ alg: 'ES256', typ: 'kb+jwt' });
        const payload = encode({ aud: request.client_id, nonce: request.nonce, iat: Math.floor(Date.now() / 1000), sd_hash: createHash('sha256').update(sd).digest('base64url'), ...binding });
        const signingInput = `${header}.${payload}`;
        const kb = `${signingInput}.${sign('sha256', Buffer.from(signingInput), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
        const response = await envelope(request, { state: request.state, vp_token: { membership: [sd + kb] } });
        assert.equal((await submit(request.response_uri, response)).status, accepted ? 200 : 400, name);
      }
      await attempt('valid full disclosure', parts, true);
      await attempt('valid selective omission', [parts[0], nameDisclosure], true);
      disclosure[2] = 'tampered';
      await attempt('tampered disclosure with recomputed sd_hash and fresh holder signature', [parts[0], encode(disclosure), ...parts.slice(2)], false);
      await attempt('unreferenced disclosure with valid holder binding', [...parts, encode(['salt', 'forged', 'value'])], false);
      await attempt('duplicate disclosure', [...parts, parts[1]], false);
      await attempt('malformed disclosure', [...parts, encode(['invalid'])], false);
      await attempt('wrong audience', parts, false, { aud: 'urn:another-verifier' });
      await attempt('wrong nonce', parts, false, { nonce: 'wrong-nonce' });
      const originalResolve = WebDidResolver.prototype.resolve;
      let remoteResolutions = 0;
      WebDidResolver.prototype.resolve = async () => { remoteResolutions++; throw Error('Remote DID resolution sentinel'); };
      try {
        const jwt = parts[0].split('.');
        const payload = JSON.parse(Buffer.from(jwt[1], 'base64url').toString());
        // A forged issuer signature must not permit fetching an attacker-controlled holder DID.
        const forgedHolder = [jwt[0], encode({ ...payload, cnf: { kid: 'did:web:127.0.0.1%3A1#key' } }), jwt[2]].join('.');
        await attempt('remote holder DID in forged credential', [forgedHolder, ...parts.slice(1)], false);
        const forgedIssuer = [jwt[0], encode({ ...payload, iss: 'did:web:127.0.0.1%3A1' }), jwt[2]].join('.');
        await attempt('untrusted remote issuer DID', [forgedIssuer, ...parts.slice(1)], false);
        assert.equal(remoteResolutions, 0, 'Unverified credential data must not trigger remote DID resolution');
      } finally { WebDidResolver.prototype.resolve = originalResolve; }

      const expired = await agent.sdJwtVc.sign({ payload: { ...profile, name: 'Synthetic', exp: Math.floor(Date.now() / 1000) - 120 }, holder: { method: 'jwk', jwk: holder }, issuer: { method: 'did', didUrl: issuerKid } });
      for (const [label, payload, disclosureFrame] of [
        ['wrong credential type', { ...profile, vct: 'urn:example:other-membership' }, undefined],
        ['alias does not widen local credential type policy', { ...profile, vct: 'urn:example:other-membership', aka_vcts: [profile.vct] }, undefined],
        ['missing required status', { ...profile, status: undefined }, undefined],
        ['unapproved status URI', { ...profile, status: { status_list: { idx: index, uri: 'http://127.0.0.1:1/forbidden' } } }, undefined],
        ['selectively disclosed status', profile, { _sd: ['status'] }],
        ['missing required expiry', { ...profile, exp: undefined }, undefined],
      ] as const) {
        if (disclosureFrame) {
          const hidden = encode(['synthetic-salt', 'status', profile.status]);
          const signed = decodeJwt(parts[0]); delete signed.status;
          signed._sd = [...signed._sd as string[], createHash('sha256').update(hidden).digest('base64url')];
          const input = `${parts[0].split('.')[0]}.${encode(signed)}`;
          const signature = await agent.kms.sign({ keyId: application!.runtime.identity.keyId, algorithm: 'EdDSA', data: Buffer.from(input) });
          await attempt(label, [`${input}.${Buffer.from(signature.signature).toString('base64url')}`, ...parts.slice(1), hidden], false);
        } else {
          const invalid = await agent.sdJwtVc.sign({ payload: { ...payload, name: 'Synthetic' }, holder: { method: 'jwk', jwk: holder }, issuer: { method: 'did', didUrl: issuerKid } });
          assert.deepEqual(decodeJwt(invalid.compact.split('~')[0]).aka_vcts, 'aka_vcts' in payload ? payload.aka_vcts : undefined);
          await attempt(label, invalid.compact.split('~').filter(Boolean), false);
        }
      }
      await attempt('expired credential', expired.compact.split('~').filter(Boolean), false);
      const { keyId } = await agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } });
      const unknown = await agent.dids.create({ method: 'key', options: { keyId } });
      if (unknown.didState.state !== 'finished') throw Error('Test DID generation failed');
      const unknownCredential = await agent.sdJwtVc.sign({ payload: { ...profile, name: 'Synthetic' }, holder: { method: 'jwk', jwk: holder }, issuer: { method: 'did', didUrl: unknown.didState.didDocument.verificationMethod![0].id } });
      await attempt('unknown issuer', unknownCredential.compact.split('~').filter(Boolean), false);
      assert.equal(pexCalls, 0);
    });
    const createIsolatedWallet = async () => {
      const { walletId: isolatedWalletId } = await walletPost('/wallet', {});
      const { keyId: isolatedKeyId } = await walletPost(`/wallet/${isolatedWalletId}/keys/generate`, { backend: 'jwk', keyType: 'secp256r1' });
      return { walletId: isolatedWalletId as string, keyId: isolatedKeyId as string };
    };
    const issueToWallet = async (name: string, memberId: string, targetWalletId: string, targetKeyId: string) => {
      const response = await post('/api/issuance-sessions', { name, memberId });
      assert.equal(response.status, 201);
      const issued = await response.json() as { id: string; offer: string; credentialId: string };
      const received = await walletPost(`/wallet/${targetWalletId}/credentials/receive`, { offerUrl: issued.offer, keyId: targetKeyId });
      return { issued, credentialIds: received.credentialIds as string[] };
    };
    const createPresentationFlow = async () => {
      const response = await post('/api/presentation-requests', {});
      assert.equal(response.status, 201);
      const flow = await response.json() as { id: string; request: string };
      const request = await requestData({ ...flow, offer: '', sessionId: flow.id });
      return { flow, request };
    };
    const buildPresentation = async (targetWalletId: string, requestUrl: string, selectedIds: string[]) => {
      const built = await walletPost(`/wallet/${targetWalletId}/credentials/present/build-vp-token`, {
        requestUrl,
        selectedCredentialIds: { membership: selectedIds },
      });
      const vp = typeof built.vpToken === 'string' ? JSON.parse(built.vpToken) : built.vpToken;
      return { vp, compact: vp.membership[0] as string };
    };
    const assertPresentationRejected = async (
      flow: { id: string; request: string },
      request: Awaited<ReturnType<typeof requestData>>,
      vpToken: Record<string, unknown>,
    ) => {
      const encrypted = await envelope(request, { state: request.state, vp_token: vpToken });
      const rejected = await submit(request.response_uri, encrypted);
      assert.equal(rejected.status, 400);
      assertPrivateHeaders(rejected);
      assert.deepEqual(await rejected.json(), {
        error: 'invalid_request',
        error_description: 'Presentation rejected; request a fresh session',
      });
      const resultResponse = await fetch(`${origin}/api/presentation-requests/${flow.id}/result`, { headers: management });
      assert.equal(resultResponse.status, 200);
      const rejectedResult = await resultResponse.json() as Record<string, unknown>;
      assert.equal(rejectedResult.accepted, false);
      assert.equal('memberId' in rejectedResult, false);
      assert.equal('credentialId' in rejectedResult, false);
      assert.equal('verifiedAt' in rejectedResult, false);
      assert.notEqual((await status(flow.id)).cryptographicState, 'ResponseVerified');
      assert.equal(await application!.runtime.agent.genericRecords.findById(`credspan:verification-receipt:${flow.id}`), null);
    };
    const assertPresentationAccepted = async (
      targetWalletId: string,
      selectedIds: string[],
      expectedMemberId: string,
      expectedCredentialId: string,
    ) => {
      const { flow: controlFlow, request: controlRequest } = await createPresentationFlow();
      const { vp } = await buildPresentation(targetWalletId, controlFlow.request, selectedIds);
      const controlEncrypted = await envelope(controlRequest, { state: controlRequest.state, vp_token: vp });
      const controlCallback = await submit(controlRequest.response_uri, controlEncrypted);
      assert.equal(controlCallback.status, 200);
      assertPrivateHeaders(controlCallback);
      const resultResponse = await fetch(`${origin}/api/presentation-requests/${controlFlow.id}/result`, { headers: management });
      assert.equal(resultResponse.status, 200);
      const acceptedResult = await resultResponse.json() as Record<string, unknown>;
      assert.equal(acceptedResult.accepted, true);
      assert.equal(acceptedResult.memberId, expectedMemberId);
      assert.equal(acceptedResult.credentialId, expectedCredentialId);
    };
    await t.test('HTTP rejects key-binding JWT signed by wrong holder key', async () => {
      const holder = await createIsolatedWallet();
      const { issued, credentialIds: holderCredentials } = await issueToWallet('Wrong KB Key Member', 'wrong-kb-key-member', holder.walletId, holder.keyId);
      const { flow, request } = await createPresentationFlow();
      const { compact } = await buildPresentation(holder.walletId, flow.request, holderCredentials);
      const separator = compact.lastIndexOf('~');
      assert.ok(separator > 0);
      const sd = compact.slice(0, separator + 1);
      const originalKb = decodeJwt(compact.slice(separator + 1));
      assert.equal(originalKb.aud, request.client_id);
      assert.equal(originalKb.nonce, request.nonce);
      assert.equal(originalKb.sd_hash, createHash('sha256').update(sd).digest('base64url'));

      const { privateKey: wrongPrivateKey, publicKey: wrongPublicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const boundHolderCnf = decodeJwt(sd.split('~')[0]).cnf as { jwk: JWK };
      const wrongPublicJwk = wrongPublicKey.export({ format: 'jwk' });
      assert.notDeepEqual({ x: wrongPublicJwk.x, y: wrongPublicJwk.y }, { x: boundHolderCnf.jwk.x, y: boundHolderCnf.jwk.y });

      const wrongKb = await new SignJWT({ nonce: originalKb.nonce, sd_hash: originalKb.sd_hash })
        .setProtectedHeader({ alg: 'ES256', typ: 'kb+jwt' })
        .setAudience(request.client_id)
        .setIssuedAt(originalKb.iat as number)
        .sign(wrongPrivateKey);
      await assertPresentationRejected(flow, request, { membership: [sd + wrongKb] });
      await assertPresentationAccepted(holder.walletId, holderCredentials, 'wrong-kb-key-member', issued.credentialId);
    });
    await t.test('HTTP rejects presentation with wrong sd_hash', async () => {
      const holder = await createIsolatedWallet();
      const firstIssuance = await issueToWallet('Wrong SD Hash One', 'wrong-sd-hash-1', holder.walletId, holder.keyId);
      const secondIssuance = await issueToWallet('Wrong SD Hash Two', 'wrong-sd-hash-2', holder.walletId, holder.keyId);
      const { flow, request } = await createPresentationFlow();

      const firstBuilt = await buildPresentation(holder.walletId, flow.request, firstIssuance.credentialIds);
      const secondBuilt = await buildPresentation(holder.walletId, flow.request, secondIssuance.credentialIds);
      const splitFirst = firstBuilt.compact.lastIndexOf('~');
      const splitSecond = secondBuilt.compact.lastIndexOf('~');
      assert.ok(splitFirst > 0 && splitSecond > 0);

      const sdFirst = firstBuilt.compact.slice(0, splitFirst + 1);
      const kbFirstRaw = firstBuilt.compact.slice(splitFirst + 1);
      const sdSecond = secondBuilt.compact.slice(0, splitSecond + 1);
      const kbSecondRaw = secondBuilt.compact.slice(splitSecond + 1);

      // Both credentials share the same holder cnf.jwk; only sd_hash differs across the two SD-JWTs.
      assert.deepEqual(decodeJwt(sdSecond.split('~')[0]).cnf, decodeJwt(sdFirst.split('~')[0]).cnf);
      const kbFirst = decodeJwt(kbFirstRaw);
      const kbSecond = decodeJwt(kbSecondRaw);
      assert.equal(kbFirst.aud, request.client_id);
      assert.equal(kbFirst.nonce, request.nonce);
      assert.equal(kbFirst.sd_hash, createHash('sha256').update(sdFirst).digest('base64url'));
      assert.equal(kbSecond.sd_hash, createHash('sha256').update(sdSecond).digest('base64url'));
      assert.notEqual(kbFirst.sd_hash, kbSecond.sd_hash);

      await assertPresentationRejected(flow, request, { membership: [sdSecond + kbFirstRaw] });
      await assertPresentationAccepted(holder.walletId, secondIssuance.credentialIds, 'wrong-sd-hash-2', secondIssuance.issued.credentialId);
    });
    await t.test('presentation API verifies signed status, refreshes historical receipts, and revokes idempotently', async () => {
      const issuedResponse = await post('/api/issuance-sessions', { name: 'Status Member', memberId: 'status-member' });
      assert.equal(issuedResponse.status, 201); const issued = await issuedResponse.json();
      const received = await walletPost(`/wallet/${walletId}/credentials/receive`, { offerUrl: issued.offer, keyId });
      const present = async () => {
        const response = await post('/api/presentation-requests', {}); assert.equal(response.status, 201);
        const flow = await response.json();
        const request = await requestData({ ...flow, sessionId: flow.id });
        const built = await walletPost(`/wallet/${walletId}/credentials/present/build-vp-token`, { requestUrl: flow.request, selectedCredentialIds: { membership: received.credentialIds } });
        const vp = typeof built.vpToken === 'string' ? JSON.parse(built.vpToken) : built.vpToken;
        const encrypted = await envelope(request, { state: request.state, vp_token: vp });
        return { flow, request, encrypted, compact: vp.membership[0] as string };
      };
      const result = async (id: string) => { const response = await fetch(`${origin}/api/presentation-requests/${id}/result`, { headers: management }); assert.equal(response.status, 200); return await response.json(); };
      assert.equal((await post('/api/presentation-requests', { claims: ['name'] })).status, 400);
      assert.equal((await post('/api/presentation-requests', {}, { 'content-type': 'application/json' })).status, 401);
      const first = await present();
      assert.equal('name' in application!.runtime.agent.sdJwtVc.fromCompact(first.compact).prettyClaims, false, 'Default DCQL requests memberId without disclosing name');
      assert.equal((await result(first.flow.id)).accepted, false);
      const callback = await submit(first.request.response_uri, first.encrypted);
      assert.equal(callback.status, 200);
      assertPrivateHeaders(callback);
      presentationForOutage = first.flow.id;
      const accepted = await result(first.flow.id);
      assert.equal(accepted.accepted, true); assert.equal(accepted.memberId, 'status-member'); assert.equal(accepted.credentialId, issued.credentialId);
      assert.equal('name' in accepted, false); assert.equal('vp_token' in accepted, false);
      assert.ok(accepted.verifiedAt && accepted.checkedAt && accepted.authorizationExpiresAt);
      const storedSession = await application!.runtime.agent.openid4vc.verifier.getVerificationSessionById(first.flow.id);
      const storedReceipt = await application!.runtime.agent.genericRecords.findById(`credspan:verification-receipt:${first.flow.id}`);
      assert.ok(storedReceipt);
      const proofIssuedAt = application!.runtime.agent.sdJwtVc.fromCompact(first.compact).kbJwt?.payload.iat;
      assert.ok(typeof proofIssuedAt === 'number');
      assert.ok(proofIssuedAt >= Math.floor(storedSession.createdAt.getTime() / 1000));
      assert.ok(proofIssuedAt <= Date.parse(accepted.verifiedAt) / 1000);
      try {
        storedReceipt.content.verifiedAt = new Date(storedSession.createdAt.getTime() - 1).toISOString();
        await application!.runtime.agent.genericRecords.update(storedReceipt);
        const corrupted = await fetch(`${origin}/api/presentation-requests/${first.flow.id}/result`, { headers: management });
        assert.equal(corrupted.status, 503, 'A receipt predating its session must fail closed');
        await corrupted.text();
      } finally {
        storedReceipt.content.verifiedAt = accepted.verifiedAt;
        await application!.runtime.agent.genericRecords.update(storedReceipt);
      }
      assert.equal((await result(first.flow.id)).verifiedAt, accepted.verifiedAt);
      assert.equal((await submit(first.request.response_uri, first.encrypted)).status, 400);
      const policy = application!.runtime.policy;
      const original = policy.statusToken;
      const fresh = await original();
      const decoded = decodeJwt(fresh); assert.equal(decoded.sub, policy.uri); assert.equal(decoded.ttl, 30);
      const publicResponse = await fetch(origin + new URL(policy.uri).pathname);
      assert.equal(publicResponse.status, 200);
      assert.equal(publicResponse.headers.get('content-type')?.split(';')[0], 'application/statuslist+jwt');
      assert.equal(publicResponse.headers.get('cache-control'), 'no-store');
      const unknownCohort = await fetch(`${origin}/status-lists/${randomUUID()}`);
      assert.equal(unknownCohort.status, 404);
      assert.equal(unknownCohort.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await unknownCohort.json(), { error: 'unknown_cohort' });
      policy.statusToken = async () => { throw Error('Synthetic status unavailable'); };
      try {
        const unavailableStatus = await fetch(origin + new URL(policy.uri).pathname);
        assert.equal(unavailableStatus.status, 503);
        assert.equal(unavailableStatus.headers.get('cache-control'), 'no-store');
        assert.deepEqual(await unavailableStatus.json(), { error: 'status_unavailable' });
      } finally { policy.statusToken = original; }
      const foreign = await application!.runtime.agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } });
      const foreignDid = await application!.runtime.agent.dids.create({ method: 'key', options: { keyId: foreign.keyId } });
      if (foreignDid.didState.state !== 'finished') throw Error('Foreign signer creation failed');
      const foreignKid = foreignDid.didState.didDocument.verificationMethod![0].id;
      const foreignInput = [Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'statuslist+jwt', kid: foreignKid })).toString('base64url'), fresh.split('.')[1]].join('.');
      const foreignSignature = await application!.runtime.agent.kms.sign({ keyId: foreign.keyId, algorithm: 'EdDSA', data: Buffer.from(foreignInput) });
      const impersonation = `${foreignInput}.${Buffer.from(foreignSignature.signature).toString('base64url')}`;
      assert.equal(decodeJwt(impersonation).iss, application!.runtime.identity.did, 'Foreign-key fixture spoofs the expected issuer');
      const failures = [
        async () => impersonation,
        async () => new Promise<string>(() => {}),
        async () => { throw Error('Synthetic status unavailable'); },
        async () => { const parts = fresh.split('.'); const payload = decodeJwt(fresh); parts[1] = Buffer.from(JSON.stringify({ ...payload, iat: Math.floor(Date.now() / 1000) - 60 })).toString('base64url'); return parts.join('.'); },
        async () => { const parts = fresh.split('.'); parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1); return parts.join('.'); },
      ];
      await assert.rejects(application!.runtime.agent.config.agentDependencies.fetch('http://127.0.0.1:1/unapproved'), /Only the configured/);
      for (const failure of failures) {
        const pending = await present();
        policy.statusToken = failure;
        try { const rejected = await result(first.flow.id); assert.equal(rejected.accepted, false); assert.equal(rejected.verifiedAt, accepted.verifiedAt); assert.equal((await submit(pending.request.response_uri, pending.encrypted)).status, 400); }
        finally { policy.statusToken = original; }
      }
      assert.equal((await result(first.flow.id)).accepted, true);
      const api = application!.runtime.agent.sdJwtVc as { verify: (options: Parameters<SdJwtVcApi['verify']>[0]) => ReturnType<SdJwtVcApi['verify']> };
      const verify = api.verify.bind(api), clock = Date.now;
      api.verify = async options => { const verified = await verify(options); Date.now = () => Date.parse(accepted.authorizationExpiresAt) + 1; return verified; };
      try { assert.equal((await result(first.flow.id)).accepted, false, 'Deadline crossed during awaited verification cannot accept'); }
      finally { api.verify = verify; Date.now = clock; }
      api.verify = async options => { const verified = await verify(options); Date.now = () => Date.parse(accepted.expiresAt) + 1; return verified; };
      try { assert.equal((await result(first.flow.id)).accepted, false, 'Credential expiry crossed during verification cannot accept'); }
      finally { api.verify = verify; Date.now = clock; }
      const expiring = await present();
      const session = await application!.runtime.agent.openid4vc.verifier.getVerificationSessionById(expiring.flow.id);
      session.expiresAt = new Date(Date.now() + 1000);
      await application!.runtime.agent.dependencyManager.resolve(OpenId4VcVerificationSessionRepository).update(application!.runtime.agent.context, session);
      let calls = 0;
      api.verify = async options => { const verified = await verify(options); if (++calls === 2) Date.now = () => session.expiresAt!.getTime() + 1; return verified; };
      try { assert.equal((await submit(expiring.request.response_uri, expiring.encrypted)).status, 400); }
      finally { api.verify = verify; Date.now = clock; }
      assert.equal(await application!.runtime.agent.genericRecords.findById(`credspan:verification-receipt:${expiring.flow.id}`), null);
      const lateCredential = await present();
      const lateSession = await application!.runtime.agent.openid4vc.verifier.getVerificationSessionById(lateCredential.flow.id);
      const credentialDeadline = Number(decodeJwt(lateCredential.compact.split('~')[0]).exp) * 1000;
      lateSession.expiresAt = new Date(credentialDeadline + 60_000);
      const sessions = application!.runtime.agent.dependencyManager.resolve(OpenId4VcVerificationSessionRepository);
      await sessions.update(application!.runtime.agent.context, lateSession);
      const persist = OpenId4VcVerificationSessionRepository.prototype.update;
      let crossedDeadline = false;
      OpenId4VcVerificationSessionRepository.prototype.update = async function (context, record) {
        await persist.call(this, context, record);
        if (record.id === lateSession.id && record.state === 'ResponseVerified') { crossedDeadline = true; Date.now = () => credentialDeadline + 1; }
      };
      let lateResponse: Response;
      try { lateResponse = await submit(lateCredential.request.response_uri, lateCredential.encrypted); }
      finally { OpenId4VcVerificationSessionRepository.prototype.update = persist; Date.now = clock; }
      assert.equal(crossedDeadline, true, 'Regression must cross expiry after actual final persistence');
      assert.equal(lateResponse.status, 400, 'Credential expiry during final state persistence must prevent HTTP success');
      await startSecond({ TRUSTED_ISSUER_DIDS: '[]' });
      const denied = await fetch(`http://127.0.0.1:${secondPort}/api/presentation-requests/${first.flow.id}/result`, { headers: management });
      assert.equal((await denied.json()).accepted, false, 'Explicit empty trust configuration denies previously accepted credential');
      await stopSecond(); await startSecond();
      const allocated = await Promise.all(Array.from({ length: 8 }, (_, index) => fetch(`http://127.0.0.1:${index % 2 ? secondPort : apiPort}/api/issuance-sessions`, { method: 'POST', headers: management, body: JSON.stringify({ name: 'Concurrent', memberId: `member-${index}` }) }).then(async response => { assert.equal(response.status, 201); return await response.json(); })));
      const records = await Promise.all(allocated.map(value => application!.runtime.policy.credential(value.credentialId)));
      assert.equal(new Set(records.map(record => record.content.index)).size, allocated.length);
      const revoked = await Promise.all([...allocated, issued].map((value, index) => fetch(`http://127.0.0.1:${index % 2 ? secondPort : apiPort}/api/credentials/${value.credentialId}/revoke`, { method: 'POST', headers: management, body: '{}' })));
      assert.ok(revoked.every(response => response.status === 201));
      assert.equal((await post(`/api/credentials/${issued.credentialId}/revoke`, {})).status, 201);
      assert.equal((await post(`/api/credentials/urn:uuid:${randomUUID()}/revoke`, {})).status, 404);
      const after = await result(first.flow.id); assert.equal(after.accepted, false); assert.equal(after.verifiedAt, accepted.verifiedAt);
      const next = await present(); assert.equal((await submit(next.request.response_uri, next.encrypted)).status, 400);
      await stopSecond(); await startSecond();
      const persisted = await fetch(`http://127.0.0.1:${secondPort}/api/presentation-requests/${first.flow.id}/result`, { headers: management });
      assert.equal(persisted.status, 200); const persistedResult = await persisted.json(); assert.equal(persistedResult.accepted, false); assert.equal(persistedResult.verifiedAt, accepted.verifiedAt);
      const signedSnapshot = decodeJwt(await policy.statusToken());
      const bits = inflateSync(Buffer.from((signedSnapshot.status_list as { lst: string }).lst, 'base64url'), { maxOutputLength: 128 });
      assert.equal(bits.length, 128);
      for (const record of records) assert.equal((bits[Math.floor(Number(record.content.index) / 8)] >> (Number(record.content.index) % 8)) & 1, 1, 'Signed snapshot retains every concurrent revocation');
      for (const record of records) assert.ok(await application!.runtime.agent.genericRecords.findById(`credspan:revocation:${application!.runtime.policy.cohort}:${record.content.index}`));
      await stopSecond(); await application!.close(); application = undefined;
      await docker('restart', `${label}-pg`);
      await waitFor(async () => (await docker('exec', `${label}-pg`, 'pg_isready', '-U', 'credspan')).includes('accepting'));
      configEnv.POSTGRES_HOST = `127.0.0.1:${(await docker('port', `${label}-pg`, '5432/tcp')).split(':').at(-1)!}`;
      application = await createApplication(readConfig(configEnv)); await application.app.listen(apiPort, '0.0.0.0');
      const restarted = await result(first.flow.id); assert.equal(restarted.accepted, false); assert.equal(restarted.verifiedAt, accepted.verifiedAt);
      const restartedBits = inflateSync(Buffer.from((decodeJwt(await application.runtime.policy.statusToken()).status_list as { lst: string }).lst, 'base64url'), { maxOutputLength: 128 });
      assert.deepEqual(restartedBits, bits, 'PostgreSQL and application restart preserve every signed revocation bit');
    });
    await t.test('roundtrip status reads are scoped to the active verifier', async () => {
      const activeFlow = await create();
      const activeStatus = await fetch(`${origin}/api/roundtrips/${activeFlow.sessionId}`, { headers: management });
      assert.equal(activeStatus.status, 200);
      assert.deepEqual(await activeStatus.json(), { cryptographicState: 'RequestCreated', version: 'v1' });
      assert.equal((await fetch(`${origin}/api/roundtrips/${randomUUID()}`, { headers: management })).status, 404);
      const alternateVerifier = await application!.runtime.agent.openid4vc.verifier.createVerifier();
      const alternateRequest = await application!.runtime.agent.openid4vc.verifier.createAuthorizationRequest({
        verifierId: alternateVerifier.verifierId,
        version: 'v1',
        requestSigner: { method: 'did', didUrl: application!.runtime.identity.kid },
        dcql: { query: DCQL },
      });
      assert.equal((await fetch(`${origin}/api/roundtrips/${alternateRequest.verificationSession.id}`, { headers: management })).status, 404);
      assert.equal((await fetch(`${origin}/api/presentation-requests/${alternateRequest.verificationSession.id}/result`, { headers: management })).status, 404);
      const verifierSessions = application!.runtime.agent.dependencyManager.resolve(OpenId4VcVerificationSessionRepository);
      const verifierSessionsBefore = (await verifierSessions.getAll(application!.runtime.agent.context)).length;
      for (const alias of ['authorize', 'AUTHORIZE/']) {
        for (const [headers, body] of [
          [{ 'content-type': 'application/json' }, '{'],
          [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
          [{ 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' }, 'response=placeholder'],
        ] as const) {
          const inactiveAuthorize = await fetch(`${origin}/verifier/${alternateVerifier.verifierId}/${alias}?session=${alternateRequest.verificationSession.id}`, { method: 'POST', headers, body });
          assert.equal(inactiveAuthorize.status, 404, alias);
          assertPrivateHeaders(inactiveAuthorize);
          assert.deepEqual(await inactiveAuthorize.json(), { error: 'unknown_verifier' });
        }
      }
      assert.equal((await verifierSessions.getAll(application!.runtime.agent.context)).length, verifierSessionsBefore);
    });
    await t.test('stable identity references survive unrelated records and fail closed when missing', async () => {
      await startSecond(); await stopSecond();
      const agent = application!.runtime.agent;
      const record = await agent.genericRecords.findById(IDENTITY_RECORD); assert.ok(record);
      const didCount = (await agent.dids.getCreatedDids({ method: 'key' })).length;
      const issuerCount = (await agent.openid4vc.issuer.getAllIssuers()).length;
      const expectStartupFailure = async (env = configEnv) => {
        const child = spawn(process.execPath, [new URL('../src/main.js', import.meta.url).pathname], { env: { ...env, PORT: String(secondPort) }, stdio: 'ignore' });
        const [code] = await once(child, 'exit'); assert.equal(code, 1);
      };
      await expectStartupFailure({ ...configEnv, PUBLIC_URL: `http://host.docker.internal:${secondPort}` });
      await agent.genericRecords.deleteById(IDENTITY_RECORD);
      try { await expectStartupFailure(); } finally { await agent.genericRecords.save({ id: IDENTITY_RECORD, content: record.content }); }
      assert.equal((await agent.dids.getCreatedDids({ method: 'key' })).length, didCount);
      assert.equal((await agent.openid4vc.issuer.getAllIssuers()).length, issuerCount);
      await agent.kms.deleteKey({ keyId: application!.runtime.identity.keyId });
      await expectStartupFailure();
      assert.deepEqual((await agent.genericRecords.findById(IDENTITY_RECORD))?.content, record.content);
      assert.equal((await agent.dids.getCreatedDids({ method: 'key' })).length, didCount);
    });
    await t.test('storage unavailable fails closed before verification', async () => {
      const context: AgentContext = application!.runtime.agent.context;
      await docker('stop', `${label}-pg`);
      assert.equal((await fetch(`${origin}/api/issuance-sessions/${issuedSessionForOutage}`, { headers: management })).status, 503);
      assert.equal((await fetch(`${origin}/api/presentation-requests/${presentationForOutage}/result`, { headers: management })).status, 503);
      assert.equal((await fetch(`${origin}/api/roundtrips/${presentationForOutage}`, { headers: management })).status, 503);
      await assert.rejects(claimVerification(context, randomUUID(), randomUUID()), /Unable to reserve/);
      await application!.close(); application = undefined;
    });
    assert.equal(pexCalls, 0);
  } finally {
    for (const [name, original] of Object.entries(originals)) pex[name] = original;
    await stopSecond();
    if (application) await application.close();
    await docker('rm', '-f', '-v', `${label}-wallet`, `${label}-pg`).catch(() => {});
    await docker('volume', 'rm', `${label}-wallet-data`, `${label}-wallet-clone`).catch(() => {});
    await rm(directory, { recursive: true, force: true });
  }
});
