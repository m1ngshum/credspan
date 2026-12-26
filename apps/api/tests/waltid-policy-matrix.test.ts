import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, type Server } from 'node:https';
import { createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { createApplication } from '../src/app.js';
import { readConfig } from '../src/config.js';
import { provision } from './provision.js';

const exec = promisify(execFile);
const pg = 'postgres@sha256:e3d24f6906d0760bf4da0dae872415391ededefad23fd471c47dc53b0ddf3c42';
const pairs = [
  ['1.3.1', '3ec756cbdfb007681a31400760081ff865178aff2357e64e59d4747b092a8c9d', '6ebd6a0beebf019ea2e386090c409890054fe6ae4c2508e575c455a58bf52eae'],
  ['1.3.2', 'cd6e718ebd99662c2ccb1653de3142a13a5cfd431276376d5be2897f371c3728', '7992e644acc2dcb59de88d499ef38f985499345cbdc8f83fce5e3b1f812704f4'],
  ['1.3.3', '9217ef72a68a03d47220da8aca64f7306fad24b5df8c99b1fe3592f23305f879', '8b4fc5a6d53919abd0222b162127fa3698528ad7637d858f15686762b37b3615'],
] as const;

const vpPolicies = [
  'dc+sd-jwt/audience-check',
  'dc+sd-jwt/kb-jwt_signature',
  'dc+sd-jwt/nonce-check',
  'dc+sd-jwt/sd_hash-check',
  'dc+sd-jwt/exp-check',
  'dc+sd-jwt/kb-jwt_iat-check',
];

type Session = { sessionId: string; fullAuthorizationRequestUrl: string };
type VcPolicyResult = { policy: { policy: string }; success: boolean; error?: string };
type Info = {
  status: string;
  attempted: boolean;
  presentationId: string;
  policies?: { vc_policies?: Array<{ policy: string }> };
  policy_results?: {
    overallSuccess: boolean;
    vc_policies: VcPolicyResult[];
    vp_policies?: Record<string, Record<string, { success: boolean }>>;
  };
  presented_credentials?: { membership?: Array<{ credentialData?: Record<string, unknown> }> };
};

async function docker(...args: string[]) {
  try {
    return (await exec('docker', args, { timeout: 120_000 })).stdout.trim();
  } catch (error) {
    const failure = error as { stderr?: string };
    if (args[0] === 'image' && args[1] === 'inspect' && /No such image/i.test(failure.stderr ?? '')) return '';
    if ((args[0] === 'rm' || args[1] === 'rm') && /No such container|No such volume|network .+ not found/i.test(failure.stderr ?? '')) return '';
    throw Error(`Docker ${args.slice(0, args[0] === 'run' ? 1 : 2).join(' ')} failed`);
  }
}

function caseDeadline(milliseconds: number, now = () => performance.now()) {
  const expires = now() + milliseconds;
  function check() {
    if (now() >= expires) throw Error('walt.id matrix case deadline exceeded');
  }
  return {
    check,
    run<T>(start: () => T): T {
      check();
      return start();
    },
  };
}

async function waitFor(service: string, ready: () => Promise<boolean>, checkDeadline: () => void) {
  const deadline = Date.now() + 45_000;
  do {
    checkDeadline();
    const available = await ready().catch(() => false);
    checkDeadline();
    if (available) return;
    await delay(250);
  } while (Date.now() < deadline);
  throw Error(`${service} readiness timed out`);
}

function request(url: string, body?: string, headers?: Record<string, string>, timeout = 25_000) {
  return fetch(url, {
    method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? headers : { 'content-type': 'application/json', ...headers },
    body,
    redirect: 'error',
    signal: AbortSignal.timeout(timeout),
  });
}

async function json<T>(step: string, origin: string, path: string, status: number, body?: string, headers?: Record<string, string>) {
  const response = await request(origin + path, body, headers).catch(() => { throw Error(`${step}: request failed`); });
  assert.equal(response.status, status, step);
  return await response.json().catch(() => { throw Error(`${step}: expected JSON`); }) as T;
}

async function listen(server: Server | ReturnType<typeof createTcpServer>) {
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject).listen(0, '127.0.0.1', resolve);
  });
  return (server.address() as { port: number }).port;
}

async function close(server: Server | ReturnType<typeof createTcpServer>) {
  await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
}

function checkResult(info: Info, vcNames: string[], revoked: boolean, version: string) {
  const statusFails = revoked && vcNames.includes('credential-status');
  assert.ok(info.status === (statusFails ? 'FAILED' : 'SUCCESSFUL'), 'verifier session outcome');
  assert.equal(info.attempted === true, true, 'attempt recorded in session info');
  assert.ok(typeof info.presentationId === 'string' && info.presentationId.length > 0, 'presentation attempt ID recorded');
  const effective = info.policies?.vc_policies;
  assert.equal(effective?.length, vcNames.length, 'effective VC policy count');
  const results = info.policy_results;
  assert.equal(results?.overallSuccess, !statusFails, 'overall policy outcome');
  assert.ok(results);
  assert.equal(results.vc_policies.length, vcNames.length, 'executed VC policy count');
  for (const name of vcNames) {
    assert.equal(effective?.filter(policy => policy.policy === name).length, 1, `effective VC policy ${name} must occur once`);
    const matches: VcPolicyResult[] = results.vc_policies.filter(result => result.policy.policy === name);
    assert.equal(matches.length, 1, `executed VC policy ${name} must occur once`);
    const failed = statusFails && name === 'credential-status';
    assert.ok(matches[0].success === !failed, `VC policy ${name}`);
    if (failed) {
      const error = matches[0].error ?? '';
      assert.ok(version === '1.3.1' ? /got 1\b/.test(error) : error === "Credential did not pass the 'credential-status' policy",
        'status rejection detail must match what this release reports');
    }
  }
  const vp = results.vp_policies?.membership;
  assert.equal(Object.keys(vp ?? {}).length, vpPolicies.length, 'VP policy count');
  for (const name of vpPolicies) assert.equal(vp?.[name]?.success, true, `VP policy ${name}`);
  if (!statusFails) {
    const credentials = info.presented_credentials?.membership;
    assert.equal(credentials?.length, 1, 'presented membership count');
    const disclosed = credentials?.[0].credentialData;
    assert.ok(disclosed?.memberId === 'matrix-member', 'memberId must be disclosed');
    assert.ok(!Object.hasOwn(disclosed, 'name'), 'name must remain undisclosed');
  }
  return statusFails;
}

test('walt.id case deadline retires delayed setup before the next case', async t => {
  function gate() {
    let resolve!: () => void;
    const promise = new Promise<void>(open => { resolve = open; });
    return { promise, resolve };
  }
  let now = 0;
  const events: string[] = [];
  const networkStarted = gate();
  const networkReady = gate();
  const cleanupStarted = gate();
  const cleanupReady = gate();
  const first = t.test('expired case', async () => {
    const deadline = caseDeadline(1, () => now);
    await assert.rejects(async () => {
      try {
        await deadline.run(() => {
          events.push('network create');
          networkStarted.resolve();
          return networkReady.promise;
        });
        deadline.run(() => events.push('late volume create'));
      } finally {
        events.push('cleanup started');
        cleanupStarted.resolve();
        await cleanupReady.promise;
        events.push('cleanup finished');
      }
    }, { message: 'walt.id matrix case deadline exceeded' });
  });
  await networkStarted.promise;
  const next = t.test('next case', () => {
    assert.deepEqual(events, ['network create', 'cleanup started', 'cleanup finished']);
  });
  now = 1;
  networkReady.resolve();
  await cleanupStarted.promise;
  cleanupReady.resolve();
  await first;
  await next;
});

for (const [version, walletDigest, verifierDigest] of pairs) {
  test(`walt.id ${version} omitted and explicit VC policies`, async t => {
    // Keep this case pending until cleanup has retired it, even after expiry.
    const deadline = caseDeadline(720_000);
    const runDocker = (...args: string[]) => deadline.run(() => docker(...args));
    const writeConfig = (path: string, body: string) => deadline.run(() => writeFile(path, body));
    const requestJson = <T>(...args: Parameters<typeof json>) => deadline.run(() => json<T>(...args));
    const wallet = `waltid/wallet-api2@sha256:${walletDigest}`;
    const verifier = `waltid/verifier-api2@sha256:${verifierDigest}`;
    const label = `credspan-walt-matrix-${randomBytes(8).toString('hex')}`;
    const directory = await deadline.run(() => mkdtemp(join(tmpdir(), 'credspan-walt-matrix-')));
    const network = `${label}-net`;
    const volume = `${label}-data`;
    const password = randomBytes(24).toString('hex');
    const apiKey = randomBytes(32).toString('hex');
    let application: Awaited<ReturnType<typeof createApplication>> | undefined;
    let tls: Server | undefined;

    try {
      for (const image of [pg, wallet, verifier]) {
        if (!(await runDocker('image', 'inspect', '--format', '{{.Id}}', image))) await runDocker('pull', image);
      }
      const walletConfig = join(directory, 'wallet');
      const verifierConfig = join(directory, 'verifier');
      const trust = join(directory, 'public-trust');
      for (const path of [walletConfig, verifierConfig, trust]) await deadline.run(() => mkdir(path, { mode: 0o755 }));
      await deadline.run(() => exec('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=host.docker.internal', '-addext', 'subjectAltName=DNS:host.docker.internal',
        '-keyout', join(directory, 'tls.key'), '-out', join(trust, 'tls.crt'),
      ], { timeout: 15_000 }).catch(() => { throw Error('OpenSSL fixture certificate generation failed'); }));

      await runDocker('run', '--rm', '--log-driver', 'none', '--name', `${label}-keytool`, '--network', 'none',
        '--mount', `type=bind,source=${trust},target=/trust`, '--entrypoint', 'keytool', verifier,
        '-importcert', '-noprompt', '-alias', 'fixture', '-file', '/trust/tls.crt',
        '-keystore', '/trust/fixture.jks', '-storetype', 'JKS', '-storepass', 'changeit');

      await writeConfig(join(walletConfig, '_features.conf'), 'enabledFeatures = [wallet2-persistence]\ndisabledFeatures = []\n');
      await writeConfig(join(walletConfig, 'web.conf'), 'webHost = "0.0.0.0"\nwebPort = 7006\n');
      await writeConfig(join(walletConfig, 'wallet2-persistence.conf'), 'jdbcUrl = "jdbc:sqlite:data/wallet2.db"\ndriverClassName = "org.sqlite.JDBC"\n');
      await writeConfig(join(walletConfig, 'wallet-service.conf'), 'publicBaseUrl = "http://localhost:7006"\n');
      await writeConfig(join(walletConfig, 'network-fetch-guard.conf'), 'allowLoopback = false\nallowPrivateNetworks = false\ntrustedHostSuffixes = ["host.docker.internal", "verifier.internal"]\n');
      await writeConfig(join(verifierConfig, '_features.conf'), 'enabledFeatures = []\ndisabledFeatures = []\n');
      await writeConfig(join(verifierConfig, 'web.conf'), 'webHost = "0.0.0.0"\nwebPort = 7004\n');
      await writeConfig(join(verifierConfig, 'verifier-service.conf'), 'clientMetadata: { client_name: "Verifier2" }\nurlPrefix: "http://verifier.internal:7004/verification-session"\nurlHost: "openid4vp://authorize"\n');
      await writeConfig(join(verifierConfig, 'network-fetch-guard.conf'), 'allowLoopback = false\nallowPrivateNetworks = false\ntrustedHostSuffixes = ["host.docker.internal"]\n');

      await runDocker('network', 'create', network);
      await runDocker('volume', 'create', volume);
      await runDocker('run', '-d', '--log-driver', 'none', '--name', `${label}-pg`, '--network', network, '-p', '127.0.0.1::5432',
        '-e', `POSTGRES_PASSWORD=${password}`, '-e', 'POSTGRES_USER=credspan', pg);
      const port = async (service: string, internal: number) => {
        const mapping = await runDocker('port', `${label}-${service}`, `${internal}/tcp`);
        assert.ok(/^127\.0\.0\.1:[0-9]+$/.test(mapping), `${service} must publish only on IPv4 loopback`);
        return mapping.split(':')[1];
      };
      const pgPort = await port('pg', 5432);
      await waitFor('PostgreSQL', async () => (await docker('exec', `${label}-pg`, 'pg_isready', '-U', 'credspan')).includes('accepting connections'), deadline.check);

      const javaTrust = [
        '--mount', `type=bind,source=${join(trust, 'fixture.jks')},target=/fixture.jks,readonly`,
        '-e', 'JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/fixture.jks -Djavax.net.ssl.trustStoreType=JKS -Djavax.net.ssl.trustStorePassword=changeit',
      ];
      await runDocker('run', '-d', '--log-driver', 'none', '--name', `${label}-wallet`, '--network', network, '-p', '127.0.0.1::7006',
        '--mount', `type=bind,source=${walletConfig},target=/waltid-wallet-api2/config,readonly`,
        '--mount', `type=volume,source=${volume},target=/waltid-wallet-api2/data`, ...javaTrust, wallet);
      await runDocker('run', '-d', '--log-driver', 'none', '--name', `${label}-verifier`, '--network', network, '--network-alias', 'verifier.internal',
        '-p', '127.0.0.1::7004', '--mount', `type=bind,source=${verifierConfig},target=/waltid-verifier-api2/config,readonly`,
        ...javaTrust, verifier);
      const walletOrigin = `http://127.0.0.1:${await port('wallet', 7006)}`;
      const verifierOrigin = `http://127.0.0.1:${await port('verifier', 7004)}`;
      for (const [service, origin] of [['wallet', walletOrigin], ['verifier', verifierOrigin]]) {
        await waitFor(service, async () => (await request(origin + '/livez', undefined, undefined, 1000)).ok, deadline.check);
      }

      const key = await deadline.run(() => readFile(join(directory, 'tls.key')));
      const cert = await deadline.run(() => readFile(join(trust, 'tls.crt')));
      const tlsServer = deadline.run(() => createServer({ key, cert }));
      tls = tlsServer;
      const tlsPort = await deadline.run(() => listen(tlsServer));
      const reservation = createTcpServer();
      const apiPort = await deadline.run(() => listen(reservation));
      await close(reservation);
      const config = readConfig({
        CONTROL_DIRECTORY: directory,
        CREDSPAN_SANDBOX: '1',
        PUBLIC_URL: `https://host.docker.internal:${tlsPort}`,
        PORT: String(apiPort),
        HOST: '127.0.0.1',
        MANAGEMENT_API_KEY: apiKey,
        ASKAR_STORE_ID: 'credspan_walt_matrix',
        ASKAR_STORE_KEY: randomBytes(32).toString('hex'),
        POSTGRES_HOST: `127.0.0.1:${pgPort}`,
        POSTGRES_USER: 'credspan',
        POSTGRES_PASSWORD: password,
      });
      await deadline.run(() => provision(config).catch(() => { throw Error('Synthetic issuer provisioning failed'); }));
      const fixture = await deadline.run(() => createApplication(config).catch(() => { throw Error('Synthetic issuer startup failed'); }));
      application = fixture;
      deadline.check();
      const app = fixture.app.getHttpAdapter().getInstance();
      let successfulListGets = 0;
      tlsServer.on('request', (req, res) => {
        if (req.method === 'GET' && req.url?.startsWith('/status-lists/')) {
          res.once('finish', () => {
            if (res.statusCode === 200 && res.getHeader('cache-control') === 'no-store') {
              // Each serial operation expects zero or one successful fetch.
              successfulListGets = Math.min(successfulListGets + 1, 2);
            }
          });
        }
        app(req, res);
      });
      await deadline.run(() => fixture.app.listen(apiPort, '127.0.0.1'));

      const apiOrigin = `http://127.0.0.1:${apiPort}`;
      const management = { authorization: `Bearer ${apiKey}` };
      const { walletId } = await requestJson<{ walletId: string }>('wallet creation', walletOrigin, '/wallet', 201, '{}');
      const walletPath = `/wallet/${encodeURIComponent(walletId)}`;
      const { keyId } = await requestJson<{ keyId: string }>('holder key generation', walletOrigin, walletPath + '/keys/generate', 201,
        JSON.stringify({ backend: 'jwk', keyType: 'secp256r1' }));
      const issued = await requestJson<{ credentialId: string; offer: string }>('issuance session', apiOrigin, '/api/issuance-sessions', 201,
        JSON.stringify({ memberId: 'matrix-member', name: 'Synthetic Matrix Member' }), management);
      const received = await requestJson<{ credentialIds: string[] }>('credential receipt', walletOrigin, walletPath + '/credentials/receive', 200,
        JSON.stringify({ offerUrl: issued.offer, keyId }));
      assert.equal(received.credentialIds?.length, 1, 'one credential received');

      const explicit = [
        { policy: 'signature' },
        { policy: 'expiration', requireField: true },
        { policy: 'not-before', requireField: true },
        { policy: 'allowed-issuer', allowed_issuer: [application.runtime.identity.did] },
        { policy: 'credential-status', argument: { discriminator: 'ietf', value: 0 } },
      ];
      const cases = [
        { name: 'omitted', names: version === '1.3.1' ? ['signature'] : ['signature', 'credential-status'] },
        { name: 'explicit', names: explicit.map(policy => policy.policy) },
      ];
      const info = async (session: Session) => {
        successfulListGets = 0;
        const result = await requestJson<Info>('session info', verifierOrigin,
          `/verification-session/${encodeURIComponent(session.sessionId)}/info`, 200);
        assert.equal(successfulListGets, 0, 'session info must not complete a successful status-list GET');
        return result;
      };
      const present = (session: Session) => requestJson<{ transmission_success: boolean; verifier_response?: { code?: string; id?: string } }>(
        'wallet presentation', walletOrigin, walletPath + '/credentials/present', 200,
        JSON.stringify({ requestUrl: session.fullAuthorizationRequestUrl }));
      const attempt = async (policyCase: typeof cases[number], revoked: boolean): Promise<{ session: Session; presentationId: string }> => {
        const policies = {
          ...(policyCase.name === 'explicit' ? { vc_policies: explicit } : {}),
          vp_policies: { jwt_vc_json: [], 'dc+sd-jwt': vpPolicies, mso_mdoc: [] },
        };
        const body = JSON.stringify({
          flow_type: 'cross_device',
          core_flow: {
            dcql_query: {
              credentials: [{
                id: 'membership', format: 'dc+sd-jwt',
                meta: { vct_values: ['urn:credspan:sandbox-membership'] }, claims: [{ path: ['memberId'] }],
              }],
            },
            encrypted_response: true,
            session_usage: 'single_attempt',
            policies,
          },
        });
        assert.equal(Object.hasOwn(JSON.parse(body).core_flow.policies, 'vc_policies'), policyCase.name === 'explicit');
        const session = await requestJson<Session>('verification session creation', verifierOrigin, '/verification-session/create', 200, body);
        successfulListGets = 0;
        const presentation = await present(session);
        const listGets = successfulListGets;
        const result = await info(session);
        const statusFails = checkResult(result, policyCase.names, revoked, version);
        assert.ok(presentation.transmission_success === !statusFails, 'wallet transmission outcome');
        assert.equal(listGets, policyCase.names.includes('credential-status') ? 1 : 0,
          'presentation must complete exactly the expected HTTP 200 no-store status-list GETs');
        t.diagnostic(`${policyCase.name}, ${revoked ? 'revoked' : 'active'}: ${policyCase.names.map(name =>
          `${name}=${statusFails && name === 'credential-status' ? 'fail' : 'pass'}`).join(', ')}`);
        return { session, presentationId: result.presentationId };
      };

      const originals: Awaited<ReturnType<typeof attempt>>[] = [];
      for (const policyCase of cases) originals.push(await attempt(policyCase, false));
      await requestJson('revocation', apiOrigin, `/api/credentials/${encodeURIComponent(issued.credentialId)}/revoke`, 201, '{}', management);
      for (const [index, policyCase] of cases.entries()) {
        const { session, presentationId } = originals[index];
        const reread = async () => {
          const result = await info(session);
          checkResult(result, policyCase.names, false, version);
          assert.ok(result.presentationId === presentationId, 'original presentation attempt ID is stable');
        };
        await reread();
        const replay = await present(session);
        assert.ok(replay.transmission_success === false && replay.verifier_response?.code === '409',
          'original single-attempt session rejects replay with conflict');
        await reread();
        t.diagnostic(`${policyCase.name}: original success and presentation attempt ID retained; replay rejected`);
        const fresh = await attempt(policyCase, true);
        assert.ok(fresh.session.sessionId !== session.sessionId, 'post-revocation session is fresh');
      }
    } finally {
      try {
        if (tls?.listening) {
          tls.closeAllConnections();
          await close(tls);
        }
      } finally {
        try {
          await application?.close();
        } finally {
          const removed = await Promise.allSettled(
            ['wallet', 'verifier', 'pg', 'keytool'].map(service => docker('rm', '-f', '-v', `${label}-${service}`)));
          const cleanup = await Promise.allSettled([
            docker('volume', 'rm', volume),
            docker('network', 'rm', network),
            rm(directory, { recursive: true, force: true }),
          ]);
          assert.ok([...removed, ...cleanup].every(result => result.status === 'fulfilled'), 'fixture cleanup failed');
        }
      }
    }
    deadline.check();
  });
}
