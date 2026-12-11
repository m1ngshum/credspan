import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readConfig } from '../src/config.js';

const valid = { CONTROL_DIRECTORY: '/private/tmp/credspan-unit-control', CREDSPAN_SANDBOX: '1', PUBLIC_URL: 'http://localhost:3000', MANAGEMENT_API_KEY: 'x'.repeat(32), ASKAR_STORE_ID: 'credspan_test', ASKAR_STORE_KEY: 'y'.repeat(32), POSTGRES_HOST: '127.0.0.1:5432', POSTGRES_USER: 'test', POSTGRES_PASSWORD: 'synthetic-test-only' };
test('startup requires explicit local sandbox, non-placeholder secrets and bounded ports', () => {
  assert.equal(readConfig(valid).publicUrl, 'http://localhost:3000');
  for (const overrides of [{ CREDSPAN_SANDBOX: '0' }, { PUBLIC_URL: 'https://example.com' }, { PUBLIC_URL: 'http://localhost:3000/path' }, { MANAGEMENT_API_KEY: 'short' }, { ASKAR_STORE_KEY: '<placeholder>' }, { ASKAR_STORE_ID: '../store' }, { PORT: '65536' }, { POSTGRES_PASSWORD: '' }, { TRUSTED_ISSUER_DIDS: '{}' }, { TRUSTED_ISSUER_DIDS: '[null]' }, { TRUSTED_ISSUER_DIDS: '["did:web:example.com"]' }]) assert.throws(() => readConfig({ ...valid, ...overrides }));
});

test('shared verification boundary never delegates when durable storage fails', async () => {
  const { installVerificationBoundary } = await import('../src/runtime.js');
  let delegated = 0;
  const service = { async updateState() {}, async verifyAuthorizationResponse() { delegated++; } };
  installVerificationBoundary(service as unknown as import('@credo-ts/openid4vc').OpenId4VpVerifierService);
  const context = { dependencyManager: { resolve: () => ({ save: async () => { throw Error('storage unavailable'); } }) } };
  await assert.rejects((service.verifyAuthorizationResponse as Function)(context, { verificationSession: { id: 'stored-id', verifierId: 'stored-verifier', openId4VpVersion: 'v1' } }), /Unable to reserve/);
  assert.equal(delegated, 0);
});

test('native Ed25519 signing verifies and rejects tampered messages', async () => {
  const { Key, KeyAlgorithm } = await import('@openwallet-foundation/askar-nodejs');
  const key = Key.generate(KeyAlgorithm.Ed25519);
  try {
    const message = Buffer.from('Credspan synthetic native check');
    const signature = key.signMessage({ message });
    assert.ok(key.verifySignature({ message, signature }));
    assert.ok(!key.verifySignature({ message: Buffer.from('tampered'), signature }));
  } finally { key.handle.free(); }
});

test('membership inputs accept only bounded profile fields, never caller identifiers or expiry', async () => {
  const { validateMembership } = await import('../src/issuance.js');
  assert.deepEqual(validateMembership({ name: ' Synthetic ', memberId: 'member-1' }), { name: 'Synthetic', memberId: 'member-1' });
  for (const value of [null, [], {}, { name: '', memberId: 'a' }, { name: 'x'.repeat(101), memberId: 'a' }, { name: 'Synthetic\n', memberId: 'a' }, { name: 'Synthetic', memberId: '../a' }, { name: 'Synthetic', memberId: 'a', exp: 1 }, { name: 'Synthetic', memberId: 'a', credentialId: 'forged' }]) assert.throws(() => validateMembership(value));
});

test('issuer claims fail closed before token state changes or credential signing', async () => {
  const { installIssuanceBoundaries } = await import('../src/issuance.js');
  const { OpenId4VcIssuanceSessionState } = await import('@credo-ts/openid4vc');
  let delegated = 0;
  const service = { async updateState() { delegated++; }, async createCredentialResponse() { delegated++; } };
  installIssuanceBoundaries(service as unknown as import('@credo-ts/openid4vc').OpenId4VcIssuerService, 'active');
  const context = { dependencyManager: { resolve: () => ({ save: async () => { throw Error('storage unavailable'); } }) } };
  const session = { id: 'stored', issuerId: 'active', openId4VciVersion: 'v1', issuanceMetadata: { credentialId: 'urn:uuid:00000000-0000-4000-8000-000000000000', expiresAt: 2000000000, membership: { name: 'Synthetic', memberId: 'member' } } };
  await assert.rejects((service.updateState as Function)(context, session, OpenId4VcIssuanceSessionState.AccessTokenRequested), /Unable to reserve/);
  await assert.rejects((service.createCredentialResponse as Function)(context, { issuanceSession: session }), /Unable to reserve/);
  assert.equal(delegated, 0);
});

test('status policy rejects stale, future, missing-expiry, malformed and impersonating tokens', async () => {
  const { validateStatusToken } = await import('../src/verification.js');
  const uri = 'http://localhost/status-lists/membership', did = 'did:key:zSynthetic', kid = `${did}#zSynthetic`, now = 2_000_000_000;
  const payload = { iss: did, sub: uri, iat: now, exp: now + 30, ttl: 30, status_list: { bits: 1, lst: 'synthetic' } };
  const token = (body: unknown, header: unknown = { alg: 'EdDSA', typ: 'statuslist+jwt', kid }) => [header, body].map(value => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.') + '.synthetic';
  validateStatusToken(token(payload), uri, did, kid, now);
  validateStatusToken(token(payload, { alg: 'EdDSA', typ: 'statuslist+jwt', kid: '#zSynthetic' }), uri, did, kid, now);
  for (const patch of [{ iat: now - 31 }, { iat: now + 1 }, { exp: now }, { exp: now + 31 }, { exp: undefined }, { ttl: 300 }, { sub: 'http://unapproved' }, { iss: 'did:key:another' }, { status_list: { bits: 2 } }, { iat: null }]) assert.throws(() => validateStatusToken(token({ ...payload, ...patch }), uri, did, kid, now));
  assert.throws(() => validateStatusToken(token(payload, { alg: 'EdDSA', typ: 'statuslist+jwt', kid: 'did:key:attacker#key' }), uri, did, kid, now));
});

test('membership header policy checks the issuer and holder protected headers', async () => {
  const { validateMembershipPresentationHeaders } = await import('../src/verification.js');
  const header = { alg: 'EdDSA', typ: 'dc+sd-jwt' };
  const kbJwt = { header: { alg: 'ES256', typ: 'kb+jwt' }, payload: {} };
  validateMembershipPresentationHeaders({ header, kbJwt });
  const criticalParameter = { crit: [] };
  assert.throws(() => validateMembershipPresentationHeaders({ header: { ...header, ...criticalParameter }, kbJwt }), /Unsupported critical JOSE header/);
  assert.throws(() => validateMembershipPresentationHeaders({ header, kbJwt: { ...kbJwt, header: { ...kbJwt.header, ...criticalParameter } } }), /Unsupported critical JOSE header/);
});

test('holder proof issuance time is bounded by the original presentation window', async () => {
  const { validatePresentationProofTime } = await import('../src/verification.js');
  const firstSecond = 2_000_000_000;
  const createdAt = firstSecond * 1000 + 750;
  const verifiedAt = createdAt + 1500;
  for (const iat of [firstSecond, firstSecond + 1, verifiedAt / 1000]) validatePresentationProofTime(iat, createdAt, verifiedAt);
  for (const iat of [firstSecond - 1, verifiedAt / 1000 + 0.001, undefined, null, String(firstSecond), NaN, Infinity]) {
    assert.throws(() => validatePresentationProofTime(iat, createdAt, verifiedAt), /outside the verification window/);
  }
});

test('status allocation retries only native duplicates and never hides storage errors', async () => {
  const { createVerificationPolicy } = await import('../src/verification.js');
  const { RecordDuplicateError } = await import('@credo-ts/core');
  let attempts = 0;
  const ids: string[] = [];
  const storage = { async save(_context: unknown, record: { id: string }) { ids.push(record.id); if (++attempts === 1) throw new RecordDuplicateError('occupied', { recordType: 'GenericRecord' }); } };
  const agent = { context: {}, dependencyManager: { resolve: () => storage } } as unknown as import('@credo-ts/core').Agent;
  const policy = createVerificationPolicy(agent, 'http://localhost', 'did:key:synthetic', 'did:key:synthetic#key', undefined);
  await policy.allocate('synthetic'); assert.equal(attempts, 2); assert.notEqual(ids[0], ids[1]);
  storage.save = async () => { throw Error('storage unavailable'); };
  await assert.rejects(policy.allocate('synthetic'), /storage unavailable/);
});

test('private control/secret files enforce modes and fresh atomic generation fences', async () => {
  const { mkdtemp, writeFile, chmod, rename, rm, symlink } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os'); const { join } = await import('node:path');
  const { randomUUID } = await import('node:crypto');
  const { createFence, readControl, acquireMaintenanceLock } = await import('../src/control.js');
  const { readSecretFile } = await import('../src/config.js');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-private-unit-')); await chmod(directory, 0o700);
  try {
    const path = join(directory, 'generation.json'), generation = randomUUID();
    await writeFile(path, JSON.stringify({ generation, state: 'active' }), { mode: 0o600 });
    const fence = createFence(directory, 'active'); fence.assert();
    const lock = acquireMaintenanceLock(directory, 'test'); assert.throws(() => acquireMaintenanceLock(directory, 'test')); lock.release();
    await chmod(directory, 0o755); assert.throws(() => readControl(directory)); await chmod(directory, 0o700);
    await chmod(path, 0o644); assert.throws(() => readControl(directory)); await chmod(path, 0o600);
    await writeFile(path + '.next', JSON.stringify({ generation: randomUUID(), state: 'active' }), { mode: 0o600 }); await rename(path + '.next', path); assert.throws(fence.assert);
    const secret = join(directory, 'secret'); await writeFile(secret, 'a'.repeat(32), { mode: 0o600 }); assert.equal(readSecretFile(secret), 'a'.repeat(32));
    await symlink(secret, secret + '-link'); assert.throws(() => readSecretFile(secret + '-link'));
    await chmod(secret, 0o644); assert.throws(() => readSecretFile(secret)); await chmod(secret, 0o600);
    await writeFile(secret, '<replace-me>'); assert.throws(() => readSecretFile(secret));
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('hosted profile permits only the fixed HTTPS origin with native verify-full CA configuration', async () => {
  const { mkdtemp, writeFile, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-hosted-config-'));
  try {
    const ca = join(directory, 'ca.crt'); await writeFile(ca, 'synthetic configuration-only CA');
    const hosted = { ...valid, CREDSPAN_HOSTED_SANDBOX: '1', PUBLIC_URL: 'https://credspan-sandbox.m1ngshum.com', PGSSLMODE: 'verify-full', PGSSLROOTCERT: ca, POSTGRES_HOST: 'aws-1-ap-southeast-1.pooler.supabase.com:5432' };
    assert.equal(readConfig(hosted).host, '::');
    for (const overrides of [{ PUBLIC_URL: 'http://credspan-sandbox.m1ngshum.com' }, { PUBLIC_URL: 'https://credspan-sandbox.m1ngshum.com:444' }, { PUBLIC_URL: 'https://credspan-wallet.m1ngshum.com' }, { PUBLIC_URL: 'https://credspan-sandbox.m1ngshum.com.evil.test' }, { PGSSLMODE: 'require' }, { PGSSLROOTCERT: '/missing-ca.crt' }, { CONSOLE_DEV_ORIGIN: 'http://localhost:3001' }, { POSTGRES_HOST: 'host:5432?sslmode=disable' }, { POSTGRES_HOST: 'aws-1-ap-southeast-1.pooler.supabase.com:6543' }]) assert.throws(() => readConfig({ ...hosted, ...overrides }));
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('JSON duplicate member detection checks top-level and proof member names', async () => {
  const { hasDuplicateJsonMembers } = await import('../src/http.js');
  const { hasDuplicateJsonMembers: reexported } = await import('../src/app.js');
  assert.equal(reexported, hasDuplicateJsonMembers);
  for (const duplicate of [
    '{"a":1,"a":2}',
    '{"a":1,"a":1}',
    '{"credential_configuration_id":"membership","\\u0063redential_configuration_id":"other"}',
    '{"\\uD83D\\uDE00":1,"😀":2}',
    '{"__proto__":1,"\\u005f_proto__":2}',
    '{"credential_configuration_id":"membership","proofs":{"jwt":["a"],"jwt":["b"]}}',
    '{"a":{},"a":{}}',
    '{"a":[],"a":[]}',
  ]) assert.equal(hasDuplicateJsonMembers(duplicate), true, duplicate);

  for (const unique of [
    '',
    '{}',
    '{"a":{"b":1},"b":2}',
    '{"items":[{"b":1},{"b":2}]}',
    '{"credential_configuration_id":"membership","wallet_extension":{"version":1,"version":2}}',
    '{"credential_configuration_id":"membership","items":[{"k":1,"k":2}]}',
    '{"constructor":1,"toString":2,"hasOwnProperty":3}',
    '{"a":"{\\"b\\":1,\\"b\\":2}","b":"tail\\\\"}',
    '{"extension":' + '['.repeat(16_000) + ']'.repeat(16_000) + '}',
    '{',
    '{"a":',
  ]) assert.equal(hasDuplicateJsonMembers(unique), false, unique);
});

test('credential JSON parsing boundary enforces UTF-8 and rejects repeated members while preserving limits and ignored extensions', async () => {
  const express = (await import('express')).default;
  const { request: httpRequest } = await import('node:http');
  const { installBodyParsers } = await import('../src/app.js');
  const { validateCredentialRequest } = await import('../src/runtime.js');
  const server = express();
  installBodyParsers(server);
  let downstreamCalls = 0;
  let lastBody: unknown;
  server.post('/issuer/:issuerId/credential', validateCredentialRequest, (request, response) => {
    downstreamCalls++;
    lastBody = request.body;
    response.status(200).json({ ok: true });
  });
  server.post('/api/other', (request, response) => response.status(200).json({ body: request.body }));
  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });
  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    for (const [path, body, contentType] of [
      ['/issuer/active/credential', '{"credential_configuration_id":"membership","credential_configuration_id":"membership","proofs":{"jwt":["p"]}}', 'application/json'],
      ['/issuer/active/credential', '{"credential_configuration_id":"membership","\\u0063redential_configuration_id":"other","proofs":{"jwt":["p"]}}', 'application/json'],
      ['/issuer/active/credential', '{"credential_configuration_id":"membership","proofs":{"jwt":["p"]},"café":1,"caf\\u00e9":2}', 'application/json; charset=utf-8'],
      ['/issuer/active/credential', '{"credential_configuration_id":"membership","proofs":{"jwt":["p"]},"proofs":{"jwt":["q"]}}', 'application/json'],
      ['/issuer/active/credential', '{"credential_configuration_id":"membership","proofs":{"jwt":["p"],"jwt":["q"]}}', 'application/json'],
      ['/issuer/active/credential', '{"credential_configuration_id":"membership","proofs":{"jwt":["p"]},"wallet_extension":1,"wallet_extension":2}', 'application/json'],
      ['/issuer/active/credential', '{"credential_configuration_id":"membership","proofs":{"jwt":["p"]},"__proto__":1,"\\u005f_proto__":2}', 'application/json'],
      ['/issuer/active/CrEdEnTiAl/', '{"credential_configuration_id":"membership","credential_configuration_id":"membership","proofs":{"jwt":["p"]}}', 'application/json'],
      ['/issuer/active/credential', '{', 'application/json'],
      ['/issuer/active/credential', '', 'application/json'],
    ] as const) {
      const response = await fetch(origin + path, {
        method: 'POST',
        headers: { 'content-type': contentType, authorization: 'Bearer synthetic-token' },
        body,
      });
      assert.equal(response.status, 400, `${path} ${body}`);
      assert.deepEqual(await response.json(), { error: 'invalid_credential_request' });
    }
    const oversized = await fetch(`${origin}/issuer/active/credential`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer synthetic-token' },
      body: JSON.stringify({ credential_configuration_id: 'membership', proofs: { jwt: ['p'] }, padding: 'x'.repeat(32 * 1024) }),
    });
    assert.equal(oversized.status, 413);
    assert.deepEqual(await oversized.json(), { error: 'invalid_body' });
    assert.equal(downstreamCalls, 0);

    const path = `${origin}/issuer/active/credential`;
    const repeated = '{"credential_configuration_id":"membership","credential_configuration_id":"membership","proofs":{"jwt":["p"]}}';
    const valid = '{"credential_configuration_id":"membership","proofs":{"jwt":["synthetic-proof"]},"wallet_extension":{"label":"café 🚀","version":1,"version":2},"other_extension":[{"version":3,"version":4}]}';
    const utf32 = (text: string) => {
      const codePoints = Array.from(text, char => char.codePointAt(0)!);
      const buffer = Buffer.alloc(4 * codePoints.length);
      codePoints.forEach((codePoint, index) => buffer.writeUInt32LE(codePoint, 4 * index));
      return buffer;
    };
    const validUtf8Cases = [
      ['application/json', Buffer.from(valid, 'utf8')],
      ['application/json; charset=utf-8', Buffer.from(valid, 'utf8')],
      ['application/json; charset=UTF-8', Buffer.from(valid, 'utf8')],
      ['application/json; CHARSET="Utf-8"', Buffer.from(valid, 'utf8')],
      ['application/json; extension="example; charset=utf-16"; charset=utf-8', Buffer.from(valid, 'utf8')],
      ['application/json; extension="a, b"; charset="utf-8" ; foo=1', Buffer.from(valid, 'utf8')],
      ['application/json', Buffer.from('\uFEFF' + valid, 'utf8')],
      ['application/json; charset=utf-8', Buffer.from('\uFEFF' + valid, 'utf8')],
    ] as const;

    for (const [contentType] of validUtf8Cases) {
      for (const body of [Buffer.from(repeated, 'utf8'), Buffer.from('\uFEFF' + repeated, 'utf8')]) {
        const headers = { 'content-type': contentType, authorization: 'Bearer synthetic-token' };
        const rejected = await fetch(path, { method: 'POST', headers, body });
        assert.equal(rejected.status, 400, contentType);
        assert.deepEqual(await rejected.json(), { error: 'invalid_credential_request' });
      }
    }

    const conflictingCharsets = [
      ['utf-16', Buffer.from(valid, 'utf16le')],
      ['utf-16', Buffer.from(valid, 'utf16le').swap16()],
      ['utf-16', Buffer.from('\uFEFF' + valid, 'utf16le').swap16()],
      ['utf-16le', Buffer.from(valid, 'utf16le')],
      ['utf-16be', Buffer.from('\uFEFF' + valid, 'utf16le').swap16()],
      ['utf-32', utf32(valid)],
      ['utf-32', utf32(valid).swap32()],
      ['utf-16', Buffer.from(valid, 'utf8')],
      ['utf-32', Buffer.from(valid, 'utf8')],
      ['iso-8859-1', Buffer.from(valid, 'utf8')],
      ['unknown-charset', Buffer.from(valid, 'utf8')],
    ] as const;
    for (const [charset, body] of conflictingCharsets) {
      const headers = { 'content-type': `application/json; charset=${charset}`, authorization: 'Bearer synthetic-token' };
      const rejected = await fetch(path, { method: 'POST', headers, body });
      assert.equal(rejected.status, 400, charset);
      assert.deepEqual(await rejected.json(), { error: 'invalid_credential_request' });
    }

    for (const contentType of [
      'application/json; charset=utf-8; charset=utf-16',
      'application/json; charset=utf-16; charset=utf-8',
      'application/json; charset=',
      'application/json; charset=""',
      'application/json; charset',
      'application/json; charset=utf-8; charset',
      'application/json; charset; charset=utf-8',
      'application/json; foo=1; charset',
      'application/json; foo',
      'application/json; charset="utf-8"extra',
      'application/json; foo="bar; charset=utf-8',
      'application/json; charset="utf-8',
      'application/json; foo=1, text/plain',
      'application/json; charset=utf-8, text/plain',
      'application/json; charset=utf-8; CHARSET="UTF-8"',
    ]) {
      const headers = { 'content-type': contentType, authorization: 'Bearer synthetic-token' };
      const rejected = await fetch(path, { method: 'POST', headers, body: valid });
      assert.equal(rejected.status, 400, contentType);
      assert.deepEqual(await rejected.json(), { error: 'invalid_credential_request' });
    }
    assert.equal(downstreamCalls, 0);

    const utf8ContentType = 'application/json; charset=utf-8';
    const utf16ContentType = 'application/json; charset=utf-16';
    for (const contentTypes of [
      [utf8ContentType, utf16ContentType],
      [utf16ContentType, utf8ContentType],
      [utf8ContentType, utf8ContentType],
    ]) {
      // Send raw header pairs so the two Content-Type fields stay separate.
      const rejected = await new Promise<{ status: number; body: unknown }>((resolve, reject) => {
        const request = httpRequest(path, {
          method: 'POST',
          headers: [
            'Host', new URL(origin).host,
            'Content-Type', contentTypes[0],
            'Content-Type', contentTypes[1],
            'Authorization', 'Bearer synthetic-token',
          ],
        }, async response => {
          const chunks: Buffer[] = [];
          for await (const chunk of response) chunks.push(chunk);
          resolve({ status: response.statusCode!, body: JSON.parse(Buffer.concat(chunks).toString()) });
        });
        request.on('error', reject);
        request.end(valid);
      });
      assert.equal(rejected.status, 400, contentTypes.join(' / '));
      assert.deepEqual(rejected.body, { error: 'invalid_credential_request' });
      assert.equal(downstreamCalls, 0);
    }

    const malformedUtf8Bodies = [
      ['invalid continuation', Buffer.concat([Buffer.from('{"credential_configuration_id":"membership","proofs":{"jwt":["synthetic-proof"]},"wallet_extension":{"label":"'), Buffer.from([0xc3, 0x28]), Buffer.from('"}}')])],
      ['lone 0xff byte', Buffer.concat([Buffer.from('{"credential_configuration_id":"membership","proofs":{"jwt":["synthetic-proof"]},"wallet_extension":{"label":"'), Buffer.from([0xff]), Buffer.from('"}}')])],
      ['overlong sequence', Buffer.concat([Buffer.from('{"credential_configuration_id":"membership","proofs":{"jwt":["synthetic-proof"]},"wallet_extension":{"label":"'), Buffer.from([0xc0, 0xaf]), Buffer.from('"}}')])],
      ['utf-8 surrogate', Buffer.concat([Buffer.from('{"credential_configuration_id":"membership","proofs":{"jwt":["synthetic-proof"]},"wallet_extension":{"label":"'), Buffer.from([0xed, 0xa0, 0x80]), Buffer.from('"}}')])],
      ['utf-16le bom without charset', Buffer.from('\uFEFF' + valid, 'utf16le')],
      ['utf-16le without charset', Buffer.from(valid, 'utf16le')],
      ['utf-32le without charset', utf32(valid)],
    ] as const;
    for (const contentType of ['application/json', 'application/json; charset=utf-8']) {
      for (const [label, body] of malformedUtf8Bodies) {
        const headers = { 'content-type': contentType, authorization: 'Bearer synthetic-token' };
        const rejected = await fetch(path, { method: 'POST', headers, body });
        assert.equal(rejected.status, 400, `${contentType} ${label}`);
        assert.deepEqual(await rejected.json(), { error: 'invalid_credential_request' });
      }
    }
    assert.equal(downstreamCalls, 0);

    for (const [contentType, body] of validUtf8Cases) {
      const headers = { 'content-type': contentType, authorization: 'Bearer synthetic-token' };
      const accepted = await fetch(path, { method: 'POST', headers, body });
      assert.equal(accepted.status, 200, contentType);
      await accepted.json();
      assert.deepEqual(lastBody, { credential_configuration_id: 'membership', proofs: { jwt: ['synthetic-proof'] } });
    }
    assert.equal(downstreamCalls, validUtf8Cases.length);

    const unrelated = await fetch(`${origin}/api/other`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"a":1,"a":2}',
    });
    assert.equal(unrelated.status, 200);
    assert.deepEqual(await unrelated.json(), { body: { a: 2 } });
  } finally { await listener.close(); }
});

test('issuer credential boundary enforces active issuer before Content-Type, UTF-8, and JSON duplicate-member checks', async () => {
  const { randomUUID } = await import('node:crypto');
  const { request: httpRequest } = await import('node:http');
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installActiveIssuerGuard, validateCredentialRequest } = await import('../src/runtime.js');

  const server = express();
  server.disable('x-powered-by');
  let activeIssuerId = '';
  let downstreamCalls = 0;

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey: 'm'.repeat(32),
      });
      installActiveIssuerGuard(server, () => activeIssuerId);
      server.post('/issuer/:issuerId/credential', validateCredentialRequest, (_request, response) => {
        downstreamCalls++;
        response.status(200).json({ ok: true });
      });
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    const malformedUtf8 = Buffer.concat([
      Buffer.from('{"credential_configuration_id":"membership","wallet_extension":{"label":"'),
      Buffer.from([0xc3, 0x28]),
      Buffer.from('"}}'),
    ]);
    const duplicateJson = '{"credential_configuration_id":"membership","credential_configuration_id":"membership"}';
    const assertPrivate = (headers: Headers | Record<string, string | string[] | undefined>) => {
      if (headers instanceof Headers) {
        assert.equal(headers.get('cache-control'), 'no-store');
        assert.equal(headers.get('referrer-policy'), 'no-referrer');
      } else {
        assert.equal(headers['cache-control'], 'no-store');
        assert.equal(headers['referrer-policy'], 'no-referrer');
      }
    };
    const sendRaw = (
      path: string,
      headers: string[],
      body: string | Buffer,
    ) => new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
      const req = httpRequest(`${origin}${path}`, {
        method: 'POST',
        headers: ['Host', new URL(origin).host, ...headers],
      }, async res => {
        const chunks: Buffer[] = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
      });
      req.on('error', reject);
      req.end(body);
    });

    const invalidRequests: Array<[string, Record<string, string>, string | Buffer<ArrayBuffer>]> = [
      ['malformed JSON', { 'content-type': 'application/json' }, '{'],
      ['charset=utf-16', { 'content-type': 'application/json; charset=utf-16' }, '{}'],
      ['malformed UTF-8 bytes', { 'content-type': 'application/json' }, malformedUtf8],
      ['duplicate JSON keys', { 'content-type': 'application/json' }, duplicateJson],
    ];

    // Pre-init and unknown/inactive issuers (including case/trailing-slash aliases) return 404 unknown_issuer even with query parameters.
    for (const alias of ['credential', 'CREDENTIAL', 'credential/', 'CrEdEnTiAl/']) {
      for (const query of ['', '?foo=bar', '?access_token=synthetic-token']) {
        for (const [label, headers, body] of invalidRequests) {
          const preInit = await fetch(`${origin}/issuer/active-issuer/${alias}${query}`, { method: 'POST', headers, body });
          assert.equal(preInit.status, 404, `pre-init ${alias}${query} ${label}`);
          assertPrivate(preInit.headers);
          assert.deepEqual(await preInit.json(), { error: 'unknown_issuer' });
        }
      }
      const preInitMultiCt = await sendRaw(
        `/issuer/active-issuer/${alias}`,
        ['Content-Type', 'application/json; charset=utf-8', 'Content-Type', 'application/json; charset=utf-16'],
        '{}',
      );
      assert.equal(preInitMultiCt.status, 404, `pre-init multi-ct ${alias}`);
      assertPrivate(preInitMultiCt.headers);
      assert.deepEqual(preInitMultiCt.body, { error: 'unknown_issuer' });
    }

    activeIssuerId = 'active-issuer';
    for (const alias of ['credential', 'CREDENTIAL', 'credential/', 'CrEdEnTiAl/']) {
      const inactiveIssuer = randomUUID();
      for (const query of ['', '?foo=bar', '?access_token=synthetic-token']) {
        for (const [label, headers, body] of invalidRequests) {
          const inactive = await fetch(`${origin}/issuer/${inactiveIssuer}/${alias}${query}`, { method: 'POST', headers, body });
          assert.equal(inactive.status, 404, `inactive ${alias}${query} ${label}`);
          assertPrivate(inactive.headers);
          assert.deepEqual(await inactive.json(), { error: 'unknown_issuer' });
        }
      }
      const inactiveMultiCt = await sendRaw(
        `/issuer/${inactiveIssuer}/${alias}`,
        ['Content-Type', 'application/json; charset=utf-8', 'Content-Type', 'application/json; charset=utf-16'],
        '{}',
      );
      assert.equal(inactiveMultiCt.status, 404, `inactive multi-ct ${alias}`);
      assertPrivate(inactiveMultiCt.headers);
      assert.deepEqual(inactiveMultiCt.body, { error: 'unknown_issuer' });
    }

    // Active issuer preserves 400 invalid_credential_request and 413 invalid_body contracts.
    for (const [label, headers, body] of invalidRequests) {
      const rejected = await fetch(`${origin}/issuer/${activeIssuerId}/credential`, { method: 'POST', headers, body });
      assert.equal(rejected.status, 400, `active ${label}`);
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'invalid_credential_request' });
    }
    const activeMultiCt = await sendRaw(
      `/issuer/${activeIssuerId}/credential`,
      ['Content-Type', 'application/json; charset=utf-8', 'Content-Type', 'application/json; charset=utf-16'],
      '{}',
    );
    assert.equal(activeMultiCt.status, 400);
    assertPrivate(activeMultiCt.headers);
    assert.deepEqual(activeMultiCt.body, { error: 'invalid_credential_request' });

    const oversized = await fetch(`${origin}/issuer/${activeIssuerId}/credential`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ credential_configuration_id: 'membership', padding: 'x'.repeat(33 * 1024) }),
    });
    assert.equal(oversized.status, 413);
    assertPrivate(oversized.headers);
    assert.deepEqual(await oversized.json(), { error: 'invalid_body' });
    assert.equal(downstreamCalls, 0);
  } finally { await listener.close(); }
});

test('management Bearer guard runs after host, origin, and maintenance checks and before body parsing', async () => {
  const express = (await import('express')).default;
  const { request: httpRequest } = await import('node:http');
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installActiveIssuerGuard, validateCredentialRequest, validateTokenRequest } = await import('../src/runtime.js');
  const apiKey = 'm'.repeat(32);
  const server = express();
  server.disable('x-powered-by');
  let fenced = false;
  let apiCalls = 0;

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey,
      }, () => { if (fenced) throw Error('fenced'); });
      server.post('/api/presentation-requests', (request, response) => {
        apiCalls++;
        response.status(200).json({ ok: true, body: request.body });
      });
      installActiveIssuerGuard(server, () => 'active');
      server.post('/issuer/:issuerId/credential', validateCredentialRequest, (_request, response) => response.status(200).json({ ok: true }));
      server.post('/issuer/:issuerId/token', validateTokenRequest, (_request, response) => response.status(200).json({ ok: true }));
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    const oversized = JSON.stringify({ padding: 'x'.repeat(33 * 1024) });

    // Host check precedes /api authentication.
    const badHost = await new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
      const req = httpRequest(`${origin}/api/presentation-requests`, {
        method: 'POST',
        headers: { host: 'invalid.example', 'content-type': 'application/json' },
      }, async res => {
        const chunks: Buffer[] = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
      });
      req.on('error', reject);
      req.end('{');
    });
    assert.equal(badHost.status, 421);
    assert.equal(badHost.headers['www-authenticate'], undefined);
    assert.equal(badHost.headers['cache-control'], 'no-store');
    assert.equal(badHost.headers['referrer-policy'], 'no-referrer');
    assert.deepEqual(badHost.body, { error: 'invalid_host' });

    // Origin check precedes /api authentication.
    const badOrigin = await fetch(`${origin}/api/presentation-requests`, {
      method: 'POST',
      headers: { origin: 'https://invalid.example', 'content-type': 'application/json' },
      body: '{',
    });
    assert.equal(badOrigin.status, 403);
    assert.equal(badOrigin.headers.get('www-authenticate'), null);
    assert.equal(badOrigin.headers.get('cache-control'), 'no-store');
    assert.equal(badOrigin.headers.get('referrer-policy'), 'no-referrer');
    assert.deepEqual(await badOrigin.json(), { error: 'invalid_origin' });

    // Maintenance fence check precedes /api authentication.
    fenced = true;
    try {
      const fencedResponse = await fetch(`${origin}/api/presentation-requests`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{',
      });
      assert.equal(fencedResponse.status, 503);
      assert.equal(fencedResponse.headers.get('www-authenticate'), null);
      assert.equal(fencedResponse.headers.get('cache-control'), 'no-store');
      assert.equal(fencedResponse.headers.get('referrer-policy'), 'no-referrer');
      assert.deepEqual(await fencedResponse.json(), { error: 'deployment_fenced' });
    } finally { fenced = false; }

    // Unauthenticated management requests receive 401 before body parsing regardless of body validity.
    for (const [path, headers, body] of [
      ['/api/presentation-requests', { 'content-type': 'application/json' }, '{'],
      ['/API/presentation-requests', { 'content-type': 'application/json; charset=iso-8859-1' }, '{}'],
      ['/api/presentation-requests', { 'content-type': 'application/json' }, oversized],
      ['/api/presentation-requests', { 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, 'a=b'],
      ['/api/presentation-requests', { 'content-type': 'application/json', authorization: 'Bearer wrong-key' }, '{'],
    ] as const) {
      const response = await fetch(`${origin}${path}`, { method: 'POST', headers, body });
      assert.equal(response.status, 401, path);
      assert.equal(response.headers.get('www-authenticate'), 'Bearer realm="credspan-management"');
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
      assert.deepEqual(await response.json(), { error: 'unauthorized' });
    }

    // Duplicate Authorization headers must also receive 401 before body parsing.
    const duplicateAuth = await new Promise<{ status: number; wwwAuthenticate: string | string[] | undefined; body: unknown }>((resolve, reject) => {
      const req = httpRequest(`${origin}/api/presentation-requests`, {
        method: 'POST',
        headers: ['Host', `127.0.0.1:${listener.port}`, 'Authorization', `Bearer ${apiKey}`, 'Authorization', `Bearer ${apiKey}`, 'Content-Type', 'application/json', 'Content-Length', '1'],
      }, async res => {
        const chunks: Buffer[] = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode!, wwwAuthenticate: res.headers['www-authenticate'], body: JSON.parse(Buffer.concat(chunks).toString()) });
      });
      req.on('error', reject);
      req.end('{');
    });
    assert.equal(duplicateAuth.status, 401);
    assert.equal(duplicateAuth.wwwAuthenticate, 'Bearer realm="credspan-management"');
    assert.deepEqual(duplicateAuth.body, { error: 'unauthorized' });
    assert.equal(apiCalls, 0);

    // Authenticated management requests still receive parser 400 and 413 responses.
    const authHeaders = { authorization: `Bearer ${apiKey}` };
    for (const [contentType, body] of [
      ['application/json', '{'],
      ['application/json; charset=iso-8859-1', '{}'],
      ['application/json', Buffer.concat([Buffer.from('{"name":"'), Buffer.from([0xff]), Buffer.from('"}')])],
      ['application/json; charset=utf-16le', Buffer.from('{}', 'utf16le')],
    ] as const) {
      const badBody = await fetch(`${origin}/api/presentation-requests`, {
        method: 'POST',
        headers: { ...authHeaders, 'content-type': contentType },
        body,
      });
      assert.equal(badBody.status, 400, contentType);
      assert.deepEqual(await badBody.json(), { error: 'invalid_body' });
    }

    const tooLarge = await fetch(`${origin}/api/presentation-requests`, {
      method: 'POST',
      headers: { ...authHeaders, 'content-type': 'application/json' },
      body: oversized,
    });
    assert.equal(tooLarge.status, 413);
    assert.deepEqual(await tooLarge.json(), { error: 'invalid_body' });
    assert.equal(apiCalls, 0);

    const validRequest = await fetch(`${origin}/api/presentation-requests`, {
      method: 'POST',
      headers: { ...authHeaders, 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(validRequest.status, 200);
    assert.deepEqual(await validRequest.json(), { ok: true, body: {} });

    const utf8Request = await fetch(`${origin}/api/presentation-requests`, {
      method: 'POST',
      headers: { ...authHeaders, 'content-type': 'application/json; charset=UTF-8' },
      body: '\uFEFF{"name":"Müller"}',
    });
    assert.equal(utf8Request.status, 200);
    assert.deepEqual(await utf8Request.json(), { ok: true, body: { name: 'Müller' } });
    assert.equal(apiCalls, 2);

    // Issuance credential and token endpoints still parse bodies without management auth.
    const badCredential = await fetch(`${origin}/issuer/active/credential`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{',
    });
    assert.equal(badCredential.status, 400);
    assert.deepEqual(await badCredential.json(), { error: 'invalid_credential_request' });

    const badToken = await fetch(`${origin}/issuer/active/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{',
    });
    assert.equal(badToken.status, 400);
    assert.deepEqual(await badToken.json(), { error: 'invalid_request' });
  } finally { await listener.close(); }
});

test('status-list request boundary sets Cache-Control: no-store across 200, 404, generation 503, and fenced 503', async () => {
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installStatusListRoute } = await import('../src/runtime.js');
  const server = express();
  server.disable('x-powered-by');
  let fenced = false;
  let activeCohort = 'active-cohort';
  let statusToken = async () => 'synthetic-status-list';
  let policy: { statusToken: () => Promise<string> } | undefined = { statusToken: () => statusToken() };

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey: 'm'.repeat(32),
      }, () => { if (fenced) throw Error('fenced'); });
      installStatusListRoute(server, () => ({ activeCohort, policy }));
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;

    const ok = await fetch(`${origin}/status-lists/${activeCohort}`);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get('cache-control'), 'no-store');
    assert.equal(ok.headers.get('content-type')?.split(';')[0], 'application/statuslist+jwt');
    assert.equal(await ok.text(), 'synthetic-status-list');

    const unknown = await fetch(`${origin}/status-lists/unknown-cohort`);
    assert.equal(unknown.status, 404);
    assert.equal(unknown.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await unknown.json(), { error: 'unknown_cohort' });

    const originalToken = statusToken;
    statusToken = async () => { throw Error('synthetic generation failure'); };
    try {
      const failed = await fetch(`${origin}/status-lists/${activeCohort}`);
      assert.equal(failed.status, 503);
      assert.equal(failed.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await failed.json(), { error: 'status_unavailable' });
    } finally { statusToken = originalToken; }

    fenced = true;
    try {
      const fencedResponse = await fetch(`${origin}/status-lists/${activeCohort}`);
      assert.equal(fencedResponse.status, 503);
      assert.equal(fencedResponse.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await fencedResponse.json(), { error: 'deployment_fenced' });
    } finally { fenced = false; }
  } finally { await listener.close(); }
});

test('active issuer guard restricts canonical discovery routes and issuer aliases to the active issuer', async () => {
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installActiveIssuerGuard } = await import('../src/runtime.js');
  const server = express();
  server.disable('x-powered-by');
  let activeIssuerId = '';

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey: 'm'.repeat(32),
      });
      installActiveIssuerGuard(server, () => activeIssuerId);
      for (const path of [
        '/.well-known/openid-credential-issuer/issuer/:issuerId',
        '/.well-known/oauth-authorization-server/issuer/:issuerId',
        '/issuer/:issuerId/.well-known/openid-credential-issuer',
        '/issuer/:issuerId/.well-known/oauth-authorization-server',
      ]) {
        server.get(path, (request, response) => response.status(200).json({ issuerId: request.params.issuerId }));
      }
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    const discoveryPaths = (issuerId: string) => [
      `/.well-known/openid-credential-issuer/issuer/${issuerId}`,
      `/.WELL-KNOWN/openid-credential-issuer/ISSUER/${issuerId}/`,
      `/.well-known/oauth-authorization-server/issuer/${issuerId}`,
      `/.WELL-KNOWN/oauth-authorization-server/ISSUER/${issuerId}/`,
      `/issuer/${issuerId}/.well-known/openid-credential-issuer`,
      `/issuer/${issuerId}/.WELL-KNOWN/openid-credential-issuer/`,
      `/issuer/${issuerId}/.well-known/oauth-authorization-server`,
      `/issuer/${issuerId}/.WELL-KNOWN/oauth-authorization-server/`,
    ];
    const assertUnknownIssuer = async (path: string) => {
      const rejected = await fetch(`${origin}${path}`);
      assert.equal(rejected.status, 404, path);
      assert.deepEqual(await rejected.json(), { error: 'unknown_issuer' }, path);
      assert.equal(rejected.headers.get('cache-control'), 'no-store', path);
    };
    const activePaths = discoveryPaths('active-issuer');
    for (const path of activePaths) await assertUnknownIssuer(path);

    activeIssuerId = 'active-issuer';
    for (const candidateIssuerId of ['inactive-issuer', 'unknown-issuer']) {
      for (const path of discoveryPaths(candidateIssuerId)) await assertUnknownIssuer(path);
    }

    for (const path of activePaths) {
      const ok = await fetch(`${origin}${path}`);
      assert.equal(ok.status, 200, path);
      assert.deepEqual(await ok.json(), { issuerId: activeIssuerId });
      assert.equal(ok.headers.get('cache-control'), null, path);
    }
  } finally { await listener.close(); }
});

test('pre-handler deployment fence sets Cache-Control: no-store on discovery 503s without altering 200 or 404 discovery caching', async () => {
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installActiveIssuerGuard } = await import('../src/runtime.js');
  const server = express();
  server.disable('x-powered-by');
  let fenced = false;
  let fenceInHandler = false;
  let activeIssuerId = 'active-issuer';
  let downstreamCalls = 0;

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey: 'm'.repeat(32),
      }, () => { if (fenced) throw Error('fenced'); });
      installActiveIssuerGuard(server, () => activeIssuerId);
      for (const path of [
        '/.well-known/openid-credential-issuer/issuer/:issuerId',
        '/.well-known/oauth-authorization-server/issuer/:issuerId',
        '/issuer/:issuerId/.well-known/openid-credential-issuer',
        '/issuer/:issuerId/.well-known/oauth-authorization-server',
        '/issuer/:issuerId/jwks',
      ]) {
        server.get(path, (request, response) => {
          downstreamCalls++;
          if (fenceInHandler) fenced = true;
          response.status(200).json({ issuerId: request.params.issuerId });
        });
      }
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    const discoveryPaths = [
      `/.well-known/openid-credential-issuer/issuer/${activeIssuerId}`,
      `/.WELL-KNOWN/openid-credential-issuer/ISSUER/${activeIssuerId}/`,
      `/.well-known/oauth-authorization-server/issuer/${activeIssuerId}`,
      `/.WELL-KNOWN/oauth-authorization-server/ISSUER/${activeIssuerId}/`,
      `/issuer/${activeIssuerId}/.well-known/openid-credential-issuer`,
      `/issuer/${activeIssuerId}/.WELL-KNOWN/openid-credential-issuer/`,
      `/issuer/${activeIssuerId}/.well-known/oauth-authorization-server`,
      `/issuer/${activeIssuerId}/.WELL-KNOWN/oauth-authorization-server/`,
      `/issuer/${activeIssuerId}/jwks`,
    ];
    const extraFencedPaths = [
      '/.well-known/openid-credential-issuer/issuer',
      '/.well-known/openid-credential-issuer/issuer/unknown-issuer',
      '/.well-known/oauth-authorization-server/issuer/unknown-issuer',
    ];

    fenced = true;
    try {
      for (const path of [...discoveryPaths, ...extraFencedPaths]) {
        const fencedResponse = await fetch(`${origin}${path}`);
        assert.equal(fencedResponse.status, 503, path);
        assert.equal(fencedResponse.headers.get('cache-control'), 'no-store', path);
        assert.deepEqual(await fencedResponse.json(), { error: 'deployment_fenced' }, path);
      }
      assert.equal(downstreamCalls, 0);
    } finally { fenced = false; }

    // Post-handler response.end fence matches the pre-handler 503 + Cache-Control: no-store contract.
    fenceInHandler = true;
    try {
      const midHandlerFenced = await fetch(`${origin}/.well-known/openid-credential-issuer/issuer/${activeIssuerId}`);
      assert.equal(midHandlerFenced.status, 503);
      assert.equal(midHandlerFenced.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await midHandlerFenced.json(), { error: 'deployment_fenced' });
    } finally {
      fenceInHandler = false;
      fenced = false;
    }

    // Unfenced 404 unknown_issuer retains Cache-Control: no-store and 200 discovery caching stays unchanged.
    const unknownResponse = await fetch(`${origin}/.well-known/openid-credential-issuer/issuer/unknown-issuer`);
    assert.equal(unknownResponse.status, 404);
    assert.equal(unknownResponse.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await unknownResponse.json(), { error: 'unknown_issuer' });

    for (const path of discoveryPaths) {
      const ok = await fetch(`${origin}${path}`);
      assert.equal(ok.status, 200, path);
      assert.equal(ok.headers.get('cache-control'), null, path);
    }
  } finally { await listener.close(); }
});

test('roundtrip status reads return 200 for active-verifier sessions and 404 for unknown or inactive-verifier sessions', async () => {
  const { randomUUID } = await import('node:crypto');
  const express = (await import('express')).default;
  const { Module } = await import('@nestjs/common');
  const { NestFactory } = await import('@nestjs/core');
  const { ExpressAdapter } = await import('@nestjs/platform-express');
  const { RecordNotFoundError } = await import('@credo-ts/core');
  const { installRequestBoundaries } = await import('../src/app.js');
  const { SandboxController } = await import('../src/controller.js');
  const { getActiveVerificationSession } = await import('../src/runtime.js');

  const activeVerifierId = 'active-verifier';
  const activeSessionId = randomUUID();
  const inactiveSessionId = randomUUID();
  const unknownSessionId = randomUUID();
  const outageSessionId = randomUUID();
  const sessions = new Map<string, { id: string; verifierId: string; state: string; openId4VpVersion: string }>([
    [activeSessionId, { id: activeSessionId, verifierId: activeVerifierId, state: 'ResponseVerified', openId4VpVersion: 'v1' }],
    [inactiveSessionId, { id: inactiveSessionId, verifierId: 'retired-verifier', state: 'ResponseVerified', openId4VpVersion: 'v1' }],
  ]);
  const verifierApi = {
    async getVerificationSessionById(id: string) {
      if (id === outageSessionId) throw Error('storage unavailable');
      const session = sessions.get(id);
      if (!session) throw new RecordNotFoundError('Unknown presentation', { recordType: 'VerificationSession' });
      return session;
    },
  };

  await assert.rejects(getActiveVerificationSession(verifierApi, '', activeSessionId), RecordNotFoundError);
  await assert.rejects(getActiveVerificationSession(verifierApi, activeVerifierId, inactiveSessionId), RecordNotFoundError);
  assert.equal((await getActiveVerificationSession(verifierApi, activeVerifierId, activeSessionId)).id, activeSessionId);

  const apiKey = 'm'.repeat(32);
  const server = express();
  server.disable('x-powered-by');
  const port = await new Promise<number>(resolve => {
    const serverProbe = server.listen(0, '127.0.0.1', () => {
      const address = serverProbe.address() as import('node:net').AddressInfo;
      serverProbe.close(() => resolve(address.port));
    });
  });
  installRequestBoundaries(server, {
    publicUrl: `http://127.0.0.1:${port}`,
    hosted: false,
    port,
    apiKey,
  });
  @Module({})
  class TestModule {}
  const app = await NestFactory.create(
    {
      module: TestModule,
      controllers: [SandboxController],
      providers: [{
        provide: 'RUNTIME',
        useValue: {
          async status(id: string) {
            const session = await getActiveVerificationSession(verifierApi, activeVerifierId, id);
            return { cryptographicState: session.state, version: session.openId4VpVersion };
          },
        },
      }],
    },
    new ExpressAdapter(server),
    { bodyParser: false, logger: false },
  );
  await app.init();
  const httpServer = await app.listen(port, '127.0.0.1');

  try {
    const origin = `http://127.0.0.1:${port}`;
    const headers = { authorization: `Bearer ${apiKey}` };

    const active = await fetch(`${origin}/api/roundtrips/${activeSessionId}`, { headers });
    assert.equal(active.status, 200);
    assert.deepEqual(await active.json(), { cryptographicState: 'ResponseVerified', version: 'v1' });

    for (const id of [inactiveSessionId, unknownSessionId]) {
      const missing = await fetch(`${origin}/api/roundtrips/${id}`, { headers });
      assert.equal(missing.status, 404, id);
    }

    const unavailable = await fetch(`${origin}/api/roundtrips/${outageSessionId}`, { headers });
    assert.equal(unavailable.status, 503);

    const invalid = await fetch(`${origin}/api/roundtrips/not-a-uuid`, { headers });
    assert.equal(invalid.status, 400);
  } finally {
    await app.close();
    if (httpServer.listening) await new Promise<void>(done => httpServer.close(() => done()));
  }
});

test('verifier direct_post.jwt boundary enforces active verifier, UTF-8 form envelope, single parameters, and compact JWE syntax before claimVerification', async () => {
  const { randomUUID } = await import('node:crypto');
  const { request: httpRequest } = await import('node:http');
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installActiveVerifierGuard, validateAuthorizationRequest } = await import('../src/runtime.js');

  const server = express();
  server.disable('x-powered-by');
  let activeVerifierId = '';
  let downstreamCalls = 0;
  let lastAuthorized: { query: unknown; body: unknown } | undefined;

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey: 'm'.repeat(32),
      });
      installActiveVerifierGuard(server, () => activeVerifierId);
      server.post('/verifier/:verifierId/authorize', validateAuthorizationRequest, (request, response) => {
        downstreamCalls++;
        lastAuthorized = { query: { ...request.query }, body: request.body };
        response.status(200).json({ ok: true });
      });
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    const sessionId = randomUUID();
    const compactPlaceholder = 'hdr.ek.iv.ct.tag';
    const directAgreementPlaceholder = 'hdr..iv.ct.tag';

    const assertPrivate = (headers: Headers | Record<string, string | string[] | undefined>) => {
      if (headers instanceof Headers) {
        assert.equal(headers.get('cache-control'), 'no-store');
        assert.equal(headers.get('referrer-policy'), 'no-referrer');
      } else {
        assert.equal(headers['cache-control'], 'no-store');
        assert.equal(headers['referrer-policy'], 'no-referrer');
      }
    };

    const sendRaw = (
      path: string,
      headers: string[],
      body: string | Buffer,
    ) => new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
      const req = httpRequest(`${origin}${path}`, {
        method: 'POST',
        headers: ['Host', new URL(origin).host, ...headers],
      }, async res => {
        const chunks: Buffer[] = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
      });
      req.on('error', reject);
      req.end(body);
    });

    // Unknown or pre-init verifier IDs return 404 unknown_verifier even for malformed forms, bad charsets, JSON payloads, or multiple Content-Type headers.
    for (const [headers, body] of [
      [{ 'content-type': 'application/x-www-form-urlencoded' }, 'garbage'],
      [{ 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, `response=${compactPlaceholder}`],
      [{ 'content-type': 'application/x-www-form-urlencoded; charset=' }, `response=%ZZ`],
      [{ 'content-type': 'application/json' }, '{'],
      [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
      [{ 'content-type': 'application/json' }, JSON.stringify({ response: compactPlaceholder })],
      [{ 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' }, `response=${compactPlaceholder}`],
      [{ 'content-type': 'application/json', 'content-encoding': 'unknown-encoding' }, '{}'],
    ] as const) {
      const preInit = await fetch(`${origin}/verifier/active-verifier/authorize?session=${sessionId}`, { method: 'POST', headers, body });
      assert.equal(preInit.status, 404);
      assertPrivate(preInit.headers);
      assert.deepEqual(await preInit.json(), { error: 'unknown_verifier' });
    }
    const unknownMultipleCt = await sendRaw(
      `/verifier/${randomUUID()}/authorize?session=${sessionId}`,
      ['Content-Type', 'application/x-www-form-urlencoded; charset=utf-8', 'Content-Type', 'application/x-www-form-urlencoded; charset=utf-16'],
      `response=${compactPlaceholder}`,
    );
    assert.equal(unknownMultipleCt.status, 404);
    assertPrivate(unknownMultipleCt.headers);
    assert.deepEqual(unknownMultipleCt.body, { error: 'unknown_verifier' });

    activeVerifierId = 'active-verifier';
    for (const alias of ['authorize', 'AUTHORIZE', 'authorize/', 'AuThOrIzE/']) {
      for (const [headers, body] of [
        [{ 'content-type': 'application/x-www-form-urlencoded' }, 'garbage'],
        [{ 'content-type': 'application/json' }, '{'],
        [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
        [{ 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' }, `response=${compactPlaceholder}`],
      ] as const) {
        const inactive = await fetch(`${origin}/verifier/${randomUUID()}/${alias}?session=${sessionId}`, {
          method: 'POST',
          headers,
          body,
        });
        assert.equal(inactive.status, 404, alias);
        assertPrivate(inactive.headers);
        assert.deepEqual(await inactive.json(), { error: 'unknown_verifier' });
      }
      const oversizedUnknown = await fetch(`${origin}/verifier/${randomUUID()}/${alias}?session=${sessionId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' },
        body: `response=${'x'.repeat(33 * 1024)}`,
      });
      assert.equal(oversizedUnknown.status, 413, `${alias} oversized gzip`);
      assertPrivate(oversizedUnknown.headers);
      assert.deepEqual(await oversizedUnknown.json(), { error: 'invalid_body' });
    }
    assert.equal(downstreamCalls, 0);

    const activePath = `/verifier/${activeVerifierId}/authorize`;
    const activeUrl = `${origin}${activePath}?session=${sessionId}`;

    // Non-identity Content-Encoding on the active verifier is rejected with 400 invalid_request after entity guards.
    for (const encodingHeaders of [
      ['Content-Encoding', 'gzip', 'Content-Type', 'application/x-www-form-urlencoded'],
      ['Content-Encoding', 'unknown-encoding', 'Content-Type', 'application/json'],
      ['Content-Encoding', 'identity', 'Content-Encoding', 'gzip', 'Content-Type', 'application/x-www-form-urlencoded'],
    ]) {
      const badEncoding = await sendRaw(activePath + `?session=${sessionId}`, encodingHeaders, `response=${compactPlaceholder}`);
      assert.equal(badEncoding.status, 400);
      assertPrivate(badEncoding.headers);
      assert.deepEqual(badEncoding.body, { error: 'invalid_request' });
    }
    assert.equal(downstreamCalls, 0);

    // Preserve JSON and 32 KiB limit contracts on the active verifier.
    for (const [headers, body] of [
      [{ 'content-type': 'application/json' }, '{'],
      [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
      [{ 'content-type': 'application/json' }, Buffer.from([0x7b, 0xc3, 0x28, 0x7d])],
    ] as const) {
      const malformedJson = await fetch(activeUrl, {
        method: 'POST',
        headers,
        body,
      });
      assert.equal(malformedJson.status, 400);
      assertPrivate(malformedJson.headers);
      assert.deepEqual(await malformedJson.json(), { error: 'invalid_body' });
    }

    const validJson = await fetch(activeUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ response: directAgreementPlaceholder }),
    });
    assert.equal(validJson.status, 400);
    assertPrivate(validJson.headers);
    assert.deepEqual(await validJson.json(), { error: 'invalid_request' });

    for (const [contentType, body] of [
      ['application/x-www-form-urlencoded', `response=${'x'.repeat(33 * 1024)}`],
      ['application/json', JSON.stringify({ response: 'x'.repeat(33 * 1024) })],
    ] as const) {
      const oversized = await fetch(activeUrl, { method: 'POST', headers: { 'content-type': contentType }, body });
      assert.equal(oversized.status, 413, contentType);
      assertPrivate(oversized.headers);
      assert.deepEqual(await oversized.json(), { error: 'invalid_body' });
    }
    assert.equal(downstreamCalls, 0);

    // Reject missing/unsupported media types, malformed Content-Type parameters, and empty/repeated/non-UTF-8 charsets.
    for (const [label, contentType] of [
      ['missing content-type', undefined],
      ['text/plain', 'text/plain'],
      ['iso-8859-1', 'application/x-www-form-urlencoded; charset=iso-8859-1'],
      ['utf-16', 'application/x-www-form-urlencoded; charset=utf-16'],
      ['utf-16le', 'application/x-www-form-urlencoded; charset=utf-16le'],
      ['utf-32', 'application/x-www-form-urlencoded; charset=utf-32'],
      ['unknown charset', 'application/x-www-form-urlencoded; charset=unknown-charset'],
      ['empty charset', 'application/x-www-form-urlencoded; charset='],
      ['empty quoted charset', 'application/x-www-form-urlencoded; charset=""'],
      ['valueless charset', 'application/x-www-form-urlencoded; charset'],
      ['repeated charset', 'application/x-www-form-urlencoded; charset=utf-8; CHARSET="UTF-8"'],
      ['repeated charset utf-16', 'application/x-www-form-urlencoded; charset=utf-8; charset=utf-16'],
      ['valueless param', 'application/x-www-form-urlencoded; foo'],
      ['trailing chars after quote', 'application/x-www-form-urlencoded; charset="utf-8"extra'],
      ['unclosed quote', 'application/x-www-form-urlencoded; charset="utf-8'],
      ['comma media list', 'application/x-www-form-urlencoded; foo=1, text/plain'],
    ] as const) {
      const headers: Record<string, string> = contentType ? { 'content-type': contentType } : {};
      const rejected = await fetch(activeUrl, { method: 'POST', headers, body: `response=${compactPlaceholder}` });
      assert.equal(rejected.status, 400, label);
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, label);
    }

    // Reject multiple Content-Type field lines.
    for (const contentTypes of [
      ['application/x-www-form-urlencoded; charset=utf-8', 'application/x-www-form-urlencoded; charset=utf-16'],
      ['application/x-www-form-urlencoded', 'application/x-www-form-urlencoded'],
      ['application/json', 'application/x-www-form-urlencoded'],
    ]) {
      const rejected = await sendRaw(
        `${activePath}?session=${sessionId}`,
        ['Content-Type', contentTypes[0], 'Content-Type', contentTypes[1]],
        `response=${compactPlaceholder}`,
      );
      assert.equal(rejected.status, 400, contentTypes.join(' / '));
      assertPrivate(rejected.headers);
      assert.deepEqual(rejected.body, { error: 'invalid_request' });
    }

    // Reject invalid session query parameters and extra query parameters.
    for (const query of [
      '',
      '?session=not-a-uuid',
      `?session=${'a'.repeat(36)}`,
      `?other=${sessionId}`,
      `?session=${sessionId}&extra=1`,
      `?session=${sessionId}&__proto__=1`,
      `?session=${sessionId}&session=${sessionId}`,
      `?session=${sessionId}&`,
    ]) {
      const rejected = await fetch(`${origin}${activePath}${query}`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: `response=${compactPlaceholder}`,
      });
      assert.equal(rejected.status, 400, query || '<empty query>');
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, query || '<empty query>');
    }

    // Reject malformed UTF-8, invalid percent-encoding, duplicate/extra form fields (including __proto__), empty response, and non-JWE strings.
    const invalidBodies: Array<[string, string | Buffer<ArrayBuffer>]> = [
      ['empty body', ''],
      ['delimiter only', '&'],
      ['empty response', 'response='],
      ['valueless response', 'response'],
      ['wrong field name', `other=${compactPlaceholder}`],
      ['duplicate response', `response=${compactPlaceholder}&response=${compactPlaceholder}`],
      ['encoded duplicate response', `%72esponse=${compactPlaceholder}&response=${compactPlaceholder}`],
      ['extra field', `response=${compactPlaceholder}&extra=1`],
      ['proto extra field', `response=${compactPlaceholder}&__proto__=def`],
      ['constructor extra field', `response=${compactPlaceholder}&constructor=def`],
      ['invalid percent hex', 'response=%ZZ'],
      ['truncated percent', 'response=%2'],
      ['trailing percent', 'response=%'],
      ['percent invalid utf8 continuation', 'response=%C3%28'],
      ['percent lone 0xff', 'response=%FF'],
      ['percent overlong', 'response=%C0%AF'],
      ['percent surrogate', 'response=%ED%A0%80'],
      ['percent invalid utf8 in key', `%C3%28=${compactPlaceholder}`],
      ['raw invalid continuation', Buffer.concat([Buffer.from('response='), Buffer.from([0xc3, 0x28])])],
      ['raw lone 0xff', Buffer.concat([Buffer.from('response='), Buffer.from([0xff])])],
      ['raw overlong', Buffer.concat([Buffer.from('response='), Buffer.from([0xc0, 0xaf])])],
      ['raw utf-8 surrogate', Buffer.concat([Buffer.from('response='), Buffer.from([0xed, 0xa0, 0x80])])],
      ['raw utf-16le bytes', Buffer.from(`response=${compactPlaceholder}`, 'utf16le')],
      ['garbage string', 'response=garbage'],
      ['unencrypted 3-part compact', 'response=hdr.payload.sig'],
      ['4-part compact', 'response=a.b.c.d'],
      ['6-part compact', 'response=a.b.c.d.e.f'],
      ['empty ciphertext segment', 'response=a.b.c..e'],
      ['empty tag segment', 'response=a.b.c.d.'],
      ['empty header segment', 'response=.b.c.d.e'],
      ['non-base64url plus', 'response=a+b.c.d.e.f'],
      ['non-base64url slash', 'response=a/b.c.d.e.f'],
      ['non-base64url equals', 'response=a=b.c.d.e.f'],
      ['trailing newline', `response=${encodeURIComponent(directAgreementPlaceholder + '\n')}`],
    ];
    for (const [label, body] of invalidBodies) {
      const rejected = await fetch(activeUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body,
      });
      assert.equal(rejected.status, 400, label);
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, label);
    }
    assert.equal(downstreamCalls, 0);

    // Accept valid omitted or UTF-8 Content-Type, single session UUID, single response parameter, and 5-part compact JWE placeholders.
    const validCases = [
      [activePath, 'application/x-www-form-urlencoded', compactPlaceholder],
      [activePath, 'application/x-www-form-urlencoded; charset=utf-8', directAgreementPlaceholder],
      [activePath, 'application/x-www-form-urlencoded; charset=UTF-8', directAgreementPlaceholder],
      [activePath, 'application/x-www-form-urlencoded; CHARSET="Utf-8"', 'a-b_1.c_2.d-3.e_4.f-5'],
      [`/verifier/${activeVerifierId}/AUTHORIZE/`, 'application/x-www-form-urlencoded; extension="example; charset=utf-16"; charset=utf-8', directAgreementPlaceholder],
    ] as const;
    for (const [path, contentType, responsePlaceholder] of validCases) {
      const accepted = await fetch(`${origin}${path}?session=${sessionId}`, {
        method: 'POST',
        headers: { 'content-type': contentType },
        body: new URLSearchParams({ response: responsePlaceholder }),
      });
      assert.equal(accepted.status, 200, `${path} ${contentType}`);
      assertPrivate(accepted.headers);
      assert.deepEqual(await accepted.json(), { ok: true });
      assert.deepEqual(lastAuthorized, { query: { session: sessionId }, body: { response: responsePlaceholder } });
    }
    assert.equal(downstreamCalls, validCases.length);
  } finally { await listener.close(); }
});

test('issuer token boundary enforces active issuer, strict UTF-8 Content-Type/form parsing, and existing grant/header contracts before grant lookup', async () => {
  const { randomUUID } = await import('node:crypto');
  const { request: httpRequest } = await import('node:http');
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installActiveIssuerGuard, validateTokenRequest, PREAUTHORIZED } = await import('../src/runtime.js');

  const server = express();
  server.disable('x-powered-by');
  let activeIssuerId = '';
  let downstreamCalls = 0;
  let lastTokenBody: unknown;

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey: 'm'.repeat(32),
      });
      installActiveIssuerGuard(server, () => activeIssuerId);
      server.post('/issuer/:issuerId/token', validateTokenRequest, (request, response) => {
        downstreamCalls++;
        lastTokenBody = request.body;
        response.status(200).json({ ok: true });
      });
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    const validForm = new URLSearchParams({
      grant_type: PREAUTHORIZED,
      'pre-authorized_code': 'synthetic-code-123',
    }).toString();

    const assertPrivate = (headers: Headers | Record<string, string | string[] | undefined>) => {
      if (headers instanceof Headers) {
        assert.equal(headers.get('cache-control'), 'no-store');
        assert.equal(headers.get('referrer-policy'), 'no-referrer');
      } else {
        assert.equal(headers['cache-control'], 'no-store');
        assert.equal(headers['referrer-policy'], 'no-referrer');
      }
    };

    const sendRaw = (
      path: string,
      headers: string[],
      body: string | Buffer,
    ) => new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
      const req = httpRequest(`${origin}${path}`, {
        method: 'POST',
        headers: ['Host', new URL(origin).host, ...headers],
      }, async res => {
        const chunks: Buffer[] = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
      });
      req.on('error', reject);
      req.end(body);
    });

    // Pre-init and unknown/inactive issuers (including case and trailing-slash aliases) return 404 unknown_issuer even with query parameters, malformed envelopes, or JSON payloads.
    for (const alias of ['token', 'TOKEN', 'token/', 'ToKeN/']) {
      for (const query of ['', '?foo=bar', '?pre-authorized_code=synthetic-code-123']) {
        const preInitValid = await fetch(`${origin}/issuer/active-issuer/${alias}${query}`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: validForm,
        });
        assert.equal(preInitValid.status, 404, `pre-init ${alias}${query}`);
        assertPrivate(preInitValid.headers);
        assert.deepEqual(await preInitValid.json(), { error: 'unknown_issuer' });
      }
    }
    for (const [path, headers, body] of [
      ['/issuer/active-issuer/token', { 'content-type': 'application/x-www-form-urlencoded' }, 'garbage'],
      ['/issuer/active-issuer/TOKEN/', { 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, validForm],
      ['/issuer/active-issuer/ToKeN/', { 'content-type': 'application/x-www-form-urlencoded; charset=iso-8859-1' }, validForm],
      ['/issuer/active-issuer/token', { 'content-type': 'application/x-www-form-urlencoded; charset=' }, 'grant_type=%ZZ'],
      ['/issuer/active-issuer/token', { 'content-type': 'application/x-www-form-urlencoded; foo' }, validForm],
      ['/issuer/active-issuer/token', { 'content-type': 'application/json' }, '{'],
      ['/issuer/active-issuer/ToKeN/', { 'content-type': 'application/json; charset=utf-16' }, '{}'],
      ['/issuer/active-issuer/token', { 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' }, '{}'],
      ['/issuer/active-issuer/TOKEN/', { 'content-type': 'application/json', 'content-encoding': 'unknown-encoding' }, '{}'],
    ] as const) {
      const preInit = await fetch(`${origin}${path}`, { method: 'POST', headers, body });
      assert.equal(preInit.status, 404, path);
      assertPrivate(preInit.headers);
      assert.deepEqual(await preInit.json(), { error: 'unknown_issuer' });
    }
    const unknownMultipleCt = await sendRaw(
      `/issuer/${randomUUID()}/ToKeN/`,
      ['Content-Type', 'application/x-www-form-urlencoded; charset=utf-8', 'Content-Type', 'application/x-www-form-urlencoded; charset=utf-16'],
      validForm,
    );
    assert.equal(unknownMultipleCt.status, 404);
    assertPrivate(unknownMultipleCt.headers);
    assert.deepEqual(unknownMultipleCt.body, { error: 'unknown_issuer' });

    activeIssuerId = 'active-issuer';
    for (const alias of ['token', 'TOKEN', 'token/', 'ToKeN/']) {
      const inactiveIssuer = randomUUID();
      for (const query of ['', '?foo=bar', '?pre-authorized_code=synthetic-code-123']) {
        const inactiveValid = await fetch(`${origin}/issuer/${inactiveIssuer}/${alias}${query}`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: validForm,
        });
        assert.equal(inactiveValid.status, 404, `inactive ${alias}${query}`);
        assertPrivate(inactiveValid.headers);
        assert.deepEqual(await inactiveValid.json(), { error: 'unknown_issuer' });
      }
      for (const [headers, body] of [
        [{ 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, 'grant_type=%ZZ'],
        [{ 'content-type': 'application/json' }, '{'],
        [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
        [{ 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' }, validForm],
        [{ 'content-type': 'application/json', 'content-encoding': 'deflate' }, '{}'],
      ] as const) {
        const inactive = await fetch(`${origin}/issuer/${inactiveIssuer}/${alias}`, {
          method: 'POST',
          headers,
          body,
        });
        assert.equal(inactive.status, 404, alias);
        assertPrivate(inactive.headers);
        assert.deepEqual(await inactive.json(), { error: 'unknown_issuer' });
      }
      const inactiveMultiEncoding = await sendRaw(
        `/issuer/${inactiveIssuer}/${alias}`,
        ['Content-Encoding', 'identity', 'Content-Encoding', 'gzip', 'Content-Type', 'application/x-www-form-urlencoded'],
        validForm,
      );
      assert.equal(inactiveMultiEncoding.status, 404, `${alias} multi-encoding`);
      assertPrivate(inactiveMultiEncoding.headers);
      assert.deepEqual(inactiveMultiEncoding.body, { error: 'unknown_issuer' });
    }
    assert.equal(downstreamCalls, 0);

    const activePath = `/issuer/${activeIssuerId}/token`;
    const activeUrl = `${origin}${activePath}`;

    // Reject any query string on the active issuer (including case/trailing-slash aliases) before form parsing or grant lookup.
    for (const alias of ['token', 'TOKEN', 'token/', 'ToKeN/']) {
      for (const query of ['?', '?&', '?foo=bar', '?pre-authorized_code=synthetic-code-123', '?access_token=synthetic-token']) {
        for (const [label, headers, body] of [
          ['valid form', { 'content-type': 'application/x-www-form-urlencoded' }, validForm],
          ['malformed form', { 'content-type': 'application/x-www-form-urlencoded' }, 'grant_type=%ZZ'],
          ['unsupported grant', { 'content-type': 'application/x-www-form-urlencoded' }, 'grant_type=refresh_token'],
          ['malformed json', { 'content-type': 'application/json' }, '{'],
          ['missing content-type', {}, ''],
        ] as const) {
          const rejectedQuery = await fetch(`${origin}/issuer/${activeIssuerId}/${alias}${query}`, {
            method: 'POST',
            headers,
            body,
          });
          assert.equal(rejectedQuery.status, 400, `${alias}${query} ${label}`);
          assertPrivate(rejectedQuery.headers);
          assert.deepEqual(await rejectedQuery.json(), { error: 'invalid_request' }, `${alias}${query} ${label}`);
        }
      }
    }

    // Preserve 400 invalid_request for JSON (malformed, bad charset, and valid) and 413 invalid_body over 32 KiB (even with query parameters).
    for (const [headers, body] of [
      [{ 'content-type': 'application/json' }, '{'],
      [{ 'content-type': 'application/json; charset=utf-16' }, '{}'],
      [{ 'content-type': 'application/json' }, JSON.stringify({ grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code-123' })],
    ] as const) {
      const jsonRejected = await fetch(activeUrl, {
        method: 'POST',
        headers,
        body,
      });
      assert.equal(jsonRejected.status, 400, body);
      assertPrivate(jsonRejected.headers);
      assert.deepEqual(await jsonRejected.json(), { error: 'invalid_request' });
    }

    for (const targetUrl of [
      activeUrl,
      `${activeUrl}?pre-authorized_code=synthetic-code-123`,
      `${origin}/issuer/${randomUUID()}/token?pre-authorized_code=synthetic-code-123`,
      `${origin}/issuer/${randomUUID()}/TOKEN/?pre-authorized_code=synthetic-code-123`,
    ]) {
      for (const [headers, body] of [
        [{ 'content-type': 'application/x-www-form-urlencoded' }, `grant_type=${'a'.repeat(33 * 1024)}`],
        [{ 'content-type': 'application/json' }, JSON.stringify({ grant_type: 'a'.repeat(33 * 1024) })],
        [{ 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'gzip' }, `grant_type=${'a'.repeat(33 * 1024)}`],
      ] as const) {
        const oversized = await fetch(targetUrl, { method: 'POST', headers, body });
        assert.equal(oversized.status, 413, `${targetUrl} ${headers['content-type']}`);
        assertPrivate(oversized.headers);
        assert.deepEqual(await oversized.json(), { error: 'invalid_body' });
      }
    }
    for (const encodingHeaders of [
      ['Content-Encoding', 'gzip', 'Content-Type', 'application/x-www-form-urlencoded'],
      ['Content-Encoding', 'unknown-encoding', 'Content-Type', 'application/x-www-form-urlencoded'],
      ['Content-Encoding', 'identity', 'Content-Encoding', 'gzip', 'Content-Type', 'application/x-www-form-urlencoded'],
    ]) {
      const badEncoding = await sendRaw(activePath, encodingHeaders, validForm);
      assert.equal(badEncoding.status, 400);
      assertPrivate(badEncoding.headers);
      assert.deepEqual(badEncoding.body, { error: 'invalid_request' });
    }
    assert.equal(downstreamCalls, 0);

    // Reject missing/non-urlencoded Content-Type, malformed Content-Type parameters, and empty/repeated/non-UTF-8 charsets.
    for (const [label, contentType] of [
      ['missing content-type', undefined],
      ['text/plain', 'text/plain'],
      ['iso-8859-1', 'application/x-www-form-urlencoded; charset=iso-8859-1'],
      ['utf-16', 'application/x-www-form-urlencoded; charset=utf-16'],
      ['utf-16le', 'application/x-www-form-urlencoded; charset=utf-16le'],
      ['utf-32', 'application/x-www-form-urlencoded; charset=utf-32'],
      ['unknown charset', 'application/x-www-form-urlencoded; charset=unknown-charset'],
      ['empty charset', 'application/x-www-form-urlencoded; charset='],
      ['empty quoted charset', 'application/x-www-form-urlencoded; charset=""'],
      ['valueless charset', 'application/x-www-form-urlencoded; charset'],
      ['repeated charset', 'application/x-www-form-urlencoded; charset=utf-8; CHARSET="UTF-8"'],
      ['repeated charset utf-16', 'application/x-www-form-urlencoded; charset=utf-8; charset=utf-16'],
      ['valueless param', 'application/x-www-form-urlencoded; foo'],
      ['trailing chars after quote', 'application/x-www-form-urlencoded; charset="utf-8"extra'],
      ['unclosed quote', 'application/x-www-form-urlencoded; charset="utf-8'],
      ['comma media list', 'application/x-www-form-urlencoded; foo=1, text/plain'],
    ] as const) {
      const headers: Record<string, string> = contentType ? { 'content-type': contentType } : {};
      const rejected = await fetch(activeUrl, { method: 'POST', headers, body: validForm });
      assert.equal(rejected.status, 400, label);
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, label);
    }

    // Reject multiple Content-Type field lines.
    for (const contentTypes of [
      ['application/x-www-form-urlencoded; charset=utf-8', 'application/x-www-form-urlencoded; charset=utf-16'],
      ['application/x-www-form-urlencoded', 'application/x-www-form-urlencoded'],
      ['application/json', 'application/x-www-form-urlencoded'],
    ]) {
      const rejected = await sendRaw(
        activePath,
        ['Content-Type', contentTypes[0], 'Content-Type', contentTypes[1]],
        validForm,
      );
      assert.equal(rejected.status, 400, contentTypes.join(' / '));
      assertPrivate(rejected.headers);
      assert.deepEqual(rejected.body, { error: 'invalid_request' });
    }

    // Reject malformed UTF-8, invalid percent-encoding, duplicate parameters (including encoded equivalents and __proto__), and invalid grant/parameter rules.
    const invalidBodies: Array<[string, string | Buffer<ArrayBuffer>]> = [
      ['empty body', ''],
      ['delimiter only', '&'],
      ['missing grant_type', 'pre-authorized_code=synthetic-code-123'],
      ['empty grant_type', 'grant_type=&pre-authorized_code=synthetic-code-123'],
      ['invalid grant_type', 'grant_type=refresh+token&pre-authorized_code=synthetic-code-123'],
      ['missing pre-authorized_code', `grant_type=${encodeURIComponent(PREAUTHORIZED)}`],
      ['empty pre-authorized_code', `${validForm.replace('synthetic-code-123', '')}`],
      ['overlong pre-authorized_code', `grant_type=${encodeURIComponent(PREAUTHORIZED)}&pre-authorized_code=${'c'.repeat(257)}`],
      ['overlong client_id', `${validForm}&client_id=${'x'.repeat(2049)}`],
      ['unsupported tx_code', `${validForm}&tx_code=1234`],
      ['unsupported scope', `${validForm}&scope=membership`],
      ['duplicate grant_type', `${validForm}&grant_type=refresh_token`],
      ['duplicate pre-authorized_code', `${validForm}&pre-authorized_code=other`],
      ['encoded duplicate pre-authorized_code', `${validForm}&%70re-authorized_code=other`],
      ['duplicate client_id', `${validForm}&client_id=one&client_id=two`],
      ['duplicate unrecognized field', `${validForm}&wallet_extension=one&wallet_extension=two`],
      ['duplicate proto field', `${validForm}&__proto__=one&__proto__=two`],
      ['encoded duplicate proto field', `${validForm}&__proto__=one&%5F_proto__=two`],
      ['invalid percent hex', `${validForm}&wallet_extension=%ZZ`],
      ['invalid percent hex in key', `${validForm}&%ZZ=1`],
      ['truncated percent', `${validForm}&wallet_extension=%2`],
      ['trailing percent', `${validForm}&wallet_extension=%`],
      ['percent invalid utf8 continuation', `${validForm}&wallet_extension=%C3%28`],
      ['percent lone 0xff', `${validForm}&wallet_extension=%FF`],
      ['percent overlong', `${validForm}&wallet_extension=%C0%AF`],
      ['percent surrogate', `${validForm}&wallet_extension=%ED%A0%80`],
      ['percent invalid utf8 in key', `${validForm}&%C3%28=1`],
      ['raw invalid continuation', Buffer.concat([Buffer.from(`${validForm}&wallet_extension=`), Buffer.from([0xc3, 0x28])])],
      ['raw lone 0xff', Buffer.concat([Buffer.from(`${validForm}&wallet_extension=`), Buffer.from([0xff])])],
      ['raw overlong', Buffer.concat([Buffer.from(`${validForm}&wallet_extension=`), Buffer.from([0xc0, 0xaf])])],
      ['raw utf-8 surrogate', Buffer.concat([Buffer.from(`${validForm}&wallet_extension=`), Buffer.from([0xed, 0xa0, 0x80])])],
      ['raw utf-16le bytes', Buffer.from(validForm, 'utf16le')],
    ];
    for (const [label, body] of invalidBodies) {
      const rejected = await fetch(activeUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body,
      });
      assert.equal(rejected.status, 400, label);
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, label);
    }

    // Reject forbidden auth/DPoP/client-attestation headers on active issuer.
    for (const headerName of ['authorization', 'dpop', 'oauth-client-attestation', 'oauth-client-attestation-pop']) {
      const rejected = await fetch(activeUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', [headerName]: 'unsupported' },
        body: validForm,
      });
      assert.equal(rejected.status, 400, headerName);
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, headerName);
    }

    // Preserve 400 unsupported_grant_type for valid non-pre-authorized grant types.
    for (const grantType of ['refresh_token', 'authorization_code', 'urn:example:extension-grant']) {
      const rejected = await fetch(activeUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: grantType }),
      });
      assert.equal(rejected.status, 400, grantType);
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'unsupported_grant_type' }, grantType);
    }
    assert.equal(downstreamCalls, 0);

    // Accept valid omitted or UTF-8 Content-Type, optional client_id, valueless unsupported params, and ignored single unrecognized params.
    const validCases: Array<[string, string, string, Record<string, string>]> = [
      [
        activePath,
        'application/x-www-form-urlencoded',
        validForm,
        { grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code-123' },
      ],
      [
        `/issuer/${activeIssuerId}/TOKEN/`,
        'application/x-www-form-urlencoded; charset=utf-8',
        `${validForm}&client_id=wallet-caf%C3%A9&wallet_extension=example`,
        { grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code-123', client_id: 'wallet-café' },
      ],
      [
        `/issuer/${activeIssuerId}/ToKeN/`,
        'application/x-www-form-urlencoded; CHARSET="Utf-8"',
        `${validForm}&client_id=&scope&__proto__=ignored`,
        { grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code-123' },
      ],
      [
        activePath,
        'application/x-www-form-urlencoded; extension="example; charset=utf-16"; charset=utf-8',
        validForm,
        { grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code-123' },
      ],
    ];
    for (const [path, contentType, body, expectedBody] of validCases) {
      const accepted = await fetch(`${origin}${path}`, {
        method: 'POST',
        headers: { 'content-type': contentType },
        body,
      });
      assert.equal(accepted.status, 200, `${path} ${contentType}`);
      assertPrivate(accepted.headers);
      assert.deepEqual(await accepted.json(), { ok: true });
      assert.deepEqual(lastTokenBody, expectedBody);
      assert.equal(Object.hasOwn(lastTokenBody as object, '__proto__'), false);
    }
    const identityAccepted = await fetch(`${origin}${activePath}`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'identity' },
      body: `${validForm}&client_id=wallet-caf%C3%A9`,
    });
    assert.equal(identityAccepted.status, 200);
    assertPrivate(identityAccepted.headers);
    assert.deepEqual(await identityAccepted.json(), { ok: true });
    assert.deepEqual(lastTokenBody, { grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code-123', client_id: 'wallet-café' });
    assert.equal(downstreamCalls, validCases.length + 1);
  } finally { await listener.close(); }
});

test('issuer credential boundary enforces RFC 6750 Bearer syntax, DPoP rejection, and ordering before downstream handler', async () => {
  const { request: httpRequest } = await import('node:http');
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installActiveIssuerGuard, validateCredentialRequest } = await import('../src/runtime.js');

  const server = express();
  server.disable('x-powered-by');
  const activeIssuerId = 'active-issuer';
  let downstreamCalls = 0;
  let lastAuthorization: string | undefined;
  let simulateCredoInvalidToken = false;

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey: 'm'.repeat(32),
      });
      installActiveIssuerGuard(server, () => activeIssuerId);
      server.post('/issuer/:issuerId/credential', validateCredentialRequest, (request, response) => {
        downstreamCalls++;
        lastAuthorization = request.headers.authorization;
        if (simulateCredoInvalidToken) {
          response.setHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Token is not valid"').status(403).end();
          return;
        }
        response.status(200).json({ ok: true });
      });
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    const activePath = `/issuer/${activeIssuerId}/credential`;
    const activeUrl = `${origin}${activePath}`;
    const validBody = JSON.stringify({ credential_configuration_id: 'membership', proofs: { jwt: ['synthetic-proof'] } });
    const assertPrivate = (headers: Headers | Record<string, string | string[] | undefined>) => {
      if (headers instanceof Headers) {
        assert.equal(headers.get('cache-control'), 'no-store');
        assert.equal(headers.get('referrer-policy'), 'no-referrer');
      } else {
        assert.equal(headers['cache-control'], 'no-store');
        assert.equal(headers['referrer-policy'], 'no-referrer');
      }
    };
    const sendRaw = (path: string, headers: string[], body: string) =>
      new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }>((resolve, reject) => {
        const req = httpRequest(`${origin}${path}`, {
          method: 'POST',
          headers: ['Host', new URL(origin).host, ...headers],
        }, async res => {
          const chunks: Buffer[] = [];
          for await (const chunk of res) chunks.push(chunk);
          resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks).toString() });
        });
        req.on('error', reject);
        req.end(body);
      });

    // Unknown/inactive issuer 404 precedes query, auth, and DPoP checks (including case/trailing-slash aliases).
    const preAuthHeaderCases: Array<Record<string, string>> = [
      { 'content-type': 'application/json', authorization: 'Basic synthetic-creds' },
      { 'content-type': 'application/json', authorization: 'Bearer' },
      { 'content-type': 'application/json', authorization: 'Bearer synthetic-token', dpop: 'synthetic-dpop' },
    ];
    for (const alias of ['credential', 'CREDENTIAL', 'credential/', 'CrEdEnTiAl/']) {
      for (const query of ['', '?foo=bar', '?access_token=synthetic-token']) {
        for (const headers of [
          ...preAuthHeaderCases,
          { 'content-type': 'application/json', 'content-encoding': 'gzip' },
          { 'content-type': 'application/json', 'content-encoding': 'unknown-encoding', authorization: 'Bearer synthetic-token' },
        ]) {
          const unknownIssuer = await fetch(`${origin}/issuer/unknown-issuer/${alias}${query}`, { method: 'POST', headers, body: validBody });
          assert.equal(unknownIssuer.status, 404, `${alias}${query}`);
          assertPrivate(unknownIssuer.headers);
          assert.deepEqual(await unknownIssuer.json(), { error: 'unknown_issuer' });
        }
      }
    }

    // Bodies > 32 KiB return 413 invalid_body before query/auth checks on both unknown and active issuers.
    const oversizedCredentialBody = JSON.stringify({ credential_configuration_id: 'membership', padding: 'x'.repeat(33 * 1024) });
    for (const targetUrl of [
      `${origin}/issuer/unknown-issuer/credential?access_token=synthetic-token`,
      `${origin}/issuer/unknown-issuer/CREDENTIAL/?access_token=synthetic-token`,
      `${activeUrl}?access_token=synthetic-token`,
    ]) {
      for (const headers of [
        { 'content-type': 'application/json', authorization: 'Bearer synthetic-token' },
        { 'content-type': 'application/json', 'content-encoding': 'gzip', authorization: 'Bearer synthetic-token' },
      ] as Array<Record<string, string>>) {
        const oversized = await fetch(targetUrl, {
          method: 'POST',
          headers,
          body: oversizedCredentialBody,
        });
        assert.equal(oversized.status, 413, targetUrl);
        assertPrivate(oversized.headers);
        assert.deepEqual(await oversized.json(), { error: 'invalid_body' });
      }
    }
    const activeCredBadEncoding = await sendRaw(
      activePath,
      ['Content-Encoding', 'gzip', 'Content-Type', 'application/json', 'Authorization', 'Bearer synthetic-token'],
      validBody,
    );
    assert.equal(activeCredBadEncoding.status, 400);
    assertPrivate(activeCredBadEncoding.headers);
    assert.deepEqual(JSON.parse(activeCredBadEncoding.body), { error: 'invalid_credential_request' });
    assert.equal(downstreamCalls, 0);

    // Active-issuer requests with any query string (including case/trailing-slash aliases) return 400 invalid_request before body parsing or auth challenges.
    for (const alias of ['credential', 'CREDENTIAL', 'credential/', 'CrEdEnTiAl/']) {
      for (const query of ['?', '?&', '?foo=bar', '?pre-authorized_code=synthetic-code-123', '?access_token=synthetic-token']) {
        for (const [label, headers, body] of [
          ['valid auth + valid body', { 'content-type': 'application/json', authorization: 'Bearer synthetic-token' }, validBody],
          ['missing auth + valid body', { 'content-type': 'application/json' }, validBody],
          ['malformed bearer + valid body', { 'content-type': 'application/json', authorization: 'Bearer' }, validBody],
          ['malformed json + missing auth', { 'content-type': 'application/json' }, '{'],
          ['wrong content-type + missing auth', { 'content-type': 'text/plain' }, 'hello'],
          ['unknown config + valid auth', { 'content-type': 'application/json', authorization: 'Bearer synthetic-token' }, JSON.stringify({ credential_configuration_id: 'other', proofs: { jwt: ['synthetic-proof'] } })],
          ['missing proofs + missing auth', { 'content-type': 'application/json' }, JSON.stringify({ credential_configuration_id: 'membership' })],
        ] as const) {
          const rejectedQuery = await fetch(`${origin}/issuer/${activeIssuerId}/${alias}${query}`, {
            method: 'POST',
            headers,
            body,
          });
          assert.equal(rejectedQuery.status, 400, `${alias}${query} ${label}`);
          assert.equal(rejectedQuery.headers.get('www-authenticate'), null, `${alias}${query} ${label}`);
          assertPrivate(rejectedQuery.headers);
          assert.deepEqual(await rejectedQuery.json(), { error: 'invalid_request' }, `${alias}${query} ${label}`);
        }
      }
    }

    // Body/shape/proof validation 400 precedes auth and DPoP checks.
    for (const [body, expectedError] of [
      ['{', 'invalid_credential_request'],
      [JSON.stringify({ credential_configuration_id: 'other', proofs: { jwt: ['synthetic-proof'] } }), 'unknown_credential_configuration'],
      [JSON.stringify({ credential_configuration_id: 'membership' }), 'invalid_proof'],
    ] as const) {
      for (const headers of preAuthHeaderCases) {
        const rejected = await fetch(activeUrl, { method: 'POST', headers, body });
        assert.equal(rejected.status, 400, `${expectedError}`);
        assertPrivate(rejected.headers);
        assert.deepEqual(await rejected.json(), { error: expectedError });
      }
    }

    // Duplicate Authorization headers return 400 invalid_request.
    const duplicateAuth = await sendRaw(
      activePath,
      ['Content-Type', 'application/json', 'Authorization', 'Bearer synthetic-a', 'Authorization', 'Bearer synthetic-b'],
      validBody,
    );
    assert.equal(duplicateAuth.status, 400);
    assertPrivate(duplicateAuth.headers);
    assert.deepEqual(JSON.parse(duplicateAuth.body), { error: 'invalid_request' });

    // Absent Authorization (including with DPoP) preserves 401 Bearer realm challenge with empty body.
    const missingAuthHeaderCases: Array<Record<string, string>> = [
      { 'content-type': 'application/json' },
      { 'content-type': 'application/json', dpop: 'synthetic-dpop' },
    ];
    for (const headers of missingAuthHeaderCases) {
      const missingAuth = await fetch(activeUrl, { method: 'POST', headers, body: validBody });
      assert.equal(missingAuth.status, 401);
      assert.equal(missingAuth.headers.get('www-authenticate'), 'Bearer realm="credspan-credential"');
      assertPrivate(missingAuth.headers);
      assert.equal(await missingAuth.text(), '');
    }

    // Present Authorization alongside DPoP returns 400 invalid_request.
    for (const [label, headers] of [
      ['Bearer + DPoP', { 'content-type': 'application/json', authorization: 'Bearer synthetic-token', dpop: 'synthetic-dpop' }],
      ['Bearer + empty DPoP', { 'content-type': 'application/json', authorization: 'Bearer synthetic-token', dpop: '' }],
      ['DPoP scheme + DPoP header', { 'content-type': 'application/json', authorization: 'DPoP synthetic-token', dpop: 'synthetic-dpop' }],
      ['Basic + DPoP', { 'content-type': 'application/json', authorization: 'Basic synthetic-creds', dpop: 'synthetic-dpop' }],
    ] as const) {
      const rejected = await fetch(activeUrl, { method: 'POST', headers, body: validBody });
      assert.equal(rejected.status, 400, label);
      assertPrivate(rejected.headers);
      assert.deepEqual(await rejected.json(), { error: 'invalid_request' }, label);
    }

    // Unsupported schemes and scheme-less Authorization return 401 Bearer realm without error or DPoP.
    for (const authorization of ['Basic synthetic-creds', 'DPoP synthetic-token', 'synthetic-token', 'Bearer+extra synthetic-token']) {
      const rejected = await fetch(activeUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization },
        body: validBody,
      });
      assert.equal(rejected.status, 401, authorization);
      assert.equal(rejected.headers.get('www-authenticate'), 'Bearer realm="credspan-credential"', authorization);
      assertPrivate(rejected.headers);
      assert.equal(await rejected.text(), '');
    }

    // Malformed or empty Bearer values return 401 Bearer error="invalid_token" with empty body.
    for (const authorization of [
      'Bearer',
      'bearer',
      'Bearer   ',
      'Bearer tok1 tok2',
      'Bearer synthetic-token trailing-garbage',
      'Bearer synthetic!token',
      'Bearer synthetic=token',
      'Bearer\tsynthetic-token',
    ]) {
      const rejected = await sendRaw(
        activePath,
        ['Content-Type', 'application/json', 'Authorization', authorization],
        validBody,
      );
      assert.equal(rejected.status, 401, JSON.stringify(authorization));
      assert.equal(rejected.headers['www-authenticate'], 'Bearer error="invalid_token"', JSON.stringify(authorization));
      assertPrivate(rejected.headers);
      assert.equal(rejected.body, '');
    }
    assert.equal(downstreamCalls, 0);

    // Valid Bearer syntax normalizes scheme casing and spacing before downstream Credo handling.
    for (const [authorization, expectedNormalized] of [
      ['Bearer synthetic-token', 'Bearer synthetic-token'],
      ['bearer   synthetic.token_1~2+3/4==', 'Bearer synthetic.token_1~2+3/4=='],
      ['bEaReR  abc=', 'Bearer abc='],
    ] as const) {
      const accepted = await fetch(activeUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization },
        body: validBody,
      });
      assert.equal(accepted.status, 200, authorization);
      assertPrivate(accepted.headers);
      assert.deepEqual(await accepted.json(), { ok: true });
      assert.equal(lastAuthorization, expectedNormalized);
    }

    // Credo 403 invalid_token response continues to be mapped to 401.
    simulateCredoInvalidToken = true;
    const mapped = await fetch(activeUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer synthetic-token' },
      body: validBody,
    });
    assert.equal(mapped.status, 401);
    assert.equal(mapped.headers.get('www-authenticate'), 'Bearer error="invalid_token", error_description="Token is not valid"');
    assertPrivate(mapped.headers);
    assert.equal(downstreamCalls, 4);
  } finally { await listener.close(); }
});

test('issuer nonce boundary enforces active issuer before body parsing and OpenID4VCI empty-body rules before nonce creation', async () => {
  const { randomUUID } = await import('node:crypto');
  const { request: httpRequest } = await import('node:http');
  const { createConnection } = await import('node:net');
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const { isValidUtf8ContentType } = await import('../src/http.js');
  const { installActiveIssuerGuard, validateNonceRequest } = await import('../src/runtime.js');

  for (const valid of [
    'application/json',
    'application/x-www-form-urlencoded',
    'text/plain; charset=utf-8',
    'application/json; CHARSET="Utf-8"',
    'application/json; extension="example; charset=utf-16"; charset=utf-8',
  ]) assert.equal(isValidUtf8ContentType(valid), true, valid);
  for (const invalid of [
    '',
    '   ',
    '; charset=utf-8',
    'application',
    'application/json, text/plain',
    'application / json',
    'application/json; charset=utf-16',
    'application/json; charset=',
    'application/json; charset',
    'application/json; charset=utf-8; CHARSET="UTF-8"',
    'application/json; foo',
  ]) assert.equal(isValidUtf8ContentType(invalid), false, invalid);

  const server = express();
  server.disable('x-powered-by');
  let activeIssuerId = '';
  let downstreamCalls = 0;

  const listener = await new Promise<import('node:net').AddressInfo & { close: () => Promise<void> }>(resolve => {
    const httpServer = server.listen(0, '127.0.0.1', () => {
      const address = httpServer.address() as import('node:net').AddressInfo;
      installRequestBoundaries(server, {
        publicUrl: `http://127.0.0.1:${address.port}`,
        hosted: false,
        port: address.port,
        apiKey: 'm'.repeat(32),
      });
      installActiveIssuerGuard(server, () => activeIssuerId);
      server.post('/issuer/:issuerId/nonce', validateNonceRequest, (_request, response) => {
        downstreamCalls++;
        response.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
        response.status(200).json({ c_nonce: `synthetic-nonce-${downstreamCalls}`, c_nonce_expires_in: 60 });
      });
      resolve({ ...address, close: () => new Promise(done => httpServer.close(() => done())) });
    });
  });

  try {
    const origin = `http://127.0.0.1:${listener.port}`;
    const host = new URL(origin).host;
    const assertPrivate = (headers: Headers | Record<string, string | string[] | undefined>) => {
      if (headers instanceof Headers) {
        assert.equal(headers.get('cache-control'), 'no-store');
        assert.equal(headers.get('referrer-policy'), 'no-referrer');
      } else {
        assert.equal(headers['cache-control'], 'no-store');
        assert.equal(headers['referrer-policy'], 'no-referrer');
      }
    };
    const sendRaw = (
      path: string,
      headers: string[],
      body?: string | Buffer,
    ) => new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>((resolve, reject) => {
      const req = httpRequest(`${origin}${path}`, {
        method: 'POST',
        headers: ['Host', host, ...headers],
      }, async res => {
        const chunks: Buffer[] = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode!, headers: res.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
      });
      req.on('error', reject);
      req.end(body);
    });

    const invalidRequests: Array<[string, Record<string, string>, string | Buffer<ArrayBuffer>]> = [
      ['malformed JSON', { 'content-type': 'application/json' }, '{'],
      ['non-empty JSON', { 'content-type': 'application/json' }, '{}'],
      ['non-empty form', { 'content-type': 'application/x-www-form-urlencoded' }, 'grant_type=test'],
      ['non-empty text', { 'content-type': 'text/plain' }, 'hello'],
      ['utf-16 charset', { 'content-type': 'application/json; charset=utf-16' }, ''],
      ['iso-8859-1 charset', { 'content-type': 'text/plain; charset=iso-8859-1' }, ''],
      ['empty charset', { 'content-type': 'application/json; charset=' }, ''],
      ['malformed param', { 'content-type': 'application/json; foo' }, ''],
      ['malformed media list', { 'content-type': 'application/json, text/plain' }, ''],
      ['malformed UTF-8 bytes', { 'content-type': 'application/json' }, Buffer.from([0xc3, 0x28])],
      ['gzip content-encoding unencoded', { 'content-type': 'application/json', 'content-encoding': 'gzip' }, '{}'],
      ['gzip content-encoding empty', { 'content-encoding': 'gzip' }, ''],
    ];

    // Pre-init and unknown/inactive issuers (including case/trailing-slash aliases) return 404 unknown_issuer before 400 checks.
    for (const alias of ['nonce', 'NONCE', 'nonce/', 'NoNcE/']) {
      for (const [label, headers, body] of invalidRequests) {
        const preInit = await fetch(`${origin}/issuer/active-issuer/${alias}`, { method: 'POST', headers, body });
        assert.equal(preInit.status, 404, `pre-init ${alias} ${label}`);
        assertPrivate(preInit.headers);
        assert.deepEqual(await preInit.json(), { error: 'unknown_issuer' });
      }
      const preInitQuery = await fetch(`${origin}/issuer/active-issuer/${alias}?unexpected=1`, { method: 'POST' });
      assert.equal(preInitQuery.status, 404, `pre-init query ${alias}`);
      assertPrivate(preInitQuery.headers);
      assert.deepEqual(await preInitQuery.json(), { error: 'unknown_issuer' });

      const preInitMultiCt = await sendRaw(
        `/issuer/active-issuer/${alias}`,
        ['Content-Type', 'application/json; charset=utf-8', 'Content-Type', 'application/json; charset=utf-16'],
        '{}',
      );
      assert.equal(preInitMultiCt.status, 404, `pre-init multi-ct ${alias}`);
      assertPrivate(preInitMultiCt.headers);
      assert.deepEqual(preInitMultiCt.body, { error: 'unknown_issuer' });
    }

    activeIssuerId = 'active-issuer';
    for (const alias of ['nonce', 'NONCE', 'nonce/', 'NoNcE/']) {
      const inactiveIssuer = randomUUID();
      for (const [label, headers, body] of invalidRequests) {
        const inactive = await fetch(`${origin}/issuer/${inactiveIssuer}/${alias}`, { method: 'POST', headers, body });
        assert.equal(inactive.status, 404, `inactive ${alias} ${label}`);
        assertPrivate(inactive.headers);
        assert.deepEqual(await inactive.json(), { error: 'unknown_issuer' });
      }
      const inactiveQuery = await fetch(`${origin}/issuer/${inactiveIssuer}/${alias}?unexpected=1`, { method: 'POST' });
      assert.equal(inactiveQuery.status, 404, `inactive query ${alias}`);
      assertPrivate(inactiveQuery.headers);
      assert.deepEqual(await inactiveQuery.json(), { error: 'unknown_issuer' });

      const inactiveMultiCt = await sendRaw(
        `/issuer/${inactiveIssuer}/${alias}`,
        ['Content-Type', 'application/json; charset=utf-8', 'Content-Type', 'application/json; charset=utf-16'],
        '{}',
      );
      assert.equal(inactiveMultiCt.status, 404, `inactive multi-ct ${alias}`);
      assertPrivate(inactiveMultiCt.headers);
      assert.deepEqual(inactiveMultiCt.body, { error: 'unknown_issuer' });
    }
    assert.equal(downstreamCalls, 0);

    const activePath = `/issuer/${activeIssuerId}/nonce`;
    const activeUrl = `${origin}${activePath}`;

    // Bodies > 32 KiB stay bounded at 413 invalid_body with privacy headers on both unknown and active issuers.
    for (const path of [`/issuer/${randomUUID()}/nonce`, `/issuer/${randomUUID()}/NONCE/`, activePath]) {
      for (const headers of [
        { 'content-type': 'application/json' },
        { 'content-type': 'application/json', 'content-encoding': 'gzip' },
      ] as Array<Record<string, string>>) {
        const oversized = await fetch(`${origin}${path}`, {
          method: 'POST',
          headers,
          body: 'x'.repeat(33 * 1024),
        });
        assert.equal(oversized.status, 413, path);
        assertPrivate(oversized.headers);
        assert.deepEqual(await oversized.json(), { error: 'invalid_body' });
      }
    }

    // Unsupported Content-Encoding on the active nonce path maps to 400 invalid_request (even when empty).
    for (const [encodingHeaders, body] of [
      [['Content-Encoding', 'gzip', 'Content-Type', 'application/json'], '{}'],
      [['Content-Encoding', 'gzip'], undefined],
      [['Content-Encoding', 'identity', 'Content-Encoding', 'gzip'], undefined],
    ] as const) {
      const badEncoding = await sendRaw(activePath, [...encodingHeaders], body);
      assert.equal(badEncoding.status, 400);
      assertPrivate(badEncoding.headers);
      assert.deepEqual(badEncoding.body, { error: 'invalid_request' });
    }

    // Unexpected query parameters on the active issuer return 400 invalid_request.
    for (const query of ['?foo=bar', '?foo', '?&', '?']) {
      const rejectedQuery = await fetch(`${activeUrl}${query}`, { method: 'POST' });
      assert.equal(rejectedQuery.status, 400, query);
      assertPrivate(rejectedQuery.headers);
      assert.deepEqual(await rejectedQuery.json(), { error: 'invalid_request' });
    }

    // Multiple Content-Type header fields return 400 invalid_request.
    for (const contentTypes of [
      ['application/json; charset=utf-8', 'application/json; charset=utf-16'],
      ['application/json', 'application/json'],
      ['text/plain', 'application/x-www-form-urlencoded'],
    ]) {
      const rejectedMultiCt = await sendRaw(
        activePath,
        ['Content-Type', contentTypes[0], 'Content-Type', contentTypes[1]],
      );
      assert.equal(rejectedMultiCt.status, 400, contentTypes.join(' / '));
      assertPrivate(rejectedMultiCt.headers);
      assert.deepEqual(rejectedMultiCt.body, { error: 'invalid_request' });
    }

    // Malformed/non-UTF-8 Content-Type headers and non-empty bodies return 400 invalid_request.
    for (const [label, contentType] of [
      ['empty header', ''],
      ['missing media type', '; charset=utf-8'],
      ['missing subtype', 'application'],
      ['comma media list', 'application/json, text/plain'],
      ['iso-8859-1', 'application/json; charset=iso-8859-1'],
      ['utf-16', 'application/json; charset=utf-16'],
      ['utf-32', 'text/plain; charset=utf-32'],
      ['unknown charset', 'application/json; charset=unknown-charset'],
      ['empty charset', 'application/json; charset='],
      ['empty quoted charset', 'application/json; charset=""'],
      ['valueless charset', 'application/json; charset'],
      ['repeated charset', 'application/json; charset=utf-8; CHARSET="UTF-8"'],
      ['valueless param', 'application/json; foo'],
      ['trailing chars after quote', 'application/json; charset="utf-8"extra'],
      ['unclosed quote', 'application/json; charset="utf-8'],
    ] as const) {
      const rejectedCt = await sendRaw(activePath, ['Content-Type', contentType]);
      assert.equal(rejectedCt.status, 400, label);
      assertPrivate(rejectedCt.headers);
      assert.deepEqual(rejectedCt.body, { error: 'invalid_request' }, label);
    }

    for (const [label, headers, body] of [
      ['non-empty json object', ['Content-Type', 'application/json'], '{}'],
      ['malformed json', ['Content-Type', 'application/json'], '{'],
      ['whitespace only body', ['Content-Type', 'application/json'], '   '],
      ['non-empty form', ['Content-Type', 'application/x-www-form-urlencoded'], 'a=b'],
      ['non-empty text', ['Content-Type', 'text/plain'], 'hello'],
      ['omitted content-type with body', [], 'hello'],
      ['raw non-utf8 byte', [], Buffer.from([0xff])],
    ] as const) {
      const rejectedBody = await sendRaw(activePath, [...headers], body);
      assert.equal(rejectedBody.status, 400, label);
      assertPrivate(rejectedBody.headers);
      assert.deepEqual(rejectedBody.body, { error: 'invalid_request' }, label);
    }
    assert.equal(downstreamCalls, 0);

    // Valid empty POST requests (omitted Content-Type or single valid parameterless/UTF-8 Content-Type) reach downstream.
    const validCases: Array<[string, Record<string, string>]> = [
      [activePath, {}],
      [`/issuer/${activeIssuerId}/NONCE`, {}],
      [`/issuer/${activeIssuerId}/nonce/`, {}],
      [`/issuer/${activeIssuerId}/NoNcE/`, { 'content-type': 'application/json' }],
      [activePath, { 'content-type': 'application/json; charset=utf-8' }],
      [activePath, { 'content-type': 'application/x-www-form-urlencoded; CHARSET="Utf-8"' }],
      [activePath, { 'content-type': 'text/plain; extension="example; charset=utf-16"; charset=utf-8' }],
    ];
    for (const [path, headers] of validCases) {
      const accepted = await fetch(`${origin}${path}`, { method: 'POST', headers });
      assert.equal(accepted.status, 200, `${path} ${JSON.stringify(headers)}`);
      assertPrivate(accepted.headers);
      assert.equal(accepted.headers.get('pragma'), 'no-cache');
      assert.deepEqual(await accepted.json(), { c_nonce: `synthetic-nonce-${downstreamCalls}`, c_nonce_expires_in: 60 });
    }

    // Bodyless HTTP/1.1 POST without Content-Length (as sent by curl -X POST) also succeeds.
    const rawEmptyPost = await new Promise<{ statusLine: string; headers: string; body: unknown }>((resolve, reject) => {
      const socket = createConnection({ host: '127.0.0.1', port: listener.port }, () => {
        socket.write(`POST ${activePath} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
      });
      const chunks: Buffer[] = [];
      socket.on('data', chunk => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
      socket.on('error', reject);
      socket.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        const [head, bodyText] = raw.split('\r\n\r\n');
        const [statusLine, ...headerLines] = head.split('\r\n');
        resolve({ statusLine, headers: headerLines.join('\n').toLowerCase(), body: JSON.parse(bodyText) });
      });
    });
    assert.match(rawEmptyPost.statusLine, /^HTTP\/1\.1 200 /);
    assert.match(rawEmptyPost.headers, /cache-control: no-store/);
    assert.match(rawEmptyPost.headers, /referrer-policy: no-referrer/);
    assert.match(rawEmptyPost.headers, /pragma: no-cache/);
    assert.deepEqual(rawEmptyPost.body, { c_nonce: `synthetic-nonce-${downstreamCalls}`, c_nonce_expires_in: 60 });
    assert.equal(downstreamCalls, validCases.length + 1);
  } finally { await listener.close(); }
});

test('body parser scoping, entity/disabled-endpoint guards, and Credo router body shield prevent pre-guard 400s and Credo 500s', async () => {
  const { randomUUID } = await import('node:crypto');
  const { request: httpRequest } = await import('node:http');
  const express = (await import('express')).default;
  const { Module } = await import('@nestjs/common');
  const { NestFactory } = await import('@nestjs/core');
  const { ExpressAdapter } = await import('@nestjs/platform-express');
  const { ConsoleLogger, LogLevel } = await import('@credo-ts/core');
  const {
    OpenId4VcIssuanceSessionRepository,
    OpenId4VcIssuerApi,
    OpenId4VcIssuerModule,
    OpenId4VcIssuerService,
    OpenId4VcVerificationSessionRepository,
    OpenId4VcVerifierApi,
    OpenId4VcVerifierModule,
    OpenId4VcVerifierModuleConfig,
    OpenId4VpVerifierService,
  } = await import('@credo-ts/openid4vc');
  const { installRequestBoundaries } = await import('../src/app.js');
  const { SandboxController } = await import('../src/controller.js');
  const {
    DISABLED_ISSUER_ENDPOINTS,
    PREAUTHORIZED,
    installActiveIssuerGuard,
    installActiveVerifierGuard,
    installCredoBodyShield,
    installDisabledIssuerEndpoints,
    installStatusListRoute,
    validateAuthorizationRequest,
    validateCredentialRequest,
    validateNonceRequest,
    validateTokenRequest,
  } = await import('../src/runtime.js');

  const apiKey = 'm'.repeat(32);
  const server = express();
  server.disable('x-powered-by');
  const port = await new Promise<number>(resolve => {
    const probe = server.listen(0, '127.0.0.1', () => {
      const address = probe.address() as import('node:net').AddressInfo;
      probe.close(() => resolve(address.port));
    });
  });

  const origin = `http://127.0.0.1:${port}`;
  const activeIssuer = 'active-issuer';
  const inactiveIssuer = randomUUID();
  const activeVerifier = 'active-verifier';
  const inactiveVerifier = randomUUID();
  const activeCohort = 'active-cohort';
  const activeOfferId = 'active-offer-1';
  const activeRequestId = 'active-request-1';
  const activeSessionId = randomUUID();

  let currentIssuerId = '';
  let currentVerifierId = '';
  let currentCohort = '';
  let ready = true;

  installRequestBoundaries(server, {
    publicUrl: origin,
    hosted: false,
    port,
    apiKey,
  });
  installStatusListRoute(server, () => ({
    activeCohort: currentCohort,
    policy: { statusToken: async () => 'synthetic-status-jwt' },
  }));
  installActiveVerifierGuard(server, () => currentVerifierId);
  installActiveIssuerGuard(server, () => currentIssuerId);
  installDisabledIssuerEndpoints(server);
  server.post('/issuer/:issuerId/token', validateTokenRequest);
  server.post('/issuer/:issuerId/credential', validateCredentialRequest);
  server.post('/issuer/:issuerId/nonce', validateNonceRequest);
  server.post('/verifier/:verifierId/authorize', validateAuthorizationRequest);
  installCredoBodyShield(server);

  const issuerModule = new OpenId4VcIssuerModule({
    app: server,
    baseUrl: `${origin}/issuer`,
    credentialRequestToCredentialMapper: async () => { throw Error('Unused in unit test'); },
  });
  const verifierModule = new OpenId4VcVerifierModule({
    app: server,
    baseUrl: `${origin}/verifier`,
  });

  let capturedTokenBody: unknown;
  let capturedCredentialBody: unknown;
  let capturedAuthorizeBody: unknown;
  let capturedNonceCalls = 0;

  const issuerMetadataFor = (issuerId: string) => {
    const issuerUrl = `${origin}/issuer/${issuerId}`;
    return {
      credentialIssuer: {
        credential_issuer: issuerUrl,
        credential_endpoint: `${issuerUrl}/credential`,
        nonce_endpoint: `${issuerUrl}/nonce`,
      },
      authorizationServers: [
        {
          issuer: issuerUrl,
          token_endpoint: `${issuerUrl}/token`,
          jwks_uri: `${issuerUrl}/jwks`,
        },
      ],
    };
  };

  const mockAgentContext = {
    config: { logger: new ConsoleLogger(LogLevel.Off) },
    endSession: async () => {},
    dependencyManager: {
      registeredModules: {},
      resolve(token: unknown) {
        if (token === OpenId4VcIssuerApi) {
          return {
            async getIssuerByIssuerId(issuerId: string) {
              return {
                issuerId,
                resolvedAccessTokenPublicJwk: {
                  toJson: () => ({ kty: 'OKP', crv: 'Ed25519', x: 'synthetic-x' }),
                },
              };
            },
          };
        }
        if (token === OpenId4VcIssuerService) {
          return {
            async getIssuerMetadata(_ctx: unknown, issuer: { issuerId: string }) {
              return issuerMetadataFor(issuer.issuerId);
            },
            getIssuer() {
              return {
                getCredentialIssuerMetadataDraft11: (ci: unknown) => ci,
                createNonceResponse: ({ cNonce }: { cNonce: string }) => ({ c_nonce: cNonce, c_nonce_expires_in: 60 }),
                parseCredentialRequest: ({ credentialRequest }: { credentialRequest: unknown }) => {
                  capturedCredentialBody = credentialRequest;
                  return { credentialRequest };
                },
              };
            },
            getOauth2AuthorizationServer() {
              return {
                parseAccessTokenRequest: ({ accessTokenRequest }: { accessTokenRequest: unknown }) => {
                  capturedTokenBody = accessTokenRequest;
                  return { grant: { grantType: PREAUTHORIZED, preAuthorizedCode: 'synthetic-code' } };
                },
                createAccessTokenResponse: async () => ({ access_token: 'synthetic-at', token_type: 'Bearer' }),
              };
            },
            getResourceServer() {
              return {
                verifyResourceRequest: async () => ({
                  tokenPayload: { sub: 'synthetic-sub', 'pre-authorized_code': 'synthetic-code' },
                  accessToken: 'synthetic-at',
                  scheme: 'Bearer',
                }),
              };
            },
            async createNonce() {
              capturedNonceCalls++;
              return { cNonce: `synthetic-nonce-${capturedNonceCalls}` };
            },
            async updateState() {},
          };
        }
        if (token === OpenId4VcIssuanceSessionRepository) {
          return {
            async findSingleByQuery(_ctx: unknown, query: Record<string, unknown>) {
              if (query.preAuthorizedCode) return null;
              return {
                state: 'OfferUriRetrieved',
                createdAt: new Date(),
                expiresAt: new Date(Date.now() + 60_000),
                credentialOfferPayload: {
                  credential_issuer: `${origin}/issuer/${activeIssuer}`,
                  credential_configuration_ids: ['membership'],
                },
              };
            },
          };
        }
        if (token === OpenId4VcVerifierApi) {
          return {
            async getVerifierByVerifierId(verifierId: string) {
              return { verifierId };
            },
          };
        }
        if (token === OpenId4VcVerifierModuleConfig) {
          return verifierModule.config;
        }
        if (token === OpenId4VpVerifierService) {
          return {
            async findVerificationSessionsByQuery() {
              return [{
                authorizationRequestJwt: 'eyJhbGciOiJFZERTQSJ9.eyJub25jZSI6InN5bnRoZXRpYyJ9.c2ln',
                state: 'RequestUriRetrieved',
                expiresAt: new Date(Date.now() + 60_000),
              }];
            },
            async updateState() {},
            async verifyAuthorizationResponse(_ctx: unknown, options: { authorizationResponse: unknown }) {
              capturedAuthorizeBody = options.authorizationResponse;
              return { verificationSession: { authorizationResponseRedirectUri: undefined } };
            },
          };
        }
        if (token === OpenId4VcVerificationSessionRepository) {
          return {
            async findSingleByQuery() {
              return { verifierId: activeVerifier, authorizationRequestId: activeSessionId };
            },
          };
        }
        throw Error(`Unexpected dependency token: ${String(token)}`);
      },
    },
  };

  await issuerModule.initialize(mockAgentContext as never);
  await verifierModule.initialize(mockAgentContext as never);

  server.get('/health/ready', (_request, response) => {
    if (ready) response.json({ ready: true });
    else response.status(503).json({ ready: false });
  });

  @Module({})
  class TestApiModule {}
  const app = await NestFactory.create(
    {
      module: TestApiModule,
      controllers: [SandboxController],
      providers: [{
        provide: 'RUNTIME',
        useValue: {
          async createPresentation() { return { id: activeSessionId, request: 'openid4vp://synthetic', expiresAt: new Date(Date.now() + 60_000).toISOString() }; },
          async presentationResult(id: string) { return { id, accepted: false, checkedAt: new Date().toISOString() }; },
          async issuanceStatus(id: string) {
            return { id, state: 'OfferCreated', credentialId: `urn:uuid:${id}`, expiresAt: new Date(Date.now() + 60_000).toISOString(), tokenConsumed: false, credentialAttempted: false };
          },
        },
      }],
    },
    new ExpressAdapter(server),
    { bodyParser: false, logger: false },
  );
  await app.init();
  const httpServer = await app.listen(port, '127.0.0.1');

  const sendRaw = (
    method: string,
    path: string,
    headers: Record<string, string>,
    body?: string | Buffer,
  ) => new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; text: string }>((resolve, reject) => {
    const rawHeaders: string[] = ['Host', new URL(origin).host];
    for (const [key, value] of Object.entries(headers)) rawHeaders.push(key, value);
    if (body !== undefined && !Object.keys(headers).some(k => k.toLowerCase() === 'content-length' || k.toLowerCase() === 'transfer-encoding')) {
      rawHeaders.push('Content-Length', String(Buffer.byteLength(body)));
    }
    const req = httpRequest(`${origin}${path}`, { method, headers: rawHeaders }, async res => {
      const chunks: Buffer[] = [];
      for await (const chunk of res) chunks.push(chunk);
      resolve({ status: res.statusCode!, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') });
    });
    req.on('error', reject);
    req.end(body);
  });

  const malformedPayloads: Array<[string, Record<string, string>, string]> = [
    ['malformed json', { 'content-type': 'application/json' }, '{'],
    ['json utf-16', { 'content-type': 'application/json; charset=utf-16' }, '{}'],
    ['json utf-16 empty content-length', { 'content-type': 'application/json; charset=utf-16', 'content-length': '0' }, ''],
    ['malformed form', { 'content-type': 'application/x-www-form-urlencoded' }, 'a=%ZZ'],
    ['form utf-16', { 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' }, 'a=b'],
    ['gzip content-encoding unencoded', { 'content-type': 'application/json', 'content-encoding': 'gzip' }, '{}'],
    ['unknown content-encoding unencoded', { 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'unknown-encoding' }, 'a=b'],
  ];

  const disabledEndpointPaths = (issuerId: string) =>
    DISABLED_ISSUER_ENDPOINTS.flatMap(endpoint => [
      `/issuer/${issuerId}${endpoint}`,
      `/issuer/${issuerId}${endpoint.toUpperCase()}/`,
    ]);

  const oversizedBody = 'x'.repeat(33 * 1024);
  const issuerRootAndEmptyPaths = [
    '/issuer',
    '/issuer/',
    '/ISSUER',
    '/ISSUER/',
    '/issuer//jwks',
    '/issuer//token',
    '/issuer//credential',
    '/issuer//nonce',
    '/issuer///jwks',
  ];
  const issuerWellKnownRootPaths = [
    '/.well-known/openid-credential-issuer/issuer',
    '/.well-known/openid-credential-issuer/issuer/',
    '/.well-known/oauth-authorization-server/issuer',
    '/.well-known/oauth-authorization-server/issuer/',
  ];
  const verifierRootAndEmptyPaths = [
    '/verifier',
    '/verifier/',
    '/VERIFIER',
    '/VERIFIER/',
    '/verifier//authorize',
    `/verifier//authorization-requests/${activeRequestId}`,
  ];
  const assertRootAndEmptySegmentGuards = async (phase: string) => {
    const bodyCases: Array<[string, Record<string, string>, string | undefined]> = [
      ['empty', {}, undefined],
      ...malformedPayloads,
      ['oversized json', { 'content-type': 'application/json' }, oversizedBody],
    ];
    for (const [label, headers, body] of bodyCases) {
      for (const path of issuerRootAndEmptyPaths) {
        for (const method of ['GET', 'POST']) {
          const res = await sendRaw(method, path, headers, body);
          assert.equal(res.status, 404, `${phase} ${method} ${path} (${label}): ${res.text}`);
          assert.equal(res.headers['cache-control'], 'no-store', `${phase} ${method} ${path}`);
          assert.deepEqual(JSON.parse(res.text), { error: 'unknown_issuer' });
        }
      }
      for (const path of issuerWellKnownRootPaths) {
        const res = await sendRaw('GET', path, headers, body);
        assert.equal(res.status, 404, `${phase} GET ${path} (${label}): ${res.text}`);
        assert.equal(res.headers['cache-control'], 'no-store', `${phase} GET ${path}`);
        assert.deepEqual(JSON.parse(res.text), { error: 'unknown_issuer' });
      }
      for (const path of verifierRootAndEmptyPaths) {
        for (const method of ['GET', 'POST']) {
          const res = await sendRaw(method, path, headers, body);
          assert.equal(res.status, 404, `${phase} ${method} ${path} (${label}): ${res.text}`);
          assert.equal(res.headers['cache-control'], 'no-store', `${phase} ${method} ${path}`);
          assert.equal(res.headers['referrer-policy'], 'no-referrer', `${phase} ${method} ${path}`);
          assert.deepEqual(JSON.parse(res.text), { error: 'unknown_verifier' });
        }
      }
    }
  };

  try {
    // 1. Pre-init: unknown_issuer on mount-root/empty-segment paths, disabled endpoints, arbitrary subpaths, discovery, offers, jwks; unknown_verifier on verifier paths; unknown_cohort on status-lists.
    await assertRootAndEmptySegmentGuards('pre-init');
    for (const [label, headers, body] of malformedPayloads) {
      for (const path of [
        ...disabledEndpointPaths(activeIssuer),
        `/issuer/${activeIssuer}/arbitrary`,
        `/issuer/${activeIssuer}/arbitrary/nested/`,
      ]) {
        for (const method of ['POST', 'GET']) {
          const res = await sendRaw(method, path, headers, body);
          assert.equal(res.status, 404, `pre-init ${method} ${path} (${label}): ${res.text}`);
          assert.equal(res.headers['cache-control'], 'no-store', `${method} ${path}`);
          assert.deepEqual(JSON.parse(res.text), { error: 'unknown_issuer' });
        }
      }

      for (const path of [
        `/.well-known/openid-credential-issuer/issuer/${activeIssuer}`,
        `/.well-known/oauth-authorization-server/issuer/${activeIssuer}`,
        `/issuer/${activeIssuer}/.well-known/openid-credential-issuer`,
        `/issuer/${activeIssuer}/.well-known/oauth-authorization-server`,
        `/issuer/${activeIssuer}/offers/${activeOfferId}`,
        `/issuer/${activeIssuer}/jwks`,
      ]) {
        const res = await sendRaw('GET', path, headers, body);
        assert.equal(res.status, 404, `pre-init GET ${path} (${label}): ${res.text}`);
        assert.equal(res.headers['cache-control'], 'no-store', path);
        assert.deepEqual(JSON.parse(res.text), { error: 'unknown_issuer' });
      }

      for (const path of [
        `/verifier/${activeVerifier}/authorization-requests/${activeRequestId}`,
        `/verifier/${activeVerifier}/arbitrary`,
        `/verifier/${activeVerifier}/arbitrary/nested/`,
      ]) {
        for (const method of ['GET', 'POST']) {
          const res = await sendRaw(method, path, headers, body);
          assert.equal(res.status, 404, `pre-init ${method} ${path} (${label}): ${res.text}`);
          assert.equal(res.headers['cache-control'], 'no-store', `${method} ${path}`);
          assert.equal(res.headers['referrer-policy'], 'no-referrer', `${method} ${path}`);
          assert.deepEqual(JSON.parse(res.text), { error: 'unknown_verifier' });
        }
      }

      const statusRes = await sendRaw('GET', `/status-lists/${activeCohort}`, headers, body);
      assert.equal(statusRes.status, 404, `pre-init status-list (${label})`);
      assert.equal(statusRes.headers['cache-control'], 'no-store');
      assert.deepEqual(JSON.parse(statusRes.text), { error: 'unknown_cohort' });
    }

    // 2. Activate issuer, verifier, and cohort.
    currentIssuerId = activeIssuer;
    currentVerifierId = activeVerifier;
    currentCohort = activeCohort;

    // Mount-root and empty-segment paths remain 404 unknown_issuer / unknown_verifier after activation.
    await assertRootAndEmptySegmentGuards('post-init');

    // Unknown/inactive issuer and verifier remain 404 unknown_issuer / unknown_verifier even with malformed bodies or Content-Encoding.
    for (const [label, headers, body] of malformedPayloads) {
      for (const path of [
        ...disabledEndpointPaths(inactiveIssuer),
        `/issuer/${inactiveIssuer}/token`,
        `/issuer/${inactiveIssuer}/TOKEN/`,
        `/issuer/${inactiveIssuer}/credential`,
        `/issuer/${inactiveIssuer}/nonce`,
        `/issuer/${inactiveIssuer}/arbitrary/subpath`,
      ]) {
        const res = await sendRaw('POST', path, headers, body);
        assert.equal(res.status, 404, `inactive ${path} (${label})`);
        assert.equal(res.headers['cache-control'], 'no-store');
        assert.deepEqual(JSON.parse(res.text), { error: 'unknown_issuer' });
      }
      for (const path of [
        `/verifier/${inactiveVerifier}/authorize`,
        `/verifier/${inactiveVerifier}/AUTHORIZE/`,
        `/verifier/${inactiveVerifier}/arbitrary/subpath`,
      ]) {
        const res = await sendRaw('POST', path, headers, body);
        assert.equal(res.status, 404, `inactive ${path} (${label})`);
        assert.equal(res.headers['cache-control'], 'no-store');
        assert.equal(res.headers['referrer-policy'], 'no-referrer');
        assert.deepEqual(JSON.parse(res.text), { error: 'unknown_verifier' });
      }
      for (const path of [
        `/verifier/${inactiveVerifier}/authorization-requests/${activeRequestId}`,
        `/verifier/${inactiveVerifier}/arbitrary/subpath`,
      ]) {
        const res = await sendRaw('GET', path, headers, body);
        assert.equal(res.status, 404, `inactive ${path} (${label})`);
        assert.equal(res.headers['cache-control'], 'no-store');
        assert.equal(res.headers['referrer-policy'], 'no-referrer');
        assert.deepEqual(JSON.parse(res.text), { error: 'unknown_verifier' });
      }

      // Active issuer returns 404 unsupported_issuer_endpoint on all 6 disabled endpoints (with case/trailing-slash aliases).
      for (const path of disabledEndpointPaths(activeIssuer)) {
        for (const method of ['POST', 'GET']) {
          const res = await sendRaw(method, path, headers, body);
          assert.equal(res.status, 404, `active disabled ${method} ${path} (${label}): ${res.text}`);
          assert.deepEqual(JSON.parse(res.text), { error: 'unsupported_issuer_endpoint' });
        }
      }

      // Active GET discovery/offers/jwks/authorization-requests/status-lists/health/authenticated GET /api/* succeed (200) without 400 or Credo 500s.
      for (const path of [
        `/.well-known/openid-credential-issuer/issuer/${activeIssuer}`,
        `/.well-known/oauth-authorization-server/issuer/${activeIssuer}`,
        `/issuer/${activeIssuer}/.well-known/openid-credential-issuer`,
        `/issuer/${activeIssuer}/.well-known/oauth-authorization-server`,
        `/issuer/${activeIssuer}/jwks`,
      ]) {
        const res = await sendRaw('GET', path, headers, body);
        assert.equal(res.status, 200, `active GET ${path} (${label}): ${res.text}`);
        assert.equal(res.headers['cache-control'], undefined, `discovery/jwks 200 omits Cache-Control on ${path}`);
      }

      const offerRes = await sendRaw('GET', `/issuer/${activeIssuer}/offers/${activeOfferId}`, headers, body);
      assert.equal(offerRes.status, 200, `active GET offer (${label}): ${offerRes.text}`);

      const authReqRes = await sendRaw('GET', `/verifier/${activeVerifier}/authorization-requests/${activeRequestId}`, headers, body);
      assert.equal(authReqRes.status, 200, `active GET auth-req (${label}): ${authReqRes.text}`);

      const statusRes = await sendRaw('GET', `/status-lists/${activeCohort}`, headers, body);
      assert.equal(statusRes.status, 200, `active GET status-list (${label}): ${statusRes.text}`);
      assert.equal(statusRes.headers['cache-control'], 'no-store');

      const healthRes = await sendRaw('GET', '/health/ready', headers, body);
      assert.equal(healthRes.status, 200, `GET health/ready (${label}): ${healthRes.text}`);
      assert.deepEqual(JSON.parse(healthRes.text), { ready: true });

      const unauthApiGet = await sendRaw('GET', `/api/issuance-sessions/${activeSessionId}`, headers, body);
      assert.equal(unauthApiGet.status, 401, `unauth GET /api (${label})`);

      const authHeaders = { ...headers, authorization: `Bearer ${apiKey}` };
      const apiIssuanceGet = await sendRaw('GET', `/api/issuance-sessions/${activeSessionId}`, authHeaders, body);
      assert.equal(apiIssuanceGet.status, 200, `auth GET issuance (${label}): ${apiIssuanceGet.text}`);

      const apiResultGet = await sendRaw('GET', `/api/presentation-requests/${activeSessionId}/result`, authHeaders, body);
      assert.equal(apiResultGet.status, 200, `auth GET presentation result (${label}): ${apiResultGet.text}`);

      // Arbitrary subpaths on active issuer/verifier return 404 (not 400 invalid_body or Credo 500).
      for (const path of [
        `/issuer/${activeIssuer}/arbitrary`,
        `/verifier/${activeVerifier}/arbitrary`,
      ]) {
        for (const method of ['GET', 'POST']) {
          const res = await sendRaw(method, path, headers, body);
          assert.equal(res.status, 404, `active arbitrary ${method} ${path} (${label}): ${res.text}`);
        }
      }
    }

    // 3. Shield enforces 32 KiB limit cleanly (413 invalid_body, never Credo 500 or 1mb/5mb parser).
    for (const [method, path] of [
      ['GET', `/issuer/${activeIssuer}/jwks`],
      ['GET', `/verifier/${activeVerifier}/authorization-requests/${activeRequestId}`],
      ['POST', `/issuer/${activeIssuer}/arbitrary`],
      ['GET', `/issuer/${activeIssuer}`],
      ['POST', `/issuer/${activeIssuer}/`],
      ['GET', `/issuer/${activeIssuer}//jwks`],
      ['POST', `/verifier/${activeVerifier}`],
    ]) {
      const oversized = await sendRaw(method, path, { 'content-type': 'application/json' }, oversizedBody);
      assert.equal(oversized.status, 413, `${method} ${path}`);
      assert.deepEqual(JSON.parse(oversized.text), { error: 'invalid_body' });
    }
    for (const [method, path] of [
      ['GET', `/issuer/${activeIssuer}`],
      ['POST', `/issuer/${activeIssuer}/`],
      ['GET', `/issuer/${activeIssuer}//jwks`],
      ['GET', `/verifier/${activeVerifier}`],
      ['POST', `/verifier/${activeVerifier}/`],
    ]) {
      const smallUnexpected = await sendRaw(method, path, { 'content-type': 'application/json' }, '{');
      assert.equal(smallUnexpected.status, 404, `${method} ${path}: ${smallUnexpected.text}`);
    }

    // 4. POST /api management 401-before-parse and authenticated 400/413 invalid_body contracts still hold.
    const unauthApiPost = await sendRaw('POST', '/api/presentation-requests', { 'content-type': 'application/json' }, '{');
    assert.equal(unauthApiPost.status, 401);
    assert.deepEqual(JSON.parse(unauthApiPost.text), { error: 'unauthorized' });

    const authBadJson = await sendRaw('POST', '/api/presentation-requests', { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' }, '{');
    assert.equal(authBadJson.status, 400);
    assert.deepEqual(JSON.parse(authBadJson.text), { error: 'invalid_body' });

    const authOversized = await sendRaw('POST', '/api/presentation-requests', { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' }, JSON.stringify({ padding: oversizedBody }));
    assert.equal(authOversized.status, 413);
    assert.deepEqual(JSON.parse(authOversized.text), { error: 'invalid_body' });

    const authValid = await sendRaw('POST', '/api/presentation-requests', { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' }, '{}');
    assert.equal(authValid.status, 201);

    // 5. Supported protocol POST endpoints reject unexpected queries on token/credential and pass clean requests through rawBodyParser -> validator -> shield -> Credo router intact.
    const tokenQueryRes = await sendRaw(
      'POST',
      `/issuer/${activeIssuer}/token?pre-authorized_code=synthetic-code`,
      { 'content-type': 'application/x-www-form-urlencoded' },
      new URLSearchParams({ grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code' }).toString(),
    );
    assert.equal(tokenQueryRes.status, 400, tokenQueryRes.text);
    assert.equal(tokenQueryRes.headers['cache-control'], 'no-store');
    assert.equal(tokenQueryRes.headers['referrer-policy'], 'no-referrer');
    assert.deepEqual(JSON.parse(tokenQueryRes.text), { error: 'invalid_request' });
    assert.equal(capturedTokenBody, undefined);

    const credBody = { credential_configuration_id: 'membership', proofs: { jwt: ['synthetic-proof'] } };
    const credQueryHeaderCases: Array<Record<string, string>> = [
      { 'content-type': 'application/json', authorization: 'Bearer synthetic-token' },
      { 'content-type': 'application/json' },
    ];
    for (const credQueryHeaders of credQueryHeaderCases) {
      const credQueryRes = await sendRaw(
        'POST',
        `/issuer/${activeIssuer}/credential?access_token=synthetic-token`,
        credQueryHeaders,
        JSON.stringify(credBody),
      );
      assert.equal(credQueryRes.status, 400, credQueryRes.text);
      assert.equal(credQueryRes.headers['cache-control'], 'no-store');
      assert.equal(credQueryRes.headers['referrer-policy'], 'no-referrer');
      assert.equal(credQueryRes.headers['www-authenticate'], undefined);
      assert.deepEqual(JSON.parse(credQueryRes.text), { error: 'invalid_request' });
    }
    assert.equal(capturedCredentialBody, undefined);

    const nonceRes = await sendRaw('POST', `/issuer/${activeIssuer}/nonce`, {});
    assert.equal(nonceRes.status, 200, nonceRes.text);
    assert.deepEqual(JSON.parse(nonceRes.text), { c_nonce: 'synthetic-nonce-1', c_nonce_expires_in: 60 });

    const nonceZeroRes = await sendRaw('POST', `/issuer/${activeIssuer}/nonce`, { 'content-length': '0', 'content-type': 'application/json' }, '');
    assert.equal(nonceZeroRes.status, 200, nonceZeroRes.text);

    for (const [path, ct, body, expectedError] of [
      [`/issuer/${activeIssuer}/token`, 'application/x-www-form-urlencoded', new URLSearchParams({ grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code' }).toString(), 'invalid_request'],
      [`/issuer/${activeIssuer}/credential`, 'application/json', JSON.stringify(credBody), 'invalid_credential_request'],
      [`/issuer/${activeIssuer}/nonce`, 'application/json', '{}', 'invalid_request'],
      [`/verifier/${activeVerifier}/authorize?session=${activeSessionId}`, 'application/x-www-form-urlencoded', 'response=hdr..iv.ct.tag', 'invalid_request'],
    ] as const) {
      const gzipRejected = await sendRaw('POST', path, { 'content-type': ct, 'content-encoding': 'gzip' }, body);
      assert.equal(gzipRejected.status, 400, path);
      assert.equal(gzipRejected.headers['cache-control'], 'no-store', path);
      assert.equal(gzipRejected.headers['referrer-policy'], 'no-referrer', path);
      assert.deepEqual(JSON.parse(gzipRejected.text), { error: expectedError });
    }
    assert.equal(capturedTokenBody, undefined);
    assert.equal(capturedCredentialBody, undefined);
    assert.equal(capturedAuthorizeBody, undefined);

    const tokenRes = await sendRaw(
      'POST',
      `/issuer/${activeIssuer}/token`,
      { 'content-type': 'application/x-www-form-urlencoded' },
      new URLSearchParams({ grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code' }).toString(),
    );
    assert.equal(tokenRes.status, 400, tokenRes.text);
    assert.equal(JSON.parse(tokenRes.text).error, 'invalid_grant');
    assert.deepEqual(capturedTokenBody, { grant_type: PREAUTHORIZED, 'pre-authorized_code': 'synthetic-code' });

    const credRes = await sendRaw(
      'POST',
      `/issuer/${activeIssuer}/credential`,
      { 'content-type': 'application/json', authorization: 'Bearer synthetic-token' },
      JSON.stringify(credBody),
    );
    assert.equal(credRes.status, 400, credRes.text);
    assert.equal(JSON.parse(credRes.text).error, 'unsupported_credential_format');
    assert.deepEqual(capturedCredentialBody, credBody);

    const authorizeRes = await sendRaw(
      'POST',
      `/verifier/${activeVerifier}/authorize?session=${activeSessionId}`,
      { 'content-type': 'application/x-www-form-urlencoded' },
      'response=hdr..iv.ct.tag',
    );
    assert.equal(authorizeRes.status, 200, authorizeRes.text);
    assert.deepEqual(capturedAuthorizeBody, { response: 'hdr..iv.ct.tag' });

    for (const [path, ct] of [
      [`/issuer/${activeIssuer}/token`, 'application/x-www-form-urlencoded'],
      [`/issuer/${inactiveIssuer}/token`, 'application/x-www-form-urlencoded'],
      [`/issuer/${inactiveIssuer}/TOKEN/`, 'application/x-www-form-urlencoded'],
      [`/issuer/${activeIssuer}/credential`, 'application/json'],
      [`/issuer/${inactiveIssuer}/credential`, 'application/json'],
      [`/issuer/${activeIssuer}/nonce`, 'application/json'],
      [`/issuer/${inactiveIssuer}/nonce`, 'application/json'],
      [`/verifier/${activeVerifier}/authorize?session=${activeSessionId}`, 'application/x-www-form-urlencoded'],
      [`/verifier/${inactiveVerifier}/authorize?session=${activeSessionId}`, 'application/x-www-form-urlencoded'],
    ]) {
      for (const headers of [
        { 'content-type': ct },
        { 'content-type': ct, 'content-encoding': 'gzip' },
      ] as Array<Record<string, string>>) {
        const tooLarge = await sendRaw('POST', path, headers, oversizedBody);
        assert.equal(tooLarge.status, 413, `${path} ${JSON.stringify(headers)}`);
        assert.deepEqual(JSON.parse(tooLarge.text), { error: 'invalid_body' });
      }
    }
  } finally {
    await app.close();
    if (httpServer.listening) await new Promise<void>(done => httpServer.close(() => done()));
  }
});

test('installCredoBodyShield bounds issuer and verifier base mounts at 32 KiB even without entity guards', async () => {
  const { request: httpRequest } = await import('node:http');
  const express = (await import('express')).default;
  const { ConsoleLogger, LogLevel } = await import('@credo-ts/core');
  const { OpenId4VcIssuerModule, OpenId4VcVerifierModule } = await import('@credo-ts/openid4vc');
  const { installRequestBoundaries } = await import('../src/app.js');
  const { installCredoBodyShield } = await import('../src/runtime.js');

  const server = express();
  server.disable('x-powered-by');
  const port = await new Promise<number>(resolve => {
    const probe = server.listen(0, '127.0.0.1', () => {
      const address = probe.address() as import('node:net').AddressInfo;
      probe.close(() => resolve(address.port));
    });
  });

  const origin = `http://127.0.0.1:${port}`;
  installRequestBoundaries(server, {
    publicUrl: origin,
    hosted: false,
    port,
    apiKey: 'm'.repeat(32),
  });
  installCredoBodyShield(server);

  const mockContext = { config: { logger: new ConsoleLogger(LogLevel.Off) } };
  await new OpenId4VcIssuerModule({
    app: server,
    baseUrl: `${origin}/issuer`,
    credentialRequestToCredentialMapper: async () => { throw Error('Unused'); },
  }).initialize(mockContext as never);
  await new OpenId4VcVerifierModule({
    app: server,
    baseUrl: `${origin}/verifier`,
  }).initialize(mockContext as never);

  const httpServer = await new Promise<import('node:http').Server>(resolve => {
    const started = server.listen(port, '127.0.0.1', () => resolve(started));
  });

  try {
    const oversizedBody = 'x'.repeat(33 * 1024);
    for (const [method, path, expectReferrer] of [
      ['GET', '/issuer', false],
      ['POST', '/issuer', false],
      ['GET', '/issuer/', false],
      ['POST', '/issuer/', false],
      ['GET', '/issuer//jwks', false],
      ['POST', '/issuer//token', false],
      ['GET', '/verifier', true],
      ['POST', '/verifier', true],
      ['GET', '/verifier/', true],
      ['POST', '/verifier/', true],
    ] as const) {
      const res = await new Promise<{ status: number; headers: Record<string, string | string[] | undefined>; text: string }>((resolve, reject) => {
        const req = httpRequest(`${origin}${path}`, {
          method,
          headers: [
            'Host', new URL(origin).host,
            'Content-Type', 'application/json',
            'Content-Length', String(Buffer.byteLength(oversizedBody)),
          ],
        }, async response => {
          const chunks: Buffer[] = [];
          for await (const chunk of response) chunks.push(chunk);
          resolve({ status: response.statusCode!, headers: response.headers, text: Buffer.concat(chunks).toString('utf8') });
        });
        req.on('error', reject);
        req.end(oversizedBody);
      });
      assert.equal(res.status, 413, `${method} ${path}: ${res.text}`);
      assert.equal(res.headers['cache-control'], 'no-store', `${method} ${path}`);
      if (expectReferrer) assert.equal(res.headers['referrer-policy'], 'no-referrer', `${method} ${path}`);
      assert.deepEqual(JSON.parse(res.text), { error: 'invalid_body' });
    }
  } finally {
    await new Promise<void>(done => httpServer.close(() => done()));
  }
});

test('readRawProtocolBody fails fast and closes TCP socket when Content-Length or chunked body exceeds 32 KiB', async () => {
  const { randomUUID } = await import('node:crypto');
  const { createConnection } = await import('node:net');
  const express = (await import('express')).default;
  const { installRequestBoundaries } = await import('../src/app.js');
  const {
    installActiveIssuerGuard,
    installActiveVerifierGuard,
    installCredoBodyShield,
    installDisabledIssuerEndpoints,
    validateAuthorizationRequest,
    validateCredentialRequest,
    validateNonceRequest,
    validateTokenRequest,
  } = await import('../src/runtime.js');

  const server = express();
  server.disable('x-powered-by');
  const port = await new Promise<number>(resolve => {
    const probe = server.listen(0, '127.0.0.1', () => {
      const address = probe.address() as import('node:net').AddressInfo;
      probe.close(() => resolve(address.port));
    });
  });

  const origin = `http://127.0.0.1:${port}`;
  const host = new URL(origin).host;
  const activeIssuer = 'active-issuer';
  const inactiveIssuer = randomUUID();
  const activeVerifier = 'active-verifier';
  const inactiveVerifier = randomUUID();
  let downstreamCalls = 0;

  installRequestBoundaries(server, {
    publicUrl: origin,
    hosted: false,
    port,
    apiKey: 'm'.repeat(32),
  });
  installActiveVerifierGuard(server, () => activeVerifier);
  installActiveIssuerGuard(server, () => activeIssuer);
  installDisabledIssuerEndpoints(server);
  for (const [path, validator] of [
    ['/issuer/:issuerId/token', validateTokenRequest],
    ['/issuer/:issuerId/credential', validateCredentialRequest],
    ['/issuer/:issuerId/nonce', validateNonceRequest],
    ['/verifier/:verifierId/authorize', validateAuthorizationRequest],
  ] as const) {
    server.post(path, validator, (_request, response) => {
      downstreamCalls++;
      response.status(200).json({ ok: true });
    });
  }
  installCredoBodyShield(server);

  const httpServer = await new Promise<import('node:http').Server>(resolve => {
    const started = server.listen(port, '127.0.0.1', () => resolve(started));
  });

  const sendPartialRawRequest = (payload: string, label: string, delayedPayload?: string) =>
    new Promise<{
      statusLine: string;
      headers: Record<string, string>;
      body: unknown;
      closed: boolean;
    }>((resolve, reject) => {
      const chunks: Buffer[] = [];
      let settled = false;
      let delayedTimer: NodeJS.Timeout | undefined;
      const socket = createConnection({ host: '127.0.0.1', port }, () => {
        socket.write(payload);
        if (delayedPayload !== undefined) {
          delayedTimer = setTimeout(() => {
            if (!settled && !socket.destroyed) socket.write(delayedPayload);
          }, 15);
          delayedTimer.unref();
        }
      });
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        if (delayedTimer) clearTimeout(delayedTimer);
        socket.destroy();
        reject(new Error(`Timed out waiting for fail-fast 413/close on ${label}`));
      }, 1500);
      timer.unref();
      socket.on('data', chunk => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
      socket.on('error', error => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (delayedTimer) clearTimeout(delayedTimer);
        reject(error);
      });
      socket.on('close', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (delayedTimer) clearTimeout(delayedTimer);
        const raw = Buffer.concat(chunks).toString('utf8');
        const separatorIndex = raw.indexOf('\r\n\r\n');
        assert.notEqual(separatorIndex, -1, `Expected HTTP response headers on ${label}, got: ${JSON.stringify(raw)}`);
        const head = raw.slice(0, separatorIndex);
        const bodyText = raw.slice(separatorIndex + 4);
        const [statusLine, ...headerLines] = head.split('\r\n');
        const headers: Record<string, string> = {};
        for (const line of headerLines) {
          const colon = line.indexOf(':');
          if (colon !== -1) headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim().toLowerCase();
        }
        resolve({ statusLine, headers, body: JSON.parse(bodyText), closed: true });
      });
    });

  const assertFailFast413 = (
    response: { statusLine: string; headers: Record<string, string>; body: unknown; closed: boolean },
    label: string,
  ) => {
    assert.match(response.statusLine, /^HTTP\/1\.1 413 /, label);
    assert.equal(response.headers['connection'], 'close', label);
    assert.equal(response.headers['cache-control'], 'no-store', label);
    assert.equal(response.headers['referrer-policy'], 'no-referrer', label);
    assert.deepEqual(response.body, { error: 'invalid_body' }, label);
    assert.equal(response.closed, true, label);
  };

  try {
    const routes: Array<[string, string]> = [
      [`/issuer/${activeIssuer}/token`, 'application/x-www-form-urlencoded'],
      [`/issuer/${inactiveIssuer}/token`, 'application/x-www-form-urlencoded'],
      [`/issuer/${activeIssuer}/credential`, 'application/json'],
      [`/issuer/${inactiveIssuer}/credential`, 'application/json'],
      [`/issuer/${activeIssuer}/nonce`, 'application/json'],
      [`/issuer/${inactiveIssuer}/nonce`, 'application/json'],
      [`/verifier/${activeVerifier}/authorize`, 'application/x-www-form-urlencoded'],
      [`/verifier/${inactiveVerifier}/authorize`, 'application/x-www-form-urlencoded'],
    ];

    const chunk16K = `${(16 * 1024).toString(16)}\r\n${'a'.repeat(16 * 1024)}\r\n`;
    const chunk16KPlus1 = `${(16 * 1024 + 1).toString(16)}\r\n${'b'.repeat(16 * 1024 + 1)}\r\n`;

    for (const [path, contentType] of routes) {
      for (const contentEncoding of [undefined, 'gzip'] as const) {
        const encodingHeader = contentEncoding ? `Content-Encoding: ${contentEncoding}\r\n` : '';
        const baseHeaders =
          `POST ${path} HTTP/1.1\r\n` +
          `Host: ${host}\r\n` +
          `Content-Type: ${contentType}\r\n` +
          encodingHeader +
          `Connection: keep-alive\r\n`;

        // 1. Content-Length: 104857600 with headers only (no body bytes, socket kept open).
        const headersOnly = await sendPartialRawRequest(
          `${baseHeaders}Content-Length: 104857600\r\n\r\n`,
          `${path} headers-only encoding=${String(contentEncoding)}`,
        );
        assertFailFast413(headersOnly, `${path} headers-only encoding=${String(contentEncoding)}`);

        // 2. Content-Length: 104857600 with 1 byte of body and socket kept open.
        const oneByte = await sendPartialRawRequest(
          `${baseHeaders}Content-Length: 104857600\r\n\r\nx`,
          `${path} 1-byte encoding=${String(contentEncoding)}`,
        );
        assertFailFast413(oneByte, `${path} 1-byte encoding=${String(contentEncoding)}`);

        // 3. Transfer-Encoding: chunked exceeding 32 KiB without terminating 0\r\n\r\n chunk.
        const chunked = await sendPartialRawRequest(
          `${baseHeaders}Transfer-Encoding: chunked\r\n\r\n${chunk16K}${chunk16KPlus1}`,
          `${path} chunked encoding=${String(contentEncoding)}`,
        );
        assertFailFast413(chunked, `${path} chunked encoding=${String(contentEncoding)}`);
      }
    }

    // 4. Trickling chunked body across separate TCP writes fails fast when the second chunk exceeds 32 KiB.
    const tricklingChunked = await sendPartialRawRequest(
      `POST /issuer/${activeIssuer}/TOKEN/ HTTP/1.1\r\n` +
      `Host: ${host}\r\n` +
      `Content-Type: application/x-www-form-urlencoded\r\n` +
      `Transfer-Encoding: chunked\r\n` +
      `Connection: keep-alive\r\n\r\n` +
      chunk16K,
      'trickling chunked alias',
      chunk16KPlus1,
    );
    assertFailFast413(tricklingChunked, 'trickling chunked alias');

    // Bodies <= 32 KiB still buffer intact on inactive entity routes so 404 entity guards run and keep-alive works.
    const exactLimitBody = 'x'.repeat(32 * 1024);
    const keepAliveResult = await new Promise<{ firstHead: string; firstBody: unknown; secondHead: string; secondBody: unknown }>((resolve, reject) => {
      const socket = createConnection({ host: '127.0.0.1', port }, () => {
        socket.write(
          `POST /issuer/${inactiveIssuer}/token HTTP/1.1\r\n` +
          `Host: ${host}\r\n` +
          `Content-Type: application/x-www-form-urlencoded\r\n` +
          `Content-Encoding: gzip\r\n` +
          `Content-Length: ${Buffer.byteLength(exactLimitBody)}\r\n` +
          `Connection: keep-alive\r\n\r\n` +
          exactLimitBody,
        );
      });
      let buffer = '';
      let sentSecond = false;
      let firstHead = '';
      let firstBody: unknown;
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error('Timed out waiting for keep-alive 404 check'));
      }, 1500);
      timer.unref();
      socket.on('error', error => {
        clearTimeout(timer);
        reject(error);
      });
      socket.on('data', chunk => {
        buffer += chunk.toString('utf8');
        if (!sentSecond) {
          const sep = buffer.indexOf('\r\n\r\n');
          if (sep === -1) return;
          const head = buffer.slice(0, sep);
          const lengthMatch = head.match(/content-length:\s*(\d+)/i);
          assert.ok(lengthMatch, `Expected Content-Length in first response: ${head}`);
          const expectedBodyLen = Number(lengthMatch[1]);
          const rest = buffer.slice(sep + 4);
          if (Buffer.byteLength(rest) < expectedBodyLen) return;
          firstHead = head;
          firstBody = JSON.parse(rest.slice(0, expectedBodyLen));
          buffer = rest.slice(expectedBodyLen);
          sentSecond = true;
          socket.write(
            `POST /verifier/${inactiveVerifier}/authorize HTTP/1.1\r\n` +
            `Host: ${host}\r\n` +
            `Content-Type: application/x-www-form-urlencoded\r\n` +
            `Content-Length: 2\r\n` +
            `Connection: close\r\n\r\n` +
            `ab`,
          );
        }
      });
      socket.on('close', () => {
        clearTimeout(timer);
        const sep = buffer.indexOf('\r\n\r\n');
        assert.notEqual(sep, -1, `Expected second HTTP response headers, got: ${JSON.stringify(buffer)}`);
        const secondHead = buffer.slice(0, sep);
        const secondBody = JSON.parse(buffer.slice(sep + 4));
        resolve({ firstHead, firstBody, secondHead, secondBody });
      });
    });

    assert.match(keepAliveResult.firstHead, /^HTTP\/1\.1 404 /);
    assert.deepEqual(keepAliveResult.firstBody, { error: 'unknown_issuer' });
    assert.match(keepAliveResult.secondHead, /^HTTP\/1\.1 404 /);
    assert.deepEqual(keepAliveResult.secondBody, { error: 'unknown_verifier' });
    assert.equal(downstreamCalls, 0);
  } finally {
    await new Promise<void>(done => httpServer.close(() => done()));
  }
});
