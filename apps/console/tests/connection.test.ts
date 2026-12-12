import { test } from 'node:test';
import assert from 'node:assert/strict';
import { revokeCredential } from '@credspan/sdk';
import { Connection } from '../src/connection.ts';
import { isIssuance, isIssuanceStatus, isPresentation, isPresentationResult, isRevocation } from '../src/management-responses.ts';
const deferred = <T>() => { let resolve!: (value: T) => void; const promise = new Promise<T>(done => { resolve = done; }); return { promise, resolve }; };
const isString = (value: unknown): value is string => typeof value === 'string';
test('only the hosted console opts into same-origin Access cookies', () => {
  for (const origin of ['https://credspan-sandbox.m1ngshum.com', 'http://localhost', 'http://127.0.0.1:3000', 'http://credspan-sandbox.m1ngshum.com', 'https://credspan-sandbox.m1ngshum.com:444', 'https://credspan-sandbox.m1ngshum.com.evil.test']) {
    const connection = new Connection('synthetic-memory-key', origin);
    assert.equal(connection.client.getConfig().credentials, origin === 'https://credspan-sandbox.m1ngshum.com' ? 'same-origin' : 'omit');
    assert.equal(connection.client.getConfig().redirect, 'error');
    connection.close();
  }
});
test('disconnect clears client auth and fences late success and unauthorized errors', async () => {
  for (const status of [200, 401]) {
    const connection = new Connection('synthetic-memory-key', 'http://localhost');
    const pending = deferred<{ data?: string; response: Response }>();
    let signal: AbortSignal | undefined;
    const result = connection.run('result', async passed => { signal = passed; return pending.promise; }, isString);
    connection.close();
    const replacement = new Connection('replacement-key', 'http://localhost');
    assert.deepEqual(await replacement.run('result', async () => ({ data: 'new session', response: new Response() }), isString), { kind: 'success', data: 'new session' });
    assert.equal(signal!.aborted, true); assert.equal(connection.client.getConfig().auth, undefined);
    pending.resolve({ data: status === 200 ? 'old success' : undefined, response: new Response('', { status }) });
    assert.deepEqual(await result, { kind: 'stale' });
    assert.equal(typeof replacement.client.getConfig().auth, 'function'); replacement.close();
  }
});
test('newer refresh and cancellation prevent stale successful results from returning', async () => {
  const connection = new Connection('synthetic', 'http://localhost');
  const old = deferred<{ data: string; response: Response }>();
  const first = connection.run('result', () => old.promise, isString);
  const second = await connection.run('result', async () => ({ data: 'not accepted', response: new Response() }), isString);
  assert.deepEqual(second, { kind: 'success', data: 'not accepted' });
  old.resolve({ data: 'accepted', response: new Response() }); assert.deepEqual(await first, { kind: 'stale' });
  const after = deferred<{ data: string; response: Response }>(); const pending = connection.run('result', () => after.promise, isString);
  connection.cancel('result'); after.resolve({ data: 'accepted', response: new Response() }); assert.deepEqual(await pending, { kind: 'stale' });
  connection.close();
});

const credentialId = 'credential-1';
const validateRevocation = (data: unknown) => isRevocation(data, credentialId);

test('management success requires every field for the operation and result variant', async t => {
  const connection = new Connection('synthetic', 'http://localhost');
  t.after(() => connection.close());
  const timestamp = '2026-01-01T00:00:00.000Z';
  const issuance = { id: 'issue-1', credentialId, expiresAt: timestamp };
  const result = { id: 'presentation-1', checkedAt: timestamp };
  const deadline = '2026-01-01T00:05:00.000Z';
  const history = { ...result, verifiedAt: timestamp, authorizationExpiresAt: deadline };
  const validateStatus = (data: unknown) => isIssuanceStatus(data, { ...issuance, offer: 'offer' });
  const validateResult = (data: unknown) => isPresentationResult(data, { id: result.id, request: 'request', expiresAt: deadline });
  const cases = [
    { scope: 'issue', validate: isIssuance, valid: { ...issuance, offer: 'https://example.test/offer' }, invalid: { expiresAt: '0' } },
    { scope: 'issuance-status', validate: validateStatus, valid: { ...issuance, state: 'OfferCreated', tokenConsumed: false, credentialAttempted: false }, invalid: { tokenConsumed: 'false' } },
    { scope: 'request', validate: isPresentation, valid: { id: result.id, request: 'https://example.test/request', expiresAt: timestamp }, invalid: { request: '' } },
    { scope: 'result', validate: validateResult, valid: { ...result, accepted: false }, invalid: { accepted: 'false' } },
    { scope: 'result', validate: validateResult, valid: { ...history, accepted: false }, invalid: { verifiedAt: null } },
    { scope: 'result', validate: validateResult, valid: { ...history, accepted: true, credentialId, memberId: 'member-1', expiresAt: deadline }, invalid: { memberId: 1 } },
    { scope: 'revoke', validate: validateRevocation, valid: { credentialId, revoked: true }, invalid: { credentialId: 'credential-2' } },
  ];
  for (const { scope, validate, valid, invalid } of cases) {
    const run = (data: unknown) => connection.run<unknown>(scope, async () => ({ data, response: new Response() }), validate);
    assert.deepEqual(await run(valid), { kind: 'success', data: valid });
    for (const field of Object.keys(valid)) {
      const incomplete = Object.fromEntries(Object.entries(valid).filter(([key]) => key !== field));
      assert.deepEqual(await run(incomplete), { kind: 'invalid-response' }, `${scope} without ${field}`);
    }
    for (const data of [{ ...valid, ...invalid }, {}, undefined, null, []]) {
      assert.deepEqual(await run(data), { kind: 'invalid-response' }, scope);
    }
  }
});

test('empty successful revocation responses from the SDK cannot confirm revocation', async t => {
  const connection = new Connection('synthetic', 'http://localhost');
  t.after(() => connection.close());
  for (const [status, expected] of [
    [201, { kind: 'invalid-response' }],
    [204, { kind: 'invalid-response' }],
    [401, { kind: 'error', status: 401 }],
  ] as const) {
    connection.client.setConfig({ fetch: async () => new Response(null, { status, headers: { 'Content-Type': 'application/json' } }) });
    const result = await connection.run('revoke', signal => revokeCredential({ client: connection.client, signal, path: { id: credentialId }, body: {} }), validateRevocation);
    assert.deepEqual(result, expected);
  }
});

test('status and presentation reads must match the original session and deadlines', async t => {
  const connection = new Connection('synthetic', 'http://localhost');
  t.after(() => connection.close());
  const expiresAt = '2026-01-01T01:00:00.000Z';
  const issued = { id: 'issue-1', credentialId, expiresAt, offer: 'offer' };
  const status = { id: issued.id, credentialId, expiresAt, state: 'Completed', tokenConsumed: true, credentialAttempted: true };
  const presentation = { id: 'request-1', request: 'request', expiresAt: '2026-01-01T00:05:00.000Z' };
  const pending = { id: presentation.id, checkedAt: '2026-01-01T00:02:00.000Z', accepted: false };
  const denied = { ...pending, verifiedAt: '2026-01-01T00:01:00.000Z', authorizationExpiresAt: presentation.expiresAt };
  const accepted = { ...denied, accepted: true, credentialId: 'independent-credential', memberId: 'member', expiresAt };
  const read = async (data: unknown, issuance = false) => (await connection.run<unknown>('read',
    async () => ({ data, response: new Response() }),
    issuance ? value => isIssuanceStatus(value, issued) : value => isPresentationResult(value, presentation))).kind;

  assert.equal(await read(status, true), 'success');
  for (const patch of [{ id: 'issue-2' }, { credentialId: 'other' }, { expiresAt: presentation.expiresAt }]) {
    assert.equal(await read({ ...status, ...patch }, true), 'invalid-response');
  }
  for (const result of [pending, denied, accepted]) {
    assert.equal(await read(result), 'success');
    assert.equal(await read({ ...result, id: 'request-2' }), 'invalid-response');
    if ('verifiedAt' in result) assert.equal(await read({ ...result, authorizationExpiresAt: expiresAt }), 'invalid-response');
  }
  assert.equal(await read({ ...denied, checkedAt: expiresAt }), 'success');
  assert.equal(await read({ ...accepted, checkedAt: presentation.expiresAt }), 'invalid-response');
  assert.equal(await read({ ...accepted, expiresAt: accepted.checkedAt }), 'invalid-response');
  assert.equal(await read({ ...accepted, verifiedAt: presentation.expiresAt }), 'invalid-response');
});
