import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';

test('the SDK example reports success only for the same issued credential, presentation and proof history', () => {
  const expiresAt = '2026-01-01T01:00:00.000Z', authorizationExpiresAt = '2026-01-01T00:05:00.000Z';
  const credentialId = 'urn:uuid:00000000-0000-4000-8000-000000000001';
  const issued = { id: 'issue', offer: 'synthetic-offer', credentialId, expiresAt };
  const request = { id: 'presentation', request: 'synthetic-request', expiresAt: authorizationExpiresAt };
  const history = { id: request.id, verifiedAt: '2026-01-01T00:01:00.000Z', checkedAt: '2026-01-01T00:02:00.000Z', authorizationExpiresAt };
  const replies = {
    issued, wallet: { walletId: 'wallet' }, key: { keyId: 'key' }, receipt: { credentialIds: ['held'] },
    status: { id: issued.id, credentialId, expiresAt, state: 'Completed', tokenConsumed: true, credentialAttempted: true },
    request, sent: { transmission_success: true },
    before: { ...history, accepted: true, memberId: 'example-member', credentialId, expiresAt },
    revocation: { credentialId, revoked: true },
    after: { ...history, accepted: false },
  };
  function run(changes) {
    const responses = Object.entries(replies).map(([name, data]) => ({ ...data, ...changes[name] }));
    // Exercise the real CLI and generated SDK without contacting a service or inheriting credentials.
    return spawnSync(process.execPath, ['--input-type=module', '-e', `
      const responses = JSON.parse(process.argv[1]);
      globalThis.fetch = async () => Response.json(responses.shift());
      await import('./membership.mjs');
    `, JSON.stringify(responses)], {
      cwd: new URL('.', import.meta.url), encoding: 'utf8', env: { MANAGEMENT_API_KEY: 'synthetic-test-only'.repeat(2) },
    });
  }
  const success = run({});
  assert.equal(success.status, 0, success.stderr);
  assert.deepEqual(JSON.parse(success.stdout), {
    credentialId, issued: true, acceptedBeforeRevocation: true, acceptedAfterRevocation: false, historicalProofPreserved: true,
  });
  for (const changes of [
    { receipt: { credentialIds: [] } }, { receipt: { credentialIds: [null] } }, { sent: { transmission_success: false } },
    { status: { id: 'other' } }, { status: { credentialId: 'other' } }, { status: { tokenConsumed: false } },
    { before: { accepted: 'false' } }, { before: { id: 'other' } }, { before: { credentialId: 'other' } },
    { before: { memberId: 'other' } }, { before: { checkedAt: authorizationExpiresAt } }, { before: { expiresAt: authorizationExpiresAt } },
    { before: { authorizationExpiresAt: expiresAt }, after: { authorizationExpiresAt: expiresAt } },
    { before: { verifiedAt: undefined }, after: { verifiedAt: undefined } },
    { before: { verifiedAt: 'invalid' }, after: { verifiedAt: 'invalid' } },
    { revocation: { revoked: false } }, { revocation: { credentialId: 'other' } },
    { after: { accepted: undefined } }, { after: { id: 'other' } },
    { after: { verifiedAt: history.checkedAt } }, { after: { authorizationExpiresAt: expiresAt } },
  ]) {
    const failure = run(changes);
    assert.equal(failure.status, 1, JSON.stringify(changes));
    assert.equal(failure.stdout, '');
    assert.match(failure.stderr, /^Example failed\./);
    assert.doesNotMatch(failure.stderr, /synthetic-|example-member|urn:uuid:/);
  }
});
