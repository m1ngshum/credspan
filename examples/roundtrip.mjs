import assert from 'node:assert/strict';

// The SDK example and MCP scenarios each present one known synthetic credential.
function timestamp(value) {
  assert.equal(typeof value, 'string');
  const date = new Date(value);
  assert.equal(date.toISOString(), value);
  return date.getTime();
}

export function assertReceived(receipt) {
  assert.ok(Array.isArray(receipt.credentialIds) && receipt.credentialIds.length === 1);
  const [id] = receipt.credentialIds;
  assert.ok(typeof id === 'string' && id.trim());
}

export function assertAccepted(issued, request, memberId, result) {
  assert.ok(typeof request.id === 'string' && request.id.trim());
  assert.match(issued.credentialId, /^urn:uuid:[a-f0-9-]{36}$/);
  assert.equal(result.id, request.id);
  assert.equal(result.accepted, true);
  assert.equal(result.memberId, memberId);
  assert.equal(result.credentialId, issued.credentialId);
  assert.equal(result.expiresAt, issued.expiresAt);
  assert.equal(result.authorizationExpiresAt, request.expiresAt);
  const checked = timestamp(result.checkedAt);
  assert.ok(timestamp(result.verifiedAt) <= checked);
  assert.ok(checked < timestamp(issued.expiresAt) && checked < timestamp(request.expiresAt));
}

export function assertRevoked(issued, response) {
  assert.equal(response.credentialId, issued.credentialId);
  assert.equal(response.revoked, true);
}

export function assertDenied(before, after) {
  assert.equal(after.id, before.id);
  assert.equal(after.accepted, false);
  assert.equal(after.verifiedAt, before.verifiedAt);
  assert.equal(after.authorizationExpiresAt, before.authorizationExpiresAt);
  assert.ok(timestamp(after.checkedAt) >= timestamp(before.checkedAt));
}
