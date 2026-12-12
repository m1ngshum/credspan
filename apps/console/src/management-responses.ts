import type { CreateIssuanceResponse, CreatePresentationResponse, GetIssuanceStatusResponse, GetPresentationResultResponse, RevokeCredentialResponse } from '@credspan/sdk';

const record = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = (value: unknown): value is string => typeof value === 'string' && value.trim().length > 0;
const date = (value: unknown): value is string => typeof value === 'string'
  && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(value)
  && Number.isFinite(Date.parse(value));

// Required fields from the management response schemas in apps/api/src/schemas.ts.
export function isIssuance(data: unknown): data is CreateIssuanceResponse {
  return record(data) && text(data.id) && text(data.offer) && text(data.credentialId) && date(data.expiresAt);
}

export function isIssuanceStatus(data: unknown, issued: CreateIssuanceResponse): data is GetIssuanceStatusResponse {
  return record(data) && data.id === issued.id && data.credentialId === issued.credentialId && text(data.state)
    && date(data.expiresAt) && Date.parse(data.expiresAt) === Date.parse(issued.expiresAt)
    && typeof data.tokenConsumed === 'boolean' && typeof data.credentialAttempted === 'boolean';
}

export function isPresentation(data: unknown): data is CreatePresentationResponse {
  return record(data) && text(data.id) && text(data.request) && date(data.expiresAt);
}

export function isPresentationResult(data: unknown, presentation: CreatePresentationResponse): data is GetPresentationResultResponse {
  if (!record(data) || data.id !== presentation.id || !date(data.checkedAt)) return false;
  if (data.accepted === false && !('verifiedAt' in data || 'authorizationExpiresAt' in data)) return true;
  if (!date(data.verifiedAt) || !date(data.authorizationExpiresAt)) return false;
  const deadline = Date.parse(presentation.expiresAt), checked = Date.parse(data.checkedAt), verified = Date.parse(data.verifiedAt);
  if (Date.parse(data.authorizationExpiresAt) !== deadline || verified >= deadline || verified > checked) return false;
  if (data.accepted === false) return true;
  return data.accepted === true && text(data.credentialId) && text(data.memberId) && date(data.expiresAt)
    && checked < deadline && checked < Date.parse(data.expiresAt);
}

export function isRevocation(data: unknown, credentialId: string): data is RevokeCredentialResponse {
  return record(data) && data.credentialId === credentialId && data.revoked === true;
}
