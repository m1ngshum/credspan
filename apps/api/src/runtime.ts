import 'reflect-metadata';
import { isUtf8 } from 'node:buffer';
import { randomUUID } from 'node:crypto';
import { isIPv6 } from 'node:net';
import { Agent, ConsoleLogger, LogLevel, DidsModule, KeyDidResolver, GenericRecord, InjectionSymbols, Kms, RecordDuplicateError, RecordNotFoundError, type StorageService, type AgentContext } from '@credo-ts/core';
import { agentDependencies } from '@credo-ts/node';
import { AskarModule } from '@credo-ts/askar';
import { NativeAskar } from '@openwallet-foundation/askar-nodejs';
import { OpenId4VcModule, OpenId4VcIssuerService, OpenId4VpVerifierService, OpenId4VcVerificationSessionState, type OpenId4VcVerificationTypes } from '@credo-ts/openid4vc';
import { Oauth2ServerErrorResponseError } from '@openid4vc/oauth2';
import type { Express, Request as ExpressRequest, RequestHandler, Response as ExpressResponse } from 'express';
import { createVerificationPolicy, credentialRecordId, MEMBERSHIP_HOLDER_ALGORITHM, validateMembershipPresentationHeaders, validateStatusToken, type VerificationPolicy } from './verification.js';
import { createFence, assertMaintenanceLock } from './control.js';
import type { Config } from './config.js';
import { CREDENTIAL_LIFETIME_SECONDS, validateMembership, membershipMetadata, installIssuanceBoundaries, issuanceClaimId } from './issuance.js';
import { hasDuplicateJsonMembers, hasValidUtf8Charset, isValidUtf8ContentType, parseStrictUrlencodedForm } from './http.js';

export const VCT = 'urn:credspan:sandbox-membership';
export const IDENTITY_RECORD = 'credspan:identity:v1';
const PROVISIONING_RECORD = 'credspan:identity-provisioning:v1';
export const PREAUTHORIZED = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
const unsupportedPreauthorizedParameters = [
  'tx_code', 'user_pin',
  'client_secret', 'client_assertion', 'client_assertion_type',
  'scope', 'resource', 'authorization_details',
  'code', 'redirect_uri', 'code_verifier', 'refresh_token', 'username', 'password', 'assertion',
];
export const DCQL = { credentials: [{ id: 'membership', format: 'dc+sd-jwt' as const, meta: { vct_values: [VCT] }, claims: [{ path: ['memberId'] }] }] };

// RFC 6749 Appendix A.10 permits grant names and RFC 3986 URI references.
const uriUnescapedChar = "[A-Za-z0-9._~!$&'()*+,;=-]";
const uriComponentChar = `${uriUnescapedChar}|%[0-9A-Fa-f]{2}`;
const grantUri = new RegExp(
  // Without a scheme, the first path segment cannot contain a colon.
  `^(?:[A-Za-z][A-Za-z0-9+.-]*:|(?![^/?#]*:))` +
  String.raw`(?://(?:(?:${uriComponentChar}|:)*@)?(?:\[([^\]]+)\]|(?:${uriComponentChar})*)(?::[0-9]*)?(?=[/?#]|$)|(?!//))` +
  String.raw`(?:${uriComponentChar}|[:@/])*(?:\?(?:${uriComponentChar}|[:@/?])*)?(?:#(?:${uriComponentChar}|[:@/?])*)?$`,
);
const ipvFuture = new RegExp(`^[vV][0-9A-Fa-f]+\\.(?:${uriUnescapedChar}|:)+$`);

function validGrantType(value: string) {
  if (/^[A-Za-z0-9._-]+$/.test(value)) return true;
  if (!value) return false;
  const match = grantUri.exec(value);
  if (!match) return false;
  const ipLiteral = match[1];
  return ipLiteral === undefined ||
    (/^[0-9A-Fa-f:.]+$/.test(ipLiteral) && isIPv6(ipLiteral)) || ipvFuture.test(ipLiteral);
}

function protocolError(description: string) {
  return new Oauth2ServerErrorResponseError({ error: 'invalid_request', error_description: description });
}

// A native INSERT makes a claim atomic across processes; failed attempts are never released.
export async function claimVerification(context: AgentContext, verifierId: string, sessionId: string) {
  const storage = context.dependencyManager.resolve<StorageService<GenericRecord>>(InjectionSymbols.StorageService);
  try {
    await storage.save(context, new GenericRecord({ id: `credspan:verification-attempt:${verifierId}:${sessionId}`, content: { purpose: 'one-attempt-verification' } }));
  } catch (error) {
    if (error instanceof RecordDuplicateError) throw protocolError('Verification session already attempted; request a fresh session');
    throw protocolError('Unable to reserve verification session');
  }
}

function installMembershipPresentationMetadata(service: OpenId4VpVerifierService) {
  // Credo 0.7.5 has no public override for its KMS-wide algorithm advertisement.
  const getClientMetadata = service['getClientMetadata'].bind(service);
  service['getClientMetadata'] = async (context: AgentContext, options: { version: string }) => {
    const metadata: { vp_formats_supported?: Record<string, unknown> } = await getClientMetadata(context, options);
    const formats = metadata.vp_formats_supported;
    if (options.version === 'v1' && formats?.['dc+sd-jwt']) {
      // Omit the optional issuer list in OpenID4VP B.3.4 while issuer JWTs use legacy EdDSA.
      formats['dc+sd-jwt'] = { 'kb-jwt_alg_values': [MEMBERSHIP_HOLDER_ALGORITHM] };
    }
    return metadata;
  };
}
export function installVerificationBoundary(service: OpenId4VpVerifierService) {
  const update = service.updateState.bind(service);
  service.updateState = async (...args) => {
    // GET observation is not a business transition and must never overwrite a response.
    if (args[2] === OpenId4VcVerificationSessionState.RequestUriRetrieved) return;
    return update(...args);
  };
  const verify = service.verifyAuthorizationResponse.bind(service);
  service.verifyAuthorizationResponse = async (context, options) => {
    const session = options.verificationSession;
    if (session.openId4VpVersion !== 'v1') throw protocolError('Only OpenID4VP 1.0 is supported');
    await claimVerification(context, session.verifierId, session.id);
    try { const result = await verify(context, options); if (!session.expiresAt || session.expiresAt.getTime() <= Date.now()) throw Error('Presentation expired'); return result; } catch { throw protocolError('Presentation rejected; request a fresh session'); }
  };
}

export function installPreauthorizedMetadata(service: OpenId4VcIssuerService) {
  const getMetadata = service.getIssuerMetadata.bind(service);
  service.getIssuerMetadata = async (...args) => {
    const metadata = await getMetadata(...args);
    delete (metadata.credentialIssuer as Partial<typeof metadata.credentialIssuer>).deferred_credential_endpoint;
    for (const server of metadata.authorizationServers) {
      if (server.issuer !== metadata.credentialIssuer.credential_issuer) continue;
      server.grant_types_supported = [PREAUTHORIZED];
      // RFC 8414 defaults to client_secret_basic when this field is absent.
      Object.assign(server, { token_endpoint_auth_methods_supported: ['none'] });
      // OID4VCI final §12.2 permits omission for this preauthorized-only profile.
      for (const key of ['authorization_endpoint', 'authorization_challenge_endpoint', 'challenge_endpoint', 'response_types_supported', 'pushed_authorization_request_endpoint', 'require_pushed_authorization_requests', 'code_challenge_methods_supported', 'authorization_response_iss_parameter_supported']) delete (server as Record<string, unknown>)[key];
    }
    return metadata;
  };
}

function hasUnsupportedContentEncoding(request: ExpressRequest): boolean {
  const encodings = request.headersDistinct['content-encoding'];
  if (!encodings) return false;
  return encodings.length !== 1 || encodings[0].trim().toLowerCase() !== 'identity';
}

function rejectUnexpectedQueryParameters(request: ExpressRequest, response: ExpressResponse): boolean {
  if (!request.url.includes('?') && Object.keys(request.query).length === 0) return false;
  response.status(400).json({ error: 'invalid_request' });
  return true;
}

/** Validate the OpenID4VCI token request query boundary, Content-Type, UTF-8 form body, and pre-authorized parameters before grant lookup. */
export const validateTokenRequest: RequestHandler = (request, response, next) => {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('Referrer-Policy', 'no-referrer');
  if (rejectUnexpectedQueryParameters(request, response)) return;
  const reject = (error: 'invalid_request' | 'unsupported_grant_type' = 'invalid_request') => {
    response.status(400).json({ error });
  };
  if (hasUnsupportedContentEncoding(request)) {
    reject();
    return;
  }
  const contentTypes = request.headersDistinct['content-type'];
  if (!contentTypes || contentTypes.length !== 1) {
    reject();
    return;
  }
  if (!request.is('application/x-www-form-urlencoded') || !hasValidUtf8Charset(request.headers['content-type'] ?? '')) {
    reject();
    return;
  }
  if (!Buffer.isBuffer(request.body)) {
    reject();
    return;
  }
  const form = parseStrictUrlencodedForm(request.body);
  if (!form) {
    reject();
    return;
  }
  const grantType = form.get('grant_type');
  const clientId = form.get('client_id');
  if (
    grantType === undefined ||
    !validGrantType(grantType) ||
    (clientId !== undefined && clientId.length > 2048) ||
    ['authorization', 'dpop', 'oauth-client-attestation', 'oauth-client-attestation-pop'].some(
      header => request.headers[header] !== undefined,
    )
  ) {
    reject();
    return;
  }
  // Classify unsupported grants before applying the pre-authorized parameter rules (RFC 6749 §5.2).
  if (grantType !== PREAUTHORIZED) {
    reject('unsupported_grant_type');
    return;
  }
  const code = form.get('pre-authorized_code');
  // RFC 6749 §3.2 treats valueless parameters as omitted after duplicate detection.
  if (
    unsupportedPreauthorizedParameters.some(key => (form.get(key) ?? '') !== '') ||
    !code ||
    code.length > 256
  ) {
    reject();
    return;
  }
  // Ignore unrecognized parameters (OpenID4VCI §6.1) and omit empty client_id (RFC 6749 §3.2).
  request.body = { grant_type: PREAUTHORIZED, 'pre-authorized_code': code, ...(clientId && { client_id: clientId }) };
  next();
};

/** Validate the OpenID4VCI §7.1 nonce request envelope and empty body before nonce creation. */
export const validateNonceRequest: RequestHandler = (request, response, next) => {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('Referrer-Policy', 'no-referrer');
  if (rejectUnexpectedQueryParameters(request, response)) return;
  const reject = () => {
    response.status(400).json({ error: 'invalid_request' });
  };
  if (hasUnsupportedContentEncoding(request)) {
    reject();
    return;
  }
  const contentTypes = request.headersDistinct['content-type'];
  if (contentTypes && (contentTypes.length !== 1 || !isValidUtf8ContentType(contentTypes[0]))) {
    reject();
    return;
  }
  const hasEmptyBody =
    (Buffer.isBuffer(request.body) && request.body.length === 0) ||
    (request.body === undefined &&
      request.headers['transfer-encoding'] === undefined &&
      request.headers['content-length'] === undefined);
  if (!hasEmptyBody) {
    reject();
    return;
  }
  next();
};

/** Validate the OpenID4VCI credential request boundary before auth or issuance state changes. */
export const validateCredentialRequest: RequestHandler = (request, response, next) => {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('Referrer-Policy', 'no-referrer');
  if (rejectUnexpectedQueryParameters(request, response)) return;
  const reject = () => {
    response.status(400).json({ error: 'invalid_credential_request' });
  };
  if (hasUnsupportedContentEncoding(request)) {
    reject();
    return;
  }
  const contentTypes = request.headersDistinct['content-type'];
  if (!contentTypes || contentTypes.length !== 1) {
    reject();
    return;
  }
  // OpenID4VCI 1.0 §8.2 requires UTF-8 JSON for unencrypted credential requests.
  if (!request.is('application/json') || !hasValidUtf8Charset(request.headers['content-type'] ?? '')) {
    reject();
    return;
  }
  if (!Buffer.isBuffer(request.body) || !isUtf8(request.body)) {
    reject();
    return;
  }
  const decoded = request.body.toString('utf8');
  const text = decoded.startsWith('\uFEFF') ? decoded.slice(1) : decoded;
  if (hasDuplicateJsonMembers(text)) {
    reject();
    return;
  }
  let body: any;
  try {
    body = JSON.parse(text);
  } catch {
    reject();
    return;
  }
  if (!body || typeof body !== 'object' || Object.hasOwn(body, 'credential_identifier') || Object.hasOwn(body, 'credential_response_encryption') || typeof body.credential_configuration_id !== 'string' || !body.credential_configuration_id) { reject(); return; }
  if (body.credential_configuration_id !== 'membership') { response.status(400).json({ error: 'unknown_credential_configuration' }); return; }
  // OpenID4VCI 1.0 §8.3.1.2 gives an omitted mandatory proof its own error.
  if (body.proofs === undefined) { response.status(400).json({ error: 'invalid_proof' }); return; }
  if (!body.proofs || Object.keys(body.proofs).length !== 1 || !Array.isArray(body.proofs.jwt) || body.proofs.jwt.length !== 1 || typeof body.proofs.jwt[0] !== 'string') { reject(); return; }
  // Ignore unrecognized top-level parameters as required by OpenID4VCI 1.0 §8.2.
  request.body = { credential_configuration_id: body.credential_configuration_id, proofs: body.proofs };
  const authorizationCount = request.rawHeaders.filter((name, index) => index % 2 === 0 && name.toLowerCase() === 'authorization').length;
  if (authorizationCount > 1) { response.status(400).json({ error: 'invalid_request' }); return; }
  const authorization = request.headers.authorization;
  if (!authorization) {
    // RFC 6750 §3 calls for a Bearer challenge without an error when credentials are absent.
    response.set('WWW-Authenticate', 'Bearer realm="credspan-credential"').status(401).end();
    return;
  }
  if (request.headers.dpop !== undefined) {
    response.status(400).json({ error: 'invalid_request' });
    return;
  }
  if (!/^Bearer(?:\s|$)/i.test(authorization)) {
    response.set('WWW-Authenticate', 'Bearer realm="credspan-credential"').status(401).end();
    return;
  }
  const bearer = authorization.match(/^Bearer +([A-Za-z0-9._~+/-]+=*)$/i);
  if (!bearer) {
    response.set('WWW-Authenticate', 'Bearer error="invalid_token"').status(401).end();
    return;
  }
  // RFC 6750 §2.1 permits multiple spaces. OAuth2 0.6.0 splits on a single space.
  request.headers.authorization = `Bearer ${bearer[1]}`;
  const status = response.status.bind(response);
  response.status = code => {
    // Credo 0.7.5 sets the challenge before sending 403. RFC 6750 §3.1 uses 401 for invalid tokens.
    const challenge = response.get('WWW-Authenticate');
    return status(code === 403 && challenge?.startsWith('Bearer error="invalid_token"') ? 401 : code);
  };
  next();
};

export function installStatusListRoute(
  app: Express,
  resolve: () => { activeCohort: string; policy?: Pick<VerificationPolicy, 'statusToken'> },
) {
  app.get('/status-lists/:cohort', async (request, response, next) => {
    if (request.params.cohort !== resolve().activeCohort) { response.status(404).json({ error: 'unknown_cohort' }); return; }
    next();
  });
  app.get('/status-lists/:cohort', async (_request, response) => {
    const { policy } = resolve();
    try { if (!policy) throw Error('Not ready'); response.type('application/statuslist+jwt').send(await localStatusToken(policy)); }
    catch { response.status(503).json({ error: 'status_unavailable' }); }
  });
}

const AUTHORIZE_UUID_REGEXP = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const COMPACT_JWE_REGEXP = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

function hasEmptyEntitySegment(path: string) {
  return path === '/' || path.startsWith('//');
}

/** Restrict verifier routes to the configured active verifier. */
export function installActiveVerifierGuard(
  app: Express,
  resolveActiveVerifierId: () => string,
  basePath = '/verifier',
) {
  const normalizedBase = basePath.replace(/\/+$/, '');
  const verifierPath = `${normalizedBase}/:verifierId`;
  const rejectUnknownVerifier = (response: ExpressResponse) => {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Referrer-Policy', 'no-referrer');
    response.status(404).json({ error: 'unknown_verifier' });
  };
  // Reject mount-root and empty first-segment requests before Credo's router throws getRequestContext() 500s.
  app.use(normalizedBase, (request, response, next) => {
    if (hasEmptyEntitySegment(request.path)) {
      rejectUnknownVerifier(response);
      return;
    }
    next();
  });
  app.use(verifierPath, (request, response, next) => {
    if (request.params.verifierId !== resolveActiveVerifierId()) {
      rejectUnknownVerifier(response);
      return;
    }
    next();
  });
}

/** Validate the OpenID4VP direct_post.jwt HTTP envelope and compact JWE syntax before session claim/decryption. */
export const validateAuthorizationRequest: RequestHandler = (request, response, next) => {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('Referrer-Policy', 'no-referrer');
  const reject = () => {
    response.status(400).json({ error: 'invalid_request' });
  };
  if (hasUnsupportedContentEncoding(request)) {
    reject();
    return;
  }
  const contentTypes = request.headersDistinct['content-type'];
  if (!contentTypes || contentTypes.length !== 1) {
    reject();
    return;
  }
  if (request.is('application/json')) {
    if (!hasValidUtf8Charset(request.headers['content-type'] ?? '') || !Buffer.isBuffer(request.body) || !isUtf8(request.body)) {
      response.status(400).json({ error: 'invalid_body' });
      return;
    }
    const decoded = request.body.toString('utf8');
    const text = decoded.startsWith('\uFEFF') ? decoded.slice(1) : decoded;
    try {
      JSON.parse(text);
    } catch {
      response.status(400).json({ error: 'invalid_body' });
      return;
    }
    reject();
    return;
  }
  if (!request.is('application/x-www-form-urlencoded') || !hasValidUtf8Charset(request.headers['content-type'] ?? '')) {
    reject();
    return;
  }
  const queryStart = request.url.indexOf('?');
  const rawQuery = queryStart === -1 ? '' : request.url.slice(queryStart + 1);
  if (
    !rawQuery ||
    rawQuery.includes('&') ||
    Object.keys(request.query).length !== 1 ||
    typeof request.query.session !== 'string' ||
    !AUTHORIZE_UUID_REGEXP.test(request.query.session)
  ) {
    reject();
    return;
  }
  if (!Buffer.isBuffer(request.body)) {
    reject();
    return;
  }
  const form = parseStrictUrlencodedForm(request.body);
  const compactResponse = form?.size === 1 ? form.get('response') : undefined;
  if (compactResponse === undefined || !COMPACT_JWE_REGEXP.test(compactResponse)) {
    reject();
    return;
  }
  request.body = { response: compactResponse };
  next();
};

export const DISABLED_ISSUER_ENDPOINTS = [
  '/authorize',
  '/par',
  '/challenge',
  '/client-attestation-challenge',
  '/deferred-credential',
  '/redirect',
] as const;

const MAX_PROTOCOL_BODY_BYTES = 32 * 1024;

/** Reject unsupported OpenID4VCI endpoints on the active issuer before body parsing or Credo routing. */
export function installDisabledIssuerEndpoints(
  app: Express,
  endpoints: readonly string[] = DISABLED_ISSUER_ENDPOINTS,
  basePath = '/issuer',
) {
  const normalizedBase = basePath.replace(/\/+$/, '');
  // Match Credo's configured paths with the same Express case and trailing-slash rules.
  app.all(endpoints.map(path => `${normalizedBase}/:issuerId${path}`), (_request, response) => {
    response.status(404).json({ error: 'unsupported_issuer_endpoint' });
  });
}

/**
 * Consume and discard unexpected request bodies up to 32 KiB after active-entity and
 * disabled-endpoint guards so Credo 0.7.5's internal 1mb/5mb parsers skip already-finished
 * streams instead of throwing getRequestContext() 500 errors before param handlers run.
 */
export const discardUnexpectedProtocolBody: RequestHandler = (request, response, next) => {
  // Protocol POST handlers and rawBodyParser already drained the stream or verified no body exists.
  if (request.readableEnded || !request.readable) {
    next();
    return;
  }
  const hasTransferEncoding = request.headers['transfer-encoding'] !== undefined;
  const contentLengthHeader = request.headers['content-length'];
  if (!hasTransferEncoding && contentLengthHeader === undefined) {
    next();
    return;
  }
  if (contentLengthHeader !== undefined) {
    const contentLength = Number(contentLengthHeader);
    if (Number.isFinite(contentLength) && contentLength > MAX_PROTOCOL_BODY_BYTES) {
      response.setHeader('Cache-Control', 'no-store');
      response.setHeader('Connection', 'close');
      response.once('finish', () => request.destroy());
      response.status(413).json({ error: 'invalid_body' });
      request.pause();
      return;
    }
  }
  let received = 0;
  let settled = false;
  const cleanup = () => {
    request.off('data', onData);
    request.off('end', onEnd);
    request.off('error', onError);
    request.off('aborted', onAborted);
    request.off('close', onClose);
  };
  const onData = (chunk: Buffer | string) => {
    received += typeof chunk === 'string' ? Buffer.byteLength(chunk) : chunk.length;
    if (received > MAX_PROTOCOL_BODY_BYTES && !settled) {
      settled = true;
      cleanup();
      request.pause();
      if (!response.headersSent) {
        response.setHeader('Cache-Control', 'no-store');
        response.setHeader('Connection', 'close');
        response.once('finish', () => request.destroy());
        response.status(413).json({ error: 'invalid_body' });
      }
    }
  };
  const onEnd = () => {
    if (settled) return;
    settled = true;
    cleanup();
    next();
  };
  const onError = () => {
    if (settled) return;
    settled = true;
    cleanup();
    if (!response.headersSent) {
      response.setHeader('Cache-Control', 'no-store');
      response.status(400).json({ error: 'invalid_body' });
    }
  };
  const onAborted = () => {
    if (settled) return;
    settled = true;
    cleanup();
  };
  const onClose = () => {
    if (settled) return;
    settled = true;
    cleanup();
  };
  request.on('data', onData);
  request.on('end', onEnd);
  request.on('error', onError);
  request.on('aborted', onAborted);
  request.on('close', onClose);
  request.resume();
};

/** Shield Credo's issuer and verifier routers from unconsumed request bodies after entity and endpoint guards. */
export function installCredoBodyShield(
  app: Express,
  issuerBasePath = '/issuer',
  verifierBasePath = '/verifier',
) {
  const normalizedIssuerBase = issuerBasePath.replace(/\/+$/, '');
  const normalizedVerifierBase = verifierBasePath.replace(/\/+$/, '');
  app.use([normalizedIssuerBase, normalizedVerifierBase], discardUnexpectedProtocolBody);
}

/** Restrict issuer operational and discovery routes to the configured active issuer. */
export function installActiveIssuerGuard(
  app: Express,
  resolveActiveIssuerId: () => string,
  basePath = '/issuer',
) {
  const normalizedBase = basePath.replace(/\/+$/, '');
  const issuerPath = `${normalizedBase}/:issuerId`;
  const rejectUnknownIssuer = (response: ExpressResponse) => {
    response.setHeader('Cache-Control', 'no-store');
    response.status(404).json({ error: 'unknown_issuer' });
  };
  // Reject mount-root and empty first-segment requests before Credo's router throws getRequestContext() 500s.
  const emptySegmentGuard: RequestHandler = (request, response, next) => {
    if (hasEmptyEntitySegment(request.path)) {
      rejectUnknownIssuer(response);
      return;
    }
    next();
  };
  const guard: RequestHandler = (request, response, next) => {
    if (request.params.issuerId !== resolveActiveIssuerId()) {
      rejectUnknownIssuer(response);
      return;
    }
    next();
  };
  // Credo 0.7.5 mounts issuerContextRouter at basePath and canonical metadata at root /.well-known routes.
  for (const rootPath of [
    normalizedBase,
    `/.well-known/openid-credential-issuer${normalizedBase}`,
    `/.well-known/oauth-authorization-server${normalizedBase}`,
  ]) {
    app.use(rootPath, emptySegmentGuard);
  }
  for (const path of [
    issuerPath,
    `/.well-known/openid-credential-issuer${issuerPath}`,
    `/.well-known/oauth-authorization-server${issuerPath}`,
  ]) {
    app.use(path, guard);
  }
}

/** Load a verification session only when it belongs to the persisted active verifier. */
export async function getActiveVerificationSession<T extends { verifierId: string }>(
  verifier: { getVerificationSessionById(id: string): Promise<T> },
  verifierId: string,
  id: string,
): Promise<T> {
  const session = await verifier.getVerificationSessionById(id);
  if (!verifierId || session.verifierId !== verifierId) {
    throw new RecordNotFoundError('Unknown presentation', { recordType: 'VerificationSession' });
  }
  return session;
}

export type Maintenance = { operation: 'provision' | 'retire' | 'rekey' | 'upgrade'; previousGeneration?: string; newStoreKey?: string; operationId?: string };
export async function createRuntime(app: Express, config: Config, maintenance?: Maintenance) {
  if (maintenance) assertMaintenanceLock(config.controlDirectory, maintenance.operationId, maintenance.operation, config.hosted);
  const fence = createFence(config.controlDirectory, maintenance ? 'fenced' : 'active', config.hosted);
  let issuerKid = '';
  let policy: VerificationPolicy | undefined;
  let activeCohort = '';
  installStatusListRoute(app, () => ({ activeCohort, policy }));
  let activeIssuerId = '';
  let activeVerifierId = '';
  installActiveVerifierGuard(app, () => activeVerifierId);
  installActiveIssuerGuard(app, () => activeIssuerId);
  const agent = new Agent({ config: { allowInsecureHttpUrls: new URL(config.publicUrl).protocol === 'http:', autoUpdateStorageOnStartup: false, logger: new ConsoleLogger(LogLevel.Off) }, dependencies: { ...agentDependencies, fetch: async (input, _init) => {
      if (!policy || String(input) !== policy.uri) throw Error('Only the configured local status URI is permitted');
      const token = await localStatusToken(policy);
      validateStatusToken(token, policy.uri, issuerKid.split('#')[0], issuerKid);
      return new Response(token, { headers: { 'content-type': 'application/statuslist+jwt' } });
    } },
    modules: {
      // Holder identifiers can be resolved before issuer signature verification; this lane needs no remote DID methods.
      dids: new DidsModule({ resolvers: [new KeyDidResolver()] }),
      askar: new AskarModule({ askar: NativeAskar, store: { id: config.storeId, key: config.storeKey, database: { type: 'postgres', config: { host: config.postgresHost, connectTimeout: 3, maxConnections: config.hosted ? 2 : 5 }, credentials: { account: config.postgresUser, password: config.postgresPassword } } } }),
      openid4vc: new OpenId4VcModule({ app, issuer: { baseUrl: `${config.publicUrl}/issuer`, credentialRequestToCredentialMapper: async ({ credentialConfiguration, holderBinding, issuanceSession }) => {
        if (credentialConfiguration.format !== 'dc+sd-jwt' || credentialConfiguration.vct !== VCT) throw protocolError('Unsupported credential profile');
        if (holderBinding.keys.length !== 1) throw protocolError('Exactly one holder key is required');
        const membership = membershipMetadata(issuanceSession.issuanceMetadata);
        const record = await policy?.credential(membership.credentialId);
        if (!record || record.content.sessionId !== issuanceSession.id || !policy) throw Error('Missing credential status allocation');
        const status = { status_list: { idx: Number(record.content.index), uri: policy.uri } };
        if (membership.expiresAt <= Math.floor(Date.now() / 1000)) throw protocolError('Membership has expired');
        return { type: 'credentials', format: 'dc+sd-jwt', credentials: [{ payload: { vct: VCT, jti: membership.credentialId, name: membership.name, memberId: membership.memberId, exp: membership.expiresAt, status }, holder: holderBinding.keys[0], issuer: { method: 'did', didUrl: issuerKid }, disclosureFrame: { _sd: ['name', 'memberId'] } }] };
      } }, verifier: { baseUrl: `${config.publicUrl}/verifier` } }),
    } });
  const issuerConfig = agent.modules.openid4vc.config.issuer!;
  const verifierConfig = agent.modules.openid4vc.config.verifier!;
  const issuerBasePath = new URL(issuerConfig.baseUrl).pathname;
  const verifierBasePath = new URL(verifierConfig.baseUrl).pathname;
  const issuerRoute = (path: string) => `${issuerBasePath}/:issuerId${path}`;
  const verifierRoute = (path: string) => `${verifierBasePath}/:verifierId${path}`;
  installDisabledIssuerEndpoints(
    app,
    [
      issuerConfig.authorizationEndpoint, issuerConfig.pushedAuthorizationRequestEndpoint,
      issuerConfig.authorizationChallengeEndpointPath, issuerConfig.clientAttestationChallengeEndpointPath,
      issuerConfig.deferredCredentialEndpointPath, issuerConfig.redirectEndpoint,
    ],
    issuerBasePath,
  );
  app.post(issuerRoute(issuerConfig.accessTokenEndpointPath), validateTokenRequest);
  app.post(issuerRoute(issuerConfig.credentialEndpointPath), validateCredentialRequest);
  app.post(issuerRoute(issuerConfig.nonceEndpointPath), validateNonceRequest);
  app.post(verifierRoute(verifierConfig.authorizationEndpoint), validateAuthorizationRequest);
  installCredoBodyShield(app, issuerBasePath, verifierBasePath);
  try {
  if (maintenance?.operation === 'provision') await agent.modules.askar.provisionStore();
  else await agent.modules.askar.openStore();
  await agent.initialize();
    installPreauthorizedMetadata(agent.dependencyManager.resolve(OpenId4VcIssuerService));
    const verificationService = agent.dependencyManager.resolve(OpenId4VpVerifierService);
    installMembershipPresentationMetadata(verificationService);
    installVerificationBoundary(verificationService);
    let record = await agent.genericRecords.findById(IDENTITY_RECORD);
    if (maintenance?.operation === 'provision' && record) throw Error('Identity already exists');
    if (maintenance && maintenance.operation !== 'provision') {
      if (!record || ![1, 2].includes(record.content.version as number) || (record.content.generation ?? 'legacy') !== maintenance.previousGeneration) throw Error('Maintenance base generation mismatch');
      if (maintenance.operation === 'upgrade' && (record.content.version !== 1 || record.content.generation !== undefined)) throw Error('Only the explicit v1 to v2 upgrade is supported');
      if (maintenance.operation === 'rekey') {
        if (!maintenance.newStoreKey || maintenance.newStoreKey.length < 32 || record.content.version !== 2) throw Error('Invalid rekey request');
        await agent.modules.askar.rotateStoreKey({ newKey: maintenance.newStoreKey });
        record.content.generation = fence.generation; await agent.genericRecords.update(record);
      } else {
        await agent.genericRecords.save({ id: `credspan:retired:${randomUUID()}`, content: { ...record.content } });
        record = null;
      }
    }
    if (!record && !maintenance) throw Error('Store requires explicit provisioning or upgrade');
    if (!record) {
      if (maintenance?.operation === 'provision' && ((await agent.dids.getCreatedDids({ method: 'key' })).length || (await agent.openid4vc.issuer.getAllIssuers()).length || (await agent.openid4vc.verifier.getAllVerifiers()).length)) throw Error('Existing store has no explicit identity configuration; use a separately provisioned sandbox store');
      // Never steal an incomplete provisioning claim or silently regenerate a deleted configuration.
      await agent.genericRecords.save({ id: `${PROVISIONING_RECORD}:${fence.generation}`, content: { purpose: 'identity-provisioning' } });
      const { keyId } = await agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } });
      const result = await agent.dids.create({ method: 'key', options: { keyId } });
      if (result.didState.state !== 'finished') throw Error('Unable to provision issuer DID');
      const did = result.didState.did;
      const kid = result.didState.didDocument.verificationMethod?.[0]?.id;
      if (!kid) throw Error('Missing issuer signing key');
      const issuer = await agent.openid4vc.issuer.createIssuer({ credentialConfigurationsSupported: { membership: { format: 'dc+sd-jwt', vct: VCT, cryptographic_binding_methods_supported: ['jwk'], credential_signing_alg_values_supported: ['EdDSA'], proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } } } });
      const verifier = await agent.openid4vc.verifier.createVerifier();
      const content = { version: 2, generation: fence.generation, cohortId: randomUUID(), publicUrl: config.publicUrl, did, kid, keyId, issuerId: issuer.issuerId, verifierId: verifier.verifierId };
      const existing = await agent.genericRecords.findById(IDENTITY_RECORD);
      if (existing) { existing.content = content; await agent.genericRecords.update(existing); record = existing; }
      else record = await agent.genericRecords.save({ id: IDENTITY_RECORD, content });
    }
    const identity = record.content;
    if (identity.version !== 2 || identity.generation !== fence.generation || typeof identity.cohortId !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(identity.cohortId) || identity.publicUrl !== config.publicUrl || !['did', 'kid', 'keyId', 'issuerId', 'verifierId'].every(key => typeof identity[key] === 'string')) throw Error('Invalid persisted identity configuration');
    const { did, kid, keyId, issuerId, verifierId } = identity as { did: string; kid: string; keyId: string; issuerId: string; verifierId: string };
    const publicKey = await agent.kms.getPublicKey({ keyId });
    if (publicKey.kty !== 'OKP' || publicKey.crv !== 'Ed25519' || !did.startsWith('did:key:') || kid !== `${did}#${did.slice(8)}` || Kms.PublicJwk.fromPublicJwk(publicKey).fingerprint !== did.slice(8)) throw Error('Persisted signer does not match its key');
    await agent.kms.sign({ keyId, algorithm: 'EdDSA', data: Buffer.from('Credspan startup key check') });
    const issuer = await agent.openid4vc.issuer.getIssuerByIssuerId(issuerId);
    const verifier = await agent.openid4vc.verifier.getVerifierByVerifierId(verifierId);
    const tokenKey = issuer.resolvedAccessTokenPublicJwk;
    await agent.kms.sign({ keyId: tokenKey.keyId, algorithm: tokenKey.supportedSignatureAlgorithms[0], data: Buffer.from('Credspan token key check') });
    if (issuer.credentialConfigurationsSupported?.membership?.format !== 'dc+sd-jwt' || issuer.credentialConfigurationsSupported.membership.vct !== VCT) throw Error('Persisted issuer profile mismatch');
    issuerKid = kid;
    activeIssuerId = issuerId; activeVerifierId = verifierId; activeCohort = identity.cohortId as string;
    policy = createVerificationPolicy(agent, config.publicUrl, did, kid, config.trustedIssuers, activeCohort);
    const verificationPolicy = policy;
    agent.config.setTrustedIssuersForVerification(async (_context, { verification }: { verification: OpenId4VcVerificationTypes }) => {
      if (verification.type === 'openId4VpCredential') {
        const { credential } = verification;
        if ('claimFormat' in credential && credential.claimFormat === 'dc+sd-jwt') validateMembershipPresentationHeaders(credential);
      }
      return { trustedIssuers: verificationPolicy.trustedIssuers() };
    });
    const originalVerify = verificationService.verifyAuthorizationResponse.bind(verificationService);
    verificationService.verifyAuthorizationResponse = async (context, options) => { fence.assert(); if (options.verificationSession.verifierId !== verifierId) throw protocolError('Retired verifier'); const result = await originalVerify(context, options); fence.assert(); return result; };
    const updateVerification = verificationService.updateState.bind(verificationService);
    verificationService.updateState = async (...args) => {
      fence.assert();
      const session = args[1];
      if (args[2] === OpenId4VcVerificationSessionState.ResponseVerified) {
        const token = presentationToken(session.authorizationResponsePayload?.vp_token);
        const deadline = await verificationPolicy.receipt(session, token, session.requestPayload.client_id!, session.requestPayload.nonce);
        await updateVerification(...args);
        fence.assert();
        if (deadline <= Date.now()) throw Error('Presentation authorization or credential expired while persisting result');
        return;
      }
      return updateVerification(...args);
    };
    installIssuanceBoundaries(agent.dependencyManager.resolve(OpenId4VcIssuerService), issuerId, fence.assert);
    const createIssuance = async (input: unknown) => {
      fence.assert();
      const membership = validateMembership(input);
      const credentialId = `urn:uuid:${randomUUID()}`;
      const expiresAt = Math.floor(Date.now() / 1000) + CREDENTIAL_LIFETIME_SECONDS;
      const offer = await agent.openid4vc.issuer.createCredentialOffer({ issuerId, credentialConfigurationIds: ['membership'], version: 'v1', preAuthorizedCodeFlowConfig: {}, issuanceMetadata: { membership, credentialId, expiresAt } });
      const index = await verificationPolicy.allocate(credentialId);
      await agent.genericRecords.save({ id: credentialRecordId(credentialId), content: { index, sessionId: offer.issuanceSession.id, expiresAt } });
      fence.assert();
      return { id: offer.issuanceSession.id, offer: offer.credentialOffer, credentialId, expiresAt: new Date(expiresAt * 1000).toISOString() };
    };
    const createPresentation = async () => {
      fence.assert();
      const request = await agent.openid4vc.verifier.createAuthorizationRequest({ verifierId, version: 'v1', requestSigner: { method: 'did', didUrl: issuerKid }, dcql: { query: DCQL } });
      fence.assert();
      return { id: request.verificationSession.id, request: request.authorizationRequest, expiresAt: request.verificationSession.expiresAt!.toISOString() };
    };
    fence.assert();
    return { agent, fence, policy: verificationPolicy, createPresentation, async revoke(id: string) { fence.assert(); const result = await verificationPolicy.revoke(id); fence.assert(); return result; },
      async presentationResult(id: string) {
        fence.assert();
        const session = await getActiveVerificationSession(agent.openid4vc.verifier, verifierId, id);
        if (session.state !== 'ResponseVerified') return { id, accepted: false, checkedAt: new Date().toISOString() };
        const result = await verificationPolicy.result(session, presentationToken(session.authorizationResponsePayload?.vp_token), session.requestPayload.client_id!, session.requestPayload.nonce);
        fence.assert(); return result;
      }, identity: { did, kid, keyId, issuerId, verifierId, generation: fence.generation, cohortId: activeCohort }, createIssuance,
      async issuanceStatus(id: string) {
        const session = await agent.openid4vc.issuer.getIssuanceSessionById(id);
        if (session.issuerId !== issuerId) throw new RecordNotFoundError('Unknown issuance session', { recordType: 'IssuanceSession' });
        const metadata = membershipMetadata(session.issuanceMetadata);
        return { id: session.id, state: session.state, credentialId: metadata.credentialId, expiresAt: new Date(metadata.expiresAt * 1000).toISOString(), tokenConsumed: !!await agent.genericRecords.findById(issuanceClaimId('token', issuerId, id)), credentialAttempted: !!await agent.genericRecords.findById(issuanceClaimId('credential', issuerId, id)) };
      },
      async createRoundtrip() {
        const offer = await createIssuance({ name: 'Synthetic Member', memberId: 'sandbox-member' });
        const request = await agent.openid4vc.verifier.createAuthorizationRequest({ verifierId: verifier.verifierId, version: 'v1', requestSigner: { method: 'did', didUrl: issuerKid }, dcql: { query: DCQL } });
        return { offer: offer.offer, request: request.authorizationRequest, sessionId: request.verificationSession.id };
      },
      async status(id: string) {
        const session = await getActiveVerificationSession(agent.openid4vc.verifier, verifierId, id);
        return { cryptographicState: session.state, version: session.openId4VpVersion };
      },
      close: () => agent.shutdown(),
    };
  } catch (error) { await agent.shutdown().catch(() => {}); throw error; }
}
export type Runtime = Awaited<ReturnType<typeof createRuntime>>;

function presentationToken(value: unknown): string {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 1) throw Error('Expected one membership presentation');
  const presentations = (value as Record<string, unknown>).membership;
  if (!Array.isArray(presentations) || presentations.length !== 1 || typeof presentations[0] !== 'string') throw Error('Expected one membership presentation');
  return presentations[0];
}

async function localStatusToken(policy: Pick<VerificationPolicy, 'statusToken'>) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try { return await Promise.race([policy.statusToken(), new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(Error('Status generation timed out')), 2000); })]); }
  finally { clearTimeout(timer); }
}
