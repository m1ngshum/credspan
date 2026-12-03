import 'reflect-metadata';
import { isUtf8 } from 'node:buffer';
import { timingSafeEqual } from 'node:crypto';
import express from 'express';
import { Module } from '@nestjs/common';
import { SandboxController } from './controller.js';
import { managementDocument } from './contract.js';
import { fileURLToPath } from 'node:url';
import { NestFactory } from '@nestjs/core';
import { ExpressAdapter } from '@nestjs/platform-express';
import { createRuntime, type Runtime } from './runtime.js';
import type { Config } from './config.js';

@Module({})
class SandboxModule {}

export async function createApplication(config: Config) {
  const server = express();
  server.disable('x-powered-by');
  let checkFence: () => void = () => { throw Error('Not ready'); };
  const metrics = { requests: 0, errors: 0 };
  installRequestBoundaries(server, config, () => checkFence(), metrics);
  // Reject legacy/plaintext submissions before any PEX path; generated requests use encrypted JARM.
  server.post('/verifier/:verifierId/authorize', (request, response, next) => {
    if (!request.is('application/x-www-form-urlencoded') || typeof request.query.session !== 'string' || !/^[a-f0-9-]{36}$/.test(request.query.session) || !request.body || Object.keys(request.body).length !== 1 || typeof request.body.response !== 'string') { response.status(400).json({ error: 'invalid_request' }); return; }
    next();
  });
  const runtime = await createRuntime(server, config);
  checkFence = runtime.fence.assert;
  server.get('/health/live', (_request, response) => response.json({ live: true }));
  server.get('/health/ready', async (_request, response) => {
    try { checkFence(); const record = await bounded(runtime.agent.genericRecords.findById('credspan:identity:v1'), 2000); if (!record || record.content.version !== 2 || record.content.generation !== runtime.fence.generation || record.content.cohortId !== runtime.identity.cohortId) throw Error('Invalid configuration'); checkFence(); response.json({ ready: true }); }
    catch { response.status(503).json({ ready: false }); }
  });
  server.get('/metrics', (_request, response) => response.type('text/plain').send(`credspan_http_requests_total ${metrics.requests}\ncredspan_http_errors_total ${metrics.errors}\n`));
  try {
    const app = await NestFactory.create({ module: SandboxModule, controllers: [SandboxController], providers: [{ provide: 'RUNTIME', useValue: runtime }] }, new ExpressAdapter(server), { bodyParser: false, logger: false });
    const document = managementDocument(app);
    server.get('/openapi.json', (_request, response) => response.json(document));
    server.use('/console', (_request, response, next) => {
      response.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'");
      response.setHeader('Referrer-Policy', 'no-referrer');
      response.setHeader('X-Content-Type-Options', 'nosniff');
      response.setHeader('Cache-Control', 'no-store');
      next();
    }, express.static(fileURLToPath(new URL('../../../console/dist/', import.meta.url))));
    await app.init();
    return { app, runtime, async close() { await app.close(); await runtime.close(); } };
  } catch (error) { await runtime.close(); throw error; }
}

/** Install host/origin, maintenance fencing, management Bearer auth, and body parser middleware in order. */
export function installRequestBoundaries(
  server: express.Express,
  config: Pick<Config, 'publicUrl' | 'hosted' | 'port' | 'apiKey'> & Partial<Pick<Config, 'consoleDevOrigin'>>,
  checkFence: () => void = () => {},
  metrics = { requests: 0, errors: 0 },
) {
  const canonical = new URL(config.publicUrl);
  const origins = new Set(config.hosted ? [config.publicUrl] : [config.publicUrl, `${canonical.protocol}//127.0.0.1:${canonical.port || (canonical.protocol === 'https:' ? '443' : '80')}`, `${canonical.protocol}//localhost:${canonical.port || (canonical.protocol === 'https:' ? '443' : '80')}`, `http://127.0.0.1:${config.port}`, `http://localhost:${config.port}`, ...(config.consoleDevOrigin ? [config.consoleDevOrigin] : [])]);
  const hosts = new Set([...origins].map(origin => new URL(origin).host));
  server.use((request, response, next) => {
    // Match the mounted Credo credential routes and Express aliases before any early rejection.
    if (/^\/(?:api|verifier|issuer\/[^/]+\/(?:offers|token|nonce|credential))(?:\/|$)/i.test(request.path)) {
      response.setHeader('Cache-Control', 'no-store');
      response.setHeader('Referrer-Policy', 'no-referrer');
    } else if (/^\/status-lists(?:\/|$)/i.test(request.path)) {
      response.setHeader('Cache-Control', 'no-store');
    }
    if (config.hosted && request.headers.host === 'healthcheck.railway.app' && request.method === 'GET' && request.originalUrl === '/health/ready' && request.headers.origin === undefined) { next(); return; }
    if (!request.headers.host || !hosts.has(request.headers.host.toLowerCase())) { response.status(421).json({ error: 'invalid_host' }); return; }
    if (request.headers.origin !== undefined && !origins.has(request.headers.origin)) { response.status(403).json({ error: 'invalid_origin' }); return; }
    next();
  });
  server.use((request, response, next) => {
    const guarded = /^\/(api|issuer|verifier|status-lists|\.well-known)(\/|$)/i.test(request.path);
    const started = performance.now();
    response.on('finish', () => {
      metrics.requests++; if (response.statusCode >= 400) metrics.errors++;
      if (process.env.CREDSPAN_TELEMETRY === '1') console.log(JSON.stringify({ event: 'http', operation: guarded ? 'credential-api' : 'other', method: ['GET', 'POST', 'HEAD'].includes(request.method) ? request.method : 'OTHER', status: response.statusCode, durationMs: Math.round(performance.now() - started) }));
    });
    if (!guarded) { next(); return; }
    try { checkFence(); } catch { response.status(503).json({ error: 'deployment_fenced' }); return; }
    const end = response.end.bind(response) as (...args: any[]) => typeof response;
    response.end = (...args: any[]) => {
      try { checkFence(); } catch {
        if (response.headersSent) { response.destroy(); return response; }
        for (const header of ['Content-Length', 'Location', 'WWW-Authenticate']) response.removeHeader(header);
        response.statusCode = 503; response.setHeader('Content-Type', 'application/json'); response.setHeader('Cache-Control', 'no-store');
        return end(JSON.stringify({ error: 'deployment_fenced' }));
      }
      return end(...args);
    };
    next();
  });
  // Authenticate management requests after host, origin, and maintenance checks and before body parsing.
  server.use('/api', (request, response, next) => {
    const authorizationCount = request.rawHeaders.filter((_value, index) => index % 2 === 0 && request.rawHeaders[index].toLowerCase() === 'authorization').length;
    const bearer = request.headers.authorization?.match(/^Bearer +([^ ]+)$/i);
    if (authorizationCount === 1 && bearer) {
      const supplied = Buffer.from(bearer[1]);
      const expected = Buffer.from(config.apiKey);
      if (supplied.length === expected.length && timingSafeEqual(supplied, expected)) { next(); return; }
    }
    response.set('WWW-Authenticate', 'Bearer realm="credspan-management"').status(401).json({ error: 'unauthorized' });
  });
  installBodyParsers(server);
}

async function bounded<T>(work: Promise<T>, milliseconds: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try { return await Promise.race([work, new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(Error('Readiness timeout')), milliseconds); timer.unref(); })]); }
  finally { if (timer) clearTimeout(timer); }
}

const CREDENTIAL_ENDPOINT_PATH = /^\/issuer\/[^/]+\/credential\/?$/i;

const TOKEN_CHAR_REGEXP = /^[!#$%&'*+.^_`|~0-9A-Za-z-]$/;

function skipHeaderOws(value: string, index: number) {
  while (index < value.length) {
    const code = value.charCodeAt(index);
    if (code !== 0x20 && code !== 0x09) break;
    index++;
  }
  return index;
}

function isHeaderTextByte(code: number) {
  return code === 0x09 || (code >= 0x20 && code <= 0x7e) || (code >= 0x80 && code <= 0xff);
}

function hasValidCredentialCharset(contentType: string) {
  let index = contentType.indexOf(';');
  if (index === -1) return true;
  let seenCharset = false;
  while (index < contentType.length) {
    if (contentType.charCodeAt(index) !== 0x3b) return false;
    index = skipHeaderOws(contentType, index + 1);
    if (index >= contentType.length) break;
    if (contentType.charCodeAt(index) === 0x3b) continue;

    const nameStart = index;
    while (index < contentType.length && TOKEN_CHAR_REGEXP.test(contentType[index])) index++;
    if (index === nameStart) return false;
    const name = contentType.slice(nameStart, index).toLowerCase();

    index = skipHeaderOws(contentType, index);
    if (contentType.charCodeAt(index) !== 0x3d) return false;
    index = skipHeaderOws(contentType, index + 1);
    if (index >= contentType.length) return false;

    let value = '';
    if (contentType.charCodeAt(index) === 0x22) {
      index++;
      let closed = false;
      while (index < contentType.length) {
        const code = contentType.charCodeAt(index++);
        if (code === 0x22) {
          closed = true;
          break;
        }
        if (code === 0x5c) {
          if (index >= contentType.length) return false;
          const escaped = contentType.charCodeAt(index++);
          if (!isHeaderTextByte(escaped)) return false;
          value += String.fromCharCode(escaped);
          continue;
        }
        if (!isHeaderTextByte(code)) return false;
        value += String.fromCharCode(code);
      }
      if (!closed) return false;
    } else {
      const valueStart = index;
      while (index < contentType.length && TOKEN_CHAR_REGEXP.test(contentType[index])) index++;
      if (index === valueStart) return false;
      value = contentType.slice(valueStart, index);
    }

    index = skipHeaderOws(contentType, index);
    if (index < contentType.length && contentType.charCodeAt(index) !== 0x3b) return false;

    if (name === 'charset') {
      if (seenCharset || value.toLowerCase() !== 'utf-8') return false;
      seenCharset = true;
    }
  }
  return true;
}

/** Install the bounded JSON and URL-encoded body parsers and error mapper. */
export function installBodyParsers(server: express.Express) {
  server.post(CREDENTIAL_ENDPOINT_PATH, (request, response, next) => {
    // Node's headers map can discard additional Content-Type field lines.
    const contentTypes = request.headersDistinct['content-type'];
    if (contentTypes && contentTypes.length > 1) {
      response.status(400).json({ error: 'invalid_credential_request' });
      return;
    }
    next();
  }, express.text({
    type: 'application/json',
    limit: '32kb',
    verify(request, _response, body, encoding) {
      // Express resolves one encoding, so inspect the original header for invalid parameters or charsets.
      if (encoding !== 'utf-8' || !hasValidCredentialCharset(request.headers['content-type'] ?? '') || !isUtf8(body)) {
        throw new Error('Invalid UTF-8 JSON');
      }
    },
  }), (request, response, next) => {
    const text = request.body;
    if (typeof text !== 'string') { next(); return; }
    if (hasDuplicateJsonMembers(text)) {
      response.status(400).json({ error: 'invalid_credential_request' });
      return;
    }
    try {
      request.body = JSON.parse(text);
    } catch {
      response.status(400).json({ error: 'invalid_credential_request' });
      return;
    }
    response.locals.credentialJsonValid = true;
    next();
  });
  server.use(express.json({
    limit: '32kb',
    // Retain buffered decoding for JSON requests to the other routes.
    verify() {},
  }), express.urlencoded({
    extended: false,
    limit: '32kb',
    verify(_request, response, body, encoding) {
      // Parse the token form before qs can reinterpret delimiters or discard names.
      const form = new Map<string, string>();
      const decode = (value: string) => {
        const bytes = value.replace(/\+|%([\da-f]{2})/gi, (_match, hex: string | undefined) =>
          hex ? String.fromCharCode(Number.parseInt(hex, 16)) : ' ');
        return encoding === 'iso-8859-1' ? bytes : Buffer.from(bytes, 'latin1').toString('utf8');
      };
      for (const field of body.toString('latin1').split('&')) {
        if (!field) continue;
        const separator = field.indexOf('=');
        const name = decode(separator === -1 ? field : field.slice(0, separator));
        if (form.has(name)) return;
        form.set(name, separator === -1 ? '' : decode(field.slice(separator + 1)));
      }
      (response as express.Response).locals.tokenForm = form;
    },
  }));
  server.use(((error, request, response, _next) => {
    const status = error?.type === 'entity.too.large' ? 413 : 400;
    const isPost = request.method === 'POST';
    // RFC 6749 §5.2 applies even when body parsing fails before the token handler.
    const malformedTokenBody = status === 400 && isPost && /^\/issuer\/[^/]+\/token\/?$/i.test(request.path);
    // OpenID4VCI 1.0 §8.3.1.2 covers malformed JSON, charset, and UTF-8 failures before the issuer route.
    const malformedCredentialJson = status === 400 && isPost &&
      CREDENTIAL_ENDPOINT_PATH.test(request.path) && request.is('application/json');
    response.status(status).json({
      error: malformedTokenBody ? 'invalid_request' : malformedCredentialJson ? 'invalid_credential_request' : 'invalid_body',
    });
  }) as import('express').ErrorRequestHandler);
}

function skipWhitespace(text: string, index: number) {
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code !== 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) break;
    index++;
  }
  return index;
}

function scanStringEnd(text: string, start: number) {
  let index = start + 1;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code === 0x22) return index + 1;
    if (code === 0x5c) {
      index += 2;
      continue;
    }
    if (code < 0x20) return -1;
    index++;
  }
  return -1;
}

function decodeJsonString(text: string, start: number, end: number): string | undefined {
  const backslash = text.indexOf('\\', start + 1);
  if (backslash === -1 || backslash >= end - 1) return text.slice(start + 1, end - 1);
  try {
    const value: unknown = JSON.parse(text.slice(start, end));
    return typeof value === 'string' ? value : undefined;
  } catch {
    return undefined;
  }
}

function isPrimitiveChar(code: number) {
  return (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x2d || code === 0x2b || code === 0x2e;
}

/** Reject repeated Credential Request parameter names and repeated members within proofs. */
export function hasDuplicateJsonMembers(text: string): boolean {
  let index = skipWhitespace(text, 0);
  if (text.charCodeAt(index) !== 0x7b) return false;
  let inspectProofs = false;

  const stack: Array<{ kind: 'object'; keys: Set<string> } | { kind: 'array' }> = [];
  let state: 'value' | 'key' | 'afterValue' = 'value';

  while (index <= text.length) {
    index = skipWhitespace(text, index);
    if (state === 'value') {
      if (index >= text.length) return false;
      const code = text.charCodeAt(index);
      if (code === 0x7b) {
        index = skipWhitespace(text, index + 1);
        if (text.charCodeAt(index) === 0x7d) {
          index++;
          state = 'afterValue';
        } else {
          stack.push({ kind: 'object', keys: new Set() });
          state = 'key';
        }
      } else if (code === 0x5b) {
        index = skipWhitespace(text, index + 1);
        if (text.charCodeAt(index) === 0x5d) {
          index++;
          state = 'afterValue';
        } else {
          stack.push({ kind: 'array' });
          state = 'value';
        }
      } else if (code === 0x22) {
        const end = scanStringEnd(text, index);
        if (end === -1) return false;
        index = end;
        state = 'afterValue';
      } else {
        const start = index;
        while (index < text.length && isPrimitiveChar(text.charCodeAt(index))) index++;
        if (index === start) return false;
        state = 'afterValue';
      }
      continue;
    }

    if (state === 'key') {
      if (index >= text.length || text.charCodeAt(index) !== 0x22) return false;
      const end = scanStringEnd(text, index);
      if (end === -1) return false;
      const top = stack[stack.length - 1];
      if (!top || top.kind !== 'object') return false;
      if (stack.length === 1 || inspectProofs) {
        const key = decodeJsonString(text, index, end);
        if (key === undefined) return false;
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        // Traverse other values for structure without inspecting their member names.
        if (stack.length === 1) inspectProofs = key === 'proofs';
      }
      index = skipWhitespace(text, end);
      if (index >= text.length || text.charCodeAt(index) !== 0x3a) return false;
      index++;
      state = 'value';
      continue;
    }

    if (stack.length === 0 || index >= text.length) return false;
    const top = stack[stack.length - 1];
    const code = text.charCodeAt(index);
    if (top.kind === 'object') {
      if (code === 0x2c) {
        index++;
        state = 'key';
      } else if (code === 0x7d) {
        index++;
        stack.pop();
      } else {
        return false;
      }
    } else if (code === 0x2c) {
      index++;
      state = 'value';
    } else if (code === 0x5d) {
      index++;
      stack.pop();
    } else {
      return false;
    }
  }
  return false;
}
