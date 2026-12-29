import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { auditBatch, auditDomain, MAX_BATCH_DOMAINS } from '../core/audit.js';
import { BadRequestError, PaymentRequiredError } from '../core/errors.js';
import { parseDmarcRua } from '../core/rua-parser.js';
import { createMcpServer } from '../mcp/server.js';
import { createRateLimiter, loadApiKeyRegistry } from './auth.js';

const VERSION = '1.0.0';
const MAX_JSON_BYTES = 128 * 1024;
const MAX_RUA_BYTES = 2 * 1024 * 1024;

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  if (res.headersSent) return;
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

async function readRawBody(req, maxBytes) {
  const chunks = [];
  let total = 0;

  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      const err = new Error(`Request body exceeds limit of ${maxBytes} bytes`);
      err.statusCode = 413;
      err.code = 'payload_too_large';
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readJsonBody(req, maxBytes = MAX_JSON_BYTES) {
  const buf = await readRawBody(req, maxBytes);
  const text = buf.toString('utf8').trim();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new BadRequestError('Malformed JSON request body');
  }
}

function parseRequestPathname(req) {
  try {
    const url = new URL(req.url || '/', 'http://localhost');
    return url.pathname;
  } catch {
    throw new BadRequestError('Malformed request URL');
  }
}

export function createHttpServer(options = {}) {
  const auth = loadApiKeyRegistry(options);
  const rateLimiter = createRateLimiter({
    windowMs: options.rateLimitWindowMs ?? 60_000,
    maxBuckets: options.maxRateLimitBuckets ?? 5000,
  });
  const rawOnCharge = options.onCharge || null;
  const auditDefaults = {
    resolver: options.resolver,
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs ?? 4000,
  };

  // PPE charge limit latch (serialized via chargeChain so concurrent requests never race past budget)
  let chargeLimitReached = false;
  let chargeChain = Promise.resolve();

  function chargeWithLatch(eventName, count = 1) {
    if (!rawOnCharge || count <= 0) return Promise.resolve({ chargedCount: count, eventChargeLimitReached: false });
    if (chargeLimitReached) {
      return Promise.reject(new PaymentRequiredError('Pay-per-event charge limit reached'));
    }

    const next = chargeChain.then(async () => {
      if (chargeLimitReached) {
        throw new PaymentRequiredError('Pay-per-event charge limit reached');
      }
      const res = await rawOnCharge(eventName, count);
      const chargedCount = typeof res?.chargedCount === 'number' ? res.chargedCount : count;
      const limitHit = Boolean(res?.eventChargeLimitReached) || chargedCount < count;
      if (limitHit) {
        chargeLimitReached = true;
        if (chargedCount < count) {
          throw new PaymentRequiredError('Pay-per-event charge limit reached');
        }
      }
      return res;
    });

    // Keep chain alive even if one charge throws
    chargeChain = next.catch(() => {});
    return next;
  }

  const server = http.createServer(async (req, res) => {
    let rateHeaders = {};
    try {
      const method = (req.method || 'GET').toUpperCase();
      const pathname = parseRequestPathname(req);

      // Apify Standby readiness probe or health check
      if (
        (method === 'GET' && pathname === '/health') ||
        (method === 'GET' && pathname === '/' && req.headers['x-apify-container-server-readiness-probe'])
      ) {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'email-deliverability-api',
          version: VERSION,
          timestamp: new Date().toISOString(),
        });
      }

      // Auth guard
      const authResult = auth.authenticate(req);
      if (!authResult.authorized) {
        return sendJson(res, 401, { error: 'unauthorized', message: authResult.error });
      }

      // Rate limit
      const rate = rateLimiter.check(authResult.tenant, authResult.rpm);
      rateHeaders = {
        'X-RateLimit-Limit': String(rate.limit),
        'X-RateLimit-Remaining': String(rate.remaining),
        'X-RateLimit-Reset': String(rate.resetSec),
      };
      if (!rate.allowed) {
        return sendJson(
          res,
          429,
          { error: 'rate_limit_exceeded', message: `Rate limit of ${rate.limit} req/min exceeded` },
          { ...rateHeaders, 'Retry-After': String(rate.resetSec) }
        );
      }

      // Immediate 402 latch on /v1/* and /mcp once PPE budget is exhausted
      if (chargeLimitReached && (pathname.startsWith('/v1/') || pathname === '/mcp')) {
        return sendJson(
          res,
          402,
          { error: 'payment_required', message: 'Pay-per-event charge limit reached' },
          rateHeaders
        );
      }

      // Stateless MCP Streamable HTTP endpoint (mounted at /mcp for Apify webServerMcpPath)
      if (pathname === '/mcp') {
        if (method !== 'POST') {
          return sendJson(
            res,
            405,
            { error: 'method_not_allowed', message: 'Use POST /mcp for stateless Streamable HTTP MCP requests' },
            { ...rateHeaders, Allow: 'POST' }
          );
        }

        const parsedBody = await readJsonBody(req, MAX_RUA_BYTES);
        const mcpServer = createMcpServer({
          ...auditDefaults,
          onCharge: chargeWithLatch,
        });
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
        });

        res.on('close', () => {
          transport.close().catch(() => {});
          mcpServer.close().catch(() => {});
        });

        await mcpServer.connect(transport);
        await transport.handleRequest(req, res, parsedBody);
        return;
      }

      if (method === 'POST' && pathname === '/v1/audit/domain') {
        const body = await readJsonBody(req, MAX_JSON_BYTES);
        if (!body.domain || typeof body.domain !== 'string') {
          throw new BadRequestError('Field "domain" (string) is required');
        }

        const result = await auditDomain(body.domain, {
          ...auditDefaults,
          dkimSelectors: body.dkimSelectors,
          sweepCommonSelectors: body.sweepCommonSelectors,
          includeFlattenedSpf: body.includeFlattenedSpf,
          checkMtaSts: body.checkMtaSts,
          checkBimi: body.checkBimi,
        });

        await chargeWithLatch('domain_audit', 1);
        return sendJson(res, 200, result, rateHeaders);
      }

      if (method === 'POST' && pathname === '/v1/audit/batch') {
        const body = await readJsonBody(req, MAX_JSON_BYTES);
        if (!Array.isArray(body.domains) || body.domains.length === 0) {
          throw new BadRequestError(`Field "domains" must be a non-empty array (max ${MAX_BATCH_DOMAINS})`);
        }
        if (body.domains.length > MAX_BATCH_DOMAINS) {
          throw new BadRequestError(`Maximum batch size is ${MAX_BATCH_DOMAINS} domains`);
        }

        const batchResult = await auditBatch(body.domains, {
          ...auditDefaults,
          dkimSelectors: body.dkimSelectors,
          sweepCommonSelectors: body.sweepCommonSelectors,
          includeFlattenedSpf: body.includeFlattenedSpf,
          checkMtaSts: body.checkMtaSts,
          checkBimi: body.checkBimi,
          concurrency: body.concurrency,
          onDomainCharge: rawOnCharge ? () => chargeWithLatch('domain_audit', 1) : null,
        });

        return sendJson(res, 200, batchResult, rateHeaders);
      }

      if (method === 'POST' && pathname === '/v1/dmarc/parse-rua') {
        const contentType = String(req.headers['content-type'] || '').toLowerCase();
        let content;
        let encoding = 'auto';

        if (contentType.includes('xml') || contentType.includes('text/plain')) {
          const buf = await readRawBody(req, MAX_RUA_BYTES);
          content = buf.toString('utf8');
          encoding = 'xml';
        } else if (contentType.includes('gzip') || contentType.includes('zip') || contentType.includes('octet-stream')) {
          content = await readRawBody(req, MAX_RUA_BYTES);
        } else {
          const body = await readJsonBody(req, MAX_RUA_BYTES);
          content = body.content;
          encoding = body.encoding || 'auto';
        }

        const parsed = parseDmarcRua(content, { encoding });
        await chargeWithLatch('rua_parse', 1);
        return sendJson(res, 200, parsed, rateHeaders);
      }

      return sendJson(res, 404, { error: 'not_found', message: `No route for ${method} ${pathname}` }, rateHeaders);
    } catch (err) {
      if (err instanceof PaymentRequiredError) {
        return sendJson(res, 402, { error: 'payment_required', message: err.message }, rateHeaders);
      }
      if (err instanceof BadRequestError) {
        return sendJson(res, 400, { error: 'bad_request', message: err.message }, rateHeaders);
      }
      const status = typeof err?.statusCode === 'number' ? err.statusCode : 500;
      const code = err?.code || (status === 413 ? 'payload_too_large' : 'internal_error');
      return sendJson(res, status, { error: code, message: err?.message || 'Internal server error' }, rateHeaders);
    }
  });

  // HTTP hardening timeouts against slowloris / hanging sockets
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  return server;
}

// Run directly via `node src/http/server.js`
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number.parseInt(process.env.PORT || '3000', 10);
  const host = process.env.HOST || '0.0.0.0';
  const server = createHttpServer();
  server.listen(port, host, () => {
    console.error(`[email-deliverability-api] HTTP server listening on http://${host}:${port}`);
  });
}
