import crypto from 'node:crypto';

function timingSafeMatch(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Parse API keys from options/env:
 * - SERVER_API_KEY: single master key
 * - SERVER_API_KEYS: JSON object {"key": {"tenant":"acme","rpm":120}} or CSV "tenant1:key1,key2"
 * - Fails closed in standalone production mode unless ALLOW_UNAUTHENTICATED=true or keys are set.
 * - Ignores X-Forwarded-For unless trustProxy: true.
 */
export function loadApiKeyRegistry(options = {}) {
  const singleKey = options.serverApiKey ?? process.env.SERVER_API_KEY ?? '';
  const multiRaw = options.serverApiKeys ?? process.env.SERVER_API_KEYS ?? '';
  const defaultRpm = Number.parseInt(options.defaultRpm ?? process.env.RATE_LIMIT_RPM ?? '60', 10) || 60;
  const trustProxy = options.trustProxy ?? process.env.TRUST_PROXY === 'true';
  const allowUnauthenticated =
    options.allowUnauthenticated ?? process.env.ALLOW_UNAUTHENTICATED === 'true';
  const isStandby = process.env.APIFY_META_ORIGIN === 'STANDBY';
  const isProduction = (options.nodeEnv ?? process.env.NODE_ENV) === 'production';

  const entries = [];

  if (singleKey && String(singleKey).trim()) {
    entries.push({ key: String(singleKey).trim(), tenant: 'default', rpm: defaultRpm });
  }

  if (typeof multiRaw === 'object' && multiRaw !== null) {
    for (const [key, meta] of Object.entries(multiRaw)) {
      if (!key) continue;
      entries.push({
        key,
        tenant: meta?.tenant || 'tenant',
        rpm: Number(meta?.rpm) || defaultRpm,
      });
    }
  } else if (typeof multiRaw === 'string' && multiRaw.trim()) {
    const trimmed = multiRaw.trim();
    if (trimmed.startsWith('{')) {
      const parsed = JSON.parse(trimmed);
      for (const [key, meta] of Object.entries(parsed)) {
        if (!key) continue;
        entries.push({
          key,
          tenant: typeof meta === 'string' ? meta : meta?.tenant || 'tenant',
          rpm: typeof meta === 'object' && meta?.rpm ? Number(meta.rpm) : defaultRpm,
        });
      }
    } else {
      for (const item of trimmed.split(',').map((s) => s.trim()).filter(Boolean)) {
        const colonIdx = item.indexOf(':');
        if (colonIdx > 0) {
          entries.push({
            tenant: item.slice(0, colonIdx).trim(),
            key: item.slice(colonIdx + 1).trim(),
            rpm: defaultRpm,
          });
        } else {
          entries.push({ tenant: 'tenant', key: item, rpm: defaultRpm });
        }
      }
    }
  }

  // Fail-closed in standalone production mode unless ALLOW_UNAUTHENTICATED=true
  const failClosed = isProduction && !isStandby && entries.length === 0 && !allowUnauthenticated;
  const requireAuth = options.requireAuth ?? (entries.length > 0 || failClosed);

  return {
    requireAuth,
    failClosed,
    defaultRpm,
    trustProxy,
    authenticate(req) {
      if (!requireAuth) {
        const forwarded = trustProxy
          ? String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()
          : '';
        const ip = forwarded || req.socket?.remoteAddress || 'local';
        return { authorized: true, tenant: `anon:${ip}`, rpm: defaultRpm };
      }

      if (failClosed) {
        return {
          authorized: false,
          error:
            'Server authentication is misconfigured (production mode requires SERVER_API_KEY, SERVER_API_KEYS, or ALLOW_UNAUTHENTICATED=true)',
        };
      }

      const authHeader = req.headers.authorization || '';
      const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
      const headerKey = (req.headers['x-api-key'] || '').toString().trim();
      const candidate = bearer || headerKey;

      if (!candidate) {
        return { authorized: false, error: 'Missing API key (provide Authorization: Bearer <key> or X-API-Key)' };
      }

      for (const entry of entries) {
        if (timingSafeMatch(candidate, entry.key)) {
          return { authorized: true, tenant: entry.tenant, rpm: entry.rpm };
        }
      }

      return { authorized: false, error: 'Invalid API key' };
    },
  };
}

/**
 * In-memory sliding-window rate limiter with strict LRU eviction cap to prevent memory DoS.
 */
export function createRateLimiter(options = {}) {
  const windowMs = options.windowMs ?? 60_000;
  const maxBuckets = options.maxBuckets ?? 5000;
  const buckets = new Map();

  return {
    get size() {
      return buckets.size;
    },
    check(tenantKey, limitRpm) {
      const now = Date.now();
      const cutoff = now - windowMs;
      let timestamps = buckets.get(tenantKey) || [];
      timestamps = timestamps.filter((ts) => ts > cutoff);

      // Refresh LRU position on access
      if (buckets.has(tenantKey)) {
        buckets.delete(tenantKey);
      } else if (buckets.size >= maxBuckets) {
        // Evict least-recently-used key immediately
        const oldestKey = buckets.keys().next().value;
        if (oldestKey !== undefined) buckets.delete(oldestKey);
      }

      if (timestamps.length >= limitRpm) {
        const oldest = timestamps[0];
        const resetSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
        buckets.set(tenantKey, timestamps);
        return {
          allowed: false,
          limit: limitRpm,
          remaining: 0,
          resetSec,
        };
      }

      timestamps.push(now);
      buckets.set(tenantKey, timestamps);

      return {
        allowed: true,
        limit: limitRpm,
        remaining: Math.max(0, limitRpm - timestamps.length),
        resetSec: Math.ceil(windowMs / 1000),
      };
    },
  };
}
