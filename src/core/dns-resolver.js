import { Resolver } from 'node:dns/promises';
import net from 'node:net';
import { BadRequestError } from './errors.js';

const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-_]{0,61}[a-z0-9])?$/i;

/**
 * Normalize and validate a domain name.
 * Strips whitespace, protocol, path, port, and trailing dot.
 * Rejects IP literals and malformed hostnames.
 */
export function normalizeDomain(input) {
  if (typeof input !== 'string') {
    throw new BadRequestError('Domain must be a non-empty string');
  }

  let value = input.trim().toLowerCase();
  if (!value) {
    throw new BadRequestError('Domain must be a non-empty string');
  }

  // Strip optional protocol/path if user passed a URL or email address
  if (value.includes('@')) {
    value = value.split('@').pop();
  }
  value = value.replace(/^https?:\/\//i, '');
  value = value.split('/')[0].split('?')[0].split('#')[0];
  value = value.split(':')[0];
  value = value.replace(/\.+$/, '');

  if (!value || value.length > 253) {
    throw new BadRequestError(`Invalid domain length: "${input}"`);
  }

  if (net.isIP(value) !== 0) {
    throw new BadRequestError(`IP address is not a valid domain: "${input}"`);
  }

  const labels = value.split('.');
  if (labels.length < 2) {
    throw new BadRequestError(`Domain must have at least two labels: "${input}"`);
  }

  for (const label of labels) {
    if (!label || label.length > 63 || !DOMAIN_LABEL_RE.test(label)) {
      throw new BadRequestError(`Invalid domain label "${label}" in "${input}"`);
    }
  }

  return value;
}

const DNS_TYPE_MAP = {
  TXT: 16,
  MX: 15,
  A: 1,
  AAAA: 28,
  CNAME: 5,
};

function withTimeout(promise, timeoutMs, label) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`DNS timeout after ${timeoutMs}ms (${label})`);
      err.code = 'ETIMEOUT';
      reject(err);
    }, timeoutMs);
  });

  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

async function queryDoh(domain, type, timeoutMs, dohUrl) {
  const url = `${dohUrl}?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(type)}`;
  const res = await fetch(url, {
    headers: { Accept: 'application/dns-json' },
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!res.ok) {
    const err = new Error(`DoH HTTP ${res.status}`);
    err.code = 'ESERVFAIL';
    throw err;
  }

  const data = await res.json();
  // Status 3 = NXDOMAIN, 0 = NOERROR
  if (data.Status === 3) {
    return { ok: false, records: [], code: 'ENOTFOUND', isVoid: true };
  }
  if (data.Status !== 0) {
    return { ok: false, records: [], code: `DOH_STATUS_${data.Status}`, isVoid: false };
  }

  const expectedType = DNS_TYPE_MAP[type];
  const answers = (data.Answer || []).filter((a) => a.type === expectedType);
  if (answers.length === 0) {
    return { ok: false, records: [], code: 'ENODATA', isVoid: true };
  }

  if (type === 'TXT') {
    const records = answers.map((a) => {
      const raw = String(a.data || '');
      // DoH TXT answers may contain concatenated quoted chunks: "\"v=spf1 \" \"include:a\""
      const chunks = [];
      const re = /"((?:\\.|[^"\\])*)"/g;
      let match;
      while ((match = re.exec(raw)) !== null) {
        chunks.push(match[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
      }
      return chunks.length > 0 ? chunks.join('') : raw.replace(/^"|"$/g, '');
    });
    return { ok: true, records, code: 'NOERROR', isVoid: false };
  }

  if (type === 'MX') {
    const records = answers
      .map((a) => {
        const parts = String(a.data || '').trim().split(/\s+/);
        const priority = Number.parseInt(parts[0], 10);
        const exchange = (parts[1] || '').replace(/\.$/, '');
        return { priority: Number.isNaN(priority) ? 0 : priority, exchange };
      })
      .sort((a, b) => a.priority - b.priority);
    return { ok: true, records, code: 'NOERROR', isVoid: false };
  }

  const records = answers.map((a) => String(a.data || '').replace(/\.$/, ''));
  return { ok: true, records, code: 'NOERROR', isVoid: false };
}

function isVoidError(code) {
  return code === 'ENOTFOUND' || code === 'ENODATA' || code === 'NXDOMAIN';
}

function isTransientError(code) {
  return (
    code === 'ETIMEOUT' ||
    code === 'TIMEOUT' ||
    code === 'ESERVFAIL' ||
    code === 'ECONNREFUSED' ||
    code === 'EREFUSED' ||
    code === 'SERVFAIL'
  );
}

/**
 * Create a deterministic DNS resolver with strict timeouts and optional DoH fallback.
 */
export function createDnsResolver(options = {}) {
  const timeoutMs = options.timeoutMs ?? 4000;
  const useDohFallback = options.useDohFallback ?? true;
  const dohUrl = options.dohUrl ?? 'https://cloudflare-dns.com/dns-query';

  const nativeResolver = new Resolver({ timeout: Math.min(timeoutMs, 3000), tries: 1 });
  if (Array.isArray(options.servers) && options.servers.length > 0) {
    nativeResolver.setServers(options.servers);
  }

  async function runQuery(type, domain, fn) {
    try {
      const records = await withTimeout(fn(domain), timeoutMs, `${type} ${domain}`);
      if (!records || records.length === 0) {
        return { ok: false, records: [], code: 'ENODATA', isVoid: true };
      }
      return { ok: true, records, code: 'NOERROR', isVoid: false };
    } catch (err) {
      const code = err?.code || 'DNS_ERROR';
      if (isVoidError(code)) {
        return { ok: false, records: [], code, isVoid: true };
      }
      if (useDohFallback && isTransientError(code)) {
        try {
          return await queryDoh(domain, type, timeoutMs, dohUrl);
        } catch {
          return { ok: false, records: [], code, isVoid: false };
        }
      }
      return { ok: false, records: [], code, isVoid: false };
    }
  }

  return {
    async resolveTxt(domain) {
      return runQuery('TXT', domain, async (d) => {
        const chunks = await nativeResolver.resolveTxt(d);
        return chunks.map((parts) => parts.join(''));
      });
    },
    async resolveMx(domain) {
      return runQuery('MX', domain, async (d) => {
        const records = await nativeResolver.resolveMx(d);
        return records
          .map((r) => ({ priority: r.priority, exchange: r.exchange.replace(/\.$/, '') }))
          .sort((a, b) => a.priority - b.priority);
      });
    },
    async resolve4(domain) {
      return runQuery('A', domain, (d) => nativeResolver.resolve4(d));
    },
    async resolve6(domain) {
      return runQuery('AAAA', domain, (d) => nativeResolver.resolve6(d));
    },
    async resolveCname(domain) {
      return runQuery('CNAME', domain, async (d) => {
        const records = await nativeResolver.resolveCname(d);
        return records.map((r) => r.replace(/\.$/, ''));
      });
    },
  };
}
