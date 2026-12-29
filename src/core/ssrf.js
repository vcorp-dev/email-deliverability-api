import https from 'node:https';
import net from 'node:net';

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

function inIpv4Cidr(ipInt, baseIp, prefix) {
  const baseInt = ipv4ToInt(baseIp);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

const BLOCKED_IPV4_CIDRS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function expandIpv6(ip) {
  let addr = ip.toLowerCase().split('%')[0];
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4Int = ipv4ToInt(tail);
    if (v4Int === null) return null;
    const hi = ((v4Int >>> 16) & 0xffff).toString(16);
    const lo = (v4Int & 0xffff).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const sides = addr.split('::');
  if (sides.length > 2) return null;

  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;

  const full = [...left, ...Array(missing).fill('0'), ...right];
  if (full.length !== 8) return null;

  const groups = full.map((g) => Number.parseInt(g, 16));
  if (groups.some((g) => Number.isNaN(g) || g < 0 || g > 0xffff)) return null;
  return groups;
}

/**
 * Returns true if the given IPv4 or IPv6 address is private, loopback, link-local,
 * CGNAT, multicast, metadata, or otherwise non-public.
 */
export function isPrivateOrReservedIp(ip) {
  if (typeof ip !== 'string') return true;
  const trimmed = ip.trim();
  const version = net.isIP(trimmed);
  if (version === 0) return true;

  if (version === 4) {
    const ipInt = ipv4ToInt(trimmed);
    if (ipInt === null) return true;
    return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => inIpv4Cidr(ipInt, base, prefix));
  }

  const groups = expandIpv6(trimmed);
  if (!groups) return true;

  const firstSevenZero = groups.slice(0, 7).every((g) => g === 0);
  if (firstSevenZero && (groups[7] === 0 || groups[7] === 1)) {
    return true;
  }

  const isV4Mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;
  if (isV4Mapped) {
    const a = (groups[6] >>> 8) & 0xff;
    const b = groups[6] & 0xff;
    const c = (groups[7] >>> 8) & 0xff;
    const d = groups[7] & 0xff;
    return isPrivateOrReservedIp(`${a}.${b}.${c}.${d}`);
  }

  if ((groups[0] & 0xfe00) === 0xfc00) return true;
  if ((groups[0] & 0xffc0) === 0xfe80) return true;
  if ((groups[0] & 0xff00) === 0xff00) return true;
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true;
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

  return false;
}

const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.arpa', '.home.arpa'];

export async function assertSafePublicHost(hostname, resolver) {
  const host = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
  if (!host || host === 'localhost' || net.isIP(host) !== 0) {
    const err = new Error(`SSRF blocked: non-public or IP-literal host "${host}"`);
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  if (BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))) {
    const err = new Error(`SSRF blocked: reserved hostname suffix "${host}"`);
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  const [v4, v6] = await Promise.all([resolver.resolve4(host), resolver.resolve6(host)]);
  const entries = [
    ...(v4.ok ? v4.records.map((address) => ({ address, family: 4 })) : []),
    ...(v6.ok ? v6.records.map((address) => ({ address, family: 6 })) : []),
  ];

  if (entries.length === 0) {
    const err = new Error(`Host "${host}" did not resolve to any IP address`);
    err.code = 'ENOTFOUND';
    throw err;
  }

  for (const entry of entries) {
    if (isPrivateOrReservedIp(entry.address)) {
      const err = new Error(`SSRF blocked: "${host}" resolved to private/reserved IP ${entry.address}`);
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  }

  return {
    safe: true,
    addresses: entries.map((e) => e.address),
    pinned: entries[0],
    entries,
  };
}

function pinnedHttpsGet(parsed, pinned, { timeoutMs, maxBytes }) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let req;
    const wallTimer = setTimeout(() => {
      const err = new Error(`HTTPS wall-clock timeout after ${timeoutMs}ms fetching ${parsed.hostname}`);
      err.code = 'ETIMEOUT';
      if (req) req.destroy(err);
      finish(err);
    }, timeoutMs);

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(wallTimer);
      if (err) reject(err);
      else resolve(val);
    };

    req = https.request(
      {
        protocol: 'https:',
        hostname: parsed.hostname,
        port: 443,
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        servername: parsed.hostname,
        rejectUnauthorized: true,
        headers: {
          Host: parsed.hostname,
          'User-Agent': 'email-deliverability-api/1.0 (+https://github.com/vcorp-dev/email-deliverability-api)',
          Accept: 'text/plain, */*;q=0.1',
          Connection: 'close',
        },
        lookup: (_hostname, lookupOpts, cb) => {
          const callback = typeof lookupOpts === 'function' ? lookupOpts : cb;
          const opts = typeof lookupOpts === 'object' && lookupOpts !== null ? lookupOpts : {};
          if (opts.all) {
            callback(null, [{ address: pinned.address, family: pinned.family }]);
          } else {
            callback(null, pinned.address, pinned.family);
          }
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400) {
          res.resume();
          const err = new Error(`Redirect blocked (HTTP ${status}) for ${parsed.hostname}`);
          err.code = 'SSRF_REDIRECT_BLOCKED';
          return finish(err);
        }

        if (status < 200 || status >= 300) {
          res.resume();
          const err = new Error(`HTTP ${status} fetching ${parsed.toString()}`);
          err.code = `HTTP_${status}`;
          err.status = status;
          return finish(err);
        }

        const chunks = [];
        let totalBytes = 0;
        res.on('data', (chunk) => {
          totalBytes += chunk.byteLength;
          if (totalBytes > maxBytes) {
            req.destroy();
            res.destroy();
            const err = new Error(`Response exceeded max size of ${maxBytes} bytes`);
            err.code = 'RESPONSE_TOO_LARGE';
            finish(err);
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          finish(null, {
            status,
            text: Buffer.concat(chunks).toString('utf8'),
            contentType: String(res.headers['content-type'] || ''),
            pinnedIp: pinned.address,
          });
        });
        res.on('error', (err) => finish(err));
      }
    );

    req.setTimeout(timeoutMs, () => {
      const err = new Error(`HTTPS timeout after ${timeoutMs}ms fetching ${parsed.hostname}`);
      err.code = 'ETIMEOUT';
      req.destroy(err);
      finish(err);
    });

    req.on('error', (err) => finish(err));
    req.end();
  });
}

/**
 * Fetch an HTTPS text resource with strict SSRF checks, DNS-rebinding IP pinning,
 * redirect blocking, timeout enforcement, and max byte cap.
 */
export async function safeFetchText(urlString, options = {}) {
  const { resolver, timeoutMs = 4000, maxBytes = 65536, fetchImpl } = options;

  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    const err = new Error(`Invalid URL: "${urlString}"`);
    err.code = 'INVALID_URL';
    throw err;
  }

  if (parsed.protocol !== 'https:') {
    const err = new Error(`SSRF blocked: only https:// is allowed (got ${parsed.protocol})`);
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  if (parsed.username || parsed.password) {
    const err = new Error('SSRF blocked: credentials in URL are not allowed');
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  if (parsed.port && parsed.port !== '443') {
    const err = new Error(`SSRF blocked: non-standard port ${parsed.port} is not allowed`);
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  const verified = await assertSafePublicHost(parsed.hostname, resolver);

  // Use pinned node:https socket by default so DNS rebinding cannot bypass SSRF protection.
  if (!fetchImpl) {
    return pinnedHttpsGet(parsed, verified.pinned, { timeoutMs, maxBytes });
  }

  // Test-injected fetchImpl path (still enforces redirect & byte limits after IP validation)
  const response = await fetchImpl(parsed.toString(), {
    method: 'GET',
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
    headers: {
      Host: parsed.hostname,
      'User-Agent': 'email-deliverability-api/1.0 (+https://github.com/vcorp-dev/email-deliverability-api)',
      Accept: 'text/plain, */*;q=0.1',
    },
  });

  if (response.status >= 300 && response.status < 400) {
    const err = new Error(`Redirect blocked (HTTP ${response.status}) for ${parsed.hostname}`);
    err.code = 'SSRF_REDIRECT_BLOCKED';
    throw err;
  }

  if (!response.ok) {
    const err = new Error(`HTTP ${response.status} fetching ${parsed.toString()}`);
    err.code = `HTTP_${response.status}`;
    err.status = response.status;
    throw err;
  }

  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    const err = new Error(`Response exceeded max size of ${maxBytes} bytes`);
    err.code = 'RESPONSE_TOO_LARGE';
    throw err;
  }
  return {
    status: response.status,
    text,
    contentType: response.headers?.get?.('content-type') || '',
    pinnedIp: verified.pinned.address,
  };
}
