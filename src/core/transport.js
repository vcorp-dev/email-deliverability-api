import { safeFetchText } from './ssrf.js';

function detectMailProvider(mxRecords) {
  const hosts = mxRecords.map((m) => m.exchange.toLowerCase());
  if (hosts.some((h) => h.includes('google.com') || h.includes('googlemail.com'))) return 'Google Workspace';
  if (hosts.some((h) => h.includes('mail.protection.outlook.com'))) return 'Microsoft 365';
  if (hosts.some((h) => h.includes('protonmail.ch'))) return 'Proton Mail';
  if (hosts.some((h) => h.includes('messagingengine.com'))) return 'Fastmail';
  if (hosts.some((h) => h.includes('mimecast.com'))) return 'Mimecast';
  if (hosts.some((h) => h.includes('pphosted.com'))) return 'Proofpoint';
  if (hosts.some((h) => h.includes('zoho.com') || h.includes('zoho.eu'))) return 'Zoho Mail';
  if (hosts.some((h) => h.includes('amazonses.com'))) return 'Amazon SES';
  if (hosts.some((h) => h.includes('mailgun.org'))) return 'Mailgun';
  if (hosts.some((h) => h.includes('cloudflare.net'))) return 'Cloudflare Email Routing';
  return null;
}

export async function auditMx(domain, resolver) {
  const mxRes = await resolver.resolveMx(domain);
  const issues = [];

  if (!mxRes.ok || mxRes.records.length === 0) {
    issues.push({
      code: 'mx_missing',
      severity: 'high',
      message: `No MX records found for ${domain}`,
    });
    return {
      hasMx: false,
      isNullMx: false,
      provider: null,
      records: [],
      issues,
    };
  }

  // RFC 7505 Null MX: single record with priority 0 and empty/"." exchange
  const isNullMx =
    mxRes.records.length === 1 &&
    mxRes.records[0].priority === 0 &&
    (mxRes.records[0].exchange === '' || mxRes.records[0].exchange === '.');

  if (isNullMx) {
    return {
      hasMx: true,
      isNullMx: true,
      provider: 'Null MX (RFC 7505 — does not accept mail)',
      records: mxRes.records,
      issues,
    };
  }

  return {
    hasMx: true,
    isNullMx: false,
    provider: detectMailProvider(mxRes.records),
    records: mxRes.records,
    issues,
  };
}

function parseMtaStsPolicy(text) {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const policy = { version: null, mode: null, mx: [], maxAge: null };

  for (const line of lines) {
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();

    if (key === 'version') policy.version = val;
    else if (key === 'mode') policy.mode = val.toLowerCase();
    else if (key === 'mx') policy.mx.push(val.toLowerCase());
    else if (key === 'max_age') {
      const parsed = Number.parseInt(val, 10);
      policy.maxAge = Number.isNaN(parsed) ? null : parsed;
    }
  }

  return policy;
}

function mxMatchesPattern(mxHost, pattern) {
  const h = mxHost.toLowerCase().replace(/\.$/, '');
  const p = pattern.toLowerCase().replace(/\.$/, '');
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // ".example.com"
    if (!h.endsWith(suffix)) return false;
    const prefix = h.slice(0, h.length - suffix.length);
    return prefix.length > 0 && !prefix.includes('.');
  }
  return h === p;
}

/**
 * Audit MTA-STS (_mta-sts.<domain> + https://mta-sts.<domain>/.well-known/mta-sts.txt)
 * with strict SSRF protection.
 */
export async function auditMtaSts(domain, resolver, mxRecords = [], options = {}) {
  const host = `_mta-sts.${domain}`;
  const policyUrl = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
  const issues = [];

  const txtRes = await resolver.resolveTxt(host);
  const stsTxt = txtRes.ok ? txtRes.records.find((r) => /^v=STSv1\b/i.test(r.trim())) : null;

  if (!stsTxt) {
    return {
      present: false,
      valid: false,
      dnsRecord: null,
      id: null,
      policyUrl,
      policyFetched: false,
      mode: null,
      maxAge: null,
      mxPatterns: [],
      mxMatchesPolicy: null,
      ssrfBlocked: false,
      issues: [
        {
          code: 'mta_sts_missing',
          severity: 'low',
          message: `No MTA-STS DNS record found at ${host}`,
        },
      ],
    };
  }

  const idMatch = stsTxt.match(/\bid=([a-zA-Z0-9]+)/);
  const id = idMatch ? idMatch[1] : null;
  if (!id) {
    issues.push({
      code: 'mta_sts_missing_id',
      severity: 'medium',
      message: `MTA-STS TXT record at ${host} is missing an "id=" tag`,
    });
  }

  if (options.checkMtaSts === false) {
    return {
      present: true,
      valid: Boolean(id),
      dnsRecord: stsTxt.trim(),
      id,
      policyUrl,
      policyFetched: false,
      mode: null,
      maxAge: null,
      mxPatterns: [],
      mxMatchesPolicy: null,
      ssrfBlocked: false,
      issues,
    };
  }

  try {
    const res = await safeFetchText(policyUrl, {
      resolver,
      timeoutMs: options.timeoutMs ?? 4000,
      maxBytes: 65536,
      fetchImpl: options.fetchImpl,
    });

    const policy = parseMtaStsPolicy(res.text);
    let policyValid = true;

    if (policy.version !== 'STSv1') {
      policyValid = false;
      issues.push({
        code: 'mta_sts_invalid_version',
        severity: 'high',
        message: `MTA-STS policy version must be STSv1 (got "${policy.version ?? ''}")`,
      });
    }

    if (!['enforce', 'testing', 'none'].includes(policy.mode || '')) {
      policyValid = false;
      issues.push({
        code: 'mta_sts_invalid_mode',
        severity: 'high',
        message: `Invalid MTA-STS policy mode "${policy.mode ?? ''}"`,
      });
    } else if (policy.mode === 'testing') {
      issues.push({
        code: 'mta_sts_testing_mode',
        severity: 'low',
        message: 'MTA-STS policy is in "testing" mode rather than "enforce"',
      });
    }

    if (policy.maxAge === null || policy.maxAge < 86400) {
      issues.push({
        code: 'mta_sts_low_max_age',
        severity: 'low',
        message: `MTA-STS max_age is ${policy.maxAge ?? 'missing'} (RFC 8461 recommends >= 86400 seconds)`,
      });
    }

    let mxMatchesPolicy = null;
    if (mxRecords.length > 0 && policy.mx.length > 0) {
      const unmatched = mxRecords
        .map((m) => m.exchange)
        .filter((ex) => ex && ex !== '.')
        .filter((ex) => !policy.mx.some((pat) => mxMatchesPattern(ex, pat)));
      mxMatchesPolicy = unmatched.length === 0;
      if (!mxMatchesPolicy) {
        issues.push({
          code: 'mta_sts_mx_mismatch',
          severity: 'high',
          message: `MX host(s) [${unmatched.join(', ')}] do not match MTA-STS policy mx patterns`,
        });
      }
    }

    return {
      present: true,
      valid: Boolean(id) && policyValid && mxMatchesPolicy !== false,
      dnsRecord: stsTxt.trim(),
      id,
      policyUrl,
      policyFetched: true,
      mode: policy.mode,
      maxAge: policy.maxAge,
      mxPatterns: policy.mx,
      mxMatchesPolicy,
      ssrfBlocked: false,
      issues,
    };
  } catch (err) {
    const ssrfBlocked = err?.code === 'SSRF_BLOCKED' || err?.code === 'SSRF_REDIRECT_BLOCKED';
    issues.push({
      code: ssrfBlocked ? 'mta_sts_ssrf_blocked' : 'mta_sts_policy_fetch_failed',
      severity: ssrfBlocked ? 'critical' : 'medium',
      message: err.message,
    });
    return {
      present: true,
      valid: false,
      dnsRecord: stsTxt.trim(),
      id,
      policyUrl,
      policyFetched: false,
      mode: null,
      maxAge: null,
      mxPatterns: [],
      mxMatchesPolicy: null,
      ssrfBlocked,
      issues,
    };
  }
}

/**
 * Audit TLS-RPT (_smtp._tls.<domain>) per RFC 8460.
 */
export async function auditTlsRpt(domain, resolver) {
  const host = `_smtp._tls.${domain}`;
  const txtRes = await resolver.resolveTxt(host);
  const tlsTxt = txtRes.ok ? txtRes.records.find((r) => /^v=TLSRPTv1\b/i.test(r.trim())) : null;

  if (!tlsTxt) {
    return {
      present: false,
      valid: false,
      host,
      record: null,
      rua: [],
      issues: [
        {
          code: 'tls_rpt_missing',
          severity: 'low',
          message: `No TLS-RPT record found at ${host}`,
        },
      ],
    };
  }

  const record = tlsTxt.trim();
  const ruaMatch = record.match(/\brua=([^;]+)/i);
  const rawUris = ruaMatch ? ruaMatch[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
  const validUris = rawUris.filter((u) => /^(mailto:|https:\/\/)/i.test(u));
  const issues = [];

  if (validUris.length === 0) {
    issues.push({
      code: 'tls_rpt_missing_rua',
      severity: 'medium',
      message: `TLS-RPT record at ${host} is missing a valid mailto: or https:// rua= URI`,
    });
  }

  return {
    present: true,
    valid: validUris.length > 0,
    host,
    record,
    rua: validUris,
    issues,
  };
}

/**
 * Audit BIMI (default._bimi.<domain>).
 */
export async function auditBimi(domain, resolver, dmarcResult) {
  const host = `default._bimi.${domain}`;
  const txtRes = await resolver.resolveTxt(host);
  const bimiTxt = txtRes.ok ? txtRes.records.find((r) => /^v=BIMI1\b/i.test(r.trim())) : null;

  if (!bimiTxt) {
    return {
      present: false,
      valid: false,
      host,
      record: null,
      logoUrl: null,
      authorityUrl: null,
      dmarcEligible: Boolean(
        dmarcResult?.valid &&
          (dmarcResult.policy === 'reject' || dmarcResult.policy === 'quarantine') &&
          dmarcResult.pct === 100
      ),
      issues: [],
    };
  }

  const record = bimiTxt.trim();
  const tags = {};
  for (const part of record.split(';').map((s) => s.trim()).filter(Boolean)) {
    const eq = part.indexOf('=');
    if (eq > 0) tags[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).trim();
  }

  const logoUrl = tags.l || null;
  const authorityUrl = tags.a || null;
  const issues = [];

  const dmarcEligible = Boolean(
    dmarcResult?.valid &&
      (dmarcResult.policy === 'reject' || dmarcResult.policy === 'quarantine') &&
      dmarcResult.pct === 100
  );

  if (!logoUrl) {
    issues.push({
      code: 'bimi_missing_logo',
      severity: 'medium',
      message: `BIMI record at ${host} has no logo URL (l=)`,
    });
  } else if (!/^https:\/\/.+\.svg(\?.*)?$/i.test(logoUrl)) {
    issues.push({
      code: 'bimi_invalid_logo_url',
      severity: 'medium',
      message: `BIMI logo URL "${logoUrl}" should be an HTTPS .svg (SVG Tiny-PS) URL`,
    });
  }

  if (authorityUrl && !/^https:\/\/.+\.pem(\?.*)?$/i.test(authorityUrl)) {
    issues.push({
      code: 'bimi_invalid_authority_url',
      severity: 'low',
      message: `BIMI VMC/CMC URL "${authorityUrl}" should be an HTTPS .pem URL`,
    });
  }

  if (!dmarcEligible) {
    issues.push({
      code: 'bimi_dmarc_not_enforced',
      severity: 'medium',
      message: 'BIMI requires DMARC enforcement (p=quarantine or p=reject with pct=100) to display in major inboxes',
    });
  }

  const valid = Boolean(logoUrl && /^https:\/\//i.test(logoUrl));

  return {
    present: true,
    valid,
    host,
    record,
    logoUrl,
    authorityUrl,
    dmarcEligible,
    issues,
  };
}
