import { createDnsResolver, normalizeDomain } from './dns-resolver.js';
import { auditSpf } from './spf.js';
import { auditDmarc } from './dmarc.js';
import { auditDkim, validateCustomSelectors } from './dkim.js';
import { auditBimi, auditMtaSts, auditMx, auditTlsRpt } from './transport.js';
import { scoreAndRecommend } from './scoring.js';
import { BadRequestError, PaymentRequiredError } from './errors.js';

export const MAX_BATCH_DOMAINS = 50;

/**
 * Run a full deterministic email deliverability & auth audit on a single domain.
 */
export async function auditDomain(rawDomain, options = {}) {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawDomain);
  const resolver = options.resolver || createDnsResolver({ timeoutMs: options.timeoutMs ?? 4000 });

  const [spf, dmarc, dkim, mx, tlsRpt] = await Promise.all([
    auditSpf(domain, resolver, {
      includeFlattenedSpf: options.includeFlattenedSpf ?? true,
      maxDepth: options.maxDepth,
    }),
    auditDmarc(domain, resolver),
    auditDkim(domain, resolver, {
      dkimSelectors: options.dkimSelectors,
      sweepCommonSelectors: options.sweepCommonSelectors ?? true,
    }),
    auditMx(domain, resolver),
    auditTlsRpt(domain, resolver),
  ]);

  const [mtaSts, bimi] = await Promise.all([
    auditMtaSts(domain, resolver, mx.records, {
      checkMtaSts: options.checkMtaSts ?? true,
      timeoutMs: options.timeoutMs ?? 4000,
      fetchImpl: options.fetchImpl,
    }),
    options.checkBimi === false
      ? Promise.resolve({
          present: false,
          valid: false,
          host: `default._bimi.${domain}`,
          record: null,
          logoUrl: null,
          authorityUrl: null,
          dmarcEligible: false,
          issues: [],
        })
      : auditBimi(domain, resolver, dmarc),
  ]);

  const { score, grade, scoreConfidence, scoreBreakdown, recommendations } = scoreAndRecommend(domain, {
    spf,
    dmarc,
    dkim,
    mx,
    mtaSts,
    tlsRpt,
    bimi,
  });

  return {
    recordType: 'domain_audit',
    domain,
    auditedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    score,
    grade,
    scoreConfidence,
    scoreBreakdown,
    spf,
    dmarc,
    dkim,
    mx,
    mtaSts,
    tlsRpt,
    bimi,
    recommendations,
  };
}

/**
 * Audit a batch of domains (1..50) with bounded concurrency and optional per-domain
 * pre-charge hook (for strict PPE budget enforcement without post-hoc over-delivery).
 */
export async function auditBatch(rawDomains, options = {}) {
  if (!Array.isArray(rawDomains) || rawDomains.length === 0) {
    throw new BadRequestError('domains must be a non-empty array');
  }
  if (rawDomains.length > MAX_BATCH_DOMAINS) {
    throw new BadRequestError(`Batch size ${rawDomains.length} exceeds maximum of ${MAX_BATCH_DOMAINS} domains`);
  }
  validateCustomSelectors(options.dkimSelectors);

  const concurrency = Math.max(1, Math.min(Number(options.concurrency) || 5, 10));
  const onDomainCharge = options.onDomainCharge || null;
  const results = [];
  let cursor = 0;
  let paymentStopped = false;
  let paymentError = null;

  async function worker() {
    while (!paymentStopped) {
      const idx = cursor;
      cursor += 1;
      if (idx >= rawDomains.length) break;

      const inputDomain = rawDomains[idx];
      // Validate domain syntax before charging so invalid inputs never consume PPE budget
      let normalized;
      try {
        normalized = normalizeDomain(inputDomain);
      } catch (err) {
        results[idx] = {
          recordType: 'domain_audit',
          domain: String(inputDomain || ''),
          auditedAt: new Date().toISOString(),
          error: err.message,
          score: 0,
          grade: 'F',
        };
        continue;
      }

      if (onDomainCharge) {
        try {
          await onDomainCharge(normalized);
        } catch (err) {
          if (err instanceof PaymentRequiredError) {
            paymentStopped = true;
            paymentError = err;
            break;
          }
          throw err;
        }
      }

      try {
        results[idx] = await auditDomain(normalized, options);
      } catch (err) {
        results[idx] = {
          recordType: 'domain_audit',
          domain: normalized,
          auditedAt: new Date().toISOString(),
          error: err.message,
          score: 0,
          grade: 'F',
        };
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, rawDomains.length) }, () => worker()));

  const completed = results.filter(Boolean);
  if (paymentError && completed.length === 0) {
    throw paymentError;
  }

  const failed = completed.filter((r) => Boolean(r.error)).length;
  return {
    count: completed.length,
    succeeded: completed.length - failed,
    failed,
    truncatedByBudget: Boolean(paymentError),
    results: completed,
  };
}
