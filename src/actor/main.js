import { Actor, log } from 'apify';
import { auditDomain } from '../core/audit.js';
import { validateCustomSelectors } from '../core/dkim.js';
import { normalizeDomain } from '../core/dns-resolver.js';
import { createHttpServer } from '../http/server.js';

await Actor.init();

try {
  const isStandby = process.env.APIFY_META_ORIGIN === 'STANDBY';

  if (isStandby) {
    const port = Number.parseInt(process.env.APIFY_ACTOR_STANDBY_PORT || process.env.PORT || '4321', 10);
    const server = createHttpServer({
      requireAuth: Boolean(process.env.SERVER_API_KEY || process.env.SERVER_API_KEYS),
      onCharge: async (eventName, count) => {
        if (count > 0) {
          return Actor.charge({ eventName, count });
        }
        return { chargedCount: 0, eventChargeLimitReached: false };
      },
    });

    await new Promise((resolve) => server.listen(port, '0.0.0.0', resolve));
    log.info(`Standby HTTP + MCP server listening on port ${port}`);
  } else {
    const input = (await Actor.getInput()) || {};
    const domains = Array.isArray(input.domains)
      ? input.domains.map((d) => String(d).trim()).filter(Boolean)
      : [];

    if (domains.length === 0) {
      throw new Error('Input "domains" must contain at least one domain to audit.');
    }

    const concurrency = Math.max(1, Math.min(Number(input.concurrency) || 5, 10));
    const options = {
      dkimSelectors: Array.isArray(input.dkimSelectors) ? input.dkimSelectors : [],
      sweepCommonSelectors: input.sweepCommonSelectors ?? true,
      includeFlattenedSpf: input.includeFlattenedSpf ?? true,
      checkMtaSts: input.checkMtaSts ?? true,
      checkBimi: input.checkBimi ?? true,
      timeoutMs: Number(input.timeoutMs) || 4000,
    };
    validateCustomSelectors(options.dkimSelectors);

    log.info(`Starting streaming deliverability audit for ${domains.length} domain(s) (concurrency=${concurrency})`);

    let cursor = 0;
    let budgetExhausted = false;
    // Serialize PPE charge reservations so concurrent workers never over-deliver past cap
    let chargeQueue = Promise.resolve();

    function reserveDomainCharge() {
      const ticket = chargeQueue.then(async () => {
        if (budgetExhausted) return false;
        const chargeResult = await Actor.charge({ eventName: 'domain_audit', count: 1 });
        const chargedCount = typeof chargeResult?.chargedCount === 'number' ? chargeResult.chargedCount : 1;
        if (chargeResult?.eventChargeLimitReached) {
          budgetExhausted = true;
          log.warning('Pay-per-event charge limit reached; stopping batch cleanly.');
          return chargedCount >= 1;
        }
        return true;
      });
      chargeQueue = ticket.catch(() => {});
      return ticket;
    }

    async function worker() {
      while (!budgetExhausted) {
        const idx = cursor;
        cursor += 1;
        if (idx >= domains.length) break;

        const target = domains[idx];

        // Validate domain syntax BEFORE charging: never bill for invalid user input
        let normalized;
        try {
          normalized = normalizeDomain(target);
        } catch (err) {
          await Actor.pushData({
            recordType: 'domain_audit',
            domain: target,
            auditedAt: new Date().toISOString(),
            error: err.message,
            score: 0,
            grade: 'F',
          });
          continue;
        }

        const reserved = await reserveDomainCharge();
        if (!reserved) {
          break;
        }

        let record;
        try {
          record = await auditDomain(normalized, options);
        } catch (err) {
          record = {
            recordType: 'domain_audit',
            domain: normalized,
            auditedAt: new Date().toISOString(),
            error: err.message,
            score: 0,
            grade: 'F',
          };
        }

        // Stream homogeneous domain_audit record immediately to keep RAM <= 256MB
        await Actor.pushData(record);
      }
    }

    await Promise.all(Array.from({ length: Math.min(concurrency, domains.length) }, () => worker()));
    log.info('Batch deliverability audit completed.');
    await Actor.exit();
  }
} catch (err) {
  log.error(`Actor failed: ${err.message}`);
  await Actor.fail(err.message);
}
