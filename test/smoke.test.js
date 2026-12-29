import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { auditDomain } from '../src/core/audit.js';

describe('Live DNS Smoke Test (google.com & stripe.com)', () => {
  it('audits google.com and stripe.com via live DNS + IP-pinned HTTPS MTA-STS', async () => {
    const [google, stripe] = await Promise.all([
      auditDomain('google.com', { timeoutMs: 5000 }),
      auditDomain('stripe.com', { timeoutMs: 5000 }),
    ]);

    console.log(
      JSON.stringify(
        {
          google: {
            domain: google.domain,
            score: google.score,
            grade: google.grade,
            scoreConfidence: google.scoreConfidence,
            spfLookups: google.spf.dnsLookups,
            spfAll: google.spf.allMechanism,
            spfFlattenedCidrs: google.spf.flattened?.totalCidrs ?? 0,
            dmarcPolicy: google.dmarc.policy,
            dkimStatus: google.dkim.status,
            mxProvider: google.mx.provider,
            mtaStsMode: google.mtaSts.mode,
            mtaStsMxMatches: google.mtaSts.mxMatchesPolicy,
            tlsRptPresent: google.tlsRpt.present,
            bimiPresent: google.bimi.present,
            durationMs: google.durationMs,
          },
          stripe: {
            domain: stripe.domain,
            score: stripe.score,
            grade: stripe.grade,
            scoreConfidence: stripe.scoreConfidence,
            spfLookups: stripe.spf.dnsLookups,
            spfAll: stripe.spf.allMechanism,
            spfFlattenedCidrs: stripe.spf.flattened?.totalCidrs ?? 0,
            dmarcPolicy: stripe.dmarc.policy,
            dkimStatus: stripe.dkim.status,
            mxProvider: stripe.mx.provider,
            mtaStsMode: stripe.mtaSts.mode,
            tlsRptPresent: stripe.tlsRpt.present,
            bimiPresent: stripe.bimi.present,
            durationMs: stripe.durationMs,
          },
        },
        null,
        2
      )
    );

    assert.equal(google.domain, 'google.com');
    assert.equal(google.spf.present, true);
    assert.equal(google.spf.valid, true);
    assert.ok(google.spf.dnsLookups >= 1 && google.spf.dnsLookups <= 10);
    assert.ok(google.spf.flattened.totalCidrs > 0);
    assert.equal(google.dmarc.present, true);
    assert.equal(google.dmarc.policy, 'reject');
    assert.equal(google.mtaSts.valid, true);
    assert.equal(google.mtaSts.mode, 'enforce');
    assert.equal(google.mx.hasMx, true);
    assert.ok(google.score >= 85, `Expected google.com score >= 85, got ${google.score}`);

    assert.equal(stripe.domain, 'stripe.com');
    assert.equal(stripe.spf.present, true);
    assert.equal(stripe.dmarc.present, true);
    assert.equal(stripe.dmarc.policy, 'reject');
    assert.equal(stripe.mx.hasMx, true);
    assert.ok(stripe.score >= 75);
  });
});
