import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import zlib from 'node:zlib';
import fs from 'node:fs';
import { zipSync, strToU8 } from 'fflate';

import { auditSpf } from '../src/core/spf.js';
import { auditDmarc } from '../src/core/dmarc.js';
import { auditDkim } from '../src/core/dkim.js';
import { auditMtaSts, auditMx, auditTlsRpt, auditBimi } from '../src/core/transport.js';
import { isPrivateOrReservedIp } from '../src/core/ssrf.js';
import { parseDmarcRua } from '../src/core/rua-parser.js';
import { auditDomain } from '../src/core/audit.js';
import { BadRequestError } from '../src/core/errors.js';
import { createHttpServer } from '../src/http/server.js';
import { createRateLimiter, loadApiKeyRegistry } from '../src/http/auth.js';
import { createMcpServer } from '../src/mcp/server.js';

function makeMockResolver(records = {}) {
  const txt = records.TXT || {};
  const mx = records.MX || {};
  const a = records.A || {};
  const aaaa = records.AAAA || {};

  const lookup = (map, host) => {
    const key = host.toLowerCase().replace(/\.$/, '');
    if (Object.prototype.hasOwnProperty.call(map, key) && map[key].length > 0) {
      return Promise.resolve({ ok: true, records: map[key], code: 'NOERROR', isVoid: false });
    }
    return Promise.resolve({ ok: false, records: [], code: 'ENOTFOUND', isVoid: true });
  };

  return {
    resolveTxt: (h) => lookup(txt, h),
    resolveMx: (h) => lookup(mx, h),
    resolve4: (h) => lookup(a, h),
    resolve6: (h) => lookup(aaaa, h),
  };
}

function spkiBase64FromKey(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

const SAMPLE_RUA_XML = `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>1234567890123456789</report_id>
    <date_range>
      <begin>1735344000</begin>
      <end>1735430399</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>acme.example</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>quarantine</p>
    <sp>reject</sp>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>209.85.220.41</source_ip>
      <count>150</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>acme.example</header_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>acme.example</domain>
        <selector>google</selector>
        <result>pass</result>
      </dkim>
      <spf>
        <domain>acme.example</domain>
        <result>pass</result>
      </spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.77</source_ip>
      <count>25</count>
      <policy_evaluated>
        <disposition>quarantine</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>acme.example</header_from>
      <envelope_from>spoof.bad</envelope_from>
    </identifiers>
    <auth_results>
      <spf>
        <domain>spoof.bad</domain>
        <result>softfail</result>
      </spf>
    </auth_results>
  </record>
</feedback>`;

const NAMESPACED_RUA_XML = `<?xml version="1.0" encoding="UTF-8" ?>
<dmarc:feedback xmlns:dmarc="urn:ietf:params:xml:ns:dmarc-2.0">
  <dmarc:report_metadata>
    <dmarc:org_name>microsoft.com</dmarc:org_name>
    <dmarc:email>dmarcreport@microsoft.com</dmarc:email>
    <dmarc:report_id>ns-999</dmarc:report_id>
    <dmarc:date_range>
      <dmarc:begin>1735344000</dmarc:begin>
      <dmarc:end>1735430399</dmarc:end>
    </dmarc:date_range>
  </dmarc:report_metadata>
  <dmarc:policy_published>
    <dmarc:domain>ns.example</dmarc:domain>
    <dmarc:p>reject</dmarc:p>
    <dmarc:pct>100</dmarc:pct>
  </dmarc:policy_published>
  <dmarc:record>
    <dmarc:row>
      <dmarc:source_ip>203.0.113.55</dmarc:source_ip>
      <dmarc:count>42</dmarc:count>
      <dmarc:policy_evaluated>
        <dmarc:disposition>none</dmarc:disposition>
        <dmarc:dkim>pass</dmarc:dkim>
        <dmarc:spf>pass</dmarc:spf>
      </dmarc:policy_evaluated>
    </dmarc:row>
    <dmarc:identifiers>
      <dmarc:header_from>ns.example</dmarc:header_from>
    </dmarc:identifiers>
  </dmarc:record>
</dmarc:feedback>`;

describe('SPF RFC 7208 Evaluator & Flattener', () => {
  it('evaluates nested includes, counts exact DNS lookups, and flattens CIDRs', async () => {
    const resolver = makeMockResolver({
      TXT: {
        'acme.example': ['v=spf1 include:_spf.a.example mx -all'],
        '_spf.a.example': ['v=spf1 ip4:203.0.113.0/24 ip6:2001:db8::/32 include:_spf.b.example ~all'],
        '_spf.b.example': ['v=spf1 a:mail.b.example ~all'],
      },
      MX: {
        'acme.example': [{ priority: 10, exchange: 'mx1.acme.example' }],
      },
      A: {
        'mx1.acme.example': ['198.51.100.10'],
        'mail.b.example': ['198.51.100.20'],
      },
    });

    const spf = await auditSpf('acme.example', resolver);
    assert.equal(spf.valid, true);
    assert.equal(spf.permError, false);
    assert.equal(spf.dnsLookups, 4);
    assert.equal(spf.allMechanism, '-all');
    assert.deepEqual(spf.flattened.ipv4, ['198.51.100.10', '198.51.100.20', '203.0.113.0/24']);
    assert.deepEqual(spf.flattened.ipv6, ['2001:db8::/32']);
    assert.equal(spf.flattened.safeToFlatten, true);
    assert.ok(spf.flattened.record.endsWith(' -all'));
  });

  it('handles a//64, mx//64 dual-CIDR, Null MX filtering, multi-hop redirect=, duplicate redirect=, and non-pass safeToFlatten', async () => {
    // 1. a//64 + mx//64 + Null MX filtering
    const dualResolver = makeMockResolver({
      TXT: {
        'dual.example': ['v=spf1 a//64 mx//64 -all'],
      },
      A: {
        'dual.example': ['198.51.100.1'],
        'mx1.dual.example': ['198.51.100.2'],
      },
      AAAA: {
        'dual.example': ['2001:db8:1::1'],
        'mx1.dual.example': ['2001:db8:2::1'],
      },
      MX: {
        'dual.example': [
          { priority: 0, exchange: '.' },
          { priority: 10, exchange: 'mx1.dual.example' },
        ],
      },
    });
    const dualSpf = await auditSpf('dual.example', dualResolver);
    assert.equal(dualSpf.valid, true);
    assert.deepEqual(dualSpf.flattened.ipv4, ['198.51.100.1', '198.51.100.2']);
    assert.deepEqual(dualSpf.flattened.ipv6, ['2001:db8:1::1/64', '2001:db8:2::1/64']);

    // 2. Multi-hop uppercase redirect= chain
    const redirResolver = makeMockResolver({
      TXT: {
        'start.example': ['v=spf1 redirect=HOP1.EXAMPLE'],
        'hop1.example': ['v=spf1 redirect=hop2.example'],
        'hop2.example': ['v=spf1 ip4:203.0.113.9 -all'],
      },
    });
    const redirSpf = await auditSpf('start.example', redirResolver);
    assert.equal(redirSpf.valid, true);
    assert.equal(redirSpf.dnsLookups, 2);
    assert.equal(redirSpf.allMechanism, '-all');
    assert.deepEqual(redirSpf.flattened.ipv4, ['203.0.113.9']);

    // 3. Duplicate redirect= modifier -> PermError
    const dupResolver = makeMockResolver({
      TXT: {
        'dup.example': ['v=spf1 redirect=a.example redirect=b.example'],
        'a.example': ['v=spf1 -all'],
        'b.example': ['v=spf1 -all'],
      },
    });
    const dupSpf = await auditSpf('dup.example', dupResolver);
    assert.equal(dupSpf.permError, true);
    assert.ok(dupSpf.issues.some((i) => i.code === 'spf_duplicate_modifier'));

    // 4. Non-pass qualifier disables safeToFlatten
    const negResolver = makeMockResolver({
      TXT: {
        'neg.example': ['v=spf1 -ip4:198.51.100.5 ip4:203.0.113.0/24 -all'],
      },
    });
    const negSpf = await auditSpf('neg.example', negResolver);
    assert.equal(negSpf.valid, true);
    assert.equal(negSpf.flattened.safeToFlatten, false);
  });

  it('flags >10 DNS lookups as RFC 7208 PermError', async () => {
    const txt = {
      'many.example': [
        'v=spf1 include:i1.ex include:i2.ex include:i3.ex include:i4.ex include:i5.ex include:i6.ex include:i7.ex include:i8.ex include:i9.ex include:i10.ex include:i11.ex -all',
      ],
    };
    for (let i = 1; i <= 11; i += 1) {
      txt[`i${i}.ex`] = [`v=spf1 ip4:203.0.113.${i} ~all`];
    }
    const resolver = makeMockResolver({ TXT: txt });

    const spf = await auditSpf('many.example', resolver);
    assert.equal(spf.dnsLookups, 11);
    assert.equal(spf.permError, true);
    assert.equal(spf.valid, false);
    assert.ok(spf.issues.some((i) => i.code === 'spf_lookup_limit_exceeded'));
  });

  it('detects circular SPF includes without hanging', async () => {
    const resolver = makeMockResolver({
      TXT: {
        'loop1.example': ['v=spf1 include:loop2.example -all'],
        'loop2.example': ['v=spf1 include:loop1.example -all'],
      },
    });

    const spf = await auditSpf('loop1.example', resolver);
    assert.equal(spf.hasCycle, true);
    assert.equal(spf.permError, true);
    assert.ok(spf.issues.some((i) => i.code === 'spf_circular_include'));
  });

  it('flags deprecated ptr, dangerous +all, and multiple SPF records', async () => {
    const resolver = makeMockResolver({
      TXT: {
        'bad.example': ['v=spf1 ptr +all', 'v=spf1 ip4:203.0.113.1 -all'],
      },
    });

    const spf = await auditSpf('bad.example', resolver);
    assert.equal(spf.hasDeprecatedPtr, true);
    assert.equal(spf.allMechanism, '+all');
    assert.equal(spf.permError, true);
    assert.ok(spf.issues.some((i) => i.code === 'spf_deprecated_ptr'));
    assert.ok(spf.issues.some((i) => i.code === 'spf_plus_all'));
    assert.ok(spf.issues.some((i) => i.code === 'spf_multiple_records'));
  });
});

describe('DMARC Validator', () => {
  it('validates enforced p=reject DMARC record', async () => {
    const resolver = makeMockResolver({
      TXT: {
        '_dmarc.good.example': [
          'v=DMARC1; p=reject; sp=reject; pct=100; adkim=s; aspf=s; rua=mailto:dmarc@good.example!10m; ri=86400',
        ],
      },
    });

    const dmarc = await auditDmarc('good.example', resolver);
    assert.equal(dmarc.valid, true);
    assert.equal(dmarc.policy, 'reject');
    assert.equal(dmarc.enforcementReadiness, 'enforced');
    assert.equal(dmarc.rua.length, 1);
    assert.equal(dmarc.issues.length, 0);
  });

  it('flags malformed DMARC syntax, invalid policy, pct, and rua', async () => {
    const resolver = makeMockResolver({
      TXT: {
        '_dmarc.broken.example': ['v=dmarc1; p=block; pct=150; rua=not-an-email; broken_token'],
      },
    });

    const dmarc = await auditDmarc('broken.example', resolver);
    assert.equal(dmarc.valid, false);
    assert.equal(dmarc.enforcementReadiness, 'none');
    assert.ok(dmarc.issues.some((i) => i.code === 'dmarc_invalid_version'));
    assert.ok(dmarc.issues.some((i) => i.code === 'dmarc_invalid_policy'));
    assert.ok(dmarc.issues.some((i) => i.code === 'dmarc_invalid_pct'));
    assert.ok(dmarc.issues.some((i) => i.code === 'dmarc_invalid_rua'));
    assert.ok(dmarc.issues.some((i) => i.code === 'dmarc_syntax_error'));
  });
});

describe('DKIM Selector Probe, Key Strength & Score Renormalization', () => {
  it('parses 2048-bit RSA, flags <1024-bit weak RSA, supports Ed25519, revoked keys, and caps selectors', async () => {
    const strongRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const weakRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 512 });
    const ed25519Raw = crypto.randomBytes(32).toString('base64');

    const resolver = makeMockResolver({
      TXT: {
        'google._domainkey.keys.example': [`v=DKIM1; k=rsa; p=${spkiBase64FromKey(strongRsa.publicKey)}`],
        'legacy._domainkey.keys.example': [`v=DKIM1; k=rsa; p=${spkiBase64FromKey(weakRsa.publicKey)}`],
        'ed._domainkey.keys.example': [`v=DKIM1; k=ed25519; p=${ed25519Raw}`],
        'old._domainkey.keys.example': ['v=DKIM1; k=rsa; p='],
      },
    });

    const dkim = await auditDkim('keys.example', resolver, {
      dkimSelectors: ['legacy', 'ed', 'old'],
      sweepCommonSelectors: true,
    });

    assert.equal(dkim.status, 'invalid'); // weak 512-bit key present
    assert.equal(dkim.foundCount, 4);
    assert.equal(dkim.validCount, 2);
    assert.equal(dkim.hasStrongKey, true);
    assert.equal(dkim.hasWeakKey, true);

    await assert.rejects(
      () => auditDkim('keys.example', resolver, { dkimSelectors: Array.from({ length: 21 }, (_, i) => `s${i}`) }),
      BadRequestError
    );
    await assert.rejects(
      () => auditDkim('keys.example', resolver, { dkimSelectors: ['bad selector!'] }),
      BadRequestError
    );
  });

  it('renormalizes score over 80 verifiable points when DKIM is unverified', async () => {
    const resolver = makeMockResolver({
      TXT: {
        'partial.example': ['v=spf1 ip4:203.0.113.10 ~all'],
        '_dmarc.partial.example': ['v=DMARC1; p=reject; rua=mailto:dmarc@partial.example'],
        '_mta-sts.partial.example': ['v=STSv1; id=2026122901'],
        '_smtp._tls.partial.example': ['v=TLSRPTv1; rua=mailto:tls@partial.example'],
      },
      MX: { 'partial.example': [{ priority: 10, exchange: 'mail.partial.example' }] },
      A: { 'mta-sts.partial.example': ['93.184.216.34'] },
    });

    const audit = await auditDomain('partial.example', {
      resolver,
      fetchImpl: async () =>
        new Response('version: STSv1\nmode: enforce\nmx: mail.partial.example\nmax_age: 86400\n', { status: 200 }),
    });

    assert.equal(audit.dkim.status, 'unverified');
    assert.equal(audit.scoreConfidence, 'partial');
    assert.equal(audit.scoreBreakdown.dkim, null);
    // 22 (SPF) + 30 (DMARC) + 10 (MX) + 7 (MTA-STS) + 4 (TLS-RPT) = 73 / 80 -> 91 (Grade A)
    assert.equal(audit.score, 91);
    assert.equal(audit.grade, 'A');
  });
});

describe('SSRF Guard & MTA-STS / TLS-RPT / BIMI', () => {
  it('blocks private, loopback, metadata, CGNAT, and IPv4-mapped IPv6 addresses', () => {
    for (const ip of [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.10',
      '169.254.169.254',
      '100.64.0.1',
      '::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
      'fc00::1',
      'fe80::1',
    ]) {
      assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
    }
    assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);
    assert.equal(isPrivateOrReservedIp('2606:2800:220:1:248:1893:25c8:1946'), false);
  });

  it('blocks MTA-STS fetch when mta-sts.<domain> resolves to cloud metadata IP', async () => {
    let fetchCalled = false;
    const resolver = makeMockResolver({
      TXT: { '_mta-sts.ssrf.example': ['v=STSv1; id=2026122901'] },
      A: { 'mta-sts.ssrf.example': ['169.254.169.254'] },
    });

    const res = await auditMtaSts('ssrf.example', resolver, [], {
      fetchImpl: async () => {
        fetchCalled = true;
        return new Response('version: STSv1');
      },
    });

    assert.equal(fetchCalled, false);
    assert.equal(res.ssrfBlocked, true);
    assert.equal(res.valid, false);
    assert.ok(res.issues.some((i) => i.code === 'mta_sts_ssrf_blocked'));
  });

  it('parses valid MTA-STS policy and verifies MX match', async () => {
    const resolver = makeMockResolver({
      TXT: { '_mta-sts.secure.example': ['v=STSv1; id=2026122901'] },
      A: { 'mta-sts.secure.example': ['93.184.216.34'] },
    });

    const policyBody = 'version: STSv1\nmode: enforce\nmx: *.mail.secure.example\nmax_age: 604800\n';
    const res = await auditMtaSts(
      'secure.example',
      resolver,
      [{ priority: 10, exchange: 'mx1.mail.secure.example' }],
      {
        fetchImpl: async () => new Response(policyBody, { status: 200 }),
      }
    );

    assert.equal(res.valid, true);
    assert.equal(res.mode, 'enforce');
    assert.equal(res.maxAge, 604800);
    assert.equal(res.mxMatchesPolicy, true);
  });

  it('audits MX, TLS-RPT, and BIMI records', async () => {
    const resolver = makeMockResolver({
      MX: { 'brand.example': [{ priority: 1, exchange: 'aspmx.l.google.com' }] },
      TXT: {
        '_smtp._tls.brand.example': ['v=TLSRPTv1; rua=mailto:tls@brand.example'],
        'default._bimi.brand.example': [
          'v=BIMI1; l=https://brand.example/logo.svg; a=https://brand.example/vmc.pem',
        ],
      },
    });

    const mx = await auditMx('brand.example', resolver);
    assert.equal(mx.provider, 'Google Workspace');

    const tlsRpt = await auditTlsRpt('brand.example', resolver);
    assert.equal(tlsRpt.valid, true);
    assert.deepEqual(tlsRpt.rua, ['mailto:tls@brand.example']);

    const bimi = await auditBimi('brand.example', resolver, { valid: true, policy: 'reject', pct: 100 });
    assert.equal(bimi.valid, true);
    assert.equal(bimi.dmarcEligible, true);
  });
});

describe('DMARC RUA XML, Gzip, Zip, Zip-Bomb, XXE, and Namespace Parser', () => {
  it('parses raw XML, base64 gzip, and base64 zip identically', () => {
    const fromXml = parseDmarcRua(SAMPLE_RUA_XML);
    const gzBase64 = zlib.gzipSync(Buffer.from(SAMPLE_RUA_XML, 'utf8')).toString('base64');
    const fromGz = parseDmarcRua(gzBase64);

    const zipBytes = zipSync({ 'google.com!acme.example!1735344000!1735430399.xml': strToU8(SAMPLE_RUA_XML) });
    const zipBase64 = Buffer.from(zipBytes).toString('base64');
    const fromZip = parseDmarcRua(zipBase64);

    for (const report of [fromXml, fromGz, fromZip]) {
      assert.equal(report.reportMetadata.orgName, 'google.com');
      assert.equal(report.policyPublished.domain, 'acme.example');
      assert.equal(report.summary.totalMessages, 175);
      assert.equal(report.summary.dmarcPassCount, 150);
      assert.equal(report.summary.dmarcFailCount, 25);
      assert.equal(report.summary.dmarcPassRate, 85.71);
      assert.equal(report.failingSenders.length, 1);
      assert.equal(report.failingSenders[0].sourceIp, '198.51.100.77');
    }
  });

  it('parses namespaced DMARC RUA XML cleanly', () => {
    const report = parseDmarcRua(NAMESPACED_RUA_XML);
    assert.equal(report.reportMetadata.orgName, 'microsoft.com');
    assert.equal(report.policyPublished.domain, 'ns.example');
    assert.equal(report.summary.totalMessages, 42);
    assert.equal(report.summary.dmarcPassRate, 100);
  });

  it('rejects <!DOCTYPE / <!ENTITY XXE payloads and >10MB zip bombs without OOM', () => {
    assert.throws(
      () => parseDmarcRua('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><feedback/>'),
      BadRequestError
    );

    // 11 MB of repetitive bytes compresses to ~11 KB in milliseconds
    const bombPayload = new Uint8Array(11 * 1024 * 1024);
    bombPayload.fill(65); // 'A'
    const bombZip = zipSync({ 'bomb.xml': bombPayload }, { level: 9 });
    assert.throws(() => parseDmarcRua(Buffer.from(bombZip)), BadRequestError);
  });
});

describe('HTTP REST API, /mcp StreamableHTTP, 402 Latch, Auth & Rate-Limit Hardening', () => {
  it('mounts POST /mcp StreamableHTTP, enforces 402 PPE latch across /v1/* and /mcp, and handles malformed Host', async () => {
    const strongRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const resolver = makeMockResolver({
      TXT: {
        'ok.example': ['v=spf1 ip4:203.0.113.10 -all'],
        '_dmarc.ok.example': ['v=DMARC1; p=reject; rua=mailto:dmarc@ok.example'],
        'google._domainkey.ok.example': [`v=DKIM1; k=rsa; p=${spkiBase64FromKey(strongRsa.publicKey)}`],
        '_smtp._tls.ok.example': ['v=TLSRPTv1; rua=mailto:tls@ok.example'],
      },
      MX: { 'ok.example': [{ priority: 10, exchange: 'mail.ok.example' }] },
    });

    let remainingBudget = 2;
    const charges = [];
    const server = createHttpServer({
      serverApiKey: 'sk_test_secret_123',
      defaultRpm: 50,
      resolver,
      onCharge: async (eventName, count) => {
        charges.push({ eventName, count });
        remainingBudget -= count;
        return {
          chargedCount: count,
          eventChargeLimitReached: remainingBudget <= 0,
        };
      },
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;

    try {
      // 1. Malformed Host header via raw TCP must not crash server
      const rawResponse = await new Promise((resolve, reject) => {
        const socket = net.connect(port, '127.0.0.1', () => {
          socket.write('GET /health HTTP/1.1\r\nHost: bad host:invalid\r\nConnection: close\r\n\r\n');
        });
        let data = '';
        socket.on('data', (chunk) => (data += chunk.toString('utf8')));
        socket.on('end', () => resolve(data));
        socket.on('error', reject);
      });
      assert.ok(rawResponse.startsWith('HTTP/1.1 200') || rawResponse.startsWith('HTTP/1.1 400'));

      // 2. POST /mcp StreamableHTTP initialize + tools/call (consumes budget 1 of 2)
      const mcpCallRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: 'Bearer sk_test_secret_123',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'audit_email_deliverability',
            arguments: { domain: 'ok.example', checkMtaSts: false },
          },
        }),
      });
      assert.equal(mcpCallRes.status, 200);
      const mcpText = await mcpCallRes.text();
      assert.ok(mcpText.includes('ok.example'));

      // 3. POST /v1/audit/domain (consumes budget 2 of 2 -> triggers latch!)
      const auditRes = await fetch(`${base}/v1/audit/domain`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer sk_test_secret_123' },
        body: JSON.stringify({ domain: 'ok.example', checkMtaSts: false }),
      });
      assert.equal(auditRes.status, 200);

      // 4. Subsequent /v1/audit/domain AND /mcp MUST immediately return 402!
      const blockedRest = await fetch(`${base}/v1/audit/domain`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer sk_test_secret_123' },
        body: JSON.stringify({ domain: 'ok.example', checkMtaSts: false }),
      });
      assert.equal(blockedRest.status, 402);

      const blockedMcp = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: 'Bearer sk_test_secret_123',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      });
      assert.equal(blockedMcp.status, 402);

      assert.equal(charges.length, 2);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('rejects POST /v1/audit/batch with invalid dkimSelectors as 400 with 0 charges', async () => {
    const resolver = makeMockResolver({
      TXT: { 'ok.example': ['v=spf1 -all'] },
    });
    const charges = [];
    const server = createHttpServer({
      serverApiKey: 'sk_batch_guard',
      resolver,
      onCharge: async (eventName, count) => {
        charges.push({ eventName, count });
        return { chargedCount: count, eventChargeLimitReached: false };
      },
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    try {
      const res = await fetch(`http://127.0.0.1:${port}/v1/audit/batch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer sk_batch_guard' },
        body: JSON.stringify({
          domains: ['ok.example'],
          dkimSelectors: ['bad selector!'],
        }),
      });
      assert.equal(res.status, 400);
      assert.equal(charges.length, 0);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('ignores X-Forwarded-For unless trustProxy=true, caps rate-limiter LRU buckets, and fails closed in production', () => {
    // 1. X-Forwarded-For ignored by default
    const registry = loadApiKeyRegistry({ requireAuth: false, trustProxy: false });
    const reqA = { headers: { 'x-forwarded-for': '1.1.1.1' }, socket: { remoteAddress: '127.0.0.1' } };
    const reqB = { headers: { 'x-forwarded-for': '2.2.2.2' }, socket: { remoteAddress: '127.0.0.1' } };
    assert.equal(registry.authenticate(reqA).tenant, 'anon:127.0.0.1');
    assert.equal(registry.authenticate(reqB).tenant, 'anon:127.0.0.1');

    // 2. Hard LRU eviction cap on rate limiter buckets
    const limiter = createRateLimiter({ maxBuckets: 3 });
    limiter.check('t1', 10);
    limiter.check('t2', 10);
    limiter.check('t3', 10);
    limiter.check('t4', 10);
    limiter.check('t5', 10);
    assert.equal(limiter.size, 3);

    // 3. Standalone production fail-closed when no keys configured
    const prodRegistry = loadApiKeyRegistry({ nodeEnv: 'production', serverApiKey: '', serverApiKeys: '' });
    assert.equal(prodRegistry.failClosed, true);
    assert.equal(prodRegistry.authenticate({ headers: {} }).authorized, false);
  });

  it('validates MCP server factory, server.json <= 100 char description, and @vcorp-dev namespace', () => {
    const mcp = createMcpServer();
    assert.ok(mcp);

    const serverJson = JSON.parse(fs.readFileSync(new URL('../server.json', import.meta.url), 'utf8'));
    const pkgJson = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

    assert.ok(serverJson.description.length <= 100, `server.json description is ${serverJson.description.length} chars`);
    assert.equal(pkgJson.name, '@vcorp-dev/email-deliverability-api');
    assert.equal(serverJson.name, pkgJson.mcpName);
    assert.equal(serverJson.packages[0].identifier, pkgJson.name);
    assert.equal(serverJson.remotes[0].url, 'https://grant-mckinsey--email-deliverability-audit.apify.actor/mcp');
  });
});
