function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}

function gradeFromScore(score) {
  if (score >= 95) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

/**
 * Compute deterministic 0-100 deliverability score and exact DNS fix recommendations.
 *
 * When DKIM is `unverified` (no selector matched the probe list and no invalid/weak key
 * was observed), re-normalizes over the 80 verifiable points (`scoreConfidence: 'partial'`)
 * rather than docking 20 points for an unknown custom selector.
 */
export function scoreAndRecommend(domain, results) {
  const { spf, dmarc, dkim, mx, mtaSts, tlsRpt, bimi } = results;
  const breakdown = {
    spf: 0,
    dmarc: 0,
    dkim: null,
    mx: 0,
    mtaSts: 0,
    tlsRpt: 0,
    bimi: 0,
  };
  const recommendations = [];

  // 1. SPF (25 points)
  if (!spf.present) {
    recommendations.push({
      id: 'add_spf',
      severity: 'critical',
      category: 'spf',
      title: 'Publish an SPF TXT record',
      detail: 'No v=spf1 record was found. Receivers cannot verify authorized sending IPs.',
      dnsRecord: {
        type: 'TXT',
        host: domain,
        value: 'v=spf1 include:_spf.google.com ~all',
      },
    });
  } else if (spf.permError) {
    breakdown.spf = 2;
    if (spf.dnsLookups > spf.maxDnsLookups) {
      recommendations.push({
        id: 'flatten_spf_lookups',
        severity: 'critical',
        category: 'spf',
        title: `Reduce SPF DNS lookups from ${spf.dnsLookups} to <= ${spf.maxDnsLookups}`,
        detail:
          'SPF exceeds RFC 7208 10-lookup limit and fails with PermError. Remove unused includes or deploy the flattened IP list.',
        ...(spf.flattened?.safeToFlatten
          ? {
              dnsRecord: {
                type: 'TXT',
                host: domain,
                value: spf.flattened.record,
              },
            }
          : {}),
      });
    }
    if (spf.hasCycle) {
      recommendations.push({
        id: 'fix_spf_cycle',
        severity: 'critical',
        category: 'spf',
        title: 'Break circular SPF include/redirect loop',
        detail: 'Remove the recursive self-reference causing RFC 7208 PermError.',
      });
    }
    if (spf.issues.some((i) => i.code === 'spf_multiple_records')) {
      recommendations.push({
        id: 'merge_spf_records',
        severity: 'critical',
        category: 'spf',
        title: 'Merge multiple SPF TXT records into one',
        detail: 'RFC 7208 allows only a single v=spf1 TXT record per domain.',
      });
    }
  } else {
    let spfPts = 15;
    if (spf.allMechanism === '-all') spfPts += 10;
    else if (spf.allMechanism === '~all') spfPts += 7;
    else if (spf.allMechanism === '+all') {
      spfPts = 0;
      recommendations.push({
        id: 'fix_spf_plus_all',
        severity: 'critical',
        category: 'spf',
        title: 'Replace "+all" with "~all" or "-all"',
        detail: '"+all" authorizes every IP on the internet to send mail as your domain.',
        dnsRecord: {
          type: 'TXT',
          host: domain,
          value: spf.record.replace(/\+all\b/i, '~all'),
        },
      });
    } else {
      recommendations.push({
        id: 'tighten_spf_all',
        severity: 'medium',
        category: 'spf',
        title: 'Add terminal "-all" or "~all" mechanism to SPF',
        detail: 'Explicitly reject or softfail unauthorized senders at the end of your SPF record.',
        dnsRecord: {
          type: 'TXT',
          host: domain,
          value: `${spf.record.replace(/\s+\?all\b/i, '')} ~all`,
        },
      });
    }

    if (spf.hasDeprecatedPtr) {
      spfPts -= 3;
      recommendations.push({
        id: 'remove_spf_ptr',
        severity: 'medium',
        category: 'spf',
        title: 'Remove deprecated "ptr" mechanism from SPF',
        detail: 'RFC 7208 §5.5 deprecates ptr because it is slow, unreliable, and wastes DNS lookups.',
      });
    }
    if (spf.voidLookups > 2) {
      spfPts -= 3;
      recommendations.push({
        id: 'fix_spf_void_lookups',
        severity: 'high',
        category: 'spf',
        title: `Eliminate ${spf.voidLookups} void SPF DNS lookups`,
        detail: 'Remove dead or non-existent include/a/mx targets to stay within the RFC 7208 limit of 2 void lookups.',
      });
    }
    breakdown.spf = clamp(spfPts, 0, 25);
  }

  // 2. DMARC (30 points)
  if (!dmarc.present) {
    recommendations.push({
      id: 'add_dmarc',
      severity: 'critical',
      category: 'dmarc',
      title: 'Publish a DMARC TXT record',
      detail: 'Start with p=none and rua reporting to monitor senders before advancing to quarantine/reject.',
      dnsRecord: {
        type: 'TXT',
        host: `_dmarc.${domain}`,
        value: `v=DMARC1; p=none; rua=mailto:dmarc@${domain}; adkim=r; aspf=r; pct=100`,
      },
    });
  } else if (!dmarc.valid) {
    breakdown.dmarc = 3;
    recommendations.push({
      id: 'fix_dmarc_syntax',
      severity: 'critical',
      category: 'dmarc',
      title: 'Fix invalid DMARC TXT record syntax',
      detail: dmarc.issues.map((i) => i.message).join('; '),
      dnsRecord: {
        type: 'TXT',
        host: `_dmarc.${domain}`,
        value: `v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}; pct=100`,
      },
    });
  } else {
    let dmarcPts = 10;
    if (dmarc.policy === 'reject') dmarcPts += 15;
    else if (dmarc.policy === 'quarantine') dmarcPts += 10;
    else if (dmarc.policy === 'none') {
      dmarcPts += 3;
      recommendations.push({
        id: 'upgrade_dmarc_policy',
        severity: 'high',
        category: 'dmarc',
        title: 'Upgrade DMARC policy from p=none to p=quarantine or p=reject',
        detail: 'p=none only monitors traffic and does not stop spoofing or phishing.',
        dnsRecord: {
          type: 'TXT',
          host: `_dmarc.${domain}`,
          value: dmarc.record.replace(/\bp=none\b/i, 'p=quarantine'),
        },
      });
    }

    if ((dmarc.policy === 'quarantine' || dmarc.policy === 'reject') && dmarc.pct < 100) {
      dmarcPts -= 4;
      recommendations.push({
        id: 'increase_dmarc_pct',
        severity: 'medium',
        category: 'dmarc',
        title: `Raise DMARC pct from ${dmarc.pct} to 100`,
        detail: 'Full pct=100 enforcement is required for complete spoofing protection and BIMI eligibility.',
      });
    }

    if (dmarc.rua.length > 0) {
      dmarcPts += 5;
    } else {
      recommendations.push({
        id: 'add_dmarc_rua',
        severity: 'medium',
        category: 'dmarc',
        title: 'Add rua= aggregate reporting URI to DMARC',
        detail: 'Configure rua=mailto:... to receive daily XML authentication reports from receivers.',
        dnsRecord: {
          type: 'TXT',
          host: `_dmarc.${domain}`,
          value: `${dmarc.record.replace(/;\s*$/, '')}; rua=mailto:dmarc@${domain}`,
        },
      });
    }
    breakdown.dmarc = clamp(dmarcPts, 0, 30);
  }

  // 3. DKIM (20 points when verified or invalid; re-normalized over 80 pts when unverified)
  let scoreConfidence = 'full';
  let maxPossiblePoints = 100;

  if (dkim.status === 'verified') {
    breakdown.dkim = dkim.hasStrongKey ? 20 : 18;
  } else if (dkim.status === 'invalid') {
    let dkimPts = dkim.validCount > 0 ? (dkim.hasStrongKey ? 20 : 18) : 0;
    if (dkim.hasWeakKey) dkimPts -= 15;
    breakdown.dkim = clamp(dkimPts, 0, 20);

    if (dkim.hasWeakKey) {
      recommendations.push({
        id: 'rotate_weak_dkim_key',
        severity: 'critical',
        category: 'dkim',
        title: 'Rotate weak (< 1024-bit) DKIM RSA key immediately',
        detail: 'Keys under 1024 bits can be factored and are rejected by major mailbox providers. Rotate to 2048-bit RSA.',
      });
    } else {
      recommendations.push({
        id: 'fix_invalid_dkim_key',
        severity: 'critical',
        category: 'dkim',
        title: 'Replace invalid or revoked DKIM selector record',
        detail: 'Probed DKIM selector exists in DNS but has an empty (revoked) or unparseable public key.',
      });
    }
  } else {
    // status === 'unverified': no selector matched our probe list
    scoreConfidence = 'partial';
    maxPossiblePoints = 80;
    breakdown.dkim = null;
    recommendations.push({
      id: 'verify_dkim_selector',
      severity: 'low',
      category: 'dkim',
      title: 'Provide your custom DKIM selector to verify signing key strength',
      detail:
        'None of the probed DKIM selectors existed in DNS. Pass custom dkimSelectors (from a sent email DKIM-Signature s= tag) for full 100-point verification.',
    });
  }

  // 4. MX (10 points)
  if (mx.hasMx) {
    breakdown.mx = 10;
  } else {
    recommendations.push({
      id: 'add_mx_or_null_mx',
      severity: 'high',
      category: 'mx',
      title: 'Publish MX records (or RFC 7505 Null MX "0 ." if non-receiving)',
      detail: 'Missing MX records break bounce handling and lower sender reputation.',
    });
  }

  // 5. MTA-STS (7 points)
  if (mtaSts.present && mtaSts.valid) {
    breakdown.mtaSts = mtaSts.mode === 'enforce' ? 7 : mtaSts.mode === 'testing' ? 5 : 4;
  } else if (!mtaSts.present) {
    recommendations.push({
      id: 'add_mta_sts',
      severity: 'low',
      category: 'mta-sts',
      title: 'Configure MTA-STS to enforce inbound SMTP TLS',
      detail: 'Publish _mta-sts TXT and host https://mta-sts.<domain>/.well-known/mta-sts.txt.',
      dnsRecord: {
        type: 'TXT',
        host: `_mta-sts.${domain}`,
        value: `v=STSv1; id=${new Date().toISOString().slice(0, 10).replace(/-/g, '')}01`,
      },
    });
  }

  // 6. TLS-RPT (4 points)
  if (tlsRpt.present && tlsRpt.valid) {
    breakdown.tlsRpt = 4;
  } else if (!tlsRpt.present) {
    recommendations.push({
      id: 'add_tls_rpt',
      severity: 'low',
      category: 'tls-rpt',
      title: 'Publish a TLS-RPT TXT record for SMTP TLS failure reports',
      detail: 'Receive daily JSON reports when sending servers encounter TLS negotiation failures.',
      dnsRecord: {
        type: 'TXT',
        host: `_smtp._tls.${domain}`,
        value: `v=TLSRPTv1; rua=mailto:tls-rpt@${domain}`,
      },
    });
  }

  // 7. BIMI (4 points)
  if (bimi.present && bimi.valid) {
    breakdown.bimi = bimi.authorityUrl ? 4 : 2;
  }

  const rawPoints =
    breakdown.spf +
    breakdown.dmarc +
    (breakdown.dkim ?? 0) +
    breakdown.mx +
    breakdown.mtaSts +
    breakdown.tlsRpt +
    breakdown.bimi;

  const score = clamp(Math.round((rawPoints / maxPossiblePoints) * 100), 0, 100);

  return {
    score,
    grade: gradeFromScore(score),
    scoreConfidence,
    scoreBreakdown: breakdown,
    recommendations,
  };
}
