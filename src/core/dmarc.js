const VALID_POLICIES = new Set(['none', 'quarantine', 'reject']);
const VALID_ALIGNMENT = new Set(['r', 's']);
const VALID_FO = new Set(['0', '1', 'd', 's']);
const KNOWN_TAGS = new Set(['v', 'p', 'sp', 'pct', 'rua', 'ruf', 'adkim', 'aspf', 'fo', 'ri', 'rf']);

function parseDmarcUris(raw) {
  if (!raw) return { uris: [], invalid: [] };
  const parts = raw.split(',').map((s) => s.trim()).filter(Boolean);
  const uris = [];
  const invalid = [];

  for (const part of parts) {
    // RFC 7489 §6.2: mailto:user@domain[!size[k|m|g|t]]
    const [uriPart, sizeLimit] = part.split('!');
    if (!/^mailto:[^@\s]+@[^@\s]+\.[^@\s]+$/i.test(uriPart)) {
      invalid.push(part);
    } else if (sizeLimit && !/^\d+[kmgt]?$/i.test(sizeLimit)) {
      invalid.push(part);
    } else {
      uris.push(part);
    }
  }
  return { uris, invalid };
}

/**
 * Audit DMARC record at _dmarc.<domain> per RFC 7489.
 */
export async function auditDmarc(domain, resolver) {
  const host = `_dmarc.${domain}`;
  const txtRes = await resolver.resolveTxt(host);
  const issues = [];

  if (!txtRes.ok || txtRes.records.length === 0) {
    issues.push({
      code: 'dmarc_missing',
      severity: 'critical',
      message: `No DMARC TXT record found at ${host}`,
    });
    return {
      present: false,
      valid: false,
      host,
      record: null,
      policy: null,
      subdomainPolicy: null,
      pct: null,
      adkim: null,
      aspf: null,
      rua: [],
      ruf: [],
      fo: null,
      ri: null,
      enforcementReadiness: 'none',
      tags: {},
      issues,
    };
  }

  const dmarcCandidates = txtRes.records.filter((r) => /^v=dmarc1\b/i.test(r.trim()));
  if (dmarcCandidates.length === 0) {
    issues.push({
      code: 'dmarc_missing',
      severity: 'critical',
      message: `TXT record exists at ${host} but none starts with "v=DMARC1"`,
    });
    return {
      present: false,
      valid: false,
      host,
      record: null,
      policy: null,
      subdomainPolicy: null,
      pct: null,
      adkim: null,
      aspf: null,
      rua: [],
      ruf: [],
      fo: null,
      ri: null,
      enforcementReadiness: 'none',
      tags: {},
      issues,
    };
  }

  if (dmarcCandidates.length > 1) {
    issues.push({
      code: 'dmarc_multiple_records',
      severity: 'critical',
      message: `Multiple DMARC records (${dmarcCandidates.length}) found at ${host}; receivers will ignore DMARC`,
    });
  }

  const record = dmarcCandidates[0].trim();
  const rawPairs = record.split(';').map((s) => s.trim()).filter(Boolean);
  const tags = {};
  let syntaxValid = true;

  for (let i = 0; i < rawPairs.length; i += 1) {
    const pair = rawPairs[i];
    const eqIdx = pair.indexOf('=');
    if (eqIdx <= 0) {
      syntaxValid = false;
      issues.push({
        code: 'dmarc_syntax_error',
        severity: 'critical',
        message: `Malformed DMARC tag "${pair}" (expected tag=value)`,
      });
      continue;
    }

    const key = pair.slice(0, eqIdx).trim().toLowerCase();
    const val = pair.slice(eqIdx + 1).trim();

    if (i === 0 && (key !== 'v' || val !== 'DMARC1')) {
      syntaxValid = false;
      issues.push({
        code: 'dmarc_invalid_version',
        severity: 'critical',
        message: `First DMARC tag must be exact-case "v=DMARC1" (found "${pair}")`,
      });
    }

    if (!KNOWN_TAGS.has(key)) {
      issues.push({
        code: 'dmarc_unknown_tag',
        severity: 'low',
        message: `Unknown DMARC tag "${key}"`,
      });
    }

    if (Object.prototype.hasOwnProperty.call(tags, key)) {
      issues.push({
        code: 'dmarc_duplicate_tag',
        severity: 'medium',
        message: `Duplicate DMARC tag "${key}"`,
      });
    }

    tags[key] = val;
  }

  // Validate policy (p)
  const policy = tags.p ? tags.p.toLowerCase() : null;
  if (!policy || !VALID_POLICIES.has(policy)) {
    syntaxValid = false;
    issues.push({
      code: 'dmarc_invalid_policy',
      severity: 'critical',
      message: `Missing or invalid DMARC policy "p=${tags.p ?? ''}" (must be none, quarantine, or reject)`,
    });
  }

  // Validate subdomain policy (sp)
  let subdomainPolicy = policy;
  if (tags.sp !== undefined) {
    const sp = tags.sp.toLowerCase();
    if (!VALID_POLICIES.has(sp)) {
      syntaxValid = false;
      issues.push({
        code: 'dmarc_invalid_sp',
        severity: 'high',
        message: `Invalid subdomain policy "sp=${tags.sp}" (must be none, quarantine, or reject)`,
      });
    } else {
      subdomainPolicy = sp;
    }
  }

  // Validate pct
  let pct = 100;
  if (tags.pct !== undefined) {
    if (!/^\d+$/.test(tags.pct)) {
      syntaxValid = false;
      issues.push({
        code: 'dmarc_invalid_pct',
        severity: 'high',
        message: `Invalid pct value "${tags.pct}" (must be integer 0-100)`,
      });
    } else {
      pct = Number.parseInt(tags.pct, 10);
      if (pct < 0 || pct > 100) {
        syntaxValid = false;
        issues.push({
          code: 'dmarc_invalid_pct',
          severity: 'high',
          message: `DMARC pct=${pct} out of range (must be 0-100)`,
        });
      }
    }
  }

  // Validate adkim / aspf
  const adkim = tags.adkim ? tags.adkim.toLowerCase() : 'r';
  if (tags.adkim !== undefined && !VALID_ALIGNMENT.has(adkim)) {
    syntaxValid = false;
    issues.push({
      code: 'dmarc_invalid_adkim',
      severity: 'medium',
      message: `Invalid adkim="${tags.adkim}" (must be "r" or "s")`,
    });
  }

  const aspf = tags.aspf ? tags.aspf.toLowerCase() : 'r';
  if (tags.aspf !== undefined && !VALID_ALIGNMENT.has(aspf)) {
    syntaxValid = false;
    issues.push({
      code: 'dmarc_invalid_aspf',
      severity: 'medium',
      message: `Invalid aspf="${tags.aspf}" (must be "r" or "s")`,
    });
  }

  // Validate fo
  const fo = tags.fo ? tags.fo.toLowerCase() : '0';
  if (tags.fo !== undefined) {
    const foParts = fo.split(':').filter(Boolean);
    if (foParts.length === 0 || foParts.some((f) => !VALID_FO.has(f))) {
      issues.push({
        code: 'dmarc_invalid_fo',
        severity: 'low',
        message: `Invalid failure reporting options fo="${tags.fo}"`,
      });
    }
  }

  // Validate ri
  let ri = 86400;
  if (tags.ri !== undefined) {
    if (!/^\d+$/.test(tags.ri) || Number.parseInt(tags.ri, 10) <= 0) {
      issues.push({
        code: 'dmarc_invalid_ri',
        severity: 'low',
        message: `Invalid reporting interval ri="${tags.ri}"`,
      });
    } else {
      ri = Number.parseInt(tags.ri, 10);
    }
  }

  // Validate rua / ruf
  const ruaParsed = parseDmarcUris(tags.rua);
  const rufParsed = parseDmarcUris(tags.ruf);

  if (ruaParsed.invalid.length > 0) {
    issues.push({
      code: 'dmarc_invalid_rua',
      severity: 'medium',
      message: `Malformed rua URI(s): ${ruaParsed.invalid.join(', ')}`,
    });
  }
  if (rufParsed.invalid.length > 0) {
    issues.push({
      code: 'dmarc_invalid_ruf',
      severity: 'low',
      message: `Malformed ruf URI(s): ${rufParsed.invalid.join(', ')}`,
    });
  }
  if (ruaParsed.uris.length === 0) {
    issues.push({
      code: 'dmarc_missing_rua',
      severity: 'medium',
      message: 'No aggregate reporting URI (rua=) configured; you have no visibility into spoofing or auth failures',
    });
  }

  // Enforcement readiness
  let enforcementReadiness = 'none';
  if (syntaxValid && dmarcCandidates.length === 1) {
    if (policy === 'reject' && pct === 100) {
      enforcementReadiness = 'enforced';
    } else if (policy === 'quarantine' && pct === 100) {
      enforcementReadiness = 'partial_enforcement';
    } else if ((policy === 'quarantine' || policy === 'reject') && pct < 100) {
      enforcementReadiness = 'rolling_out';
      issues.push({
        code: 'dmarc_partial_pct',
        severity: 'medium',
        message: `DMARC policy "${policy}" only applies to pct=${pct}% of messages`,
      });
    } else if (policy === 'none') {
      enforcementReadiness = 'monitoring_only';
      issues.push({
        code: 'dmarc_policy_none',
        severity: 'high',
        message: 'DMARC policy is p=none (monitoring only); spoofed emails are not quarantined or rejected',
      });
    }
  }

  const valid = syntaxValid && dmarcCandidates.length === 1;

  return {
    present: true,
    valid,
    host,
    record,
    policy,
    subdomainPolicy,
    pct,
    adkim,
    aspf,
    rua: ruaParsed.uris,
    ruf: rufParsed.uris,
    fo,
    ri,
    enforcementReadiness,
    tags,
    issues,
  };
}
