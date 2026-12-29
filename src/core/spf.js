import net from 'node:net';

const SPF_PREFIX_RE = /^v=spf1(?:\s|$)/i;
const MAX_SPF_DNS_LOOKUPS = 10;
const MAX_SPF_VOID_LOOKUPS = 2;
const MAX_SPF_RECURSION_DEPTH = 10;
const MAX_EVAL_CALLS = 40;

function splitDualCidr(str) {
  // Handles: "", "24", "/64", "24//64"
  if (!str) return { cidr4: '', cidr6: '' };
  const dualIdx = str.indexOf('//');
  if (dualIdx !== -1) {
    return {
      cidr4: str.slice(0, dualIdx),
      cidr6: str.slice(dualIdx + 2),
    };
  }
  return { cidr4: str, cidr6: '' };
}

function parseMechanismToken(token) {
  let qualifier = '+';
  let body = token;

  if (/^[+\-~?]/.test(body)) {
    qualifier = body[0];
    body = body.slice(1);
  }

  // Modifiers (redirect=, exp=)
  const eqIdx = body.indexOf('=');
  if (eqIdx > 0 && !body.includes(':')) {
    const name = body.slice(0, eqIdx).toLowerCase();
    const value = body.slice(eqIdx + 1);
    return { kind: 'modifier', name, value, raw: token };
  }

  const colonIdx = body.indexOf(':');
  const slashIdx = body.indexOf('/');

  let name;
  let value = '';
  let cidr4 = '';
  let cidr6 = '';

  if (colonIdx > 0) {
    name = body.slice(0, colonIdx).toLowerCase();
    const rest = body.slice(colonIdx + 1);
    if (name === 'ip4' || name === 'ip6') {
      value = rest;
    } else {
      const dualIdx = rest.indexOf('//');
      const singleIdx = rest.indexOf('/');
      if (dualIdx !== -1 && (singleIdx === -1 || dualIdx === singleIdx)) {
        // e.g. a:mail.example//64
        value = rest.slice(0, dualIdx);
        cidr6 = rest.slice(dualIdx + 2);
      } else if (singleIdx !== -1) {
        // e.g. a:mail.example/24 or a:mail.example/24//64
        value = rest.slice(0, singleIdx);
        const parsed = splitDualCidr(rest.slice(singleIdx + 1));
        cidr4 = parsed.cidr4;
        cidr6 = parsed.cidr6;
      } else {
        value = rest;
      }
    }
  } else if (slashIdx > 0) {
    name = body.slice(0, slashIdx).toLowerCase();
    if (body.slice(slashIdx, slashIdx + 2) === '//') {
      // e.g. a//64 or mx//64
      cidr6 = body.slice(slashIdx + 2);
    } else {
      // e.g. a/24 or a/24//64
      const parsed = splitDualCidr(body.slice(slashIdx + 1));
      cidr4 = parsed.cidr4;
      cidr6 = parsed.cidr6;
    }
  } else {
    name = body.toLowerCase();
  }

  return { kind: 'mechanism', qualifier, name, value, cidr4, cidr6, raw: token };
}

function applyCidr(ip, cidr4, cidr6, family) {
  const chosen = family === 6 ? cidr6 : cidr4;
  if (!chosen) return ip;
  if (!/^\d+$/.test(chosen)) return ip;
  const num = Number.parseInt(chosen, 10);
  if (family === 4 && num >= 0 && num <= 32) return `${ip}/${num}`;
  if (family === 6 && num >= 0 && num <= 128) return `${ip}/${num}`;
  return ip;
}

function isValidIpOrCidr(val, family) {
  const [ip, prefixStr] = val.split('/');
  if (net.isIP(ip) !== family) return false;
  if (prefixStr === undefined) return true;
  if (!/^\d+$/.test(prefixStr)) return false;
  const prefix = Number.parseInt(prefixStr, 10);
  return family === 4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128;
}

function hasSpfMacro(str) {
  return /%[{_%+-]/.test(str || '');
}

const PERMERROR_ISSUE_CODES = new Set([
  'spf_multiple_records',
  'spf_lookup_limit_exceeded',
  'spf_circular_include',
  'spf_unknown_mechanism',
  'spf_syntax_error',
  'spf_duplicate_modifier',
  'spf_include_missing',
  'spf_max_depth_exceeded',
  'spf_eval_cap_reached',
  'spf_invalid_ip4',
  'spf_invalid_ip6',
]);

/**
 * Recursively evaluates SPF records per RFC 7208:
 * - Exact DNS lookup counter (flagging > 10 as PermError)
 * - Void lookup counter (flagging > 2)
 * - Cycle detection & depth cap
 * - Deprecated `ptr`, dangerous `+all`, duplicate modifiers, multi-hop `redirect=`
 * - Dual-CIDR (`a//64`, `mx/24//64`) & Null MX filtering
 * - Flattened IPv4/IPv6 CIDR extraction
 */
export async function auditSpf(domain, resolver, options = {}) {
  const includeFlattened = options.includeFlattenedSpf ?? true;
  const maxDepth = options.maxDepth ?? MAX_SPF_RECURSION_DEPTH;

  const state = {
    dnsLookups: 0,
    voidLookups: 0,
    evalCalls: 0,
    ipv4Set: new Set(),
    ipv6Set: new Set(),
    issues: [],
    lookupTrace: [],
    hasPtr: false,
    hasExists: false,
    hasMacros: false,
    hasCycle: false,
    hasNonPassQualifier: false,
    allQualifier: null,
    redirectTarget: null,
  };

  const addIssue = (code, severity, message) => {
    if (!state.issues.some((i) => i.code === code && i.message === message)) {
      state.issues.push({ code, severity, message });
    }
  };

  async function evaluateDomain(targetDomain, depth, ancestry, inRedirectChain) {
    if (depth > maxDepth) {
      addIssue('spf_max_depth_exceeded', 'critical', `SPF recursion exceeded max depth (${maxDepth}) at ${targetDomain}`);
      return { domain: targetDomain, record: null, error: 'max_depth_exceeded', children: [] };
    }

    if (state.evalCalls >= MAX_EVAL_CALLS) {
      addIssue('spf_eval_cap_reached', 'critical', `SPF evaluation halted after ${MAX_EVAL_CALLS} recursive domain evaluations`);
      return { domain: targetDomain, record: null, error: 'eval_cap_reached', children: [] };
    }
    state.evalCalls += 1;

    const normalized = targetDomain.toLowerCase().replace(/\.$/, '');
    if (ancestry.has(normalized)) {
      state.hasCycle = true;
      addIssue('spf_circular_include', 'critical', `Circular SPF include/redirect detected involving "${normalized}"`);
      return { domain: normalized, record: null, error: 'circular_include', children: [] };
    }

    const txtRes = await resolver.resolveTxt(normalized);
    if (!txtRes.ok) {
      if (txtRes.isVoid && depth > 0) {
        state.voidLookups += 1;
      }
      if (depth === 0) {
        addIssue('spf_missing', 'critical', `No TXT/SPF record found for ${normalized}`);
      } else {
        addIssue('spf_include_missing', 'high', `Included/redirected domain "${normalized}" has no TXT record (${txtRes.code})`);
      }
      return { domain: normalized, record: null, error: txtRes.code, children: [] };
    }

    const spfRecords = txtRes.records.filter((r) => SPF_PREFIX_RE.test(r.trim()));
    if (spfRecords.length === 0) {
      if (depth === 0) {
        addIssue('spf_missing', 'critical', `No v=spf1 TXT record found for ${normalized}`);
      } else {
        state.voidLookups += 1;
        addIssue('spf_include_missing', 'high', `Included/redirected domain "${normalized}" has no v=spf1 record`);
      }
      return { domain: normalized, record: null, error: 'no_spf_record', children: [] };
    }

    if (spfRecords.length > 1) {
      addIssue(
        'spf_multiple_records',
        'critical',
        `Multiple v=spf1 records found on ${normalized} (${spfRecords.length}); RFC 7208 §3.2 mandates PermError`
      );
    }

    const record = spfRecords[0].trim();
    const tokens = record.split(/\s+/).slice(1);
    const nextAncestry = new Set(ancestry);
    nextAncestry.add(normalized);

    const children = [];
    let localRedirect = null;
    let redirectCount = 0;
    let expCount = 0;
    let localHasAll = false;

    for (const rawToken of tokens) {
      if (!rawToken) continue;
      const parsed = parseMechanismToken(rawToken);

      if (parsed.kind === 'modifier') {
        if (parsed.name === 'redirect') {
          redirectCount += 1;
          if (redirectCount > 1) {
            addIssue(
              'spf_duplicate_modifier',
              'critical',
              `Duplicate "redirect=" modifier on ${normalized}; RFC 7208 §6 mandates PermError`
            );
          }
          const cleanRedirect = parsed.value.toLowerCase().replace(/\.$/, '');
          localRedirect = cleanRedirect;
          if (depth === 0) state.redirectTarget = cleanRedirect;
        } else if (parsed.name === 'exp') {
          expCount += 1;
          if (expCount > 1) {
            addIssue(
              'spf_duplicate_modifier',
              'critical',
              `Duplicate "exp=" modifier on ${normalized}; RFC 7208 §6 mandates PermError`
            );
          }
        } else {
          addIssue('spf_unknown_modifier', 'low', `Unknown SPF modifier "${rawToken}" on ${normalized}`);
        }
        continue;
      }

      const { qualifier, name, value, cidr4, cidr6 } = parsed;

      if (hasSpfMacro(value)) {
        state.hasMacros = true;
      }

      if (qualifier !== '+' && name !== 'all') {
        state.hasNonPassQualifier = true;
      }

      switch (name) {
        case 'ip4': {
          if (!isValidIpOrCidr(value, 4)) {
            addIssue('spf_invalid_ip4', 'high', `Invalid ip4 mechanism "${rawToken}" on ${normalized}`);
          } else if (qualifier === '+') {
            state.ipv4Set.add(value);
          }
          break;
        }
        case 'ip6': {
          if (!isValidIpOrCidr(value, 6)) {
            addIssue('spf_invalid_ip6', 'high', `Invalid ip6 mechanism "${rawToken}" on ${normalized}`);
          } else if (qualifier === '+') {
            state.ipv6Set.add(value);
          }
          break;
        }
        case 'include': {
          state.dnsLookups += 1;
          const includeTarget = value.toLowerCase().replace(/\.$/, '');
          state.lookupTrace.push({ mechanism: rawToken, domain: includeTarget, depth: depth + 1, source: normalized });
          if (!includeTarget) {
            addIssue('spf_syntax_error', 'high', `Empty include target "${rawToken}" on ${normalized}`);
            break;
          }
          if (hasSpfMacro(includeTarget)) {
            addIssue('spf_macro_unflattened', 'low', `SPF macro in "${rawToken}" cannot be statically resolved`);
            break;
          }
          const child = await evaluateDomain(includeTarget, depth + 1, nextAncestry, false);
          children.push(child);
          break;
        }
        case 'a': {
          state.dnsLookups += 1;
          const target = (value || normalized).toLowerCase().replace(/\.$/, '');
          state.lookupTrace.push({ mechanism: rawToken, domain: target, depth: depth + 1, source: normalized });
          if (!hasSpfMacro(target)) {
            const [v4, v6] = await Promise.all([resolver.resolve4(target), resolver.resolve6(target)]);
            if (!v4.ok && !v6.ok && v4.isVoid && v6.isVoid) {
              state.voidLookups += 1;
            }
            if (qualifier === '+') {
              for (const ip of v4.records) state.ipv4Set.add(applyCidr(ip, cidr4, cidr6, 4));
              for (const ip of v6.records) state.ipv6Set.add(applyCidr(ip, cidr4, cidr6, 6));
            }
          }
          break;
        }
        case 'mx': {
          state.dnsLookups += 1;
          const target = (value || normalized).toLowerCase().replace(/\.$/, '');
          state.lookupTrace.push({ mechanism: rawToken, domain: target, depth: depth + 1, source: normalized });
          if (!hasSpfMacro(target)) {
            const mxRes = await resolver.resolveMx(target);
            if (!mxRes.ok) {
              if (mxRes.isVoid) state.voidLookups += 1;
            } else {
              // Filter out RFC 7505 Null MX ('.' or empty exchange)
              const validHosts = mxRes.records
                .map((m) => String(m.exchange || '').trim().replace(/\.$/, ''))
                .filter((ex) => ex.length > 0 && ex !== '.');

              if (validHosts.length > 10) {
                addIssue(
                  'spf_mx_limit_exceeded',
                  'high',
                  `MX mechanism "${rawToken}" resolved ${validHosts.length} hosts (RFC 7208 limit is 10)`
                );
              }
              const hosts = validHosts.slice(0, 10);
              await Promise.all(
                hosts.map(async (host) => {
                  const [v4, v6] = await Promise.all([resolver.resolve4(host), resolver.resolve6(host)]);
                  if (qualifier === '+') {
                    for (const ip of v4.records) state.ipv4Set.add(applyCidr(ip, cidr4, cidr6, 4));
                    for (const ip of v6.records) state.ipv6Set.add(applyCidr(ip, cidr4, cidr6, 6));
                  }
                })
              );
            }
          }
          break;
        }
        case 'ptr': {
          state.dnsLookups += 1;
          state.hasPtr = true;
          state.lookupTrace.push({ mechanism: rawToken, domain: value || normalized, depth: depth + 1, source: normalized });
          addIssue(
            'spf_deprecated_ptr',
            'medium',
            `Deprecated "ptr" mechanism found ("${rawToken}") on ${normalized}; RFC 7208 §5.5 strongly discourages ptr`
          );
          break;
        }
        case 'exists': {
          state.dnsLookups += 1;
          state.hasExists = true;
          state.lookupTrace.push({ mechanism: rawToken, domain: value, depth: depth + 1, source: normalized });
          break;
        }
        case 'all': {
          localHasAll = true;
          if (depth === 0 || inRedirectChain) {
            state.allQualifier = qualifier;
          }
          break;
        }
        default: {
          addIssue('spf_unknown_mechanism', 'high', `Unknown SPF mechanism "${rawToken}" on ${normalized}`);
        }
      }
    }

    // RFC 7208 §6.1: redirect= is ignored if an "all" mechanism is present
    if (localRedirect && !localHasAll) {
      state.dnsLookups += 1;
      state.lookupTrace.push({
        mechanism: `redirect=${localRedirect}`,
        domain: localRedirect,
        depth: depth + 1,
        source: normalized,
      });
      if (!hasSpfMacro(localRedirect)) {
        const child = await evaluateDomain(
          localRedirect,
          depth + 1,
          nextAncestry,
          depth === 0 || inRedirectChain
        );
        children.push(child);
      }
    }

    return {
      domain: normalized,
      record,
      multipleRecords: spfRecords.length > 1,
      children,
    };
  }

  const tree = await evaluateDomain(domain, 0, new Set(), false);
  const present = Boolean(tree.record);

  if (state.dnsLookups > MAX_SPF_DNS_LOOKUPS) {
    addIssue(
      'spf_lookup_limit_exceeded',
      'critical',
      `SPF requires ${state.dnsLookups} DNS lookups (RFC 7208 limit is ${MAX_SPF_DNS_LOOKUPS}); receivers will return PermError`
    );
  }

  if (state.voidLookups > MAX_SPF_VOID_LOOKUPS) {
    addIssue(
      'spf_void_lookup_limit_exceeded',
      'high',
      `SPF triggered ${state.voidLookups} void DNS lookups (RFC 7208 recommends max ${MAX_SPF_VOID_LOOKUPS})`
    );
  }

  if (present) {
    if (state.allQualifier === '+') {
      addIssue('spf_plus_all', 'critical', 'SPF uses "+all", authorizing any IP on the internet to spoof this domain');
    } else if (state.allQualifier === '?') {
      addIssue('spf_neutral_all', 'medium', 'SPF uses "?all" (neutral), providing no spoofing protection');
    } else if (state.allQualifier === null) {
      addIssue('spf_missing_all', 'medium', 'SPF record is missing a terminal "-all" or "~all" mechanism');
    }
  }

  const ipv4 = Array.from(state.ipv4Set).sort();
  const ipv6 = Array.from(state.ipv6Set).sort();

  const permError =
    !present ||
    Boolean(tree.multipleRecords) ||
    state.dnsLookups > MAX_SPF_DNS_LOOKUPS ||
    state.hasCycle ||
    state.issues.some((i) => PERMERROR_ISSUE_CODES.has(i.code));

  const valid = present && !permError;

  let flattened = null;
  if (includeFlattened && present) {
    const qualifierForFlatten = state.allQualifier === '-' || state.allQualifier === '~' ? state.allQualifier : '~';
    const parts = [
      'v=spf1',
      ...ipv4.map((ip) => `ip4:${ip}`),
      ...ipv6.map((ip) => `ip6:${ip}`),
      `${qualifierForFlatten}all`,
    ];
    const flattenedRecord = parts.join(' ');
    const safeToFlatten =
      !state.hasExists &&
      !state.hasPtr &&
      !state.hasMacros &&
      !state.hasCycle &&
      !state.hasNonPassQualifier;

    flattened = {
      ipv4,
      ipv6,
      totalCidrs: ipv4.length + ipv6.length,
      record: flattenedRecord,
      byteLength: Buffer.byteLength(flattenedRecord, 'utf8'),
      safeToFlatten,
      requiresSplitTxt: Buffer.byteLength(flattenedRecord, 'utf8') > 255,
    };
  }

  return {
    present,
    valid,
    permError,
    record: tree.record,
    allMechanism: state.allQualifier ? `${state.allQualifier}all` : null,
    dnsLookups: state.dnsLookups,
    maxDnsLookups: MAX_SPF_DNS_LOOKUPS,
    voidLookups: state.voidLookups,
    hasDeprecatedPtr: state.hasPtr,
    hasCycle: state.hasCycle,
    lookupTrace: state.lookupTrace,
    flattened,
    issues: state.issues,
  };
}
