import crypto from 'node:crypto';
import { BadRequestError } from './errors.js';

export const COMMON_DKIM_SELECTORS = [
  'google',
  'selector1',
  'selector2',
  'k1',
  's1',
  's2',
  'default',
  'dkim',
  'mail',
  'mandrill',
  'resend',
  'postmark',
  'sendgrid',
];

export const MAX_CUSTOM_DKIM_SELECTORS = 20;
const DKIM_SELECTOR_RE = /^[a-z0-9._-]{1,63}$/i;
const PROBE_CONCURRENCY = 5;

function parseDkimTags(record) {
  const tags = {};
  const parts = record.split(';').map((s) => s.trim()).filter(Boolean);
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    const val = part.slice(eqIdx + 1).trim();
    tags[key] = val;
  }
  return tags;
}

function wrapPem(base64Body, label) {
  const clean = base64Body.replace(/\s+/g, '');
  const lines = clean.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

/**
 * Inspect DKIM public key type and exact bit length from base64 `p=` tag.
 */
export function inspectDkimPublicKey(pBase64, declaredKeyType = 'rsa') {
  const clean = (pBase64 || '').replace(/\s+/g, '');
  if (!clean) {
    return { valid: false, revoked: true, keyType: declaredKeyType, keyBits: 0, error: 'Empty p= tag (key revoked)' };
  }

  let rawBuf;
  try {
    rawBuf = Buffer.from(clean, 'base64');
    if (rawBuf.length === 0) {
      return { valid: false, revoked: false, keyType: declaredKeyType, keyBits: 0, error: 'Invalid base64 in p= tag' };
    }
  } catch {
    return { valid: false, revoked: false, keyType: declaredKeyType, keyBits: 0, error: 'Invalid base64 in p= tag' };
  }

  // RFC 8463: Ed25519 DKIM keys are encoded as raw 32-byte public keys in p=
  if (declaredKeyType === 'ed25519' && rawBuf.length === 32) {
    return { valid: true, revoked: false, keyType: 'ed25519', keyBits: 256, error: null };
  }

  try {
    const keyObj = crypto.createPublicKey(wrapPem(clean, 'PUBLIC KEY'));
    const type = keyObj.asymmetricKeyType || declaredKeyType;
    const details = keyObj.asymmetricKeyDetails || {};
    const bits = type === 'ed25519' ? 256 : (details.modulusLength || 0);
    return { valid: true, revoked: false, keyType: type, keyBits: bits, error: null };
  } catch {
    try {
      const keyObj = crypto.createPublicKey(wrapPem(clean, 'RSA PUBLIC KEY'));
      const details = keyObj.asymmetricKeyDetails || {};
      return {
        valid: true,
        revoked: false,
        keyType: keyObj.asymmetricKeyType || 'rsa',
        keyBits: details.modulusLength || 0,
        error: null,
      };
    } catch (err) {
      return {
        valid: false,
        revoked: false,
        keyType: declaredKeyType,
        keyBits: 0,
        error: `Unparseable DKIM public key: ${err.message}`,
      };
    }
  }
}

async function probeSingleSelector(domain, selector, resolver) {
  const host = `${selector}._domainkey.${domain}`;
  const txtRes = await resolver.resolveTxt(host);
  if (!txtRes.ok || txtRes.records.length === 0) {
    return null;
  }

  const candidate = txtRes.records.find((r) => /\bp\s*=/i.test(r) || /^v\s*=\s*dkim1\b/i.test(r.trim()));
  if (!candidate) {
    return null;
  }

  const record = candidate.trim();
  const tags = parseDkimTags(record);
  const version = tags.v || 'DKIM1';
  const declaredKeyType = (tags.k || 'rsa').toLowerCase();
  const flags = (tags.t || '').split(':').map((f) => f.trim().toLowerCase()).filter(Boolean);
  const testingMode = flags.includes('y');

  const keyInfo = inspectDkimPublicKey(tags.p ?? '', declaredKeyType);
  const issues = [];

  if (version.toUpperCase() !== 'DKIM1') {
    issues.push({
      code: 'dkim_invalid_version',
      severity: 'high',
      message: `Selector "${selector}" has invalid version v=${version}`,
    });
  }

  if (keyInfo.revoked) {
    issues.push({
      code: 'dkim_key_revoked',
      severity: 'medium',
      message: `Selector "${selector}" has an empty p= tag (key is revoked)`,
    });
  } else if (!keyInfo.valid) {
    issues.push({
      code: 'dkim_invalid_key',
      severity: 'critical',
      message: `Selector "${selector}" public key could not be parsed (${keyInfo.error})`,
    });
  } else if (keyInfo.keyType === 'rsa' && keyInfo.keyBits < 1024) {
    issues.push({
      code: 'dkim_weak_key',
      severity: 'critical',
      message: `Selector "${selector}" uses a weak ${keyInfo.keyBits}-bit RSA key (< 1024 bits); modern receivers reject or distrust it`,
    });
  } else if (keyInfo.keyType === 'rsa' && keyInfo.keyBits < 2048) {
    issues.push({
      code: 'dkim_1024bit_key',
      severity: 'medium',
      message: `Selector "${selector}" uses a 1024-bit RSA key; upgrade to 2048-bit RSA or Ed25519`,
    });
  }

  if (testingMode) {
    issues.push({
      code: 'dkim_testing_mode',
      severity: 'low',
      message: `Selector "${selector}" has t=y (testing mode enabled)`,
    });
  }

  const valid =
    version.toUpperCase() === 'DKIM1' &&
    keyInfo.valid &&
    !keyInfo.revoked &&
    !(keyInfo.keyType === 'rsa' && keyInfo.keyBits < 1024);

  return {
    selector,
    host,
    record,
    valid,
    revoked: keyInfo.revoked,
    keyType: keyInfo.keyType,
    keyBits: keyInfo.keyBits,
    testingMode,
    issues,
  };
}

export function validateCustomSelectors(rawSelectors) {
  if (rawSelectors === undefined || rawSelectors === null) return [];
  if (!Array.isArray(rawSelectors)) {
    throw new BadRequestError('dkimSelectors must be an array of strings');
  }
  if (rawSelectors.length > MAX_CUSTOM_DKIM_SELECTORS) {
    throw new BadRequestError(`dkimSelectors exceeds maximum of ${MAX_CUSTOM_DKIM_SELECTORS} selectors`);
  }

  const normalized = [];
  for (const raw of rawSelectors) {
    const sel = String(raw || '').trim().toLowerCase();
    if (!sel) continue;
    if (!DKIM_SELECTOR_RE.test(sel) || sel.startsWith('.') || sel.endsWith('.') || sel.includes('..')) {
      throw new BadRequestError(`Invalid DKIM selector "${raw}" (must match /^[a-z0-9._-]{1,63}$/i)`);
    }
    normalized.push(sel);
  }
  return normalized;
}

async function mapWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let cursor = 0;

  async function worker() {
    while (true) {
      const idx = cursor;
      cursor += 1;
      if (idx >= items.length) break;
      results[idx] = await fn(items[idx]);
    }
  }

  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return results;
}

/**
 * Probe user-supplied and/or common DKIM selectors for a domain with bounded concurrency.
 */
export async function auditDkim(domain, resolver, options = {}) {
  const customSelectors = validateCustomSelectors(options.dkimSelectors);
  const sweepCommon = options.sweepCommonSelectors ?? true;

  const selectorSet = new Set(customSelectors);
  if (sweepCommon) {
    for (const s of COMMON_DKIM_SELECTORS) selectorSet.add(s);
  }

  const selectorsToProbe = Array.from(selectorSet);
  const probeResults = await mapWithConcurrency(
    selectorsToProbe,
    PROBE_CONCURRENCY,
    (sel) => probeSingleSelector(domain, sel, resolver)
  );

  const found = probeResults.filter(Boolean);
  const validSelectors = found.filter((s) => s.valid);
  const issues = [];

  for (const item of found) {
    for (const issue of item.issues) {
      issues.push(issue);
    }
  }

  const hasWeakKey = found.some((s) => s.keyType === 'rsa' && s.keyBits > 0 && s.keyBits < 1024);
  const hasStrongKey = validSelectors.some(
    (s) => s.keyType === 'ed25519' || (s.keyType === 'rsa' && s.keyBits >= 2048)
  );

  let status;
  if (found.length === 0) {
    status = 'unverified';
    issues.push({
      code: 'dkim_unverified',
      severity: 'low',
      message: `No DKIM records matched the ${selectorsToProbe.length} probed selector(s); pass custom dkimSelectors if this domain uses a custom or dated selector`,
    });
  } else if (validSelectors.length === 0 || hasWeakKey) {
    status = 'invalid';
    if (validSelectors.length === 0) {
      issues.push({
        code: 'dkim_no_valid_key',
        severity: 'critical',
        message: 'DKIM selector(s) found, but none has a valid, non-revoked >= 1024-bit key',
      });
    }
  } else {
    status = 'verified';
  }

  return {
    status,
    probedSelectors: selectorsToProbe,
    foundCount: found.length,
    validCount: validSelectors.length,
    hasWeakKey,
    hasStrongKey,
    selectors: found,
    issues,
  };
}
