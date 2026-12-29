import zlib from 'node:zlib';
import { XMLParser } from 'fast-xml-parser';
import { Unzip, UnzipInflate, UnzipPassThrough } from 'fflate';
import { BadRequestError } from './errors.js';

export const MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024; // 10 MB zip-bomb guard
export const MAX_ZIP_ENTRIES = 10;

const UNSAFE_XML_DECL_RE = /<!(?:DOCTYPE|ENTITY)\b/i;

const xmlParser = new XMLParser({
  ignoreAttributes: true,
  removeNSPrefix: true,
  parseTagValue: false,
  trimValues: true,
});

function toArray(val) {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

function toInt(val, fallback = 0) {
  const n = Number.parseInt(String(val ?? ''), 10);
  return Number.isNaN(n) ? fallback : n;
}

function toIsoSeconds(unixSec) {
  if (!unixSec) return null;
  const d = new Date(unixSec * 1000);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function assertSafeXml(xmlText) {
  if (Buffer.byteLength(xmlText, 'utf8') > MAX_DECOMPRESSED_BYTES) {
    throw new BadRequestError(`XML payload exceeds max size (${MAX_DECOMPRESSED_BYTES} bytes)`);
  }
  if (UNSAFE_XML_DECL_RE.test(xmlText)) {
    throw new BadRequestError('Rejected unsafe XML containing <!DOCTYPE or <!ENTITY declaration');
  }
  return xmlText;
}

function extractFirstXmlFromZip(buf) {
  const u8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let entryCount = 0;
  let cumulativeBytes = 0;
  let selectedEntry = null;
  let fallbackEntry = null;
  let streamError = null;

  const unzipper = new Unzip((file) => {
    entryCount += 1;
    if (entryCount > MAX_ZIP_ENTRIES) {
      streamError = new BadRequestError(`ZIP archive exceeds maximum of ${MAX_ZIP_ENTRIES} entries`);
      return;
    }

    if (typeof file.originalSize === 'number' && file.originalSize > MAX_DECOMPRESSED_BYTES) {
      streamError = new BadRequestError(
        `ZIP entry "${file.name}" declares size ${file.originalSize} exceeding ${MAX_DECOMPRESSED_BYTES} bytes`
      );
      return;
    }

    const isMacMeta = file.name.startsWith('__MACOSX/') || file.name.endsWith('/');
    if (isMacMeta) return;

    const isXml = file.name.toLowerCase().endsWith('.xml');
    const shouldCapture = (!selectedEntry && isXml) || (!selectedEntry && !fallbackEntry);
    if (!shouldCapture) return;

    const chunks = [];
    file.ondata = (err, data, final) => {
      if (streamError) return;
      if (err) {
        streamError = new BadRequestError(`Failed to decompress ZIP entry "${file.name}": ${err.message}`);
        return;
      }
      if (data && data.byteLength > 0) {
        cumulativeBytes += data.byteLength;
        if (cumulativeBytes > MAX_DECOMPRESSED_BYTES) {
          streamError = new BadRequestError(
            `ZIP decompressed output exceeded max limit of ${MAX_DECOMPRESSED_BYTES} bytes (zip-bomb guard)`
          );
          return;
        }
        chunks.push(Buffer.from(data));
      }
      if (final) {
        const record = { name: file.name, text: Buffer.concat(chunks).toString('utf8') };
        if (isXml && !selectedEntry) selectedEntry = record;
        else if (!fallbackEntry) fallbackEntry = record;
      }
    };
    file.start();
  });

  unzipper.register(UnzipPassThrough);
  unzipper.register(UnzipInflate);

  // Feed in 16 KB slices so zip bombs abort immediately mid-stream without OOM
  const SLICE_SIZE = 16 * 1024;
  for (let offset = 0; offset < u8.byteLength; offset += SLICE_SIZE) {
    const end = Math.min(offset + SLICE_SIZE, u8.byteLength);
    const isLast = end >= u8.byteLength;
    try {
      unzipper.push(u8.subarray(offset, end), isLast);
    } catch (err) {
      throw new BadRequestError(`Invalid ZIP archive: ${err.message}`);
    }
    if (streamError) throw streamError;
  }

  if (streamError) throw streamError;

  const chosen = selectedEntry || fallbackEntry;
  if (!chosen) {
    throw new BadRequestError('ZIP archive contains no readable XML file');
  }
  return assertSafeXml(chosen.text);
}

function decompressBuffer(buf) {
  // Gzip magic: 1f 8b
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    try {
      const xml = zlib.gunzipSync(buf, { maxOutputLength: MAX_DECOMPRESSED_BYTES }).toString('utf8');
      return assertSafeXml(xml);
    } catch (err) {
      if (err instanceof BadRequestError) throw err;
      throw new BadRequestError(`Failed to decompress gzip RUA payload: ${err.message}`);
    }
  }

  // Zip magic: 50 4b 03 04
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    return extractFirstXmlFromZip(buf);
  }

  const asText = buf.toString('utf8').trim();
  if (asText.startsWith('<')) {
    return assertSafeXml(asText);
  }

  throw new BadRequestError('Unrecognized RUA format: expected raw XML, gzip-base64, or zip-base64');
}

function extractXmlFromPayload(content, encoding = 'auto') {
  if (Buffer.isBuffer(content)) {
    return decompressBuffer(content);
  }
  if (typeof content !== 'string' || !content.trim()) {
    throw new BadRequestError('RUA content must be a non-empty XML string or base64 gzip/zip payload');
  }

  const trimmed = content.trim();
  if (encoding === 'xml' || (encoding === 'auto' && trimmed.startsWith('<'))) {
    return assertSafeXml(trimmed);
  }

  const buf = Buffer.from(trimmed.replace(/\s+/g, ''), 'base64');
  if (buf.length === 0) {
    throw new BadRequestError('Failed to decode base64 RUA payload');
  }

  if (encoding === 'gzip-base64') {
    try {
      const xml = zlib.gunzipSync(buf, { maxOutputLength: MAX_DECOMPRESSED_BYTES }).toString('utf8');
      return assertSafeXml(xml);
    } catch (err) {
      if (err instanceof BadRequestError) throw err;
      throw new BadRequestError(`Failed to decompress gzip RUA payload: ${err.message}`);
    }
  }

  if (encoding === 'zip-base64') {
    return extractFirstXmlFromZip(buf);
  }

  return decompressBuffer(buf);
}

/**
 * Parse a DMARC RUA aggregate report (raw XML, base64 gzip, or base64 zip)
 * into clean normalized JSON with failing sender breakdown.
 */
export function parseDmarcRua(content, options = {}) {
  const encoding = options.encoding || 'auto';
  const xmlText = extractXmlFromPayload(content, encoding);

  let parsed;
  try {
    parsed = xmlParser.parse(xmlText);
  } catch (err) {
    throw new BadRequestError(`Malformed DMARC RUA XML: ${err.message}`);
  }
  const feedback = parsed?.feedback;
  if (!feedback || typeof feedback !== 'object') {
    throw new BadRequestError('Invalid DMARC RUA XML: missing root <feedback> element');
  }

  const meta = feedback.report_metadata || {};
  const dr = meta.date_range || {};
  const begin = toInt(dr.begin, 0);
  const end = toInt(dr.end, 0);

  const reportMetadata = {
    orgName: meta.org_name || null,
    email: meta.email || null,
    extraContactInfo: meta.extra_contact_info || null,
    reportId: meta.report_id || null,
    dateRange: {
      begin,
      end,
      beginIso: toIsoSeconds(begin),
      endIso: toIsoSeconds(end),
    },
  };

  const pub = feedback.policy_published || {};
  const policyPublished = {
    domain: pub.domain || null,
    adkim: pub.adkim || 'r',
    aspf: pub.aspf || 'r',
    p: pub.p || null,
    sp: pub.sp || pub.p || null,
    pct: toInt(pub.pct, 100),
    fo: pub.fo || '0',
  };

  const rawRecords = toArray(feedback.record);
  let totalMessages = 0;
  let dmarcPassCount = 0;
  let dmarcFailCount = 0;
  let spfAlignedPassCount = 0;
  let dkimAlignedPassCount = 0;
  const dispositions = { none: 0, quarantine: 0, reject: 0 };
  const uniqueIps = new Set();
  const failingMap = new Map();

  const records = rawRecords.map((rec) => {
    const row = rec.row || {};
    const pe = row.policy_evaluated || {};
    const ids = rec.identifiers || {};
    const auth = rec.auth_results || {};

    const sourceIp = String(row.source_ip || '').trim();
    const count = toInt(row.count, 0);
    const disposition = String(pe.disposition || 'none').toLowerCase();
    const dkimResult = String(pe.dkim || 'fail').toLowerCase();
    const spfResult = String(pe.spf || 'fail').toLowerCase();
    const dmarcPass = dkimResult === 'pass' || spfResult === 'pass';

    const reasons = toArray(pe.reason).map((r) => ({
      type: r.type || null,
      comment: r.comment || null,
    }));

    const dkimAuth = toArray(auth.dkim).map((d) => ({
      domain: d.domain || null,
      selector: d.selector || null,
      result: d.result ? String(d.result).toLowerCase() : null,
      humanResult: d.human_result || null,
    }));

    const spfAuth = toArray(auth.spf).map((s) => ({
      domain: s.domain || null,
      scope: s.scope || 'mfrom',
      result: s.result ? String(s.result).toLowerCase() : null,
    }));

    totalMessages += count;
    if (sourceIp) uniqueIps.add(sourceIp);
    if (dmarcPass) dmarcPassCount += count;
    else dmarcFailCount += count;
    if (spfResult === 'pass') spfAlignedPassCount += count;
    if (dkimResult === 'pass') dkimAlignedPassCount += count;

    if (disposition === 'quarantine') dispositions.quarantine += count;
    else if (disposition === 'reject') dispositions.reject += count;
    else dispositions.none += count;

    const headerFrom = ids.header_from || policyPublished.domain || null;
    const envelopeFrom = ids.envelope_from || null;

    if (!dmarcPass) {
      const key = `${sourceIp}|${headerFrom || ''}`;
      const existing = failingMap.get(key) || {
        sourceIp,
        headerFrom,
        envelopeFrom,
        failedMessages: 0,
        dispositions: { none: 0, quarantine: 0, reject: 0 },
        spfAuthResults: new Set(),
        dkimAuthResults: new Set(),
        spfDomains: new Set(),
        dkimDomains: new Set(),
      };
      existing.failedMessages += count;
      if (disposition === 'quarantine') existing.dispositions.quarantine += count;
      else if (disposition === 'reject') existing.dispositions.reject += count;
      else existing.dispositions.none += count;

      for (const s of spfAuth) {
        if (s.result) existing.spfAuthResults.add(s.result);
        if (s.domain) existing.spfDomains.add(s.domain);
      }
      for (const d of dkimAuth) {
        if (d.result) existing.dkimAuthResults.add(d.result);
        if (d.domain) existing.dkimDomains.add(d.domain);
      }
      failingMap.set(key, existing);
    }

    return {
      sourceIp,
      count,
      disposition,
      dkimResult,
      spfResult,
      dmarcPass,
      policyReasons: reasons,
      headerFrom,
      envelopeFrom,
      authResults: {
        dkim: dkimAuth,
        spf: spfAuth,
      },
    };
  });

  const failingSenders = Array.from(failingMap.values())
    .map((entry) => ({
      sourceIp: entry.sourceIp,
      headerFrom: entry.headerFrom,
      envelopeFrom: entry.envelopeFrom,
      failedMessages: entry.failedMessages,
      dispositions: entry.dispositions,
      spfAuthResults: Array.from(entry.spfAuthResults),
      dkimAuthResults: Array.from(entry.dkimAuthResults),
      spfDomains: Array.from(entry.spfDomains),
      dkimDomains: Array.from(entry.dkimDomains),
    }))
    .sort((a, b) => b.failedMessages - a.failedMessages);

  const dmarcPassRate =
    totalMessages > 0 ? Number(((dmarcPassCount / totalMessages) * 100).toFixed(2)) : 0;

  return {
    reportMetadata,
    policyPublished,
    summary: {
      totalMessages,
      dmarcPassCount,
      dmarcFailCount,
      dmarcPassRate,
      spfAlignedPassCount,
      dkimAlignedPassCount,
      dispositions,
      uniqueSourceIps: uniqueIps.size,
      recordCount: records.length,
    },
    failingSenders,
    records,
  };
}
