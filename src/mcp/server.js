import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { auditDomain } from '../core/audit.js';
import { parseDmarcRua } from '../core/rua-parser.js';

export function createMcpServer(options = {}) {
  const server = new McpServer({
    name: 'email-deliverability-mcp',
    version: '1.0.0',
  });

  const auditDefaults = {
    resolver: options.resolver,
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs ?? 4000,
  };
  const onCharge = options.onCharge || null;

  server.tool(
    'audit_email_deliverability',
    'Audit a domain for SPF (recursive RFC 7208 10-lookup counter & flattened IPv4/IPv6 CIDR list), DMARC enforcement, DKIM selector key strength, MX, MTA-STS (SSRF-safe), TLS-RPT, and BIMI. Returns a 0-100 score and exact DNS TXT fixes.',
    {
      domain: z.string().min(3).describe('Root or sending domain to audit (e.g. stripe.com)'),
      dkimSelectors: z
        .array(z.string())
        .max(20)
        .optional()
        .describe('Optional custom DKIM selectors to probe (max 20)'),
      sweepCommonSelectors: z
        .boolean()
        .optional()
        .default(true)
        .describe('Sweep common ESP DKIM selectors (google, selector1, k1, s1, resend, etc.)'),
      includeFlattenedSpf: z
        .boolean()
        .optional()
        .default(true)
        .describe('Include flattened IPv4/IPv6 CIDR list and flattened SPF record'),
      checkMtaSts: z
        .boolean()
        .optional()
        .default(true)
        .describe('Fetch https://mta-sts.<domain>/.well-known/mta-sts.txt with SSRF guard'),
      checkBimi: z
        .boolean()
        .optional()
        .default(true)
        .describe('Check default._bimi.<domain> for BIMI logo and VMC'),
    },
    async (args) => {
      const result = await auditDomain(args.domain, {
        ...auditDefaults,
        dkimSelectors: args.dkimSelectors,
        sweepCommonSelectors: args.sweepCommonSelectors,
        includeFlattenedSpf: args.includeFlattenedSpf,
        checkMtaSts: args.checkMtaSts,
        checkBimi: args.checkBimi,
      });

      if (onCharge) await onCharge('domain_audit', 1);

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(result, null, 2),
          },
        ],
      };
    }
  );

  server.tool(
    'parse_dmarc_rua',
    'Parse a DMARC RUA aggregate report (raw XML, base64 gzip, or base64 zip) into normalized JSON with metadata, SPF/DKIM alignment pass rates, dispositions, and failing sender breakdown.',
    {
      content: z.string().min(1).describe('Raw DMARC RUA XML string or base64-encoded .gz / .zip report'),
      encoding: z
        .enum(['auto', 'xml', 'gzip-base64', 'zip-base64'])
        .optional()
        .default('auto')
        .describe('Payload encoding (auto-detected by default)'),
    },
    async (args) => {
      const parsed = parseDmarcRua(args.content, { encoding: args.encoding });
      if (onCharge) await onCharge('rua_parse', 1);

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(parsed, null, 2),
          },
        ],
      };
    }
  );

  return server;
}
