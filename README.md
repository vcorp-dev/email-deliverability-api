# `@vcorp-dev/email-deliverability-api`

Deterministic email authentication & deliverability audit engine built on Node.js 22 ESM. Runs as an HTTP REST API, an MCP server (stdio & Streamable HTTP `/mcp`), or an Apify Pay-Per-Event (PPE) Actor (Batch & Standby).

---

## Capabilities

- **Recursive SPF Evaluator & Flattener (RFC 7208):** Recursively resolves `include:`, `a`, `mx`, `ptr`, `exists:`, and multi-hop `redirect=` with cycle detection, max depth cap, void-lookup tracking, exact 10-DNS-lookup PermError counter, dual-CIDR (`a//64`, `mx/24//64`) parsing, Null MX filtering, duplicate modifier PermError detection, and deduplicated IPv4/IPv6 CIDR flattening.
- **DMARC Validator (RFC 7489):** Parses `_dmarc.<domain>` (`v`, `p`, `sp`, `pct`, `rua`, `ruf`, `adkim`, `aspf`, `fo`, `ri`), validates reporting URIs and syntax, and grades enforcement readiness (`enforced`, `partial_enforcement`, `rolling_out`, `monitoring_only`, `none`).
- **DKIM Selector Probe (RFC 6376 / 8463):** Probes up to 20 custom selectors and/or 13 common ESP selectors (`google`, `selector1`, `selector2`, `k1`, `s1`, `s2`, `default`, `dkim`, `mail`, `mandrill`, `resend`, `postmark`, `sendgrid`) with bounded concurrency, parses RSA/Ed25519 keys, and classifies DKIM as `verified`, `unverified`, or `invalid` (flagging `< 1024`-bit RSA and revoked `p=` keys).
- **MX, MTA-STS (RFC 8461), TLS-RPT (RFC 8460), BIMI:** Detects mail providers and Null MX (`0 .`), fetches `https://mta-sts.<domain>/.well-known/mta-sts.txt` using IP-pinned HTTPS sockets (blocks private/loopback/link-local/metadata/CGNAT IPs, DNS rebinding, and HTTP redirects), verifies MX policy alignment, and checks `_smtp._tls` and `default._bimi`.
- **DMARC RUA XML / Gzip / Zip Parser:** Accepts raw XML or base64-encoded `.gz` / `.zip` aggregate reports (streaming zip-bomb guard at 10 MB / max 10 entries, rejects `<!DOCTYPE`/`<!ENTITY`, handles XML namespaces) and returns normalized metadata, pass/fail volume, alignment rates, dispositions, and `failingSenders`.

---

## Scoring Breakdown (0–100)

| Check | Max Points | Scoring Rules |
| :--- | :---: | :--- |
| **SPF** | 25 | Valid record & `<= 10` lookups (+15), `-all` (+10) / `~all` (+7), `-3` for `ptr`, `-3` for `> 2` void lookups, `0` for `+all`, `2` on PermError |
| **DMARC** | 30 | Valid record (+10), `p=reject` (+15) / `p=quarantine` (+10) / `p=none` (+3), `rua=` configured (+5), `-4` if `pct < 100` |
| **DKIM** | 20 | `verified` >= 2048-bit RSA or Ed25519 (+20), 1024-bit RSA (+18), `invalid` / `< 1024`-bit penalized hard. When `unverified` (no probed selector matched), score re-normalizes over the 80 verifiable points (`scoreConfidence: "partial"`). |
| **MX** | 10 | Valid MX records or intentional RFC 7505 Null MX (+10) |
| **MTA-STS** | 7 | Valid DNS + policy fetched: `enforce` (+7), `testing` (+5), `none` (+4) |
| **TLS-RPT** | 4 | Valid `_smtp._tls` record with `rua=` (+4) |
| **BIMI** | 4 | Valid `default._bimi` SVG logo (+2), VMC/CMC `a=` certificate (+2) |

---

## Pricing & Licensing

- **Self-Hosted / Local MCP:** MIT licensed — run locally or on your own Node.js 22 server at zero license cost.
- **Hosted Apify PPE Actor (Batch & Standby):** Pay-per-event on Apify Store:
  - `domain_audit`: **$0.002 / domain**
  - `rua_parse`: **$0.002 / report**

---

## 1. Hosted Apify Standby HTTP & Remote MCP

### Audit a Domain (`POST /v1/audit/domain`)

```bash
curl -s -X POST https://grant-mckinsey--email-deliverability-audit.apify.actor/v1/audit/domain \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain":"google.com"}'
```

Real output (abbreviated):

```json
{
  "recordType": "domain_audit",
  "domain": "google.com",
  "score": 91,
  "grade": "A",
  "scoreConfidence": "partial",
  "scoreBreakdown": {
    "spf": 22,
    "dmarc": 30,
    "dkim": null,
    "mx": 10,
    "mtaSts": 7,
    "tlsRpt": 4,
    "bimi": 0
  },
  "spf": {
    "present": true,
    "valid": true,
    "permError": false,
    "record": "v=spf1 include:_spf.google.com ~all",
    "allMechanism": "~all",
    "dnsLookups": 1,
    "maxDnsLookups": 10,
    "flattened": {
      "ipv4": ["192.178.47.0/24", "192.179.92.0/22", "209.85.128.0/17", "74.125.0.0/16"],
      "ipv6": ["2001:4860:4864::/56", "2404:6800:4864::/56", "2607:f8b0:4864::/56", "2800:3f0:4864::/56", "2a00:1450:4864::/56", "2c0f:fb50:4864::/56"],
      "totalCidrs": 10,
      "safeToFlatten": true
    }
  },
  "dmarc": {
    "present": true,
    "valid": true,
    "policy": "reject",
    "pct": 100,
    "rua": ["mailto:mailauth-reports@google.com"],
    "enforcementReadiness": "enforced"
  },
  "dkim": {
    "status": "unverified",
    "foundCount": 0,
    "validCount": 0
  },
  "mtaSts": {
    "present": true,
    "valid": true,
    "mode": "enforce",
    "maxAge": 86400,
    "mxMatchesPolicy": true
  },
  "tlsRpt": {
    "present": true,
    "valid": true
  },
  "recommendations": [
    {
      "id": "verify_dkim_selector",
      "severity": "low",
      "category": "dkim",
      "title": "Provide your custom DKIM selector to verify signing key strength",
      "detail": "None of the probed DKIM selectors existed in DNS. Pass custom dkimSelectors (from a sent email DKIM-Signature s= tag) for full 100-point verification."
    }
  ]
}
```

### Batch Audit (`POST /v1/audit/batch`, up to 50 domains)

```bash
curl -s -X POST https://grant-mckinsey--email-deliverability-audit.apify.actor/v1/audit/batch \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domains":["google.com","stripe.com"]}'
```

### Parse DMARC RUA Report (`POST /v1/dmarc/parse-rua`)

Accepts raw XML (`Content-Type: application/xml`) or JSON (`{"content":"<xml-or-base64-gz-or-zip>","encoding":"auto"}`):

```bash
curl -s -X POST https://grant-mckinsey--email-deliverability-audit.apify.actor/v1/dmarc/parse-rua \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/xml" \
  --data-binary @report.xml
```

### Remote Streamable HTTP MCP (`POST /mcp`)

Connect any MCP client that supports Streamable HTTP to:

```
https://grant-mckinsey--email-deliverability-audit.apify.actor/mcp
```

with header `Authorization: Bearer <APIFY_TOKEN>`.

---

## 2. Local MCP Server (`npx`)

Add to `.mcp.json` or Claude Desktop:

```json
{
  "mcpServers": {
    "email-deliverability": {
      "command": "npx",
      "args": ["-y", "@vcorp-dev/email-deliverability-api"]
    }
  }
}
```

Exposed tools:
- `audit_email_deliverability`
- `parse_dmarc_rua`

---

## 3. Self-Hosted HTTP Server

```bash
npm install
npm test
PORT=3000 NODE_ENV=production SERVER_API_KEY="sk_live_replace_me" npm start
```

Environment variables:
- `SERVER_API_KEY` / `SERVER_API_KEYS` — required in `NODE_ENV=production` (fail-closed unless `ALLOW_UNAUTHENTICATED=true`).
- `RATE_LIMIT_RPM` — per-tenant sliding-window rate limit (default `60`).
- `TRUST_PROXY` — set `true` only behind a trusted reverse proxy to honor `X-Forwarded-For`.
