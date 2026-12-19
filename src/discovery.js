/**
 * Discovery descriptors for CVEPulse x402:
 * /.well-known/x402.json, /.well-known/mcp.json, /openapi.json, /llms.txt
 */

import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  DEFAULT_CVE,
  DEFAULT_CVE_BATCH,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SAMPLE_CVES,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { getSampleKev, getSampleRisk, getSampleTriage } from "./cveEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "GET",
      url: `${baseUrl}/api/cve/risk`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Zero-key CISA KEV active exploitation, FIRST EPSS 30-day probability, NVD CVSS & OSV fixed versions for any CVE ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.riskAtomic,
        "CISA KEV + FIRST EPSS + NVD CVSS + OSV CVE risk audit ($0.002 Base USDC)",
        `${baseUrl}/api/cve/risk`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/cve/triage`,
      pricing: "$0.004 USDC (Base)",
      description:
        "Batch prioritize up to 25 CVEs with FIRST EPSS batch probabilities, CISA KEV flags & P0-P3 remediation SLAs ($0.004 Base USDC)",
      accepts: buildAccept(
        PRICING.triageAtomic,
        "Batch CVE EPSS + CISA KEV SLA prioritization up to 25 CVEs ($0.004 Base USDC)",
        `${baseUrl}/api/cve/triage`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/cve/kev-feed`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Filter live CISA Known Exploited Vulnerabilities by vendor, product, ransomware campaign & days with EPSS enrichment ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.kevAtomic,
        "Live CISA KEV ransomware & BOD 22-01 vulnerability feed ($0.003 Base USDC)",
        `${baseUrl}/api/cve/kev-feed`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — CISA KEV, FIRST EPSS, NVD CVSS & OSV Exploit Triage`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/risk`,
    resources: [
      `${baseUrl}/api/cve/risk`,
      `${baseUrl}/api/cve/triage`,
      `${baseUrl}/api/cve/kev-feed`,
    ],
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Zero-API-key CISA KEV active exploit, FIRST EPSS probability, NVD CVSS & OSV patch triage API.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/cve/risk", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.riskAtomic },
        { path: "/api/cve/triage", method: "GET", priceUsd: "0.004", amountAtomic: PRICING.triageAtomic },
        { path: "/api/cve/kev-feed", method: "GET", priceUsd: "0.003", amountAtomic: PRICING.kevAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleRisk = getSampleRisk();
  const sampleTriage = getSampleTriage();
  const sampleKev = getSampleKev();
  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Zero-API-key CISA KEV active exploitation, FIRST EPSS probability, NVD CVSS & OSV patch triage API via Base USDC x402 & MCP.",
      contact: {
        name: "Psyverse",
        url: PAYMENT_PORTAL,
      },
      "x-guidance":
        `1. Test FREE /api/health, /api/sample/risk, /api/sample/triage, /api/sample/kev, or /mcp first. 2. Paid x402 routes require EIP-3009 USDC on Base (eip155:8453) to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.004). 3. Unlock the $19 CVEPulse SecOps Kit ZIP via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/risk": {
        get: {
          operationId: "getSampleRisk",
          summary: "Free calibrated CISA KEV + FIRST EPSS + NVD + OSV CVE risk sample",
          security: [],
          responses: { "200": { description: "Sample CVE risk JSON" } },
        },
      },
      "/api/sample/triage": {
        get: {
          operationId: "getSampleTriage",
          summary: "Free calibrated batch CVE prioritization sample",
          security: [],
          responses: { "200": { description: "Sample CVE triage JSON" } },
        },
      },
      "/api/sample/kev": {
        get: {
          operationId: "getSampleKev",
          summary: "Free calibrated CISA KEV feed sample",
          security: [],
          responses: { "200": { description: "Sample CISA KEV feed JSON" } },
        },
      },
      "/api/cve/risk": {
        get: {
          operationId: "assessCveRisk",
          summary: "Paid CISA KEV + FIRST EPSS + NVD CVSS + OSV patch audit ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          parameters: [
            { name: "cve", in: "query", schema: { type: "string", default: DEFAULT_CVE } },
          ],
          responses: {
            "200": { description: "Unified CVE risk and remediation SLA JSON", content: { "application/json": { example: sampleRisk } } },
            "402": { description: "x402 Payment Required" },
          },
        },
      },
      "/api/cve/triage": {
        get: {
          operationId: "triageCveBatch",
          summary: "Paid batch CVE prioritization up to 25 CVEs ($0.004 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.004", currency: "USD" },
          },
          parameters: [
            { name: "cves", in: "query", schema: { type: "string", default: DEFAULT_CVE_BATCH.join(",") } },
          ],
          responses: {
            "200": { description: "Prioritized CVE SLA queue JSON", content: { "application/json": { example: sampleTriage } } },
            "402": { description: "x402 Payment Required" },
          },
        },
      },
      "/api/cve/kev-feed": {
        get: {
          operationId: "queryCisaKevFeed",
          summary: "Paid filtered CISA KEV & ransomware vulnerability feed ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          parameters: [
            { name: "vendor", in: "query", schema: { type: "string", default: "" } },
            { name: "product", in: "query", schema: { type: "string", default: "" } },
            { name: "ransomwareOnly", in: "query", schema: { type: "string", default: "false" } },
            { name: "days", in: "query", schema: { type: "integer", default: 90 } },
            { name: "limit", in: "query", schema: { type: "integer", default: 15 } },
          ],
          responses: {
            "200": { description: "Filtered CISA KEV + EPSS feed JSON", content: { "application/json": { example: sampleKev } } },
            "402": { description: "x402 Payment Required" },
          },
        },
      },
      "/mcp": {
        post: {
          operationId: "callMcp",
          summary: "Streamable HTTP MCP endpoint",
          security: [],
          responses: { "200": { description: "JSON-RPC 2.0 MCP response" } },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Zero-API-key CISA KEV active exploitation, FIRST EPSS probability, NVD CVSS & OSV patch triage API via x402 Base USDC & MCP.

## Endpoints
- FREE GET ${baseUrl}/api/health
- FREE GET ${baseUrl}/api/sample/risk
- FREE GET ${baseUrl}/api/sample/triage
- FREE GET ${baseUrl}/api/sample/kev
- FREE GET ${baseUrl}/api/sample-kit (2-file sample ZIP)
- PAID GET|POST ${baseUrl}/api/cve/risk ($0.002 Base USDC)
- PAID GET|POST ${baseUrl}/api/cve/triage ($0.004 Base USDC)
- PAID GET|POST ${baseUrl}/api/cve/kev-feed ($0.003 Base USDC)
- MCP Streamable HTTP: ${baseUrl}/mcp
- Local stdio MCP: npx -y github:gewenbo01-debug/cvepulse-x402 --stdio

## Self-Hosted SecOps Kit ($19 ZIP)
- Pay $19 USDC/USDT on Base, Arbitrum, Optimism, Polygon, or Ethereum to ${PAY_TO_ADDRESS} (gewenbo.eth)
- Verify tx via POST ${baseUrl}/api/verify-tx -> download 9-file zero-dependency SecOps & CI/CD triage toolkit

## Sample Inputs
- CVEs: ${SAMPLE_CVES.map((c) => c.cve).join(", ")}
`;
}
