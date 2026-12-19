/**
 * Streamable HTTP & stdio MCP Server for CVEPulse x402.
 */

import {
  CANONICAL_URL,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  getSampleKev,
  getSampleRisk,
  getSampleTriage,
  runCveKevFeed,
  runCveRisk,
  runCveTriage,
  validateKevParams,
  validateRiskParams,
  validateTriageParams,
} from "./cveEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "assess_cve_risk",
    description:
      "Check CISA KEV active exploitation, FIRST EPSS 30-day probability, NVD CVSS score & OSV fixed versions for a CVE ID (or pass sample=true).",
    annotations: {
      title: "CISA KEV + EPSS + NVD CVE Risk",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        cve: { type: "string", minLength: 9, maxLength: 20, description: "CVE ID e.g. CVE-2024-3094" },
        sample: { type: "boolean", description: "Return calibrated offline sample without network calls" },
      },
      required: ["cve"],
    },
  },
  {
    name: "triage_cve_batch",
    description:
      "Prioritize up to 25 CVEs using FIRST EPSS batch probabilities, CISA KEV active-exploit status & P0-P3 SOC2 remediation SLAs (or pass sample=true).",
    annotations: {
      title: "Batch CVE EPSS + KEV Triage",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        cves: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
          maxItems: 25,
          description: "Array of 1-25 CVE IDs e.g. ['CVE-2024-3094', 'CVE-2021-44228']",
        },
        sample: { type: "boolean", description: "Return calibrated offline sample without network calls" },
      },
      required: ["cves"],
    },
  },
  {
    name: "query_cisa_kev_feed",
    description:
      "Query the live CISA Known Exploited Vulnerabilities catalog filtered by vendor, product, ransomware campaign usage & days with EPSS scores (or pass sample=true).",
    annotations: {
      title: "Live CISA KEV & Ransomware Feed",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        vendor: { type: "string", maxLength: 80, description: "Optional vendor filter e.g. Microsoft or Apache" },
        product: { type: "string", maxLength: 80, description: "Optional product filter e.g. Log4j2 or Chrome" },
        ransomwareOnly: { type: "boolean", description: "Filter to known ransomware campaign CVEs" },
        days: { type: "integer", minimum: 1, maximum: 3650, description: "Only CVEs added within N days" },
        limit: { type: "integer", minimum: 1, maximum: 50, description: "Max items to return (1-50, default 15)" },
        sample: { type: "boolean", description: "Return calibrated offline sample without network calls" },
      },
    },
  },
  {
    name: "get_cvepulse_health",
    description: "Check CVEPulse x402 service health, upstream CISA KEV/EPSS/NVD/OSV feeds & pricing metadata.",
    annotations: {
      title: "CVEPulse Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
  {
    name: "preview_cve_sample",
    description: "Return deterministic offline samples for CVE risk assessment, batch SLA triage, or CISA KEV feed.",
    annotations: {
      title: "CVEPulse Sample Preview",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        mode: { type: "string", enum: ["risk", "triage", "kev"], description: "Sample dataset to return" },
      },
    },
  },
  {
    name: "get_cvepulse_pricing",
    description: "Return Base USDC x402 per-call pricing and $19 5-chain self-hosted CVEPulse SecOps Kit details.",
    annotations: {
      title: "CVEPulse Pricing & Kit Info",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonContent(obj) {
  return { content: [{ type: "text", text: JSON.stringify(obj, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request" } };
  }
  const { id, method, params } = rpc;
  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-03-26",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: TOOL_LIST } };
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    if (toolName === "get_cvepulse_health") {
      return {
        jsonrpc: "2.0",
        id,
        result: jsonContent({
          ok: true,
          service: SERVICE_ID,
          canonicalUrl: CANONICAL_URL,
          upstreams: ["FIRST EPSS API", "CISA KEV JSON", "NVD CVE 2.0", "OSV.dev Vulns"],
          tools: TOOL_LIST.length,
        }),
      };
    }

    if (toolName === "get_cvepulse_pricing") {
      return {
        jsonrpc: "2.0",
        id,
        result: jsonContent({
          x402Endpoints: [
            { path: "/api/cve/risk", usd: 0.002 },
            { path: "/api/cve/triage", usd: 0.004 },
            { path: "/api/cve/kev-feed", usd: 0.003 },
          ],
          selfHostedKitUsd: PRICING.kitUsd,
          checkoutUrl: `${CANONICAL_URL}/#kit`,
        }),
      };
    }

    if (toolName === "preview_cve_sample") {
      const m = args.mode || "risk";
      const data =
        m === "triage" ? getSampleTriage() : m === "kev" ? getSampleKev() : getSampleRisk();
      return { jsonrpc: "2.0", id, result: jsonContent(data) };
    }

    const paymentHeader = extractPaymentHeader(headers);

    if (toolName === "assess_cve_risk") {
      const chk = validateRiskParams(args);
      if (!chk.ok) {
        return { jsonrpc: "2.0", id, result: { isError: true, ...jsonContent({ error: chk.error }) } };
      }
      if (args.sample) {
        return { jsonrpc: "2.0", id, result: jsonContent(getSampleRisk()) };
      }
      if (paymentHeader) {
        const settled = await verifyAndSettleX402({
          paymentPayload: paymentHeader,
          amountAtomic: PRICING.riskAtomic,
          resourceUrl: `${baseUrl}/api/cve/risk`,
          description: "CISA KEV + FIRST EPSS + NVD CVSS + OSV CVE risk audit",
        });
        if (!settled.ok) {
          return {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              ...jsonContent({
                error: "Payment verification failed",
                reason: settled.reason,
                x402: buildPaymentRequiredBody({
                  amountAtomic: PRICING.riskAtomic,
                  resourceUrl: `${baseUrl}/api/cve/risk`,
                  description: "CISA KEV + FIRST EPSS + NVD CVSS + OSV CVE risk audit",
                }),
              }),
            },
          };
        }
      }
      const data = await runCveRisk(args);
      return { jsonrpc: "2.0", id, result: jsonContent(data) };
    }

    if (toolName === "triage_cve_batch") {
      const chk = validateTriageParams(args);
      if (!chk.ok) {
        return { jsonrpc: "2.0", id, result: { isError: true, ...jsonContent({ error: chk.error }) } };
      }
      if (args.sample) {
        return { jsonrpc: "2.0", id, result: jsonContent(getSampleTriage()) };
      }
      if (paymentHeader) {
        const settled = await verifyAndSettleX402({
          paymentPayload: paymentHeader,
          amountAtomic: PRICING.triageAtomic,
          resourceUrl: `${baseUrl}/api/cve/triage`,
          description: "Batch CVE EPSS + CISA KEV SLA triage",
        });
        if (!settled.ok) {
          return {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              ...jsonContent({ error: "Payment verification failed", reason: settled.reason }),
            },
          };
        }
      }
      const data = await runCveTriage(args);
      return { jsonrpc: "2.0", id, result: jsonContent(data) };
    }

    if (toolName === "query_cisa_kev_feed") {
      const chk = validateKevParams(args);
      if (!chk.ok) {
        return { jsonrpc: "2.0", id, result: { isError: true, ...jsonContent({ error: chk.error }) } };
      }
      if (args.sample) {
        return { jsonrpc: "2.0", id, result: jsonContent(getSampleKev()) };
      }
      if (paymentHeader) {
        const settled = await verifyAndSettleX402({
          paymentPayload: paymentHeader,
          amountAtomic: PRICING.kevAtomic,
          resourceUrl: `${baseUrl}/api/cve/kev-feed`,
          description: "Filtered CISA KEV + EPSS ransomware vulnerability feed",
        });
        if (!settled.ok) {
          return {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              ...jsonContent({ error: "Payment verification failed", reason: settled.reason }),
            },
          };
        }
      }
      const data = await runCveKevFeed(args);
      return { jsonrpc: "2.0", id, result: jsonContent(data) };
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } };
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}
