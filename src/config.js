/**
 * Core configuration for CVEPulse x402
 * (Zero-API-Key CISA KEV Active Exploitation, FIRST EPSS Exploit Probability, NVD CVSS & OSV Patch Triage).
 */

export const SERVICE_ID = "cvepulse-x402";
export const SERVICE_NAME = "CVEPulse x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://cve.psyverse.fun";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/cvepulse-x402";
export const GLAMA_CONNECTOR_URL =
  "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/cvepulse-x402";
export const GLAMA_BADGE_URL =
  "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/cvepulse-x402/badges/score.svg";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";

export const LICENSE_SIGNING_SECRET =
  process.env.CVEPULSE_LICENSE_SECRET || "cvepulse-x402-secops-secret-2026";

export const PRICING = {
  riskAtomic: "2000", // $0.002 USDC on Base
  triageAtomic: "4000", // $0.004 USDC on Base
  kevAtomic: "3000", // $0.003 USDC on Base
  kitUsd: 19,
  kitAtomic: 19_000_000,
};

export const FIRST_EPSS_BASE = "https://api.first.org/data/v1/epss";
export const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const NVD_CVE_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
export const OSV_VULN_BASE = "https://api.osv.dev/v1/vulns";

export const DEFAULT_CVE = "CVE-2024-3094";
export const DEFAULT_CVE_BATCH = ["CVE-2024-3094", "CVE-2021-44228", "CVE-2024-21626", "CVE-2023-44487"];
export const USER_AGENT = "CVEPulse/1.0 (https://cve.psyverse.fun)";

export const SAMPLE_CVES = [
  { cve: "CVE-2024-3094", label: "CVE-2024-3094 · XZ Utils Backdoor (CVSS 10.0 / EPSS 90.9%)" },
  { cve: "CVE-2021-44228", label: "CVE-2021-44228 · Apache Log4Shell RCE (KEV + Ransomware)" },
  { cve: "CVE-2024-21626", label: "CVE-2024-21626 · runc Container Escape (KEV)" },
  { cve: "CVE-2023-44487", label: "CVE-2023-44487 · HTTP/2 Rapid Reset DoS (KEV)" },
];

export const EVM_PAYMENT_CHAINS = {
  base: {
    name: "Base Mainnet",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    rpcUrls: ["https://mainnet.base.org", "https://base-rpc.publicnode.com", "https://1rpc.io/base"],
    tokens: { USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 } },
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    name: "Arbitrum One",
    chainId: 42161,
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    rpcUrls: ["https://arb1.arbitrum.io/rpc", "https://arbitrum-one-rpc.publicnode.com", "https://1rpc.io/arb"],
    tokens: {
      USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
    },
    explorer: "https://arbiscan.io/tx/",
  },
  optimism: {
    name: "Optimism",
    chainId: 10,
    rpcUrl: "https://mainnet.optimism.io",
    rpcUrls: ["https://mainnet.optimism.io", "https://optimism-rpc.publicnode.com", "https://1rpc.io/op"],
    tokens: {
      USDC: { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      USDT: { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
    },
    explorer: "https://optimistic.etherscan.io/tx/",
  },
  polygon: {
    name: "Polygon PoS",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    rpcUrls: ["https://polygon-bor-rpc.publicnode.com", "https://1rpc.io/matic", "https://polygon-rpc.com"],
    tokens: {
      USDC: { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      USDT: { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
    },
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    name: "Ethereum Mainnet",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    rpcUrls: ["https://ethereum-rpc.publicnode.com", "https://1rpc.io/eth", "https://cloudflare-eth.com"],
    tokens: {
      USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
    },
    explorer: "https://etherscan.io/tx/",
  },
};

export const CVE_GUIDES = [
  {
    slug: "cisa-kev-epss-cve-risk-api-x402",
    title: "Zero-Key CISA KEV + FIRST EPSS + NVD CVE Exploit Risk API ($0.002)",
    description:
      "Check live CISA Known Exploited Vulnerabilities, FIRST EPSS 30-day exploitation probability, NVD CVSS vectors & OSV fixed versions via Base USDC x402.",
    summary:
      "Legacy vulnerability feeds charge $0.01-$0.05 per call or require enterprise SaaS contracts just to combine CISA KEV, FIRST EPSS, NVD CVSS, and OSV fixed versions. CVEPulse validates CVE syntax before billing and merges all 4 public security feeds in a single $0.002 Base USDC call.",
    faqs: [
      {
        q: "Does CVEPulse charge for invalid or malformed CVE identifiers?",
        a: "No. Every CVE string is normalized and checked against the official CVE-YYYY-NNNN+ pattern prior to x402 settlement, returning HTTP 400 with zero charge.",
      },
      {
        q: "Why combine CISA KEV and FIRST EPSS instead of relying on CVSS alone?",
        a: "CVSS measures theoretical severity, while CISA KEV proves active in-the-wild exploitation and FIRST EPSS predicts the 30-day probability of exploitation so teams fix the 3% of CVEs that actually get attacked.",
      },
    ],
  },
  {
    slug: "batch-cve-epss-triage-sla-api",
    title: "Batch CVE Prioritization & SOC2 SLA Triage API for Up to 25 CVEs ($0.004)",
    description:
      "Rank up to 25 CVEs in one call using FIRST EPSS batch probabilities, CISA KEV flags & deterministic P0-P3 remediation SLAs.",
    summary:
      "Security scanners flood engineering teams with hundreds of alerts per PR. CVEPulse /api/cve/triage enriches up to 25 CVE IDs in one call against CISA KEV and FIRST EPSS, returning a sorted P0_IMMEDIATE to P3_BACKLOG SLA queue for $0.004 Base USDC.",
    faqs: [
      {
        q: "How many CVEs can /api/cve/triage prioritize in a single request?",
        a: "Up to 25 unique CVE IDs per call, deduplicated and validated before x402 settlement.",
      },
      {
        q: "How are SLA tiers assigned?",
        a: "CISA KEV matches or EPSS >= 70% map to P0_IMMEDIATE (24h), EPSS >= 25% maps to P1_URGENT (72h), EPSS >= 5% maps to P2_SCHEDULED (14d), and remaining CVEs map to P3_BACKLOG (30d).",
      },
    ],
  },
  {
    slug: "cisa-kev-ransomware-feed-x402",
    title: "Live CISA KEV & Ransomware-Linked Vulnerability Feed API ($0.003)",
    description:
      "Filter the live CISA Known Exploited Vulnerabilities catalog by vendor, product, ransomware campaign usage & recency enriched with EPSS scores.",
    summary:
      "CISA updates the KEV catalog continuously with actively exploited flaws and federal BOD 22-01 remediation due dates. CVEPulse indexes KEV in memory and joins live FIRST EPSS scores so SOC2 bots and SecOps agents query filtered ransomware-linked CVEs for $0.003/call.",
    faqs: [
      {
        q: "Can agents filter KEV vulnerabilities by ransomware campaign involvement?",
        a: "Yes. Pass ransomwareOnly=true along with optional vendor, product, days, and limit filters.",
      },
      {
        q: "Is CISA KEV cached for low latency?",
        a: "Yes. The official CISA JSON feed is cached in memory with a 15-minute TTL and O(1) CVE lookup.",
      },
    ],
  },
  {
    slug: "devsecops-cve-triage-mcp-server",
    title: "Connect Claude Desktop, Cursor & Security Agents to CISA KEV & EPSS via MCP",
    description:
      "Attach coding and AppSec agents directly to CISA KEV, FIRST EPSS, NVD CVSS & OSV patch lookup tools via Streamable HTTP or local stdio MCP.",
    summary:
      "AI coding assistants and incident-response agents use CVEPulse's 6 read-only MCP tools to assess CVE exploitability, prioritize Dependabot/Trivy backlog items, and verify patch versions without API keys.",
    faqs: [
      {
        q: "Can I run CVEPulse locally via npx without remote servers?",
        a: "Yes. Run npx -y github:gewenbo01-debug/cvepulse-x402 --stdio for local MCP or --cve CVE-2024-3094 in your terminal.",
      },
      {
        q: "Do the MCP tools declare strict read-only annotations?",
        a: "Yes. All 6 tools declare readOnlyHint: true, destructiveHint: false, idempotentHint: true, and additionalProperties: false.",
      },
    ],
  },
  {
    slug: "self-host-cve-epss-kev-secops-kit",
    title: "Self-Host Zero-Dependency CISA KEV & EPSS CI/CD Triage Kit ($19 ZIP)",
    description:
      "Drop-in Node.js AppSec package with CISA KEV client, FIRST EPSS batch triage, GitHub Actions PR gate & SOC2 SLA policy.",
    summary:
      "Teams running high-frequency CI/CD SBOM scans can self-host the complete CVEPulse SecOps Kit (9 zero-dependency Node.js + workflow + SOC2 policy files) with a one-time $19 USDC/USDT or PayPal unlock via POST /api/verify-tx.",
    faqs: [
      {
        q: "Which blockchains unlock the $19 CVEPulse SecOps Kit?",
        a: "Send $19 USDC or USDT on Base, Arbitrum, Optimism, Polygon, or Ethereum Mainnet to 0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C (gewenbo.eth), or pay via PayPal / WeChat / Alipay.",
      },
      {
        q: "Are there any external npm dependencies in the self-hosted kit?",
        a: "Zero external npm dependencies. Everything runs on native Node.js 20 fetch and node:crypto.",
      },
    ],
  },
];
