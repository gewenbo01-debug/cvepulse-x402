/**
 * Self-hosted CVEPulse CISA KEV, FIRST EPSS & CI/CD SecOps Kit (9 zero-dependency files).
 */

export function buildCvePulseKitFiles() {
  return [
    {
      name: "README.md",
      content: `# CVEPulse SecOps Triage Kit (v1.0)

Zero-dependency Node.js 20+ toolkit for CISA KEV active-exploit gating, FIRST EPSS batch scoring, NVD CVSS + OSV patch lookups, and SOC2 SLA enforcement.

## Files Included
- \`cve-risk-client.mjs\` — Single-CVE aggregator (CISA KEV + FIRST EPSS + NVD 2.0 + OSV.dev)
- \`epss-batch-triage.mjs\` — Batch EPSS + KEV prioritization engine for up to 25 CVEs
- \`kev-sync.mjs\` — CISA KEV catalog fetcher & ransomware campaign filter
- \`ci-cve-gate.mjs\` — Non-zero exit CI/CD PR blocker for KEV or EPSS >= threshold
- \`github-actions-cve-gate.yml\` — Drop-in GitHub Actions workflow for scheduled & PR triage
- \`soc2-sla-policy.json\` — Deterministic P0-P3 remediation SLA policy (BOD 22-01 aligned)
- \`sbom-cve-extractor.mjs\` — Extract CVE IDs from Trivy/Grype/CycloneDX JSON reports
- \`sample-cves.txt\` — Sample CVE list for offline/CLI testing
- \`LICENSE.txt\` — Commercial Single-Team Self-Hosted License

## Quick Start
\`\`\`bash
node cve-risk-client.mjs CVE-2024-3094
node epss-batch-triage.mjs sample-cves.txt
node ci-cve-gate.mjs --epss 0.25 sample-cves.txt
\`\`\`
`,
    },
    {
      name: "cve-risk-client.mjs",
      content: `import { pathToFileURL } from "node:url";

export async function assessCve(cveId) {
  const cve = String(cveId || "").trim().toUpperCase();
  if (!/^CVE-(1999|20\\d{2})-\\d{4,7}$/.test(cve)) {
    throw new Error(\`Invalid CVE ID: \${cveId}\`);
  }
  const [epssRes, kevRes, nvdRes, osvRes] = await Promise.all([
    fetch(\`https://api.first.org/data/v1/epss?cve=\${encodeURIComponent(cve)}\`).then((r) => r.json()).catch(() => ({})),
    fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").then((r) => r.json()).catch(() => ({})),
    fetch(\`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=\${encodeURIComponent(cve)}\`).then((r) => r.json()).catch(() => ({})),
    fetch(\`https://api.osv.dev/v1/vulns/\${encodeURIComponent(cve)}\`).then((r) => r.json()).catch(() => ({})),
  ]);
  const epssRow = epssRes?.data?.[0] || {};
  const kevMatch = (kevRes?.vulnerabilities || []).find((v) => v.cveID === cve) || null;
  const cvss = nvdRes?.vulnerabilities?.[0]?.cve?.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ?? null;
  return {
    cve,
    epssProbability: Number(epssRow.epss || 0),
    epssPercentile: Number(epssRow.percentile || 0),
    inCisaKev: Boolean(kevMatch),
    ransomwareUse: kevMatch?.knownRansomwareCampaignUse || "Unknown",
    cvssScore: cvss,
    osvId: osvRes?.id || null,
  };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cve = process.argv[2] || "CVE-2024-3094";
  console.log(JSON.stringify(await assessCve(cve), null, 2));
}
`,
    },
    {
      name: "epss-batch-triage.mjs",
      content: `import fs from "node:fs";
import { pathToFileURL } from "node:url";

export async function triageBatch(cves = []) {
  const clean = [...new Set(cves.map((c) => String(c).trim().toUpperCase()).filter((c) => /^CVE-(1999|20\\d{2})-\\d{4,7}$/.test(c)))];
  if (!clean.length) return [];
  const [epssData, kevData] = await Promise.all([
    fetch(\`https://api.first.org/data/v1/epss?cve=\${encodeURIComponent(clean.slice(0, 25).join(","))}\`).then((r) => r.json()),
    fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").then((r) => r.json()),
  ]);
  const epssMap = new Map((epssData?.data || []).map((d) => [String(d.cve).toUpperCase(), Number(d.epss || 0)]));
  const kevSet = new Set((kevData?.vulnerabilities || []).map((v) => String(v.cveID).toUpperCase()));
  return clean
    .map((cve) => {
      const epss = epssMap.get(cve) ?? 0;
      const inKev = kevSet.has(cve);
      const priority = inKev || epss >= 0.7 ? "P0_IMMEDIATE" : epss >= 0.25 ? "P1_URGENT" : epss >= 0.05 ? "P2_SCHEDULED" : "P3_BACKLOG";
      return { cve, priority, inKev, epss };
    })
    .sort((a, b) => Number(b.inKev) - Number(a.inKev) || b.epss - a.epss);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = process.argv[2] || "sample-cves.txt";
  const lines = fs.readFileSync(file, "utf8").split(/\\r?\\n/).filter(Boolean);
  console.log(JSON.stringify(await triageBatch(lines), null, 2));
}
`,
    },
    {
      name: "kev-sync.mjs",
      content: `import { pathToFileURL } from "node:url";

export async function fetchKevRansomware(limit = 20) {
  const data = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").then((r) => r.json());
  return (data?.vulnerabilities || [])
    .filter((v) => String(v.knownRansomwareCampaignUse || "").toLowerCase() === "known")
    .sort((a, b) => String(b.dateAdded || "").localeCompare(String(a.dateAdded || "")))
    .slice(0, limit);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(await fetchKevRansomware(10), null, 2));
}
`,
    },
    {
      name: "ci-cve-gate.mjs",
      content: `import fs from "node:fs";
import { triageBatch } from "./epss-batch-triage.mjs";

const args = process.argv.slice(2);
const epssIdx = args.indexOf("--epss");
const epssThreshold = epssIdx !== -1 ? Number(args[epssIdx + 1] || 0.25) : 0.25;
const file = args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1] !== "--epss") || "sample-cves.txt";

const cves = fs.readFileSync(file, "utf8").split(/\\r?\\n/).filter(Boolean);
const results = await triageBatch(cves);
const blocking = results.filter((r) => r.inKev || r.epss >= epssThreshold);

console.log(JSON.stringify({ epssThreshold, total: results.length, blockingCount: blocking.length, blocking }, null, 2));
if (blocking.length > 0) process.exit(1);
`,
    },
    {
      name: "github-actions-cve-gate.yml",
      content: `name: CVEPulse KEV & EPSS Gate
on:
  pull_request:
  schedule:
    - cron: "0 6 * * 1"
jobs:
  cve-triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - name: Run CVEPulse KEV + EPSS Gate
        run: node ci-cve-gate.mjs --epss 0.25 sample-cves.txt
`,
    },
    {
      name: "soc2-sla-policy.json",
      content: JSON.stringify(
        {
          policyVersion: "2026.1",
          frameworkAlignment: ["SOC2 CC7.1", "CISA BOD 22-01", "FIRST EPSS v3"],
          tiers: [
            { priority: "P0_IMMEDIATE", slaHours: 24, trigger: "inCisaKev == true OR epss >= 0.70" },
            { priority: "P1_URGENT", slaHours: 72, trigger: "epss >= 0.25 OR cvss >= 9.0" },
            { priority: "P2_SCHEDULED", slaHours: 336, trigger: "epss >= 0.05 OR cvss >= 7.0" },
            { priority: "P3_BACKLOG", slaHours: 720, trigger: "epss < 0.05 AND cvss < 7.0" },
          ],
        },
        null,
        2
      ),
    },
    {
      name: "sbom-cve-extractor.mjs",
      content: `import fs from "node:fs";
const raw = fs.readFileSync(process.argv[2] || "sample-cves.txt", "utf8");
const matches = [...new Set((raw.match(/CVE-(?:1999|20\\d{2})-\\d{4,7}/gi) || []).map((x) => x.toUpperCase()))];
console.log(JSON.stringify({ count: matches.length, cves: matches }, null, 2));
`,
    },
    {
      name: "sample-cves.txt",
      content: `CVE-2024-3094\nCVE-2021-44228\nCVE-2024-21626\nCVE-2023-44487\n`,
    },
    {
      name: "LICENSE.txt",
      content: `CVEPulse SecOps Triage Kit - Commercial Single-Team License
Copyright (c) 2026 Gewenbo / Psyverse (https://cve.psyverse.fun)
Payment Portal: https://psyverse.fun/payment

Permitted for internal DevSecOps, CI/CD, and commercial AppSec pipelines of the purchasing team.
Redistribution or resale as a standalone competing API requires prior written consent.
`,
    },
  ];
}

export function buildSampleKitFiles() {
  const full = buildCvePulseKitFiles();
  return [full[0], full[1]];
}
