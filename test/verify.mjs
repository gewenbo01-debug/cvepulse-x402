import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { CVE_GUIDES, PAY_TO_ADDRESS } from "../src/config.js";
import {
  computeRemediationDecision,
  normalizeCveId,
  validateKevParams,
  validateRiskParams,
  validateTriageParams,
} from "../src/cveEngine.js";
import { routeRequest } from "../src/router.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  inspectStablecoinLogs,
  issueKitToken,
  verifyKitToken,
} from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("CVE normalization, batch validation, KEV filters & SLA decision engine work cleanly", () => {
  assert.equal(normalizeCveId("cve-2024-3094"), "CVE-2024-3094");
  assert.equal(normalizeCveId("BAD-123"), null);

  assert.equal(validateRiskParams({ cve: "CVE-2024-3094" }).ok, true);
  assert.equal(validateRiskParams({ cve: "NOT-A-CVE" }).ok, false);

  const batch = validateTriageParams({ cves: "CVE-2024-3094, cve-2021-44228, CVE-2024-3094" });
  assert.equal(batch.ok, true);
  assert.deepEqual(batch.cves, ["CVE-2024-3094", "CVE-2021-44228"]);

  assert.equal(validateTriageParams({ cves: "" }).ok, false);
  assert.equal(validateTriageParams({ cves: "CVE-2024-3094,BAD" }).ok, false);

  assert.equal(validateKevParams({ limit: 10, days: 30, ransomwareOnly: "true" }).ok, true);
  assert.equal(validateKevParams({ limit: 999 }).ok, false);

  assert.equal(computeRemediationDecision({ inKev: true, epss: 0.01 }).priority, "P0_IMMEDIATE");
  assert.equal(computeRemediationDecision({ inKev: false, epss: 0.35 }).priority, "P1_URGENT");
  assert.equal(computeRemediationDecision({ inKev: false, epss: 0.08 }).priority, "P2_SCHEDULED");
  assert.equal(computeRemediationDecision({ inKev: false, epss: 0.002, cvss: 4.3 }).priority, "P3_BACKLOG");
});

test("txVerifier ZIP builders, HMAC tokens, and Arbitrum USDT verification work", () => {
  const proZip = buildZipBuffer();
  assert.equal(proZip.readUInt32LE(0), 0x04034b50);
  const sampleZip = buildSampleZipBuffer();
  assert.equal(sampleZip.readUInt32LE(0), 0x04034b50);

  const tok = issueKitToken({ payer: "0xabc", chain: "arbitrum", tokenSymbol: "USDT", txHash: "0x1", amountUsd: 19 });
  assert.equal(verifyKitToken(tok).valid, true);
  assert.equal(verifyKitToken(`${tok}x`).valid, false);

  const transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
  const logs = [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        transferTopic,
        "0x0000000000000000000000001111111111111111111111111111111111111111",
        `0x000000000000000000000000${PAY_TO_ADDRESS.slice(2).toLowerCase()}`,
      ],
      data: "0x" + (19_000_000).toString(16).padStart(64, "0"),
    },
  ];
  const res = inspectStablecoinLogs({ chainKey: "arbitrum", logs });
  assert.equal(res.matched, true);
  assert.equal(res.tokenSymbol, "USDT");
  assert.equal(res.amountUsd, 19);
});

test("HTTP router serves HTML/discovery/402-first/MCP endpoints cleanly", async () => {
  const srv = http.createServer((req, res) => routeRequest(req, res));
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const routes = [
      "/",
      "/report",
      "/report?mode=triage",
      "/report?mode=kev",
      "/badge.svg",
      "/icon.svg",
      "/sitemap.xml",
      "/robots.txt",
      "/llms.txt",
      "/.well-known/x402.json",
      "/.well-known/mcp.json",
      "/openapi.json",
      "/api/health",
      "/api/sample/risk",
      "/api/sample/triage",
      "/api/sample/kev",
      "/api/kit-manifest",
      "/api/sample-kit",
      ...CVE_GUIDES.map((g) => `/guides/${g.slug}`),
    ];

    for (const r of routes) {
      const res = await fetch(`${base}${r}`);
      assert.equal(res.status, 200, `GET ${r} expected 200, got ${res.status}`);
      const hRes = await fetch(`${base}${r}`, { method: "HEAD" });
      assert.equal(hRes.status, 200, `HEAD ${r} expected 200, got ${hRes.status}`);
    }

    const paidRoutes = [
      "/api/cve/risk",
      "/api/cve/triage",
      "/api/cve/kev-feed",
    ];
    for (const pr of paidRoutes) {
      const r = await fetch(`${base}${pr}`);
      assert.equal(r.status, 402, `Unpaid ${pr} should return 402`);
      assert.ok(r.headers.get("payment-required"), `Missing PAYMENT-REQUIRED on ${pr}`);
    }

    const badRisk = await fetch(`${base}/api/cve/risk?cve=BAD`, {
      headers: { "PAYMENT-SIGNATURE": "e30=" },
    });
    assert.equal(badRisk.status, 400);

    const badTriage = await fetch(`${base}/api/cve/triage?cves=BAD`, {
      headers: { "PAYMENT-SIGNATURE": "e30=" },
    });
    assert.equal(badTriage.status, 400);

    const mcpInit = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(mcpInit.status, 200);

    const mcpList = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    const listJson = await mcpList.json();
    assert.equal(listJson.result.tools.length, 6);
    for (const t of listJson.result.tools) {
      assert.equal(t.annotations.readOnlyHint, true);
      assert.equal(t.inputSchema.additionalProperties, false);
    }

    const mcpSample = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "assess_cve_risk", arguments: { cve: "CVE-2024-3094", sample: true } },
      }),
    });
    const sampleJson = await mcpSample.json();
    assert.ok(sampleJson.result.content[0].text.includes("xz-utils"));
    assert.ok(sampleJson.result.content[0].text.includes("CWE-506"));
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test("CLI --stdio MCP roundtrip works cleanly", async () => {
  const cliPath = path.resolve(__dirname, "..", "bin", "cli.mjs");
  const child = spawn("node", [cliPath, "--stdio"], { stdio: ["pipe", "pipe", "pipe"] });
  const lines = [];
  child.stdout.on("data", (chunk) => {
    for (const l of chunk.toString("utf8").split("\n")) {
      if (l.trim()) lines.push(JSON.parse(l.trim()));
    }
  });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 10, method: "initialize", params: {} }) + "\n");
  child.stdin.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "triage_cve_batch", arguments: { cves: ["CVE-2024-3094"], sample: true } },
    }) + "\n"
  );
  child.stdin.end();
  await new Promise((resolve) => child.on("close", resolve));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].id, 10);
  assert.ok(lines[1].result.content[0].text.includes("P0_IMMEDIATE"));
});
