#!/usr/bin/env node
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  getSampleKev,
  getSampleRisk,
  getSampleTriage,
  runCveKevFeed,
  runCveRisk,
  runCveTriage,
} from "../src/cveEngine.js";

const args = process.argv.slice(2);

function getFlag(name, fallback = undefined) {
  const idx = args.indexOf(name);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) {
    return args[idx + 1];
  }
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--sample")) {
  console.log(
    JSON.stringify({ risk: getSampleRisk(), triage: getSampleTriage(), kev: getSampleKev() }, null, 2)
  );
} else if (args.includes("--triage")) {
  const cves = getFlag("--cves", "CVE-2024-3094,CVE-2021-44228,CVE-2024-21626,CVE-2023-44487");
  console.log(JSON.stringify(await runCveTriage({ cves }), null, 2));
} else if (args.includes("--kev")) {
  const vendor = getFlag("--vendor", "");
  const limit = Number(getFlag("--limit", "10"));
  const ransomwareOnly = args.includes("--ransomware");
  console.log(JSON.stringify(await runCveKevFeed({ vendor, limit, ransomwareOnly }), null, 2));
} else if (args.includes("--cve")) {
  const cve = getFlag("--cve", "CVE-2024-3094");
  console.log(JSON.stringify(await runCveRisk({ cve }), null, 2));
} else {
  console.log(`CVEPulse x402 CLI
Usage:
  cvepulse-x402 --stdio
  cvepulse-x402 --sample
  cvepulse-x402 --cve CVE-2024-3094
  cvepulse-x402 --triage --cves CVE-2024-3094,CVE-2021-44228
  cvepulse-x402 --kev [--vendor Apache] [--ransomware] [--limit 10]`);
}
