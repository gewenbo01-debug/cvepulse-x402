/**
 * 5-Chain EVM USDC/USDT Transfer Verifier + HMAC-SHA256 Kit Token + Pure-Node ZIP Builder.
 */

import crypto from "node:crypto";
import { EVM_PAYMENT_CHAINS, LICENSE_SIGNING_SECRET, PAY_TO_ADDRESS, PRICING } from "./config.js";
import { buildCvePulseKitFiles, buildSampleKitFiles } from "./kitFiles.js";

const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function buildZipBuffer(files = buildCvePulseKitFiles(), rootDir = "cvepulse-secops-kit/") {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(`${rootDir}${file.name}`, "utf8");
    const dataBuf = Buffer.from(file.content, "utf8");
    const crc = crc32(dataBuf);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0x5421, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(dataBuf.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0x5421, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    localParts.push(local, dataBuf);
    centralParts.push(central);
    offset += local.length + dataBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

export function buildSampleZipBuffer() {
  return buildZipBuffer(buildSampleKitFiles(), "cvepulse-sample-kit/");
}

export function getKitManifest() {
  const files = buildCvePulseKitFiles();
  return {
    product: "CVEPulse SecOps Triage Kit",
    version: "1.0.0",
    priceUsd: PRICING.kitUsd,
    payTo: PAY_TO_ADDRESS,
    acceptedChains: Object.keys(EVM_PAYMENT_CHAINS),
    filesCount: files.length,
    files: files.map((f) => ({ name: f.name, bytes: Buffer.byteLength(f.content, "utf8") })),
  };
}

export function issueKitToken({ payer, chain, tokenSymbol, txHash, amountUsd }) {
  const payload = {
    v: 1,
    kit: "cvepulse-secops-kit",
    payer,
    chain,
    tokenSymbol,
    txHash,
    amountUsd,
    iat: Math.floor(Date.now() / 1000),
  };
  const b64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", LICENSE_SIGNING_SECRET).update(b64).digest("base64url");
  return `${b64}.${sig}`;
}

export function verifyKitToken(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) {
    return { valid: false, reason: "Malformed kit token" };
  }
  const [b64, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", LICENSE_SIGNING_SECRET).update(b64).digest("base64url");
  const a = Buffer.from(sig || "", "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: "Invalid token signature" };
  }
  try {
    const payload = JSON.parse(Buffer.from(b64, "base64url").toString("utf8"));
    return { valid: true, payload };
  } catch {
    return { valid: false, reason: "Corrupted token payload" };
  }
}

export function inspectStablecoinLogs({ chainKey, logs = [], minAtomic = PRICING.kitAtomic }) {
  const cfg = EVM_PAYMENT_CHAINS[chainKey];
  if (!cfg) return { matched: false, reason: `Unsupported chain: ${chainKey}` };
  const targetPadded = `0x000000000000000000000000${PAY_TO_ADDRESS.slice(2).toLowerCase()}`;

  for (const log of logs) {
    const contractAddr = String(log.address || "").toLowerCase();
    const topics = Array.isArray(log.topics) ? log.topics.map((t) => String(t).toLowerCase()) : [];
    if (topics[0] !== TRANSFER_TOPIC || topics[2] !== targetPadded) continue;

    for (const [symbol, tokenMeta] of Object.entries(cfg.tokens)) {
      if (contractAddr !== tokenMeta.address.toLowerCase()) continue;
      const rawVal = BigInt(log.data || "0x0");
      if (rawVal >= BigInt(minAtomic)) {
        const payer = topics[1] && topics[1].length >= 42 ? `0x${topics[1].slice(-40)}` : null;
        return {
          matched: true,
          tokenSymbol: symbol,
          amountAtomic: rawVal.toString(),
          amountUsd: Number(rawVal) / 10 ** tokenMeta.decimals,
          payer,
        };
      }
    }
  }
  return { matched: false, reason: `No >= $${minAtomic / 1e6} USDC/USDT transfer to ${PAY_TO_ADDRESS} found.` };
}

async function rpcCall(rpcUrls, method, params) {
  let lastErr = null;
  for (const url of rpcUrls) {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 7000);
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: controller.signal,
      });
      clearTimeout(t);
      const json = await res.json();
      if (json && json.result !== undefined) return json.result;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error("All RPC endpoints failed");
}

export async function verifyOnChainStablecoinOrder({ chain = "base", txHash }) {
  const chainKey = String(chain || "base").toLowerCase();
  const cfg = EVM_PAYMENT_CHAINS[chainKey];
  if (!cfg) {
    return { ok: false, status: 400, error: `Unsupported chain '${chain}'. Use base, arbitrum, optimism, polygon, or ethereum.` };
  }
  const cleanHash = String(txHash || "").trim();
  if (!/^0x[a-fA-F0-9]{64}$/.test(cleanHash)) {
    return { ok: false, status: 400, error: "Invalid transaction hash. Expected 0x + 64 hex characters." };
  }

  let receipt;
  try {
    receipt = await rpcCall(cfg.rpcUrls || [cfg.rpcUrl], "eth_getTransactionReceipt", [cleanHash]);
  } catch (err) {
    return { ok: false, status: 502, error: `RPC lookup error on ${cfg.name}: ${err.message}` };
  }

  if (!receipt) {
    return { ok: false, status: 404, error: `Transaction not found or still pending on ${cfg.name}.` };
  }
  if (receipt.status !== "0x1") {
    return { ok: false, status: 400, error: `Transaction failed on-chain (status=${receipt.status}).` };
  }

  const check = inspectStablecoinLogs({ chainKey, logs: receipt.logs || [] });
  if (!check.matched) {
    return { ok: false, status: 402, error: check.reason };
  }

  const token = issueKitToken({
    payer: check.payer || receipt.from,
    chain: chainKey,
    tokenSymbol: check.tokenSymbol,
    txHash: cleanHash,
    amountUsd: check.amountUsd,
  });

  return {
    ok: true,
    status: 200,
    chain: cfg.name,
    tokenSymbol: check.tokenSymbol,
    amountUsd: check.amountUsd,
    txHash: cleanHash,
    explorerUrl: `${cfg.explorer}${cleanHash}`,
    licenseToken: token,
    downloadUrl: `/api/download-kit?token=${encodeURIComponent(token)}`,
  };
}
