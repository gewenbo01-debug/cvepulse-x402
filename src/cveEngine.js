/**
 * Zero-API-Key CVE Intelligence Engine:
 * - FIRST EPSS (30-day exploitation probability & percentile, single + batch)
 * - CISA KEV (Known Exploited Vulnerabilities + ransomware + BOD 22-01 due dates, 15m TTL cache)
 * - NVD CVE 2.0 (CVSS v3.1/v4.0 score, vector, CWEs, summary)
 * - OSV.dev (affected packages & fixed versions)
 */

import crypto from "node:crypto";
import {
  CISA_KEV_URL,
  DEFAULT_CVE,
  DEFAULT_CVE_BATCH,
  FIRST_EPSS_BASE,
  NVD_CVE_BASE,
  OSV_VULN_BASE,
  USER_AGENT,
} from "./config.js";

const CVE_PATTERN = /^CVE-(1999|20\d{2})-\d{4,7}$/;
const KEV_TTL_MS = 15 * 60 * 1000;

let kevCache = {
  loadedAt: 0,
  catalogVersion: null,
  dateReleased: null,
  items: [],
  byCve: new Map(),
};

export function normalizeCveId(raw) {
  if (!raw || typeof raw !== "string") return null;
  const cleaned = raw.trim().toUpperCase();
  if (!CVE_PATTERN.test(cleaned)) return null;
  return cleaned;
}

export function validateRiskParams(params = {}) {
  const cve = normalizeCveId(params.cve);
  if (!cve) {
    return { ok: false, error: "Invalid CVE ID. Expected format CVE-YYYY-NNNN (e.g. CVE-2024-3094)." };
  }
  return { ok: true, cve };
}

export function parseCveList(raw) {
  if (Array.isArray(raw)) {
    return raw.map((x) => String(x || "").trim().toUpperCase()).filter(Boolean);
  }
  if (typeof raw === "string") {
    return raw
      .split(/[\s,;]+/)
      .map((x) => x.trim().toUpperCase())
      .filter(Boolean);
  }
  return [];
}

export function validateTriageParams(params = {}) {
  const rawList = parseCveList(params.cves ?? params.cveList ?? params.cve);
  if (!rawList.length) {
    return { ok: false, error: "Provide at least 1 CVE ID in cves (comma-separated string or array)." };
  }
  if (rawList.length > 25) {
    return { ok: false, error: "Batch triage supports at most 25 CVEs per call." };
  }
  const normalized = [];
  const seen = new Set();
  for (const item of rawList) {
    const cve = normalizeCveId(item);
    if (!cve) {
      return { ok: false, error: `Invalid CVE ID in batch: ${item}. Expected CVE-YYYY-NNNN.` };
    }
    if (!seen.has(cve)) {
      seen.add(cve);
      normalized.push(cve);
    }
  }
  return { ok: true, cves: normalized };
}

export function validateKevParams(params = {}) {
  const limitRaw = params.limit === undefined || params.limit === "" ? 15 : Number(params.limit);
  if (!Number.isFinite(limitRaw) || limitRaw < 1 || limitRaw > 50) {
    return { ok: false, error: "limit must be between 1 and 50." };
  }
  const daysRaw = params.days === undefined || params.days === "" ? null : Number(params.days);
  if (daysRaw !== null && (!Number.isFinite(daysRaw) || daysRaw < 1 || daysRaw > 3650)) {
    return { ok: false, error: "days must be between 1 and 3650." };
  }
  const vendor = params.vendor ? String(params.vendor).trim().slice(0, 80) : "";
  const product = params.product ? String(params.product).trim().slice(0, 80) : "";
  const ransomwareOnly =
    params.ransomwareOnly === true || String(params.ransomwareOnly || "").toLowerCase() === "true";

  return {
    ok: true,
    limit: Math.floor(limitRaw),
    days: daysRaw !== null ? Math.floor(daysRaw) : null,
    vendor,
    product,
    ransomwareOnly,
  };
}

export function computeRemediationDecision({ inKev = false, ransomwareKnown = false, epss = 0, cvss = null }) {
  const e = Number(epss || 0);
  const c = cvss !== null && cvss !== undefined ? Number(cvss) : null;

  if (inKev || e >= 0.7) {
    return {
      priority: "P0_IMMEDIATE",
      slaHours: 24,
      reason: inKev
        ? ransomwareKnown
          ? "Active CISA KEV exploitation + known ransomware campaign usage"
          : "Listed in CISA Known Exploited Vulnerabilities (active exploitation)"
        : "Extreme FIRST EPSS exploitation probability (>= 70% in 30 days)",
    };
  }
  if (e >= 0.25 || (c !== null && c >= 9.0)) {
    return {
      priority: "P1_URGENT",
      slaHours: 72,
      reason:
        e >= 0.25
          ? "High FIRST EPSS exploitation probability (>= 25% in 30 days)"
          : "Critical NVD CVSS base score (>= 9.0)",
    };
  }
  if (e >= 0.05 || (c !== null && c >= 7.0)) {
    return {
      priority: "P2_SCHEDULED",
      slaHours: 336,
      reason:
        e >= 0.05
          ? "Elevated FIRST EPSS exploitation probability (>= 5% in 30 days)"
          : "High NVD CVSS base score (>= 7.0)",
    };
  }
  return {
    priority: "P3_BACKLOG",
    slaHours: 720,
    reason: "Low observed exploitation probability; schedule in routine maintenance window",
  };
}

async function fetchJsonWithTimeout(url, timeoutMs = 8000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
      signal: ctrl.signal,
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export async function getCisaKevIndex() {
  const now = Date.now();
  if (kevCache.items.length && now - kevCache.loadedAt < KEV_TTL_MS) {
    return kevCache;
  }
  try {
    const data = await fetchJsonWithTimeout(CISA_KEV_URL, 10000);
    const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
    const byCve = new Map();
    for (const v of vulns) {
      if (v?.cveID) byCve.set(String(v.cveID).toUpperCase(), v);
    }
    kevCache = {
      loadedAt: now,
      catalogVersion: data?.catalogVersion || null,
      dateReleased: data?.dateReleased || null,
      items: vulns,
      byCve,
    };
    return kevCache;
  } catch (err) {
    if (kevCache.items.length) return kevCache;
    return {
      loadedAt: 0,
      catalogVersion: null,
      dateReleased: null,
      items: [],
      byCve: new Map(),
      error: err?.message || "CISA KEV unavailable",
    };
  }
}

export async function fetchEpssBatch(cves = []) {
  const map = new Map();
  if (!cves.length) return { map, error: null };
  try {
    const query = encodeURIComponent(cves.join(","));
    const data = await fetchJsonWithTimeout(`${FIRST_EPSS_BASE}?cve=${query}`, 7000);
    for (const row of data?.data || []) {
      const id = String(row.cve || "").toUpperCase();
      if (!id) continue;
      map.set(id, {
        epss: Number(row.epss || 0),
        percentile: Number(row.percentile || 0),
        date: row.date || null,
      });
    }
    return { map, error: null };
  } catch (err) {
    return { map, error: err?.message || "FIRST EPSS unavailable" };
  }
}

function extractNvdSummary(data, cve) {
  const entry = data?.vulnerabilities?.[0]?.cve;
  if (!entry) return null;
  const metrics = entry.metrics || {};
  const v4 = metrics.cvssMetricV40?.[0]?.cvssData;
  const v31 = metrics.cvssMetricV31?.[0]?.cvssData;
  const v30 = metrics.cvssMetricV30?.[0]?.cvssData;
  const chosen = v31 || v4 || v30 || null;
  const descriptions = Array.isArray(entry.descriptions) ? entry.descriptions : [];
  const enDesc = descriptions.find((d) => d.lang === "en")?.value || descriptions[0]?.value || null;
  const cwes = [];
  for (const w of entry.weaknesses || []) {
    for (const d of w.description || []) {
      if (d?.value && d.value.startsWith("CWE-")) cwes.push(d.value);
    }
  }
  return {
    id: entry.id || cve,
    published: entry.published || null,
    lastModified: entry.lastModified || null,
    vulnStatus: entry.vulnStatus || null,
    cvssScore: chosen?.baseScore ?? null,
    cvssSeverity: chosen?.baseSeverity ?? (v4?.baseSeverity || null),
    cvssVector: chosen?.vectorString ?? null,
    cvssVersion: chosen?.version ?? null,
    cwes: [...new Set(cwes)],
    description: enDesc ? enDesc.slice(0, 500) : null,
    references: (entry.references || []).slice(0, 5).map((r) => r.url),
  };
}

function extractOsvSummary(data) {
  if (!data || typeof data !== "object" || data.code) return null;
  const fixes = [];
  for (const aff of data.affected || []) {
    const pkg = aff.package || {};
    const fixedVersions = [];
    for (const r of aff.ranges || []) {
      for (const ev of r.events || []) {
        if (ev.fixed) fixedVersions.push(ev.fixed);
      }
    }
    if (pkg.name) {
      fixes.push({
        ecosystem: pkg.ecosystem || "unknown",
        package: pkg.name,
        fixedVersions: [...new Set(fixedVersions)].slice(0, 6),
      });
    }
  }
  return {
    id: data.id || null,
    aliases: (data.aliases || []).slice(0, 8),
    summary: data.summary || null,
    affectedPackages: fixes.slice(0, 12),
  };
}

function makeAuditReceipt(payload) {
  return crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

export async function runCveRisk(params = {}) {
  const chk = validateRiskParams(params);
  if (!chk.ok) throw new Error(chk.error);
  const cve = chk.cve;

  const [kevIndex, epssRes, nvdRes, osvRes] = await Promise.all([
    getCisaKevIndex(),
    fetchEpssBatch([cve]),
    fetchJsonWithTimeout(`${NVD_CVE_BASE}?cveId=${encodeURIComponent(cve)}`, 7500).catch((e) => ({ _err: e.message })),
    fetchJsonWithTimeout(`${OSV_VULN_BASE}/${encodeURIComponent(cve)}`, 6500).catch((e) => ({ _err: e.message })),
  ]);

  const kevItem = kevIndex.byCve.get(cve) || null;
  const epssItem = epssRes.map.get(cve) || { epss: 0, percentile: 0, date: null };
  const nvd = nvdRes?._err ? null : extractNvdSummary(nvdRes, cve);
  const osv = osvRes?._err ? null : extractOsvSummary(osvRes);
  const ransomwareKnown =
    String(kevItem?.knownRansomwareCampaignUse || "").toLowerCase() === "known";

  const decision = computeRemediationDecision({
    inKev: Boolean(kevItem),
    ransomwareKnown,
    epss: epssItem.epss,
    cvss: nvd?.cvssScore ?? null,
  });

  const core = {
    cve,
    assessedAt: new Date().toISOString(),
    decision,
    epss: {
      probability: epssItem.epss,
      probabilityPct: Number((epssItem.epss * 100).toFixed(3)),
      percentile: epssItem.percentile,
      percentilePct: Number((epssItem.percentile * 100).toFixed(2)),
      date: epssItem.date,
      error: epssRes.error || undefined,
    },
    cisaKev: kevItem
      ? {
          listed: true,
          vendorProject: kevItem.vendorProject || null,
          product: kevItem.product || null,
          vulnerabilityName: kevItem.vulnerabilityName || null,
          dateAdded: kevItem.dateAdded || null,
          dueDate: kevItem.dueDate || null,
          knownRansomwareCampaignUse: kevItem.knownRansomwareCampaignUse || "Unknown",
          requiredAction: kevItem.requiredAction || null,
        }
      : {
          listed: false,
          catalogVersion: kevIndex.catalogVersion || null,
          error: kevIndex.error || undefined,
        },
    nvd: nvd || { available: false, error: nvdRes?._err || "Not found in NVD" },
    osv: osv || { available: false, error: osvRes?._err || "No OSV advisory record" },
    sources: ["api.first.org/epss", "cisa.gov/kev", "services.nvd.nist.gov", "api.osv.dev"],
  };

  return {
    ...core,
    auditReceipt: makeAuditReceipt(core),
  };
}

export async function runCveTriage(params = {}) {
  const chk = validateTriageParams(params);
  if (!chk.ok) throw new Error(chk.error);
  const cves = chk.cves;

  const [kevIndex, epssRes] = await Promise.all([getCisaKevIndex(), fetchEpssBatch(cves)]);

  const items = cves.map((cve) => {
    const kevItem = kevIndex.byCve.get(cve) || null;
    const epssItem = epssRes.map.get(cve) || { epss: 0, percentile: 0, date: null };
    const ransomwareKnown =
      String(kevItem?.knownRansomwareCampaignUse || "").toLowerCase() === "known";
    const decision = computeRemediationDecision({
      inKev: Boolean(kevItem),
      ransomwareKnown,
      epss: epssItem.epss,
      cvss: null,
    });
    return {
      cve,
      priority: decision.priority,
      slaHours: decision.slaHours,
      reason: decision.reason,
      inCisaKev: Boolean(kevItem),
      knownRansomware: ransomwareKnown,
      kevDueDate: kevItem?.dueDate || null,
      vendorProject: kevItem?.vendorProject || null,
      product: kevItem?.product || null,
      epssProbability: epssItem.epss,
      epssPercentile: epssItem.percentile,
    };
  });

  const order = { P0_IMMEDIATE: 0, P1_URGENT: 1, P2_SCHEDULED: 2, P3_BACKLOG: 3 };
  items.sort((a, b) => {
    const d = (order[a.priority] ?? 9) - (order[b.priority] ?? 9);
    if (d !== 0) return d;
    return b.epssProbability - a.epssProbability;
  });

  const summary = {
    total: items.length,
    p0Immediate: items.filter((i) => i.priority === "P0_IMMEDIATE").length,
    p1Urgent: items.filter((i) => i.priority === "P1_URGENT").length,
    p2Scheduled: items.filter((i) => i.priority === "P2_SCHEDULED").length,
    p3Backlog: items.filter((i) => i.priority === "P3_BACKLOG").length,
    cisaKevMatches: items.filter((i) => i.inCisaKev).length,
    ransomwareMatches: items.filter((i) => i.knownRansomware).length,
  };

  const core = {
    triagedAt: new Date().toISOString(),
    summary,
    queue: items,
    sources: ["api.first.org/epss", "cisa.gov/kev"],
  };

  return {
    ...core,
    auditReceipt: makeAuditReceipt(core),
  };
}

export async function runCveKevFeed(params = {}) {
  const chk = validateKevParams(params);
  if (!chk.ok) throw new Error(chk.error);

  const kevIndex = await getCisaKevIndex();
  const nowMs = Date.now();
  const vendorRx = chk.vendor ? chk.vendor.toLowerCase() : "";
  const productRx = chk.product ? chk.product.toLowerCase() : "";

  let filtered = kevIndex.items.slice();
  if (vendorRx) {
    filtered = filtered.filter((x) => String(x.vendorProject || "").toLowerCase().includes(vendorRx));
  }
  if (productRx) {
    filtered = filtered.filter((x) => String(x.product || "").toLowerCase().includes(productRx));
  }
  if (chk.ransomwareOnly) {
    filtered = filtered.filter(
      (x) => String(x.knownRansomwareCampaignUse || "").toLowerCase() === "known"
    );
  }
  if (chk.days !== null) {
    const cutoff = nowMs - chk.days * 86400 * 1000;
    filtered = filtered.filter((x) => {
      const ts = Date.parse(x.dateAdded || "");
      return Number.isFinite(ts) && ts >= cutoff;
    });
  }

  filtered.sort((a, b) => String(b.dateAdded || "").localeCompare(String(a.dateAdded || "")));
  const top = filtered.slice(0, chk.limit);
  const cves = top.map((x) => String(x.cveID || "").toUpperCase()).filter(Boolean);
  const epssRes = cves.length ? await fetchEpssBatch(cves) : { map: new Map() };

  const entries = top.map((x) => {
    const cve = String(x.cveID || "").toUpperCase();
    const ep = epssRes.map.get(cve) || { epss: null, percentile: null };
    return {
      cve,
      vendorProject: x.vendorProject || null,
      product: x.product || null,
      vulnerabilityName: x.vulnerabilityName || null,
      dateAdded: x.dateAdded || null,
      dueDate: x.dueDate || null,
      knownRansomwareCampaignUse: x.knownRansomwareCampaignUse || "Unknown",
      requiredAction: x.requiredAction || null,
      epssProbability: ep.epss,
      epssPercentile: ep.percentile,
    };
  });

  const core = {
    fetchedAt: new Date().toISOString(),
    catalogVersion: kevIndex.catalogVersion || null,
    dateReleased: kevIndex.dateReleased || null,
    totalCatalogCount: kevIndex.items.length,
    matchedCount: filtered.length,
    returnedCount: entries.length,
    filters: {
      vendor: chk.vendor || null,
      product: chk.product || null,
      ransomwareOnly: chk.ransomwareOnly,
      days: chk.days,
      limit: chk.limit,
    },
    entries,
    sources: ["cisa.gov/kev", "api.first.org/epss"],
  };

  return {
    ...core,
    auditReceipt: makeAuditReceipt(core),
  };
}

export function getSampleRisk() {
  return {
    sample: true,
    cve: DEFAULT_CVE,
    assessedAt: "2026-12-19T00:00:00.000Z",
    decision: {
      priority: "P0_IMMEDIATE",
      slaHours: 24,
      reason: "Extreme FIRST EPSS exploitation probability (>= 70% in 30 days)",
    },
    epss: {
      probability: 0.909,
      probabilityPct: 90.9,
      percentile: 0.99809,
      percentilePct: 99.81,
      date: "2026-12-18",
    },
    cisaKev: {
      listed: false,
      catalogVersion: "2026.12.18",
    },
    nvd: {
      id: "CVE-2024-3094",
      cvssScore: 10.0,
      cvssSeverity: "CRITICAL",
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
      cwes: ["CWE-506"],
    },
    osv: {
      id: "CVE-2024-3094",
      aliases: ["GHSA-rxwq-x6h5-x525"],
      affectedPackages: [{ ecosystem: "Debian", package: "xz-utils", fixedVersions: ["5.6.1+really5.4.5-1"] }],
    },
    auditReceipt: "sample-cvepulse-risk-cve-2024-3094",
  };
}

export function getSampleTriage() {
  return {
    sample: true,
    triagedAt: "2026-12-19T00:00:00.000Z",
    summary: {
      total: 4,
      p0Immediate: 4,
      p1Urgent: 0,
      p2Scheduled: 0,
      p3Backlog: 0,
      cisaKevMatches: 3,
      ransomwareMatches: 1,
    },
    queue: DEFAULT_CVE_BATCH.map((cve, idx) => ({
      cve,
      priority: "P0_IMMEDIATE",
      slaHours: 24,
      inCisaKev: cve !== "CVE-2024-3094",
      knownRansomware: cve === "CVE-2021-44228",
      epssProbability: Number((0.99 - idx * 0.03).toFixed(4)),
    })),
    auditReceipt: "sample-cvepulse-triage-batch",
  };
}

export function getSampleKev() {
  return {
    sample: true,
    fetchedAt: "2026-12-19T00:00:00.000Z",
    catalogVersion: "2026.12.19",
    totalCatalogCount: 1250,
    matchedCount: 2,
    returnedCount: 2,
    entries: [
      {
        cve: "CVE-2021-44228",
        vendorProject: "Apache",
        product: "Log4j2",
        vulnerabilityName: "Apache Log4j2 Remote Code Execution Vulnerability",
        dateAdded: "2021-12-10",
        dueDate: "2021-12-24",
        knownRansomwareCampaignUse: "Known",
        epssProbability: 0.974,
      },
      {
        cve: "CVE-2024-21626",
        vendorProject: "Linux Foundation",
        product: "runc",
        vulnerabilityName: "runc Container Escape Vulnerability",
        dateAdded: "2024-02-08",
        dueDate: "2024-02-29",
        knownRansomwareCampaignUse: "Unknown",
        epssProbability: 0.892,
      },
    ],
    auditReceipt: "sample-cvepulse-kev-feed",
  };
}
