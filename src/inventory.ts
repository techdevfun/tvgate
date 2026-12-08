// Fleet merge and baseline diff. Both are offline: they only read the
// inventory JSON files you hand them, and never touch the network.

import type { Install, Inventory, Verdict } from "./types.js";
import { worstVerdict } from "./verdict.js";

export interface FleetHost {
  hostname: string;
  os: string;
  verdict: Verdict;
  installs: number;
  exposed: number;
  atRisk: number;
  unknown: number;
  safe: number;
  generatedAt: string;
}

export interface FleetView {
  tool: "tvgate";
  version: string;
  generatedAt: string;
  hosts: FleetHost[];
  totals: {
    hosts: number;
    installs: number;
    exposed: number;
    atRisk: number;
    unknown: number;
    safe: number;
  };
  verdict: Verdict;
  worstInstalls: Install[];
}

export function mergeInventories(inventories: Inventory[]): FleetView {
  const hosts: FleetHost[] = [];
  const totals = {
    hosts: 0,
    installs: 0,
    exposed: 0,
    atRisk: 0,
    unknown: 0,
    safe: 0,
  };
  const worst: Install[] = [];
  for (const inv of inventories) {
    const counts = { exposed: 0, atRisk: 0, unknown: 0, safe: 0 };
    for (const inst of inv.installs) {
      totals.installs += 1;
      if (inst.verdict === "EXPOSED") {
        counts.exposed += 1;
        totals.exposed += 1;
        worst.push(inst);
      } else if (inst.verdict === "AT-RISK") {
        counts.atRisk += 1;
        totals.atRisk += 1;
      } else if (inst.verdict === "UNKNOWN") {
        counts.unknown += 1;
        totals.unknown += 1;
      } else {
        counts.safe += 1;
        totals.safe += 1;
      }
    }
    totals.hosts += 1;
    hosts.push({
      hostname: inv.hostname,
      os: inv.os,
      verdict: inv.verdict,
      installs: inv.installs.length,
      exposed: counts.exposed,
      atRisk: counts.atRisk,
      unknown: counts.unknown,
      safe: counts.safe,
      generatedAt: inv.generatedAt,
    });
  }
  hosts.sort((a, b) => (a.hostname < b.hostname ? -1 : 1));
  return {
    tool: "tvgate",
    version: inventories[0]?.version ?? "0.1.0",
    generatedAt: new Date().toISOString(),
    hosts,
    totals,
    verdict: worstVerdict(hosts.map((h) => h.verdict)),
    worstInstalls: worst,
  };
}

export interface DiffFinding {
  kind:
    "new-install" | "version-regression" | "newly-exposed" | "install-removed";
  path: string;
  detail: string;
}

export function diffInventories(
  baseline: Inventory,
  current: Inventory,
  allowlist: string[] = [],
): DiffFinding[] {
  const findings: DiffFinding[] = [];
  const baseByPath = new Map(baseline.installs.map((i) => [i.path, i]));
  const currentByPath = new Map(current.installs.map((i) => [i.path, i]));

  for (const [path, inst] of currentByPath) {
    const base = baseByPath.get(path);
    if (!base) {
      if (allowlist.includes(path)) continue;
      findings.push({
        kind: "new-install",
        path,
        detail: `new install not in baseline: ${inst.product} ${inst.version ?? "unknown version"} (${inst.verdict})`,
      });
      continue;
    }
    if (inst.version && base.version && inst.version !== base.version) {
      const cmp = compareVersionLoose(inst.version, base.version);
      if (cmp < 0) {
        findings.push({
          kind: "version-regression",
          path,
          detail: `version went backwards: ${base.version} -> ${inst.version}`,
        });
      }
    }
    if (inst.verdict === "EXPOSED" && base.verdict !== "EXPOSED") {
      findings.push({
        kind: "newly-exposed",
        path,
        detail: `${inst.product} ${inst.version ?? ""} is newly EXPOSED (was ${base.verdict})`,
      });
    }
  }
  for (const [path, inst] of baseByPath) {
    if (!currentByPath.has(path)) {
      findings.push({
        kind: "install-removed",
        path,
        detail: `install gone since baseline: ${inst.product} ${inst.version ?? ""} (${inst.verdict})`,
      });
    }
  }
  findings.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return findings;
}

// Numeric dot-tuple comparison that tolerates a missing tail; returns
// negative when a < b. Used only for regression detection, never for
// verdicts (verdicts use the strict parser in version.ts).
export function compareVersionLoose(a: string, b: string): number {
  const pa = a.split(".").map((n) => Number(n));
  const pb = b.split(".").map((n) => Number(n));
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (Number.isNaN(x) || Number.isNaN(y)) return 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export function parseInventory(text: string): Inventory | null {
  try {
    const raw = JSON.parse(text) as Inventory;
    if (raw.tool !== "tvgate" || !Array.isArray(raw.installs)) return null;
    return raw;
  } catch {
    return null;
  }
}
