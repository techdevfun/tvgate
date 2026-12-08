// Plain-text report rendering. ASCII only, fixed-width columns, no colour
// codes: the output is meant to be pasted into CI logs and tickets.

import type { FleetView } from "./inventory.js";
import type { Install, Inventory } from "./types.js";

function pad(s: string, n: number): string {
  return s.length >= n ? s.slice(0, n) : s + " ".repeat(n - s.length);
}

export function renderScan(inv: Inventory): string {
  const lines: string[] = [];
  lines.push(
    `tvgate scan: ${inv.root} (as of ${inv.generatedAt.slice(0, 10)})`,
  );
  lines.push(
    `coverage: roots ${inv.coverage.roots.join(", ")}; depth ${inv.coverage.maxDepth}; ` +
      `${inv.coverage.filesScanned} files scanned${inv.coverage.walkTruncated ? " (walk truncated at maxFiles)" : ""}; ` +
      `sources: ${inv.coverage.sources.join(", ") || "none"}`,
  );
  lines.push(
    `patch window: day ${inv.patchWindowDays} since disclosure 2026-12-07 (bulletin TV-2026-1017, CVE-2026-125690, CVSS 10.0)`,
  );
  lines.push("");
  if (inv.installs.length === 0) {
    lines.push("No TeamViewer installs found in the swept roots.");
    lines.push(
      "A sweep that finds nothing is not proof there is none - see coverage above.",
    );
  } else {
    lines.push(
      `${pad("PRODUCT", 22)} ${pad("VERSION", 14)} ${pad("BRANCH", 7)} ${pad("FIXED", 14)} ${pad("VERDICT", 9)} PATH`,
    );
    for (const inst of inv.installs) {
      lines.push(
        `${pad(inst.product, 22)} ${pad(inst.version ?? "?", 14)} ${pad(inst.branch ?? "?", 7)} ` +
          `${pad(inst.fixedBuild ?? "-", 14)} ${pad(inst.verdict, 9)} ${inst.path}`,
      );
    }
    lines.push("");
    for (const inst of inv.installs) {
      lines.push(`- ${inst.path}: ${inst.reason}`);
    }
  }
  lines.push("");
  const counts = countVerdicts(inv.installs);
  lines.push(
    `Verdict: ${inv.verdict} (${counts.EXPOSED} exposed, ${counts["AT-RISK"]} at-risk, ${counts.UNKNOWN} unknown, ${counts.SAFE} safe) - exit ${exitFor(inv.verdict)}`,
  );
  return lines.join("\n");
}

export function countVerdicts(installs: Install[]): Record<string, number> {
  const counts: Record<string, number> = {
    EXPOSED: 0,
    "AT-RISK": 0,
    UNKNOWN: 0,
    SAFE: 0,
  };
  for (const i of installs) counts[i.verdict] = (counts[i.verdict] ?? 0) + 1;
  return counts;
}

export function exitFor(v: string): number {
  if (v === "SAFE") return 0;
  if (v === "UNKNOWN") return 2;
  return 1;
}

export function renderCheckLine(inv: Inventory): string {
  const counts = countVerdicts(inv.installs);
  if (inv.verdict === "SAFE") {
    return `GATE PASS - SAFE (${counts.SAFE} install(s) at or above fixed builds, patch window day ${inv.patchWindowDays})`;
  }
  if (inv.verdict === "UNKNOWN") {
    return `GATE UNKNOWN - ${counts.UNKNOWN} install(s) could not be judged; do not treat as safe (patch window day ${inv.patchWindowDays})`;
  }
  return (
    `GATE FAIL - ${inv.verdict} (${counts.EXPOSED} exposed, ${counts["AT-RISK"]} at-risk, ` +
    `${counts.UNKNOWN} unknown) - patch window day ${inv.patchWindowDays}; run: tvgate playbook`
  );
}

export function renderFleet(fleet: FleetView): string {
  const lines: string[] = [];
  lines.push(
    `tvgate merge: ${fleet.totals.hosts} host(s), ${fleet.totals.installs} install(s)`,
  );
  lines.push(
    `${pad("HOST", 24)} ${pad("OS", 8)} ${pad("VERDICT", 9)} ${pad("EXPOSED", 8)} ${pad("AT-RISK", 8)} ${pad("UNKNOWN", 8)} SAFE`,
  );
  for (const h of fleet.hosts) {
    lines.push(
      `${pad(h.hostname, 24)} ${pad(h.os, 8)} ${pad(h.verdict, 9)} ${pad(String(h.exposed), 8)} ` +
        `${pad(String(h.atRisk), 8)} ${pad(String(h.unknown), 8)} ${h.safe}`,
    );
  }
  lines.push("");
  lines.push(
    `Fleet verdict: ${fleet.verdict} (${fleet.totals.exposed} exposed, ${fleet.totals.atRisk} at-risk, ${fleet.totals.unknown} unknown, ${fleet.totals.safe} safe)`,
  );
  if (fleet.worstInstalls.length > 0) {
    lines.push("Worst installs:");
    for (const inst of fleet.worstInstalls) {
      lines.push(
        `- ${inst.product} ${inst.version ?? "?"} at ${inst.path}: ${inst.reason}`,
      );
    }
  }
  return lines.join("\n");
}
