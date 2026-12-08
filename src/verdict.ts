// Verdict logic. Fail closed everywhere: anything we cannot prove safe
// is UNKNOWN, and anything below its branch's fixed build whose
// reachability cannot be excluded is EXPOSED.
//
// Per-install verdict (see README "Verdicts" for the plain-language rules):
//   EXPOSED  - version < fixed build of its branch AND (service running,
//              or a process running, or reachability not excluded).
//              A portable QuickSupport found on disk is always EXPOSED:
//              it can run at any time.
//   AT-RISK  - version < fixed build BUT the service is confirmed stopped.
//              Still must be patched; it is only not listening right now.
//   SAFE     - version >= fixed build of its branch.
//   UNKNOWN  - branch not recognised, version unparseable, or the sweep
//              could not run. Never inferred SAFE from missing data.
//
// Host verdict is worst-wins: EXPOSED > AT-RISK > UNKNOWN > SAFE.
// Exit codes: 0 SAFE, 1 EXPOSED or AT-RISK, 2 UNKNOWN or input error.

import { branchOfVersion, fixedBuildFor } from "./branch-table.js";
import type { Install, Platform, Verdict } from "./types.js";
import { compareVersions, parseVersion } from "./version.js";

export const EXIT_SAFE = 0;
export const EXIT_EXPOSED = 1;
export const EXIT_UNKNOWN = 2;

export function verdictExitCode(v: Verdict): number {
  if (v === "SAFE") return EXIT_SAFE;
  if (v === "UNKNOWN") return EXIT_UNKNOWN;
  return EXIT_EXPOSED;
}

const RANK: Record<Verdict, number> = {
  SAFE: 0,
  UNKNOWN: 1,
  "AT-RISK": 2,
  EXPOSED: 3,
};

export function worstVerdict(verdicts: Verdict[]): Verdict {
  let worst: Verdict = "SAFE";
  for (const v of verdicts) {
    if (RANK[v] > RANK[worst]) worst = v;
  }
  return worst;
}

export interface VerdictInput {
  product: Install["product"];
  platform: Platform;
  versionRaw: string | null;
  serviceRunning: boolean | null;
  processRunning: boolean;
}

export function judgeInstall(input: VerdictInput): {
  verdict: Verdict;
  branch: string | null;
  fixedBuild: string | null;
  reason: string;
} {
  const parsed = parseVersion(input.versionRaw);
  if (!parsed) {
    return {
      verdict: "UNKNOWN",
      branch: null,
      fixedBuild: null,
      reason: "version could not be parsed; cannot prove this install is safe",
    };
  }
  const branch = branchOfVersion(parsed);
  if (!branch) {
    return {
      verdict: "UNKNOWN",
      branch: null,
      fixedBuild: null,
      reason: `version ${parsed.raw} has no recognisable branch`,
    };
  }
  const fixed = fixedBuildFor(branch, input.platform);
  if (!fixed) {
    return {
      verdict: "UNKNOWN",
      branch,
      fixedBuild: null,
      reason:
        `branch ${branch} on ${input.platform} is not in the bulletin ` +
        `fixed-build table (TV-2026-1017); cannot prove this install is safe`,
    };
  }
  const fixedParsed = parseVersion(fixed.fixed);
  if (!fixedParsed) {
    return {
      verdict: "UNKNOWN",
      branch,
      fixedBuild: fixed.fixed,
      reason: "fixed-build table entry could not be parsed (internal error)",
    };
  }
  if (compareVersions(parsed, fixedParsed) >= 0) {
    return {
      verdict: "SAFE",
      branch,
      fixedBuild: fixed.fixed,
      reason: `${parsed.raw} is at or above the fixed build ${fixed.fixed} for branch ${branch}`,
    };
  }
  // Below the fixed build. Now decide EXPOSED vs AT-RISK.
  const below = `${parsed.raw} is below the fixed build ${fixed.fixed} for branch ${branch}`;
  if (
    input.product === "QuickSupport Portable" ||
    input.product === "Portable"
  ) {
    return {
      verdict: "EXPOSED",
      branch,
      fixedBuild: fixed.fixed,
      reason: `${below}; a portable client found on disk can run at any time`,
    };
  }
  if (input.serviceRunning === true || input.processRunning) {
    return {
      verdict: "EXPOSED",
      branch,
      fixedBuild: fixed.fixed,
      reason: `${below} and the service/process is running`,
    };
  }
  if (input.serviceRunning === false && !input.processRunning) {
    return {
      verdict: "AT-RISK",
      branch,
      fixedBuild: fixed.fixed,
      reason: `${below} but the service is stopped; patch it before restarting`,
    };
  }
  return {
    verdict: "EXPOSED",
    branch,
    fixedBuild: fixed.fixed,
    reason: `${below} and reachability could not be excluded (service state unknown)`,
  };
}
