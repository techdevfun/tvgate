// Version parsing, comparison and branch detection.
//
// A version is a dot-separated numeric tuple, optionally followed by a
// pre-release suffix ("-beta", "-rc1"). The suffix makes the version
// parseable but the branch still has to be recognised: an unknown branch
// is UNKNOWN, never SAFE, even when the numbers look large.

export interface ParsedVersion {
  parts: number[];
  prerelease: string | null;
  raw: string;
}

const VERSION_RE = /^(\d+(?:\.\d+){1,3})(?:[-+]([0-9A-Za-z.-]+))?$/;

export function parseVersion(
  raw: string | null | undefined,
): ParsedVersion | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  const m = VERSION_RE.exec(trimmed);
  if (!m) return null;
  return {
    parts: (m[1] as string).split(".").map((n) => Number(n)),
    prerelease: m[2] ?? null,
    raw: trimmed,
  };
}

// Find the first version-looking token inside free text (binary --version
// output, a version file, a marker file). Returns null when nothing parses.
export function findVersion(text: string): ParsedVersion | null {
  const m = /\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?/.exec(text);
  if (!m) return null;
  return parseVersion(m[0]);
}

export function compareVersions(a: ParsedVersion, b: ParsedVersion): number {
  const len = Math.max(a.parts.length, b.parts.length);
  for (let i = 0; i < len; i++) {
    const x = a.parts[i] ?? 0;
    const y = b.parts[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  // Same numbers: a release beats a pre-release of the same numbers.
  if (a.prerelease === b.prerelease) return 0;
  if (a.prerelease === null) return 1;
  if (b.prerelease === null) return -1;
  return a.prerelease < b.prerelease ? -1 : 1;
}

export function compareVersionStrings(a: string, b: string): number {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb)
    throw new Error(`unparseable version in comparison: ${a} vs ${b}`);
  return compareVersions(pa, pb);
}

// Days from the disclosure date (2026-12-07) to `asOf` (YYYY-MM-DD).
// The patch window is a count of days since disclosure, never a deadline:
// the vendor published no patch deadline for this CVE.
export function patchWindowDays(
  asOf: string,
  disclosure = "2026-12-07",
): number {
  const d0 = Date.parse(`${disclosure}T00:00:00Z`);
  const d1 = Date.parse(`${asOf}T00:00:00Z`);
  if (Number.isNaN(d0) || Number.isNaN(d1)) return 0;
  return Math.max(0, Math.floor((d1 - d0) / 86400000));
}

export function todayIso(): string {
  return new Date().toISOString().slice(0, 10);
}
