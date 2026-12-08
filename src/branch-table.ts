// Branch table for bulletin TV-2026-1017 (CVE-2026-125690).
//
// Every fixed build below was read from the vendor bulletin itself
// (https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/)
// on 2026-12-08 and cross-checked against three independent write-ups the
// same day. Mobile builds live in this table and in `explain` only: a host
// CLI cannot observe a phone install, so no verdict is ever derived from
// them (see Honest limits in the README).
//
// tvgate is not affiliated with TeamViewer GmbH. TeamViewer is a
// trademark of TeamViewer GmbH.

export const DISCLOSURE_DATE = "2026-12-07";
export const BULLETIN_ID = "TV-2026-1017";
export const CVE_ID = "CVE-2026-125690";
export const CVSS_SCORE = "10.0";
export const CVSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H";
export const BULLETIN_URL =
  "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/";
export const CVE_URL = "https://www.cve.org/CVERecord?id=CVE-2026-125690";
export const CHECKED_DATE = "2026-12-08";

export interface FixedBuild {
  branch: string;
  platform: string;
  fixed: string;
  note: string;
}

// Desktop fixed builds, keyed by (branch, platform). A branch that is not
// in this table is UNKNOWN, never SAFE.
export const DESKTOP_FIXED: FixedBuild[] = [
  {
    branch: "15.84",
    platform: "windows",
    fixed: "15.84.7",
    note: "Full Client, Host, QuickSupport, Portable, Windows ARM",
  },
  {
    branch: "15.84",
    platform: "linux",
    fixed: "15.84.7",
    note: "Full Client, Host, QuickSupport",
  },
  {
    branch: "15.84",
    platform: "macos",
    fixed: "15.84.7",
    note: "Full Client, Host, QuickSupport",
  },
  {
    branch: "15.64",
    platform: "windows",
    fixed: "15.64.12",
    note: "Windows 7 and 8 only: Full Client, Host, QuickSupport, Portable",
  },
  {
    branch: "14.7",
    platform: "windows",
    fixed: "14.7.48883",
    note: "Full Client, Host, QuickSupport",
  },
  {
    branch: "14.7",
    platform: "linux",
    fixed: "14.7.48883",
    note: "Full Client, Host, QuickSupport",
  },
  {
    branch: "14.7",
    platform: "macos",
    fixed: "14.7.48883",
    note: "Full Client, Host, QuickSupport",
  },
  {
    branch: "13.2",
    platform: "windows",
    fixed: "13.2.36233",
    note: "Full Client, Host, QuickSupport",
  },
  {
    branch: "13.2",
    platform: "linux",
    fixed: "13.2.154025",
    note: "Full Client, Host, QuickSupport",
  },
  {
    branch: "13.2",
    platform: "macos",
    fixed: "13.2.154024",
    note: "Full Client, Host, QuickSupport",
  },
];

export const MOBILE_FIXED: FixedBuild[] = [
  {
    branch: "15.84",
    platform: "android",
    fixed: "15.84.325",
    note: "QuickSupport Android",
  },
  {
    branch: "15.84",
    platform: "ios",
    fixed: "15.84.419",
    note: "QuickSupport iOS",
  },
  {
    branch: "15.84",
    platform: "android",
    fixed: "15.84.326",
    note: "Host Android",
  },
  {
    branch: "15.84",
    platform: "android",
    fixed: "15.84.322",
    note: "Assist AR Android",
  },
  {
    branch: "15.84",
    platform: "ios",
    fixed: "15.84.425",
    note: "Assist AR iOS",
  },
  {
    branch: "15.84",
    platform: "android",
    fixed: "15.84.317",
    note: "Assist AR Smartglasses",
  },
  {
    branch: "15.84",
    platform: "android",
    fixed: "15.84.316",
    note: "Android TeamViewerSDK",
  },
];

export const NOT_AFFECTED = [
  "TeamViewer DEX",
  "TeamViewer Frontline",
  "TeamViewer Engage",
];

export function fixedBuildFor(
  branch: string,
  platform: string,
): FixedBuild | null {
  return (
    DESKTOP_FIXED.find((b) => b.branch === branch && b.platform === platform) ??
    null
  );
}

// Map a parsed version onto its bulletin release line. The bulletin
// defines fixed builds per line, not per minor version: every 15.x
// build except the Windows 7/8 legacy line 15.64 belongs to the current
// line and is judged against 15.84.7, so 15.82.0 and 15.83.0 are
// EXPOSED, not "unknown branch". Anything outside the four known lines
// (15.84, 15.64, 14.7, 13.2) is unrecognised and stays UNKNOWN.
export function branchOfVersion(v: { parts: number[] }): string | null {
  const major = v.parts[0];
  const minor = v.parts[1];
  if (major === 15 && minor === 64) return "15.64";
  if (major === 15) return "15.84";
  if (major === 14 && minor === 7) return "14.7";
  if (major === 13 && minor === 2) return "13.2";
  return null;
}

export function knownBranches(): string[] {
  return [...new Set(DESKTOP_FIXED.map((b) => b.branch))];
}
