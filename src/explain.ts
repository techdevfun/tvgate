// `tvgate explain` - the facts behind the verdicts, with sources and the
// date they were checked. No exploit detail, no speculation about the
// vulnerability mechanism (the vendor is withholding it), no claim that
// the flaw has been exploited (there is no evidence it has), and no
// invented patch deadline (the vendor published none).

import {
  BULLETIN_ID,
  BULLETIN_URL,
  CHECKED_DATE,
  CVE_ID,
  CVE_URL,
  CVSS_SCORE,
  CVSS_VECTOR,
  DESKTOP_FIXED,
  DISCLOSURE_DATE,
  MOBILE_FIXED,
  NOT_AFFECTED,
} from "./branch-table.js";

export const EXPLAIN_TOPICS = [
  "cve",
  "branches",
  "server-block",
  "inventory",
  "secondary",
] as const;
export type ExplainTopic = (typeof EXPLAIN_TOPICS)[number];

function fixedTableText(): string {
  const lines: string[] = ["Desktop fixed builds (bulletin TV-2026-1017):"];
  for (const b of DESKTOP_FIXED) {
    lines.push(`  ${b.branch} ${b.platform}: ${b.fixed} - ${b.note}`);
  }
  lines.push("Mobile fixed builds (same bulletin):");
  for (const b of MOBILE_FIXED) {
    lines.push(`  ${b.platform}: ${b.fixed} - ${b.note}`);
  }
  return lines.join("\n");
}

export function explain(topic: string): string | null {
  switch (topic) {
    case "cve":
      return [
        `explain: ${CVE_ID} (bulletin ${BULLETIN_ID})`,
        "",
        "A vulnerability chain in TeamViewer clients could allow an attacker",
        "to execute code on an affected device over a network. Unauthenticated,",
        "no user interaction, low complexity. Reported through the vendor bug",
        "bounty program on 2026-12-04; bulletin published 2026-12-07.",
        `CVSS 3.1 base score ${CVSS_SCORE} (Critical). Vector: ${CVSS_VECTOR}.`,
        "",
        "Affected: TeamViewer Remote, TeamViewer Tensor, TeamViewer ONE.",
        `Not affected: ${NOT_AFFECTED.join(", ")}.`,
        "",
        "Exploitation: at the time of publication there is NO indication the",
        "chain has been exploited, and to the best of the vendor's knowledge it",
        "was not publicly known before the bulletin. Do not claim otherwise.",
        "",
        "Fixed desktop build for the current branch: 15.84.7 (Full Client,",
        "Host, QuickSupport, Portable, Windows ARM; Windows, Linux, macOS).",
        "Legacy branches have their own fixed builds - see `tvgate explain branches`.",
        "",
        "If you cannot patch now, the vendor's own advice is to stop the",
        "TeamViewer applications and services until the update is applied.",
        "",
        `Source: ${BULLETIN_URL}`,
        `CVE record: ${CVE_URL}`,
        `Checked: ${CHECKED_DATE}`,
      ].join("\n");
    case "branches":
      return [
        "explain: fixed builds by branch",
        "",
        "One version threshold does not work for this bulletin: each branch",
        "has its own fixed build, and the 13.2 branch even differs by OS.",
        "tvgate judges every install against the fixed build of ITS branch.",
        "",
        fixedTableText(),
        "",
        `Source: ${BULLETIN_URL}`,
        `Checked: ${CHECKED_DATE}`,
      ].join("\n");
    case "server-block":
      return [
        "explain: server-side block (vendor-side, temporary)",
        "",
        "TeamViewer switched on a server-side restriction: devices running an",
        "affected version only accept connections from partners that have",
        "successfully connected to them before. New connections to these",
        "devices are only possible once they have been updated.",
        "",
        "This is a speed bump, not a patch. The vendor says so itself: the",
        "measure does not replace the security update. tvgate counts an",
        "unpatched install as EXPOSED even while the block is in place.",
        "",
        "tvgate cannot observe the server-side block from a host: it is",
        "vendor-side state, not something a local CLI can verify. That is",
        "an explicit limit, not a gap in the sweep.",
        "",
        `Source: ${BULLETIN_URL}`,
        `Checked: ${CHECKED_DATE}`,
      ].join("\n");
    case "inventory":
      return [
        "explain: why discovery matters more than a version check",
        "",
        "The question is not whether you have TeamViewer. It is whether you",
        "know everywhere it is installed. A fleet usually has installs the",
        "inventory never saw: a Host on an old laptop, a QuickSupport left",
        "in Downloads, a vendor machine nobody owns.",
        "",
        "Independent data point: Acronis analysed about 1.8 million endpoints",
        "(01/2025-03/2026) and found 63% had two or more remote-access tools",
        "installed, 22% had three or more. (Reported by ingite.com, read 2026-12-08.)",
        "",
        "tvgate sweeps the package database, known install paths, a bounded",
        "filesystem walk, running processes and the service state, then judges",
        "each install against the fixed build of its own branch. A sweep that",
        "finds nothing is reported as SAFE only with its coverage attached:",
        "a sweep that did not see an install is not proof there is none.",
        "",
        `Disclosure date for the patch window: ${DISCLOSURE_DATE}.`,
        `Bulletin: ${BULLETIN_URL} (checked ${CHECKED_DATE})`,
      ].join("\n");
    case "secondary":
      return [
        "explain: secondary issue CVE-2026-125686 (does not change verdicts)",
        "",
        "A local privilege escalation through the TeamViewer Audio driver",
        "(TV_Audio.sys), affecting Full Client and Host on Windows 15.80-15.83,",
        "fixed in 15.84. It is reported by Uptycs (2026-12-07) and tracked as",
        "CVE-2026-125686.",
        "",
        "It does not change any tvgate verdict: every version below 15.84.7",
        "is already EXPOSED for CVE-2026-125690, which outranks it.",
        "",
        "Source: Uptycs threat bulletin, 2026-12-07; bulletin TV-2026-1017.",
        `Checked: ${CHECKED_DATE}`,
      ].join("\n");
    default:
      return null;
  }
}
