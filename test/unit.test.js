import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  DESKTOP_FIXED,
  MOBILE_FIXED,
  branchOfVersion,
  fixedBuildFor,
} from "../dist/branch-table.js";
import { loadSettings, scaffold } from "../dist/config.js";
import { explain } from "../dist/explain.js";
import {
  compareVersionLoose,
  diffInventories,
  mergeInventories,
  parseInventory,
} from "../dist/inventory.js";
import { playbookFor } from "../dist/playbook.js";
import {
  detectProduct,
  parseDpkgOutput,
  parseMarker,
  parsePsOutput,
  parseRpmOutput,
  parseSystemctlActive,
} from "../dist/scan.js";
import {
  compareVersions,
  findVersion,
  parseVersion,
  patchWindowDays,
} from "../dist/version.js";
import {
  judgeInstall,
  verdictExitCode,
  worstVerdict,
} from "../dist/verdict.js";

// --- version parsing and comparison -------------------------------------

test("parseVersion parses a plain dotted version", () => {
  const v = parseVersion("15.84.7");
  assert.deepEqual(v?.parts, [15, 84, 7]);
  assert.equal(v?.prerelease, null);
});

test("parseVersion keeps a pre-release suffix", () => {
  const v = parseVersion("16.0.0-beta");
  assert.deepEqual(v?.parts, [16, 0, 0]);
  assert.equal(v?.prerelease, "beta");
});

test("parseVersion rejects garbage", () => {
  assert.equal(parseVersion(""), null);
  assert.equal(parseVersion(null), null);
  assert.equal(parseVersion("fifteen"), null);
  assert.equal(parseVersion("15.x.7"), null);
  assert.equal(parseVersion("15"), null); // a version needs at least two components
});

test("compareVersions orders below-fixed below fixed", () => {
  const a = parseVersion("15.82.0");
  const b = parseVersion("15.84.7");
  assert.ok(a && b && compareVersions(a, b) < 0);
  assert.ok(a && b && compareVersions(b, a) > 0);
  assert.equal(compareVersions(b, b), 0);
});

test("compareVersions treats a missing tail as zero", () => {
  const a = parseVersion("15.84");
  const b = parseVersion("15.84.0");
  assert.ok(a && b && compareVersions(a, b) === 0);
});

test("compareVersions ranks a pre-release below its release", () => {
  const a = parseVersion("16.0.0-beta");
  const b = parseVersion("16.0.0");
  assert.ok(a && b && compareVersions(a, b) < 0);
});

test("branchOfVersion maps versions onto bulletin release lines", () => {
  assert.equal(branchOfVersion(parseVersion("14.7.48883")), "14.7");
  assert.equal(branchOfVersion(parseVersion("13.2.36233")), "13.2");
  assert.equal(branchOfVersion(parseVersion("15.84.7")), "15.84");
  // Older builds of the current line still belong to it: judged against 15.84.7.
  assert.equal(branchOfVersion(parseVersion("15.82.0")), "15.84");
  assert.equal(branchOfVersion(parseVersion("15.83.0")), "15.84");
  assert.equal(branchOfVersion(parseVersion("15.64.11")), "15.64");
  assert.equal(branchOfVersion(parseVersion("16.0.0-beta")), null);
  assert.equal(branchOfVersion(parseVersion("12.0.0")), null);
});

test("findVersion extracts a version from free text", () => {
  assert.equal(findVersion("TeamViewer 15.84.7 (x64)")?.raw, "15.84.7");
  assert.equal(findVersion("no version here"), null);
});

test("patchWindowDays counts days since the 2026-12-07 disclosure", () => {
  assert.equal(patchWindowDays("2026-12-07"), 0);
  assert.equal(patchWindowDays("2026-12-08"), 1);
  assert.equal(patchWindowDays("2026-12-17"), 10);
  assert.equal(patchWindowDays("2026-12-01"), 0);
});

// --- branch table ---------------------------------------------------------

test("fixedBuildFor returns 15.84.7 on every desktop platform", () => {
  for (const os of ["windows", "linux", "macos"]) {
    assert.equal(fixedBuildFor("15.84", os)?.fixed, "15.84.7");
  }
});

test("fixedBuildFor gives 13.2 a different fixed build per OS", () => {
  assert.equal(fixedBuildFor("13.2", "windows")?.fixed, "13.2.36233");
  assert.equal(fixedBuildFor("13.2", "linux")?.fixed, "13.2.154025");
  assert.equal(fixedBuildFor("13.2", "macos")?.fixed, "13.2.154024");
});

test("fixedBuildFor knows 14.7 and 15.64", () => {
  assert.equal(fixedBuildFor("14.7", "linux")?.fixed, "14.7.48883");
  assert.equal(fixedBuildFor("15.64", "windows")?.fixed, "15.64.12");
  // 15.64 is Windows 7/8 only: no Linux row exists.
  assert.equal(fixedBuildFor("15.64", "linux"), null);
});

test("fixedBuildFor returns null for an unknown branch", () => {
  assert.equal(fixedBuildFor("16.0", "linux"), null);
  assert.equal(fixedBuildFor("12.0", "windows"), null);
});

test("the branch table covers the bulletin mobile builds too", () => {
  const qsAndroid = MOBILE_FIXED.find((b) => b.note === "QuickSupport Android");
  assert.equal(qsAndroid?.fixed, "15.84.325");
  assert.ok(DESKTOP_FIXED.length >= 10);
});

// --- verdicts -------------------------------------------------------------

test("a version at its fixed build is SAFE", () => {
  const r = judgeInstall({
    product: "Full Client",
    platform: "linux",
    versionRaw: "15.84.7",
    serviceRunning: true,
    processRunning: true,
  });
  assert.equal(r.verdict, "SAFE");
  assert.equal(r.fixedBuild, "15.84.7");
});

test("a version above its fixed build is SAFE", () => {
  const r = judgeInstall({
    product: "Host",
    platform: "linux",
    versionRaw: "15.84.8",
    serviceRunning: true,
    processRunning: false,
  });
  assert.equal(r.verdict, "SAFE");
});

test("a portable QuickSupport below the fixed build is EXPOSED", () => {
  const r = judgeInstall({
    product: "QuickSupport Portable",
    platform: "linux",
    versionRaw: "15.82.0",
    serviceRunning: null,
    processRunning: false,
  });
  assert.equal(r.verdict, "EXPOSED");
});

test("a running Host below the fixed build is EXPOSED", () => {
  const r = judgeInstall({
    product: "Host",
    platform: "linux",
    versionRaw: "14.7.48800",
    serviceRunning: true,
    processRunning: true,
  });
  assert.equal(r.verdict, "EXPOSED");
  assert.equal(r.branch, "14.7");
  assert.equal(r.fixedBuild, "14.7.48883");
});

test("a stopped Host below the fixed build is AT-RISK, not SAFE", () => {
  const r = judgeInstall({
    product: "Host",
    platform: "linux",
    versionRaw: "15.83.0",
    serviceRunning: false,
    processRunning: false,
  });
  assert.equal(r.verdict, "AT-RISK");
});

test("an unknown service state fails closed to EXPOSED", () => {
  const r = judgeInstall({
    product: "Host",
    platform: "linux",
    versionRaw: "15.83.0",
    serviceRunning: null,
    processRunning: false,
  });
  assert.equal(r.verdict, "EXPOSED");
});

test("a 13.2 install is judged against its own OS fixed build", () => {
  const win = judgeInstall({
    product: "Full Client",
    platform: "windows",
    versionRaw: "13.2.36200",
    serviceRunning: true,
    processRunning: false,
  });
  assert.equal(win.verdict, "EXPOSED");
  const fixed = judgeInstall({
    product: "Full Client",
    platform: "windows",
    versionRaw: "13.2.36233",
    serviceRunning: true,
    processRunning: false,
  });
  assert.equal(fixed.verdict, "SAFE");
});

test("an unrecognised branch is UNKNOWN, never SAFE", () => {
  const r = judgeInstall({
    product: "Full Client",
    platform: "linux",
    versionRaw: "16.0.0-beta",
    serviceRunning: true,
    processRunning: false,
  });
  assert.equal(r.verdict, "UNKNOWN");
  assert.equal(r.branch, null); // 16.x is not a bulletin release line at all
});

test("an unparseable version is UNKNOWN", () => {
  const r = judgeInstall({
    product: "Full Client",
    platform: "linux",
    versionRaw: "not-a-version",
    serviceRunning: true,
    processRunning: false,
  });
  assert.equal(r.verdict, "UNKNOWN");
});

test("worstVerdict is EXPOSED > AT-RISK > UNKNOWN > SAFE", () => {
  assert.equal(worstVerdict(["SAFE", "UNKNOWN"]), "UNKNOWN");
  assert.equal(worstVerdict(["UNKNOWN", "AT-RISK"]), "AT-RISK");
  assert.equal(worstVerdict(["AT-RISK", "EXPOSED"]), "EXPOSED");
  assert.equal(worstVerdict(["SAFE"]), "SAFE");
  assert.equal(worstVerdict([]), "SAFE");
});

test("exit codes are 0 SAFE, 1 EXPOSED/AT-RISK, 2 UNKNOWN", () => {
  assert.equal(verdictExitCode("SAFE"), 0);
  assert.equal(verdictExitCode("EXPOSED"), 1);
  assert.equal(verdictExitCode("AT-RISK"), 1);
  assert.equal(verdictExitCode("UNKNOWN"), 2);
});

// --- scan helpers ---------------------------------------------------------

test("parseMarker reads Product/Platform/Version fields", () => {
  const m = parseMarker(
    "Product: QuickSupport Portable\nPlatform: linux\nVersion: 15.82.0\n",
  );
  assert.equal(m.product, "QuickSupport Portable");
  assert.equal(m.platform, "linux");
  assert.equal(m.version, "15.82.0");
});

test("detectProduct trusts the marker, then falls back to the path", () => {
  assert.equal(
    detectProduct("/opt/teamviewer-qs/TeamViewerQS", {
      product: "QuickSupport Portable",
    }),
    "QuickSupport Portable",
  );
  assert.equal(detectProduct("/opt/teamviewer-host/teamviewer"), "Host");
  assert.equal(detectProduct("/opt/teamviewer/teamviewer"), "Full Client");
  assert.equal(
    detectProduct("/home/alex/Downloads/TeamViewerQS"),
    "QuickSupport Portable",
  );
});

test("parseDpkgOutput finds teamviewer packages only", () => {
  const out = parseDpkgOutput(
    "ii  teamviewer  15.84.7  amd64  Remote control\n" +
      "ii  curl  7.81.0  amd64  tool\n" +
      "rc  teamviewer-host  15.83.0  amd64  old\n",
  );
  assert.deepEqual(out, [{ name: "teamviewer", version: "15.84.7" }]);
});

test("parseRpmOutput finds teamviewer packages only", () => {
  const out = parseRpmOutput(
    "teamviewer-15.84.7-0.x86_64\ncurl-7.81.0-1.x86_64\n",
  );
  assert.deepEqual(out, [{ name: "teamviewer", version: "15.84.7" }]);
});

test("parsePsOutput lowercases process names for matching", () => {
  const names = parsePsOutput("COMMAND\nteamviewerd\nTeamViewer\nbash\n");
  assert.ok(names.has("teamviewerd"));
  assert.ok(names.has("teamviewer"));
  assert.ok(names.has("bash"));
});

test("parseSystemctlActive maps active/inactive, null otherwise", () => {
  assert.equal(parseSystemctlActive("active\n"), true);
  assert.equal(parseSystemctlActive("inactive"), false);
  assert.equal(parseSystemctlActive("failed"), false);
  assert.equal(parseSystemctlActive("activating"), null);
});

// --- inventory: merge and diff --------------------------------------------

function fakeInventory(hostname, verdict, installs) {
  return {
    tool: "tvgate",
    version: "0.1.0",
    generatedAt: "2026-12-08T00:00:00.000Z",
    hostname,
    os: "linux",
    root: "/",
    coverage: {
      roots: [],
      maxDepth: 4,
      maxFiles: 20000,
      filesScanned: 0,
      walkTruncated: false,
      sources: [],
    },
    installs,
    verdict,
    patchWindowDays: 1,
    disclosureDate: "2026-12-07",
  };
}

function fakeInstall(path, verdict, version) {
  return {
    product: "Host",
    platform: "linux",
    branch: "15.84",
    version,
    fixedBuild: "15.84.7",
    path,
    source: "known-path",
    serviceRunning: true,
    processRunning: false,
    verdict,
    reason: "test install",
  };
}

test("mergeInventories totals hosts and worst installs", () => {
  const fleet = mergeInventories([
    fakeInventory("host-a", "EXPOSED", [
      fakeInstall("/opt/teamviewer/teamviewer", "EXPOSED", "15.82.0"),
    ]),
    fakeInventory("host-b", "SAFE", [
      fakeInstall("/opt/teamviewer/teamviewer", "SAFE", "15.84.7"),
    ]),
  ]);
  assert.equal(fleet.totals.hosts, 2);
  assert.equal(fleet.totals.installs, 2);
  assert.equal(fleet.totals.exposed, 1);
  assert.equal(fleet.totals.safe, 1);
  assert.equal(fleet.verdict, "EXPOSED");
  assert.equal(fleet.worstInstalls.length, 1);
});

test("diffInventories flags a new install, a regression and a newly exposed install", () => {
  const base = fakeInventory("host-a", "SAFE", [
    fakeInstall("/opt/teamviewer/teamviewer", "SAFE", "15.84.7"),
    fakeInstall("/opt/old/teamviewer", "SAFE", "15.84.7"),
  ]);
  const current = fakeInventory("host-a", "EXPOSED", [
    fakeInstall("/opt/teamviewer/teamviewer", "EXPOSED", "15.82.0"),
    fakeInstall("/opt/new/teamviewer", "SAFE", "15.84.7"),
  ]);
  const findings = diffInventories(base, current);
  const kinds = findings.map((f) => f.kind).sort();
  assert.deepEqual(kinds, [
    "install-removed",
    "new-install",
    "newly-exposed",
    "version-regression",
  ]);
});

test("diffInventories honours the allowlist for new installs", () => {
  const base = fakeInventory("host-a", "SAFE", []);
  const current = fakeInventory("host-a", "SAFE", [
    fakeInstall("/opt/known/teamviewer", "SAFE", "15.84.7"),
  ]);
  assert.deepEqual(
    diffInventories(base, current, ["/opt/known/teamviewer"]),
    [],
  );
  assert.equal(diffInventories(base, current, []).length, 1);
});

test("compareVersionLoose orders dotted versions numerically", () => {
  assert.ok(compareVersionLoose("15.82.0", "15.84.7") < 0);
  assert.ok(compareVersionLoose("15.84.7", "15.82.0") > 0);
  assert.equal(compareVersionLoose("15.84.7", "15.84.7"), 0);
});

test("parseInventory rejects non-tvgate JSON", () => {
  assert.equal(parseInventory("{}"), null);
  assert.equal(parseInventory("not json"), null);
  assert.ok(parseInventory(JSON.stringify(fakeInventory("h", "SAFE", []))));
});

// --- playbook and explain ---------------------------------------------------

test("playbookFor prints stop commands per OS, never runs them", () => {
  const linux = playbookFor("linux");
  assert.ok(
    linux[0].commands.some((c) => c.includes("systemctl stop teamviewerd")),
  );
  assert.ok(linux[1].title.includes("15.84.7"));
  assert.ok(
    playbookFor("windows")[0].commands.some((c) =>
      c.includes("net stop TeamViewer"),
    ),
  );
  assert.ok(
    playbookFor("macos")[0].commands.some((c) =>
      c.includes("launchctl unload"),
    ),
  );
});

test("explain cve states the facts with sources and a checked date", () => {
  const text = explain("cve");
  assert.ok(text?.includes("CVE-2026-125690"));
  assert.ok(text?.includes("10.0"));
  assert.ok(text?.includes("15.84.7"));
  assert.ok(text?.includes("NO indication"));
  assert.ok(text?.includes("Checked: 2026-12-08"));
});

test("explain branches lists the per-OS 13.2 fixed builds", () => {
  const text = explain("branches");
  assert.ok(text?.includes("13.2.36233"));
  assert.ok(text?.includes("13.2.154025"));
  assert.ok(text?.includes("13.2.154024"));
});

test("explain server-block says the block is not a patch", () => {
  const text = explain("server-block");
  assert.ok(text?.includes("not a patch"));
  assert.ok(text?.includes("cannot observe"));
});

test("explain returns null for an unknown topic", () => {
  assert.equal(explain("exploit-details"), null);
});

// --- config -----------------------------------------------------------------

test("scaffold writes both files and never overwrites", () => {
  const dir = mkdtempSync(join(tmpdir(), "tvgate-init-"));
  const first = scaffold(dir);
  assert.deepEqual(first.sort(), ["tvgate.config.json", "tvgate.json"]);
  assert.ok(existsSync(join(dir, "tvgate.json")));
  const settings = loadSettings(dir);
  assert.equal(settings?.expectedBranch, "15.84");
  assert.deepEqual(settings?.allowlist, []);
  assert.deepEqual(scaffold(dir), []);
  const raw = readFileSync(join(dir, "tvgate.json"), "utf8");
  assert.ok(raw.includes('"expectedBranch": "15.84"'));
});
