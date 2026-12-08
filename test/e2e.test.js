import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const ROOT = new URL("..", import.meta.url).pathname;
const CLI = join(ROOT, "dist", "cli.js");
const FIX = join(ROOT, "test", "fixtures");

// Run the built CLI and capture stdout, stderr and exit code.
function run(args, cwd = ROOT) {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
  });
  return {
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
    code: res.status,
  };
}

function inventoryJson(fixture) {
  const r = run([
    "inventory",
    "--root",
    join(FIX, fixture),
    "--format",
    "json",
    "--as-of",
    "2026-12-08",
  ]);
  assert.equal(r.code, 0, r.stderr);
  return JSON.parse(r.stdout);
}

const TV_ID_RE = /\b\d{9,10}\b/;

test("e2e: scan fleet-mixed finds 3 EXPOSED + 1 SAFE, exit 1", () => {
  const r = run(["scan", join(FIX, "fleet-mixed"), "--as-of", "2026-12-08"]);
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.ok(r.stdout.includes("Verdict: EXPOSED"));
  assert.ok(r.stdout.includes("3 exposed"));
  assert.ok(r.stdout.includes("15.82.0"));
  assert.ok(r.stdout.includes("14.7.48800"));
  assert.ok(r.stdout.includes("13.2.36200"));
  assert.ok(r.stdout.includes("15.84.7"));
  assert.ok(r.stdout.includes("patch window: day 1"));
  assert.ok(
    !TV_ID_RE.test(r.stdout),
    "scan output must not contain a TeamViewer-ID-shaped number",
  );
});

test("e2e: scan clean-host is SAFE, exit 0", () => {
  const r = run(["scan", join(FIX, "clean-host"), "--as-of", "2026-12-08"]);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.ok(r.stdout.includes("Verdict: SAFE"));
});

test("e2e: scan stopped-host is AT-RISK, exit 1", () => {
  const r = run(["scan", join(FIX, "stopped-host"), "--as-of", "2026-12-08"]);
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.ok(r.stdout.includes("Verdict: AT-RISK"));
  assert.ok(r.stdout.includes("service is stopped"));
});

test("e2e: scan unknown-branch is UNKNOWN, exit 2", () => {
  const r = run(["scan", join(FIX, "unknown-branch"), "--as-of", "2026-12-08"]);
  assert.equal(r.code, 2, r.stdout + r.stderr);
  assert.ok(r.stdout.includes("Verdict: UNKNOWN"));
  assert.ok(r.stdout.includes("no recognisable branch"));
});

test("e2e: check prints one gate line per fixture", () => {
  const fail = run([
    "check",
    "--root",
    join(FIX, "fleet-mixed"),
    "--as-of",
    "2026-12-08",
  ]);
  assert.equal(fail.code, 1);
  assert.ok(fail.stdout.startsWith("GATE FAIL - EXPOSED"));
  assert.equal(fail.stdout.trim().split("\n").length, 1);
  const pass = run([
    "check",
    "--root",
    join(FIX, "clean-host"),
    "--as-of",
    "2026-12-08",
  ]);
  assert.equal(pass.code, 0);
  assert.ok(pass.stdout.startsWith("GATE PASS - SAFE"));
  const unknown = run([
    "check",
    "--root",
    join(FIX, "unknown-branch"),
    "--as-of",
    "2026-12-08",
  ]);
  assert.equal(unknown.code, 2);
  assert.ok(unknown.stdout.startsWith("GATE UNKNOWN"));
});

test("e2e: inventory --format json is valid and carries coverage", () => {
  const inv = inventoryJson("fleet-mixed");
  assert.equal(inv.tool, "tvgate");
  assert.equal(inv.verdict, "EXPOSED");
  assert.equal(inv.installs.length, 4);
  assert.equal(inv.patchWindowDays, 1);
  assert.equal(inv.disclosureDate, "2026-12-07");
  assert.ok(inv.coverage.roots.length > 0);
  assert.ok(inv.coverage.filesScanned > 0);
  const qs = inv.installs.find((i) => i.product === "QuickSupport Portable");
  assert.equal(qs.verdict, "EXPOSED");
  assert.equal(qs.fixedBuild, "15.84.7");
});

test("e2e: merge combines two host inventories into a fleet view", () => {
  const dir = mkdtempSync(join(tmpdir(), "tvgate-merge-"));
  try {
    const invA = inventoryJson("fleet-mixed");
    invA.hostname = "host-a";
    const invB = inventoryJson("clean-host");
    invB.hostname = "host-b";
    const a = join(dir, "a.json");
    const b = join(dir, "b.json");
    writeFileSync(a, JSON.stringify(invA));
    writeFileSync(b, JSON.stringify(invB));
    const r = run(["merge", a, b]);
    assert.equal(r.code, 1, r.stdout + r.stderr);
    assert.ok(r.stdout.includes("2 host(s), 6 install(s)"));
    assert.ok(r.stdout.includes("Fleet verdict: EXPOSED"));
    assert.ok(r.stdout.includes("host-a"));
    assert.ok(r.stdout.includes("host-b"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("e2e: diff flags fleet-mixed vs a clean baseline, and passes on identical input", () => {
  const dir = mkdtempSync(join(tmpdir(), "tvgate-diff-"));
  try {
    const base = join(dir, "baseline.json");
    const clean = inventoryJson("clean-host");
    writeFileSync(base, JSON.stringify(clean));
    const bad = run([
      "diff",
      "--baseline",
      base,
      "--inventory",
      (() => {
        const f = join(dir, "current.json");
        writeFileSync(f, JSON.stringify(inventoryJson("fleet-mixed")));
        return f;
      })(),
    ]);
    assert.equal(bad.code, 1);
    assert.ok(bad.stdout.includes("new-install"));
    const good = run(["diff", "--baseline", base, "--inventory", base]);
    assert.equal(good.code, 0);
    assert.ok(good.stdout.includes("no regressions"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("e2e: playbook prints stop commands and never runs them", () => {
  const r = run(["playbook", "--os", "linux"]);
  assert.equal(r.code, 0, r.stderr);
  assert.ok(r.stdout.includes("systemctl stop teamviewerd"));
  assert.ok(r.stdout.includes("15.84.7"));
  assert.ok(r.stdout.includes("never runs them"));
});

test("e2e: explain cve prints the bulletin facts", () => {
  const r = run(["explain", "cve"]);
  assert.equal(r.code, 0, r.stderr);
  assert.ok(r.stdout.includes("CVE-2026-125690"));
  assert.ok(r.stdout.includes("TV-2026-1017"));
  assert.ok(r.stdout.includes("10.0"));
});

test("e2e: init scaffolds both files in a fresh directory", () => {
  const dir = mkdtempSync(join(tmpdir(), "tvgate-e2e-init-"));
  try {
    const r = run(["init"], dir);
    assert.equal(r.code, 0, r.stderr);
    assert.ok(r.stdout.includes("init: wrote tvgate.json"));
    assert.ok(r.stdout.includes("init: wrote tvgate.config.json"));
    const settings = JSON.parse(readFileSync(join(dir, "tvgate.json"), "utf8"));
    assert.equal(settings.expectedBranch, "15.84");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("e2e: unknown command and bad flag exit 2 with usage", () => {
  const bad = run(["frobnicate"]);
  assert.equal(bad.code, 2);
  assert.ok(bad.stderr.includes("unknown command"));
  const badOs = run(["playbook", "--os", "plan9"]);
  assert.equal(badOs.code, 2);
});

test("e2e: --version and --help work", () => {
  assert.equal(run(["--version"]).stdout.trim(), "tvgate 0.1.0");
  assert.ok(run(["--help"]).stdout.includes("tvgate scan"));
});
