#!/usr/bin/env node
// tvgate - find every TeamViewer install on a host and judge it against
// bulletin TV-2026-1017 (CVE-2026-125690, CVSS 10.0). Local, offline, zero
// dependencies. Read-only: nothing here stops, starts or updates anything.
//
// Exit codes: 0 SAFE, 1 EXPOSED or AT-RISK, 2 UNKNOWN or input error.

import { existsSync, readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { BULLETIN_ID, CHECKED_DATE, CVE_ID } from "./branch-table.js";
import { loadConfig, loadSettings, scaffold } from "./config.js";
import { explain, EXPLAIN_TOPICS } from "./explain.js";
import {
  diffInventories,
  mergeInventories,
  parseInventory,
} from "./inventory.js";
import { PLAYBOOK_HEADER, playbookFor } from "./playbook.js";
import { renderCheckLine, renderFleet, renderScan } from "./report.js";
import { VERSION, defaultConfig, detectPlatform, scanHost } from "./scan.js";
import type { Inventory, Platform } from "./types.js";
import { verdictExitCode } from "./verdict.js";
import { todayIso } from "./version.js";

const USAGE = `tvgate ${VERSION} - find every TeamViewer install and judge it against ${BULLETIN_ID} (${CVE_ID}, CVSS 10.0)

Usage:
  tvgate init [--dir <path>]              scaffold tvgate.json + tvgate.config.json
  tvgate scan [root] [--json] [--as-of YYYY-MM-DD]
                                               sweep a host (default root: /)
  tvgate check [--root <path>] [--as-of YYYY-MM-DD]
                                               one-line CI gate (exit 0/1/2)
  tvgate inventory [--root <path>] [--format json|table] [--as-of YYYY-MM-DD]
                                               export this host's inventory
  tvgate merge <inventory.json...> [--json]
                                               fleet view from host inventories
  tvgate playbook [--os linux|macos|windows]
                                               first-hour stopgap commands (printed, never run)
  tvgate diff --baseline <file> [--inventory <file>|--root <path>]
                                               regression vs a baseline inventory
  tvgate explain [cve|branches|server-block|inventory|secondary]
                                               facts, sources, checked dates
  tvgate --help | --version

Exit codes: 0 SAFE, 1 EXPOSED or AT-RISK, 2 UNKNOWN or input error.
100% offline in scan/check/inventory/merge/diff. No TeamViewer IDs, passwords
or session tokens are ever read or printed. Not affiliated with TeamViewer GmbH.`;

function fail(message: string): never {
  console.error(`tvgate: ${message}`);
  console.error("Run `tvgate --help` for usage.");
  process.exit(2);
}

function parseFlags(args: string[]): {
  flags: Map<string, string | true>;
  rest: string[];
} {
  const flags = new Map<string, string | true>();
  const rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "--json" || a === "--help" || a === "-h") {
      flags.set(a, true);
    } else if (a.startsWith("--") && i + 1 < args.length) {
      flags.set(a, args[i + 1] as string);
      i += 1;
    } else if (a.startsWith("--")) {
      fail(`flag ${a} needs a value`);
    } else {
      rest.push(a);
    }
  }
  return { flags, rest };
}

function flagStr(
  flags: Map<string, string | true>,
  name: string,
): string | undefined {
  const v = flags.get(name);
  return typeof v === "string" ? v : undefined;
}

function parseOs(value: string | undefined): Platform {
  if (!value) return detectPlatform();
  if (value === "linux" || value === "macos" || value === "windows")
    return value;
  fail(`--os must be linux, macos or windows (got ${value})`);
}

function readInventoryFile(path: string): Inventory {
  if (!existsSync(path)) fail(`inventory file not found: ${path}`);
  const inv = parseInventory(readFileSync(path, "utf8"));
  if (!inv) fail(`not a tvgate inventory file: ${path}`);
  return inv;
}

function currentInventory(
  flags: Map<string, string | true>,
  rest: string[],
): Inventory {
  const invFile = flagStr(flags, "--inventory");
  if (invFile) return readInventoryFile(invFile);
  const root = flagStr(flags, "--root") ?? rest[0] ?? "/";
  const asOf = flagStr(flags, "--as-of") ?? todayIso();
  const os = parseOs(flagStr(flags, "--os"));
  const config = loadConfig(process.cwd()) ?? defaultConfig(os);
  return scanHost({ root, os, config, asOf });
}

function main(): void {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    console.log(USAGE);
    return;
  }
  if (argv[0] === "--version" || argv[0] === "-v") {
    console.log(`tvgate ${VERSION}`);
    return;
  }

  const cmd = argv[0] as string;
  const { flags, rest } = parseFlags(argv.slice(1));

  if (cmd === "init") {
    const dir = resolve(flagStr(flags, "--dir") ?? process.cwd());
    const written = scaffold(dir);
    if (written.length === 0) {
      console.log(
        "init: tvgate.json and tvgate.config.json already exist; nothing overwritten",
      );
    } else {
      for (const f of written) console.log(`init: wrote ${f}`);
    }
    console.log(
      "init: edit tvgate.json (allowlist installs you already know about), then run: tvgate scan",
    );
    return;
  }

  if (cmd === "scan") {
    const root = rest[0] ?? "/";
    const asOf = flagStr(flags, "--as-of") ?? todayIso();
    const os = parseOs(flagStr(flags, "--os"));
    const config = loadConfig(process.cwd()) ?? defaultConfig(os);
    const inv = scanHost({ root, os, config, asOf });
    if (flags.has("--json")) {
      console.log(JSON.stringify(inv, null, 2));
    } else {
      console.log(renderScan(inv));
    }
    process.exit(verdictExitCode(inv.verdict));
  }

  if (cmd === "check") {
    const inv = currentInventory(flags, rest);
    console.log(renderCheckLine(inv));
    process.exit(verdictExitCode(inv.verdict));
  }

  if (cmd === "inventory") {
    const inv = currentInventory(flags, rest);
    const format = flagStr(flags, "--format") ?? "json";
    if (format === "table") {
      console.log(renderScan(inv));
    } else if (format === "json") {
      console.log(JSON.stringify(inv, null, 2));
    } else {
      fail(`--format must be json or table (got ${format})`);
    }
    return;
  }

  if (cmd === "merge") {
    if (rest.length === 0) fail("merge needs at least one inventory file");
    const inventories = rest.map((f) => readInventoryFile(f));
    const fleet = mergeInventories(inventories);
    if (flags.has("--json")) {
      console.log(JSON.stringify(fleet, null, 2));
    } else {
      console.log(renderFleet(fleet));
    }
    process.exit(verdictExitCode(fleet.verdict));
  }

  if (cmd === "playbook") {
    const os = parseOs(flagStr(flags, "--os"));
    const steps = playbookFor(os);
    console.log(
      `tvgate playbook (${os}) - ${BULLETIN_ID}, checked ${CHECKED_DATE}`,
    );
    console.log("");
    console.log(PLAYBOOK_HEADER);
    for (const step of steps) {
      console.log("");
      console.log(step.title);
      for (const c of step.commands) console.log(`  $ ${c}`);
      console.log(`  Note: ${step.note}`);
    }
    return;
  }

  if (cmd === "diff") {
    const baselineFile = flagStr(flags, "--baseline");
    if (!baselineFile) fail("diff needs --baseline <file>");
    const baseline = readInventoryFile(baselineFile);
    const current = currentInventory(flags, rest);
    const settings = loadSettings(process.cwd());
    const findings = diffInventories(
      baseline,
      current,
      settings?.allowlist ?? [],
    );
    if (flags.has("--json")) {
      console.log(
        JSON.stringify({ baseline: baselineFile, findings }, null, 2),
      );
    } else if (findings.length === 0) {
      console.log(
        "diff: no regressions vs baseline (no new installs, no version regressions, no newly exposed installs)",
      );
    } else {
      console.log(
        `diff: ${findings.length} regression(s) vs baseline ${basename(baselineFile)}:`,
      );
      for (const f of findings)
        console.log(`- [${f.kind}] ${f.path}: ${f.detail}`);
    }
    process.exit(findings.length === 0 ? 0 : 1);
  }

  if (cmd === "explain") {
    const topic = rest[0] ?? "cve";
    if (!(EXPLAIN_TOPICS as readonly string[]).includes(topic)) {
      fail(
        `unknown explain topic: ${topic} (try: ${EXPLAIN_TOPICS.join(", ")})`,
      );
    }
    const text = explain(topic);
    if (text === null) fail(`no explanation for topic: ${topic}`);
    console.log(text);
    return;
  }

  fail(`unknown command: ${cmd}`);
}

main();
