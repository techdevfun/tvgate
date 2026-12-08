// Host sweep: find every TeamViewer install on this machine.
//
// Sources, in order:
//   (a) package database (dpkg / rpm) when present
//   (b) known install paths per OS
//   (c) bounded filesystem walk over the configured roots
//   (d) running processes (ps)
//   (e) service status (systemd teamviewerd / launchd / Windows service)
//       - read-only: the tool never stops, starts or changes anything.
//
// The sweep is 100% offline: no network call happens anywhere in this file.
//
// `root` is the filesystem root the sweep treats as "/". It defaults to
// the real "/" and is only ever pointed elsewhere for fixtures and tests.
// When root is not "/", two fixture hooks apply (documented, test-only):
//   <root>/tvgate-services.json  - {"teamviewerd": "active" | "inactive"}
//   <root>/tvgate-processes.txt  - one process name per line
// They stand in for systemctl / ps, which cannot see a fixture tree.
// A real scan of "/" never reads them.

import { execFileSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  readFileSync,
  readdirSync,
  realpathSync,
} from "node:fs";
import { hostname, platform as osPlatform } from "node:os";
import { basename, join } from "node:path";
import { fixedBuildFor } from "./branch-table.js";
import type {
  Coverage,
  DiscoverySource,
  Install,
  Inventory,
  Platform,
  Product,
  TvgateConfig,
} from "./types.js";
import { judgeInstall } from "./verdict.js";
import { findVersion, parseVersion, patchWindowDays } from "./version.js";

export const VERSION = "0.1.0";

export function detectPlatform(): Platform {
  const p = osPlatform();
  if (p === "linux") return "linux";
  if (p === "darwin") return "macos";
  if (p === "win32") return "windows";
  return "unknown";
}

export function defaultRoots(os: Platform): string[] {
  if (os === "macos") return ["Applications", "opt", "usr/local/bin"];
  if (os === "windows") return ["Program Files", "Program Files (x86) "];
  return ["opt", "usr/bin", "usr/local/bin"];
}

export function defaultConfig(os: Platform): TvgateConfig {
  return { roots: defaultRoots(os), maxDepth: 4, maxFiles: 20000 };
}

export function knownPaths(os: Platform): string[] {
  if (os === "macos") {
    return [
      "Applications/TeamViewer.app/Contents/MacOS/TeamViewer",
      "Applications/TeamViewer Host.app/Contents/MacOS/TeamViewer",
      "Applications/TeamViewer QuickSupport.app/Contents/MacOS/TeamViewer",
    ];
  }
  if (os === "windows") {
    return [
      "Program Files/TeamViewer/TeamViewer.exe",
      "Program Files (x86)/TeamViewer/TeamViewer.exe",
    ];
  }
  return [
    "opt/teamviewer/teamviewer",
    "opt/teamviewer-host/teamviewer",
    "opt/teamviewer-qs/teamviewer",
    "opt/teamviewer-legacy/teamviewer",
    "usr/bin/teamviewer",
    "usr/local/bin/teamviewer",
  ];
}

// --- marker files -------------------------------------------------------
// A fixture install is a plain text file whose first lines may carry
// structured fields. Real binaries are handled by the same code path:
// --version output first, then a version-shaped token in the file head.
export interface Marker {
  product?: string;
  platform?: string;
  version?: string;
}

export function parseMarker(text: string): Marker {
  const out: Marker = {};
  for (const line of text.split("\n").slice(0, 12)) {
    const m = /^(Product|Platform|Version):\s*(.+?)\s*$/.exec(line);
    if (m) {
      const key = (m[1] as string).toLowerCase() as keyof Marker;
      out[key] = m[2] as string;
    }
  }
  return out;
}

export function detectProduct(path: string, marker?: Marker): Product {
  const m = (marker?.product ?? "").toLowerCase();
  if (m.includes("quicksupport portable") || m === "portable")
    return "QuickSupport Portable";
  if (m.includes("quicksupport")) return "QuickSupport";
  if (m === "host") return "Host";
  if (m.includes("full")) return "Full Client";
  const lower = path.toLowerCase();
  if (lower.includes("quicksupport") || lower.includes("teamviewerqs")) {
    if (
      lower.includes("portable") ||
      lower.includes("downloads") ||
      lower.includes("desktop")
    ) {
      return "QuickSupport Portable";
    }
    return "QuickSupport";
  }
  if (lower.includes("host")) return "Host";
  if (lower.includes("portable")) return "Portable";
  return "Full Client";
}

function readVersionFromPath(path: string): {
  version: string | null;
  marker: Marker;
} {
  let head: string;
  try {
    head = readFileSync(path, "utf8").slice(0, 4096);
  } catch {
    return { version: null, marker: {} };
  }
  const marker = parseMarker(head);
  if (marker.version && parseVersion(marker.version)) {
    return { version: marker.version.trim(), marker };
  }
  const found = findVersion(head);
  return { version: found ? found.raw : null, marker };
}

function tryBinaryVersion(path: string): string | null {
  try {
    const mode = lstatSync(path).mode;
    if ((mode & 0o111) === 0) return null;
    const out = execFileSync(path, ["--version"], {
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const found = findVersion(String(out));
    return found ? found.raw : null;
  } catch {
    return null;
  }
}

// --- package database ---------------------------------------------------

export interface PackageEntry {
  name: string;
  version: string;
}

// Parse `dpkg -l` output: lines starting with "ii" and a teamviewer name.
export function parseDpkgOutput(text: string): PackageEntry[] {
  const out: PackageEntry[] = [];
  for (const line of text.split("\n")) {
    const m = /^ii\s+(\S+)\s+(\S+)\s/.exec(line);
    if (m && (m[1] as string).toLowerCase().includes("teamviewer")) {
      out.push({ name: m[1] as string, version: m[2] as string });
    }
  }
  return out;
}

// Parse `rpm -qa` output: one "name-version-release" per line.
export function parseRpmOutput(text: string): PackageEntry[] {
  const out: PackageEntry[] = [];
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.toLowerCase().includes("teamviewer")) continue;
    const m = /^(teamviewer\S*)-(\d[\d.]*)-(\S+)$/i.exec(trimmed);
    if (m) out.push({ name: m[1] as string, version: m[2] as string });
  }
  return out;
}

function runQuiet(cmd: string, args: string[]): string | null {
  try {
    return execFileSync(cmd, args, {
      encoding: "utf8",
      timeout: 10000,
      stdio: ["ignore", "pipe", "pipe"],
    }) as string;
  } catch {
    return null;
  }
}

// --- processes and services ---------------------------------------------

// Parse `ps -eo comm` style output into a set of process names.
export function parsePsOutput(text: string): Set<string> {
  const names = new Set<string>();
  for (const line of text.split("\n")) {
    const name = line.trim().split(/\s+/)[0];
    if (name) names.add(name.toLowerCase());
  }
  return names;
}

function processRunning(names: Set<string>): boolean {
  for (const n of names) {
    if (n.includes("teamviewer")) return true;
  }
  return false;
}

export function parseSystemctlActive(text: string): boolean | null {
  const t = text.trim().toLowerCase();
  if (t === "active") return true;
  if (t === "inactive" || t === "failed" || t === "unknown") return false;
  return null;
}

function serviceStatus(os: Platform, root: string): boolean | null {
  if (root !== "/") {
    // Fixture hook: <root>/tvgate-services.json
    try {
      const raw = JSON.parse(
        readFileSync(join(root, "tvgate-services.json"), "utf8"),
      ) as {
        teamviewerd?: string;
      };
      if (raw.teamviewerd === "active") return true;
      if (raw.teamviewerd === "inactive") return false;
    } catch {
      // No hook file: fall through to the real check below only for "/".
    }
    return null;
  }
  if (os === "linux") {
    const out = runQuiet("systemctl", ["is-active", "teamviewerd"]);
    return out === null ? null : parseSystemctlActive(out);
  }
  if (os === "macos") {
    const out = runQuiet("launchctl", ["list"]);
    if (out === null) return null;
    return out.toLowerCase().includes("teamviewer") ? true : null;
  }
  if (os === "windows") {
    const out = runQuiet("sc", ["query", "TeamViewer"]);
    if (out === null) return null;
    return /RUNNING/i.test(out) ? true : /STOPPED/i.test(out) ? false : null;
  }
  return null;
}

function processesRunning(os: Platform, root: string): boolean {
  if (root !== "/") {
    try {
      const text = readFileSync(join(root, "tvgate-processes.txt"), "utf8");
      return processRunning(parsePsOutput(text));
    } catch {
      return false;
    }
  }
  if (os === "windows") return false;
  const out = runQuiet("ps", ["-eo", "comm"]);
  if (out === null) return false;
  return processRunning(parsePsOutput(out));
}

// --- filesystem walk ----------------------------------------------------

const WALK_NAME_RE = /teamviewer/i;

function walk(
  dir: string,
  depth: number,
  maxDepth: number,
  maxFiles: number,
  state: { files: number; truncated: boolean; found: string[] },
): void {
  if (depth > maxDepth || state.files >= maxFiles) {
    if (state.files >= maxFiles) state.truncated = true;
    return;
  }
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const entry of entries) {
    if (state.files >= maxFiles) {
      state.truncated = true;
      return;
    }
    const full = join(dir, entry);
    let st;
    try {
      st = lstatSync(full);
    } catch {
      continue;
    }
    state.files += 1;
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      if (depth < maxDepth) walk(full, depth + 1, maxDepth, maxFiles, state);
    } else if (st.isFile() && WALK_NAME_RE.test(entry)) {
      state.found.push(full);
    }
  }
}

// --- the sweep ----------------------------------------------------------

export interface ScanOptions {
  root?: string;
  os?: Platform;
  config?: TvgateConfig;
  asOf?: string;
}

export function scanHost(opts: ScanOptions = {}): Inventory {
  const os = opts.os ?? detectPlatform();
  // Keep the root exactly as passed: a relative root stays relative in
  // output, so demo transcripts never leak the builder's absolute paths.
  const root = opts.root ?? "/";
  const config = opts.config ?? defaultConfig(os);
  const asOf = opts.asOf ?? new Date().toISOString().slice(0, 10);
  const isFixtureRoot = root !== "/";

  const candidates = new Map<string, DiscoverySource>();
  const sourcesUsed = new Set<DiscoverySource>();

  // (a) package database - host-global, so only for a real "/" scan.
  // A fixture root has no package database to read.
  const dpkgOut = isFixtureRoot ? null : runQuiet("dpkg", ["-l"]);
  if (dpkgOut !== null) {
    sourcesUsed.add("package-db");
    for (const pkg of parseDpkgOutput(dpkgOut)) {
      const listed = runQuiet("dpkg", ["-L", pkg.name]);
      if (listed === null) continue;
      for (const line of listed.split("\n")) {
        const p = line.trim();
        if (/teamviewer$/i.test(p) && existsSync(p)) {
          candidates.set(p, "package-db");
        }
      }
    }
  }
  const rpmOut = dpkgOut === null ? runQuiet("rpm", ["-qa"]) : null;
  if (rpmOut !== null) {
    sourcesUsed.add("package-db");
    for (const pkg of parseRpmOutput(rpmOut)) {
      const listed = runQuiet("rpm", ["-ql", pkg.name]);
      if (listed === null) continue;
      for (const line of listed.split("\n")) {
        const p = line.trim();
        if (/teamviewer$/i.test(p) && existsSync(p)) {
          candidates.set(p, "package-db");
        }
      }
    }
  }

  // (b) known paths
  for (const rel of knownPaths(os)) {
    const full = join(root, rel);
    if (existsSync(full)) {
      candidates.set(full, "known-path");
      sourcesUsed.add("known-path");
    }
  }

  // (c) bounded walk
  const walkState = { files: 0, truncated: false, found: [] as string[] };
  for (const rel of config.roots) {
    const base = join(root, rel);
    if (existsSync(base))
      walk(base, 0, config.maxDepth, config.maxFiles, walkState);
  }
  for (const f of walkState.found) {
    if (!candidates.has(f)) candidates.set(f, "filesystem-walk");
  }
  if (walkState.found.length > 0) sourcesUsed.add("filesystem-walk");

  const service = serviceStatus(os, root);
  if (service !== null) sourcesUsed.add("service");
  const procRunning = processesRunning(os, root);
  if (procRunning) sourcesUsed.add("process");

  const installs: Install[] = [];
  for (const [path, source] of candidates) {
    // Skip the fixture hook files themselves and non-regular files.
    if (basename(path) === "tvgate-services.json") continue;
    let st;
    try {
      st = lstatSync(path);
    } catch {
      continue;
    }
    if (!st.isFile()) continue;
    const binaryVersion = tryBinaryVersion(path);
    const fromFile = readVersionFromPath(path);
    const versionRaw = binaryVersion ?? fromFile.version;
    const marker = fromFile.marker;
    const product = detectProduct(path, marker);
    const platform: Platform =
      marker.platform === "windows" ||
      marker.platform === "macos" ||
      marker.platform === "linux"
        ? (marker.platform as Platform)
        : os;
    const judged = judgeInstall({
      product,
      platform,
      versionRaw,
      serviceRunning:
        product === "Host" || product === "Full Client" ? service : null,
      processRunning: procRunning,
    });
    installs.push({
      product,
      platform,
      branch: judged.branch,
      version: versionRaw,
      fixedBuild: judged.fixedBuild,
      path,
      source,
      serviceRunning:
        product === "Host" || product === "Full Client" ? service : null,
      processRunning: procRunning,
      verdict: judged.verdict,
      reason: judged.reason,
    });
  }

  // Deterministic order: by path.
  installs.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const verdict =
    installs.length === 0
      ? "SAFE"
      : installs.some((i) => i.verdict === "EXPOSED")
        ? "EXPOSED"
        : installs.some((i) => i.verdict === "AT-RISK")
          ? "AT-RISK"
          : installs.some((i) => i.verdict === "UNKNOWN")
            ? "UNKNOWN"
            : "SAFE";

  const coverage: Coverage = {
    roots: config.roots.map((r) => join(root, r)),
    maxDepth: config.maxDepth,
    maxFiles: config.maxFiles,
    filesScanned: walkState.files,
    walkTruncated: walkState.truncated,
    sources: [...sourcesUsed],
  };

  return {
    tool: "tvgate",
    version: VERSION,
    generatedAt: new Date().toISOString(),
    hostname: hostname(),
    os,
    root,
    coverage,
    installs,
    verdict,
    patchWindowDays: patchWindowDays(asOf),
    disclosureDate: "2026-12-07",
  };
}

export function fixedBuildLabel(install: Install): string {
  if (!install.branch || !install.fixedBuild) return "no fixed build in table";
  const entry = fixedBuildFor(install.branch, install.platform);
  return entry ? `${install.fixedBuild} (${entry.note})` : install.fixedBuild;
}

export function realpathOrSelf(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
}
