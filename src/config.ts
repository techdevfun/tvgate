// Config and settings files: `tvgate init` scaffolds them, the other
// commands read them when present in the working directory.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { defaultConfig, detectPlatform } from "./scan.js";
import type { TvgateConfig, TvgateSettings } from "./types.js";

export const SETTINGS_FILE = "tvgate.json";
export const CONFIG_FILE = "tvgate.config.json";

export function defaultSettings(): TvgateSettings {
  return {
    version: 1,
    allowlist: [],
    expectedBranch: "15.84",
    disclosureDate: "2026-12-07",
  };
}

export function scaffold(dir: string): string[] {
  const written: string[] = [];
  const settingsPath = join(dir, SETTINGS_FILE);
  if (!existsSync(settingsPath)) {
    writeFileSync(
      settingsPath,
      `${JSON.stringify(defaultSettings(), null, 2)}\n`,
      "utf8",
    );
    written.push(SETTINGS_FILE);
  }
  const configPath = join(dir, CONFIG_FILE);
  if (!existsSync(configPath)) {
    writeFileSync(
      configPath,
      `${JSON.stringify(defaultConfig(detectPlatform()), null, 2)}\n`,
      "utf8",
    );
    written.push(CONFIG_FILE);
  }
  return written;
}

export function loadSettings(dir: string): TvgateSettings | null {
  const path = join(dir, SETTINGS_FILE);
  if (!existsSync(path)) return null;
  try {
    const raw = JSON.parse(readFileSync(path, "utf8")) as TvgateSettings;
    if (raw.version !== 1 || !Array.isArray(raw.allowlist)) return null;
    return raw;
  } catch {
    return null;
  }
}

export function loadConfig(dir: string): TvgateConfig | null {
  const path = join(dir, CONFIG_FILE);
  if (!existsSync(path)) return null;
  try {
    const raw = JSON.parse(readFileSync(path, "utf8")) as TvgateConfig;
    if (!Array.isArray(raw.roots) || typeof raw.maxDepth !== "number")
      return null;
    return raw;
  } catch {
    return null;
  }
}
