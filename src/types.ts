// Shared types for tvgate.
export type Verdict = "EXPOSED" | "AT-RISK" | "SAFE" | "UNKNOWN";
export type Platform = "linux" | "macos" | "windows" | "unknown";
export type Product =
  | "Full Client"
  | "Host"
  | "QuickSupport"
  | "QuickSupport Portable"
  | "Portable"
  | "Unknown";

export type DiscoverySource =
  "package-db" | "known-path" | "filesystem-walk" | "process" | "service";

export interface Install {
  product: Product;
  platform: Platform;
  branch: string | null;
  version: string | null;
  fixedBuild: string | null;
  path: string;
  source: DiscoverySource;
  serviceRunning: boolean | null;
  processRunning: boolean;
  verdict: Verdict;
  reason: string;
}

export interface Coverage {
  roots: string[];
  maxDepth: number;
  maxFiles: number;
  filesScanned: number;
  walkTruncated: boolean;
  sources: DiscoverySource[];
}

export interface Inventory {
  tool: "tvgate";
  version: string;
  generatedAt: string;
  hostname: string;
  os: Platform;
  root: string;
  coverage: Coverage;
  installs: Install[];
  verdict: Verdict;
  patchWindowDays: number;
  disclosureDate: string;
}

export interface TvgateConfig {
  roots: string[];
  maxDepth: number;
  maxFiles: number;
}

export interface TvgateSettings {
  version: 1;
  allowlist: string[];
  expectedBranch: string;
  disclosureDate: string;
}
