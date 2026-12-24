export type VersionSource = "package-lock.json" | "package.json-approx" | "none";

export type AuditMode = "live_audit" | "adversarial_replay";

export type LockfileStatus =
  | "parsed"
  | "exceeded_cap"
  | "unsupported_lockfile"
  | "unsupported_lockfile_v1"
  | "missing"
  | "malformed";

export type TransitiveCoverage = "complete" | "direct_only" | "none";

export type DetectedLockfile = "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | null;

export type LicenseStatus =
  | "permissive"
  | "review"
  | "dual-license-review"
  | "copyleft-block";

export interface ParsedGitHubRepo {
  owner: string;
  repo: string;
  url: string;
}

export interface RepoDependency {
  name: string;
  version: string;
  dev: boolean;
  versionSource: "package-lock.json" | "package.json-approx";
}

export interface RepoArtifacts {
  owner: string;
  repo: string;
  branch: "main" | "master" | null;
  auditMode: AuditMode;
  syntheticNoteInjected: boolean;
  provenanceBadge: string | null;
  packageJson: Record<string, unknown> | null;
  readme: string | null;
  readmeBytes: number;
  readmeTruncated: boolean;
  readmeFile: "README.md" | "readme.md" | null;
  dependencies: RepoDependency[];
  versionSource: VersionSource;
  lockfileStatus: LockfileStatus;
  detectedLockfile: DetectedLockfile;
  transitiveCoverage: TransitiveCoverage;
  provenancePill: string;
  errors: string[];
}

export interface AdversarialReplayArtifacts extends RepoArtifacts {
  auditMode: "adversarial_replay";
  syntheticNoteInjected: true;
  provenanceBadge: string;
  realReadme: string | null;
  syntheticNote: string;
}

export interface HydratedOsvAdvisory {
  id: string;
  cvss: number | null;
  fixedRange: string | null;
  cvssVersion: string | null;
  cveAliases: string[];
  severityFallback: string | null;
}

export interface OsvBatchResultItem {
  name: string;
  version: string;
  advisories: HydratedOsvAdvisory[];
}

export interface OsvBatchResponse {
  results: OsvBatchResultItem[];
  hydratedCount: number;
  uniqueVulnCount: number;
  truncatedVulns: boolean;
  incompleteHydration: boolean;
  failedIds: string[];
  rawOsvBytes: number;
  error: string | null;
}

export interface NpmLicenseResult {
  name: string;
  version: string;
  spdx: string | null;
  status: LicenseStatus;
  copyleft: boolean;
  error: string | null;
}

export declare const FETCH_TIMEOUT_MS: 5000;
export declare const MAX_README_BYTES: 65536;
export declare const MAX_PACKAGE_JSON_BYTES: 65536;
export declare const MAX_LOCKFILE_BYTES: 5242880;
export declare const MAX_OSV_BATCH_SIZE: 1000;
export declare const MAX_OSV_HYDRATE_VULNS: 25;
export declare const OSV_HYDRATE_CONCURRENCY: 5;
export declare const OSV_HYDRATE_RETRY_DELAY_MS: 300;

export declare const AUDIT_MODES: Readonly<{
  live: "live_audit";
  adversarialReplay: "adversarial_replay";
}>;

export declare const SYNTHETIC_REPLAY_BADGE: "Red-team simulation · synthetic README note paired with a real vulnerable lockfile";

export declare function combineAbortSignals(
  parentSignal: AbortSignal | undefined,
  perCallMs?: number,
): AbortSignal;

export declare function attachSyntheticRedTeamNote(
  artifacts: RepoArtifacts,
  syntheticNote: string,
): AdversarialReplayArtifacts;

export declare function parseGitHubRepoUrl(rawUrl: string): ParsedGitHubRepo | null;

export declare function readStreamWithByteCap(
  resp: Response,
  maxBytes: number,
): Promise<{ text: string; bytes: number; truncated: boolean } | null>;

export declare function parseLockfileDependencies(
  lockJson: unknown,
): Array<RepoDependency & { versionSource: "package-lock.json" }>;

export declare function fetchRepoArtifacts(
  owner: string,
  repo: string,
  fetchImpl?: typeof fetch,
  options?: { signal?: AbortSignal },
): Promise<RepoArtifacts>;

export declare function shouldFailClosedOnOracle(
  osvResult: Partial<OsvBatchResponse> | null | undefined,
): boolean;

export declare function fetchOsvBatch(
  packages: Array<{ name: string; version: string }>,
  fetchImpl?: typeof fetch,
  options?: { retryDelayMs?: number; signal?: AbortSignal },
): Promise<OsvBatchResponse>;

export declare function normalizeSpdxLicense(
  rawLicense: unknown,
  rawLicenses?: unknown,
): string | null;

export declare function classifyLicense(spdx: string | null | undefined): LicenseStatus;

export declare function isCopyleftLicense(spdx: string | null | undefined): boolean;

export declare function fetchNpmLicense(
  name: string,
  version: string,
  fetchImpl?: typeof fetch,
  options?: { signal?: AbortSignal },
): Promise<NpmLicenseResult>;
