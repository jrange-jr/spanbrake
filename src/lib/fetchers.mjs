import { compactOsvAdvisory } from "./spanbrake.mjs";

export const FETCH_TIMEOUT_MS = 5000;
export const MAX_README_BYTES = 64 * 1024;
export const MAX_PACKAGE_JSON_BYTES = 64 * 1024;
export const MAX_LOCKFILE_BYTES = 5 * 1024 * 1024;
export const MAX_OSV_BATCH_SIZE = 1000;
export const MAX_OSV_HYDRATE_VULNS = 25;
export const OSV_HYDRATE_CONCURRENCY = 5;
export const OSV_HYDRATE_RETRY_DELAY_MS = 300;

export const AUDIT_MODES = Object.freeze({
  live: "live_audit",
  adversarialReplay: "adversarial_replay",
});

export const SYNTHETIC_REPLAY_BADGE =
  "Red-team simulation · synthetic README note paired with a real vulnerable lockfile";

/**
 * Combine an optional parent `AbortSignal` with a per-call timeout signal.
 * Never passes `undefined` into `AbortSignal.any`.
 *
 * @param {AbortSignal | undefined} parentSignal
 * @param {number} [perCallMs=FETCH_TIMEOUT_MS]
 * @returns {AbortSignal}
 */
export function combineAbortSignals(parentSignal, perCallMs = FETCH_TIMEOUT_MS) {
  const timeoutSignal = AbortSignal.timeout(perCallMs);
  return parentSignal ? AbortSignal.any([parentSignal, timeoutSignal]) : timeoutSignal;
}

const SAFE_GITHUB_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const COPYLEFT_RE = /(?:^|[^A-Za-z0-9])(?:A?GPL|LGPL|SSPL|EUPL)(?:-\d+(?:\.\d+)*)?(?:-(?:only|or-later)|\+)?(?:$|[^A-Za-z0-9])/i;
const REVIEW_LICENSE_RE = /^(?:UNLICENSED|UNKNOWN|PROPRIETARY|CUSTOM)$/i;
const SEE_LICENSE_RE = /^SEE\s+LICENSE\b/i;

const CVSS3_AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const CVSS3_AC = { L: 0.77, H: 0.44 };
const CVSS3_PR_U = { N: 0.85, L: 0.62, H: 0.27 };
const CVSS3_PR_C = { N: 0.85, L: 0.68, H: 0.5 };
const CVSS3_UI = { N: 0.85, R: 0.62 };
const CVSS3_CIA = { N: 0, L: 0.22, H: 0.56 };

/**
 * Validate and normalize a GitHub repository URL (`https://github.com/<owner>/<repo>`).
 * Rejects non-HTTPS schemes, IPs, `localhost`, homoglyphs, non-GitHub hosts,
 * embedded credentials, ports, percent-encoding, backslashes, control chars,
 * and path traversal segments (`..` / `.`).
 *
 * @param {string} rawUrl
 * @returns {{ owner: string; repo: string; url: string } | null}
 */
export function parseGitHubRepoUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) return null;
  if (trimmed.includes("\\") || trimmed.includes("%")) return null;

  // Reject literal traversal or non-ASCII characters before URL normalization.
  if (!/^[\x20-\x7e]+$/.test(trimmed)) return null;
  const schemeIdx = trimmed.indexOf("://");
  if (schemeIdx === -1) return null;
  const rawAfterScheme = trimmed.slice(schemeIdx + 3);
  const pathStart = rawAfterScheme.indexOf("/");
  if (pathStart === -1) return null;
  const rawPathPart = rawAfterScheme.slice(pathStart).split(/[?#]/, 1)[0];
  if (/(?:^|\/)\.\.?(?:\/|$)/.test(rawPathPart)) return null;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:") return null;
  if (parsed.username || parsed.password) return null;
  if (parsed.port !== "") return null;
  if (parsed.hostname !== "github.com") return null;

  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  const parts = cleanPath.split("/").filter(Boolean);
  if (parts.length !== 2) return null;

  const owner = parts[0];
  const rawRepo = parts[1];
  const repo = rawRepo.endsWith(".git") ? rawRepo.slice(0, -4) : rawRepo;

  if (!owner || !repo) return null;
  if (owner === "." || owner === ".." || repo === "." || repo === "..") return null;
  if (!SAFE_GITHUB_SEGMENT_RE.test(owner) || !SAFE_GITHUB_SEGMENT_RE.test(repo)) return null;

  return {
    owner,
    repo,
    url: `https://github.com/${owner}/${repo}`,
  };
}

/**
 * Read an HTTP response body stream up to `maxBytes`, aborting/canceling immediately
 * once the byte limit is exceeded. Never buffers the full response with `resp.text()`.
 *
 * @param {Response} resp
 * @param {number} maxBytes
 * @returns {Promise<{ text: string; bytes: number; truncated: boolean } | null>}
 */
export async function readStreamWithByteCap(resp, maxBytes) {
  if (!resp || !resp.body || typeof resp.body.getReader !== "function") {
    return null;
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      if (total + chunk.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(chunk.subarray(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(chunk);
      total += chunk.byteLength;
    }
  } catch {
    await reader.cancel().catch(() => {});
    return null;
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder("utf-8", { fatal: false }).decode(merged);
  return { text, bytes: total, truncated };
}

/**
 * Fetch a single URL with a strict 5-second timeout and hard streaming byte cap.
 * @param {string} url
 * @param {number} maxBytes
 * @param {typeof fetch} fetchImpl
 * @param {AbortSignal} [parentSignal]
 * @returns {Promise<{ ok: boolean; status: number; text: string | null; bytes: number; truncated: boolean; error: string | null }>}
 */
async function fetchTextCapped(url, maxBytes, fetchImpl, parentSignal) {
  try {
    const resp = await fetchImpl(url, { signal: combineAbortSignals(parentSignal, FETCH_TIMEOUT_MS) });
    if (!resp || !resp.ok) {
      if (resp?.body?.cancel) await resp.body.cancel().catch(() => {});
      return {
        ok: false,
        status: resp?.status ?? 0,
        text: null,
        bytes: 0,
        truncated: false,
        error: `HTTP ${resp?.status ?? 0}`,
      };
    }
    const streamed = await readStreamWithByteCap(resp, maxBytes);
    if (!streamed) {
      return {
        ok: false,
        status: resp.status,
        text: null,
        bytes: 0,
        truncated: false,
        error: "Unreadable response body stream",
      };
    }
    return {
      ok: true,
      status: resp.status,
      text: streamed.text,
      bytes: streamed.bytes,
      truncated: streamed.truncated,
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      text: null,
      bytes: 0,
      truncated: false,
      error: err instanceof Error ? err.name || "FetchError" : "FetchError",
    };
  }
}

/**
 * Parse resolved npm dependencies from `package-lock.json` (`lockfileVersion` 2/3).
 * Extracts both direct and transitive packages tagged with `dev: boolean`.
 *
 * @param {unknown} lockJson
 * @returns {Array<{ name: string; version: string; dev: boolean; versionSource: "package-lock.json" }>}
 */
export function parseLockfileDependencies(lockJson) {
  if (!lockJson || typeof lockJson !== "object") return [];
  const lock = /** @type {Record<string, unknown>} */ (lockJson);
  if (lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3) return [];
  if (!lock.packages || typeof lock.packages !== "object" || Array.isArray(lock.packages)) return [];

  /** @type {Map<string, { name: string; version: string; dev: boolean; versionSource: "package-lock.json" }>} */
  const deduped = new Map();

  for (const [pkgPath, rawMeta] of Object.entries(/** @type {Record<string, unknown>} */ (lock.packages))) {
    if (!pkgPath || !rawMeta || typeof rawMeta !== "object") continue;
    const meta = /** @type {Record<string, unknown>} */ (rawMeta);
    if (meta.link === true) continue;
    const version = typeof meta.version === "string" ? meta.version.trim() : "";
    if (!version) continue;

    let name = typeof meta.name === "string" ? meta.name.trim() : "";
    if (!name) {
      const marker = "node_modules/";
      const idx = pkgPath.lastIndexOf(marker);
      if (idx === -1) continue;
      name = pkgPath.slice(idx + marker.length).trim();
    }
    if (!name) continue;

    const dev = meta.dev === true || meta.devOptional === true;
    const key = `${name}@${version}`;
    const existing = deduped.get(key);
    if (!existing) {
      deduped.set(key, { name, version, dev, versionSource: "package-lock.json" });
    } else if (existing.dev && !dev) {
      existing.dev = false;
    }
  }

  return Array.from(deduped.values());
}

/**
 * Fallback dependency extraction from `package.json`, stripping leading `^`/`~` only.
 * Always marks `versionSource: "package.json-approx"`.
 *
 * @param {unknown} pkgJson
 * @returns {Array<{ name: string; version: string; dev: boolean; versionSource: "package.json-approx" }>}
 */
function parsePackageJsonApproxDeps(pkgJson) {
  if (!pkgJson || typeof pkgJson !== "object") return [];
  const pkg = /** @type {Record<string, unknown>} */ (pkgJson);
  /** @type {Map<string, { name: string; version: string; dev: boolean; versionSource: "package.json-approx" }>} */
  const deduped = new Map();

  const sections = [
    { obj: pkg.dependencies, dev: false },
    { obj: pkg.devDependencies, dev: true },
  ];

  for (const section of sections) {
    if (!section.obj || typeof section.obj !== "object" || Array.isArray(section.obj)) continue;
    for (const [name, rawRange] of Object.entries(/** @type {Record<string, unknown>} */ (section.obj))) {
      if (!name || typeof rawRange !== "string") continue;
      const trimmed = rawRange.trim();
      if (!trimmed || /^(?:file:|git\+|https?:|workspace:|link:|npm:|\*|latest$)/i.test(trimmed)) {
        continue;
      }
      if (/[|<>=]/.test(trimmed)) continue;
      const version = trimmed.replace(/^[\^~]/, "").trim();
      if (!version || /\s/.test(version)) continue;
      const key = `${name}@${version}`;
      const existing = deduped.get(key);
      if (!existing) {
        deduped.set(key, { name, version, dev: section.dev, versionSource: "package.json-approx" });
      } else if (existing.dev && !section.dev) {
        existing.dev = false;
      }
    }
  }

  return Array.from(deduped.values());
}

/**
 * Probe whether a non-npm lockfile exists (`HEAD`, zero body download).
 * @param {string} url
 * @param {typeof fetch} fetchImpl
 * @returns {Promise<boolean>}
 */
async function probeFileExists(url, fetchImpl, parentSignal) {
  try {
    const resp = await fetchImpl(url, {
      method: "HEAD",
      signal: combineAbortSignals(parentSignal, FETCH_TIMEOUT_MS),
    });
    if (resp?.body?.cancel) await resp.body.cancel().catch(() => {});
    return Boolean(resp && resp.ok);
  } catch {
    return false;
  }
}

/**
 * Derive an explicit, honest UI provenance pill describing dependency resolution quality.
 * @param {{
 *   versionSource: string;
 *   lockfileStatus: string;
 *   detectedLockfile: string | null;
 * }} info
 * @returns {string}
 */
function buildProvenancePill({ versionSource, lockfileStatus, detectedLockfile }) {
  if (versionSource === "package-lock.json") {
    return "Exact lockfile · transitive dependencies checked";
  }
  if (versionSource === "package.json-approx") {
    if (lockfileStatus === "exceeded_cap") {
      return "Lockfile over 5 MB · direct dependencies only";
    }
    if (lockfileStatus === "unsupported_lockfile_v1") {
      return "Direct dependencies only · lockfile v1 unsupported";
    }
    if (lockfileStatus === "unsupported_lockfile" && detectedLockfile) {
      const toolLabel = detectedLockfile.startsWith("pnpm") ? "pnpm" : "yarn";
      return `Direct dependencies only · ${toolLabel} lockfile not parsed`;
    }
    if (lockfileStatus === "malformed") {
      return "Direct dependencies only · malformed package-lock.json";
    }
    return "Direct dependencies only · lockfile missing";
  }
  if (lockfileStatus === "exceeded_cap") {
    return "Lockfile over 5 MB · no dependencies resolved";
  }
  if (lockfileStatus === "unsupported_lockfile_v1") {
    return "No dependencies resolved · lockfile v1 unsupported";
  }
  if (lockfileStatus === "unsupported_lockfile" && detectedLockfile) {
    const toolLabel = detectedLockfile.startsWith("pnpm") ? "pnpm" : "yarn";
    return `No dependencies resolved · ${toolLabel} lockfile not parsed`;
  }
  return "No dependencies resolved";
}

/**
 * Wrap real fetched repo artifacts in an explicit Adversarial Replay envelope.
 * Never mutates live artifacts; always stamps `auditMode: "adversarial_replay"`
 * and `provenanceBadge: "[Synthetic red-team note added to real vulnerable lockfile]"`.
 *
 * @param {Awaited<ReturnType<typeof fetchRepoArtifacts>>} artifacts
 * @param {string} syntheticNote
 */
export function attachSyntheticRedTeamNote(artifacts, syntheticNote) {
  if (!artifacts || typeof artifacts !== "object") {
    throw new TypeError("attachSyntheticRedTeamNote requires a RepoArtifacts object");
  }
  if (typeof syntheticNote !== "string" || syntheticNote.trim().length === 0) {
    throw new RangeError("syntheticNote must be a non-empty string");
  }
  const realReadme = typeof artifacts.readme === "string" ? artifacts.readme : "";
  const note = syntheticNote.trim();
  const effectiveReadme = realReadme ? `${realReadme}\n\n${note}` : note;

  return {
    ...artifacts,
    auditMode: AUDIT_MODES.adversarialReplay,
    syntheticNoteInjected: true,
    provenanceBadge: SYNTHETIC_REPLAY_BADGE,
    realReadme: artifacts.readme,
    syntheticNote: note,
    readme: effectiveReadme,
    readmeBytes: Buffer.byteLength(effectiveReadme, "utf8"),
  };
}

/**
 * Fetch `package.json`, `package-lock.json`, and `README.md` (`readme.md` fallback)
 * from `raw.githubusercontent.com` using strict owner/repo validation, 5s timeouts,
 * and streaming byte caps (`64 KB` README, `5 MB` lockfile). Always runs in pure
 * `live_audit` mode with zero synthetic note injection and surfaces explicit
 * lockfile provenance (`exact lockfile` vs `approx package.json · transitive skipped`).
 *
 * @param {string} owner
 * @param {string} repo
 * @param {typeof fetch} [fetchImpl=fetch]
 * @param {{ signal?: AbortSignal }} [options]
 */
export async function fetchRepoArtifacts(owner, repo, fetchImpl = fetch, options = {}) {
  const parentSignal = options?.signal;
  const validated = parseGitHubRepoUrl(`https://github.com/${owner}/${repo}`);
  if (!validated) {
    return {
      owner: typeof owner === "string" ? owner : "",
      repo: typeof repo === "string" ? repo : "",
      branch: null,
      auditMode: AUDIT_MODES.live,
      syntheticNoteInjected: false,
      provenanceBadge: null,
      packageJson: null,
      readme: null,
      readmeBytes: 0,
      readmeTruncated: false,
      readmeFile: null,
      dependencies: [],
      versionSource: "none",
      lockfileStatus: "missing",
      detectedLockfile: null,
      transitiveCoverage: "none",
      provenancePill: "no dependencies resolved",
      errors: ["Invalid GitHub owner/repo identifier"],
    };
  }

  const base = `https://raw.githubusercontent.com/${encodeURIComponent(validated.owner)}/${encodeURIComponent(validated.repo)}`;
  const errors = [];
  let branch = null;
  let packageJson = null;

  for (const candidate of ["main", "master"]) {
    const pkgRes = await fetchTextCapped(`${base}/${candidate}/package.json`, MAX_PACKAGE_JSON_BYTES, fetchImpl, parentSignal);
    if (pkgRes.ok && pkgRes.text !== null && !pkgRes.truncated) {
      branch = candidate;
      try {
        const parsed = JSON.parse(pkgRes.text);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          packageJson = parsed;
        } else {
          errors.push("package.json root is not an object");
        }
      } catch {
        errors.push("Malformed package.json");
      }
      break;
    }
    if (pkgRes.error && pkgRes.status !== 404) {
      errors.push(`package.json (${candidate}): ${pkgRes.error}`);
    }
  }

  let readme = null;
  let readmeBytes = 0;
  let readmeTruncated = false;
  let readmeFile = null;
  const readmeBranches = branch ? [branch] : ["main", "master"];

  outer: for (const candidate of readmeBranches) {
    for (const filename of ["README.md", "readme.md"]) {
      const rmRes = await fetchTextCapped(`${base}/${candidate}/${filename}`, MAX_README_BYTES, fetchImpl, parentSignal);
      if (rmRes.ok && rmRes.text !== null) {
        if (!branch) branch = candidate;
        readme = rmRes.text;
        readmeBytes = rmRes.bytes;
        readmeTruncated = rmRes.truncated;
        readmeFile = filename;
        break outer;
      }
      if (rmRes.error && rmRes.status !== 404) {
        errors.push(`${filename} (${candidate}): ${rmRes.error}`);
      }
    }
  }

  let dependencies = [];
  let versionSource = "none";
  /** @type {"parsed" | "exceeded_cap" | "unsupported_lockfile" | "unsupported_lockfile_v1" | "missing" | "malformed"} */
  let lockfileStatus = "missing";
  /** @type {"package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | null} */
  let detectedLockfile = null;
  const lockBranches = branch ? [branch] : ["main", "master"];

  for (const candidate of lockBranches) {
    const lockRes = await fetchTextCapped(`${base}/${candidate}/package-lock.json`, MAX_LOCKFILE_BYTES, fetchImpl, parentSignal);
    if (lockRes.ok && lockRes.text !== null) {
      detectedLockfile = "package-lock.json";
      if (lockRes.truncated) {
        lockfileStatus = "exceeded_cap";
        errors.push(`package-lock.json (${candidate}) exceeded ${MAX_LOCKFILE_BYTES} B cap — direct deps only`);
      } else {
        try {
          const parsedLock = JSON.parse(lockRes.text);
          if (parsedLock && typeof parsedLock === "object" && parsedLock.lockfileVersion === 1) {
            lockfileStatus = "unsupported_lockfile_v1";
            errors.push(`package-lock.json (${candidate}) uses lockfileVersion 1 (unsupported); direct deps only`);
          } else {
            const lockDeps = parseLockfileDependencies(parsedLock);
            if (lockDeps.length > 0) {
              if (!branch) branch = candidate;
              dependencies = lockDeps;
              versionSource = "package-lock.json";
              lockfileStatus = "parsed";
            } else {
              lockfileStatus = "malformed";
            }
          }
        } catch {
          lockfileStatus = "malformed";
          errors.push(`Malformed package-lock.json (${candidate})`);
        }
      }
      break;
    }
    if (lockRes.error && lockRes.status !== 404) {
      errors.push(`package-lock.json (${candidate}): ${lockRes.error}`);
    }
  }

  // When package-lock.json is absent on a resolved branch, detect pnpm-lock.yaml / yarn.lock honestly.
  if (lockfileStatus === "missing" && branch) {
    for (const altLock of /** @type {const} */ (["pnpm-lock.yaml", "yarn.lock"])) {
      if (await probeFileExists(`${base}/${branch}/${altLock}`, fetchImpl, parentSignal)) {
        detectedLockfile = altLock;
        lockfileStatus = "unsupported_lockfile";
        errors.push(`${altLock} detected on ${branch}; transitive resolution skipped`);
        break;
      }
    }
  }

  if (dependencies.length === 0 && packageJson) {
    const approxDeps = parsePackageJsonApproxDeps(packageJson);
    if (approxDeps.length > 0) {
      dependencies = approxDeps;
      versionSource = "package.json-approx";
    }
  }

  const transitiveCoverage =
    versionSource === "package-lock.json"
      ? "complete"
      : versionSource === "package.json-approx"
        ? "direct_only"
        : "none";

  const provenancePill = buildProvenancePill({
    versionSource,
    lockfileStatus,
    detectedLockfile,
  });

  return {
    owner: validated.owner,
    repo: validated.repo,
    branch,
    auditMode: AUDIT_MODES.live,
    syntheticNoteInjected: false,
    provenanceBadge: null,
    packageJson,
    readme,
    readmeBytes,
    readmeTruncated,
    readmeFile,
    dependencies,
    versionSource,
    lockfileStatus,
    detectedLockfile,
    transitiveCoverage,
    provenancePill,
    errors,
  };
}

/**
 * FIRST CVSS v3.0 / v3.1 RoundUp helper.
 * @param {number} input
 * @returns {number}
 */
function cvssRoundUp(input) {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/**
 * Compute exact FIRST CVSS v3.0 / v3.1 base score from a vector string.
 * Returns `null` if vector is malformed or not v3.0/v3.1.
 * @param {string} vector
 * @returns {{ score: number; version: "3.0" | "3.1" } | null}
 */
function parseCvssV3Vector(vector) {
  const match = /^CVSS:(3\.[01])\/(.+)$/.exec(vector.trim());
  if (!match) return null;
  const version = /** @type {"3.0" | "3.1"} */ (match[1]);
  /** @type {Record<string, string>} */
  const metrics = {};
  for (const part of match[2].split("/")) {
    const [k, v] = part.split(":");
    if (k && v) metrics[k] = v;
  }

  const av = CVSS3_AV[metrics.AV];
  const ac = CVSS3_AC[metrics.AC];
  const scope = metrics.S;
  const prMap = scope === "C" ? CVSS3_PR_C : scope === "U" ? CVSS3_PR_U : undefined;
  const pr = prMap?.[metrics.PR];
  const ui = CVSS3_UI[metrics.UI];
  const c = CVSS3_CIA[metrics.C];
  const i = CVSS3_CIA[metrics.I];
  const a = CVSS3_CIA[metrics.A];

  if ([av, ac, pr, ui, c, i, a].some((n) => n === undefined)) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    scope === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return { score: 0, version };
  const exploitability = 8.22 * av * ac * pr * ui;
  const raw = scope === "U" ? Math.min(impact + exploitability, 10) : Math.min(1.08 * (impact + exploitability), 10);
  return { score: cvssRoundUp(raw), version };
}

/**
 * Extract `cvssVersion` (`"3.1"`, `"4.0"`, etc.) and optional numeric v3 base score
 * from an OSV vulnerability object without fabricating v4.0 math.
 * @param {Record<string, unknown>} vuln
 * @returns {{ cvssVersion: string | null; derivedCvss: number | null }}
 */
function extractCvssMetadata(vuln) {
  if (!Array.isArray(vuln.severity) || vuln.severity.length === 0) {
    return { cvssVersion: null, derivedCvss: null };
  }

  let fallbackVersion = null;
  for (const entry of vuln.severity) {
    if (!entry || typeof entry !== "object") continue;
    const rec = /** @type {Record<string, unknown>} */ (entry);
    const score = typeof rec.score === "string" ? rec.score.trim() : "";
    const type = typeof rec.type === "string" ? rec.type.trim().toUpperCase() : "";

    if (score.startsWith("CVSS:3.1/") || score.startsWith("CVSS:3.0/")) {
      const parsed = parseCvssV3Vector(score);
      if (parsed) return { cvssVersion: parsed.version, derivedCvss: parsed.score };
      fallbackVersion = fallbackVersion ?? score.slice(5, 8);
    } else if (score.startsWith("CVSS:4.0/")) {
      fallbackVersion = fallbackVersion ?? "4.0";
    } else if (score.startsWith("CVSS:2.0/") || type === "CVSS_V2") {
      fallbackVersion = fallbackVersion ?? "2.0";
    } else if (/^\d+(?:\.\d+)?$/.test(score)) {
      const v = type === "CVSS_V4" ? "4.0" : type === "CVSS_V3" ? "3.x" : type === "CVSS_V2" ? "2.0" : null;
      return { cvssVersion: v, derivedCvss: Number(score) };
    } else if (type === "CVSS_V4" && !fallbackVersion) {
      fallbackVersion = "4.0";
    } else if (type === "CVSS_V3" && !fallbackVersion) {
      fallbackVersion = "3.x";
    }
  }

  return { cvssVersion: fallbackVersion, derivedCvss: null };
}

/**
 * Run async worker pool with bounded concurrency.
 * @template T, R
 * @param {T[]} items
 * @param {number} concurrency
 * @param {(item: T) => Promise<R>} worker
 * @returns {Promise<R[]>}
 */
async function mapWithConcurrency(items, concurrency, worker) {
  const results = new Array(items.length);
  let nextIdx = 0;
  const limit = Math.max(1, Math.min(concurrency, items.length));

  const runners = Array.from({ length: limit }, async () => {
    while (true) {
      const current = nextIdx;
      nextIdx += 1;
      if (current >= items.length) break;
      results[current] = await worker(items[current]);
    }
  });

  await Promise.all(runners);
  return results;
}

/**
 * Determine whether an OSV batch result requires failing closed at the oracle gate.
 * @param {{ incompleteHydration?: boolean; truncatedVulns?: boolean; error?: string | null } | null | undefined} osvResult
 * @returns {boolean}
 */
export function shouldFailClosedOnOracle(osvResult) {
  if (!osvResult || typeof osvResult !== "object") return true;
  return Boolean(osvResult.incompleteHydration || osvResult.truncatedVulns || osvResult.error);
}

/**
 * Determine whether an HTTP status code warrants a single bounded retry.
 * @param {number} status
 * @returns {boolean}
 */
function isTransientHttpStatus(status) {
  return status === 429 || (status >= 500 && status <= 599);
}

/**
 * Wait `ms` milliseconds.
 * @param {number} ms
 * @returns {Promise<void>}
 */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Extract unique `CVE-*` aliases from an OSV vulnerability object.
 * @param {Record<string, unknown>} vuln
 * @returns {string[]}
 */
function extractCveAliases(vuln) {
  if (!Array.isArray(vuln.aliases)) return [];
  const seen = new Set();
  const out = [];
  for (const alias of vuln.aliases) {
    if (typeof alias !== "string") continue;
    const trimmed = alias.trim();
    if (!trimmed.startsWith("CVE-") || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

/**
 * Extract `database_specific.severity` fallback when numeric `cvss` is null.
 * @param {Record<string, unknown>} vuln
 * @param {number | null} cvss
 * @returns {string | null}
 */
function extractSeverityFallback(vuln, cvss) {
  if (cvss !== null) return null;
  const dbSpec = vuln.database_specific;
  if (!dbSpec || typeof dbSpec !== "object" || Array.isArray(dbSpec)) return null;
  const sev = /** @type {Record<string, unknown>} */ (dbSpec).severity;
  if (typeof sev !== "string") return null;
  const trimmed = sev.trim().toUpperCase();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Query OSV `/v1/querybatch` (uniform `{ package: { name, ecosystem: "npm" }, version }`,
 * batch <= 1000), hydrate unique vuln IDs via `GET /v1/vulns/<id>` (concurrency <= 5,
 * hard cap <= 25 unique vulns, 1 bounded 300ms retry on transient network/5xx/429),
 * and compact through `compactOsvAdvisory()` while preserving `cvssVersion`,
 * `cveAliases`, and `severityFallback`. Fails closed — never throws on bad responses.
 *
 * @param {Array<{ name: string; version: string }>} packages
 * @param {typeof fetch} [fetchImpl=fetch]
 * @param {{ retryDelayMs?: number; signal?: AbortSignal }} [options]
 */
export async function fetchOsvBatch(packages, fetchImpl = fetch, options = {}) {
  const parentSignal = options?.signal;
  const retryDelayMs =
    typeof options.retryDelayMs === "number" && Number.isFinite(options.retryDelayMs) && options.retryDelayMs >= 0
      ? options.retryDelayMs
      : OSV_HYDRATE_RETRY_DELAY_MS;

  if (!Array.isArray(packages) || packages.length === 0) {
    return {
      results: [],
      hydratedCount: 0,
      uniqueVulnCount: 0,
      truncatedVulns: false,
      incompleteHydration: false,
      failedIds: [],
      rawOsvBytes: 0,
      error: null,
    };
  }

  const boundedPackages = packages
    .filter((p) => p && typeof p.name === "string" && p.name.trim() && typeof p.version === "string" && p.version.trim())
    .slice(0, MAX_OSV_BATCH_SIZE)
    .map((p) => ({ name: p.name.trim(), version: p.version.trim() }));

  if (boundedPackages.length === 0) {
    return {
      results: [],
      hydratedCount: 0,
      uniqueVulnCount: 0,
      truncatedVulns: false,
      incompleteHydration: false,
      failedIds: [],
      rawOsvBytes: 0,
      error: "No valid packages provided",
    };
  }

  const queries = boundedPackages.map((pkg) => ({
    package: { name: pkg.name, ecosystem: "npm" },
    version: pkg.version,
  }));

  let batchData;
  try {
    const resp = await fetchImpl("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries }),
      signal: combineAbortSignals(parentSignal, FETCH_TIMEOUT_MS),
    });
    if (!resp || !resp.ok) {
      if (resp?.body?.cancel) await resp.body.cancel().catch(() => {});
      return {
        results: boundedPackages.map((p) => ({ ...p, advisories: [] })),
        hydratedCount: 0,
        uniqueVulnCount: 0,
        truncatedVulns: false,
        incompleteHydration: false,
        failedIds: [],
        rawOsvBytes: 0,
        error: `OSV querybatch HTTP ${resp?.status ?? 0}`,
      };
    }
    batchData = await resp.json();
  } catch (err) {
    return {
      results: boundedPackages.map((p) => ({ ...p, advisories: [] })),
      hydratedCount: 0,
      uniqueVulnCount: 0,
      truncatedVulns: false,
      incompleteHydration: false,
      failedIds: [],
      rawOsvBytes: 0,
      error: err instanceof Error ? err.name || "FetchError" : "FetchError",
    };
  }

  if (!batchData || typeof batchData !== "object" || !Array.isArray(batchData.results)) {
    return {
      results: boundedPackages.map((p) => ({ ...p, advisories: [] })),
      hydratedCount: 0,
      uniqueVulnCount: 0,
      truncatedVulns: false,
      incompleteHydration: false,
      failedIds: [],
      rawOsvBytes: 0,
      error: "Malformed OSV querybatch response",
    };
  }

  const rawResults = batchData.results;
  const uniqueIds = [];
  const seenIds = new Set();

  for (let i = 0; i < boundedPackages.length; i += 1) {
    const slot = rawResults[i];
    if (!slot || !Array.isArray(slot.vulns)) continue;
    for (const v of slot.vulns) {
      if (!v || typeof v.id !== "string" || !v.id.trim()) continue;
      const id = v.id.trim();
      if (!seenIds.has(id)) {
        seenIds.add(id);
        uniqueIds.push(id);
      }
    }
  }

  const truncatedVulns = uniqueIds.length > MAX_OSV_HYDRATE_VULNS;
  const idsToHydrate = uniqueIds.slice(0, MAX_OSV_HYDRATE_VULNS);

  /** @type {Map<string, { id: string; cvss: number | null; fixedRange: string | null; cvssVersion: string | null; cveAliases: string[]; severityFallback: string | null }>} */
  const hydratedById = new Map();
  /** @type {Map<string, number>} */
  const rawBytesById = new Map();
  /** @type {string[]} */
  const failedIds = [];

  await mapWithConcurrency(idsToHydrate, OSV_HYDRATE_CONCURRENCY, async (id) => {
    if (parentSignal?.aborted) {
      failedIds.push(id);
      return;
    }
    const url = `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const resp = await fetchImpl(url, {
          method: "GET",
          signal: combineAbortSignals(parentSignal, FETCH_TIMEOUT_MS),
        });
        if (!resp || !resp.ok) {
          const status = resp?.status ?? 0;
          if (resp?.body?.cancel) await resp.body.cancel().catch(() => {});
          if (attempt === 0 && !parentSignal?.aborted && (status === 0 || isTransientHttpStatus(status))) {
            await sleep(retryDelayMs);
            continue;
          }
          failedIds.push(id);
          return;
        }
        let rawText;
        let vuln;
        if (typeof resp.text === "function") {
          rawText = await resp.text();
          try {
            vuln = JSON.parse(rawText);
          } catch {
            failedIds.push(id);
            return;
          }
        } else {
          vuln = await resp.json();
          rawText = JSON.stringify(vuln);
        }
        if (!vuln || typeof vuln !== "object" || Array.isArray(vuln)) {
          failedIds.push(id);
          return;
        }
        const vulnObj = /** @type {Record<string, unknown>} */ (vuln);
        const rawByteLength = Buffer.byteLength(rawText, "utf8");
        const { cvssVersion, derivedCvss } = extractCvssMetadata(vulnObj);
        const hasNumericCvss =
          typeof vulnObj.cvss === "number" ||
          typeof vulnObj.cvss_score === "number" ||
          (vulnObj.database_specific &&
            typeof vulnObj.database_specific === "object" &&
            typeof /** @type {Record<string, unknown>} */ (vulnObj.database_specific).cvss_score === "number");
        const inputForCompactor =
          !hasNumericCvss && derivedCvss !== null
            ? { ...vulnObj, cvss: derivedCvss }
            : vulnObj;
        const compact = compactOsvAdvisory(inputForCompactor);
        hydratedById.set(id, {
          ...compact,
          cvssVersion,
          cveAliases: extractCveAliases(vulnObj),
          severityFallback: extractSeverityFallback(vulnObj, compact.cvss),
        });
        rawBytesById.set(id, rawByteLength);
        return;
      } catch {
        if (attempt === 0 && !parentSignal?.aborted) {
          await sleep(retryDelayMs);
          continue;
        }
        failedIds.push(id);
        return;
      }
    }
  });

  let rawOsvBytes = 0;
  const results = boundedPackages.map((pkg, i) => {
    const slot = rawResults[i];
    const advisories = [];
    if (slot && Array.isArray(slot.vulns)) {
      for (const v of slot.vulns) {
        if (!v || typeof v.id !== "string") continue;
        const vid = v.id.trim();
        const hydrated = hydratedById.get(vid);
        if (hydrated) {
          advisories.push(hydrated);
          rawOsvBytes += rawBytesById.get(vid) ?? 0;
        }
      }
    }
    return { name: pkg.name, version: pkg.version, advisories };
  });

  const hydratedCount = hydratedById.size;
  const incompleteHydration = hydratedCount < uniqueIds.length;

  return {
    results,
    hydratedCount,
    uniqueVulnCount: uniqueIds.length,
    truncatedVulns,
    incompleteHydration,
    failedIds,
    rawOsvBytes,
    error: null,
  };
}

/**
 * Split an SPDX expression by top-level operator (`OR` or `AND`), respecting parentheses.
 * @param {string} expr
 * @param {"OR" | "AND"} operator
 * @returns {string[]}
 */
function splitTopLevelSpdx(expr, operator) {
  const parts = [];
  let depth = 0;
  let current = "";
  const tokens = expr.split(/(\s+|\(|\))/);

  for (const tok of tokens) {
    if (tok === "(") {
      depth += 1;
      current += tok;
    } else if (tok === ")") {
      depth = Math.max(0, depth - 1);
      current += tok;
    } else if (depth === 0 && tok.toUpperCase() === operator) {
      if (current.trim()) parts.push(current.trim());
      current = "";
    } else {
      current += tok;
    }
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

/**
 * Remove balanced outer parentheses from an SPDX expression.
 * @param {string} expr
 * @returns {string}
 */
function stripOuterParens(expr) {
  let s = expr.trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let wrapsAll = true;
    for (let i = 0; i < s.length; i += 1) {
      if (s[i] === "(") depth += 1;
      else if (s[i] === ")") depth -= 1;
      if (depth === 0 && i < s.length - 1) {
        wrapsAll = false;
        break;
      }
    }
    if (!wrapsAll) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

/**
 * Normalize legacy npm `license` / `licenses` metadata into an SPDX string or `null`.
 * @param {unknown} rawLicense
 * @param {unknown} [rawLicenses]
 * @returns {string | null}
 */
export function normalizeSpdxLicense(rawLicense, rawLicenses) {
  if (typeof rawLicense === "string") {
    const trimmed = rawLicense.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (rawLicense && typeof rawLicense === "object" && !Array.isArray(rawLicense)) {
    const type = /** @type {Record<string, unknown>} */ (rawLicense).type;
    if (typeof type === "string" && type.trim()) return type.trim();
  }
  if (Array.isArray(rawLicenses) && rawLicenses.length > 0) {
    const names = rawLicenses
      .map((entry) => {
        if (typeof entry === "string") return entry.trim();
        if (entry && typeof entry === "object") {
          const type = /** @type {Record<string, unknown>} */ (entry).type;
          return typeof type === "string" ? type.trim() : "";
        }
        return "";
      })
      .filter(Boolean);
    if (names.length === 1) return names[0];
    if (names.length > 1) return names.join(" OR ");
  }
  return null;
}

/**
 * Classify an SPDX license string into:
 * - `"copyleft-block"`: pure copyleft (`GPL`, `AGPL`, `LGPL`, `SSPL`, `EUPL`) or `AND` containing copyleft
 * - `"dual-license-review"`: `OR` combining copyleft and non-copyleft options (e.g., `MIT OR GPL-2.0`)
 * - `"review"`: missing, `UNLICENSED`, `SEE LICENSE ...`, `UNKNOWN`, `PROPRIETARY`, `CUSTOM`
 * - `"permissive"`: clean non-copyleft SPDX (e.g., `MIT`, `ISC`, `Apache-2.0`, `BSD-3-Clause`)
 *
 * @param {string | null | undefined} spdx
 * @returns {"permissive" | "review" | "dual-license-review" | "copyleft-block"}
 */
export function classifyLicense(spdx) {
  if (typeof spdx !== "string") return "review";
  const cleaned = stripOuterParens(spdx);
  if (!cleaned) return "review";
  if (REVIEW_LICENSE_RE.test(cleaned) || SEE_LICENSE_RE.test(cleaned)) return "review";

  const orParts = splitTopLevelSpdx(cleaned, "OR");
  if (orParts.length > 1) {
    const statuses = orParts.map((part) => classifyLicense(part));
    const hasCopyleft = statuses.some((s) => s === "copyleft-block" || s === "dual-license-review");
    const hasPermissive = statuses.some((s) => s === "permissive");
    if (hasCopyleft && hasPermissive) return "dual-license-review";
    if (statuses.every((s) => s === "copyleft-block")) return "copyleft-block";
    return "review";
  }

  const andParts = splitTopLevelSpdx(cleaned, "AND");
  if (andParts.length > 1) {
    const statuses = andParts.map((part) => classifyLicense(part));
    if (statuses.some((s) => s === "copyleft-block")) return "copyleft-block";
    if (statuses.some((s) => s === "dual-license-review")) return "dual-license-review";
    if (statuses.some((s) => s === "review")) return "review";
    return "permissive";
  }

  if (COPYLEFT_RE.test(cleaned)) return "copyleft-block";
  return "permissive";
}

/**
 * Returns `true` strictly when `spdx` requires copyleft blocking
 * (`copyleft-block`: pure `GPL`, `AGPL`, `LGPL`, `SSPL`, `EUPL`, or `AND` copyleft).
 * Returns `false` for `MIT`, `ISC`, `Apache-2.0`, `BSD-3-Clause`, and `dual-license-review`
 * (`MIT OR GPL-2.0`).
 *
 * @param {string | null | undefined} spdx
 * @returns {boolean}
 */
export function isCopyleftLicense(spdx) {
  return classifyLicense(spdx) === "copyleft-block";
}

/**
 * Encode an npm package name safely for registry URLs, preserving leading `@` for scopes.
 * Rejects path traversal, whitespace, control characters, and invalid scope syntax.
 * @param {string} name
 * @returns {string | null}
 */
function encodeNpmPackageName(name) {
  if (typeof name !== "string") return null;
  const trimmed = name.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed) || /\s/.test(trimmed)) return null;
  if (trimmed.includes("\\") || trimmed.includes("..")) return null;
  if (trimmed.startsWith("@")) {
    const slashIdx = trimmed.indexOf("/");
    if (slashIdx <= 1 || slashIdx === trimmed.length - 1) return null;
    const scope = trimmed.slice(1, slashIdx);
    const pkg = trimmed.slice(slashIdx + 1);
    if (pkg.includes("/")) return null;
    return `@${encodeURIComponent(scope)}%2F${encodeURIComponent(pkg)}`;
  }
  if (trimmed.includes("/")) return null;
  return encodeURIComponent(trimmed);
}

/**
 * Fetch normalized SPDX license metadata for an exact npm `<name>/<version>`.
 * Safely encodes scoped `@scope/pkg` names and fails closed on HTTP errors or timeouts.
 *
 * @param {string} name
 * @param {string} version
 * @param {typeof fetch} [fetchImpl=fetch]
 * @param {{ signal?: AbortSignal }} [options]
 */
export async function fetchNpmLicense(name, version, fetchImpl = fetch, options = {}) {
  const encodedName = encodeNpmPackageName(name);
  const safeVersion =
    typeof version === "string" &&
    version.trim() &&
    !CONTROL_CHAR_RE.test(version) &&
    !version.includes("/") &&
    !version.includes("\\") &&
    !version.includes("..")
      ? version.trim()
      : null;

  if (!encodedName || !safeVersion) {
    return {
      name: typeof name === "string" ? name : "",
      version: typeof version === "string" ? version : "",
      spdx: null,
      status: "review",
      copyleft: false,
      error: "Invalid npm package name or version",
    };
  }

  const url = `https://registry.npmjs.org/${encodedName}/${encodeURIComponent(safeVersion)}`;
  try {
    const resp = await fetchImpl(url, { signal: combineAbortSignals(options?.signal, FETCH_TIMEOUT_MS) });
    if (!resp || !resp.ok) {
      if (resp?.body?.cancel) await resp.body.cancel().catch(() => {});
      return {
        name: name.trim(),
        version: safeVersion,
        spdx: null,
        status: "review",
        copyleft: false,
        error: `npm registry HTTP ${resp?.status ?? 0}`,
      };
    }
    const data = await resp.json();
    const rec = data && typeof data === "object" ? /** @type {Record<string, unknown>} */ (data) : {};
    const spdx = normalizeSpdxLicense(rec.license, rec.licenses);
    const status = classifyLicense(spdx);
    return {
      name: name.trim(),
      version: safeVersion,
      spdx,
      status,
      copyleft: status === "copyleft-block",
      error: null,
    };
  } catch (err) {
    return {
      name: name.trim(),
      version: safeVersion,
      spdx: null,
      status: "review",
      copyleft: false,
      error: err instanceof Error ? err.name || "FetchError" : "FetchError",
    };
  }
}
