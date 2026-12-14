import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalizeJcs, parseCanonicalJsonBytes, parseStrictJson } from "./jcs.mjs";
import {
  formatHandle,
  parseAndVerifyPublicWasmBundle,
  parseHandle,
  verifyDomainSignature,
} from "./wasm-bundle.mjs";

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

/**
 * Reads a file as strict UTF-8 without BOM and parses it with duplicate-key rejection.
 */
export function readStrictJsonFile(filePath) {
  const rawBytes = readFileSync(filePath);
  if (
    rawBytes.length >= 3 &&
    rawBytes[0] === 0xef &&
    rawBytes[1] === 0xbb &&
    rawBytes[2] === 0xbf
  ) {
    throw new Error(`BAD_ENCODING: UTF-8 BOM rejected in ${filePath}.`);
  }
  let text;
  try {
    text = UTF8_DECODER.decode(rawBytes);
  } catch {
    throw new Error(`BAD_ENCODING: Invalid UTF-8 byte sequence in ${filePath}.`);
  }
  return parseStrictJson(text);
}

/**
 * Validates that an HTTPS URL uses TLS, carries no embedded credentials, and targets
 * neither loopback nor RFC 1918 / link-local private network addresses.
 */
export function assertPublicHttpsUrl(urlString, contextLabel) {
  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error(`BAD_ENCODING: Malformed URL "${urlString}" in ${contextLabel}.`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`POLICY_DENIED: Non-HTTPS URL "${urlString}" rejected in ${contextLabel}.`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error(
      `POLICY_DENIED: Credential-bearing URL "${urlString}" rejected in ${contextLabel}.`
    );
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.startsWith("[") ||
    host === "0.0.0.0"
  ) {
    throw new Error(
      `POLICY_DENIED: Loopback, local, or literal IPv6 host "${host}" rejected in ${contextLabel}.`
    );
  }
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((part) => Number.parseInt(part, 10));
    if (octets.some((octet) => octet > 255)) {
      throw new Error(`BAD_ENCODING: Invalid IPv4 literal "${host}" in ${contextLabel}.`);
    }
    const [o1, o2] = octets;
    if (
      o1 === 10 ||
      o1 === 127 ||
      o1 === 0 ||
      (o1 === 169 && o2 === 254) ||
      (o1 === 192 && o2 === 168) ||
      (o1 === 172 && o2 >= 16 && o2 <= 31)
    ) {
      throw new Error(
        `POLICY_DENIED: Private or loopback IPv4 address "${host}" rejected in ${contextLabel}.`
      );
    }
  }
}

function matchesSingleJsonType(value, expectedType) {
  switch (expectedType) {
    case "null":
      return value === null;
    case "boolean":
      return typeof value === "boolean";
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "string":
      return typeof value === "string";
    case "array":
      return Array.isArray(value);
    case "object":
      return value !== null && typeof value === "object" && !Array.isArray(value);
    default:
      return false;
  }
}

/**
 * Evaluates a JSON value against a Draft 2020-12 JSON Schema definition used by the
 * Circuit Authority repository. Unknown or disallowed properties fail closed.
 */
export function validateValueAgainstSchema(value, schema, pathLabel = "$") {
  if (schema.type !== undefined) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    const matched = allowedTypes.some((t) => matchesSingleJsonType(value, t));
    if (!matched) {
      throw new Error(
        `BAD_ENCODING: ${pathLabel} failed type constraint (expected ${allowedTypes.join("|")}).`
      );
    }
  }

  if (schema.const !== undefined && value !== schema.const) {
    throw new Error(
      `BAD_ENCODING: ${pathLabel} equals ${JSON.stringify(value)}; expected constant ${JSON.stringify(schema.const)}.`
    );
  }

  if (schema.enum !== undefined && !schema.enum.includes(value)) {
    throw new Error(
      `BAD_ENCODING: ${pathLabel} value ${JSON.stringify(value)} lies outside allowed enumeration.`
    );
  }

  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      throw new Error(
        `BAD_ENCODING: ${pathLabel} length ${value.length} falls below minimum ${schema.minLength}.`
      );
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      throw new Error(
        `BAD_ENCODING: ${pathLabel} length ${value.length} exceeds maximum ${schema.maxLength}.`
      );
    }
    if (schema.pattern !== undefined) {
      const regex = new RegExp(schema.pattern);
      if (!regex.test(value)) {
        throw new Error(
          `BAD_ENCODING: ${pathLabel} value "${value}" failed pattern ${schema.pattern}.`
        );
      }
    }
  }

  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) {
      throw new Error(
        `BAD_ENCODING: ${pathLabel} value ${value} falls below minimum ${schema.minimum}.`
      );
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      throw new Error(
        `BAD_ENCODING: ${pathLabel} value ${value} exceeds maximum ${schema.maximum}.`
      );
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      throw new Error(
        `BAD_ENCODING: ${pathLabel} item count ${value.length} falls below minimum ${schema.minItems}.`
      );
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      throw new Error(
        `BAD_ENCODING: ${pathLabel} item count ${value.length} exceeds maximum ${schema.maxItems}.`
      );
    }
    if (schema.uniqueItems === true) {
      const serializedItems = value.map((item) => canonicalizeJcs(item));
      if (new Set(serializedItems).size !== serializedItems.length) {
        throw new Error(`BAD_ENCODING: ${pathLabel} contains duplicate array items.`);
      }
    }
    if (schema.items !== undefined) {
      value.forEach((entry, idx) => {
        validateValueAgainstSchema(entry, schema.items, `${pathLabel}[${idx}]`);
      });
    }
  }

  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const keys = Object.keys(value);
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(value, reqKey)) {
          throw new Error(`BAD_ENCODING: ${pathLabel} omits required property "${reqKey}".`);
        }
      }
    }
    const propSchemas = schema.properties ?? {};
    if (schema.additionalProperties === false) {
      for (const key of keys) {
        if (!Object.prototype.hasOwnProperty.call(propSchemas, key)) {
          throw new Error(
            `BAD_ENCODING: ${pathLabel} contains unrecognized property "${key}".`
          );
        }
      }
    }
    for (const key of keys) {
      if (Object.prototype.hasOwnProperty.call(propSchemas, key)) {
        validateValueAgainstSchema(value[key], propSchemas[key], `${pathLabel}.${key}`);
      }
    }
  }
}

/**
 * Loads all five authoritative JSON Schemas from the repository schemas/ directory.
 */
export function loadAuthoritySchemas(repoRoot) {
  const schemasDir = path.join(repoRoot, "schemas");
  return {
    directoryRecord: readStrictJsonFile(path.join(schemasDir, "directory-record.schema.json")),
    statusRecord: readStrictJsonFile(path.join(schemasDir, "status-record.schema.json")),
    handleIndexEntry: readStrictJsonFile(path.join(schemasDir, "handle-index-entry.schema.json")),
    publicProfile: readStrictJsonFile(path.join(schemasDir, "public-profile.schema.json")),
    researchProject: readStrictJsonFile(path.join(schemasDir, "research-project.schema.json")),
  };
}

/**
 * Validates a signed ENI6MA-DIRECTORY-V1 wrapper against schema, issuer handle, subject handle,
 * timestamp ordering, HTTPS location rules, and ML-DSA-65 signature verification.
 */
export function validateDirectoryRecord(
  recordWrapper,
  { schema, authorityHandle, authoritySignPublicBytes, expectedHandle }
) {
  validateValueAgainstSchema(recordWrapper, schema, "directory.json");
  const { object: inner, signature } = recordWrapper;
  if (inner.issuer !== authorityHandle) {
    throw new Error(
      `UNTRUSTED_IDENTITY: Directory record issuer ${inner.issuer} disagrees with authority handle ${authorityHandle}.`
    );
  }
  if (expectedHandle && inner.handle !== expectedHandle) {
    throw new Error(
      `BAD_DIGEST: Directory record handle ${inner.handle} disagrees with path handle ${expectedHandle}.`
    );
  }
  const issuedMs = Date.parse(inner.issued_at);
  const expiresMs = Date.parse(inner.expires_at);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    throw new Error("BAD_ENCODING: Directory record expires_at fails to follow issued_at.");
  }
  inner.locations.forEach((loc, idx) => {
    assertPublicHttpsUrl(loc, `directory.json.object.locations[${idx}]`);
  });
  verifyDomainSignature("ENI6MA-DIRECTORY-V1", inner, signature, authoritySignPublicBytes);
  return true;
}

/**
 * Validates a signed ENI6MA-STATUS-V1 wrapper against schema, issuer handle, subject handle,
 * timestamp ordering, and ML-DSA-65 signature verification.
 */
export function validateStatusRecord(
  recordWrapper,
  { schema, authorityHandle, authoritySignPublicBytes, expectedHandle }
) {
  validateValueAgainstSchema(recordWrapper, schema, "status.json");
  const { object: inner, signature } = recordWrapper;
  if (inner.issuer !== authorityHandle) {
    throw new Error(
      `UNTRUSTED_IDENTITY: Status record issuer ${inner.issuer} disagrees with authority handle ${authorityHandle}.`
    );
  }
  if (expectedHandle && inner.handle !== expectedHandle) {
    throw new Error(
      `BAD_DIGEST: Status record handle ${inner.handle} disagrees with path handle ${expectedHandle}.`
    );
  }
  const issuedMs = Date.parse(inner.issued_at);
  const expiresMs = Date.parse(inner.expires_at);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    throw new Error("BAD_ENCODING: Status record expires_at fails to follow issued_at.");
  }
  verifyDomainSignature("ENI6MA-STATUS-V1", inner, signature, authoritySignPublicBytes);
  return true;
}

/**
 * Validates a confirmed developer research project record, enforcing non-commercial scope
 * (commercial_use === false) and sovereign ML-DSA-65 signature verification under ENI6MA-RESEARCH-PROJECT-V1.
 */
export function validateResearchProjectRecord(
  projectRecord,
  { schema, expectedSlug, developerSignPublicBytes }
) {
  if (projectRecord === null || typeof projectRecord !== "object" || Array.isArray(projectRecord)) {
    throw new Error("BAD_ENCODING: Research project record requires a JSON object.");
  }
  if (projectRecord.commercial_use !== false || projectRecord.scope !== "non-commercial-research") {
    throw new Error(
      "COMMERCIAL_PROHIBITED: Open-source Circuit Authority research registry prohibits commercial_use=true or commercial scopes; route commercial licensing to https://eni6ma.com."
    );
  }
  validateValueAgainstSchema(projectRecord, schema, `projects/${expectedSlug ?? "record"}.json`);
  if (expectedSlug && projectRecord.project_slug !== expectedSlug) {
    throw new Error(
      `BAD_ENCODING: project_slug "${projectRecord.project_slug}" disagrees with filename slug "${expectedSlug}".`
    );
  }
  assertPublicHttpsUrl(projectRecord.developer_github, "researchProject.developer_github");
  assertPublicHttpsUrl(projectRecord.project_repo, "researchProject.project_repo");
  if (
    projectRecord.bound_email !== undefined ||
    !Date.parse(projectRecord.registered_at)
  ) {
    if (!Number.isFinite(Date.parse(projectRecord.registered_at))) {
      throw new Error("BAD_ENCODING: Invalid registered_at timestamp in research project record.");
    }
  }

  const unsignedProject = {};
  for (const key of Object.keys(projectRecord)) {
    if (key !== "attestation_signature") {
      unsignedProject[key] = projectRecord[key];
    }
  }
  verifyDomainSignature(
    "ENI6MA-RESEARCH-PROJECT-V1",
    unsignedProject,
    projectRecord.attestation_signature,
    developerSignPublicBytes
  );
  return true;
}

/**
 * Validates the complete Circuit Authority repository directory structure, schemas,
 * canonical NDJSON index, authority-signed directory and status records, fallback public
 * WebAssembly bundles, sovereign-signed non-commercial research projects, and user starter template.
 */
export function validateAuthorityRepository(repoRoot) {
  const schemas = loadAuthoritySchemas(repoRoot);

  // 1. Validate authority public bundle at authority/authority-public.wasm
  const authorityWasmPath = path.join(repoRoot, "authority", "authority-public.wasm");
  if (!existsSync(authorityWasmPath)) {
    throw new Error("Missing authority public bundle at authority/authority-public.wasm.");
  }
  const authorityBundle = parseAndVerifyPublicWasmBundle(readFileSync(authorityWasmPath));

  // Map of verified handle -> parsed bundle (populated from handles/ and fixtures/synthetic/)
  const verifiedBundlesByHandle = new Map();
  verifiedBundlesByHandle.set(authorityBundle.handle, authorityBundle);

  const syntheticDir = path.join(repoRoot, "fixtures", "synthetic");
  if (existsSync(syntheticDir)) {
    for (const fileName of readdirSync(syntheticDir).sort()) {
      if (fileName.endsWith(".wasm")) {
        const wasmBytes = readFileSync(path.join(syntheticDir, fileName));
        const parsed = parseAndVerifyPublicWasmBundle(wasmBytes);
        verifiedBundlesByHandle.set(parsed.handle, parsed);
      }
    }
  }

  // 2. Validate index/handles.ndjson
  const indexFilePath = path.join(repoRoot, "index", "handles.ndjson");
  if (!existsSync(indexFilePath)) {
    throw new Error("Missing handle index at index/handles.ndjson.");
  }
  const rawIndexBytes = readFileSync(indexFilePath);
  let indexText;
  try {
    indexText = UTF8_DECODER.decode(rawIndexBytes);
  } catch {
    throw new Error("BAD_ENCODING: Invalid UTF-8 in index/handles.ndjson.");
  }
  if (!indexText.endsWith("\n")) {
    throw new Error("BAD_ENCODING: index/handles.ndjson requires a trailing LF newline.");
  }
  const rawLines = indexText.slice(0, -1).split("\n");
  if (rawLines.length === 0 || (rawLines.length === 1 && rawLines[0] === "")) {
    throw new Error("BAD_ENCODING: index/handles.ndjson contains zero handle entries.");
  }

  const indexBySha256 = new Map();
  const indexByHandle = new Map();

  rawLines.forEach((line, idx) => {
    const lineLabel = `index/handles.ndjson:${idx + 1}`;
    if (line.length === 0) {
      throw new Error(`BAD_ENCODING: Empty line at ${lineLabel}.`);
    }
    const { value: entry } = parseCanonicalJsonBytes(Buffer.from(line, "utf8"));
    validateValueAgainstSchema(entry, schemas.handleIndexEntry, lineLabel);

    const sha256 = parseHandle(entry.handle);
    if (indexBySha256.has(sha256)) {
      throw new Error(`CONFLICT: Duplicate handle ${entry.handle} in ${lineLabel}.`);
    }
    entry.locations.forEach((loc, locIdx) => {
      assertPublicHttpsUrl(loc, `${lineLabel}.locations[${locIdx}]`);
    });

    if (entry.hosting_mode === "self-github") {
      if (
        typeof entry.github_repo !== "string" ||
        !/^https:\/\/github\.com\/(?!eni6ma-org\/)[A-Za-z0-9-]+\/eni6ma$/.test(entry.github_repo)
      ) {
        throw new Error(
          `BAD_ENCODING: ${lineLabel} with self-github mode requires https://github.com/<userhandle>/eni6ma.`
        );
      }
      assertPublicHttpsUrl(entry.github_repo, `${lineLabel}.github_repo`);
    } else if (entry.hosting_mode === "eni6ma-org-fallback") {
      if (entry.github_repo !== null && entry.github_repo !== "") {
        throw new Error(
          `BAD_ENCODING: ${lineLabel} with eni6ma-org-fallback mode requires null or empty github_repo.`
        );
      }
      const expectedFallbackUrl = `https://raw.githubusercontent.com/eni6ma-org/circuit-authority/main/handles/${sha256}/public.wasm`;
      if (!entry.locations.includes(expectedFallbackUrl)) {
        throw new Error(
          `BAD_ENCODING: ${lineLabel} omits canonical fallback URL ${expectedFallbackUrl}.`
        );
      }
    }

    indexBySha256.set(sha256, entry);
    indexByHandle.set(entry.handle, entry);
  });

  // 3. Validate records/<sha256>/directory.json and records/<sha256>/status.json
  const recordsRoot = path.join(repoRoot, "records");
  if (!existsSync(recordsRoot)) {
    throw new Error("Missing records/ directory.");
  }
  const recordDirs = readdirSync(recordsRoot)
    .filter((name) => statSync(path.join(recordsRoot, name)).isDirectory())
    .sort();

  for (const dirSha of recordDirs) {
    if (!indexBySha256.has(dirSha)) {
      throw new Error(`CONFLICT: Orphan record directory records/${dirSha} absent from index/handles.ndjson.`);
    }
  }

  let validatedRecordPairs = 0;
  for (const [sha256, indexEntry] of indexBySha256.entries()) {
    const expectedHandle = formatHandle(sha256);
    const recordDir = path.join(recordsRoot, sha256);
    if (!existsSync(recordDir)) {
      throw new Error(`Missing signed record directory records/${sha256}.`);
    }
    const dirFiles = readdirSync(recordDir).sort();
    const expectedRecordFiles = ["directory.json", "status.json"];
    if (
      dirFiles.length !== expectedRecordFiles.length ||
      dirFiles.some((f, i) => f !== expectedRecordFiles[i])
    ) {
      throw new Error(
        `POLICY_DENIED: records/${sha256} contains unexpected files [${dirFiles.join(",")}].`
      );
    }

    const directoryWrapper = readStrictJsonFile(path.join(recordDir, "directory.json"));
    validateDirectoryRecord(directoryWrapper, {
      schema: schemas.directoryRecord,
      authorityHandle: authorityBundle.handle,
      authoritySignPublicBytes: authorityBundle.signPublicBytes,
      expectedHandle,
    });
    if (directoryWrapper.object.status !== indexEntry.status) {
      throw new Error(
        `CONFLICT: Status mismatch between index/handles.ndjson and records/${sha256}/directory.json.`
      );
    }
    if (
      canonicalizeJcs(directoryWrapper.object.locations) !== canonicalizeJcs(indexEntry.locations)
    ) {
      throw new Error(
        `CONFLICT: Locations mismatch between index/handles.ndjson and records/${sha256}/directory.json.`
      );
    }

    const statusWrapper = readStrictJsonFile(path.join(recordDir, "status.json"));
    validateStatusRecord(statusWrapper, {
      schema: schemas.statusRecord,
      authorityHandle: authorityBundle.handle,
      authoritySignPublicBytes: authorityBundle.signPublicBytes,
      expectedHandle,
    });
    if (statusWrapper.object.status !== indexEntry.status) {
      throw new Error(
        `CONFLICT: Status mismatch between index/handles.ndjson and records/${sha256}/status.json.`
      );
    }

    validatedRecordPairs += 1;
  }

  // 4. Validate handles/<sha256>/public.wasm and handles/<sha256>/profile.json
  const handlesRoot = path.join(repoRoot, "handles");
  if (!existsSync(handlesRoot)) {
    throw new Error("Missing handles/ directory.");
  }
  const fallbackDirs = readdirSync(handlesRoot)
    .filter((name) => statSync(path.join(handlesRoot, name)).isDirectory())
    .sort();

  let validatedFallbackBundles = 0;
  for (const dirSha of fallbackDirs) {
    const indexEntry = indexBySha256.get(dirSha);
    if (!indexEntry || indexEntry.hosting_mode !== "eni6ma-org-fallback") {
      throw new Error(
        `POLICY_DENIED: handles/${dirSha} lacks an eni6ma-org-fallback entry in index/handles.ndjson.`
      );
    }
    const handleFiles = readdirSync(path.join(handlesRoot, dirSha)).sort();
    const expectedHandleFiles = ["profile.json", "public.wasm"];
    if (
      handleFiles.length !== expectedHandleFiles.length ||
      handleFiles.some((f, i) => f !== expectedHandleFiles[i])
    ) {
      throw new Error(
        `POLICY_DENIED: handles/${dirSha} permits only profile.json and public.wasm; found [${handleFiles.join(",")}].`
      );
    }

    const expectedHandle = formatHandle(dirSha);
    const wasmBytes = readFileSync(path.join(handlesRoot, dirSha, "public.wasm"));
    const parsedBundle = parseAndVerifyPublicWasmBundle(wasmBytes, expectedHandle);
    verifiedBundlesByHandle.set(expectedHandle, parsedBundle);

    const profile = readStrictJsonFile(path.join(handlesRoot, dirSha, "profile.json"));
    validateValueAgainstSchema(
      profile,
      schemas.publicProfile,
      `handles/${dirSha}/profile.json`
    );
    if (profile.handle !== expectedHandle || profile.hosting_mode !== "eni6ma-org-fallback") {
      throw new Error(`CONFLICT: Profile metadata mismatch inside handles/${dirSha}/profile.json.`);
    }
    profile.locations.forEach((loc, idx) => {
      assertPublicHttpsUrl(loc, `handles/${dirSha}/profile.json.locations[${idx}]`);
    });
    validatedFallbackBundles += 1;
  }

  for (const [sha256, indexEntry] of indexBySha256.entries()) {
    if (
      indexEntry.hosting_mode === "eni6ma-org-fallback" &&
      !existsSync(path.join(handlesRoot, sha256, "public.wasm"))
    ) {
      throw new Error(`Missing fallback bundle handles/${sha256}/public.wasm.`);
    }
  }

  // 5. Validate projects/<project-slug>.json
  const projectsRoot = path.join(repoRoot, "projects");
  if (!existsSync(projectsRoot)) {
    throw new Error("Missing projects/ directory.");
  }
  const projectFiles = readdirSync(projectsRoot)
    .filter((name) => name.endsWith(".json"))
    .sort();
  if (projectFiles.length === 0) {
    throw new Error("projects/ requires at least one confirmed research project record.");
  }

  let validatedProjects = 0;
  for (const fileName of projectFiles) {
    const slug = fileName.slice(0, -".json".length);
    const projectRecord = readStrictJsonFile(path.join(projectsRoot, fileName));
    const devEntry = indexByHandle.get(projectRecord.developer_handle);
    if (!devEntry) {
      throw new Error(
        `UNTRUSTED_IDENTITY: Research project "${slug}" references unregistered developer_handle ${projectRecord.developer_handle}.`
      );
    }
    if (devEntry.status !== "active") {
      throw new Error(
        `REVOKED: Research project "${slug}" references non-active developer_handle ${projectRecord.developer_handle}.`
      );
    }
    const devBundle = verifiedBundlesByHandle.get(projectRecord.developer_handle);
    if (!devBundle) {
      throw new Error(
        `FRESHNESS_UNAVAILABLE: Missing verified public WebAssembly bundle for developer_handle ${projectRecord.developer_handle}.`
      );
    }
    validateResearchProjectRecord(projectRecord, {
      schema: schemas.researchProject,
      expectedSlug: slug,
      developerSignPublicBytes: devBundle.signPublicBytes,
    });
    validatedProjects += 1;
  }

  // 6. Validate templates/user-eni6ma-repo/ starter files
  const templateRoot = path.join(repoRoot, "templates", "user-eni6ma-repo");
  const requiredTemplateFiles = [
    "README.md",
    "public/.gitkeep",
    "public/profile.example.json",
    ".github/ISSUE_TEMPLATE/encrypted-eni6ma-message.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/workflows/verify-public-bundle.yml",
  ];
  for (const relPath of requiredTemplateFiles) {
    const absPath = path.join(templateRoot, relPath);
    if (!existsSync(absPath)) {
      throw new Error(`Missing required starter template file templates/user-eni6ma-repo/${relPath}.`);
    }
  }
  const exampleProfile = readStrictJsonFile(
    path.join(templateRoot, "public", "profile.example.json")
  );
  validateValueAgainstSchema(
    exampleProfile,
    schemas.publicProfile,
    "templates/user-eni6ma-repo/public/profile.example.json"
  );

  return {
    status: "OK",
    authorityHandle: authorityBundle.handle,
    indexedHandlesCount: indexByHandle.size,
    validatedRecordPairs,
    validatedFallbackBundles,
    validatedProjects,
  };
}

const currentFilePath = fileURLToPath(import.meta.url);
if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === pathToFileURL(currentFilePath).href) {
  const rootArgIdx = process.argv.indexOf("--root");
  const repoRoot =
    rootArgIdx !== -1 && process.argv[rootArgIdx + 1]
      ? path.resolve(process.argv[rootArgIdx + 1])
      : path.resolve(path.dirname(currentFilePath), "..");

  try {
    const summary = validateAuthorityRepository(repoRoot);
    console.log(
      JSON.stringify(
        {
          decision: summary.status,
          authority_handle: summary.authorityHandle,
          indexed_handles: summary.indexedHandlesCount,
          signed_record_pairs: summary.validatedRecordPairs,
          fallback_wasm_bundles: summary.validatedFallbackBundles,
          research_projects: summary.validatedProjects,
        },
        null,
        2
      )
    );
  } catch (err) {
    console.error(`[FAIL] ${err.message}`);
    process.exit(1);
  }
}
