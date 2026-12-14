import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalizeJcs } from "./jcs.mjs";
import { deriveSyntheticCircuitFromLabel, signDomainObject } from "./wasm-bundle.mjs";

export const SYNTHETIC_AUTHORITY_LABEL = "eni6ma-org-circuit-authority-synthetic-issuer-v1";
export const SYNTHETIC_ALICE_LABEL = "eni6ma-org-synthetic-handle-alice-self-github-v1";
export const SYNTHETIC_BOB_LABEL = "eni6ma-org-synthetic-handle-bob-fallback-v1";

function formatSortedPrettyJson(obj) {
  const canonicalParsed = JSON.parse(canonicalizeJcs(obj));
  return `${JSON.stringify(canonicalParsed, null, 2)}\n`;
}

/**
 * Generates deterministic synthetic E6M-S1 WebAssembly bundles, ML-DSA-65 signed directory
 * and status wrappers, canonical NDJSON handle entries, fallback profile metadata, and a
 * sovereign-signed non-commercial developer research project record.
 */
export function buildSyntheticRepositoryArtifacts() {
  const authority = deriveSyntheticCircuitFromLabel(SYNTHETIC_AUTHORITY_LABEL);
  const alice = deriveSyntheticCircuitFromLabel(SYNTHETIC_ALICE_LABEL);
  const bob = deriveSyntheticCircuitFromLabel(SYNTHETIC_BOB_LABEL);

  const issuedAt = "2026-12-14T00:00:00Z";
  const expiresAt = "2027-12-14T00:00:00Z";

  const aliceLocations = [
    "https://raw.githubusercontent.com/alice-example/eni6ma/main/public/circuit.wasm",
  ];
  const bobLocations = [
    `https://raw.githubusercontent.com/eni6ma-org/circuit-authority/main/handles/${bob.sha256}/public.wasm`,
  ];

  const aliceIndexEntry = {
    bound_email: "alice.synthetic@example.org",
    certificates: [
      "openpgp:v4:a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4",
    ],
    display_name: "Alice Rivera (Synthetic Example)",
    github_repo: "https://github.com/alice-example/eni6ma",
    handle: alice.handle,
    hosting_mode: "self-github",
    locations: aliceLocations,
    registered_at: issuedAt,
    status: "active",
  };

  const bobIndexEntry = {
    bound_email: "bob.synthetic@example.org",
    certificates: [
      "openpgp:v4:b9c8d7e6f5a4031223344556677889900aabbccd",
    ],
    display_name: "Bob Chen (Synthetic Fallback Example)",
    github_repo: null,
    handle: bob.handle,
    hosting_mode: "eni6ma-org-fallback",
    locations: bobLocations,
    registered_at: issuedAt,
    status: "active",
  };

  const aliceDirectoryInner = {
    expires_at: expiresAt,
    handle: alice.handle,
    issued_at: issuedAt,
    issuer: authority.handle,
    locations: aliceLocations,
    sequence: 1,
    status: "active",
    version: 1,
  };
  const aliceDirectoryRecord = {
    object: aliceDirectoryInner,
    signature: signDomainObject(
      "ENI6MA-DIRECTORY-V1",
      aliceDirectoryInner,
      authority.signSecretBytes
    ),
  };

  const aliceStatusInner = {
    expires_at: expiresAt,
    handle: alice.handle,
    issued_at: issuedAt,
    issuer: authority.handle,
    sequence: 1,
    status: "active",
    version: 1,
  };
  const aliceStatusRecord = {
    object: aliceStatusInner,
    signature: signDomainObject(
      "ENI6MA-STATUS-V1",
      aliceStatusInner,
      authority.signSecretBytes
    ),
  };

  const bobDirectoryInner = {
    expires_at: expiresAt,
    handle: bob.handle,
    issued_at: issuedAt,
    issuer: authority.handle,
    locations: bobLocations,
    sequence: 1,
    status: "active",
    version: 1,
  };
  const bobDirectoryRecord = {
    object: bobDirectoryInner,
    signature: signDomainObject(
      "ENI6MA-DIRECTORY-V1",
      bobDirectoryInner,
      authority.signSecretBytes
    ),
  };

  const bobStatusInner = {
    expires_at: expiresAt,
    handle: bob.handle,
    issued_at: issuedAt,
    issuer: authority.handle,
    sequence: 1,
    status: "active",
    version: 1,
  };
  const bobStatusRecord = {
    object: bobStatusInner,
    signature: signDomainObject(
      "ENI6MA-STATUS-V1",
      bobStatusInner,
      authority.signSecretBytes
    ),
  };

  const bobProfile = {
    bound_email: bobIndexEntry.bound_email,
    certificates: bobIndexEntry.certificates,
    display_name: bobIndexEntry.display_name,
    github_repo: null,
    handle: bob.handle,
    hosting_mode: "eni6ma-org-fallback",
    locations: bobLocations,
    synthetic_example: true,
    updated_at: issuedAt,
    version: 1,
  };

  const unsignedResearchProject = {
    commercial_use: false,
    developer_github: "https://github.com/alice-example",
    developer_handle: alice.handle,
    organization: "Open Cryptography Lab (Synthetic)",
    project_name: "Sovereign Mail Interop",
    project_repo: "https://github.com/alice-example/sovereign-mail-interop",
    project_slug: "sovereign-mail-interop-synthetic",
    registered_at: issuedAt,
    scope: "non-commercial-research",
    specification_summary:
      "Interoperability evaluation of E6M-S1 deterministic message encapsulation, RFC 8785 canonical JSON framing, and offline SHA-256 WebAssembly bundle verification across independent academic mail clients without commercial deployment or unattended service execution.",
  };

  const researchProjectRecord = {
    attestation_signature: signDomainObject(
      "ENI6MA-RESEARCH-PROJECT-V1",
      unsignedResearchProject,
      alice.signSecretBytes
    ),
    ...unsignedResearchProject,
  };

  return {
    authority,
    alice,
    bob,
    aliceIndexEntry,
    bobIndexEntry,
    aliceDirectoryRecord,
    aliceStatusRecord,
    bobDirectoryRecord,
    bobStatusRecord,
    bobProfile,
    researchProjectRecord,
  };
}

/**
 * Writes all synthetic seed artifacts into the specified Circuit Authority repository root.
 */
export function writeSyntheticRepositoryArtifacts(repoRoot) {
  const artifacts = buildSyntheticRepositoryArtifacts();
  const {
    authority,
    alice,
    bob,
    aliceIndexEntry,
    bobIndexEntry,
    aliceDirectoryRecord,
    aliceStatusRecord,
    bobDirectoryRecord,
    bobStatusRecord,
    bobProfile,
    researchProjectRecord,
  } = artifacts;

  const authorityDir = path.join(repoRoot, "authority");
  const indexDir = path.join(repoRoot, "index");
  const aliceRecordDir = path.join(repoRoot, "records", alice.sha256);
  const bobRecordDir = path.join(repoRoot, "records", bob.sha256);
  const bobHandleDir = path.join(repoRoot, "handles", bob.sha256);
  const projectsDir = path.join(repoRoot, "projects");
  const syntheticFixturesDir = path.join(repoRoot, "fixtures", "synthetic");

  for (const dir of [
    authorityDir,
    indexDir,
    aliceRecordDir,
    bobRecordDir,
    bobHandleDir,
    projectsDir,
    syntheticFixturesDir,
  ]) {
    mkdirSync(dir, { recursive: true });
  }

  writeFileSync(path.join(authorityDir, "authority-public.wasm"), authority.wasmBytes);
  writeFileSync(path.join(syntheticFixturesDir, "alice-public.wasm"), alice.wasmBytes);

  const ndjsonLines = [
    canonicalizeJcs(aliceIndexEntry),
    canonicalizeJcs(bobIndexEntry),
  ].join("\n");
  writeFileSync(path.join(indexDir, "handles.ndjson"), `${ndjsonLines}\n`, "utf8");

  writeFileSync(
    path.join(aliceRecordDir, "directory.json"),
    formatSortedPrettyJson(aliceDirectoryRecord),
    "utf8"
  );
  writeFileSync(
    path.join(aliceRecordDir, "status.json"),
    formatSortedPrettyJson(aliceStatusRecord),
    "utf8"
  );
  writeFileSync(
    path.join(bobRecordDir, "directory.json"),
    formatSortedPrettyJson(bobDirectoryRecord),
    "utf8"
  );
  writeFileSync(
    path.join(bobRecordDir, "status.json"),
    formatSortedPrettyJson(bobStatusRecord),
    "utf8"
  );

  writeFileSync(path.join(bobHandleDir, "public.wasm"), bob.wasmBytes);
  writeFileSync(
    path.join(bobHandleDir, "profile.json"),
    formatSortedPrettyJson(bobProfile),
    "utf8"
  );

  writeFileSync(
    path.join(projectsDir, `${researchProjectRecord.project_slug}.json`),
    formatSortedPrettyJson(researchProjectRecord),
    "utf8"
  );

  return {
    authorityHandle: authority.handle,
    aliceHandle: alice.handle,
    bobHandle: bob.handle,
    projectSlug: researchProjectRecord.project_slug,
  };
}

const currentFilePath = fileURLToPath(import.meta.url);
if (
  process.argv[1] &&
  pathToFileURL(path.resolve(process.argv[1])).href === pathToFileURL(currentFilePath).href
) {
  const repoRoot = path.resolve(path.dirname(currentFilePath), "..");
  const result = writeSyntheticRepositoryArtifacts(repoRoot);
  console.log(JSON.stringify(result, null, 2));
}
