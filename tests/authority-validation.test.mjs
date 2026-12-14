import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  cpSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

import {
  buildDomainSeparatedInput,
  canonicalizeJcs,
  computeDomainDigestHex,
  parseCanonicalJsonBytes,
  parseStrictJson,
} from "../scripts/jcs.mjs";
import {
  buildSyntheticRepositoryArtifacts,
} from "../scripts/seed-synthetic-fixtures.mjs";
import {
  assertPublicHttpsUrl,
  loadAuthoritySchemas,
  validateAuthorityRepository,
  validateDirectoryRecord,
  validateResearchProjectRecord,
  validateStatusRecord,
} from "../scripts/validate-authority-repo.mjs";
import {
  buildPublicWasmBundle,
  computeSha256Hex,
  decodeCanonicalBase64Url,
  decodeShortestUleb128,
  deriveSyntheticCircuitFromLabel,
  encodeBase64Url,
  encodeShortestUleb128,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  ML_KEM_768_CIPHERTEXT_BYTES,
  ML_KEM_768_PUBLIC_KEY_BYTES,
  parseAndVerifyPublicWasmBundle,
  signDomainObject,
  verifyDomainSignature,
  WASM_MAGIC_AND_VERSION,
} from "../scripts/wasm-bundle.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("RFC 8785 JCS canonicalization matches ENI6MA 10666 Section 23.2 framing fixtures", () => {
  const catalogFixture = {
    version: 1,
    sequence: 1,
    issued_at: "2027-01-01T00:00:00Z",
    expires_at: "2027-01-02T00:00:00Z",
    entries: [],
    catalog_issuer:
      "eni6ma:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  };
  const catalogJcs = canonicalizeJcs(catalogFixture);
  assert.equal(Buffer.byteLength(catalogJcs, "utf8"), 208);
  assert.equal(
    computeDomainDigestHex("ENI6MA-CATALOG-V1", catalogFixture),
    "2f9a27c463abadb4feee3574be9ce87f5ed293e56bf74d1d102a67bf31d730b1"
  );

  const rosterFixture = {
    version: 1,
    organization: "example",
    members: [
      "eni6ma:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ],
    issued_at: "2027-01-01T00:00:00Z",
    group: "intake",
    expires_at: "2027-01-02T00:00:00Z",
    epoch: 7,
    authority:
      "eni6ma:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  };
  const rosterJcs = canonicalizeJcs(rosterFixture);
  assert.equal(Buffer.byteLength(rosterJcs, "utf8"), 322);
  assert.equal(
    computeDomainDigestHex("ENI6MA-ROSTER-V1", rosterFixture),
    "4eb5478cab437f6ef63f15c02f36f626cf68f1258e32b89f62754f89ef9bc5c4"
  );

  const domainBytes = buildDomainSeparatedInput("ENI6MA-CATALOG-V1", catalogFixture);
  assert.equal(domainBytes[17], 0x00);
});

test("RFC 8785 JCS normalizes negative zero, sorts UTF-16 keys, and escapes control characters", () => {
  const sample = {
    z: -0,
    a: "line\n\u0001\t\"\\",
    m: [true, false, null, 42],
  };
  const encoded = canonicalizeJcs(sample);
  assert.equal(encoded, '{"a":"line\\n\\u0001\\t\\"\\\\","m":[true,false,null,42],"z":0}');
  const reparsed = parseCanonicalJsonBytes(Buffer.from(encoded, "utf8"));
  assert.equal(reparsed.canonicalText, encoded);
});

test("Negative JCS tests: duplicate keys, Unicode-escaped duplicate keys, BOM, and non-canonical whitespace fail closed", () => {
  assert.throws(
    () => parseStrictJson('{"version":1,"suite":"E6M-S1","version":2}'),
    /Duplicate JSON object member "version"/
  );

  assert.throws(
    () => parseStrictJson('{"suite":"E6M-S1","\\u0073uite":"E6M-S1"}'),
    /Duplicate JSON object member "suite"/
  );

  assert.throws(
    () => parseStrictJson('{"nested":{"k":1,"k":2}}'),
    /Duplicate JSON object member "k"/
  );

  assert.throws(
    () => parseStrictJson("\ufeff{\"version\":1}"),
    /Leading byte-order mark/
  );

  assert.throws(
    () => parseStrictJson('{"bad":"\\ud800"}'),
    /High surrogate lacks trailing low surrogate/
  );

  assert.throws(
    () => parseCanonicalJsonBytes(Buffer.from('{ "version": 1 }', "utf8")),
    /deviate from RFC 8785 canonical JSON/
  );
});

test("Positive Wasm bundle parsing, SHA-256 handle match, ML-KEM-768 encapsulation, and ML-DSA-65 signature verification", () => {
  const synthetic = deriveSyntheticCircuitFromLabel("unit-test-positive-circuit-v1");
  assert.equal(synthetic.signPublicBytes.length, ML_DSA_65_PUBLIC_KEY_BYTES);
  assert.equal(synthetic.sealPublicBytes.length, ML_KEM_768_PUBLIC_KEY_BYTES);
  assert.equal(synthetic.sha256, computeSha256Hex(synthetic.wasmBytes));

  const parsed = parseAndVerifyPublicWasmBundle(synthetic.wasmBytes, synthetic.handle);
  assert.equal(parsed.handle, synthetic.handle);
  assert.equal(parsed.descriptor.version, 1);
  assert.equal(parsed.descriptor.suite, "E6M-S1");
  assert.deepEqual(parsed.signPublicBytes, synthetic.signPublicBytes);
  assert.deepEqual(parsed.sealPublicBytes, synthetic.sealPublicBytes);

  // Verify real FIPS 203 ML-KEM-768 encapsulation and decapsulation round-trip
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(parsed.sealPublicBytes);
  assert.equal(cipherText.length, ML_KEM_768_CIPHERTEXT_BYTES);
  const recoveredSecret = ml_kem768.decapsulate(cipherText, synthetic.sealSecretBytes);
  assert.deepEqual(recoveredSecret, sharedSecret);

  // Verify real FIPS 204 ML-DSA-65 domain-separated signing and verification
  const statement = { handle: synthetic.handle, nonce: "0123456789abcdef0123456789abcdef", version: 1 };
  const sigB64 = signDomainObject("ENI6MA-DIRECTORY-V1", statement, synthetic.signSecretBytes);
  assert.equal(decodeCanonicalBase64Url(sigB64).length, ML_DSA_65_SIGNATURE_BYTES);
  assert.equal(
    verifyDomainSignature("ENI6MA-DIRECTORY-V1", statement, sigB64, parsed.signPublicBytes),
    true
  );
});

test("Negative Wasm bundle tests: tampered byte, wrong magic, overlong LEB128, duplicate descriptor key, and wrong key lengths fail closed", () => {
  const valid = deriveSyntheticCircuitFromLabel("unit-test-negative-wasm-v1");

  // 1. Tampered single byte in Wasm binary fails SHA-256 handle pin with BAD_DIGEST
  const tampered = new Uint8Array(valid.wasmBytes);
  tampered[tampered.length - 4] ^= 0x01;
  assert.throws(
    () => parseAndVerifyPublicWasmBundle(tampered, valid.handle),
    /BAD_DIGEST/
  );

  // 2. Corrupted Wasm magic header fails without handle pin
  const badMagic = new Uint8Array(valid.wasmBytes);
  badMagic[0] = 0x7f;
  assert.throws(
    () => parseAndVerifyPublicWasmBundle(badMagic),
    /Invalid WebAssembly v1 magic/
  );

  // 3. Overlong (non-shortest) unsigned LEB128 encoding fails closed
  const overlongUleb = Uint8Array.from([0x90, 0x00]); // 16 encoded in 2 bytes instead of 0x10
  assert.throws(
    () => decodeShortestUleb128(overlongUleb, 0),
    /Non-shortest unsigned LEB128/
  );

  // 4. Duplicate member inside custom section eni6ma.public.v1 fails closed
  const dupPayload = Buffer.from(
    `{"seal_public":"${encodeBase64Url(valid.sealPublicBytes)}","sign_public":"${encodeBase64Url(valid.signPublicBytes)}","suite":"E6M-S1","version":1,"version":1}`,
    "utf8"
  );
  const nameBytes = Buffer.from("eni6ma.public.v1", "utf8");
  const nameLen = encodeShortestUleb128(nameBytes.length);
  const secLen = encodeShortestUleb128(nameLen.length + nameBytes.length + dupPayload.length);
  const dupWasm = Buffer.concat([
    Buffer.from(WASM_MAGIC_AND_VERSION),
    Buffer.from([0x00]),
    Buffer.from(secLen),
    Buffer.from(nameLen),
    nameBytes,
    dupPayload,
  ]);
  assert.throws(
    () => parseAndVerifyPublicWasmBundle(new Uint8Array(dupWasm)),
    /Duplicate JSON object member "version"/
  );

  // 5. Wrong ML-DSA-65 verification key length (1951 bytes instead of 1952) fails closed
  assert.throws(
    () =>
      buildPublicWasmBundle({
        signPublicBytes: valid.signPublicBytes.subarray(0, 1951),
        sealPublicBytes: valid.sealPublicBytes,
      }),
    /requires 1952 raw bytes/
  );
  const badSignDescPayload = Buffer.from(
    canonicalizeJcs({
      seal_public: encodeBase64Url(valid.sealPublicBytes),
      sign_public: encodeBase64Url(valid.signPublicBytes.subarray(0, 1951)),
      suite: "E6M-S1",
      version: 1,
    }),
    "utf8"
  );
  const badSignSecLen = encodeShortestUleb128(
    nameLen.length + nameBytes.length + badSignDescPayload.length
  );
  const badSignWasm = Buffer.concat([
    Buffer.from(WASM_MAGIC_AND_VERSION),
    Buffer.from([0x00]),
    Buffer.from(badSignSecLen),
    Buffer.from(nameLen),
    nameBytes,
    badSignDescPayload,
  ]);
  assert.throws(
    () => parseAndVerifyPublicWasmBundle(new Uint8Array(badSignWasm)),
    /sign_public decoded to 1951 bytes; expected 1952/
  );

  // 6. Wrong ML-KEM-768 encapsulation key length (1183 bytes instead of 1184) fails closed
  const badSealDescPayload = Buffer.from(
    canonicalizeJcs({
      seal_public: encodeBase64Url(valid.sealPublicBytes.subarray(0, 1183)),
      sign_public: encodeBase64Url(valid.signPublicBytes),
      suite: "E6M-S1",
      version: 1,
    }),
    "utf8"
  );
  const badSealSecLen = encodeShortestUleb128(
    nameLen.length + nameBytes.length + badSealDescPayload.length
  );
  const badSealWasm = Buffer.concat([
    Buffer.from(WASM_MAGIC_AND_VERSION),
    Buffer.from([0x00]),
    Buffer.from(badSealSecLen),
    Buffer.from(nameLen),
    nameBytes,
    badSealDescPayload,
  ]);
  assert.throws(
    () => parseAndVerifyPublicWasmBundle(new Uint8Array(badSealWasm)),
    /seal_public decoded to 1183 bytes; expected 1184/
  );
});

test("Negative ML-DSA-65 signature tests: tampered signature bytes, cross-domain replay, and mutated signed fields fail closed", () => {
  const schemas = loadAuthoritySchemas(REPO_ROOT);
  const artifacts = buildSyntheticRepositoryArtifacts();
  const { authority, alice, aliceDirectoryRecord, aliceStatusRecord } = artifacts;

  // Valid baseline passes
  assert.equal(
    validateDirectoryRecord(aliceDirectoryRecord, {
      schema: schemas.directoryRecord,
      authorityHandle: authority.handle,
      authoritySignPublicBytes: authority.signPublicBytes,
      expectedHandle: alice.handle,
    }),
    true
  );

  // 1. Flip one bit in decoded ML-DSA-65 signature
  const rawSig = decodeCanonicalBase64Url(aliceDirectoryRecord.signature);
  rawSig[100] ^= 0xff;
  const corruptedRecord = {
    object: aliceDirectoryRecord.object,
    signature: encodeBase64Url(rawSig),
  };
  assert.throws(
    () =>
      validateDirectoryRecord(corruptedRecord, {
        schema: schemas.directoryRecord,
        authorityHandle: authority.handle,
        authoritySignPublicBytes: authority.signPublicBytes,
        expectedHandle: alice.handle,
      }),
    /INVALID_SIGNATURE/
  );

  // 2. Cross-domain signature substitution (signing object under ENI6MA-DIRECTORY-V1, verifying as ENI6MA-STATUS-V1)
  const crossDomainSig = signDomainObject(
    "ENI6MA-DIRECTORY-V1",
    aliceStatusRecord.object,
    authority.signSecretBytes
  );
  assert.throws(
    () =>
      validateStatusRecord(
        { object: aliceStatusRecord.object, signature: crossDomainSig },
        {
          schema: schemas.statusRecord,
          authorityHandle: authority.handle,
          authoritySignPublicBytes: authority.signPublicBytes,
          expectedHandle: alice.handle,
        }
      ),
    /INVALID_SIGNATURE/
  );

  // 3. Mutated sequence number after signing fails verification
  assert.throws(
    () =>
      validateStatusRecord(
        {
          object: { ...aliceStatusRecord.object, sequence: 2 },
          signature: aliceStatusRecord.signature,
        },
        {
          schema: schemas.statusRecord,
          authorityHandle: authority.handle,
          authoritySignPublicBytes: authority.signPublicBytes,
          expectedHandle: alice.handle,
        }
      ),
    /INVALID_SIGNATURE/
  );
});

test("Negative non-commercial scope test: commercial_use=true or commercial scope fails with COMMERCIAL_PROHIBITED", () => {
  const schemas = loadAuthoritySchemas(REPO_ROOT);
  const artifacts = buildSyntheticRepositoryArtifacts();
  const { alice, researchProjectRecord } = artifacts;

  // Baseline valid non-commercial research project passes
  assert.equal(
    validateResearchProjectRecord(researchProjectRecord, {
      schema: schemas.researchProject,
      expectedSlug: "sovereign-mail-interop-synthetic",
      developerSignPublicBytes: alice.signPublicBytes,
    }),
    true
  );

  // Even when validly signed by Alice's ML-DSA-65 secret key, commercial_use: true MUST fail closed
  const unsignedCommercial = {
    commercial_use: true,
    developer_github: "https://github.com/alice-example",
    developer_handle: alice.handle,
    organization: "Acme Enterprise Corp",
    project_name: "Commercial Billing Gateway",
    project_repo: "https://github.com/alice-example/commercial-gateway",
    project_slug: "commercial-gateway",
    registered_at: "2026-12-14T00:00:00Z",
    scope: "non-commercial-research",
    specification_summary:
      "Attempted commercial deployment disguised as open-source research registration.",
  };
  const signedCommercial = {
    attestation_signature: signDomainObject(
      "ENI6MA-RESEARCH-PROJECT-V1",
      unsignedCommercial,
      alice.signSecretBytes
    ),
    ...unsignedCommercial,
  };

  assert.throws(
    () =>
      validateResearchProjectRecord(signedCommercial, {
        schema: schemas.researchProject,
        expectedSlug: "commercial-gateway",
        developerSignPublicBytes: alice.signPublicBytes,
      }),
    /COMMERCIAL_PROHIBITED.*https:\/\/eni6ma\.com/
  );
});

test("Negative SSRF and URL hygiene tests reject loopback, RFC 1918 private IPs, HTTP, and embedded credentials", () => {
  assert.doesNotThrow(() =>
    assertPublicHttpsUrl(
      "https://raw.githubusercontent.com/alice-example/eni6ma/main/public/circuit.wasm",
      "valid-url"
    )
  );
  assert.throws(
    () => assertPublicHttpsUrl("http://github.com/alice-example/eni6ma", "http-url"),
    /POLICY_DENIED/
  );
  assert.throws(
    () => assertPublicHttpsUrl("https://127.0.0.1/circuit.wasm", "loopback-url"),
    /POLICY_DENIED/
  );
  assert.throws(
    () => assertPublicHttpsUrl("https://localhost:3000/circuit.wasm", "localhost-url"),
    /POLICY_DENIED/
  );
  assert.throws(
    () => assertPublicHttpsUrl("https://192.168.1.20/circuit.wasm", "rfc1918-url"),
    /POLICY_DENIED/
  );
  assert.throws(
    () => assertPublicHttpsUrl("https://169.254.169.254/latest/meta-data", "linklocal-url"),
    /POLICY_DENIED/
  );
  assert.throws(
    () => assertPublicHttpsUrl("https://token:secret@github.com/alice-example/eni6ma", "cred-url"),
    /POLICY_DENIED/
  );
});

test("End-to-end repository validation passes on seeded state and rejects tampered repository clones", () => {
  const summary = validateAuthorityRepository(REPO_ROOT);
  assert.equal(summary.status, "OK");
  assert.equal(summary.indexedHandlesCount, 2);
  assert.equal(summary.validatedRecordPairs, 2);
  assert.equal(summary.validatedFallbackBundles, 1);
  assert.equal(summary.validatedProjects, 1);

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "eni6ma-authority-test-"));
  try {
    for (const sub of [
      "authority",
      "fixtures",
      "handles",
      "index",
      "projects",
      "records",
      "schemas",
      "templates",
    ]) {
      cpSync(path.join(REPO_ROOT, sub), path.join(tmpDir, sub), { recursive: true });
    }
    assert.equal(validateAuthorityRepository(tmpDir).status, "OK");

    // Mutate fallback Wasm byte in temp repository and verify BAD_DIGEST rejection
    const bobSha = "59bcf4632945e2b83d30a1ae75c90d755da3472b1adf0fa19054925e078c046f";
    const bobWasmPath = path.join(tmpDir, "handles", bobSha, "public.wasm");
    const mutatedWasm = Buffer.from(readFileSync(bobWasmPath));
    mutatedWasm[mutatedWasm.length - 1] ^= 0x01;
    writeFileSync(bobWasmPath, mutatedWasm);

    assert.throws(() => validateAuthorityRepository(tmpDir), /BAD_DIGEST/);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("User starter template GitHub Actions bundle verifier succeeds on valid publication and rejects SHA-256 mismatch", () => {
  const workflowYaml = readFileSync(
    path.join(
      REPO_ROOT,
      "templates",
      "user-eni6ma-repo",
      ".github",
      "workflows",
      "verify-public-bundle.yml"
    ),
    "utf8"
  );
  const heredocMatch = /node --input-type=module <<'EOF'\n([\s\S]*?)\n\s*EOF/.exec(workflowYaml);
  assert.ok(heredocMatch, "Expected embedded Node verification script in verify-public-bundle.yml");
  const scriptLines = heredocMatch[1]
    .split("\n")
    .map((line) => line.replace(/^\s{10}/, ""))
    .join("\n");

  const tmpUserRepo = mkdtempSync(path.join(os.tmpdir(), "eni6ma-user-template-"));
  try {
    cpSync(path.join(REPO_ROOT, "templates", "user-eni6ma-repo"), tmpUserRepo, {
      recursive: true,
    });

    // 1. Fresh starter template without public/circuit.wasm passes
    const initialOut = execFileSync(process.execPath, ["--input-type=module", "-e", scriptLines], {
      cwd: tmpUserRepo,
      encoding: "utf8",
    });
    assert.match(initialOut, /\[PASS\] Starter template verified/);

    // 2. Publish Alice's synthetic Wasm bundle, sidecar .sha256, and profile.json
    const aliceWasm = readFileSync(path.join(REPO_ROOT, "fixtures", "synthetic", "alice-public.wasm"));
    const aliceSha = computeSha256Hex(aliceWasm);
    writeFileSync(path.join(tmpUserRepo, "public", "circuit.wasm"), aliceWasm);
    writeFileSync(path.join(tmpUserRepo, "public", "circuit.wasm.sha256"), `${aliceSha}\n`, "utf8");
    cpSync(
      path.join(tmpUserRepo, "public", "profile.example.json"),
      path.join(tmpUserRepo, "public", "profile.json")
    );

    const publishedOut = execFileSync(
      process.execPath,
      ["--input-type=module", "-e", scriptLines],
      { cwd: tmpUserRepo, encoding: "utf8" }
    );
    assert.match(publishedOut, new RegExp(`\\[PASS\\] Verified public/circuit\\.wasm => eni6ma:sha256:${aliceSha}`));

    // 3. Tamper sidecar digest and verify failure
    writeFileSync(
      path.join(tmpUserRepo, "public", "circuit.wasm.sha256"),
      `${"0".repeat(64)}\n`,
      "utf8"
    );
    assert.throws(() => {
      execFileSync(process.execPath, ["--input-type=module", "-e", scriptLines], {
        cwd: tmpUserRepo,
        stdio: "pipe",
      });
    });
  } finally {
    rmSync(tmpUserRepo, { recursive: true, force: true });
  }
});

test("Authored prose, schemas, templates, and comments conform to Mechanistic Attic Exposition gates", () => {
  function listTextFiles(dir) {
    const collected = [];
    for (const entry of readdirSync(dir)) {
      if (entry === "node_modules" || entry === ".git" || entry === "package-lock.json") {
        continue;
      }
      const fullPath = path.join(dir, entry);
      if (statSync(fullPath).isDirectory()) {
        collected.push(...listTextFiles(fullPath));
      } else if (!fullPath.endsWith(".wasm")) {
        collected.push(fullPath);
      }
    }
    return collected;
  }

  const modalTokens = [
    "c" + "an",
    "c" + "annot",
    "c" + "an't",
    "c" + "ould",
    "c" + "ouldn't",
    "ca" + "pable",
    "capab" + "ility",
    "capab" + "ilities",
    "ab" + "il" + "ity",
    "ab" + "il" + "ities",
  ];
  const forbiddenModalPattern = new RegExp(
    `\\b(?:${modalTokens.join("|")})\\b|\\b${"ab" + "le to"}\\b`,
    "i"
  );
  const indefiniteOpeningPattern = new RegExp(
    `(?:^|[.!?]\\s+|\\n\\s*(?:[-*]|\\d+\\.)\\s+|\\|\\s*|\\*\\s+)(?:${"A"}|${"An"})\\s+[A-Za-z]`,
    "m"
  );
  const emojiPattern = /\p{Extended_Pictographic}/u;

  for (const filePath of listTextFiles(REPO_ROOT)) {
    const relPath = path.relative(REPO_ROOT, filePath);
    let content = readFileSync(filePath, "utf8");
    if (relPath === "LICENSE") {
      content = content.split("END OF TERMS AND CONDITIONS")[1] ?? "";
    }
    assert.equal(
      forbiddenModalPattern.test(content),
      false,
      `Forbidden modal construction detected in ${relPath}`
    );
    assert.equal(
      indefiniteOpeningPattern.test(content),
      false,
      `Indefinite-article sentence opening detected in ${relPath}`
    );
    assert.equal(emojiPattern.test(content), false, `Emoji character detected in ${relPath}`);
  }
});

