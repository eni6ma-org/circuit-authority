import { createHash } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  buildDomainSeparatedInput,
  canonicalizeJcs,
  parseCanonicalJsonBytes,
} from "./jcs.mjs";

export const WASM_MAGIC_AND_VERSION = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
]);
export const PUBLIC_CUSTOM_SECTION_NAME = "eni6ma.public.v1";
export const SUITE_E6M_S1 = "E6M-S1";
export const HANDLE_PREFIX = "eni6ma:sha256:";
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SECRET_KEY_BYTES = 4032;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
export const ML_KEM_768_CIPHERTEXT_BYTES = 1088;
export const MAX_WASM_BUNDLE_BYTES = 1048576;

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const HANDLE_PATTERN = /^eni6ma:sha256:([0-9a-f]{64})$/;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;

/**
 * Computes the lowercase 64-character hexadecimal SHA-256 digest over raw bytes.
 */
export function computeSha256Hex(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error("BAD_ENCODING: SHA-256 input requires a Uint8Array.");
  }
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Formats a verified 64-character lowercase hexadecimal digest as an eni6ma:sha256: handle.
 */
export function formatHandle(sha256Hex) {
  if (typeof sha256Hex !== "string" || !SHA256_HEX_PATTERN.test(sha256Hex)) {
    throw new Error("BAD_ENCODING: Digest slug requires exactly 64 lowercase hexadecimal characters.");
  }
  return `${HANDLE_PREFIX}${sha256Hex}`;
}

/**
 * Parses an eni6ma:sha256:<64 lowercase hex chars> handle and returns its 64-character hex digest.
 */
export function parseHandle(handle) {
  if (typeof handle !== "string") {
    throw new Error("BAD_ENCODING: Handle requires a string value.");
  }
  const match = HANDLE_PATTERN.exec(handle);
  if (!match) {
    throw new Error(`BAD_ENCODING: Malformed circuit handle "${handle}".`);
  }
  return match[1];
}

/**
 * Encodes raw bytes as RFC 4648 Section 5 unpadded base64url text.
 */
export function encodeBase64Url(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error("BAD_ENCODING: Base64url encoding requires a Uint8Array.");
  }
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64url");
}

/**
 * Decodes unpadded RFC 4648 base64url text and rejects padding characters, invalid alphabet
 * symbols, and non-canonical trailing bits.
 */
export function decodeCanonicalBase64Url(encoded) {
  if (typeof encoded !== "string" || encoded.length === 0) {
    throw new Error("BAD_ENCODING: Base64url field requires a non-empty string.");
  }
  if (!BASE64URL_PATTERN.test(encoded) || encoded.length % 4 === 1) {
    throw new Error("BAD_ENCODING: Non-canonical or padded base64url string rejected.");
  }
  const decoded = new Uint8Array(Buffer.from(encoded, "base64url"));
  if (encodeBase64Url(decoded) !== encoded) {
    throw new Error("BAD_ENCODING: Base64url string carries non-zero unused trailing bits.");
  }
  return decoded;
}

/**
 * Encodes an unsigned 32-bit integer in shortest unsigned LEB128 form.
 */
export function encodeShortestUleb128(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new Error("BAD_ENCODING: Unsigned LEB128 value lies outside uint32 bounds.");
  }
  const out = [];
  let remaining = value >>> 0;
  do {
    let byte = remaining & 0x7f;
    remaining >>>= 7;
    if (remaining !== 0) {
      byte |= 0x80;
    }
    out.push(byte);
  } while (remaining !== 0);
  return Uint8Array.from(out);
}

/**
 * Decodes an unsigned 32-bit LEB128 integer starting at offset, rejecting overlong
 * zero-padded encodings and values exceeding 32 bits.
 */
export function decodeShortestUleb128(bytes, startOffset) {
  let result = 0;
  let shift = 0;
  let count = 0;

  while (true) {
    const pos = startOffset + count;
    if (pos >= bytes.length) {
      throw new Error("BAD_ENCODING: Truncated unsigned LEB128 integer in WebAssembly binary.");
    }
    if (count >= 5) {
      throw new Error("BAD_ENCODING: Unsigned LEB128 exceeds 5-byte uint32 ceiling.");
    }
    const byte = bytes[pos];
    if (count === 4 && (byte & 0xf0) !== 0) {
      throw new Error("BAD_ENCODING: Fifth byte of uint32 LEB128 overflows 32-bit limit.");
    }
    const lowBits = byte & 0x7f;
    result += lowBits * 2 ** shift;
    count += 1;
    if ((byte & 0x80) === 0) {
      if (count > 1 && lowBits === 0) {
        throw new Error("BAD_ENCODING: Non-shortest unsigned LEB128 encoding rejected.");
      }
      return { value: result, nextOffset: startOffset + count };
    }
    shift += 7;
  }
}

/**
 * Validates that a 1,184-byte ML-KEM-768 encapsulation key satisfies FIPS 203 public-key checks.
 */
export function verifyMlKem768PublicKey(sealPublicBytes) {
  if (
    !(sealPublicBytes instanceof Uint8Array) ||
    sealPublicBytes.length !== ML_KEM_768_PUBLIC_KEY_BYTES
  ) {
    throw new Error(
      `BAD_ENCODING: ML-KEM-768 encapsulation key requires ${ML_KEM_768_PUBLIC_KEY_BYTES} bytes.`
    );
  }
  try {
    const probe = ml_kem768.encapsulate(sealPublicBytes, new Uint8Array(32));
    if (probe.cipherText.length !== ML_KEM_768_CIPHERTEXT_BYTES) {
      throw new Error("Unexpected ML-KEM-768 ciphertext length.");
    }
  } catch (err) {
    throw new Error(`BAD_ENCODING: Invalid FIPS 203 ML-KEM-768 encapsulation key (${err.message}).`);
  }
}

/**
 * Constructs a WebAssembly v1 public bundle containing a single custom section named
 * eni6ma.public.v1 whose payload is RFC 8785 canonical JSON for suite E6M-S1.
 */
export function buildPublicWasmBundle({ signPublicBytes, sealPublicBytes }) {
  if (
    !(signPublicBytes instanceof Uint8Array) ||
    signPublicBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES
  ) {
    throw new Error(
      `BAD_ENCODING: ML-DSA-65 verification key requires ${ML_DSA_65_PUBLIC_KEY_BYTES} raw bytes.`
    );
  }
  verifyMlKem768PublicKey(sealPublicBytes);

  const descriptor = {
    seal_public: encodeBase64Url(sealPublicBytes),
    sign_public: encodeBase64Url(signPublicBytes),
    suite: SUITE_E6M_S1,
    version: 1,
  };

  const payloadBytes = Buffer.from(canonicalizeJcs(descriptor), "utf8");
  const sectionNameBytes = Buffer.from(PUBLIC_CUSTOM_SECTION_NAME, "utf8");
  const sectionNameLenBytes = encodeShortestUleb128(sectionNameBytes.length);
  const sectionBodyLength =
    sectionNameLenBytes.length + sectionNameBytes.length + payloadBytes.length;
  const sectionBodyLenBytes = encodeShortestUleb128(sectionBodyLength);

  const totalLength =
    WASM_MAGIC_AND_VERSION.length +
    1 +
    sectionBodyLenBytes.length +
    sectionNameLenBytes.length +
    sectionNameBytes.length +
    payloadBytes.length;

  const wasmBytes = new Uint8Array(totalLength);
  let cursor = 0;
  wasmBytes.set(WASM_MAGIC_AND_VERSION, cursor);
  cursor += WASM_MAGIC_AND_VERSION.length;
  wasmBytes[cursor] = 0x00;
  cursor += 1;
  wasmBytes.set(sectionBodyLenBytes, cursor);
  cursor += sectionBodyLenBytes.length;
  wasmBytes.set(sectionNameLenBytes, cursor);
  cursor += sectionNameLenBytes.length;
  wasmBytes.set(sectionNameBytes, cursor);
  cursor += sectionNameBytes.length;
  wasmBytes.set(payloadBytes, cursor);

  const sha256 = computeSha256Hex(wasmBytes);
  return {
    wasmBytes,
    sha256,
    handle: formatHandle(sha256),
    descriptor,
  };
}

/**
 * Parses and validates a WebAssembly v1 public bundle without compiling or instantiating
 * executable WebAssembly code. Enforces exact SHA-256 handle pinning when expectedHandle is provided.
 */
export function parseAndVerifyPublicWasmBundle(wasmBytes, expectedHandle = null) {
  if (!(wasmBytes instanceof Uint8Array)) {
    throw new Error("BAD_ENCODING: Public bundle input requires a Uint8Array.");
  }
  if (wasmBytes.length < WASM_MAGIC_AND_VERSION.length) {
    throw new Error("BAD_ENCODING: Public bundle is shorter than the 8-byte WebAssembly header.");
  }
  if (wasmBytes.length > MAX_WASM_BUNDLE_BYTES) {
    throw new Error("BAD_ENCODING: Public bundle exceeds the 1 MiB resource limit.");
  }

  const sha256 = computeSha256Hex(wasmBytes);
  const handle = formatHandle(sha256);

  if (expectedHandle !== null) {
    const expectedDigest = parseHandle(expectedHandle);
    if (sha256 !== expectedDigest) {
      throw new Error(
        `BAD_DIGEST: Computed bundle SHA-256 ${sha256} disagrees with pinned handle ${expectedHandle}.`
      );
    }
  }

  for (let i = 0; i < WASM_MAGIC_AND_VERSION.length; i += 1) {
    if (wasmBytes[i] !== WASM_MAGIC_AND_VERSION[i]) {
      throw new Error("BAD_ENCODING: Invalid WebAssembly v1 magic or version header.");
    }
  }

  let offset = WASM_MAGIC_AND_VERSION.length;
  let customSectionPayload = null;
  let sectionCount = 0;

  while (offset < wasmBytes.length) {
    const sectionId = wasmBytes[offset];
    offset += 1;
    if (sectionId !== 0x00) {
      throw new Error(
        `BAD_ENCODING: Public bundle contains non-custom WebAssembly section ID 0x${sectionId.toString(16)}.`
      );
    }
    sectionCount += 1;
    if (sectionCount > 1) {
      throw new Error("BAD_ENCODING: Public bundle contains more than one custom section.");
    }

    const { value: sectionSize, nextOffset: afterSectionSize } = decodeShortestUleb128(
      wasmBytes,
      offset
    );
    offset = afterSectionSize;
    if (sectionSize === 0 || offset + sectionSize > wasmBytes.length) {
      throw new Error("BAD_ENCODING: Custom section length overruns WebAssembly binary bounds.");
    }
    const sectionEnd = offset + sectionSize;

    const { value: nameLength, nextOffset: afterNameLength } = decodeShortestUleb128(
      wasmBytes,
      offset
    );
    if (afterNameLength + nameLength > sectionEnd) {
      throw new Error("BAD_ENCODING: Custom section name length exceeds section boundary.");
    }
    const nameBytes = wasmBytes.subarray(afterNameLength, afterNameLength + nameLength);
    let sectionName;
    try {
      sectionName = new TextDecoder("utf-8", { fatal: true }).decode(nameBytes);
    } catch {
      throw new Error("BAD_ENCODING: Custom section name contains invalid UTF-8.");
    }
    if (sectionName !== PUBLIC_CUSTOM_SECTION_NAME) {
      throw new Error(
        `UNKNOWN_PROFILE: Expected custom section "${PUBLIC_CUSTOM_SECTION_NAME}", found "${sectionName}".`
      );
    }

    customSectionPayload = wasmBytes.subarray(afterNameLength + nameLength, sectionEnd);
    offset = sectionEnd;
  }

  if (customSectionPayload === null) {
    throw new Error(
      `BAD_ENCODING: Public bundle omits required custom section "${PUBLIC_CUSTOM_SECTION_NAME}".`
    );
  }

  const { value: descriptor } = parseCanonicalJsonBytes(customSectionPayload);
  if (descriptor === null || typeof descriptor !== "object" || Array.isArray(descriptor)) {
    throw new Error("BAD_ENCODING: Descriptor payload in eni6ma.public.v1 requires a JSON object.");
  }

  const keys = Object.keys(descriptor).sort();
  const expectedKeys = ["seal_public", "sign_public", "suite", "version"];
  if (
    keys.length !== expectedKeys.length ||
    keys.some((key, idx) => key !== expectedKeys[idx])
  ) {
    throw new Error(
      `BAD_ENCODING: Descriptor keys [${keys.join(",")}] fail closed against required E6M-S1 schema.`
    );
  }

  if (descriptor.version !== 1 || !Number.isInteger(descriptor.version)) {
    throw new Error(`UNKNOWN_PROFILE: Unsupported descriptor version "${descriptor.version}".`);
  }
  if (descriptor.suite !== SUITE_E6M_S1) {
    throw new Error(`UNKNOWN_PROFILE: Unsupported cryptographic suite "${descriptor.suite}".`);
  }

  const signPublicBytes = decodeCanonicalBase64Url(descriptor.sign_public);
  if (signPublicBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new Error(
      `BAD_ENCODING: sign_public decoded to ${signPublicBytes.length} bytes; expected ${ML_DSA_65_PUBLIC_KEY_BYTES}.`
    );
  }

  const sealPublicBytes = decodeCanonicalBase64Url(descriptor.seal_public);
  if (sealPublicBytes.length !== ML_KEM_768_PUBLIC_KEY_BYTES) {
    throw new Error(
      `BAD_ENCODING: seal_public decoded to ${sealPublicBytes.length} bytes; expected ${ML_KEM_768_PUBLIC_KEY_BYTES}.`
    );
  }
  verifyMlKem768PublicKey(sealPublicBytes);

  return {
    sha256,
    handle,
    descriptor,
    signPublicBytes,
    sealPublicBytes,
  };
}

/**
 * Generates a deterministic synthetic E6M-S1 circuit keypair and public WebAssembly bundle
 * from an ASCII fixture label. Intended strictly for reproducible conformance fixtures and tests.
 */
export function deriveSyntheticCircuitFromLabel(fixtureLabel) {
  if (typeof fixtureLabel !== "string" || fixtureLabel.length === 0) {
    throw new Error("Fixture label requires a non-empty string.");
  }
  const dsaSeed = new Uint8Array(
    createHash("sha256").update(`eni6ma-ml-dsa-65:${fixtureLabel}`, "utf8").digest()
  );
  const kemSeedPartA = createHash("sha256")
    .update(`eni6ma-ml-kem-768-d:${fixtureLabel}`, "utf8")
    .digest();
  const kemSeedPartB = createHash("sha256")
    .update(`eni6ma-ml-kem-768-z:${fixtureLabel}`, "utf8")
    .digest();
  const kemSeed = new Uint8Array(64);
  kemSeed.set(kemSeedPartA, 0);
  kemSeed.set(kemSeedPartB, 32);

  const dsaKeys = ml_dsa65.keygen(dsaSeed);
  const kemKeys = ml_kem768.keygen(kemSeed);
  const bundle = buildPublicWasmBundle({
    signPublicBytes: dsaKeys.publicKey,
    sealPublicBytes: kemKeys.publicKey,
  });

  return {
    ...bundle,
    signPublicBytes: dsaKeys.publicKey,
    signSecretBytes: dsaKeys.secretKey,
    sealPublicBytes: kemKeys.publicKey,
    sealSecretBytes: kemKeys.secretKey,
  };
}

/**
 * Signs a canonical JSON object under an ENI6MA domain label with an ML-DSA-65 secret key
 * and returns the unpadded base64url signature string.
 */
export function signDomainObject(domainLabel, object, signSecretBytes) {
  if (
    !(signSecretBytes instanceof Uint8Array) ||
    signSecretBytes.length !== ML_DSA_65_SECRET_KEY_BYTES
  ) {
    throw new Error("Invalid ML-DSA-65 secret key byte length.");
  }
  const message = buildDomainSeparatedInput(domainLabel, object);
  const sigBytes = ml_dsa65.sign(message, signSecretBytes, { extraEntropy: false });
  return encodeBase64Url(sigBytes);
}

/**
 * Verifies an ML-DSA-65 signature over ASCII(domainLabel) || 0x00 || UTF8(JCS(object)).
 */
export function verifyDomainSignature(domainLabel, object, signatureBase64Url, signPublicBytes) {
  if (
    !(signPublicBytes instanceof Uint8Array) ||
    signPublicBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES
  ) {
    throw new Error("BAD_ENCODING: Invalid ML-DSA-65 verification key byte length.");
  }
  const sigBytes = decodeCanonicalBase64Url(signatureBase64Url);
  if (sigBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
    throw new Error(
      `INVALID_SIGNATURE: ML-DSA-65 signature decoded to ${sigBytes.length} bytes; expected ${ML_DSA_65_SIGNATURE_BYTES}.`
    );
  }
  const message = buildDomainSeparatedInput(domainLabel, object);
  let verified = false;
  try {
    verified = ml_dsa65.verify(sigBytes, message, signPublicBytes);
  } catch {
    verified = false;
  }
  if (!verified) {
    throw new Error(`INVALID_SIGNATURE: ML-DSA-65 verification failed for domain ${domainLabel}.`);
  }
  return true;
}
