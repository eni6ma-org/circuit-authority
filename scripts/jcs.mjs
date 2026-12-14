import { createHash } from "node:crypto";

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

/**
 * Checks whether a JavaScript string contains lone UTF-16 surrogates.
 * RFC 8785 Section 3.2.2.2 and RFC 7493 I-JSON prohibit unpaired surrogate code units.
 */
export function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) {
        return true;
      }
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Parses UTF-8 JSON text while rejecting UTF-8 BOM prefixes, duplicate object member names
 * at every nesting depth, lone UTF-16 surrogates, and integers outside the IEEE-754 safe integer range.
 */
export function parseStrictJson(input) {
  if (typeof input !== "string") {
    throw new Error("BAD_ENCODING: JSON input requires a string value.");
  }
  if (input.length > 0 && input.charCodeAt(0) === 0xfeff) {
    throw new Error("BAD_ENCODING: Leading byte-order mark is prohibited in canonical JSON.");
  }
  if (hasLoneSurrogate(input)) {
    throw new Error("BAD_ENCODING: Input string contains unpaired UTF-16 surrogate code units.");
  }

  let index = 0;
  const length = input.length;

  function skipWhitespace() {
    while (index < length) {
      const ch = input.charCodeAt(index);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        index += 1;
      } else {
        break;
      }
    }
  }

  function parseHexQuad() {
    if (index + 4 > length) {
      throw new Error("BAD_ENCODING: Truncated Unicode escape sequence in JSON string.");
    }
    const hex = input.slice(index, index + 4);
    if (!/^[0-9A-Fa-f]{4}$/.test(hex)) {
      throw new Error("BAD_ENCODING: Malformed hexadecimal digits in Unicode escape sequence.");
    }
    index += 4;
    return Number.parseInt(hex, 16);
  }

  function parseString() {
    if (input.charCodeAt(index) !== 0x22) {
      throw new Error("BAD_ENCODING: Expected opening quotation mark for JSON string.");
    }
    index += 1;
    let out = "";

    while (index < length) {
      const code = input.charCodeAt(index);
      if (code === 0x22) {
        index += 1;
        if (hasLoneSurrogate(out)) {
          throw new Error("BAD_ENCODING: Decoded JSON string contains unpaired UTF-16 surrogate.");
        }
        return out;
      }
      if (code < 0x20) {
        throw new Error("BAD_ENCODING: Unescaped control character inside JSON string.");
      }
      if (code === 0x5c) {
        index += 1;
        if (index >= length) {
          throw new Error("BAD_ENCODING: Unterminated escape sequence in JSON string.");
        }
        const esc = input.charCodeAt(index);
        index += 1;
        switch (esc) {
          case 0x22:
            out += "\"";
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const unit = parseHexQuad();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                index + 2 > length ||
                input.charCodeAt(index) !== 0x5c ||
                input.charCodeAt(index + 1) !== 0x75
              ) {
                throw new Error("BAD_ENCODING: High surrogate lacks trailing low surrogate escape.");
              }
              index += 2;
              const low = parseHexQuad();
              if (low < 0xdc00 || low > 0xdfff) {
                throw new Error("BAD_ENCODING: High surrogate followed by invalid low surrogate.");
              }
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new Error("BAD_ENCODING: Unpaired low surrogate escape in JSON string.");
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new Error("BAD_ENCODING: Unrecognized escape sequence in JSON string.");
        }
      } else {
        out += input[index];
        index += 1;
      }
    }
    throw new Error("BAD_ENCODING: Unterminated JSON string literal.");
  }

  function parseNumber() {
    const start = index;
    if (input.charCodeAt(index) === 0x2d) {
      index += 1;
    }
    if (index >= length) {
      throw new Error("BAD_ENCODING: Incomplete negative sign in JSON number.");
    }
    const firstDigit = input.charCodeAt(index);
    if (firstDigit === 0x30) {
      index += 1;
      if (index < length) {
        const next = input.charCodeAt(index);
        if (next >= 0x30 && next <= 0x39) {
          throw new Error("BAD_ENCODING: Leading zeros are prohibited in JSON numbers.");
        }
      }
    } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
      index += 1;
      while (index < length) {
        const d = input.charCodeAt(index);
        if (d >= 0x30 && d <= 0x39) {
          index += 1;
        } else {
          break;
        }
      }
    } else {
      throw new Error("BAD_ENCODING: Invalid leading character in JSON number.");
    }

    let isIntegerToken = true;
    if (index < length && input.charCodeAt(index) === 0x2e) {
      isIntegerToken = false;
      index += 1;
      if (index >= length || input.charCodeAt(index) < 0x30 || input.charCodeAt(index) > 0x39) {
        throw new Error("BAD_ENCODING: Decimal point requires at least one fractional digit.");
      }
      while (index < length && input.charCodeAt(index) >= 0x30 && input.charCodeAt(index) <= 0x39) {
        index += 1;
      }
    }

    if (index < length && (input.charCodeAt(index) === 0x65 || input.charCodeAt(index) === 0x45)) {
      isIntegerToken = false;
      index += 1;
      if (index < length && (input.charCodeAt(index) === 0x2b || input.charCodeAt(index) === 0x2d)) {
        index += 1;
      }
      if (index >= length || input.charCodeAt(index) < 0x30 || input.charCodeAt(index) > 0x39) {
        throw new Error("BAD_ENCODING: Exponent marker requires at least one digit.");
      }
      while (index < length && input.charCodeAt(index) >= 0x30 && input.charCodeAt(index) <= 0x39) {
        index += 1;
      }
    }

    const token = input.slice(start, index);
    if (isIntegerToken) {
      const asBigInt = BigInt(token);
      if (
        asBigInt < BigInt(Number.MIN_SAFE_INTEGER) ||
        asBigInt > BigInt(Number.MAX_SAFE_INTEGER)
      ) {
        throw new Error("BAD_ENCODING: Integer exceeds IEEE-754 safe integer bounds.");
      }
    }
    const num = Number(token);
    if (!Number.isFinite(num)) {
      throw new Error("BAD_ENCODING: Numeric value overflows finite IEEE-754 bounds.");
    }
    return Object.is(num, -0) ? 0 : num;
  }

  function parseArray() {
    index += 1;
    skipWhitespace();
    const arr = [];
    if (index < length && input.charCodeAt(index) === 0x5d) {
      index += 1;
      return arr;
    }
    while (index < length) {
      arr.push(parseValue());
      skipWhitespace();
      if (index >= length) {
        throw new Error("BAD_ENCODING: Unterminated JSON array.");
      }
      const ch = input.charCodeAt(index);
      if (ch === 0x2c) {
        index += 1;
        skipWhitespace();
      } else if (ch === 0x5d) {
        index += 1;
        return arr;
      } else {
        throw new Error("BAD_ENCODING: Expected comma or closing bracket in JSON array.");
      }
    }
    throw new Error("BAD_ENCODING: Unterminated JSON array.");
  }

  function parseObject() {
    index += 1;
    skipWhitespace();
    const obj = {};
    const seenKeys = new Set();
    if (index < length && input.charCodeAt(index) === 0x7d) {
      index += 1;
      return obj;
    }
    while (index < length) {
      if (input.charCodeAt(index) !== 0x22) {
        throw new Error("BAD_ENCODING: Expected quoted member name in JSON object.");
      }
      const key = parseString();
      if (seenKeys.has(key)) {
        throw new Error(`BAD_ENCODING: Duplicate JSON object member "${key}" rejected.`);
      }
      seenKeys.add(key);
      skipWhitespace();
      if (index >= length || input.charCodeAt(index) !== 0x3a) {
        throw new Error("BAD_ENCODING: Expected colon after JSON object member name.");
      }
      index += 1;
      skipWhitespace();
      const value = parseValue();
      Object.defineProperty(obj, key, {
        value,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      skipWhitespace();
      if (index >= length) {
        throw new Error("BAD_ENCODING: Unterminated JSON object.");
      }
      const ch = input.charCodeAt(index);
      if (ch === 0x2c) {
        index += 1;
        skipWhitespace();
      } else if (ch === 0x7d) {
        index += 1;
        return obj;
      } else {
        throw new Error("BAD_ENCODING: Expected comma or closing brace in JSON object.");
      }
    }
    throw new Error("BAD_ENCODING: Unterminated JSON object.");
  }

  function parseValue() {
    skipWhitespace();
    if (index >= length) {
      throw new Error("BAD_ENCODING: Unexpected end of JSON input.");
    }
    const ch = input.charCodeAt(index);
    if (ch === 0x7b) {
      return parseObject();
    }
    if (ch === 0x5b) {
      return parseArray();
    }
    if (ch === 0x22) {
      return parseString();
    }
    if (ch === 0x74) {
      if (input.slice(index, index + 4) === "true") {
        index += 4;
        return true;
      }
      throw new Error("BAD_ENCODING: Invalid literal starting with 't'.");
    }
    if (ch === 0x66) {
      if (input.slice(index, index + 5) === "false") {
        index += 5;
        return false;
      }
      throw new Error("BAD_ENCODING: Invalid literal starting with 'f'.");
    }
    if (ch === 0x6e) {
      if (input.slice(index, index + 4) === "null") {
        index += 4;
        return null;
      }
      throw new Error("BAD_ENCODING: Invalid literal starting with 'n'.");
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return parseNumber();
    }
    throw new Error(`BAD_ENCODING: Unexpected token at byte offset ${index}.`);
  }

  const result = parseValue();
  skipWhitespace();
  if (index !== length) {
    throw new Error(`BAD_ENCODING: Trailing characters after top-level JSON value at offset ${index}.`);
  }
  return result;
}

function serializeJcsString(str) {
  if (hasLoneSurrogate(str)) {
    throw new Error("BAD_ENCODING: Lone UTF-16 surrogate rejected during JCS serialization.");
  }
  let out = "\"";
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    switch (code) {
      case 0x08:
        out += "\\b";
        break;
      case 0x09:
        out += "\\t";
        break;
      case 0x0a:
        out += "\\n";
        break;
      case 0x0c:
        out += "\\f";
        break;
      case 0x0d:
        out += "\\r";
        break;
      case 0x22:
        out += "\\\"";
        break;
      case 0x5c:
        out += "\\\\";
        break;
      default:
        if (code < 0x20) {
          out += `\\u${code.toString(16).padStart(4, "0")}`;
        } else {
          out += str[i];
        }
        break;
    }
  }
  out += "\"";
  return out;
}

/**
 * Serializes a JSON value into deterministic RFC 8785 (JCS) canonical UTF-8 text.
 */
export function canonicalizeJcs(value) {
  if (value === null) {
    return "null";
  }
  const valueType = typeof value;
  if (valueType === "boolean") {
    return value ? "true" : "false";
  }
  if (valueType === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("BAD_ENCODING: Non-finite IEEE-754 numbers are prohibited in JCS.");
    }
    if (Object.is(value, -0)) {
      return "0";
    }
    return Number(value).toString();
  }
  if (valueType === "string") {
    return serializeJcsString(value);
  }
  if (Array.isArray(value)) {
    const elements = value.map((item) => {
      if (item === undefined || typeof item === "function" || typeof item === "symbol") {
        throw new Error("BAD_ENCODING: Unsupported JavaScript array element in JCS.");
      }
      return canonicalizeJcs(item);
    });
    return `[${elements.join(",")}]`;
  }
  if (valueType === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error("BAD_ENCODING: Non-plain object instance rejected during JCS serialization.");
    }
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const members = [];
    for (const key of keys) {
      const propVal = value[key];
      if (propVal === undefined || typeof propVal === "function" || typeof propVal === "symbol") {
        throw new Error(`BAD_ENCODING: Unsupported property value for key "${key}" in JCS.`);
      }
      members.push(`${serializeJcsString(key)}:${canonicalizeJcs(propVal)}`);
    }
    return `{${members.join(",")}}`;
  }
  throw new Error(`BAD_ENCODING: Unsupported value type "${valueType}" in JCS.`);
}

/**
 * Decodes raw UTF-8 bytes, rejects duplicate keys and invalid Unicode, and enforces
 * byte-for-byte equality with RFC 8785 canonical JSON serialization.
 */
export function parseCanonicalJsonBytes(rawBytes) {
  if (!(rawBytes instanceof Uint8Array)) {
    throw new Error("BAD_ENCODING: Expected Uint8Array for canonical JSON byte check.");
  }
  if (
    rawBytes.length >= 3 &&
    rawBytes[0] === 0xef &&
    rawBytes[1] === 0xbb &&
    rawBytes[2] === 0xbf
  ) {
    throw new Error("BAD_ENCODING: UTF-8 BOM prefix is prohibited in canonical JSON bytes.");
  }
  let decodedText;
  try {
    decodedText = UTF8_DECODER.decode(rawBytes);
  } catch {
    throw new Error("BAD_ENCODING: Invalid UTF-8 byte sequence in canonical JSON payload.");
  }
  const parsed = parseStrictJson(decodedText);
  const canonicalText = canonicalizeJcs(parsed);
  const canonicalBytes = Buffer.from(canonicalText, "utf8");
  if (!canonicalBytes.equals(Buffer.from(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength))) {
    throw new Error("BAD_ENCODING: Payload bytes deviate from RFC 8785 canonical JSON representation.");
  }
  return { value: parsed, canonicalText, canonicalBytes: new Uint8Array(canonicalBytes) };
}

/**
 * Constructs the ENI6MA 10666 domain-separated byte sequence:
 * ASCII(domainLabel) || 0x00 || UTF8(JCS(object)).
 */
export function buildDomainSeparatedInput(domainLabel, object) {
  if (typeof domainLabel !== "string" || !/^[A-Z0-9-]+$/.test(domainLabel)) {
    throw new Error(`BAD_ENCODING: Invalid ENI6MA signature domain label "${domainLabel}".`);
  }
  if (object === null || typeof object !== "object" || Array.isArray(object)) {
    throw new Error("BAD_ENCODING: Domain-separated signing requires a top-level JSON object.");
  }
  const prefixBytes = Buffer.from(domainLabel, "ascii");
  const jcsBytes = Buffer.from(canonicalizeJcs(object), "utf8");
  const out = new Uint8Array(prefixBytes.length + 1 + jcsBytes.length);
  out.set(prefixBytes, 0);
  out[prefixBytes.length] = 0x00;
  out.set(jcsBytes, prefixBytes.length + 1);
  return out;
}

/**
 * Computes the lowercase 64-character hexadecimal SHA-256 digest of a domain-separated object.
 */
export function computeDomainDigestHex(domainLabel, object) {
  const bytes = buildDomainSeparatedInput(domainLabel, object);
  return createHash("sha256").update(bytes).digest("hex");
}
