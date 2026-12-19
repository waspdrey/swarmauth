/**
 * Deterministic JSON encoding matching swarmauth/token.py's `_canonical_json`
 * exactly: `json.dumps(obj, sort_keys=True, separators=(",", ":"),
 * ensure_ascii=True)`. Every signature is over these exact bytes (SPEC.md
 * §3.4), so any deviation here breaks cross-implementation verification.
 *
 * `JSON.stringify` alone does not match Python's `json.dumps` on two axes:
 * it does not sort object keys, and it does not escape non-ASCII characters
 * (Python's `ensure_ascii=True` does). Both are handled explicitly below.
 * Escaping proceeds per UTF-16 code unit, which -- since JS strings are
 * natively UTF-16 -- reproduces CPython's surrogate-pair `\uXXXX\uXXXX`
 * escaping of non-BMP characters for free.
 */

const SINGLE_CHAR_ESCAPES: Record<string, string> = {
  '"': '\\"',
  "\\": "\\\\",
  "\b": "\\b",
  "\f": "\\f",
  "\n": "\\n",
  "\r": "\\r",
  "\t": "\\t",
};

function encodeString(value: string): string {
  let out = '"';
  // Index by UTF-16 code unit, not `for...of` (which yields whole code
  // points): a non-BMP character must come out as its two escaped surrogate
  // halves, exactly as CPython writes it.
  for (let i = 0; i < value.length; i++) {
    const ch = value[i] as string;
    const code = value.charCodeAt(i);
    const special = SINGLE_CHAR_ESCAPES[ch];
    if (special !== undefined) {
      out += special;
    } else if (code < 0x20 || code > 0x7e) {
      out += "\\u" + code.toString(16).padStart(4, "0");
    } else {
      out += ch;
    }
  }
  return out + '"';
}

function encodeNumber(value: number): string {
  if (!Number.isFinite(value)) {
    throw new TypeError(`Cannot canonicalize non-finite number: ${value}`);
  }
  return String(value);
}

/** JSON value type accepted for canonicalization: the subset produced by
 * JSON.parse / used to build CapabilityClaims payloads. */
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/** A number that the reference SDK types as a Python `float`
 * (`max_amount_usd`). Python's `json.dumps` writes `5.0`, not `5`, for such a
 * value and switches to exponent notation outside `1e-4 <= |x| < 1e16`;
 * `PyFloat` reproduces those bytes so a TypeScript-issued token is
 * byte-identical to the same claims issued in Python (SPEC.md §3.4). */
export class PyFloat {
  constructor(readonly value: number) {}
}

/** Python `repr(float)`: shortest round-trip digits, fixed notation for
 * decimal exponents in [-4, 16), otherwise `d.ddde+XX`. */
export function pythonFloatRepr(value: number): string {
  if (!Number.isFinite(value)) throw new TypeError(`Cannot canonicalize non-finite number: ${value}`);
  if (value === 0) return Object.is(value, -0) ? "-0.0" : "0.0";
  const [mantissa, expText] = value.toExponential().split("e") as [string, string];
  const exponent = Number(expText);
  const negative = mantissa.startsWith("-");
  const digits = mantissa.replace("-", "").replace(".", "");
  const sign = negative ? "-" : "";
  if (exponent < -4 || exponent >= 16) {
    const fraction = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    const expSign = exponent < 0 ? "-" : "+";
    return `${sign}${fraction}e${expSign}${String(Math.abs(exponent)).padStart(2, "0")}`;
  }
  if (exponent < 0) return `${sign}0.${"0".repeat(-exponent - 1)}${digits}`;
  const intLen = exponent + 1;
  if (digits.length <= intLen) return `${sign}${digits}${"0".repeat(intLen - digits.length)}.0`;
  return `${sign}${digits.slice(0, intLen)}.${digits.slice(intLen)}`;
}

type CanonicalInput = JsonValue | PyFloat | CanonicalInput[] | { [key: string]: CanonicalInput };

export function canonicalJsonString(value: CanonicalInput): string {
  if (value instanceof PyFloat) return pythonFloatRepr(value.value);
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return encodeNumber(value);
  if (typeof value === "string") return encodeString(value);
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJsonString).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  const parts = keys.map((key) => `${encodeString(key)}:${canonicalJsonString((value as Record<string, CanonicalInput>)[key] as CanonicalInput)}`);
  return "{" + parts.join(",") + "}";
}

export function canonicalJsonBytes(value: CanonicalInput): Uint8Array {
  return new TextEncoder().encode(canonicalJsonString(value));
}

/** True when `value` is plain JSON that canonicalization can encode exactly:
 * null, booleans, strings, finite numbers, arrays and plain objects of them. */
export function isJsonValue(value: unknown): value is JsonValue {
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(isJsonValue);
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return false;
    return Object.values(value as Record<string, unknown>).every(isJsonValue);
  }
  return false;
}

/** Structural JSON equality that keeps JSON types apart: `true` never equals
 * `1`, `null` never equals a missing value, and objects must have exactly the
 * same keys. Object key order does not matter. Used for `allowed_params`
 * pins, matching the reference SDK's `strict_value_equal`. */
export function jsonValuesEqual(actual: unknown, expected: unknown): boolean {
  if (expected === null || typeof expected !== "object") {
    return typeof actual === typeof expected && actual === expected;
  }
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && actual.length === expected.length && expected.every((item, i) => jsonValuesEqual(actual[i], item));
  }
  if (actual === null || typeof actual !== "object" || Array.isArray(actual)) return false;
  const actualKeys = Object.keys(actual);
  const expectedKeys = Object.keys(expected);
  return (
    actualKeys.length === expectedKeys.length &&
    expectedKeys.every(
      (key) => Object.prototype.hasOwnProperty.call(actual, key) && jsonValuesEqual((actual as Record<string, unknown>)[key], (expected as Record<string, unknown>)[key]),
    )
  );
}
