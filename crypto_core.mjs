/**
 * GateWatch / Sportello — Offline Cryptographic & Rule-of-Two Core (v0.1)
 * Zero external dependencies. Shared by browser PWA and Node.js test suite.
 *
 * Canonical JSON is bit-for-bit compatible with Memoria v4 (guardiano.py):
 * - Allowed types: null, boolean, safe integer (|n| < 2^53), string, array, plain object
 * - No floats, no NaN/Infinity, max nesting depth 8
 * - Sorted object keys, compact separators (',' and ':'), ASCII-only (\uXXXX escapes)
 */

export const RECEIPT_SCHEMA = "gatewatch.receipt.v1";
export const DOMAIN_SEP = "gatewatch.sportello.v1";
export const ZERO_HASH = "0".repeat(64);
export const MAX_DEPTH = 8;
export const MAX_CANONICAL_BYTES = 16384;

const HEX64_RE = /^[0-9a-f]{64}$/;

export class GateWatchError extends Error {
  constructor(message) {
    super(message);
    this.name = "GateWatchError";
  }
}

// ---------------------------------------------------------------------------
// 1. Canonical JSON (Memoria v4 parity)
// ---------------------------------------------------------------------------

function hasUnpairedSurrogate(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 >= str.length) return true;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function escapeJsonAsciiString(str) {
  if (hasUnpairedSurrogate(str)) {
    throw new GateWatchError("String contains unpaired UTF-16 surrogate");
  }
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += "\\\\";
    else if (c === 0x08) out += "\\b";
    else if (c === 0x0c) out += "\\f";
    else if (c === 0x0a) out += "\\n";
    else if (c === 0x0d) out += "\\r";
    else if (c === 0x09) out += "\\t";
    else if (c < 0x20 || c > 0x7e) {
      out += "\\u" + c.toString(16).padStart(4, "0");
    } else {
      out += str[i];
    }
  }
  return out + '"';
}

function serializeCanonical(value, depth) {
  if (depth > MAX_DEPTH) {
    throw new GateWatchError("Structure exceeds maximum nesting depth (8)");
  }
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isInteger(value) || !Number.isFinite(value)) {
      throw new GateWatchError("Floats, NaN, and Infinity are forbidden in canonical JSON");
    }
    if (Math.abs(value) >= 2 ** 53) {
      throw new GateWatchError("Integer out of safe 53-bit range");
    }
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (t === "string") {
    return escapeJsonAsciiString(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => serializeCanonical(item, depth + 1));
    return "[" + items.join(",") + "]";
  }
  if (t === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new GateWatchError("Only plain JSON objects are allowed");
    }
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = keys.map((k) => {
      if (typeof value[k] === "undefined") {
        throw new GateWatchError(`Undefined property "${k}" is forbidden in canonical JSON`);
      }
      return escapeJsonAsciiString(k) + ":" + serializeCanonical(value[k], depth + 1);
    });
    return "{" + pairs.join(",") + "}";
  }
  throw new GateWatchError(`Disallowed type in canonical JSON: ${t}`);
}

export function canonicalizeString(value) {
  return serializeCanonical(value, 0);
}

export function canonicalizeBytes(value) {
  const str = canonicalizeString(value);
  const bytes = new TextEncoder().encode(str);
  return bytes;
}

// ---------------------------------------------------------------------------
// 2. Encoding & Hashing Helpers
// ---------------------------------------------------------------------------

export function bytesToHex(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let hex = "";
  for (let i = 0; i < u8.length; i++) {
    hex += u8[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new GateWatchError("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(b64u) {
  if (typeof b64u !== "string") throw new GateWatchError("Expected base64url string");
  const norm = b64u.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export async function sha256Bytes(input) {
  const data = typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Hex(input) {
  return bytesToHex(await sha256Bytes(input));
}

export async function canonicalHashHex(value) {
  return sha256Hex(canonicalizeBytes(value));
}

// ---------------------------------------------------------------------------
// 3. Domain-Separated Signing Payload & Statement Validation
// ---------------------------------------------------------------------------

export function validateStatement(stmt) {
  if (!stmt || typeof stmt !== "object" || Array.isArray(stmt)) {
    throw new GateWatchError("Statement must be a plain object");
  }
  if (stmt.schema !== RECEIPT_SCHEMA) {
    throw new GateWatchError(`Unsupported schema: ${stmt.schema}`);
  }
  if (stmt.decision !== "approve" && stmt.decision !== "reject") {
    throw new GateWatchError(`Invalid decision: ${stmt.decision}`);
  }
  if (typeof stmt.request_id !== "string" || stmt.request_id.length === 0 || stmt.request_id.length > 128) {
    throw new GateWatchError("Invalid request_id");
  }
  if (!Number.isInteger(stmt.seq) || stmt.seq < 0) {
    throw new GateWatchError("seq must be a non-negative integer");
  }
  if (typeof stmt.prec !== "string" || !HEX64_RE.test(stmt.prec)) {
    throw new GateWatchError("prec must be a 64-character lowercase hex SHA-256");
  }
  if (!Number.isInteger(stmt.n_p) || stmt.n_p < 1) {
    throw new GateWatchError("n_p must be a positive integer (>= 1)");
  }
  if (typeof stmt.action_canonical_hash !== "string" || !HEX64_RE.test(stmt.action_canonical_hash)) {
    throw new GateWatchError("action_canonical_hash must be a 64-character lowercase hex SHA-256");
  }
  if (!Number.isInteger(stmt.ttl_expires_at) || stmt.ttl_expires_at <= 0) {
    throw new GateWatchError("ttl_expires_at must be a positive integer Unix timestamp (seconds)");
  }
  if (!Number.isInteger(stmt.signed_at) || stmt.signed_at <= 0) {
    throw new GateWatchError("signed_at must be a positive integer Unix timestamp (seconds)");
  }
  const canonical = canonicalizeBytes(stmt);
  if (canonical.length > MAX_CANONICAL_BYTES) {
    throw new GateWatchError("Statement exceeds maximum canonical size");
  }
  return canonical;
}

export async function buildStatement({
  requestId,
  decision,
  seq,
  prec,
  n_p,
  actionPayload,
  ttlExpiresAt,
  signedAt = Math.floor(Date.now() / 1000),
}) {
  const actionCanonicalHash = await canonicalHashHex(actionPayload);
  const stmt = {
    schema: RECEIPT_SCHEMA,
    request_id: String(requestId),
    decision,
    seq,
    prec,
    n_p,
    action_canonical_hash: actionCanonicalHash,
    ttl_expires_at: ttlExpiresAt,
    signed_at: signedAt,
  };
  validateStatement(stmt);
  return stmt;
}

export function domainSigningBytes(stmt) {
  const canonical = validateStatement(stmt);
  const domain = new TextEncoder().encode(DOMAIN_SEP);
  return concatBytes(domain, new Uint8Array([0x00]), canonical);
}

// ---------------------------------------------------------------------------
// 4. Web Crypto Key Management, Signing & Offline Verification
// ---------------------------------------------------------------------------

export async function isEd25519Supported() {
  try {
    const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    return Boolean(kp && kp.publicKey && kp.privateKey);
  } catch {
    return false;
  }
}

export async function generateSportelloKeyPair(alg = "ECDSA-P256-SHA256", extractable = false) {
  if (alg === "Ed25519") {
    const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, extractable, ["sign", "verify"]);
    const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", kp.publicKey));
    const fingerprint = await sha256Hex(spki);
    return {
      alg: "Ed25519",
      keyPair: kp,
      publicKeySpkiB64u: bytesToBase64Url(spki),
      fingerprint,
    };
  }
  if (alg === "ECDSA-P256-SHA256") {
    const kp = await globalThis.crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      extractable,
      ["sign", "verify"]
    );
    const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", kp.publicKey));
    const fingerprint = await sha256Hex(spki);
    return {
      alg: "ECDSA-P256-SHA256",
      keyPair: kp,
      publicKeySpkiB64u: bytesToBase64Url(spki),
      fingerprint,
    };
  }
  throw new GateWatchError(`Unsupported algorithm: ${alg}`);
}

export async function signReceiptWebCrypto(stmt, keyRecord) {
  const payload = domainSigningBytes(stmt);
  let sigBuf;
  if (keyRecord.alg === "Ed25519") {
    sigBuf = await globalThis.crypto.subtle.sign({ name: "Ed25519" }, keyRecord.keyPair.privateKey, payload);
  } else if (keyRecord.alg === "ECDSA-P256-SHA256") {
    sigBuf = await globalThis.crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      keyRecord.keyPair.privateKey,
      payload
    );
  } else {
    throw new GateWatchError(`Unsupported signing algorithm: ${keyRecord.alg}`);
  }
  const statementHash = await sha256Hex(payload);
  return {
    schema: RECEIPT_SCHEMA,
    statement: stmt,
    statement_sha256: statementHash,
    proof: {
      mode: "webcrypto",
      alg: keyRecord.alg,
      public_key_spki_b64u: keyRecord.publicKeySpkiB64u,
      key_fingerprint_sha256: keyRecord.fingerprint,
      signature_b64u: bytesToBase64Url(new Uint8Array(sigBuf)),
    },
  };
}

/**
 * Convert DER-encoded ECDSA signature (used by WebAuthn authenticators) to IEEE P1363 (r || s, 64 bytes)
 * required by Web Crypto subtle.verify for ECDSA P-256.
 */
export function derToP1363(derBytes, componentLen = 32) {
  const u8 = derBytes instanceof Uint8Array ? derBytes : new Uint8Array(derBytes);
  if (u8.length < 8 || u8[0] !== 0x30) {
    throw new GateWatchError("Invalid DER ECDSA signature header");
  }
  let offset = 2;
  if (u8[1] & 0x80) {
    const lenBytes = u8[1] & 0x7f;
    offset = 2 + lenBytes;
  }
  if (u8[offset] !== 0x02) throw new GateWatchError("Invalid DER r integer tag");
  const rLen = u8[offset + 1];
  const rStart = offset + 2;
  const rRaw = u8.slice(rStart, rStart + rLen);

  const sTagPos = rStart + rLen;
  if (u8[sTagPos] !== 0x02) throw new GateWatchError("Invalid DER s integer tag");
  const sLen = u8[sTagPos + 1];
  const sStart = sTagPos + 2;
  const sRaw = u8.slice(sStart, sStart + sLen);

  const out = new Uint8Array(componentLen * 2);
  const rTrim = rRaw[0] === 0x00 && rRaw.length > componentLen ? rRaw.slice(rRaw.length - componentLen) : rRaw;
  const sTrim = sRaw[0] === 0x00 && sRaw.length > componentLen ? sRaw.slice(sRaw.length - componentLen) : sRaw;
  if (rTrim.length > componentLen || sTrim.length > componentLen) {
    throw new GateWatchError("DER integer exceeds curve component length");
  }
  out.set(rTrim, componentLen - rTrim.length);
  out.set(sTrim, componentLen * 2 - sTrim.length);
  return out;
}

export async function verifyReceiptOffline(receipt, { nowEpochSec = Math.floor(Date.now() / 1000), expectedActionPayload = null } = {}) {
  const checks = [];
  const fail = (reason) => ({ valid: false, reason, checks });

  try {
    if (!receipt || typeof receipt !== "object") return fail("Receipt is not an object");
    if (receipt.schema !== RECEIPT_SCHEMA) return fail(`Unexpected receipt schema: ${receipt.schema}`);

    const stmt = receipt.statement;
    const payload = domainSigningBytes(stmt);
    checks.push({ name: "canonical_statement", ok: true });

    const expectedStmtHash = await sha256Hex(payload);
    if (receipt.statement_sha256 !== expectedStmtHash) {
      return fail("statement_sha256 mismatch (statement was modified)");
    }
    checks.push({ name: "statement_sha256", ok: true });

    if (expectedActionPayload !== null) {
      const actionHash = await canonicalHashHex(expectedActionPayload);
      if (actionHash !== stmt.action_canonical_hash) {
        return fail("action_canonical_hash does not match provided action payload");
      }
      checks.push({ name: "action_payload_binding", ok: true });
    }

    const ttlExpired = nowEpochSec > stmt.ttl_expires_at;
    checks.push({ name: "ttl_not_expired", ok: !ttlExpired, detail: ttlExpired ? "TTL expired" : "Within TTL" });

    const proof = receipt.proof;
    if (!proof || typeof proof !== "object") return fail("Missing cryptographic proof");

    const spkiBytes = base64UrlToBytes(proof.public_key_spki_b64u);
    const computedFp = await sha256Hex(spkiBytes);
    if (computedFp !== proof.key_fingerprint_sha256) {
      return fail("Public key fingerprint mismatch");
    }
    checks.push({ name: "key_fingerprint", ok: true });

    if (proof.mode === "webcrypto") {
      const sigBytes = base64UrlToBytes(proof.signature_b64u);
      let ok = false;
      if (proof.alg === "Ed25519") {
        const pub = await globalThis.crypto.subtle.importKey("spki", spkiBytes, { name: "Ed25519" }, false, ["verify"]);
        ok = await globalThis.crypto.subtle.verify({ name: "Ed25519" }, pub, sigBytes, payload);
      } else if (proof.alg === "ECDSA-P256-SHA256") {
        const pub = await globalThis.crypto.subtle.importKey(
          "spki",
          spkiBytes,
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"]
        );
        ok = await globalThis.crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sigBytes, payload);
      } else {
        return fail(`Unsupported webcrypto algorithm: ${proof.alg}`);
      }
      checks.push({ name: "cryptographic_signature", ok });
      if (!ok) return fail("Cryptographic signature verification failed");
      return {
        valid: !ttlExpired,
        signatureValid: true,
        ttlExpired,
        reason: ttlExpired ? "Signature valid, but receipt TTL has expired" : "OK",
        checks,
      };
    }

    if (proof.mode === "webauthn") {
      const authData = base64UrlToBytes(proof.authenticator_data_b64u);
      const clientDataBytes = base64UrlToBytes(proof.client_data_json_b64u);
      const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));

      const expectedChallenge = bytesToBase64Url(await sha256Bytes(payload));
      if (clientData.type !== "webauthn.get") {
        return fail(`Unexpected WebAuthn clientData.type: ${clientData.type}`);
      }
      if (clientData.challenge !== expectedChallenge) {
        return fail("WebAuthn challenge does not match statement hash");
      }
      checks.push({ name: "webauthn_challenge_binding", ok: true });

      const clientDataHash = await sha256Bytes(clientDataBytes);
      const signedData = concatBytes(authData, clientDataHash);
      const rawSig = base64UrlToBytes(proof.signature_b64u);

      let ok = false;
      if (proof.alg === "ES256" || proof.alg === "ECDSA-P256-SHA256") {
        const p1363Sig = rawSig.length === 64 ? rawSig : derToP1363(rawSig, 32);
        const pub = await globalThis.crypto.subtle.importKey(
          "spki",
          spkiBytes,
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"]
        );
        ok = await globalThis.crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, p1363Sig, signedData);
      } else if (proof.alg === "EdDSA" || proof.alg === "Ed25519") {
        const pub = await globalThis.crypto.subtle.importKey("spki", spkiBytes, { name: "Ed25519" }, false, ["verify"]);
        ok = await globalThis.crypto.subtle.verify({ name: "Ed25519" }, pub, rawSig, signedData);
      } else {
        return fail(`Unsupported WebAuthn algorithm: ${proof.alg}`);
      }
      checks.push({ name: "cryptographic_signature", ok });
      if (!ok) return fail("WebAuthn cryptographic signature verification failed");
      return {
        valid: !ttlExpired,
        signatureValid: true,
        ttlExpired,
        reason: ttlExpired ? "WebAuthn signature valid, but receipt TTL has expired" : "OK",
        checks,
      };
    }

    return fail(`Unknown proof mode: ${proof.mode}`);
  } catch (err) {
    return fail(err instanceof Error ? err.message : String(err));
  }
}

// ---------------------------------------------------------------------------
// 5. Anti-Rollback Witness Monotonicity (Memoria v4 Criterio STOP #1)
// ---------------------------------------------------------------------------

export function checkWitnessMonotonicity(prevWitness, nextStatement) {
  if (!prevWitness) return { ok: true, reason: "First receipt recorded on this Sportello" };
  if (nextStatement.n_p <= prevWitness.n_p) {
    return {
      ok: false,
      reason: `Rollback or replay detected: n_p (${nextStatement.n_p}) <= last witnessed n_p (${prevWitness.n_p})`,
    };
  }
  if (nextStatement.seq < prevWitness.seq) {
    return {
      ok: false,
      reason: `Chain rollback detected: seq (${nextStatement.seq}) < last witnessed seq (${prevWitness.seq})`,
    };
  }
  return { ok: true, reason: "Monotonic progression verified" };
}

// ---------------------------------------------------------------------------
// 6. Rule-of-Two Risk Evaluator (n8n Approval Gate & AI-Agent Actions)
// ---------------------------------------------------------------------------

const UNTRUSTED_RE = /(webhook|inbound|external|untrusted|non_fidata|email_trigger|form_trigger|user_input|rss|scrape|telegram|whatsapp|slack_event|chat_message)/i;
const SENSITIVE_RE = /(credential|secret|token|api_key|apikey|password|oauth|private_key|customer|pii|ssn|iban|invoice|database|postgres|mysql|memory_read|vault|env)/i;
const SINK_RE = /(http_post|http_put|http_delete|httpRequest|send_email|gmail|smtp|slack_post|whatsapp_send|exec|shell|bash|ssh|write_file|delete|payment|stripe|transfer|force_push|git_push|webhook_callback|publish|post_message)/i;

export function evaluateRuleOfTwo(request) {
  const blob = JSON.stringify(request || {});
  const meta = request?.rule_of_two_hints || {};

  const signals = {
    untrusted_input: [],
    sensitive_access: [],
    external_sink: [],
  };

  if (meta.untrusted_input === true) signals.untrusted_input.push("declared:untrusted_input");
  if (meta.sensitive_access === true) signals.sensitive_access.push("declared:sensitive_access");
  if (meta.external_sink === true) signals.external_sink.push("declared:external_sink");

  const sourceStr = String(request?.source || request?.origin || "");
  if (UNTRUSTED_RE.test(sourceStr)) signals.untrusted_input.push(`source:${sourceStr}`);

  const actionType = String(request?.action?.tipo || request?.action_type || request?.node_type || "");
  if (SINK_RE.test(actionType)) signals.external_sink.push(`action:${actionType}`);
  if (SENSITIVE_RE.test(actionType)) signals.sensitive_access.push(`action:${actionType}`);

  // Scan n8n-style nodes array if present
  if (Array.isArray(request?.nodes)) {
    for (const node of request.nodes) {
      const nType = String(node?.type || "");
      const nName = String(node?.name || "");
      const combined = `${nType} ${nName} ${JSON.stringify(node?.parameters || {})}`;
      if (UNTRUSTED_RE.test(combined)) signals.untrusted_input.push(`node:${nName || nType}`);
      if (SENSITIVE_RE.test(combined)) signals.sensitive_access.push(`node:${nName || nType}`);
      if (SINK_RE.test(combined)) signals.external_sink.push(`node:${nName || nType}`);
    }
  }

  // Fallback pattern scan on payload keys/values
  const payloadStr = JSON.stringify(request?.action?.parametri || request?.payload || {});
  const uMatch = payloadStr.match(UNTRUSTED_RE);
  if (uMatch && signals.untrusted_input.length === 0) signals.untrusted_input.push(`payload:${uMatch[0]}`);
  const sMatch = payloadStr.match(SENSITIVE_RE);
  if (sMatch && signals.sensitive_access.length === 0) signals.sensitive_access.push(`payload:${sMatch[0]}`);
  const kMatch = payloadStr.match(SINK_RE);
  if (kMatch && signals.external_sink.length === 0) signals.external_sink.push(`payload:${kMatch[0]}`);

  // Also check top-level blob for explicit HTTP method mutators
  if (/"method"\s*:\s*"(POST|PUT|PATCH|DELETE)"/i.test(blob) && !signals.external_sink.includes("http:mutating_method")) {
    signals.external_sink.push("http:mutating_method");
  }

  const hasA = signals.untrusted_input.length > 0;
  const hasB = signals.sensitive_access.length > 0;
  const hasC = signals.external_sink.length > 0;
  const count = (hasA ? 1 : 0) + (hasB ? 1 : 0) + (hasC ? 1 : 0);

  let level = "LOW";
  let triggered = false;
  let summary = "No Rule-of-Two combination detected (read-only or isolated action).";

  if (hasA && hasC) {
    level = "HIGH";
    triggered = true;
    summary = hasB
      ? "CRITICAL Rule-of-Two (3/3): Untrusted input + Sensitive data + External sink."
      : "HIGH Rule-of-Two: Untrusted input flows into an external side-effect sink.";
  } else if (count >= 2) {
    level = "MEDIUM";
    triggered = true;
    summary = "MEDIUM Rule-of-Two (2/3): Sensitive access combined with untrusted input or external sink.";
  } else if (hasC) {
    level = "MEDIUM";
    triggered = false;
    summary = "External side-effect sink without detected untrusted input — verify parameters carefully.";
  }

  return {
    level,
    triggered,
    count,
    properties: {
      untrusted_input: hasA,
      sensitive_access: hasB,
      external_sink: hasC,
    },
    signals,
    summary,
  };
}
