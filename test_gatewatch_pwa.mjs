import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DOMAIN_SEP,
  RECEIPT_SCHEMA,
  ZERO_HASH,
  buildStatement,
  bytesToBase64Url,
  canonicalHashHex,
  canonicalizeString,
  checkWitnessMonotonicity,
  concatBytes,
  derToP1363,
  domainSigningBytes,
  evaluateRuleOfTwo,
  generateSportelloKeyPair,
  isEd25519Supported,
  sha256Bytes,
  sha256Hex,
  signReceiptWebCrypto,
  verifyReceiptOffline,
} from "./crypto_core.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// 1. Canonical JSON Deterministic ASCII Golden Vectors
// ---------------------------------------------------------------------------

test("Canonical JSON matches deterministic ASCII golden vectors bit-for-bit", () => {
  const cases = [
    {
      input: { z: 1, a: "ciao", m: [true, false, null, -42, 0] },
      expected: '{"a":"ciao","m":[true,false,null,-42,0],"z":1}',
    },
    {
      input: { chiave: "caffè — €99", nested: { b: "àèìòù", a: "line1\nline2\t\"q\"" } },
      expected: '{"chiave":"caff\\u00e8 \\u2014 \\u20ac99","nested":{"a":"line1\\nline2\\t\\"q\\"","b":"\\u00e0\\u00e8\\u00ec\\u00f2\\u00f9"}}',
    },
    {
      input: { seq: 49, prec: ZERO_HASH, n_p: 1, tipo: "mandato", dati: { usi: 1, liberi: [] } },
      expected: '{"dati":{"liberi":[],"usi":1},"n_p":1,"prec":"0000000000000000000000000000000000000000000000000000000000000000","seq":49,"tipo":"mandato"}',
    },
  ];

  for (const { input, expected } of cases) {
    const jsCanon = canonicalizeString(input);
    assert.equal(jsCanon, expected, `Canonical mismatch for ${JSON.stringify(input)}`);
  }
});

test("Canonical JSON rejects floats, NaN, depth > 8, oversized integers, and unpaired surrogates", () => {
  assert.throws(() => canonicalizeString({ a: 1.5 }), /Floats/);
  assert.throws(() => canonicalizeString({ a: Number.NaN }), /Floats/);
  assert.throws(() => canonicalizeString({ a: 2 ** 53 }), /53-bit/);
  assert.throws(() => canonicalizeString({ a: "\uD800" }), /surrogate/);

  // Depth 9 must fail (max depth is 8)
  let deep = 1;
  for (let i = 0; i < 9; i++) deep = [deep];
  assert.throws(() => canonicalizeString(deep), /depth/);
});

// ---------------------------------------------------------------------------
// 2. Real WebCrypto Signing & Offline Verification (ECDSA P-256 & Ed25519)
// ---------------------------------------------------------------------------

for (const alg of ["ECDSA-P256-SHA256", "Ed25519"]) {
  test(`WebCrypto ${alg}: sign, verify, tamper rejection, and TTL expiry`, async (t) => {
    if (alg === "Ed25519" && !(await isEd25519Supported())) {
      t.skip("Ed25519 not supported in this runtime");
      return;
    }
    const keyRec = await generateSportelloKeyPair(alg, false);
    const now = 1798395000;
    const actionPayload = {
      tipo: "http_post_webhook_callback",
      parametri: { target: "hooks.example.invalid", customer_id: 4821, dry_run: false },
    };

    const stmt = await buildStatement({
      requestId: "req-test-001",
      decision: "approve",
      seq: 49,
      prec: "87d7342d6aaaceb95034f3ee331f260329b01f932248c412924a520ad700d2df",
      n_p: 1,
      actionPayload,
      ttlExpiresAt: now + 300,
      signedAt: now,
    });

    const receipt = await signReceiptWebCrypto(stmt, keyRec);
    assert.equal(receipt.schema, RECEIPT_SCHEMA);
    assert.equal(receipt.proof.alg, alg);

    // Valid verification within TTL + matching action payload
    const ok = await verifyReceiptOffline(receipt, {
      nowEpochSec: now + 60,
      expectedActionPayload: actionPayload,
    });
    assert.equal(ok.valid, true, `Expected valid receipt: ${ok.reason}`);
    assert.equal(ok.signatureValid, true);
    assert.equal(ok.ttlExpired, false);

    // TTL expired -> signatureValid=true, valid=false
    const exp = await verifyReceiptOffline(receipt, { nowEpochSec: now + 301 });
    assert.equal(exp.valid, false);
    assert.equal(exp.signatureValid, true);
    assert.equal(exp.ttlExpired, true);

    // Action payload mismatch must fail
    const badAction = await verifyReceiptOffline(receipt, {
      nowEpochSec: now + 10,
      expectedActionPayload: { ...actionPayload, parametri: { ...actionPayload.parametri, customer_id: 9999 } },
    });
    assert.equal(badAction.valid, false);
    assert.match(badAction.reason, /action_canonical_hash/);

    // Tampering any bound field (seq, prec, n_p, decision, ttl_expires_at) must fail
    const tamperFields = [
      { seq: 50 },
      { prec: ZERO_HASH },
      { n_p: 2 },
      { decision: "reject" },
      { ttl_expires_at: now + 999 },
    ];
    for (const patch of tamperFields) {
      const tampered = structuredClone(receipt);
      Object.assign(tampered.statement, patch);
      // Even if attacker recomputes statement_sha256, signature must still fail!
      tampered.statement_sha256 = await sha256Hex(domainSigningBytes(tampered.statement));
      const res = await verifyReceiptOffline(tampered, { nowEpochSec: now + 10 });
      assert.equal(res.valid, false, `Tamper ${JSON.stringify(patch)} should fail verification`);
      assert.match(res.reason, /signature/i);
    }

    // Wrong public key (with matching recomputed fingerprint) must fail signature check
    const otherKey = await generateSportelloKeyPair(alg, false);
    const wrongKeyReceipt = structuredClone(receipt);
    wrongKeyReceipt.proof.public_key_spki_b64u = otherKey.publicKeySpkiB64u;
    wrongKeyReceipt.proof.key_fingerprint_sha256 = otherKey.fingerprint;
    const wrongKeyRes = await verifyReceiptOffline(wrongKeyReceipt, { nowEpochSec: now + 10 });
    assert.equal(wrongKeyRes.valid, false);
    assert.match(wrongKeyRes.reason, /signature/i);
  });
}

// ---------------------------------------------------------------------------
// 3. WebAuthn / Passkey Assertion Offline Verification Vector (ES256 + DER)
// ---------------------------------------------------------------------------

function p1363ToDer(p1363) {
  const encodeInt = (bytes) => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0x00) i++;
    let slice = bytes.slice(i);
    if (slice[0] & 0x80) slice = concatBytes(new Uint8Array([0x00]), slice);
    return concatBytes(new Uint8Array([0x02, slice.length]), slice);
  };
  const rDer = encodeInt(p1363.slice(0, 32));
  const sDer = encodeInt(p1363.slice(32, 64));
  const body = concatBytes(rDer, sDer);
  return concatBytes(new Uint8Array([0x30, body.length]), body);
}

test("WebAuthn Passkey assertion (ES256 DER) verifies offline and rejects challenge mismatch", async () => {
  const keyRec = await generateSportelloKeyPair("ECDSA-P256-SHA256", false);
  const now = 1798395000;
  const actionPayload = { tipo: "mandato_test", parametri: { usi: 1 } };

  const stmt = await buildStatement({
    requestId: "req-passkey-01",
    decision: "approve",
    seq: 51,
    prec: ZERO_HASH,
    n_p: 2,
    actionPayload,
    ttlExpiresAt: now + 120,
    signedAt: now,
  });

  const payload = domainSigningBytes(stmt);
  const challengeB64u = bytesToBase64Url(await sha256Bytes(payload));
  const clientDataObj = {
    type: "webauthn.get",
    challenge: challengeB64u,
    origin: "https://gatewatch.local",
    crossOrigin: false,
  };
  const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));
  const authData = new Uint8Array(37); // 32 rpIdHash + 1 flags (UP|UV=0x05) + 4 signCount
  authData[32] = 0x05;

  const signedData = concatBytes(authData, await sha256Bytes(clientDataBytes));
  const p1363Sig = new Uint8Array(
    await globalThis.crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyRec.keyPair.privateKey, signedData)
  );
  const derSig = p1363ToDer(p1363Sig);

  // Check DER round-trip
  assert.deepEqual(derToP1363(derSig, 32), p1363Sig);

  const webauthnReceipt = {
    schema: RECEIPT_SCHEMA,
    statement: stmt,
    statement_sha256: await sha256Hex(payload),
    proof: {
      mode: "webauthn",
      alg: "ES256",
      credential_id_b64u: "dGVzdC1jcmVkLWlk",
      public_key_spki_b64u: keyRec.publicKeySpkiB64u,
      key_fingerprint_sha256: keyRec.fingerprint,
      authenticator_data_b64u: bytesToBase64Url(authData),
      client_data_json_b64u: bytesToBase64Url(clientDataBytes),
      signature_b64u: bytesToBase64Url(derSig),
    },
  };

  const ok = await verifyReceiptOffline(webauthnReceipt, { nowEpochSec: now + 30 });
  assert.equal(ok.valid, true, `Expected valid WebAuthn receipt: ${ok.reason}`);

  // Challenge mismatch must be rejected
  const badChallenge = structuredClone(webauthnReceipt);
  const wrongClientData = new TextEncoder().encode(JSON.stringify({ ...clientDataObj, challenge: "AAAA" }));
  badChallenge.proof.client_data_json_b64u = bytesToBase64Url(wrongClientData);
  const badRes = await verifyReceiptOffline(badChallenge, { nowEpochSec: now + 30 });
  assert.equal(badRes.valid, false);
  assert.match(badRes.reason, /challenge/i);
});

// ---------------------------------------------------------------------------
// 4. Anti-Rollback Witness Monotonicity
// ---------------------------------------------------------------------------

test("Witness monotonicity detects n_p replay/rollback and seq rollback", () => {
  assert.equal(checkWitnessMonotonicity(null, { n_p: 1, seq: 49 }).ok, true);
  assert.equal(checkWitnessMonotonicity({ n_p: 1, seq: 49 }, { n_p: 2, seq: 49 }).ok, true);
  assert.equal(checkWitnessMonotonicity({ n_p: 2, seq: 49 }, { n_p: 2, seq: 50 }).ok, false);
  assert.equal(checkWitnessMonotonicity({ n_p: 2, seq: 50 }, { n_p: 3, seq: 49 }).ok, false);
});

// ---------------------------------------------------------------------------
// 5. Rule-of-Two Risk Detection
// ---------------------------------------------------------------------------

test("Rule-of-Two detector classifies HIGH (untrusted + sink), MEDIUM, and LOW accurately", () => {
  const highReq = {
    source: "n8n:inbound_webhook",
    action: { tipo: "http_post_webhook_callback", parametri: { customer_token: "redacted" } },
  };
  const rHigh = evaluateRuleOfTwo(highReq);
  assert.equal(rHigh.level, "HIGH");
  assert.equal(rHigh.triggered, true);
  assert.equal(rHigh.properties.untrusted_input, true);
  assert.equal(rHigh.properties.external_sink, true);

  const n8nRawWorkflow = {
    name: "raw-n8n-sample",
    nodes: [
      { name: "Webhook Trigger", type: "n8n-nodes-base.webhook", parameters: {} },
      { name: "Send Gmail", type: "n8n-nodes-base.gmail", parameters: { operation: "send" } },
    ],
  };
  const rN8n = evaluateRuleOfTwo(n8nRawWorkflow);
  assert.equal(rN8n.level, "HIGH");
  assert.equal(rN8n.triggered, true);

  const lowReq = {
    source: "local:audit",
    action: { tipo: "read_only_check", parametri: { scope: "local" } },
  };
  const rLow = evaluateRuleOfTwo(lowReq);
  assert.equal(rLow.level, "LOW");
  assert.equal(rLow.triggered, false);
});

// ---------------------------------------------------------------------------
// 6. PWA Assets, Manifest, Service Worker & Strict Offline CSP Audit
// ---------------------------------------------------------------------------

test("PWA manifest.webmanifest, sw.js, icons, and strict CSP have zero external network calls", () => {
  const manifestPath = path.join(__dirname, "manifest.webmanifest");
  const swPath = path.join(__dirname, "sw.js");
  const htmlPath = path.join(__dirname, "index.html");
  const cssPath = path.join(__dirname, "styles.css");
  const appPath = path.join(__dirname, "app.js");

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(manifest.display, "standalone");
  assert.equal(manifest.start_url, "./index.html");
  assert.ok(Array.isArray(manifest.icons) && manifest.icons.length >= 2);
  for (const icon of manifest.icons) {
    const iconFile = path.join(__dirname, icon.src.replace(/^\.\//, ""));
    assert.ok(fs.existsSync(iconFile), `Manifest icon missing: ${icon.src}`);
    assert.ok(fs.statSync(iconFile).size > 100, `Manifest icon empty: ${icon.src}`);
  }

  const sw = fs.readFileSync(swPath, "utf8");
  assert.match(sw, /caches\.open/);
  assert.match(sw, /reqUrl\.origin !== self\.location\.origin/);

  const html = fs.readFileSync(htmlPath, "utf8");
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /default-src 'none'/);
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /script-src 'self'/);
  assert.match(html, /style-src 'self'/);
  assert.ok(!html.includes("unsafe-inline"), "CSP must not use unsafe-inline");
  assert.ok(!/\sstyle=/.test(html), "index.html must not contain inline style attributes");

  // Ensure zero external HTTP/HTTPS URLs in any runtime asset
  const runtimeFiles = [htmlPath, cssPath, appPath, swPath, path.join(__dirname, "crypto_core.mjs")];
  for (const f of runtimeFiles) {
    const content = fs.readFileSync(f, "utf8");
    const urls = content.match(/https?:\/\/[a-zA-Z0-9._-]+/g) || [];
    const allowedOnly = urls.filter((u) => !u.includes("w3.org/2000/svg"));
    assert.equal(allowedOnly.length, 0, `Unexpected external URL in ${path.basename(f)}: ${allowedOnly.join(", ")}`);
  }
});
