import {
  ZERO_HASH,
  base64UrlToBytes,
  buildStatement,
  bytesToBase64Url,
  canonicalHashHex,
  checkWitnessMonotonicity,
  domainSigningBytes,
  evaluateRuleOfTwo,
  generateSportelloKeyPair,
  isEd25519Supported,
  sha256Bytes,
  sha256Hex,
  signReceiptWebCrypto,
  verifyReceiptOffline,
} from "./crypto_core.mjs";

const DB_NAME = "gatewatch_sportello_v1";
const STORE_KEYS = "keys";
const WITNESS_LS_KEY = "gatewatch_witness_v1";
const PASSKEY_LS_KEY = "gatewatch_passkey_meta_v1";

let activeKeyRecord = null;
let passkeyMeta = null;
let currentRequest = null;
let lastReceipt = null;
let ttlTimer = null;

// ---------------------------------------------------------------------------
// Demo Requests (realistic n8n Approval Gate + Memoria v4 Sportello)
// ---------------------------------------------------------------------------

function makeDemos() {
  const now = Math.floor(Date.now() / 1000);
  return {
    n8n: {
      request_id: "n8n-wait-20261227-01",
      source: "n8n:inbound_webhook_trigger",
      seq: 49,
      prec: "87d7342d6aaaceb95034f3ee331f260329b01f932248c412924a520ad700d2df",
      ttl_expires_at: now + 300,
      rule_of_two_hints: {
        untrusted_input: true,
        sensitive_access: true,
        external_sink: true,
      },
      action: {
        tipo: "http_post_webhook_callback",
        parametri: {
          workflow: "customer-invoice-followup",
          wait_node: "Approval Gate #2",
          method: "POST",
          target_host: "hooks.example-crm.invalid",
          customer_ref: "CUST-4821",
          send_email: true,
        },
      },
      diff: [
        { field: "invoice.status", before: "pending_review", after: "dispatched_to_external_crm" },
        { field: "notification.channel", before: "none", after: "outbound_email + webhook_post" },
      ],
    },
    memv4: {
      request_id: "memv4-mandato-seq49",
      source: "custode:richiesta_mandato",
      seq: 49,
      prec: "87d7342d6aaaceb95034f3ee331f260329b01f932248c412924a520ad700d2df",
      ttl_expires_at: now + 600,
      rule_of_two_hints: {
        untrusted_input: false,
        sensitive_access: true,
        external_sink: true,
      },
      action: {
        tipo: "mandato_pubblicazione",
        parametri: {
          canale: "github_release",
          repo: "rule-of-two-audit/n8n-approval-gate-bench",
          tag: "v1.0.0",
          usi: 1,
        },
      },
      diff: [
        { field: "mandato.usi", before: "0 (not authorized)", after: "1 (single-use scoped)" },
      ],
    },
    safe: {
      request_id: "local-audit-readonly-03",
      source: "local:scheduler",
      seq: 50,
      prec: "87d7342d6aaaceb95034f3ee331f260329b01f932248c412924a520ad700d2df",
      ttl_expires_at: now + 900,
      rule_of_two_hints: {
        untrusted_input: false,
        sensitive_access: false,
        external_sink: false,
      },
      action: {
        tipo: "read_only_hash_check",
        parametri: {
          scope: "moduli_core_v6",
          write_access: false,
        },
      },
      diff: [],
    },
  };
}

// ---------------------------------------------------------------------------
// IndexedDB Key Persistence & LocalStorage Anti-Rollback Witness
// ---------------------------------------------------------------------------

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE_KEYS)) {
        req.result.createObjectStore(STORE_KEYS);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KEYS, "readonly");
    const req = tx.objectStore(STORE_KEYS).get(key);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
  });
}

async function idbSet(key, val) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KEYS, "readwrite");
    tx.objectStore(STORE_KEYS).put(val, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

function loadWitnessState() {
  try {
    const raw = localStorage.getItem(WITNESS_LS_KEY);
    if (raw) return JSON.parse(raw);
  } catch {
    // ignore storage errors
  }
  return { last_np: 0, last_seq: 0, history: [] };
}

function saveWitnessState(state) {
  try {
    localStorage.setItem(WITNESS_LS_KEY, JSON.stringify(state));
  } catch {
    // ignore storage errors
  }
}

function loadPasskeyMeta() {
  try {
    const raw = localStorage.getItem(PASSKEY_LS_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function savePasskeyMeta(meta) {
  passkeyMeta = meta;
  try {
    localStorage.setItem(PASSKEY_LS_KEY, JSON.stringify(meta));
  } catch {
    // ignore
  }
}

async function initSportelloKey(preferredAlg = null) {
  if (!preferredAlg) {
    try {
      const saved = await idbGet("active_key");
      if (saved && saved.keyPair && saved.publicKeySpkiB64u) {
        activeKeyRecord = saved;
        renderKeyInfo();
        return;
      }
    } catch {
      // Fallback to in-memory key if IndexedDB unavailable
    }
  }
  const edOk = await isEd25519Supported();
  const alg = preferredAlg || (edOk ? "Ed25519" : "ECDSA-P256-SHA256");
  activeKeyRecord = await generateSportelloKeyPair(alg, false);
  try {
    await idbSet("active_key", activeKeyRecord);
  } catch {
    // In-memory fallback
  }
  renderKeyInfo();
}

// ---------------------------------------------------------------------------
// WebAuthn / Passkey Registration & Assertion
// ---------------------------------------------------------------------------

function canUseWebAuthn() {
  return Boolean(window.isSecureContext && navigator.credentials && window.PublicKeyCredential);
}

async function registerPasskey() {
  const statusEl = document.getElementById("passkey-status");
  statusEl.classList.remove("hidden", "ok", "danger", "warn");
  if (!canUseWebAuthn()) {
    statusEl.classList.add("warn");
    statusEl.textContent = "WebAuthn/Passkey requires HTTPS or localhost (secure context). Local WebCrypto Sportello remains fully operational offline.";
    return;
  }
  try {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const userId = crypto.getRandomValues(new Uint8Array(16));
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: { name: "GateWatch Sportello", id: window.location.hostname || "localhost" },
        user: { id: userId, name: "owner@gatewatch.local", displayName: "Sportello Owner" },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 }, // ES256 (ECDSA P-256)
          { type: "public-key", alg: -8 }, // EdDSA (Ed25519)
        ],
        authenticatorSelection: {
          userVerification: "required",
          residentKey: "preferred",
        },
        timeout: 60000,
        attestation: "none",
      },
    });
    if (!cred || !cred.response || typeof cred.response.getPublicKey !== "function") {
      throw new Error("Browser did not expose SPKI public key from Passkey registration");
    }
    const spkiBuf = cred.response.getPublicKey();
    if (!spkiBuf) throw new Error("Empty SPKI public key returned by authenticator");
    const spkiBytes = new Uint8Array(spkiBuf);
    const algCode = typeof cred.response.getPublicKeyAlgorithm === "function" ? cred.response.getPublicKeyAlgorithm() : -7;
    const meta = {
      credential_id_b64u: bytesToBase64Url(new Uint8Array(cred.rawId)),
      alg: algCode === -8 ? "EdDSA" : "ES256",
      public_key_spki_b64u: bytesToBase64Url(spkiBytes),
      key_fingerprint_sha256: await sha256Hex(spkiBytes),
      rp_id: window.location.hostname || "localhost",
      created_at: Math.floor(Date.now() / 1000),
    };
    savePasskeyMeta(meta);
    statusEl.classList.add("ok");
    statusEl.textContent = `Passkey registered (${meta.alg}, fp: ${meta.key_fingerprint_sha256.slice(0, 16)}...). You can now select WebAuthn / Passkey in Gate Card.`;
    updateSignModeNote();
  } catch (err) {
    statusEl.classList.add("danger");
    statusEl.textContent = `Passkey registration failed: ${err.message}`;
  }
}

async function signReceiptWebAuthn(stmt) {
  if (!canUseWebAuthn()) {
    throw new Error("WebAuthn requires HTTPS or localhost; switch to WebCrypto Device Key.");
  }
  if (!passkeyMeta) {
    throw new Error("No Passkey registered yet. Register one in Tab 3 (Sportello & Witness) or use WebCrypto Device Key.");
  }
  const payload = domainSigningBytes(stmt);
  const challengeBytes = await sha256Bytes(payload);
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: challengeBytes,
      rpId: passkeyMeta.rp_id,
      allowCredentials: [{ type: "public-key", id: base64UrlToBytes(passkeyMeta.credential_id_b64u) }],
      userVerification: "required",
      timeout: 60000,
    },
  });
  const resp = assertion.response;
  const statementHash = await sha256Hex(payload);
  return {
    schema: stmt.schema,
    statement: stmt,
    statement_sha256: statementHash,
    proof: {
      mode: "webauthn",
      alg: passkeyMeta.alg,
      credential_id_b64u: passkeyMeta.credential_id_b64u,
      public_key_spki_b64u: passkeyMeta.public_key_spki_b64u,
      key_fingerprint_sha256: passkeyMeta.key_fingerprint_sha256,
      authenticator_data_b64u: bytesToBase64Url(new Uint8Array(resp.authenticatorData)),
      client_data_json_b64u: bytesToBase64Url(new Uint8Array(resp.clientDataJSON)),
      signature_b64u: bytesToBase64Url(new Uint8Array(resp.signature)),
    },
  };
}

// ---------------------------------------------------------------------------
// UI Rendering
// ---------------------------------------------------------------------------

function renderKeyInfo() {
  const algBadge = document.getElementById("badge-alg");
  if (!activeKeyRecord) return;
  algBadge.textContent = `Key: ${activeKeyRecord.alg}`;
  document.getElementById("key-alg").textContent = activeKeyRecord.alg;
  document.getElementById("key-fp").textContent = activeKeyRecord.fingerprint;
  document.getElementById("key-spki").textContent = activeKeyRecord.publicKeySpkiB64u;
}

function renderWitness() {
  const w = loadWitnessState();
  document.getElementById("badge-np").textContent = `n_p: ${w.last_np}`;
  const logEl = document.getElementById("witness-log");
  if (!w.history || w.history.length === 0) {
    logEl.textContent = "No receipts signed yet on this device.";
    return;
  }
  logEl.textContent = w.history
    .slice(-15)
    .reverse()
    .map((h) => `[n_p=${h.n_p} seq=${h.seq}] ${h.decision.toUpperCase()} ${h.request_id} | sha256=${h.statement_sha256.slice(0, 16)}... (${h.mode})`)
    .join("\n");
}

function updateSignModeNote() {
  const mode = document.getElementById("sign-mode").value;
  const note = document.getElementById("sign-mode-note");
  if (mode === "webauthn") {
    if (!canUseWebAuthn()) {
      note.textContent = "Requires HTTPS or localhost (using file://? Switch to WebCrypto).";
    } else if (!passkeyMeta) {
      note.textContent = "Register a Passkey first in Tab 3.";
    } else {
      note.textContent = `Passkey ready (${passkeyMeta.alg}, fp ${passkeyMeta.key_fingerprint_sha256.slice(0, 10)}...).`;
    }
  } else {
    note.textContent = activeKeyRecord ? `Local ${activeKeyRecord.alg} (extractable: false).` : "";
  }
}

function updateApproveEnabled() {
  const btnApprove = document.getElementById("btn-approve");
  if (!currentRequest) {
    btnApprove.disabled = true;
    return;
  }
  const now = Math.floor(Date.now() / 1000);
  const expired = now > currentRequest.ttl_expires_at;
  const risk = evaluateRuleOfTwo(currentRequest);
  const confirmed = document.getElementById("chk-confirm-high").checked;
  btnApprove.disabled = expired || (risk.level === "HIGH" && !confirmed);
}

function startTtlTimer() {
  if (ttlTimer) clearInterval(ttlTimer);
  const tick = () => {
    if (!currentRequest) return;
    const ttlEl = document.getElementById("req-ttl");
    const rem = currentRequest.ttl_expires_at - Math.floor(Date.now() / 1000);
    if (rem <= 0) {
      ttlEl.textContent = "EXPIRED (Approve locked)";
      ttlEl.className = "val ttl-box expired";
    } else {
      const m = Math.floor(rem / 60);
      const s = String(rem % 60).padStart(2, "0");
      ttlEl.textContent = `${m}m ${s}s remaining`;
      ttlEl.className = "val ttl-box active";
    }
    updateApproveEnabled();
  };
  tick();
  ttlTimer = setInterval(tick, 1000);
}

async function renderRequest(req) {
  currentRequest = req;
  document.getElementById("gate-status").classList.add("hidden");
  document.getElementById("receipt-card").classList.add("hidden");

  const witness = loadWitnessState();
  const nextNp = witness.last_np + 1;
  const actionObj = req.action || req;
  const actionHash = await canonicalHashHex(actionObj);

  document.getElementById("req-id-src").textContent = `${req.request_id || "custom"}  |  ${req.source || "unknown"}`;
  document.getElementById("bind-pos").textContent = `seq=${req.seq ?? 0}  /  next n_p=${nextNp}`;
  document.getElementById("bind-prec").textContent = req.prec || ZERO_HASH;
  document.getElementById("bind-action-hash").textContent = actionHash;
  document.getElementById("bind-ttl").textContent = `${req.ttl_expires_at} (${new Date(req.ttl_expires_at * 1000).toISOString()})`;
  document.getElementById("req-payload").textContent = JSON.stringify(actionObj, null, 2);

  // Rule-of-Two Risk Box
  const risk = evaluateRuleOfTwo(req);
  const riskBox = document.getElementById("risk-box");
  riskBox.className = `risk-box ${risk.level}`;
  document.getElementById("risk-title").textContent = `Rule-of-Two Risk: ${risk.level}`;
  document.getElementById("risk-count").textContent = `${risk.count}/3 properties`;
  document.getElementById("risk-summary").textContent = risk.summary;

  const chipsEl = document.getElementById("risk-chips");
  chipsEl.textContent = "";
  const labels = [
    ["untrusted_input", "A: Untrusted Input"],
    ["sensitive_access", "B: Sensitive Access"],
    ["external_sink", "C: External Sink"],
  ];
  for (const [k, label] of labels) {
    const span = document.createElement("span");
    span.className = `chip ${risk.properties[k] ? "hit" : ""}`;
    span.textContent = `${risk.properties[k] ? "● " : "○ "}${label}`;
    chipsEl.appendChild(span);
  }
  const allSignals = [...risk.signals.untrusted_input, ...risk.signals.sensitive_access, ...risk.signals.external_sink];
  document.getElementById("risk-signals").textContent = allSignals.length ? `Signals: ${allSignals.join(", ")}` : "Signals: none";

  // Diff section
  const diffSection = document.getElementById("diff-section");
  const diffEl = document.getElementById("req-diff");
  diffEl.textContent = "";
  if (Array.isArray(req.diff) && req.diff.length > 0) {
    diffSection.classList.remove("hidden");
    for (const d of req.diff) {
      const del = document.createElement("div");
      del.className = "diff-row diff-del";
      del.textContent = `- ${d.field}: ${d.before}`;
      const add = document.createElement("div");
      add.className = "diff-row diff-add";
      add.textContent = `+ ${d.field}: ${d.after}`;
      diffEl.appendChild(del);
      diffEl.appendChild(add);
    }
  } else {
    diffSection.classList.add("hidden");
  }

  // High-risk explicit confirmation gate
  const gateBox = document.getElementById("confirm-gate");
  const chk = document.getElementById("chk-confirm-high");
  chk.checked = false;
  if (risk.level === "HIGH") {
    gateBox.classList.remove("hidden");
  } else {
    gateBox.classList.add("hidden");
  }

  startTtlTimer();
}

async function handleDecision(decision) {
  const statusEl = document.getElementById("gate-status");
  statusEl.classList.remove("hidden", "ok", "danger", "warn");
  try {
    if (!currentRequest) throw new Error("No request loaded");
    const witness = loadWitnessState();
    const nextNp = witness.last_np + 1;
    const actionObj = currentRequest.action || currentRequest;

    const stmt = await buildStatement({
      requestId: currentRequest.request_id || "custom-req",
      decision,
      seq: Number.isInteger(currentRequest.seq) ? currentRequest.seq : witness.last_seq,
      prec: currentRequest.prec || ZERO_HASH,
      n_p: nextNp,
      actionPayload: actionObj,
      ttlExpiresAt: currentRequest.ttl_expires_at,
    });

    const prevWitness = witness.last_np > 0 ? { n_p: witness.last_np, seq: witness.last_seq } : null;
    const mono = checkWitnessMonotonicity(prevWitness, stmt);
    if (!mono.ok) {
      throw new Error(mono.reason);
    }

    const mode = document.getElementById("sign-mode").value;
    let receipt;
    if (mode === "webauthn") {
      receipt = await signReceiptWebAuthn(stmt);
    } else {
      if (!activeKeyRecord) await initSportelloKey();
      receipt = await signReceiptWebCrypto(stmt, activeKeyRecord);
    }

    // Immediate self-verification before displaying
    const check = await verifyReceiptOffline(receipt, { expectedActionPayload: actionObj });
    if (!check.signatureValid) {
      throw new Error(`Self-verification failed: ${check.reason}`);
    }

    lastReceipt = receipt;
    witness.last_np = stmt.n_p;
    witness.last_seq = stmt.seq;
    witness.history.push({
      n_p: stmt.n_p,
      seq: stmt.seq,
      decision,
      request_id: stmt.request_id,
      statement_sha256: receipt.statement_sha256,
      mode: receipt.proof.mode,
    });
    saveWitnessState(witness);
    renderWitness();
    document.getElementById("bind-pos").textContent = `seq=${stmt.seq}  /  next n_p=${stmt.n_p + 1}`;

    statusEl.classList.add("ok");
    statusEl.textContent = `Signed ${decision.toUpperCase()} receipt (n_p=${stmt.n_p}, ${receipt.proof.mode}/${receipt.proof.alg}) and self-verified offline.`;

    document.getElementById("receipt-output").textContent = JSON.stringify(receipt, null, 2);
    document.getElementById("receipt-card").classList.remove("hidden");
  } catch (err) {
    statusEl.classList.add("danger");
    statusEl.textContent = `Signing failed: ${err.message}`;
  }
}

async function runVerifier() {
  const resEl = document.getElementById("verify-result");
  const listEl = document.getElementById("verify-checks");
  resEl.classList.remove("hidden", "ok", "danger", "warn");
  listEl.textContent = "";

  try {
    const raw = document.getElementById("verify-receipt-input").value.trim();
    if (!raw) throw new Error("Paste a receipt JSON first.");
    const receipt = JSON.parse(raw);

    const rawAction = document.getElementById("verify-action-input").value.trim();
    const expectedActionPayload = rawAction ? JSON.parse(rawAction) : null;
    const ignoreTtl = document.getElementById("chk-ignore-ttl").checked;

    const result = await verifyReceiptOffline(receipt, { expectedActionPayload });
    const pass = ignoreTtl ? Boolean(result.signatureValid) : Boolean(result.valid);

    resEl.classList.add(pass ? "ok" : result.signatureValid && result.ttlExpired ? "warn" : "danger");
    resEl.textContent = pass
      ? `VALID RECEIPT — Decision: ${receipt.statement.decision.toUpperCase()} | n_p=${receipt.statement.n_p} | seq=${receipt.statement.seq} | ${receipt.proof.mode}/${receipt.proof.alg}`
      : `INVALID / REJECTED — ${result.reason}`;

    for (const c of result.checks || []) {
      const li = document.createElement("li");
      const k = document.createElement("span");
      k.textContent = c.name;
      const v = document.createElement("span");
      v.textContent = c.ok ? "PASS" : `FAIL (${c.detail || "mismatch"})`;
      v.className = c.ok ? "check-pass" : "check-fail";
      li.appendChild(k);
      li.appendChild(v);
      listEl.appendChild(li);
    }
  } catch (err) {
    resEl.classList.add("danger");
    resEl.textContent = `Verification error: ${err.message}`;
  }
}

function tryLoadFromUrlHash() {
  if (!window.location.hash.startsWith("#req=")) return null;
  try {
    const b64u = window.location.hash.slice(5);
    const jsonStr = new TextDecoder().decode(base64UrlToBytes(b64u));
    return JSON.parse(jsonStr);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Bootstrap & Event Wiring
// ---------------------------------------------------------------------------

async function registerServiceWorker() {
  const badge = document.getElementById("badge-sw");
  if (!("serviceWorker" in navigator) || !window.isSecureContext) {
    badge.textContent = "SW: local/file";
    return;
  }
  try {
    await navigator.serviceWorker.register("./sw.js", { scope: "./" });
    badge.textContent = "SW: active";
    badge.classList.add("ok");
  } catch {
    badge.textContent = "SW: unavailable";
  }
}

async function boot() {
  passkeyMeta = loadPasskeyMeta();
  await initSportelloKey();
  renderWitness();
  updateSignModeNote();
  registerServiceWorker();

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".panel-section").forEach((s) => s.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // Demos & Custom Import
  document.getElementById("btn-demo-n8n").addEventListener("click", () => renderRequest(makeDemos().n8n));
  document.getElementById("btn-demo-memv4").addEventListener("click", () => renderRequest(makeDemos().memv4));
  document.getElementById("btn-demo-safe").addEventListener("click", () => renderRequest(makeDemos().safe));
  document.getElementById("btn-toggle-import").addEventListener("click", () => {
    document.getElementById("import-box").classList.toggle("hidden");
  });
  document.getElementById("btn-load-import").addEventListener("click", () => {
    try {
      const parsed = JSON.parse(document.getElementById("import-json").value);
      if (!Number.isInteger(parsed.ttl_expires_at)) {
        parsed.ttl_expires_at = Math.floor(Date.now() / 1000) + 300;
      }
      if (!parsed.request_id) parsed.request_id = `custom-${Date.now()}`;
      if (!parsed.prec) parsed.prec = ZERO_HASH;
      if (!Number.isInteger(parsed.seq)) parsed.seq = loadWitnessState().last_seq;
      renderRequest(parsed);
      document.getElementById("import-box").classList.add("hidden");
    } catch (err) {
      const statusEl = document.getElementById("gate-status");
      statusEl.classList.remove("hidden", "ok", "warn");
      statusEl.classList.add("danger");
      statusEl.textContent = `Invalid JSON: ${err.message}`;
    }
  });

  // Gate Actions
  document.getElementById("chk-confirm-high").addEventListener("change", updateApproveEnabled);
  document.getElementById("sign-mode").addEventListener("change", updateSignModeNote);
  document.getElementById("btn-approve").addEventListener("click", () => handleDecision("approve"));
  document.getElementById("btn-reject").addEventListener("click", () => handleDecision("reject"));

  // Receipt export
  document.getElementById("btn-copy-receipt").addEventListener("click", async () => {
    if (!lastReceipt) return;
    await navigator.clipboard.writeText(JSON.stringify(lastReceipt, null, 2));
  });
  document.getElementById("btn-download-receipt").addEventListener("click", () => {
    if (!lastReceipt) return;
    const blob = new Blob([JSON.stringify(lastReceipt, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `gatewatch-receipt-np${lastReceipt.statement.n_p}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
  document.getElementById("btn-send-verify").addEventListener("click", () => {
    if (!lastReceipt) return;
    document.getElementById("verify-receipt-input").value = JSON.stringify(lastReceipt, null, 2);
    if (currentRequest) {
      document.getElementById("verify-action-input").value = JSON.stringify(currentRequest.action || currentRequest, null, 2);
    }
    document.querySelector('.tab-btn[data-tab="verify"]').click();
    runVerifier();
  });

  // Verifier
  document.getElementById("btn-run-verify").addEventListener("click", runVerifier);

  // Sportello keys
  document.getElementById("btn-copy-pubkey").addEventListener("click", async () => {
    if (!activeKeyRecord) return;
    await navigator.clipboard.writeText(activeKeyRecord.publicKeySpkiB64u);
  });
  document.getElementById("btn-use-ecdsa").addEventListener("click", async () => {
    await initSportelloKey("ECDSA-P256-SHA256");
    updateSignModeNote();
  });
  document.getElementById("btn-use-ed25519").addEventListener("click", async () => {
    const ok = await isEd25519Supported();
    const st = document.getElementById("passkey-status");
    st.classList.remove("hidden", "ok", "danger", "warn");
    if (!ok) {
      st.classList.add("warn");
      st.textContent = "Ed25519 is not supported by this browser's WebCrypto; ECDSA P-256 remains active.";
      return;
    }
    await initSportelloKey("Ed25519");
    st.classList.add("ok");
    st.textContent = "Generated new local Ed25519 Sportello key.";
    updateSignModeNote();
  });
  document.getElementById("btn-reg-passkey").addEventListener("click", registerPasskey);

  const hashReq = tryLoadFromUrlHash();
  await renderRequest(hashReq || makeDemos().n8n);
}

boot();
