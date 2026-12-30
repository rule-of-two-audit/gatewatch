# GateWatch / Sportello — Offline-First Approval Gate PWA (v0.1)

A zero-dependency, offline-first Progressive Web App (PWA) for inspecting, signing, and verifying out-of-band approval-gate receipts for `n8n` workflows and AI-agent pipelines.

Built as a static client-side bundle with **zero external network calls** (`connect-src 'none'`), no npm build step, no CDN scripts, and no backend required.

---

## Honest Scope & Limitations

What this v0.1 prototype **does**:
- Evaluates incoming gate requests or raw `n8n` workflow JSON against a lightweight **Rule-of-Two** heuristic (untrusted input + external sink / sensitive data).
- Signs `APPROVE` / `DENY` receipts offline using either:
  - a non-exportable **WebCrypto** device key stored in `IndexedDB` (**Ed25519**, with automatic fallback to **ECDSA-P256** on browsers where WebCrypto Ed25519 is unavailable), or
  - a hardware-backed **WebAuthn / Passkey** assertion (ES256, verified offline via DER-to-P1363 signature conversion).
- Verifies signed receipts offline against the canonical statement, public key, domain separator, and TTL expiry.
- Tracks a local **anti-rollback witness** (`n_p` petition counter and `seq` / hash-chain continuity) in `localStorage` to flag replay or rollback attempts.

This prototype verifies signatures, not whether the signer is authorized to approve. Do not use it as an authorization control.

What this v0.1 prototype **does not** do:
- It does **not** run a backend server or push notifications; requests and signed receipts are exchanged out-of-band (copy/paste or file export/import).
- The anti-rollback witness lives in the browser's local `localStorage` (per-origin, per-device) unless you export/back it up; clearing site storage resets local witness state.
- **WebAuthn / Passkey** requires a secure context (`https://` or `http://localhost`). In insecure contexts, the local WebCrypto signer remains functional.
- The built-in Rule-of-Two classifier is a fast static heuristic for quick triage, not a full workflow execution audit.

---

## How It Works

1. **Strict Offline & Zero-Egress Boundary**
   - `index.html` enforces a strict Content Security Policy:
     `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; manifest-src 'self'; connect-src 'none'; worker-src 'self'; form-action 'none'; base-uri 'none';`
   - `sw.js` caches same-origin static assets for offline use and explicitly returns `403` for any cross-origin request and `405` for non-`GET` methods.
2. **Deterministic Canonical JSON & Domain Separation (`crypto_core.mjs`)**
   - Statements are serialized to deterministic ASCII canonical JSON (sorted object keys, no extra whitespace, `\uXXXX` escaping for non-ASCII characters).
   - Non-deterministic or hazardous inputs (floats, `NaN`, nesting depth > 8, oversized integers, unpaired UTF-16 surrogates) are rejected before signing.
   - Signatures are computed over explicit domain-separated bytes (`DOMAIN_SEP`) rather than raw JSON strings.
3. **Out-of-Band Signing (WebCrypto & WebAuthn)**
   - **WebCrypto Device Key**: generates a non-exportable `Ed25519` (or `ECDSA-P256`) key pair persisted in `IndexedDB`, exporting only the public key / SHA-256 fingerprint for receipt verification.
   - **WebAuthn / Passkey**: registers a platform authenticator passkey in Tab 3 (*Sportello & Witness*) and signs the SHA-256 challenge of the domain-separated statement; the offline verifier validates `clientDataJSON`, `authenticatorData`, challenge binding, and the ES256 signature.
4. **Local Anti-Rollback Witness**
   - Each signed receipt increments and checks monotonic witness counters (`n_p` and `seq`) so replayed or rolled-back requests are surfaced immediately in the UI and verifier.

---

## Quick Start

### Option A: 1-Click GitHub Pages Deployment
1. Fork or push this repository to GitHub.
2. Open **Settings -> Pages**.
3. Under **Build and deployment**, select **Deploy from a branch**, choose `main` and `/ (root)`, and click **Save**.
4. Open `https://<your-username>.github.io/<repo-name>/` over HTTPS (enables both Service Worker offline caching and WebAuthn Passkeys).

### Option B: Run Locally
Serve the directory from `localhost` (required for Service Worker and WebAuthn):

```bash
python3 -m http.server 8080
```

Then open `http://localhost:8080/` in your browser.

### Run the Offline Test Suite
Requires Node.js >= 20 (zero external packages):

```bash
node --test test_gatewatch_pwa.mjs
```

The test suite verifies canonical JSON golden vectors, input rejection guards, Ed25519 and ECDSA-P256 sign/verify/tamper/TTL flows, WebAuthn ES256 offline verification, anti-rollback witness monotonicity, Rule-of-Two classification, and strict zero-egress CSP/asset checks (8 tests).

---

## Repository Layout

| File | Purpose |
|---|---|
| `index.html` | Mobile-first 3-tab UI (*Gate Card*, *Verify Receipt*, *Sportello & Witness*) with strict offline CSP. |
| `styles.css` | External high-contrast dark stylesheet (zero inline styles). |
| `crypto_core.mjs` | Pure ES module for canonical JSON, WebCrypto/WebAuthn verification, witness monotonicity, and Rule-of-Two triage (shared by browser and Node.js tests). |
| `app.js` | Browser UI controller, TTL countdown, `IndexedDB` key storage, `localStorage` witness ledger, and receipt import/export. |
| `sw.js` | Same-origin cache-first Service Worker blocking cross-origin traffic. |
| `manifest.webmanifest` | PWA manifest for standalone mobile/desktop install. |
| `icon.svg`, `icon-192.png`, `icon-512.png` | Local app icons. |
| `test_gatewatch_pwa.mjs` | Self-contained Node.js test suite (8 tests). |
| `LICENSE` | MIT License. |

---

## Related Tools

- **Offline benchmark & zero-network JSON sanitizer for `n8n` approval gates (MIT):**
  [github.com/rule-of-two-audit/n8n-approval-gate-bench](https://github.com/rule-of-two-audit/n8n-approval-gate-bench)
- Paid audits are not open yet; to hear when they open, watch [Releases on GitHub](https://github.com/rule-of-two-audit/n8n-approval-gate-bench/releases) or follow [@ruleoftwoaudit](https://x.com/ruleoftwoaudit) on X.

---

## License

MIT — see [LICENSE](./LICENSE).
