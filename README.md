# ENI6MA Public Circuit Authority (`github.com/eni6ma-org/circuit-authority`)

This repository serves as the public `SHA-256` Circuit Authority discovery index, fallback public WebAssembly bundle mirror, confirmed non-commercial developer research registry, and starter repository template (`templates/user-eni6ma-repo/`) for the `ENI6MA 10666` sovereign messaging protocol.

---

## 1. Public `SHA-256` Discovery and Dual Publication Topology

Every `ENI6MA 10666` sovereign identity derives its canonical handle (`eni6ma:sha256:<64-lowercase-hex>`) from the `SHA-256` digest of the complete raw WebAssembly version 1 public bundle (`00 61 73 6d 01 00 00 00` plus single custom section `eni6ma.public.v1`). Relying clients verify exact byte equality between retrieved WebAssembly bytes and the pinned 64-character hexadecimal handle before parsing `E6M-S1` verification or encapsulation descriptors, without compiling or instantiating WebAssembly code.

Enrollment through `https://eni6ma.org/publish` records candidate download locations and signed lifecycle status across two owner-selected hosting modes:

1. **User-Controlled GitHub Repository (`hosting_mode: "self-github"`):** Registrants copy `templates/user-eni6ma-repo/` into `https://github.com/<userhandle>/eni6ma`, commit `public/circuit.wasm`, `public/circuit.wasm.sha256`, and `public/profile.json`, and complete single-use `128-bit` challenge-response proof of possession. Discovery entries in `index/handles.ndjson` point directly to the registrant's repository, where repository owners retain independent control over bundle hosting and optional encrypted GitHub Issue intake.
2. **Fallback `eni6ma.org` Repository Hosting (`hosting_mode: "eni6ma-org-fallback"`):** Registrants without a personal GitHub repository upload their verified public `Verify`/`Encrypt` `.wasm` binary and owner-selected profile attributes (`display_name`, optional `bound_email`, optional `certificates`) during challenge-response enrollment. Validated artifacts reside under `handles/<sha256>/public.wasm` and `handles/<sha256>/profile.json` (`github_repo: null`).

Directory discovery supplements rather than supersedes local contact pins. When an established local contact pin disagrees with a directory entry under the same display label, local clients preserve the pinned handle and surface the discrepancy explicitly.

---

## 2. Zero Message Plaintext and Zero Ciphertext Custody Boundary

Neither `https://eni6ma.org` nor `github.com/eni6ma-org/circuit-authority` accepts, stores, queues, or relays user message plaintext or sealed `E6M-S1` message packets:

- **Private Circuit Isolation:** Private `Sign` and `Decrypt` circuits remain exclusively inside local `Pass+` device storage or `0600` local `passplus` CLI storage. No private circuit bytes, decapsulation keys, or witness material ever traverse `eni6ma.org` or GitHub repositories.
- **Client-Side Sealing and Direct Delivery:** Senders construct signed and sealed `E6M-S1` packets locally in browser memory (`https://eni6ma.org/encrypt`) or offline via the `passplus` CLI, then transmit ciphertext either as standard `.eni6ma` email attachments or as structured encrypted Issues inside the recipient's own `github.com/<userhandle>/eni6ma` repository. Repository validation (`scripts/validate-authority-repo.mjs`) rejects any extraneous files inside `handles/<sha256>/` and `records/<sha256>/`.

---

## 3. Cryptographic and Protocol Object Boundaries

Each cryptographic and authorization artifact referenced by this repository maintains distinct contents, custody location, permitted operations, and acceptance criteria:

| Object | Contents | Custody / Storage Location | Permitted Operation | Acceptance Rule |
| --- | --- | --- | --- | --- |
| **Public bundle** | WebAssembly v1 binary (`00 61 73 6d 01 00 00 00`) with single shortest-LEB128 custom section `eni6ma.public.v1` carrying canonical `RFC 8785` JSON (`version: 1`, `suite: "E6M-S1"`, `1,952`-byte `ML-DSA-65` `sign_public`, `1,184`-byte `ML-KEM-768` `seal_public`) | `github.com/<userhandle>/eni6ma/public/circuit.wasm`, `handles/<sha256>/public.wasm`, `authority/authority-public.wasm`, or local contact cache | `ParseBundle`, `VerifyFrom`, `SealTo` without WebAssembly instantiation | Raw file `SHA-256` equals pinned `eni6ma:sha256:<sha256>`; section framing, canonical `RFC 8785` JSON, and FIPS 203 / FIPS 204 public-key checks pass |
| **Private circuit** | Protected `ML-DSA-65` signing material, `ML-KEM-768` decapsulation material, and interactive human authorization gate state | Holder's local `Pass+` storage or `0600` local `passplus` CLI directory; absent from this repository | Interactive `AuthorizeAndSign` and `AuthorizeAndOpen` | Local human proof bound to target operation succeeds; `Sign` approval never authorizes `Open` |
| **Public certificate** | Optional owner-declared historical OpenPGP fingerprint or external X.509 certificate identifier listed inside `certificates` metadata | `index/handles.ndjson` and `profile.json` informational arrays, or local `Pass+` migration store | Cross-reference historical archives or verify legacy upgrade notices (`10666-08`) | Full protocol fingerprint matches locally verified legacy record; never substitutes for native `E6M-S1` verification |
| **Private key** | Historical legacy OpenPGP decryption subkey imported into local `Pass+` read-only archive storage, or authority fixture seed kept strictly in offline test execution | Local `Pass+` legacy compartment (`0600`); excluded from `.git` trees via `.gitignore` | Read-only decryption of historical archives behind local proof gate | Never exported to public repositories or used to sign new outbound messages |
| **Bearer credential** | External OAuth token or GitHub App installation token used exclusively by automated infrastructure outside `10666` cryptographic verification | GitHub Actions runner or `eni6ma.org` server environment variables; excluded from repository files | Authenticate GitHub API repository commits after cryptographic verification succeeds | Never accepted as identity proof or signature replacement inside `ENI6MA 10666` records |
| **Proof** | Interactive local challenge-response proof of possession over single-use registration challenge or local `Pass+` operation gate | Transient registration verification memory or local `Pass+` session | Authorize handle enrollment or unlock one scoped local private operation | Single-use challenge matches active window, handle, and domain context |
| **Signature** | `3,309`-byte `ML-DSA-65` signature encoded as `4,412`-character unpadded `base64url` over `ASCII(domain) || 0x00 || JCS(object)` | `records/<sha256>/directory.json`, `records/<sha256>/status.json`, and `projects/<slug>.json` | Public cryptographic verification under `VerifyFrom` | Structural schema validation passes first; `ML-DSA-65` verification succeeds under the pinned `sign_public` key for the exact domain label |
| **Approval record** | Authority-signed `ENI6MA-DIRECTORY-V1` wrapper, `ENI6MA-STATUS-V1` wrapper, or developer-signed `ENI6MA-RESEARCH-PROJECT-V1` record | `records/<sha256>/` and `projects/<project-slug>.json` | Publish handle resolution URLs, lifecycle status, or audited non-commercial research scope | Signature verifies; `expires_at` exceeds `issued_at`; research records enforce `commercial_use: false` |
| **Nonce** | Single-use `128-bit` CSPRNG challenge issued during `POST /api/authority/challenge` or per-packet `12-byte` / `16-byte` `E6M-S1` header values | Transient challenge store or `E6M-S1` packet headers | Prevent enrollment replay and AEAD key/nonce reuse | Consumed atomically at most once; duplicate presentation returns `REPLAY` (HTTP 409) |
| **Decision flag** | Deterministic validation outcome (`OK`, `BAD_ENCODING`, `BAD_DIGEST`, `INVALID_SIGNATURE`, `UNTRUSTED_IDENTITY`, `POLICY_DENIED`, `REPLAY`, `CONFLICT`, `COMMERCIAL_PROHIBITED`) | `scripts/validate-authority-repo.mjs` output and `eni6ma.org` Route Handler responses | Gate repository commits, CI merges, and client verification state | Only `OK` permits acceptance; every structural, digest, signature, or scope violation fails closed |
| **Signed audit record** | Committed Git history of verified `ENI6MA-DIRECTORY-V1`, `ENI6MA-STATUS-V1`, and `ENI6MA-RESEARCH-PROJECT-V1` JSON wrappers | Public Git commit graph of `github.com/eni6ma-org/circuit-authority` | External audit of handle sequence progression and non-commercial research attestations | Monotonic sequence numbers and domain-separated `ML-DSA-65` signatures verify offline |

---

## 4. Confirmed Non-Commercial Developer Research Bindings (`projects/`)

Academic researchers and independent protocol developers evaluating `ENI6MA 10666` interoperability, Alpine Linux offline containers, or non-commercial research sandboxes register public project attestations under `projects/<project-slug>.json` (`schemas/research-project.schema.json`):

1. Each developer holds an active sovereign `eni6ma:sha256:<sha256>` handle registered in `index/handles.ndjson`.
2. Each project record sets `"commercial_use": false` and `"scope": "non-commercial-research"`, naming the academic laboratory or research organization, public GitHub repository, and protocol evaluation specification summary.
3. The developer signs `ASCII("ENI6MA-RESEARCH-PROJECT-V1") || 0x00 || JCS(unsigned_project)` using the sovereign `ML-DSA-65` signing circuit matching `developer_handle`.
4. Continuous integration (`scripts/validate-authority-repo.mjs`) verifies `attestation_signature` against the developer's verified `1,952`-byte `ML-DSA-65` public key and rejects any record where `commercial_use !== false` with decision code `COMMERCIAL_PROHIBITED`.

---

## 5. Commercial Prohibition and `https://eni6ma.com` Procurement Routing

Open-source sovereign identities, fallback bundle hosting, and `projects/*.json` research registrations prohibit commercial production deployment, corporate workforce authorization, customer-facing SaaS or OEM embedding, unattended daemon signing (`10666-13`), `ENI6MA 10777` / `HTTP6` bilateral firewall gateways, organizational rosters exceeding 25 handles, and county, state, or federal bureaucratic or tax-collection workflows.

Organizations requiring commercial Variant B circuit issuance, organization-signed binaries in the commercial ENI6MA Circuit Registry, autonomous service delegations, or licensed `ENI6MA 10777` infrastructure procure commercial agreements directly through [https://eni6ma.com](https://eni6ma.com).

---

## 6. Repository Layout and Seeded Synthetic Conformance Records

```text
authority/
  authority-public.wasm                         Synthetic Circuit Authority public bundle
fixtures/
  synthetic/alice-public.wasm                   Pinned synthetic bundle for offline research signature verification
handles/
  59bcf463...078c046f/public.wasm               Seeded fallback public WebAssembly bundle (Bob)
  59bcf463...078c046f/profile.json              Seeded fallback profile metadata (synthetic_example: true)
index/
  handles.ndjson                                Canonical RFC 8785 NDJSON handle discovery index
projects/
  sovereign-mail-interop-synthetic.json         Alice-signed ENI6MA-RESEARCH-PROJECT-V1 attestation
records/
  2742604b...6e62d2b5/directory.json            Signed ENI6MA-DIRECTORY-V1 wrapper (self-github Alice)
  2742604b...6e62d2b5/status.json               Signed ENI6MA-STATUS-V1 wrapper (self-github Alice)
  59bcf463...078c046f/directory.json            Signed ENI6MA-DIRECTORY-V1 wrapper (fallback Bob)
  59bcf463...078c046f/status.json               Signed ENI6MA-STATUS-V1 wrapper (fallback Bob)
schemas/
  directory-record.schema.json                  JSON Schema for ENI6MA-DIRECTORY-V1
  status-record.schema.json                     JSON Schema for ENI6MA-STATUS-V1
  handle-index-entry.schema.json                JSON Schema for index/handles.ndjson lines
  public-profile.schema.json                    JSON Schema for public profile.json metadata
  research-project.schema.json                  JSON Schema for ENI6MA-RESEARCH-PROJECT-V1
scripts/
  jcs.mjs                                       RFC 8785 canonicalizer and duplicate-key-rejecting parser
  wasm-bundle.mjs                               Wasm v1 eni6ma.public.v1 parser, builder, and ML-DSA-65 verifier
  validate-authority-repo.mjs                   Full offline repository integrity and signature validator
  seed-synthetic-fixtures.mjs                   Deterministic synthetic E6M-S1 fixture generator
templates/
  user-eni6ma-repo/                             Starter repository for github.com/<userhandle>/eni6ma
tests/
  authority-validation.test.mjs                 Positive and negative conformance test suite
```

### Seeded Synthetic Handles

- **Synthetic Authority Issuer (`authority/authority-public.wasm`):**
  `eni6ma:sha256:cb5c427c802fa3eef7f3f62fe8016d58bd61770365333737a69fc0cb7b27cb21`
- **Synthetic `self-github` Handle (`https://github.com/alice-example/eni6ma`):**
  `eni6ma:sha256:2742604ba4afba8dd3bbfcd332387d9c1eaf0656b048444b473fd7c76e62d2b5`
- **Synthetic `eni6ma-org-fallback` Handle (`handles/59bcf463.../public.wasm`):**
  `eni6ma:sha256:59bcf4632945e2b83d30a1ae75c90d755da3472b1adf0fa19054925e078c046f`

---

## 7. Offline Verification Commands

Execute the complete unit, cryptographic, and negative test suite together with full repository validation under Node.js 20 or newer:

```bash
npm test
node scripts/validate-authority-repo.mjs
```
