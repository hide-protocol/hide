# HIDE audit status

*HIDE is experimental and has not been audited by a third party. See [audit-status.md](audit-status.md).*

## No third-party audit has been performed.

No security firm, academic group or independent researcher has reviewed HIDE's design or code under any engagement. Nothing below changes that. An unaudited encryption tool should be treated as broken until shown otherwise; the CLI requires `--experimental` for that reason.

## What has been reviewed, and by whom

The only reviews are internal — performed by the maintainers on their own code. They are listed because they are evidence of process, not evidence of security, and because the defects they found are the best indication that others remain.

| Date | Reviewer | Scope | Findings | Status |
| --- | --- | --- | --- | --- |
| 2026-09 | maintainers (internal) + fuzzing | Untrusted-input bounds across every decoder (tracker P12.1–P12.9) | 1 released-version defect, hardening elsewhere | fixed in 0.8.0; the defect is [HIDE-2026-001](advisories.md) |
| 2026-09 | maintainers (internal) | Identity-log transport CBOR | 1 | fixed in 0.9.0 (`array(7)`; the 0.6–0.8 form is still read) — interoperability, not security |
| 2026-09-08 | maintainers (internal) | MLS credential binding, signature stanza handling, confidential-signature metadata path, identity-log encoding, C ABI panic handling, SDK library loading, ssh-agent confirmation and Windows pipe ACL, Argon2id parameter floor | 7 | all fixed in 0.7.0; each fix has a test that fails on the previous code |
| 2026-09-06 | maintainers (internal) | X25519 small-order points in recipient keys; chunk AAD/nonce byte layout | 2 | fixed in 0.3.0; AAD/nonce bytes now pinned exactly in tests |
| 2026-09-06 | maintainers (internal) | Signature transcript: header-only signing forgeable by any recipient | 1 | design changed before 0.5.0 shipped; transcript binds `SHA-256(plaintext)` |

### The seven 0.7.0 findings

From [../SECURITY.md](../SECURITY.md) and [../CHANGELOG.md](../CHANGELOG.md):

1. **MLS credentials were self-asserted** — a member could present another device's id; nothing proved it held that device's key. Now a HIDE-signed binding over the MLS signature key ([../spec/hide-1.md](../spec/hide-1.md) §13).
2. **7 of 8 signature stanzas were never verified** — only the first of up to eight public stanzas was checked. `MAX_SIGNATURES` is now 1 and a second stanza is rejected.
3. **One metadata key and nonce sealed two plaintexts** in the confidential-signature path. No disclosure, but nonce reuse under one key.
4. **The identity-log encoding was not canonical** — two event sequences could serialise identically. Every variable-length field is now length-prefixed.
5. **`panic = "abort"` made `HIDE_ERR_PANIC` unreachable** in the C ABI. The FFI now builds with `panic = "unwind"` and catches at the boundary.
6. **`HIDE_LIBRARY` was an unconditional library-injection vector** in every SDK. Honoured only with `HIDE_ALLOW_LIBRARY_OVERRIDE=1`.
7. **The ssh-agent read confirmation from stdin, and the Windows pipe had no ACL.** Confirmation now reads the controlling tty; the pipe is restricted to the current user. (Listed alongside: Argon2id parameters gained a floor — a key file declaring weaker parameters is refused.)

### 0.8.0 hardening

- **[HIDE-2026-001](advisories.md)**: a 95-byte key file could make `open` allocate up to 4 GiB of Argon2 memory. Affected ≥ 0.2.0, < 0.8.0; fixed in 0.8.0. Key-file parameters now have ceilings: memory 8–256 MiB, parallelism ≤ 4, passes 1–64.
- The identity and epoch decoders cap `Vec` capacity by the input size, not by a declared count.
- A length that would truncate when converted to `usize` on a 32-bit target is refused.
- MLS messages are capped at 1 MiB; `hide unseal` caps armored input at 1 MiB.

### Fixed in 0.9.0: identity-log transport CBOR

Until 0.9.0 the identity-log transport encoding declared `array(6)` per entry but wrote seven items ([../crates/hide-identity/src/lib.rs](../crates/hide-identity/src/lib.rs), encode and decode). The Rust encoder and decoder agreed with each other, so HIDE read its own logs, but a generic CBOR decoder misparsed them. That was an interoperability defect, not a security one. 0.9.0 writes `array(7)` and still reads the 0.6–0.8 form, per log and never mixed ([../spec/hide-1.md](../spec/hide-1.md) §10.3).

## Automated evidence that exists

These are not audits. They constrain what a bug can look like; they do not show its absence.

- 474 tests, run on Linux, Windows and macOS in CI.
- Property tests (`proptest`): the parser never panics on arbitrary input; any single-byte mutation of a container fails to decrypt; truncation and appended bytes always fail.
- Sixteen libFuzzer targets under [../fuzz/fuzz_targets](../fuzz/fuzz_targets) (`format_header`, `object_open`, `keyring_open`, `identity_log`, `epoch_chain`, `transparency_proofs`, `challenge_decode`, `mls_message`, `epoch_store`, `checkpoint_note`, `identity_bindings`, `agent_request`, `device_credential`, `public_key_armor`, `relying_party`, `ffi_bytes`), run 45 seconds each in CI on every push and for four hours per target every night, in parallel, with the corpus carried forward ([fuzz-nightly.yml](../.github/workflows/fuzz-nightly.yml)). A crash or hang opens an issue labelled `fuzz` + `security`. A manual four-hour run of all eight targets that existed in 2026-09 was clean (tracker P12.9). Three bugs found so far: two fixed in 0.7.0, the third (a key file requesting 2.4 GiB of Argon2 memory, [#6](https://github.com/hide-protocol/hide/issues/6)) released in 0.8.0 as [HIDE-2026-001](advisories.md).
- Supply chain, CI job `supply-chain`: `cargo audit --deny warnings`, and `cargo deny check` ([../deny.toml](../deny.toml)) — licence allow-list, a ban on a second cryptographic stack (`openssl`, `ring`), unknown registries refused, and every duplicated dependency version attributed to its cause so a new one is visible. Every dependency is pinned to an exact version.
- Frozen vectors under [../conformance/vectors](../conformance/vectors), including 33 rejection vectors and a `manifest.json` over all 89 vectors; flipping every byte position of the frozen containers is asserted to fail. The set gained two entries in 0.10.0 from this audit: a positive vector for the passphrase-sealed key file (`protected-identity.test-secret`, which nothing previously asserted could be *opened*) and a rejection vector for a non-canonical Ed25519 key. Three more entries (`uvo-transaction.test-seed`, `uvo-transaction.test-public`, `uvo-transaction.sig`) freeze the cross-repo UVO/1.0 transaction signature, which the UVO repository verifies with the same bytes.
- An independent Node implementation ([../conformance/node/verify.mjs](../conformance/node/verify.mjs)) decrypts the Rust vectors and refuses the rejection vectors.
- Mutation testing was applied by hand to the signing and keyring code during development; results are recorded in commit messages, not in a report.

## What an audit should cover

In priority order. File references are the entry points; the normative text is [../spec/hide-1.md](../spec/hide-1.md).

| # | Component | Why it is first | Where |
| --- | --- | --- | --- |
| 1 | Container key schedule and HPKE/X-Wing composition | A flaw here breaks confidentiality for every file | spec §3; [../crates/hide-crypto/src/lib.rs](../crates/hide-crypto/src/lib.rs) |
| 2 | Authenticated streaming and the FINAL rule | Truncation, reordering, and early plaintext release | spec §5; [../crates/hide-object/src/lib.rs](../crates/hide-object/src/lib.rs) |
| 3 | Header parsing and limits | Untrusted input; bounded canonical CBOR | spec §1–2; [../crates/hide-format/src/lib.rs](../crates/hide-format/src/lib.rs) |
| 4 | Signature transcript and what a recipient can forge | Recipients hold the CEK; the transcript is the only thing that stops them re-encrypting under a valid signature | spec §7; [../crates/hide-sign/src/lib.rs](../crates/hide-sign/src/lib.rs), `transcript()` in hide-object |
| 5 | Identity log: authority-at-position | Revocation is meaningless if a revoked device can author a later entry | spec §10; [../crates/hide-identity/src/lib.rs](../crates/hide-identity/src/lib.rs) |
| 6 | C ABI: memory ownership, panic catching, error codes | Nine SDKs sit on it; a bug is a bug in all of them | [../crates/hide-ffi/src/lib.rs](../crates/hide-ffi/src/lib.rs), [../crates/hide-ffi/include/hide.h](../crates/hide-ffi/include/hide.h) |
| 7 | Key files: Argon2id parameters (floor and the 0.8.0 ceilings: memory 8–256 MiB, parallelism ≤ 4, passes 1–64), purpose byte, seed derivation | The at-rest protection of every secret, and an untrusted header that sets the cost of opening it | [../crates/hide-keyring/src/lib.rs](../crates/hide-keyring/src/lib.rs) |
| 8 | Epoch chain: what "erased" guarantees | Independent random keys, no derivation | spec §11; [../crates/hide-epoch/src/lib.rs](../crates/hide-epoch/src/lib.rs) |
| 9 | RFC 6962 proofs | Consistency-proof forgery would make history rewriting undetectable | spec §12; [../crates/hide-transparency/src/lib.rs](../crates/hide-transparency/src/lib.rs) |
| 10 | MLS credential binding and message size limit (1 MiB since 0.8.0) | New in 0.7.0, parsed by no other implementation | spec §13; [../crates/hide-mls/src/lib.rs](../crates/hide-mls/src/lib.rs) |
| 11 | ssh-agent confirmation path and endpoint permissions | A signing oracle reachable by local processes | [../apps/hide-cli/src](../apps/hide-cli/src) |
| 12 | SDK library loading and handle lifetimes | Injection and use-after-free at the language boundary | [../sdk](../sdk) |

Out of scope for a first audit, and stated so a reviewer does not waste time: the cryptographic primitives themselves (`hpke`, `ml-kem`, `ml-dsa`, `ed25519-dalek`, `chacha20poly1305`, `argon2` — upstream crates), the desktop UI (it contains no cryptography), and `mls-rs` internals (upstream, itself unaudited).

## Estimated scope

Our estimate, not a quote. It assumes a reviewer familiar with Rust and with HPKE, reading the spec first.

| Component | Reviewer-days |
| --- | --- |
| Container (format + crypto + object; items 1–3) | 5–7 |
| Signatures and transcript (item 4) | 2–3 |
| Identity log (item 5) | 2 |
| C ABI and one SDK in depth, others by diff (items 6, 12) | 3–4 |
| Key files (item 7) | 1 |
| Epoch chain and transparency (items 8–9) | 2 |
| MLS binding (item 10) | 2 |
| ssh-agent (item 11) | 1 |
| **Total** | **18–22** |

A design review of the spec alone, without reading code, is roughly 3–4 days and would already be valuable.

## How to perform or fund one

- **Perform one**: clone the repository, read [../spec/hide-1.md](../spec/hide-1.md), start with the table above. Report through the private advisory channel in [../SECURITY.md](../SECURITY.md). Every finding is credited in the changelog and in [advisories.md](advisories.md).
- **Fund one**: open a GitHub issue titled "audit funding" to coordinate. The maintainers have no budget for a commercial audit; a sponsor who engages a firm directly is the realistic path.
- **Commitment**: the full report of any third-party audit will be published in this directory, unredacted, with the maintainers' response and the fix status of each finding. Findings that cannot be fixed will be listed as known limitations in [threat-model.md](threat-model.md).

## Formal verification

None. No component has a machine-checked proof, a Tamarin or ProVerif model, or a verified implementation. It is not planned before 1.0; a third-party code audit is the prerequisite, and a symbolic model of the container key schedule and the signature transcript would be the first candidate after it.

## Road to 1.0

Status of each criterion in [stability.md](stability.md#what-10-requires), as of 0.9.0, the format release candidate.

| # | Criterion | Status |
| --- | --- | --- |
| 1 | Third-party audit | Open; not scheduled, no sponsor |
| 2 | One year of frozen container format | Started with 0.9.0 (2026-09-27); the format in [../spec/hide-1.md](../spec/hide-1.md) changes before 1.0 only for a security flaw, which restarts the clock |
| 3 | Two independent implementations | Done for the wire: the independent Node verifier covers containers, signatures (strict Ed25519), identity logs, epoch chains and transparency (spec §1–§12), and a differential fuzzer feeds both readers the same mutants in CI. Still one author |
| 4 | HPKE-PQ published as an RFC | Blocked, external; the maintainers chose to wait for the RFC rather than freeze on the draft |
| 5 | Epoch secrets persisted | Done in 0.9.0: passphrase-sealed epoch keystore in `hide-keyring` (`epoch_store.rs`), CLI `--epoch-store`, restore test in `hide-epoch/tests/restore.rs` |
| 6 | No evolving crate in the container path | Wire frozen in 0.9.0 (versioning via critical flags and ignorable extensions); the `hide-format` Rust API stays evolving until 1.0 |

Known limitations of the freeze ([spec §15](../spec/hide-1.md#15-known-limitations-of-the-10-freeze)):
closed after 0.9.0 without changing any frozen byte, so the one-year clock was not restarted. 15.2,
15.5 and 15.7 are API and reader rules; 15.1, 15.3 and 15.4 are closed by the relying-party
structures of spec §16 (recovery binding, signed checkpoints, leaves and proof encoding, epoch
binding), each with frozen vectors and an independent Node verifier; 15.8 is fixed in `hide-mls`;
15.9 is closed by §16 naming logs by link; 15.6 is a documented decision to keep the label
spellings.
