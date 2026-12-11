# HIDE as the identity & cryptography layer for an economic protocol (UVO)

Status: **proposal** · Date: 2026-12-07 · Audience: HIDE maintainers + any external protocol
Author: (agent-authored draft, pending maintainer review)

## Why this document exists

An independent project — **UVO (Universal Value Object)**, a monetary-neutral standard for
representing, owning, authorizing, transferring and settling value — intends to **reuse HIDE as
its identity and cryptographic provider** instead of reinventing either. This page states, from
HIDE's side, **exactly what such a consumer may rely on and what it must build itself**, so the
boundary is citable and no consumer over-reads HIDE's guarantees.

## What a consumer MAY rely on (stable-ish, public API)

- **Persistent identity:** `hide-identity`'s hash-linked signed log — `IdentityLog::{create,
  enrol, revoke, recover, verify}`, the stable 32-byte `root()` identity id, `Membership`, and the
  relying-party `RecoveryBinding` / `EpochBinding` (`verify_pinned`, `verify_pinned_all`).
- **Hybrid signatures:** `hide-sign` — Ed25519 + ML-DSA-65, **both halves required**;
  `sign`, `sign_application` (refuses `HIDE/`-prefixed contexts), `verify`, challenge–response.
- **Encryption:** `hide-crypto` + `hide-object` — X-Wing (X25519 + ML-KEM-768) KEK wrap,
  ChaCha20-Poly1305, HKDF-SHA256, chunked authenticated container.
- **Canonical encoding:** `hide-format` — deterministic CBOR (RFC 8949 §4.2), canonicality-checked.
- **Transparency *verification*:** `hide-transparency` — RFC 6962 inclusion/consistency proofs,
  C2SP signed-note checkpoints, Ed25519 witness-cosignature **verification**.
- **Multi-language access:** `hide-ffi` (C ABI, 36 functions) + `sdk/*` (TS, Python, WASM, Go,
  Java, Ruby, PHP, .NET).
- **Forward secrecy mechanism:** `hide-epoch` — epoch chain with `erase`/`erase_before`.

**Version pin:** consumers must pin the exact workspace version (**0.10.0** at the time of
writing). The wire format is a release candidate and crate APIs marked "evolving" may change in a
0.x minor.

## What a consumer MUST NOT assume HIDE provides

1. **Any authorization / capability / permission / mandate / spending model.** HIDE answers only
   *"which device of this identity is trusted now"*. Grants, scopes, limits and mandates are the
   consumer's to build.
2. **A running transparency log, witness or gossip network.** Only the cryptographic primitives
   and verifiers exist; *"a log without a witness is a promise, not a proof."*
3. **Any key↔person binding.** A valid signature proves a *key* signed; nothing ties it to a human.
4. **Post-quantum group messaging.** `hide-mls` is classical (X25519) and **Rust-only** (not
   exposed via FFI/WASM/CLI).
5. **Hardware key protection, a ratchet, or anti-rollback.** Forward secrecy is **by erasure only**
   and is not provable to a third party.
6. **An audit.** HIDE is experimental and **unaudited**; several dependencies are unaudited too.
7. **A stable "1.0" contract.** No third-party audit, no second maintained implementation, and the
   format "changes before 1.0 only to fix a security flaw".

## The minimum a consumer adds on top (the actual integration work)

- An **authority layer**: from "device trusted now" to signed, scoped, revocable mandates, with
  deny-by-default evaluation that runs **in the protocol, never in a model**.
- **Economic state**: value objects, issuance policies, transfer/consume/settle, and a ledger whose
  history is hash-linked like HIDE's identity log.
- **Cross-domain safety**: finality proofs, duplication prevention, and replay binding to
  `(domain, chain, entrypoint)`.
- A **transparency service** (operator + witness + gossip) if split-view protection is required.
- **Key↔entity attestation** (who a key belongs to) via credentials/inspectors, kept outside HIDE.

## Where the consumer stands today (2026-12-11)

UVO's economic instruction set now has **sixteen** kinds, the last four being
`Pledge` (GD-0008), `Lend` (GD-0009), `Attest` (GD-0010) and `Prove` (GD-0011), and
its reference plus two independent implementations agree on every frozen
conformance vector. None of that authority model is HIDE's to build — it stays in
UVO (`uvo-authority`), from "which device is trusted now" outward.

## Change discipline for this integration

Identity evidence in HIDE is a **documentation-only** change from this integration, plus one
correction: the README fuzz-target count (see `../../README.md`) understates the real number.

## Refs

- `README.md` (HIDE), `docs/TRACKER.md`, `docs/audit-status.md`, `SECURITY.md`, `docs/stability.md`
- `E:\gh\uvo\research\hide-inventory.md` (full evidence, file:line, 2026-12-07)
