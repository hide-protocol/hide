# The HIDE side of the UVO integration profile

Status: **proposal** · Date: 2026-12-07 · Audience: HIDE maintainers + UVO implementers
Author: (agent-authored draft, pending maintainer review)

Cross-reference: the consumer-facing companion is `uvo.md` (this directory); the UVO-side
counterpart is `spec/identity/hide-profile.md` (UVO-0004) with the adapter in
`crates/uvo-hide/src/lib.rs`. Both sides are kept in step by a byte-identical copy under the UVO
repository's `cross-repo-docs/`.

## Why this document exists

`uvo.md` (this directory) states, in prose, what a consumer MAY rely on and what it MUST build
for itself. This page is its narrower, **code-anchored** counterpart: it records, item by item,
*which HIDE symbols the UVO reference implementation actually calls*, the exact version it pins,
the two domain-separation contexts it signs under and why they are load-bearing, and what HIDE
deliberately does NOT do for UVO. Every claim carries a `file:line`, so a reader can check it
against the source instead of trusting this page.

The UVO-side counterpart is **UVO-0004** (`spec/identity/hide-profile.md`) in the UVO repository.
The two documents are intended to agree field for field; if they disagree, the code wins and this
page is wrong.

## 1. The version pin, and why it is exact

| Field | Value |
|---|---|
| HIDE version UVO consumes | **`0.10.0`** |
| Where UVO pins it | the UVO workspace `Cargo.toml` declares `hide-identity`, `hide-sign` and `hide-format` as `=0.10.0` (an exact requirement, `=`), and `uvo_hide::HIDE_VERSION` records the string `"0.10.0"` |
| HIDE declares the same number | `Cargo.toml` (`[workspace.package] version = "0.10.0"`) |
| Upstream | `github.com/hide-protocol/hide`, licence Apache-2.0 |
| Maturity | pre-1.0; the container wire format is a **release candidate** and changes before 1.0 only to fix a security flaw |

The pin is exact, not a caret range, because the identity and signature APIs a consumer reaches
for are 0.x and the wire format is an RC: an automatic minor bump would be an unreviewed format
change. A HIDE minor release is therefore a change UVO must *follow deliberately*, with its own
vectors — never absorb silently.

## 2. The consumed surface, symbol by symbol

UVO reaches HIDE through one adapter crate (`uvo-hide`). These are the HIDE symbols that adapter
calls, each with the line where it is defined in this repository.

### 2.1 `hide-sign` — the signatures (`crates/hide-sign/src/lib.rs`)

| HIDE symbol | Defined at | How UVO uses it |
|---|---|---|
| `SigningIdentity` | `crates/hide-sign/src/lib.rs:119` | the secret half; held by `uvo_hide::Device` |
| `SigningIdentity::generate` | `crates/hide-sign/src/lib.rs:126` | a fresh device from OS randomness |
| `SigningIdentity::from_bytes` | `crates/hide-sign/src/lib.rs:132` | rebuild a device from its 32-byte seed |
| `SigningIdentity::to_bytes` | `crates/hide-sign/src/lib.rs:150` | export the seed for backup |
| `SigningIdentity::verifying_key` | `crates/hide-sign/src/lib.rs:154` | the public half, and the source of the device id |
| `SigningIdentity::sign` | `crates/hide-sign/src/lib.rs:167` | sign a 32-byte id under a `UVO/` context |
| `VerifyingIdentity` | `crates/hide-sign/src/lib.rs:202` | the public half; shareable, safe to print |
| `VerifyingIdentity::from_bytes` | `crates/hide-sign/src/lib.rs:235` | parse a caller-supplied verifying key |
| `VerifyingIdentity::to_bytes` | `crates/hide-sign/src/lib.rs:260` | the 1984-byte key, for transport |
| `VerifyingIdentity::verify` | `crates/hide-sign/src/lib.rs:273` | verify a declared signer's signature |
| `SIGNATURE_LENGTH` | `crates/hide-sign/src/lib.rs:43` | the const both sides use (3373) |
| `VERIFYING_KEY_LENGTH` | `crates/hide-sign/src/lib.rs:41` | the const both sides use (1984) |

### 2.2 `hide-identity` — the device log (`crates/hide-identity/src/lib.rs`)

| HIDE symbol | Defined at | How UVO uses it |
|---|---|---|
| `IdentityLog` | `crates/hide-identity/src/lib.rs:274` | the identity; held by `uvo_hide::Identity` |
| `IdentityLog::create` | `crates/hide-identity/src/lib.rs:283` | found an identity with one device + a recovery key |
| `IdentityLog::enrol` | `crates/hide-identity/src/lib.rs:346` | add a device |
| `IdentityLog::revoke` | `crates/hide-identity/src/lib.rs:363` | remove a device (takes effect for later entries) |
| `IdentityLog::recover` | `crates/hide-identity/src/lib.rs:373` | replace every device with the offline recovery key |
| `IdentityLog::root` | `crates/hide-identity/src/lib.rs:410` | the stable 32-byte identity name |
| `IdentityLog::membership` | `crates/hide-identity/src/lib.rs:420` | the device set trusted *now* |
| `Membership::contains` | `crates/hide-identity/src/lib.rs:244` | "is this device trusted now" |
| `Membership::devices` | `crates/hide-identity/src/lib.rs:253` | enumerate the trusted devices |
| `device_id` | `crates/hide-identity/src/lib.rs:87` | the stable, unchoosable 32-byte device id |

UVO does **not** use `IdentityLog::verify` (`crates/hide-identity/src/lib.rs:427`) in the Genesis
phase: the Genesis CLI holds the log it just built. A deployment that receives a log from a peer
would call it, and the profile does not claim otherwise.

### 2.3 What UVO does NOT call

Encryption, streaming containers, key files, epochs, transparency proofs and MLS are not part of
the UVO identity path and are not called by `uvo-hide`. They are named here so no reader assumes
the UVO identity layer carries them (`uvo.md`, "What a consumer MUST NOT assume").

## 3. The hybrid signature, verified wholly

HIDE's hybrid scheme is Ed25519 **and** ML-DSA-65, both derived from one 32-byte seed through
domain-separated HKDF (`crates/hide-sign/src/lib.rs:47`, `:48`, applied at `:140`, `:141`), and a
signature is accepted only when **both** halves accept. The decision is at
`crates/hide-sign/src/lib.rs:299` (`if classical && quantum`); the classical half uses
`verify_strict` (both halves are evaluated before the decision, so timing does not reveal which
failed). UVO adds no primitive on top and accepts no half alone.

## 4. Domain separation: two contexts, both load-bearing

UVO signs under exactly two contexts, so a signature made for one purpose cannot be verified as
the other. Both are signed with the **same** device key under the hybrid scheme:

| Context (bytes) | UVO constant | Signs |
|---|---|---|
| `UVO/1.0 transaction` | `uvo_hide::TX_CONTEXT` | the 32-byte transaction id |
| `UVO/1.0 mandate` | `uvo_hide::MANDATE_CONTEXT` | the 32-byte mandate id |

Why it matters: a **mandate** is a grant from a principal to a delegate; a **transaction** is a
value transfer. Both are 32-byte identifiers signed by the same key. Without domain separation,
a signature the principal produced to authorise one object could be replayed as a signature over
a different object of the same length. The context is bound to the message **length-prefixed**
(`bind`, `crates/hide-sign/src/lib.rs:314`), so no crafted context can absorb part of the message
and no two distinct `(context, message)` pairs produce the same signed bytes.

HIDE reserves any context beginning with the bytes `HIDE/`
(`RESERVED_CONTEXT_PREFIX`, `crates/hide-sign/src/lib.rs:54`); a caller-facing signing API refuses
them (`sign_application`, `crates/hide-sign/src/lib.rs:181`, checked by `is_reserved_context`,
`crates/hide-sign/src/lib.rs:58`). UVO's contexts begin `UVO/`, so they cannot collide with a
protocol signature, and a UVO surface that lets a third party choose a context must sign through
`sign_application` so the reserved namespace is refused.

## 5. The boundary — what HIDE does NOT do for UVO

HIDE answers exactly one question: *which device of this identity is trusted right now*. It
provides no authorization model, no policy and no economic state, and UVO does not expect it to.

| Concern | HIDE provides | Who builds it |
|---|---|---|
| Device membership, revocation, offline recovery | **yes** (`hide-identity`) | UVO consumes as the identity snapshot |
| Hybrid signatures, both halves required | **yes** (`hide-sign`) | UVO consumes verbatim |
| **Authorization / capability / permission / scope** | **no** | UVO (`uvo-authority`) |
| **Mandate / delegation of authority** | **no** | UVO (`spec/identity/mandates.md`) |
| **Spending / rate / value limit** | **no** | UVO (state + `uvo-authority`) |
| **Economic state / ledger** | **no** | UVO (`uvo-state`) |
| **Key ↔ person binding** | **no** | nobody, in either repo |

Three consequences, stated so no reader over-reads HIDE:

1. **No authorization.** There is no capability token, permission bitmask, role, scope, mandate,
   delegation or value limit anywhere in HIDE. Everything UVO grants is built on top of "which
   device is trusted" and lives in the economic crates.
2. **No transparency service.** HIDE ships the RFC 6962 / checkpoint / witness-cosignature
   *verifiers*; it does not operate a log, a witness or gossip. A log without a witness is a
   promise, not a proof. UVO does not operate the service either.
3. **No key-to-person binding.** A valid signature proves a *key* signed; nothing ties that key
   to a human, and UVO does not add one.

## 6. Drift to note (a finding, not a defect)

The workspace version is **`0.10.0`**, but the domain-separation and identity literals in the
source still carry older tokens:

- `ED25519_INFO = b"HIDE/0.5 identity ed25519"` and `ML_DSA_INFO = b"HIDE/0.5 identity ml-dsa-65"`
  (`crates/hide-sign/src/lib.rs:47`, `:48`)
- `ENTRY_CONTEXT = b"HIDE/0.6 identity entry"` (`crates/hide-identity/src/lib.rs:39`, the identity
  entry domain) and `device_id` hashes under `b"HIDE/0.6 device id"`
  (`crates/hide-identity/src/lib.rs:87`)

These are **wire-format tags**, not version strings: they are inputs to HKDF / SHA-256 and to the
signed payload, so bumping them would change every derived key and every signature. They were
deliberately left at their first-use value while the crate version advanced. A reader must
therefore not assume the token inside a `HIDE/x.y` literal equals the crate version — if anything
ever needs the crate version at runtime, read it from the manifest, never from these constants.
This is recorded here because it is exactly the kind of assumption the UVO profile could get
wrong; the UVO-side document pins the **crate** version (`0.10.0`), not the token.

## 7. How to verify these claims from the code

Every `file:line` above can be reproduced:

    # the hide-sign surface (sign, verify, the lengths, the reserved prefix)
    rg -n "pub fn sign\(|pub fn sign_application|pub fn verify\(|pub const SIGNATURE_LENGTH|RESERVED_CONTEXT_PREFIX" crates/hide-sign/src/lib.rs

    # the hide-identity surface (the log, membership, the device id)
    rg -n "pub fn device_id|pub fn create\(|pub fn enrol|pub fn revoke|pub fn recover|pub fn membership|pub fn root\(" crates/hide-identity/src/lib.rs

    # the version both sides declare
    rg -n "version.*0\.10\.0" Cargo.toml

A runnable, non-cryptographic example of the integration shape — an integrator signing an opaque
message under a `UVO/` context through `sign_application` and verifying it, including that a
different context is refused — is `crates/hide-sign/examples/uvo_message.rs`:

    cargo run -p hide-sign --example uvo_message

## Refs

- `uvo.md` (this directory) — the consumer-facing view.
- `docs/stability.md`, `docs/audit-status.md`, `SECURITY.md` — maturity and the unaudited status.
- `crates/hide-sign/src/lib.rs`, `crates/hide-identity/src/lib.rs` — the source of every claim above.
- UVO repository: `spec/identity/hide-profile.md` (UVO-0004), `spec/identity/mandates.md` (UVO-0009),
  `crates/uvo-hide/src/lib.rs` (the adapter).
