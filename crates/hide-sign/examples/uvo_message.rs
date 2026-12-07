//! Signing and verifying an opaque application message with HIDE.
//!
//! This is the shape an integrating protocol uses: HIDE owns the identity and
//! the hybrid signature, the application owns the bytes and the domain-
//! separation context. Nothing here implements a primitive and nothing here
//! decides *what* the signature authorises — it only proves a key signed these
//! bytes under this context.
//!
//! Run with:
//!
//! ```text
//! cargo run -p hide-sign --example uvo_message
//! ```

use hide_sign::{SEED_LENGTH, SignError, SigningIdentity};

/// The application's domain-separation context.
///
/// Any context the application chooses is allowed here, **except** one that
/// begins with `HIDE/`, which the specification reserves for protocol objects
/// (`hide_sign::RESERVED_CONTEXT_PREFIX`). `sign_application` refuses those, so
/// an integrator cannot be asked to mint a protocol signature.
///
/// The context string is fixed by the integrating protocol. `UVO/1.0
/// transaction` is the one UVO's profile reserves for a transaction
/// identifier; the exact choice is the integrator's, not HIDE's.
const APPLICATION_CONTEXT: &[u8] = b"UVO/1.0 transaction";

fn main() -> Result<(), SignError> {
    // 1. The holder's identity. In production the seed lives in a keyring;
    //    here it is a fixed seed so the example output is reproducible.
    let seed = [0x42_u8; SEED_LENGTH];
    let signing = SigningIdentity::from_bytes(&seed)?;
    let verifying = signing.verifying_key();

    // 2. The message is opaque to HIDE: any bytes. A real protocol signs a hash
    //    of its own canonical encoding, not the encoding itself.
    let message: [u8; 32] = [0xab; 32];

    // 3. Sign under the application context. `sign_application` refuses the
    //    reserved `HIDE/` namespace, so this call cannot produce anything that
    //    HIDE's own protocol would later accept as one of its objects.
    let signature = signing.sign_application(APPLICATION_CONTEXT, &message)?;
    println!("signed: {} bytes", signature.len());

    // 4. The relying party verifies with the public half alone. Both halves of
    //    the hybrid signature must pass; a failure is a single opaque error.
    verifying.verify(APPLICATION_CONTEXT, &message, &signature)?;
    println!("verified under the application context");

    // 5. Domain separation: the same bytes under a different context do not
    //    verify. This is what stops a signature made to authorise one object
    //    from being replayed as a signature over a different object of the
    //    same length.
    let other_context: &[u8] = b"UVO/1.0 mandate";
    assert_eq!(
        verifying.verify(other_context, &message, &signature),
        Err(SignError::Verification),
        "a signature must not verify under a context it was not made for"
    );
    println!("rejected under a different context (domain separation holds)");

    // 6. The reserved namespace is refused, so that key holder cannot be
    //    tricked into signing an identity-log entry, an MLS binding or a
    //    container signature on someone else's behalf.
    assert_eq!(
        signing.sign_application(b"HIDE/0.6 identity entry", &message),
        Err(SignError::ReservedContext),
        "a HIDE/-prefixed context must be refused"
    );
    println!("refused a HIDE/-prefixed context");

    Ok(())
}
