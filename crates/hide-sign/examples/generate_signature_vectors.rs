use std::{error::Error, fs, path::PathBuf};

use hide_sign::{SEED_LENGTH, SigningIdentity};

/// The application context UVO signs a transaction under, byte-identical to
/// `uvo_hide::TX_CONTEXT` in the UVO repository. It deliberately does not begin
/// with the reserved `HIDE/` prefix (spec §8.5), because a UVO transaction is an
/// application object, not a protocol one.
const UVO_CONTEXT: &[u8] = b"UVO/1.0 transaction";
/// A fixed 32-byte UVO transaction identifier, chosen and frozen so the vector
/// reproduces. The UVO test in `crates/uvo-hide/tests/` signs exactly these 32
/// bytes under exactly `UVO_CONTEXT`.
const UVO_MESSAGE: &[u8; 32] = b"UVO/1.0 transaction vector msg01";
/// A fixed 32-byte seed for the UVO transaction signer, distinct from the HIDE
/// `signer.test-seed` ([0x55; 32]) so the two frozen families cannot be confused.
const UVO_SEED: &[u8; 32] = b"UVO/1.0 transaction vector seed1";

fn main() -> Result<(), Box<dyn Error>> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors");
    fs::create_dir_all(&directory)?;

    let seed = [0x55_u8; SEED_LENGTH];
    let signing = SigningIdentity::from_bytes(&seed)?;
    fs::write(directory.join("signer.test-seed"), seed)?;
    fs::write(
        directory.join("signer.test-public"),
        signing.verifying_key().to_bytes(),
    )?;

    for (name, context, message) in [
        (
            "hello",
            b"HIDE/0.5 vector".as_slice(),
            b"Hello HIDE\n".as_slice(),
        ),
        ("empty", b"HIDE/0.5 vector".as_slice(), b"".as_slice()),
    ] {
        let signature = signing.sign(context, message);
        fs::write(directory.join(format!("{name}.sig")), signature)?;
        println!("generated {name}.sig: {} bytes", signature.len());
    }

    // The frozen cross-repo UVO vector: the same seed → verifying key and
    // deterministic signature the UVO repository's `uvo-hide` adapter consumes
    // (context `UVO/1.0 transaction` over a 32-byte transaction id). Both
    // repositories pin these bytes, so regenerating them is a protocol change.
    let uvo_signing = SigningIdentity::from_bytes(UVO_SEED)?;
    fs::write(directory.join("uvo-transaction.test-seed"), UVO_SEED)?;
    fs::write(
        directory.join("uvo-transaction.test-public"),
        uvo_signing.verifying_key().to_bytes(),
    )?;
    let uvo_signature = uvo_signing.sign(UVO_CONTEXT, UVO_MESSAGE);
    fs::write(directory.join("uvo-transaction.sig"), uvo_signature)?;
    println!(
        "generated uvo-transaction.sig: {} bytes",
        uvo_signature.len()
    );
    Ok(())
}
