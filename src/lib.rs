#![doc = include_str!("../README.md")]
#![allow(
    clippy::inherent_to_string,
    clippy::wrong_self_convention,
    clippy::derivable_impls,
    clippy::field_reassign_with_default,
    clippy::vec_init_then_push
)]

mod constants;
mod crypto;
mod errors;
mod helpers;
mod keynum;
mod keypair;
mod prehash;
mod public_key;
mod secret_key;
mod signature;
mod signature_bones;
mod signature_box;

#[cfg(test)]
mod tests;

use std::io::{self, Read, Seek, Write};

use getrandom::fill as getrandom;

pub use crate::constants::*;
use crate::crypto::util::zeroize;
use crate::crypto::{ed25519, slh_dsa};
pub use crate::errors::*;
use crate::helpers::*;
pub use crate::keypair::*;
pub use crate::prehash::*;
pub use crate::public_key::*;
pub use crate::secret_key::*;
use crate::signature::*;
pub use crate::signature_bones::*;
pub use crate::signature_box::*;

fn read_chunks<R>(data_reader: &mut R, mut f: impl FnMut(&[u8])) -> Result<()>
where
    R: Read,
{
    let mut buf = vec![0u8; 65536];
    loop {
        let len = data_reader.read(&mut buf)?;
        if len == 0 {
            return Ok(());
        }
        f(&buf[..len]);
    }
}

fn prehash<R>(key_algo: KeyAlgorithm, data_reader: &mut R) -> Result<Vec<u8>>
where
    R: Read,
{
    let mut prehasher = Prehasher::new(key_algo);
    read_chunks(data_reader, |chunk| prehasher.update(chunk))?;
    Ok(prehasher.finalize())
}

fn slhdsa_message(mut data: Vec<u8>, trusted_comment: &str) -> Vec<u8> {
    data.extend_from_slice(trusted_comment.as_bytes());
    data
}

fn global_sig_message(sig: &[u8], trusted_comment: &str) -> Vec<u8> {
    [sig, trusted_comment.as_bytes()].concat()
}

fn pk_mismatch(pk: &PublicKey) -> PError {
    PError::new(
        ErrorKind::Verify,
        format!(
            "Could not verify signature with the provided public key ID: {:016X}",
            load_u64_le(&pk.keynum_pk.keynum[..])
        ),
    )
}

fn validate_signing_params(
    pk: Option<&PublicKey>,
    sk: &SecretKey,
    trusted_comment: Option<&str>,
    untrusted_comment: Option<&str>,
) -> Result<(String, String)> {
    if sk.is_encrypted() {
        return Err(PError::new(
            ErrorKind::EncryptedKey,
            "Cannot sign with an encrypted secret key. The key must be decrypted first. Options include: SecretKeyBox::into_secret_key(password), SecretKey::from_box(box, password), SecretKey::from_file(path, password), or use KeyPair::generate_unencrypted_keypair(alg) for passwordless keys.",
        ));
    }
    if let Some(pk) = pk {
        if PublicKey::from_secret_key(sk)? != *pk {
            return Err(pk_mismatch(pk));
        }
    }
    let trusted_comment = match trusted_comment {
        Some(trusted_comment) => trusted_comment.to_string(),
        None => format!("timestamp:{}", unix_timestamp()),
    };
    validate_trusted_comment(&trusted_comment)?;
    let untrusted_comment = match untrusted_comment {
        Some(untrusted_comment) => untrusted_comment.to_string(),
        None => match sk.algorithm() {
            KeyAlgorithm::SlhDsa => DEFAULT_COMMENT2.to_string(),
            KeyAlgorithm::Ed25519 => DEFAULT_COMMENT.to_string(),
        },
    };
    validate_untrusted_comment(&untrusted_comment)?;
    Ok((trusted_comment, untrusted_comment))
}

fn sign_internal(
    pk: Option<&PublicKey>,
    sk: &SecretKey,
    data: Vec<u8>,
    trusted_comment: String,
    untrusted_comment: String,
) -> Result<SignatureBox> {
    let keynum = sk.keynum_sk.keynum;

    if sk.algorithm() == KeyAlgorithm::SlhDsa {
        let message = slhdsa_message(data, &trusted_comment);
        let mut rnd = [0u8; SLHDSA_RND_BYTES];
        getrandom(&mut rnd)?;
        // slh_dsa::sign() already verifies the signature.
        let sig = slh_dsa::sign(&sk.keynum_sk.sk, &message, SLHDSA_CTX, Some(&rnd));
        zeroize(&mut rnd);
        let sig = sig.ok_or_else(|| {
            PError::new(
                ErrorKind::Sign,
                "Could not compute a valid signature, the secret key may be corrupted",
            )
        })?;
        return Ok(SignatureBox {
            untrusted_comment,
            signature: Signature {
                sig_alg: SIGALG_SLHDSA,
                keynum,
                sig: SignatureBytes::SlhDsa(sig),
            },
            trusted_comment: Some(trusted_comment),
            global_sig: None,
        });
    }

    let mut z = [0u8; 128];
    getrandom(&mut z)?;
    let signature_raw = ed25519::signature(&data, &sk.keynum_sk.sk, Some(&z[..64]));

    let sig_and_trusted_comment = global_sig_message(&signature_raw, &trusted_comment);
    let global_sig = ed25519::signature(&sig_and_trusted_comment, &sk.keynum_sk.sk, Some(&z[64..]));
    zeroize(&mut z);
    if let Some(pk) = pk {
        if !ed25519::verify(&data, &pk.keynum_pk.pk[..], &signature_raw)
            || !ed25519::verify(&sig_and_trusted_comment, &pk.keynum_pk.pk[..], &global_sig)
        {
            return Err(pk_mismatch(pk));
        }
    }
    let signature_box = SignatureBox {
        untrusted_comment,
        signature: Signature {
            sig_alg: SIGALG_PREHASHED,
            keynum,
            sig: SignatureBytes::Ed25519(signature_raw),
        },
        trusted_comment: Some(trusted_comment),
        global_sig: Some(global_sig),
    };
    Ok(signature_box)
}

/// Compute a signature.
///
/// # Arguments
///
/// * `pk` - an optional public key. If provided, it must be the public key from
///   the original key pair.
/// * `sk` - the secret key
/// * `data_reader` - the source of the data to be signed
/// * `trusted_comment` - overrides the default trusted comment, which includes the current time.
///   `wasm32-unknown-unknown` has no clock, so a trusted comment must be given there.
/// * `untrusted_comment` - overrides the default untrusted comment
pub fn sign<R>(
    pk: Option<&PublicKey>,
    sk: &SecretKey,
    mut data_reader: R,
    trusted_comment: Option<&str>,
    untrusted_comment: Option<&str>,
) -> Result<SignatureBox>
where
    R: Read,
{
    let (trusted_comment, untrusted_comment) =
        validate_signing_params(pk, sk, trusted_comment, untrusted_comment)?;
    let data = prehash(sk.algorithm(), &mut data_reader)?;
    sign_internal(pk, sk, data, trusted_comment, untrusted_comment)
}

/// Compute a signature, with data pre-hashed using a [`Prehasher`].
///
/// See [`sign`] for common arguments.
pub fn sign_with_prehasher(
    pk: Option<&PublicKey>,
    sk: &SecretKey,
    prehasher: Prehasher,
    trusted_comment: Option<&str>,
    untrusted_comment: Option<&str>,
) -> Result<SignatureBox> {
    let (trusted_comment, untrusted_comment) =
        validate_signing_params(pk, sk, trusted_comment, untrusted_comment)?;
    if prehasher.algorithm() != sk.algorithm() {
        return Err(PError::new(
            ErrorKind::Verify,
            format!(
                "The prehasher is for {}, but the secret key is an {} key",
                prehasher.algorithm(),
                sk.algorithm(),
            ),
        ));
    }
    let data = prehasher.finalize();
    sign_internal(pk, sk, data, trusted_comment, untrusted_comment)
}

fn inconsistent() -> PError {
    PError::new(
        ErrorKind::Verify,
        "Inconsistent signature presence for trusted comment presence",
    )
}

fn validate_verifying_params(
    pk: &PublicKey,
    signature_box: &SignatureBox,
    allow_legacy: bool,
) -> Result<()> {
    // SLH-DSA public keys can also be valid Ed25519 keys, so the algorithms have to match.
    if pk.algorithm() != signature_box.algorithm() {
        return Err(PError::new(
            ErrorKind::Verify,
            format!(
                "This is an {} signature, but the public key is an {} key",
                signature_box.algorithm(),
                pk.algorithm()
            ),
        ));
    }
    let sig = &signature_box.signature;
    if sig.keynum != pk.keynum_pk.keynum {
        return Err(PError::new(
            ErrorKind::Verify,
            format!(
                "Signature key id: {:016X} is different from public key: {:016X}",
                load_u64_le(&sig.keynum[..]),
                load_u64_le(&pk.keynum_pk.keynum[..])
            ),
        ));
    }
    if !allow_legacy && !signature_box.is_prehashed() {
        return Err(PError::new(
            ErrorKind::Verify,
            "Legacy signatures are not accepted",
        ));
    }
    match (
        &sig.sig,
        &signature_box.trusted_comment,
        &signature_box.global_sig,
    ) {
        (SignatureBytes::SlhDsa(_), Some(_), None) => {}
        (SignatureBytes::Ed25519(_), Some(_), Some(_)) => {}
        (SignatureBytes::Ed25519(_), None, None) => {}
        _ => return Err(inconsistent()),
    }
    Ok(())
}

fn verify_internal(
    pk: &PublicKey,
    signature_box: &SignatureBox,
    data: Vec<u8>,
    quiet: bool,
) -> Result<()> {
    match &signature_box.signature.sig {
        SignatureBytes::SlhDsa(sig) => {
            let trusted_comment = match (&signature_box.trusted_comment, &signature_box.global_sig)
            {
                (Some(trusted_comment), None) => trusted_comment,
                _ => return Err(inconsistent()),
            };
            let message = slhdsa_message(data, trusted_comment);
            if !slh_dsa::verify(&pk.keynum_pk.pk, &message, SLHDSA_CTX, &sig[..]) {
                return Err(PError::new(
                    ErrorKind::Verify,
                    "Signature verification failed",
                ));
            }
        }
        SignatureBytes::Ed25519(sig) => {
            if !ed25519::verify(&data, &pk.keynum_pk.pk, sig) {
                return Err(PError::new(
                    ErrorKind::Verify,
                    "Signature verification failed",
                ));
            }
            match (&signature_box.trusted_comment, &signature_box.global_sig) {
                (Some(trusted_comment), Some(global_sig)) => {
                    let message = global_sig_message(sig, trusted_comment);
                    if !ed25519::verify(&message, &pk.keynum_pk.pk, global_sig) {
                        return Err(PError::new(
                            ErrorKind::Verify,
                            "Comment signature verification failed",
                        ));
                    }
                }
                (None, None) => {}
                _ => return Err(inconsistent()),
            }
        }
    }
    if !quiet {
        eprintln!("Signature and comment signature verified");
        if let Some(trusted_comment) = &signature_box.trusted_comment {
            eprintln!("Trusted comment: {trusted_comment}");
        }
    }
    Ok(())
}

/// Verify a signature using a public key.
///
/// # Arguments
///
/// * `pk` - the public key
/// * `signature_box` - the signature and its metadata
/// * `data_reader` - the data source
/// * `quiet` - use `false` to output status information to `stderr`
/// * `output` - use `true` to print the data to `stdout` once it has been verified.
///   The data is read twice, so it must not change in between.
/// * `allow_legacy` - accept signatures from legacy versions of minisign
pub fn verify<R>(
    pk: &PublicKey,
    signature_box: &SignatureBox,
    mut data_reader: R,
    quiet: bool,
    output: bool,
    allow_legacy: bool,
) -> Result<()>
where
    R: Read + Seek,
{
    validate_verifying_params(pk, signature_box, allow_legacy)?;
    // The reader may not start at offset 0.
    let start = if output {
        data_reader.stream_position()?
    } else {
        0
    };
    let data = if signature_box.is_prehashed() {
        prehash(pk.algorithm(), &mut data_reader)?
    } else {
        let mut data = vec![];
        data_reader.read_to_end(&mut data)?;
        data
    };
    verify_internal(pk, signature_box, data, quiet)?;
    if output {
        data_reader.seek(io::SeekFrom::Start(start))?;
        let mut buf = vec![0; 65536];
        loop {
            let len = data_reader.read(&mut buf)?;
            if len == 0 {
                break;
            }
            io::stdout().write_all(&buf[..len])?;
        }
        io::stdout().flush()?;
    }
    Ok(())
}

/// Verify a signature using a public key, with data pre-hashed using a [`Prehasher`].
///
/// The data already fed into [`Prehasher::update`] should not be considered as trusted before
/// calling this function.
///
/// Signatures from legacy versions of minisign which don't pre-hash data are not supported.
///
/// See [`verify`] for common arguments.
pub fn verify_with_prehasher(
    pk: &PublicKey,
    signature_box: &SignatureBox,
    prehasher: Prehasher,
    quiet: bool,
) -> Result<()> {
    validate_verifying_params(pk, signature_box, false)?;
    if !signature_box.is_prehashed() {
        // This is actually unreachable because validate_verifying_params is called with allow_legacy=false
        return Err(PError::new(
            ErrorKind::Verify,
            "The signature is not pre-hashed",
        ));
    }
    if prehasher.algorithm() != pk.algorithm() {
        return Err(PError::new(
            ErrorKind::Verify,
            format!(
                "The prehasher is for {}, but the public key is an {} key",
                prehasher.algorithm(),
                pk.algorithm(),
            ),
        ));
    }
    let data = prehasher.finalize();
    verify_internal(pk, signature_box, data, quiet)
}
