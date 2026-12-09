use std::convert::TryFrom;

use crate::constants::*;
use crate::errors::*;
use crate::public_key::KeyAlgorithm;
use crate::signature::*;
use crate::signature_box::*;

/// A trimmed-down signature, without any comments section, with binary
/// serialization only
///
/// Only Ed25519 signatures can be trimmed down.
/// SLH-DSA signatures also cover the trusted comment, so they can't be verified without it.
#[derive(Clone)]
pub struct SignatureBones {
    pub(crate) signature: Signature,
}

fn slhdsa_not_supported() -> PError {
    PError::new(
        ErrorKind::Verify,
        "SLH-DSA signatures also cover the trusted comment, so they can't be stored without it: use a SignatureBox instead",
    )
}

impl SignatureBones {
    /// Size of a minimal signature in bytes
    pub const BYTES: usize = 2 + KEYNUM_BYTES + ED25519_SIGNATURE_BYTES;

    /// Returns `true` if the signed data was pre-hashed.
    pub fn is_prehashed(&self) -> bool {
        self.signature.is_prehashed()
    }

    /// Create a new `SignatureBones` from a &[u8].
    pub fn from_bytes(bytes: &[u8]) -> Result<SignatureBones> {
        if bytes.starts_with(&SIGALG_SLHDSA) {
            return Err(slhdsa_not_supported());
        }
        let signature = Signature::from_bytes(bytes)?;
        Ok(SignatureBones { signature })
    }

    /// Return a `SignatureBones` as bytes, for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.signature.to_bytes()
    }
}

impl From<SignatureBones> for SignatureBox {
    fn from(signature: SignatureBones) -> SignatureBox {
        SignatureBox {
            untrusted_comment: String::new(),
            signature: signature.signature,
            trusted_comment: None,
            global_sig: None,
        }
    }
}

impl TryFrom<SignatureBox> for SignatureBones {
    type Error = PError;

    fn try_from(signature: SignatureBox) -> Result<SignatureBones> {
        if signature.algorithm() == KeyAlgorithm::SlhDsa {
            return Err(slhdsa_not_supported());
        }
        Ok(SignatureBones {
            signature: signature.signature,
        })
    }
}
