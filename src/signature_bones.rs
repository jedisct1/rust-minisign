use crate::constants::*;
use crate::errors::*;
use crate::signature::*;
use crate::signature_box::*;

/// A trimmed-down signature, without any comments section, with binary
/// serialization only
#[derive(Clone)]
pub struct SignatureBones {
    pub(crate) signature: Signature,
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

impl From<SignatureBox> for SignatureBones {
    fn from(signature: SignatureBox) -> SignatureBones {
        SignatureBones {
            signature: signature.signature,
        }
    }
}
