use std::convert::TryFrom;
use std::fmt::Write as fmtWrite;
use std::fs;
use std::path::Path;

use ct_codecs::{Base64, Decoder, Encoder};

use crate::constants::*;
use crate::errors::*;
use crate::helpers::*;
use crate::public_key::KeyAlgorithm;
use crate::signature::*;

fn decode_line<'t>(buf: &'t mut [u8], line: &str, length_error: &'static str) -> Result<&'t [u8]> {
    Base64::decode(buf, line.trim().as_bytes(), None).map_err(|e| match e {
        ct_codecs::Error::Overflow => PError::new(ErrorKind::Encoding, length_error),
        e => PError::new(ErrorKind::Io, e),
    })
}

/// A signature, as well as the metadata required to verify it.
#[derive(Clone, Debug)]
pub struct SignatureBox {
    pub(crate) untrusted_comment: String,
    pub(crate) signature: Signature,
    pub(crate) trusted_comment: Option<String>,
    pub(crate) global_sig: Option<[u8; ED25519_SIGNATURE_BYTES]>,
}

impl From<SignatureBox> for String {
    fn from(sig_box: SignatureBox) -> String {
        sig_box.into_string()
    }
}

impl TryFrom<String> for SignatureBox {
    type Error = PError;

    fn try_from(s: String) -> Result<SignatureBox> {
        SignatureBox::from_string(&s)
    }
}

impl SignatureBox {
    /// Returns `true` if the signed data was pre-hashed.
    ///
    /// Only legacy Ed25519 signatures sign the data directly.
    pub fn is_prehashed(&self) -> bool {
        self.signature.is_prehashed()
    }

    /// The algorithm the signature was made with.
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.signature.algorithm()
    }

    /// The untrusted comment present in the signature.
    pub fn untrusted_comment(&self) -> Result<String> {
        Ok(self.untrusted_comment.clone())
    }

    /// The trusted comment present in the signature.
    pub fn trusted_comment(&self) -> Result<String> {
        self.trusted_comment
            .clone()
            .ok_or_else(|| PError::new(ErrorKind::Misc, "trusted comment is not present"))
    }

    /// The key identifier used to create the signature.
    pub fn keynum(&self) -> &[u8] {
        &self.signature.keynum[..]
    }

    /// Create a new `SignatureBox` from a string.
    pub fn from_string(s: &str) -> Result<SignatureBox> {
        let mut lines = s.lines();
        let untrusted_comment = lines
            .next()
            .ok_or_else(|| PError::new(ErrorKind::Io, "Missing untrusted comment"))?;
        let signature_str = lines
            .next()
            .ok_or_else(|| PError::new(ErrorKind::Io, "Missing signature"))?;
        let trusted_comment = lines
            .next()
            .ok_or_else(|| PError::new(ErrorKind::Io, "Missing trusted comment"))?;
        if !untrusted_comment.starts_with(COMMENT_PREFIX) {
            return Err(PError::new(
                ErrorKind::Verify,
                format!("Untrusted comment must start with: {COMMENT_PREFIX}"),
            ));
        }
        let untrusted_comment = untrusted_comment[COMMENT_PREFIX.len()..].to_string();
        validate_untrusted_comment(&untrusted_comment)?;
        let mut sig_bytes = [0u8; 2 + KEYNUM_BYTES + SLHDSA_SIGNATURE_BYTES];
        let signature = Signature::from_bytes(decode_line(
            &mut sig_bytes,
            signature_str,
            "Invalid signature length, the signature may be truncated or corrupted",
        )?)?;
        if !trusted_comment.starts_with(TRUSTED_COMMENT_PREFIX) {
            return Err(PError::new(
                ErrorKind::Verify,
                format!("Trusted comment should start with: {TRUSTED_COMMENT_PREFIX}"),
            ));
        }
        // Signed verbatim, so it must not be trimmed.
        let trusted_comment = trusted_comment[TRUSTED_COMMENT_PREFIX_LEN..].to_string();
        validate_trusted_comment(&trusted_comment)?;
        let global_sig = match signature.sig {
            SignatureBytes::SlhDsa(_) => None,
            SignatureBytes::Ed25519(_) => {
                let line = lines
                    .next()
                    .ok_or_else(|| PError::new(ErrorKind::Io, "Missing global signature"))?;
                let length_error =
                    "Invalid global signature length, the signature may be truncated or corrupted";
                let mut global_sig = [0u8; ED25519_SIGNATURE_BYTES];
                if decode_line(&mut global_sig, line, length_error)?.len()
                    != ED25519_SIGNATURE_BYTES
                {
                    return Err(PError::new(ErrorKind::Encoding, length_error));
                }
                Some(global_sig)
            }
        };
        Ok(SignatureBox {
            untrusted_comment,
            signature,
            trusted_comment: Some(trusted_comment),
            global_sig,
        })
    }

    /// Return a `SignatureBox` for a string, for storage.
    ///
    /// Panics if there is no trusted comment, as in a box converted from `SignatureBones`.
    /// Store those with `SignatureBones::to_bytes()` instead.
    #[allow(clippy::inherent_to_string)]
    pub fn to_string(&self) -> String {
        let mut signature_box = String::new();
        writeln!(
            signature_box,
            "{}{}",
            COMMENT_PREFIX, self.untrusted_comment
        )
        .unwrap();
        writeln!(signature_box, "{}", self.signature).unwrap();
        writeln!(
            signature_box,
            "{}{}",
            TRUSTED_COMMENT_PREFIX,
            self.trusted_comment
                .as_deref()
                .expect("Incomplete SignatureBox: trusted comment is missing")
        )
        .unwrap();
        if let Some(global_sig) = &self.global_sig {
            writeln!(
                signature_box,
                "{}",
                Base64::encode_to_string(&global_sig[..]).unwrap()
            )
            .unwrap();
        }
        signature_box
    }

    /// Convert a `SignatureBox` to a string, for storage.
    ///
    /// Panics under the same conditions as `to_string()`.
    pub fn into_string(self) -> String {
        self.to_string()
    }

    /// Return a byte representation of the signature, for storage.
    ///
    /// Panics under the same conditions as `to_string()`.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_string().into_bytes()
    }

    /// Load a `SignatureBox` from a file.
    pub fn from_file<P>(sig_path: P) -> Result<SignatureBox>
    where
        P: AsRef<Path>,
    {
        let s = fs::read_to_string(sig_path)?;
        SignatureBox::from_string(&s)
    }
}
