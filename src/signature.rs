use std::convert::TryInto;

use ct_codecs::{Base64, Encoder};

use crate::constants::*;
use crate::errors::*;

#[derive(Clone)]
pub(crate) struct Signature {
    pub sig_alg: [u8; TWOBYTES],
    pub keynum: [u8; KEYNUM_BYTES],
    pub sig: [u8; ED25519_SIGNATURE_BYTES],
}

impl Signature {
    pub fn is_prehashed(&self) -> bool {
        self.sig_alg != SIGALG
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v: Vec<u8> = Vec::with_capacity(2 + KEYNUM_BYTES + ED25519_SIGNATURE_BYTES);
        v.extend(self.sig_alg);
        v.extend(self.keynum);
        v.extend(self.sig);
        v
    }

    pub fn from_bytes(bytes_buf: &[u8]) -> Result<Signature> {
        let invalid_length = || {
            PError::new(
                ErrorKind::Encoding,
                "Invalid signature length, the signature may be truncated or corrupted",
            )
        };
        if bytes_buf.len() < 2 + KEYNUM_BYTES {
            return Err(invalid_length());
        }
        let (header, sig) = bytes_buf.split_at(2 + KEYNUM_BYTES);
        let sig_alg: [u8; 2] = header[..2].try_into().unwrap();
        let keynum: [u8; KEYNUM_BYTES] = header[2..].try_into().unwrap();
        let sig = match sig_alg {
            SIGALG | SIGALG_PREHASHED if sig.len() == ED25519_SIGNATURE_BYTES => {
                sig.try_into().unwrap()
            }
            SIGALG | SIGALG_PREHASHED => return Err(invalid_length()),
            _ => {
                return Err(PError::new(
                    ErrorKind::Verify,
                    "Unsupported signature algorithm",
                ))
            }
        };
        Ok(Signature {
            sig_alg,
            keynum,
            sig,
        })
    }
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let encoded = Base64::encode_to_string(self.to_bytes().as_slice()).unwrap();
        write!(f, "{}", encoded)
    }
}
