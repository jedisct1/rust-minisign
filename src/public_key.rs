use std::cmp;
use std::convert::{TryFrom, TryInto};
use std::fmt::{self, Write as fmtWrite};
use std::fs;
use std::path::Path;

use ct_codecs::{Base64, Decoder, Encoder};

use crate::errors::*;
use crate::helpers::*;
use crate::keynum::*;
use crate::prehash::Prehasher;
use crate::{constants::*, SecretKey};

/// A signature algorithm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// SLH-DSA-SHA2-128s, the post-quantum algorithm introduced in minisign 2.
    /// Signatures are 7856 bytes long.
    #[default]
    SlhDsa,
    /// Ed25519, supported by every minisign version.
    Ed25519,
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyAlgorithm::SlhDsa => "SLH-DSA",
            KeyAlgorithm::Ed25519 => "Ed25519",
        })
    }
}

impl KeyAlgorithm {
    /// The default file name suffix for signatures made with this algorithm.
    pub fn signature_suffix(&self) -> &'static str {
        match self {
            KeyAlgorithm::SlhDsa => SIG_SUFFIX2,
            KeyAlgorithm::Ed25519 => SIG_SUFFIX,
        }
    }

    pub(crate) fn sig_alg(&self) -> [u8; TWOBYTES] {
        match self {
            KeyAlgorithm::SlhDsa => SIGALG_SLHDSA,
            KeyAlgorithm::Ed25519 => SIGALG,
        }
    }

    // Expects a tag that was already validated.
    pub(crate) fn from_sig_alg(sig_alg: [u8; TWOBYTES]) -> KeyAlgorithm {
        if sig_alg == SIGALG_SLHDSA {
            KeyAlgorithm::SlhDsa
        } else {
            KeyAlgorithm::Ed25519
        }
    }
}

/// A public key and its metadata.
///
/// A `PublicKeyBox` represents a raw public key, along with a key
/// identifier and an untrusted description.
///
/// This is what usually gets exported to disk.
///
/// A `PublicKeyBox` can be directly converted to/from a single-line string.
#[derive(Clone, Debug)]
pub struct PublicKeyBox(String);

impl From<PublicKeyBox> for String {
    fn from(pkb: PublicKeyBox) -> String {
        pkb.0
    }
}

impl From<String> for PublicKeyBox {
    fn from(s: String) -> PublicKeyBox {
        PublicKeyBox(s)
    }
}

impl std::fmt::Display for PublicKeyBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl TryFrom<PublicKeyBox> for PublicKey {
    type Error = PError;

    fn try_from(pkb: PublicKeyBox) -> Result<PublicKey> {
        pkb.into_public_key()
    }
}

impl PublicKeyBox {
    /// Create a new `PublicKeyBox` from a string.
    pub fn from_string(s: &str) -> Result<PublicKeyBox> {
        Ok(s.to_string().into())
    }

    /// Return a `PublicKeyBox` for a string, for storage.
    pub fn into_string(self) -> String {
        self.into()
    }

    /// Convert a `PublicKeyBox` to a string, for storage.
    pub fn into_public_key(self) -> Result<PublicKey> {
        PublicKey::from_box(self)
    }

    /// Return a byte representation of the public key, for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_string().as_bytes().to_vec()
    }
}

/// A `PublicKey` is used to verify signatures.
#[derive(Clone, Debug)]
pub struct PublicKey {
    pub(crate) sig_alg: [u8; TWOBYTES],
    pub(crate) keynum_pk: KeynumPK,
}

impl PublicKey {
    /// The key identifier of this public key.
    pub fn keynum(&self) -> &[u8] {
        &self.keynum_pk.keynum[..]
    }

    /// The signature algorithm this key verifies.
    pub fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::from_sig_alg(self.sig_alg)
    }

    /// Deserialize a `PublicKey`.
    ///
    /// For storage, a `PublicKeyBox` is usually what you need instead.
    pub fn from_bytes(buf: &[u8]) -> Result<PublicKey> {
        if buf.len() != TWOBYTES + KEYNUM_BYTES + PUBLICKEY_BYTES {
            return Err(PError::new(
                ErrorKind::Encoding,
                "Invalid public key length, the key may be truncated or corrupted",
            ));
        }
        let sig_alg: [u8; TWOBYTES] = buf[..TWOBYTES].try_into().unwrap();
        if sig_alg != SIGALG && sig_alg != SIGALG_SLHDSA {
            return Err(PError::new(
                ErrorKind::Encoding,
                "Unsupported public key algorithm",
            ));
        }
        let keynum = buf[TWOBYTES..TWOBYTES + KEYNUM_BYTES].try_into().unwrap();
        let pk = buf[TWOBYTES + KEYNUM_BYTES..].try_into().unwrap();
        Ok(PublicKey {
            sig_alg,
            keynum_pk: KeynumPK { keynum, pk },
        })
    }

    /// Regenerate a `PublicKey` from `SecretKey`
    pub fn from_secret_key(sk: &SecretKey) -> Result<PublicKey> {
        if sk.is_encrypted() {
            return Err(PError::new(
                ErrorKind::EncryptedKey,
                "Cannot get the public key from an encrypted secret key, decrypt it first",
            ));
        }
        let sig_alg = sk.sig_alg;
        let keynum = sk.keynum_sk.keynum;
        let pk = sk.keynum_sk.sk[PUBLICKEY_BYTES..].try_into().map_err(|_| {
            PError::new(
                ErrorKind::Misc,
                "secret key does not contain public key".to_string(),
            )
        })?;

        Ok(PublicKey {
            sig_alg,
            keynum_pk: KeynumPK { keynum, pk },
        })
    }

    /// Serialize a `PublicKey`.
    ///
    /// For storage, a `PublicKeyBox` is usually what you want to use instead.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut iters = Vec::new();
        iters.push(self.sig_alg.iter());
        iters.push(self.keynum_pk.keynum.iter());
        iters.push(self.keynum_pk.pk.iter());
        let v: Vec<u8> = iters
            .iter()
            .flat_map(|b| {
                let b = b.clone();
                b.cloned()
            })
            .collect();
        v
    }

    /// Convert a `PublicKeyBox` to a `PublicKey`.
    pub fn from_box(pk_box: PublicKeyBox) -> Result<PublicKey> {
        let s = pk_box.0;
        let mut lines = s.lines();
        lines.next().ok_or_else(|| {
            PError::new(ErrorKind::Io, "Missing comment in public key".to_string())
        })?;
        let encoded_pk = lines.next().ok_or_else(|| {
            PError::new(
                ErrorKind::Io,
                "Missing encoded key in public key".to_string(),
            )
        })?;
        PublicKey::from_base64(encoded_pk)
    }

    /// Convert a `PublicKey` to a `PublicKeyBox`.
    pub fn to_box(&self) -> Result<PublicKeyBox> {
        let name = match self.algorithm() {
            KeyAlgorithm::SlhDsa => "minisign2",
            KeyAlgorithm::Ed25519 => "minisign",
        };
        let mut s = String::new();
        write!(s, "{COMMENT_PREFIX}{name} public key: ")?;
        writeln!(s, "{:016X}", load_u64_le(&self.keynum_pk.keynum[..]))?;
        writeln!(s, "{}", self.to_base64())?;
        Ok(s.into())
    }

    /// Create a minimal public key from a base64-encoded string.
    pub fn from_base64(pk_string: &str) -> Result<PublicKey> {
        let encoded_string = pk_string.trim();
        if encoded_string.len() != PK_B64_ENCODED_LEN {
            return Err(PError::new(
                ErrorKind::Io,
                "Base64 conversion failed - was an actual public key given?".to_string(),
            ));
        }
        let decoded_string = Base64::decode_to_vec(encoded_string, None).map_err(|e| {
            PError::new(
                ErrorKind::Io,
                format!("Base64 conversion failed - was an actual public key given?: {e}"),
            )
        })?;
        PublicKey::from_bytes(&decoded_string)
    }

    /// Encode a public key as a base64-encoded string.
    pub fn to_base64(&self) -> String {
        Base64::encode_to_string(self.to_bytes().as_slice()).unwrap()
    }

    /// Load a `PublicKeyBox` from a file, and returns a `PublicKey` from it.
    pub fn from_file<P>(pk_path: P) -> Result<PublicKey>
    where
        P: AsRef<Path>,
    {
        let s = fs::read_to_string(pk_path)?;
        PublicKey::from_box(s.into())
    }

    /// Start pre-hashing data before calling [`sign_with_prehasher`](crate::sign_with_prehasher)
    /// or [`verify_with_prehasher`](crate::verify_with_prehasher).
    pub fn prehasher(&self) -> Prehasher {
        Prehasher::new(self.algorithm())
    }
}

impl cmp::PartialEq for PublicKey {
    fn eq(&self, other: &PublicKey) -> bool {
        self.sig_alg == other.sig_alg && self.keynum_pk == other.keynum_pk
    }
}

impl cmp::Eq for PublicKey {}
