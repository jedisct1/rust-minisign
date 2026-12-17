use std::cmp;
use std::convert::TryFrom;
use std::fmt::{self, Formatter};
use std::fs;
use std::io::{self, Write};
use std::io::{Cursor, Read};
use std::path::Path;

use ct_codecs::{Base64, Decoder, Encoder};

use crate::constants::*;
use crate::crypto::blake2b::Blake2b;
use crate::crypto::ed25519;
use crate::crypto::util::{fixed_time_eq, zeroize, Zeroizing};
use crate::errors::*;
use crate::helpers::*;
use crate::keynum::*;
use crate::prehash::Prehasher;
use crate::public_key::KeyAlgorithm;
use crate::Result;

/// A secret key and its metadata.
///
/// A `SecretKeyBox` represents a raw secret key, along with a key
/// identifier, an untrusted description, and information required to
/// decrypt it using a password.
///
/// This is what usually gets exported to disk.
///
/// A `SecretKeyBox` can be directly converted to/from a single-line string.
///
/// A `SecretKeyBox` is wiped from memory when dropped, but strings and bytes
/// exported from it have to be wiped by the caller.
#[derive(Clone)]
pub struct SecretKeyBox(String);

impl From<SecretKeyBox> for String {
    fn from(mut skb: SecretKeyBox) -> String {
        std::mem::take(&mut skb.0)
    }
}

impl Drop for SecretKeyBox {
    fn drop(&mut self) {
        zeroize(&mut std::mem::take(&mut self.0).into_bytes());
    }
}

impl fmt::Debug for SecretKeyBox {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKeyBox(..)")
    }
}

impl From<String> for SecretKeyBox {
    fn from(s: String) -> SecretKeyBox {
        SecretKeyBox(s)
    }
}

impl std::fmt::Display for SecretKeyBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl SecretKeyBox {
    /// Create a new `SecretKeyBox` from a string.
    pub fn from_string(s: &str) -> Result<SecretKeyBox> {
        Ok(s.to_string().into())
    }

    /// Return a `SecretKeyBox` for a string, for storage.
    pub fn into_string(self) -> String {
        self.into()
    }

    /// Convert a `SecretKeyBox` to a string, for storage.
    /// If `password` is `None`, a password is going to be prompted interactively.
    pub fn into_secret_key(self, password: Option<String>) -> Result<SecretKey> {
        SecretKey::from_box(self, password)
    }

    /// Convert an unencrypted `SecretKeyBox` to a string, for storage.
    pub fn into_unencrypted_secret_key(self) -> Result<SecretKey> {
        SecretKey::from_unencrypted_box(self)
    }

    /// Return a byte representation of the secret key, for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.as_bytes().to_vec()
    }
}

/// A `SecretKey` is used to create signatures.
#[derive(Clone)]
pub struct SecretKey {
    pub(crate) sig_alg: [u8; TWOBYTES],
    pub(crate) kdf_alg: [u8; TWOBYTES],
    pub(crate) chk_alg: [u8; TWOBYTES],
    pub(crate) kdf_salt: [u8; KDF_SALTBYTES],
    pub(crate) kdf_opslimit_le: [u8; KEYNUM_BYTES],
    pub(crate) kdf_memlimit_le: [u8; KEYNUM_BYTES],
    pub(crate) keynum_sk: KeynumSK,
}

impl SecretKey {
    pub(crate) fn write_checksum(&mut self) {
        self.keynum_sk.chk = self.read_checksum();
    }

    pub(crate) fn read_checksum(&self) -> [u8; CHK_BYTES] {
        let mut state = Blake2b::new(CHK_BYTES);
        state.update(&self.sig_alg);
        state.update(&self.keynum_sk.keynum);
        state.update(&self.keynum_sk.sk);
        let mut h = [0u8; CHK_BYTES];
        state.finalize(&mut h);
        h
    }

    pub(crate) fn xor_keynum(&mut self, stream: &[u8]) {
        for (byte, stream) in self.keynum_sk.keynum.iter_mut().zip(stream.iter()) {
            *byte ^= *stream
        }
        let keynum_len = self.keynum_sk.keynum.len();
        for (byte, stream) in self
            .keynum_sk
            .sk
            .iter_mut()
            .zip(stream[keynum_len..].iter())
        {
            *byte ^= *stream
        }
        let sk_len = self.keynum_sk.sk.len();
        for (byte, stream) in self
            .keynum_sk
            .chk
            .iter_mut()
            .zip(stream[keynum_len + sk_len..].iter())
        {
            *byte ^= *stream
        }
    }

    fn checksum_matches(&self) -> bool {
        fixed_time_eq(&self.read_checksum(), &self.keynum_sk.chk)
    }

    // minisign 0.12 -W wrote unencrypted Ed25519 keys with an all-zero checksum.
    fn is_valid_plaintext(&self, allow_zero_checksum: bool) -> bool {
        let zero_checksum =
            allow_zero_checksum && self.sig_alg == SIGALG && self.keynum_sk.chk == [0u8; CHK_BYTES];
        if !zero_checksum && !self.checksum_matches() {
            return false;
        }
        if self.sig_alg != SIGALG {
            return true;
        }
        let (mut derived_sk, derived_pk) = ed25519::keypair(&self.keynum_sk.sk[..32]);
        zeroize(&mut derived_sk);
        fixed_time_eq(&derived_pk, &self.keynum_sk.sk[32..])
    }

    fn scrypt_params(&self) -> Result<scrypt::Params> {
        let opslimit = load_u64_le(&self.kdf_opslimit_le);
        let memlimit = usize::try_from(load_u64_le(&self.kdf_memlimit_le))
            .ok()
            .filter(|memlimit| (1024..=MEMLIMIT_MAX).contains(memlimit))
            .ok_or_else(|| {
                PError::new(
                    ErrorKind::KDF,
                    "The secret key has invalid scrypt parameters, the key file may be corrupted",
                )
            })?;
        raw_scrypt_params(memlimit, opslimit, N_LOG2_MAX)
    }

    pub(crate) fn encrypt(mut self, password: &[u8]) -> Result<SecretKey> {
        let mut stream = [0u8; CHK_BYTES + SECRETKEY_BYTES + KEYNUM_BYTES];
        let params = self.scrypt_params()?;
        scrypt::scrypt(password, &self.kdf_salt, &params, &mut stream)?;
        self.xor_keynum(&stream);
        zeroize(&mut stream);
        Ok(self)
    }

    /// The key identifier of this secret key.
    pub fn keynum(&self) -> &[u8] {
        &self.keynum_sk.keynum[..]
    }

    /// The signature algorithm this key signs with.
    pub fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::from_sig_alg(self.sig_alg)
    }

    /// Returns `true` if this secret key is encrypted and requires a password to use.
    /// This checks both the encryption algorithm and whether the key material has been properly decrypted.
    pub fn is_encrypted(&self) -> bool {
        // A decrypted key keeps its scrypt tag, but its checksum matches again.
        self.kdf_alg != KDF_NONE && !self.checksum_matches()
    }

    /// Deserialize a `SecretKey`.
    ///
    /// For storage, a `SecretKeyBox` is usually what you need instead.
    pub fn from_bytes(bytes_buf: &[u8]) -> Result<SecretKey> {
        if bytes_buf.len() != SECRETKEY_ENCODED_BYTES {
            return Err(PError::new(
                ErrorKind::Encoding,
                "Invalid secret key length, the key may be truncated or corrupted",
            ));
        }
        let mut sk = SecretKey {
            sig_alg: [0u8; TWOBYTES],
            kdf_alg: [0u8; TWOBYTES],
            chk_alg: [0u8; TWOBYTES],
            kdf_salt: [0u8; KDF_SALTBYTES],
            kdf_opslimit_le: [0u8; KEYNUM_BYTES],
            kdf_memlimit_le: [0u8; KEYNUM_BYTES],
            keynum_sk: KeynumSK {
                keynum: [0u8; KEYNUM_BYTES],
                sk: [0u8; SECRETKEY_BYTES],
                chk: [0u8; CHK_BYTES],
            },
        };
        let mut buf = Cursor::new(bytes_buf);
        buf.read_exact(&mut sk.sig_alg)?;
        buf.read_exact(&mut sk.kdf_alg)?;
        buf.read_exact(&mut sk.chk_alg)?;
        buf.read_exact(&mut sk.kdf_salt)?;
        buf.read_exact(&mut sk.kdf_opslimit_le)?;
        buf.read_exact(&mut sk.kdf_memlimit_le)?;
        buf.read_exact(&mut sk.keynum_sk.keynum)?;
        buf.read_exact(&mut sk.keynum_sk.sk)?;
        buf.read_exact(&mut sk.keynum_sk.chk)?;

        if sk.sig_alg != SIGALG && sk.sig_alg != SIGALG_SLHDSA {
            return Err(PError::new(
                ErrorKind::Encoding,
                "Unsupported secret key algorithm",
            ));
        }
        if sk.chk_alg != CHK_ALG {
            return Err(PError::new(
                ErrorKind::Encoding,
                "Unsupported secret key checksum algorithm",
            ));
        }
        if sk.kdf_alg != KDF_ALG && sk.kdf_alg != KDF_NONE {
            return Err(PError::new(
                ErrorKind::Encoding,
                "Unsupported secret key encryption algorithm",
            ));
        }
        let unencrypted = sk.kdf_alg == KDF_NONE;
        if (unencrypted || !sk.is_encrypted()) && !sk.is_valid_plaintext(unencrypted) {
            return Err(PError::new(ErrorKind::Verify, "Corrupted key"));
        }
        Ok(sk)
    }

    /// Serialize a `SecretKey`.
    ///
    /// For storage, a `SecretKeyBox` is usually what you need instead.
    pub fn to_bytes(&self) -> Vec<u8> {
        // Growing it could leave copies of the key in freed memory.
        let mut v = Vec::with_capacity(SECRETKEY_ENCODED_BYTES);
        v.extend_from_slice(&self.sig_alg);
        v.extend_from_slice(&self.kdf_alg);
        v.extend_from_slice(&self.chk_alg);
        v.extend_from_slice(&self.kdf_salt);
        v.extend_from_slice(&self.kdf_opslimit_le);
        v.extend_from_slice(&self.kdf_memlimit_le);
        v.extend_from_slice(&self.keynum_sk.keynum);
        v.extend_from_slice(&self.keynum_sk.sk);
        v.extend_from_slice(&self.keynum_sk.chk);
        v
    }

    fn from_box_(
        sk_box: SecretKeyBox,
        password: Option<Zeroizing>,
        unencrypted_key: bool,
    ) -> Result<SecretKey> {
        let s = String::from(sk_box);
        let mut lines = s.lines();
        let sk = match (lines.next(), lines.next()) {
            (None, _) => Err(PError::new(
                ErrorKind::Io,
                "Missing comment in secret key".to_string(),
            )),
            (_, None) => Err(PError::new(
                ErrorKind::Io,
                "Missing encoded key in secret key".to_string(),
            )),
            (_, Some(encoded_sk)) => SecretKey::from_base64(encoded_sk),
        };
        zeroize(&mut s.into_bytes());
        let mut sk = sk?;
        if unencrypted_key {
            if sk.kdf_alg != KDF_NONE {
                return Err(PError::new(
                    ErrorKind::Io,
                    "Key might be encrypted".to_string(),
                ));
            }
        } else {
            if sk.kdf_alg == KDF_NONE {
                return Err(PError::new(
                    ErrorKind::Io,
                    "Key is not encrypted".to_string(),
                ));
            }
            let interactive = password.is_none();
            let password = match password {
                Some(password) => password,
                None => {
                    let password = Zeroizing::from(get_password("Password: ")?);
                    write!(
                        io::stdout(),
                        "Deriving a key from the password and decrypting the secret key... "
                    )
                    .map_err(|e| PError::new(ErrorKind::Io, e))?;
                    io::stdout().flush()?;
                    password
                }
            };
            sk = sk.encrypt(&password.0)?;
            if interactive {
                writeln!(io::stdout(), "done").map_err(|e| PError::new(ErrorKind::Io, e))?
            }
            if !sk.is_valid_plaintext(false) {
                let message = if sk.checksum_matches() {
                    "Corrupted key"
                } else {
                    "Wrong password for that key"
                };
                return Err(PError::new(ErrorKind::Verify, message));
            }
        }
        Ok(sk)
    }

    /// Convert a `SecretKeyBox` to a `SecretKey`.
    /// If `password` is `None`, a password is going to be prompted interactively.
    pub fn from_box(sk_box: SecretKeyBox, password: Option<String>) -> Result<SecretKey> {
        Self::from_box_(sk_box, password.map(Zeroizing::from), false)
    }

    /// Convert an unencrypted `SecretKeyBox` to an unencrypted `SecretKey`.
    pub fn from_unencrypted_box(sk_box: SecretKeyBox) -> Result<SecretKey> {
        Self::from_box_(sk_box, None, true)
    }

    /// Convert a `SecretKey` to a `SecretKeyBox`.
    pub fn to_box(&self, comment: Option<&str>) -> Result<SecretKeyBox> {
        let comment = match comment {
            Some(comment) => {
                validate_untrusted_comment(comment)?;
                comment
            }
            None => match self.algorithm() {
                KeyAlgorithm::SlhDsa => SECRETKEY_DEFAULT_COMMENT2,
                KeyAlgorithm::Ed25519 => SECRETKEY_DEFAULT_COMMENT,
            },
        };
        let encoded = self.to_base64();
        // Growing it could leave copies of the key in freed memory.
        let mut s = String::with_capacity(COMMENT_PREFIX.len() + comment.len() + encoded.len() + 2);
        s.push_str(COMMENT_PREFIX);
        s.push_str(comment);
        s.push('\n');
        s.push_str(&encoded);
        s.push('\n');
        zeroize(&mut encoded.into_bytes());
        Ok(s.into())
    }

    pub(crate) fn from_base64(s: &str) -> Result<SecretKey> {
        let mut bytes = [0u8; SECRETKEY_ENCODED_BYTES];
        let sk = Base64::decode(&mut bytes, s.trim(), None)
            .map_err(PError::from)
            .and_then(SecretKey::from_bytes);
        zeroize(&mut bytes);
        sk
    }

    pub(crate) fn to_base64(&self) -> String {
        let mut bytes = self.to_bytes();
        let encoded = Base64::encode_to_string(&bytes).unwrap();
        zeroize(&mut bytes);
        encoded
    }

    /// Load a `SecretKeyBox` from a file, and returns a `SecretKey` from it.
    pub fn from_file<P: AsRef<Path>>(sk_path: P, password: Option<String>) -> Result<SecretKey> {
        let password = password.map(Zeroizing::from);
        let s = String::from_utf8(fs::read(sk_path)?).map_err(|e| {
            zeroize(&mut e.into_bytes());
            PError::new(
                ErrorKind::Encoding,
                "The secret key file is not valid text, it may be corrupted",
            )
        })?;
        Self::from_box_(s.into(), password, false)
    }

    /// Start pre-hashing data before calling [`sign_with_prehasher`](crate::sign_with_prehasher)
    /// or [`verify_with_prehasher`](crate::verify_with_prehasher).
    pub fn prehasher(&self) -> Prehasher {
        Prehasher::new(self.algorithm())
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey").finish_non_exhaustive()
    }
}

impl cmp::PartialEq for SecretKey {
    fn eq(&self, other: &SecretKey) -> bool {
        self.sig_alg == other.sig_alg && self.keynum_sk == other.keynum_sk
    }
}
impl cmp::Eq for SecretKey {}
