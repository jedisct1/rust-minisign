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
use crate::crypto::util::{fixed_time_eq, zeroize, Zeroizing};
use crate::errors::*;
use crate::helpers::*;
use crate::keynum::*;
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
    pub(crate) fn write_checksum(&mut self) -> Result<()> {
        let h = self.read_checksum()?;
        self.keynum_sk.chk.copy_from_slice(&h[..]);
        Ok(())
    }

    pub(crate) fn read_checksum(&self) -> Result<Vec<u8>> {
        let mut state = Blake2b::new(CHK_BYTES);
        state.update(&self.sig_alg);
        state.update(&self.keynum_sk.keynum);
        state.update(&self.keynum_sk.sk);
        let mut h = vec![0u8; CHK_BYTES];
        state.finalize(&mut h);
        Ok(h)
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

    /// Returns `true` if this secret key is encrypted and requires a password to use.
    /// This checks both the encryption algorithm and whether the key material has been properly decrypted.
    pub fn is_encrypted(&self) -> bool {
        if self.kdf_alg == KDF_NONE {
            return false;
        }

        // For encrypted keys, verify that the key material is valid by checking the checksum
        // If the checksum doesn't match, the key is still encrypted
        match self.read_checksum() {
            Ok(checksum_vec) => {
                let mut expected_chk = [0u8; CHK_BYTES];
                expected_chk.copy_from_slice(&checksum_vec[..]);
                expected_chk != self.keynum_sk.chk
            }
            Err(_) => true, // If we can't read checksum, assume encrypted
        }
    }

    /// Deserialize a `SecretKey`.
    ///
    /// For storage, a `SecretKeyBox` is usually what you need instead.
    pub fn from_bytes(bytes_buf: &[u8]) -> Result<SecretKey> {
        let mut buf = Cursor::new(bytes_buf);
        let mut sig_alg = [0u8; TWOBYTES];
        let mut kdf_alg = [0u8; TWOBYTES];
        let mut chk_alg = [0u8; TWOBYTES];
        let mut kdf_salt = [0u8; KDF_SALTBYTES];
        let mut ops_limit = [0u8; KEYNUM_BYTES];
        let mut mem_limit = [0u8; KEYNUM_BYTES];
        let mut keynum = [0u8; KEYNUM_BYTES];
        let mut sk = [0u8; SECRETKEY_BYTES];
        let mut chk = [0u8; CHK_BYTES];
        buf.read_exact(&mut sig_alg)?;
        buf.read_exact(&mut kdf_alg)?;
        buf.read_exact(&mut chk_alg)?;
        buf.read_exact(&mut kdf_salt)?;
        buf.read_exact(&mut ops_limit)?;
        buf.read_exact(&mut mem_limit)?;
        buf.read_exact(&mut keynum)?;
        buf.read_exact(&mut sk)?;
        buf.read_exact(&mut chk)?;

        Ok(SecretKey {
            sig_alg,
            kdf_alg,
            chk_alg,
            kdf_salt,
            kdf_opslimit_le: ops_limit,
            kdf_memlimit_le: mem_limit,
            keynum_sk: KeynumSK { keynum, sk, chk },
        })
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
            match sk.kdf_alg {
                KDF_NONE => {
                    return Err(PError::new(
                        ErrorKind::Io,
                        "Key is not encrypted".to_string(),
                    ))
                }
                KDF_ALG => {}
                _ => {
                    return Err(PError::new(
                        ErrorKind::Io,
                        "Unsupported encryption algorithm".to_string(),
                    ))
                }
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
        }
        let checksum_vec = sk.read_checksum()?;
        let mut chk = [0u8; CHK_BYTES];
        chk.copy_from_slice(&checksum_vec[..]);
        if chk != sk.keynum_sk.chk {
            if unencrypted_key {
                Err(PError::new(ErrorKind::Verify, "Corrupted key"))
            } else {
                Err(PError::new(
                    ErrorKind::Verify,
                    "Wrong password for that key",
                ))
            }
        } else {
            Ok(sk)
        }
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
        let comment = comment.unwrap_or(SECRETKEY_DEFAULT_COMMENT);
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
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey").finish_non_exhaustive()
    }
}

impl cmp::PartialEq for SecretKey {
    fn eq(&self, other: &SecretKey) -> bool {
        fixed_time_eq(&self.keynum_sk.sk, &other.keynum_sk.sk)
    }
}
impl cmp::Eq for SecretKey {}
