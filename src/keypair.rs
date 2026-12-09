use std::io::{self, Write};

use getrandom::fill as getrandom;

use crate::constants::*;
use crate::crypto::util::{zeroize, Zeroizing};
use crate::crypto::{ed25519, slh_dsa};
use crate::errors::*;
use crate::helpers::*;
use crate::keynum::*;
use crate::public_key::*;
use crate::secret_key::*;

/// A key pair (`PublicKey` and `SecretKey`).
#[derive(Clone, Debug)]
pub struct KeyPair {
    pub pk: PublicKey,
    pub sk: SecretKey,
}

impl KeyPair {
    /// Create an unencrypted key pair.
    ///
    /// The secret key will not be protected by a password.
    ///
    /// This is not recommended, but can be necessary if using a password
    /// is really not an option for your application.
    ///
    /// You generally want to use `generate_encrypted_keypair()` instead.
    ///
    /// `alg` is usually `KeyAlgorithm::default()`, unless the signatures have to be
    /// verified by software that only supports Ed25519, such as minisign 0.12 and older.
    pub fn generate_unencrypted_keypair(alg: KeyAlgorithm) -> Result<Self> {
        let mut keynum = [0u8; KEYNUM_BYTES];
        getrandom(&mut keynum)?;
        let mut seed = [0u8; SLHDSA_SEED_BYTES];
        let keypair = match alg {
            KeyAlgorithm::SlhDsa => getrandom(&mut seed).map(|_| slh_dsa::keypair(&seed)),
            KeyAlgorithm::Ed25519 => {
                getrandom(&mut seed[..32]).map(|_| ed25519::keypair(&seed[..32]))
            }
        };
        zeroize(&mut seed);
        let (sk, pk) = keypair?;
        let sig_alg = alg.sig_alg();

        let pk = PublicKey {
            sig_alg,
            keynum_pk: KeynumPK { keynum, pk },
        };
        let mut sk = SecretKey {
            sig_alg,
            kdf_alg: KDF_NONE,
            chk_alg: CHK_ALG,
            kdf_salt: Default::default(),
            kdf_opslimit_le: Default::default(),
            kdf_memlimit_le: Default::default(),
            keynum_sk: KeynumSK {
                keynum,
                sk,
                chk: [0; CHK_BYTES],
            },
        };
        sk.write_checksum();

        Ok(KeyPair { pk, sk })
    }

    /// Create and encrypt a new key pair.
    ///
    /// If `password` is `None`, a password will be interactively asked for.
    ///
    /// A key can be converted to a box in order to be serialized and saved.
    /// Ex: `pk.to_box()?.to_bytes()`
    pub fn generate_encrypted_keypair(alg: KeyAlgorithm, password: Option<String>) -> Result<Self> {
        Self::generate_encrypted_keypair_(alg, password.map(Zeroizing::from))
    }

    fn generate_encrypted_keypair_(alg: KeyAlgorithm, password: Option<Zeroizing>) -> Result<Self> {
        let KeyPair { pk, mut sk } = Self::generate_unencrypted_keypair(alg)?;

        let opslimit = OPSLIMIT;
        let memlimit = MEMLIMIT;
        let mut kdf_salt = [0u8; KDF_SALTBYTES];
        getrandom(&mut kdf_salt)?;
        sk.kdf_alg = KDF_ALG;
        sk.kdf_salt = kdf_salt;
        sk.kdf_opslimit_le = store_u64_le(opslimit);
        sk.kdf_memlimit_le = store_u64_le(memlimit as u64);
        sk.write_checksum();

        let interactive = password.is_none();
        let password = match password {
            Some(password) => password,
            None => {
                writeln!(
                    io::stdout(),
                    "Please enter a password to protect the secret key."
                )?;
                let password = Zeroizing::from(get_password("Password: ")?);
                let password2 = Zeroizing::from(get_password("Password (one more time): ")?);
                if password.0 != password2.0 {
                    return Err(PError::new(ErrorKind::Generate, "passwords don't match!"));
                }
                write!(
                    io::stdout(),
                    "Deriving a key from the password in order to encrypt the secret key... "
                )
                .map_err(|e| PError::new(ErrorKind::Io, e))?;
                io::stdout().flush()?;
                password
            }
        };
        sk = sk.encrypt(&password.0)?;
        if interactive {
            writeln!(io::stdout(), "done").map_err(|e| PError::new(ErrorKind::Io, e))?;
        }
        Ok(KeyPair { pk, sk })
    }

    /// Create, encrypt and save a new key pair.
    ///
    /// # Arguments
    ///
    /// * `alg` - The signature algorithm, usually `KeyAlgorithm::default()`.
    /// * `pk_writer` - Where to store the public key box.
    /// * `sk_writer` - Where to store the secret key box.
    /// * `comment` - An optional untrusted comment to replace the default one.
    /// * `password` - If `None`, a password will be interactively asked for.
    pub fn generate_and_write_encrypted_keypair<W, X>(
        alg: KeyAlgorithm,
        mut pk_writer: W,
        mut sk_writer: X,
        comment: Option<&str>,
        password: Option<String>,
    ) -> Result<Self>
    where
        W: Write,
        X: Write,
    {
        let password = password.map(Zeroizing::from);
        if let Some(comment) = comment {
            validate_untrusted_comment(comment)?;
        }
        let KeyPair { pk, sk } = Self::generate_encrypted_keypair_(alg, password)?;
        pk_writer.write_all(&pk.to_box()?.to_bytes())?;
        pk_writer.flush()?;

        sk_writer.write_all(&sk.to_box(comment)?.to_bytes())?;
        sk_writer.flush()?;

        Ok(KeyPair { pk, sk })
    }

    /// Create and save an unencrypted key pair.
    ///
    /// The secret key will not be protected by a password,
    /// and keys will be stored as raw bytes, not as a box.
    ///
    /// This is not recommended, but can be necessary if using a password
    /// is not an option for your application.
    ///
    /// You generally want to use `generate_encrypted_keypair()` instead.
    ///
    /// # Arguments
    ///
    /// * `alg` - The signature algorithm, usually `KeyAlgorithm::default()`.
    /// * `pk_writer` - Where to store the raw public key bytes.
    /// * `sk_writer` - Where to store the raw secret key bytes.
    pub fn generate_and_write_unencrypted_keypair<W, X>(
        alg: KeyAlgorithm,
        mut pk_writer: W,
        mut sk_writer: X,
    ) -> Result<Self>
    where
        W: Write,
        X: Write,
    {
        let KeyPair { pk, sk } = Self::generate_unencrypted_keypair(alg)?;

        pk_writer.write_all(&pk.to_bytes())?;
        pk_writer.flush()?;

        let sk_bytes = Zeroizing(sk.to_bytes());
        sk_writer.write_all(&sk_bytes.0)?;
        sk_writer.flush()?;

        Ok(KeyPair { pk, sk })
    }
}
