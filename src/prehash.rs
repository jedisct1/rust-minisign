use sha2::{Digest, Sha256};

use crate::constants::PREHASH_BYTES;
use crate::crypto::blake2b::Blake2b;
use crate::public_key::KeyAlgorithm;

#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum StreamHasher {
    Blake2b(Blake2b),
    Sha256(Sha256),
}

/// Hashes data before calling [`sign_with_prehasher`](crate::sign_with_prehasher) or
/// [`verify_with_prehasher`](crate::verify_with_prehasher).
#[derive(Clone)]
pub struct Prehasher {
    key_algo: KeyAlgorithm,
    hasher: StreamHasher,
}

impl Prehasher {
    /// Get the signature algorithm corresponding to the public or secret key used to create this prehasher.
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.key_algo
    }

    /// Add the next chunk of data.
    pub fn update(&mut self, buf: &[u8]) {
        match &mut self.hasher {
            StreamHasher::Blake2b(hasher) => hasher.update(buf),
            StreamHasher::Sha256(hasher) => hasher.update(buf),
        }
    }

    pub(crate) fn new(key_algo: KeyAlgorithm) -> Self {
        let hasher = match key_algo {
            KeyAlgorithm::Ed25519 => StreamHasher::Blake2b(Blake2b::new(PREHASH_BYTES)),
            KeyAlgorithm::SlhDsa => StreamHasher::Sha256(Sha256::new()),
        };
        Self { key_algo, hasher }
    }

    pub(crate) fn finalize(self) -> Vec<u8> {
        match self.hasher {
            StreamHasher::Blake2b(mut hasher) => {
                let mut bin = vec![0u8; PREHASH_BYTES];
                hasher.finalize(&mut bin);
                bin
            }
            StreamHasher::Sha256(hasher) => hasher.finalize().0.into(),
        }
    }
}
