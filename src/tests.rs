use crate::KeyAlgorithm;

#[test]
fn byte_array_store() {
    use crate::store_u64_le;

    assert_eq!([0xff, 0, 0, 0, 0, 0, 0, 0], store_u64_le(0xff));
}

#[test]
fn byte_array_load() {
    use crate::load_u64_le;

    assert_eq!(255, load_u64_le(&[0xff, 0, 0, 0, 0, 0, 0, 0]));
}

#[test]
fn xor_keynum() {
    use getrandom::fill as getrandom;

    use crate::KeyPair;

    let KeyPair { mut sk, .. } =
        KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let mut key = vec![0u8; sk.keynum_sk.len()];
    getrandom(&mut key).unwrap();
    let original_keynum = sk.keynum_sk.clone();
    sk.xor_keynum(&key);
    assert_ne!(original_keynum, sk.keynum_sk);
    sk.xor_keynum(&key);
    assert_eq!(original_keynum, sk.keynum_sk);
}

#[test]
fn load_public_key_string() {
    use crate::PublicKey;

    assert!(
        PublicKey::from_base64("RWRzq51bKcS8oJvZ4xEm+nRvGYPdsNRD3ciFPu1YJEL8Bl/3daWaj72r").is_ok()
    );
    assert!(
        PublicKey::from_base64("RWQt7oYqpar/yePp+nonossdnononovlOSkkckMMfvHuGc+0+oShmJyN5Y")
            .is_err()
    );
}

#[test]
fn encrypted_key_signing_fails() {
    use crate::{sign, ErrorKind, KeyPair};

    let KeyPair { sk, .. } =
        KeyPair::generate_encrypted_keypair(KeyAlgorithm::Ed25519, Some("password".to_string()))
            .unwrap();
    let err = sign(None, &sk, Unreadable, None, None).err().unwrap();
    assert!(matches!(err.kind(), ErrorKind::EncryptedKey));
}

#[test]
fn signature_bones() {
    use std::convert::TryInto;
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, SignatureBones};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let data = b"test";
    let signature_box = sign(None, &sk, Cursor::new(data), None, None).unwrap();
    let signature_bones: SignatureBones = signature_box.try_into().unwrap();
    assert!(signature_bones.is_prehashed());
    let signature_bones = SignatureBones::from_bytes(&signature_bones.to_bytes()).unwrap();
    verify(
        &pk,
        &signature_bones.clone().into(),
        Cursor::new(data),
        true,
        false,
        false,
    )
    .unwrap();
    let data = b"test2";
    assert!(verify(
        &pk,
        &signature_bones.into(),
        Cursor::new(data),
        true,
        false,
        false
    )
    .is_err());
}

#[test]
fn verify_det() {
    use std::io::Cursor;

    use crate::{verify, PublicKey, SignatureBox};

    let pk =
        PublicKey::from_base64("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3").unwrap();
    let signature_box = SignatureBox::from_string(
        "untrusted comment: signature from minisign secret key
RWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=
trusted comment: timestamp:1555779966\tfile:test
QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==",
    )
    .unwrap();
    assert!(!signature_box.is_prehashed());
    assert_eq!(
        signature_box.untrusted_comment().unwrap(),
        "signature from minisign secret key"
    );
    assert_eq!(
        signature_box.trusted_comment().unwrap(),
        "timestamp:1555779966\tfile:test"
    );
    assert!(verify(&pk, &signature_box, Unreadable, true, false, false).is_err());
    let bin = b"test";
    verify(&pk, &signature_box, Cursor::new(bin), false, false, true)
        .expect("Signature didn't verify");
}

#[test]
fn verify_prehashed_det() {
    use std::io::Cursor;

    use crate::{verify, PublicKey, SignatureBox};

    let pk =
        PublicKey::from_base64("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3").unwrap();
    let signature_box = SignatureBox::from_string(
        "untrusted comment: signature from minisign secret key
RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/\
         z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=
trusted comment: timestamp:1556193335\tfile:test
y/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg==",
    )
    .unwrap();
    assert!(signature_box.is_prehashed());
    assert_eq!(
        signature_box.untrusted_comment().unwrap(),
        "signature from minisign secret key"
    );
    assert_eq!(
        signature_box.trusted_comment().unwrap(),
        "timestamp:1556193335\tfile:test"
    );
    let bin = b"test";
    verify(&pk, &signature_box, Cursor::new(bin), false, false, false)
        .expect("Signature with prehashing didn't verify");
}

#[test]
fn unencrypted_key() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, SecretKey};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let sk_box = sk.to_box(None).unwrap();
    assert!(SecretKey::from_box(sk_box.clone(), Some("".to_string())).is_err());
    let sk = SecretKey::from_unencrypted_box(sk_box).unwrap();
    let signature_box = sign(None, &sk, Cursor::new(b"test"), None, None).unwrap();
    verify(
        &pk,
        &signature_box,
        Cursor::new(b"test"),
        true,
        false,
        false,
    )
    .unwrap();
}

#[test]
fn hostile_scrypt_parameters() {
    use crate::constants::N_LOG2_MAX;
    use crate::helpers::raw_scrypt_params;
    use crate::ErrorKind;

    // The limits C minisign stores in its secret keys.
    let params = raw_scrypt_params(1 << 30, 1 << 25, N_LOG2_MAX).unwrap();
    assert_eq!((params.log_n(), params.r(), params.p()), (20, 8, 1));

    // This used to make scrypt try to allocate about 137 GB.
    let err = raw_scrypt_params(1 << 20, u64::MAX, N_LOG2_MAX).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::KDF));
}

#[test]
fn signature_parsing() {
    use crate::constants::*;
    use crate::signature::Signature;
    use crate::ErrorKind;

    let is_encoding_error = |bytes: &[u8]| {
        matches!(
            Signature::from_bytes(bytes).err().unwrap().kind(),
            ErrorKind::Encoding
        )
    };
    for (sig_alg, len) in [
        (SIGALG, ED25519_SIGNATURE_BYTES),
        (SIGALG_PREHASHED, ED25519_SIGNATURE_BYTES),
        (SIGALG_SLHDSA, SLHDSA_SIGNATURE_BYTES),
    ] {
        let mut bytes = sig_alg.to_vec();
        bytes.extend((0..KEYNUM_BYTES + len).map(|i| i as u8));
        assert_eq!(Signature::from_bytes(&bytes).unwrap().to_bytes(), bytes);
        assert!(is_encoding_error(&bytes[..bytes.len() - 1]));
        assert!(is_encoding_error(&[&bytes[..], &[0]].concat()));
        assert!(is_encoding_error(&bytes[..2 + KEYNUM_BYTES - 1]));
    }
    assert!(is_encoding_error(&[]));

    let mut bytes = b"XX".to_vec();
    bytes.extend([0u8; KEYNUM_BYTES + ED25519_SIGNATURE_BYTES]);
    let err = Signature::from_bytes(&bytes).err().unwrap();
    assert!(matches!(err.kind(), ErrorKind::Verify));
}

#[test]
fn decrypted_key_consistency() {
    use crate::constants::KDF_ALG;
    use crate::{KeyPair, SecretKey};

    let KeyPair { mut sk, .. } =
        KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    sk.kdf_alg = KDF_ALG;
    sk.write_checksum();
    assert!(SecretKey::from_bytes(&sk.to_bytes()).is_ok());

    sk.keynum_sk.sk[40] ^= 1;
    sk.write_checksum();
    assert!(SecretKey::from_bytes(&sk.to_bytes()).is_err());
}

#[test]
fn plaintext_key_validation() {
    use crate::constants::CHK_BYTES;
    use crate::{KeyPair, SecretKey};

    let loads = |sk: &SecretKey| {
        let raw = SecretKey::from_bytes(&sk.to_bytes()).is_ok();
        let boxed = sk
            .to_box(None)
            .unwrap()
            .into_unencrypted_secret_key()
            .is_ok();
        assert_eq!(raw, boxed);
        raw
    };

    let KeyPair { mut sk, .. } =
        KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    assert!(loads(&sk));
    sk.keynum_sk.chk[0] ^= 1;
    assert!(!loads(&sk));
    sk.keynum_sk.chk = [0; CHK_BYTES];
    assert!(loads(&sk));
    sk.keynum_sk.sk[40] ^= 1;
    assert!(!loads(&sk));

    let KeyPair { mut sk, .. } =
        KeyPair::generate_unencrypted_keypair(KeyAlgorithm::SlhDsa).unwrap();
    assert!(loads(&sk));
    sk.keynum_sk.chk[0] ^= 1;
    assert!(!loads(&sk));
    sk.keynum_sk.chk = [0; CHK_BYTES];
    assert!(!loads(&sk));
}

#[test]
fn secret_key_box_parsing() {
    use crate::{KeyPair, SecretKeyBox};

    let KeyPair { sk, .. } = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let sk_box = sk.to_box(None).unwrap();
    assert_eq!(format!("{sk_box:?}"), "SecretKeyBox(..)");
    let s = sk_box.into_string();
    assert!(SecretKeyBox::from_string(&s)
        .unwrap()
        .into_unencrypted_secret_key()
        .is_ok());

    let (comment, encoded) = s.split_once('\n').unwrap();
    let malformed = format!("{comment}\n!{}", &encoded[1..]);
    let too_long = format!("{comment}\nAAAA{encoded}");
    for s in [malformed, too_long] {
        assert!(SecretKeyBox::from_string(&s)
            .unwrap()
            .into_unencrypted_secret_key()
            .is_err());
    }
}

#[test]
fn keypair_generation() {
    use crate::constants::{SIGALG, SIGALG_SLHDSA};
    use crate::{ErrorKind, KeyPair, PublicKey, SecretKeyBox};

    assert_eq!(KeyAlgorithm::default(), KeyAlgorithm::SlhDsa);
    for (alg, sig_alg, suffix, comment) in [
        (
            KeyAlgorithm::SlhDsa,
            SIGALG_SLHDSA,
            ".minisig2",
            "rsign2 encrypted secret key",
        ),
        (
            KeyAlgorithm::Ed25519,
            SIGALG,
            ".minisig",
            "rsign encrypted secret key",
        ),
    ] {
        let KeyPair { pk, sk } =
            KeyPair::generate_encrypted_keypair(alg, Some("password".to_string())).unwrap();
        assert_eq!((pk.algorithm(), sk.algorithm()), (alg, alg));
        assert_eq!((pk.sig_alg, sk.sig_alg), (sig_alg, sig_alg));
        assert_eq!(alg.signature_suffix(), suffix);
        let err = PublicKey::from_secret_key(&sk).err().unwrap();
        assert!(matches!(err.kind(), ErrorKind::EncryptedKey));

        let sk_box = sk.to_box(None).unwrap().into_string();
        assert!(sk_box.starts_with(&format!("untrusted comment: {comment}\n")));
        let sk = SecretKeyBox::from_string(&sk_box)
            .unwrap()
            .into_secret_key(Some("password".to_string()))
            .unwrap();
        assert_eq!(PublicKey::from_secret_key(&sk).unwrap(), pk);
        assert_eq!(PublicKey::from_box(pk.to_box().unwrap()).unwrap(), pk);
        assert_eq!(PublicKey::from_base64(&pk.to_base64()).unwrap(), pk);

        let mut other = pk.clone();
        other.sig_alg = if sig_alg == SIGALG {
            SIGALG_SLHDSA
        } else {
            SIGALG
        };
        assert_ne!(other, pk);
    }

    let (mut pk_out, mut sk_out) = (vec![], vec![]);
    assert!(KeyPair::generate_and_write_encrypted_keypair(
        KeyAlgorithm::Ed25519,
        &mut pk_out,
        &mut sk_out,
        Some("a\nb"),
        Some("password".to_string()),
    )
    .is_err());
    assert!(pk_out.is_empty() && sk_out.is_empty());
}

#[test]
fn slh_dsa_known_answer() {
    use std::io::Cursor;

    use sha2::{Digest, Sha256};

    use crate::constants::*;
    use crate::crypto::slh_dsa;
    use crate::keynum::{KeynumPK, KeynumSK};
    use crate::{verify, PublicKey, SecretKey, SignatureBox};

    // The minizign test vector, cross-checked with OpenSSL, zig-slh-dsa and slh-dsa.h.
    let seed: [u8; SLHDSA_SEED_BYTES] = std::array::from_fn(|i| i as u8);
    let rnd: [u8; SLHDSA_RND_BYTES] = std::array::from_fn(|i| 0xa0 + i as u8);
    let keynum = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let (sk, pk) = slh_dsa::keypair(&seed);
    let pk = PublicKey {
        sig_alg: SIGALG_SLHDSA,
        keynum_pk: KeynumPK { keynum, pk },
    };
    let mut sk = SecretKey {
        sig_alg: SIGALG_SLHDSA,
        kdf_alg: KDF_NONE,
        chk_alg: CHK_ALG,
        kdf_salt: [0; KDF_SALTBYTES],
        kdf_opslimit_le: [0; 8],
        kdf_memlimit_le: [0; 8],
        keynum_sk: KeynumSK {
            keynum,
            sk,
            chk: [0; CHK_BYTES],
        },
    };
    sk.write_checksum();
    assert_eq!(
        pk.to_base64(),
        "U0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM"
    );
    assert_eq!(
        sk.to_base64(),
        "U0wAAEIyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASNFZ4mrze8AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVMAFHrgjr67KIrMIV0sKG8g5EBVthIlrQZbsiltdrWv9E="
    );

    let file = include_str!("testvectors/slh-dsa-sha2-128s.minisig");
    let signature_box = SignatureBox::from_string(file).unwrap();
    let trusted_comment = signature_box.trusted_comment().unwrap();
    assert_eq!(trusted_comment, "timestamp:1770197043\tfile:test\thashed");
    let mut message = Sha256::digest(b"test").to_vec();
    message.extend_from_slice(trusted_comment.as_bytes());
    let sig = slh_dsa::sign(&sk.keynum_sk.sk, &message, SLHDSA_CTX, Some(&rnd)).unwrap();
    assert_eq!(signature_box.signature.sig.as_slice(), &sig[..]);
    assert_eq!(signature_box.to_bytes(), file.as_bytes());

    verify(
        &pk,
        &signature_box,
        Cursor::new(b"test"),
        true,
        false,
        false,
    )
    .unwrap();
    assert!(verify(
        &pk,
        &signature_box,
        Cursor::new(b"Test"),
        true,
        false,
        false
    )
    .is_err());
}

struct Unreadable;

impl std::io::Read for Unreadable {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        panic!("the data was read");
    }
}

impl std::io::Seek for Unreadable {
    fn seek(&mut self, _pos: std::io::SeekFrom) -> std::io::Result<u64> {
        panic!("the data was read");
    }
}

// verify() must not seek unless `output` is set.
struct NotSeekable<'a>(std::io::Cursor<&'a [u8]>);

impl std::io::Read for NotSeekable<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl std::io::Seek for NotSeekable<'_> {
    fn seek(&mut self, _pos: std::io::SeekFrom) -> std::io::Result<u64> {
        Err(std::io::Error::other("not seekable"))
    }
}

#[test]
fn sign_verify_both_algorithms() {
    use std::io::Cursor;

    use crate::{
        sign, sign_with_prehasher, verify, verify_with_prehasher, KeyPair, PublicKey, SecretKey,
        SignatureBox,
    };

    for (alg, lines, default_comment) in [
        (KeyAlgorithm::SlhDsa, 3, "signature from rsign2 secret key"),
        (KeyAlgorithm::Ed25519, 4, "signature from rsign secret key"),
    ] {
        for password in ["password", ""] {
            let round_trip = |sk: SecretKey| {
                let bytes = sk.to_bytes();
                let sk = SecretKey::from_bytes(&bytes).unwrap();
                assert_eq!(sk.to_bytes(), bytes);
                sk
            };
            let KeyPair { pk, sk } =
                KeyPair::generate_encrypted_keypair(alg, Some(password.to_string())).unwrap();
            let sk = round_trip(sk);
            assert!(sk.is_encrypted());
            let sk = sk
                .to_box(None)
                .unwrap()
                .into_secret_key(Some(password.to_string()))
                .unwrap();
            let sk = round_trip(sk);
            assert!(!sk.is_encrypted());
            assert_eq!(PublicKey::from_bytes(&pk.to_bytes()).unwrap(), pk);
            assert_eq!(PublicKey::from_secret_key(&sk).unwrap(), pk);

            let data = b"some data";
            for with_pk in [None, Some(&pk)] {
                let signature_box =
                    sign(with_pk, &sk, Cursor::new(data), Some(" comment \t"), None).unwrap();
                assert_eq!(signature_box.algorithm(), alg);
                assert!(signature_box.is_prehashed());
                assert_eq!(signature_box.untrusted_comment().unwrap(), default_comment);
                let s = signature_box.into_string();
                assert_eq!(s.lines().count(), lines);
                let signature_box = SignatureBox::from_string(&s).unwrap();
                assert_eq!(signature_box.trusted_comment().unwrap(), " comment \t");
                let reader = NotSeekable(Cursor::new(&data[..]));
                verify(&pk, &signature_box, reader, true, false, false).unwrap();
                assert!(verify(
                    &pk,
                    &signature_box,
                    Cursor::new(b"other"),
                    true,
                    false,
                    false
                )
                .is_err());
                let mut prehasher = sk.prehasher();
                prehasher.update(data);
                let signature_box =
                    sign_with_prehasher(with_pk, &sk, prehasher, None, None).unwrap();
                let mut prehasher = pk.prehasher();
                prehasher.update(data);
                verify_with_prehasher(&pk, &signature_box, prehasher, true).unwrap();
            }
        }
    }
}

#[test]
fn cross_algorithm_rejection() {
    use std::io::Cursor;

    use crate::constants::{SIGALG, SIGALG_SLHDSA};
    use crate::{sign, sign_with_prehasher, verify, verify_with_prehasher, KeyPair};

    let KeyPair {
        pk: sl_pk,
        sk: sl_sk,
    } = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::SlhDsa).unwrap();
    let KeyPair {
        pk: ed_pk,
        sk: ed_sk,
    } = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();

    for (sk, sk_for_prehasher) in [(&ed_sk, &sl_sk), (&sl_sk, &ed_sk)] {
        let err =
            sign_with_prehasher(None, sk, sk_for_prehasher.prehasher(), None, None).unwrap_err();
        assert!(err.to_string().contains("but the secret key is"));
    }

    let mut sl_sig = sign(None, &sl_sk, Cursor::new(b"data"), None, None).unwrap();
    let mut ed_sig = sign(None, &ed_sk, Cursor::new(b"data"), None, None).unwrap();

    for (pk, pk_for_prehasher, sig) in [(&ed_pk, &sl_pk, &ed_sig), (&sl_pk, &ed_pk, &sl_sig)] {
        let err = verify_with_prehasher(pk, sig, pk_for_prehasher.prehasher(), false).unwrap_err();
        assert!(err.to_string().contains("but the public key is"));
    }

    sl_sig.signature.keynum = ed_pk.keynum_pk.keynum;
    ed_sig.signature.keynum = sl_pk.keynum_pk.keynum;
    for (pk, sig) in [(&ed_pk, &sl_sig), (&sl_pk, &ed_sig)] {
        let err = verify(pk, sig, Unreadable, true, false, false).unwrap_err();
        assert!(err.to_string().contains("but the public key is"));
    }
    assert!(verify(&sl_pk, &sl_sig, Unreadable, true, false, false).is_err());

    let mut same_bytes_other_alg = sl_pk.clone();
    same_bytes_other_alg.sig_alg = SIGALG;
    let mut other_keynum = sl_pk.clone();
    other_keynum.keynum_pk.keynum[0] ^= 1;
    let mut other_key = sl_pk.clone();
    other_key.keynum_pk.pk[0] ^= 1;
    for pk in [&ed_pk, &same_bytes_other_alg, &other_keynum, &other_key] {
        assert!(sign(Some(pk), &sl_sk, Unreadable, None, None).is_err());
    }

    let mut sk = sl_sk.clone();
    sk.sig_alg = SIGALG;
    assert_ne!(sk, sl_sk);
    sk.sig_alg = SIGALG_SLHDSA;
    assert_eq!(sk, sl_sk);
}

#[test]
fn verify_prehasher_reject_legacy() {
    use crate::{verify_with_prehasher, PublicKey, SignatureBox};

    let pk =
        PublicKey::from_base64("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3").unwrap();
    let signature_box = SignatureBox::from_string(
        "untrusted comment: signature from minisign secret key
RWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=
trusted comment: timestamp:1555779966\tfile:test
QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==",
    )
    .unwrap();
    assert!(!signature_box.is_prehashed());
    let mut prehasher = pk.prehasher();
    prehasher.update(b"test");
    let err = verify_with_prehasher(&pk, &signature_box, prehasher, false).unwrap_err();
    assert!(err
        .to_string()
        .contains("Legacy signatures are not accepted"));
}

#[test]
fn comment_handling() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, SignatureBox};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let signs = |trusted: &str, untrusted: &str| {
        sign(
            None,
            &sk,
            Cursor::new(b"data"),
            Some(trusted),
            Some(untrusted),
        )
        .is_ok()
    };
    assert!(signs("", ""));
    assert!(signs(&"t".repeat(8172), &"u".repeat(1002)));
    assert!(!signs(&"t".repeat(8173), "u"));
    assert!(!signs("t", &"u".repeat(1003)));
    for bad in ["a\nb", "a\rb", "a\u{7f}b", "a\u{85}b", "a\u{0}b"] {
        assert!(!signs(bad, "u"));
    }
    assert!(!signs("t", "a\nb"));
    assert!(!signs("t", "a\rb"));

    let KeyPair {
        pk: sl_pk,
        sk: sl_sk,
    } = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::SlhDsa).unwrap();
    for (pk, sk) in [(&pk, &sk), (&sl_pk, &sl_sk)] {
        let s = sign(None, sk, Cursor::new(b"data"), Some(""), None)
            .unwrap()
            .into_string();
        let signature_box = SignatureBox::from_string(&s).unwrap();
        assert_eq!(signature_box.trusted_comment().unwrap(), "");
        verify(pk, &signature_box, Cursor::new(b"data"), true, false, false).unwrap();

        let rest = s.split_once('\n').unwrap().1;
        for (len, ok) in [(1002, true), (1003, false)] {
            let long = format!("untrusted comment: {}\n{rest}", "u".repeat(len));
            assert_eq!(SignatureBox::from_string(&long).is_ok(), ok);
        }
        let lines: Vec<&str> = s.lines().collect();
        let with_trusted_comment = |comment: &str| {
            let mut lines = lines.clone();
            let line = format!("trusted comment: {comment}");
            lines[2] = &line;
            SignatureBox::from_string(&lines.join("\n"))
        };
        let tampered = with_trusted_comment("timestamp:0").unwrap();
        assert!(verify(pk, &tampered, Cursor::new(b"data"), true, false, false).is_err());
        assert!(with_trusted_comment(&"t".repeat(8172)).is_ok());
        assert!(with_trusted_comment(&"t".repeat(8173)).is_err());

        let crlf = SignatureBox::from_string(&s.replace('\n', "\r\n")).unwrap();
        verify(pk, &crlf, Cursor::new(b"data"), true, false, false).unwrap();
        assert!(SignatureBox::from_string(&s.replacen("signature from", "a\rb", 1)).is_err());

        let s = sign(None, sk, Cursor::new(b"data"), None, None)
            .unwrap()
            .into_string();
        let signature_box = SignatureBox::from_string(&format!("{s}extra line\n")).unwrap();
        verify(pk, &signature_box, Cursor::new(b"data"), true, false, false).unwrap();

        let tampered = s.replacen("trusted comment: timestamp", "trusted comment: \u{1b}", 1);
        assert!(SignatureBox::from_string(&tampered).is_err());
    }
}

#[test]
fn malformed_inputs() {
    use std::convert::TryFrom;
    use std::io::Cursor;
    use std::mem::discriminant;

    use ct_codecs::{Base64, Encoder};

    use crate::{
        sign, ErrorKind, KeyPair, PublicKey, PublicKeyBox, SecretKey, SignatureBones, SignatureBox,
    };

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let pk_bytes = pk.to_bytes();
    let sk_bytes = sk.to_bytes();
    assert!(PublicKey::from_bytes(&pk_bytes[..41]).is_err());
    assert!(PublicKey::from_bytes(&[&pk_bytes[..], &[0]].concat()).is_err());
    assert!(PublicKey::from_bytes(&[b"XX", &pk_bytes[2..]].concat()).is_err());
    assert!(PublicKey::from_bytes(&[b"ED", &pk_bytes[2..]].concat()).is_err());
    assert!(SecretKey::from_bytes(&sk_bytes[..157]).is_err());
    assert!(SecretKey::from_bytes(&[&sk_bytes[..], &[0]].concat()).is_err());
    assert!(SecretKey::from_bytes(&[b"XX", &sk_bytes[2..]].concat()).is_err());
    assert!(
        PublicKey::try_from(PublicKeyBox::from_string("untrusted comment: x\nRWQ").unwrap())
            .is_err()
    );
    let bad_key = format!("untrusted comment: x\n!{}", &pk.to_base64()[1..]);
    let err = PublicKey::try_from(PublicKeyBox::from_string(&bad_key).unwrap())
        .err()
        .unwrap();
    assert!(matches!(err.kind(), ErrorKind::Io));
    assert_eq!(
        err.to_string(),
        "Base64 conversion failed - was an actual public key given?: Invalid input for the given encoding"
    );
    assert!(SignatureBox::try_from("garbage".to_string()).is_err());

    let s = sign(None, &sk, Cursor::new(b"data"), None, None)
        .unwrap()
        .into_string();
    let lines: Vec<&str> = s.lines().collect();
    assert!(SignatureBox::from_string(&lines[..3].join("\n")).is_err());

    let KeyPair { sk: sl_sk, .. } =
        KeyPair::generate_unencrypted_keypair(KeyAlgorithm::SlhDsa).unwrap();
    let sl_sig = sign(None, &sl_sk, Cursor::new(b"data"), None, None).unwrap();
    let sl_text = sl_sig.to_string();
    let sl_lines: Vec<&str> = sl_text.lines().collect();

    // Like C minisign, a line too long for any signature fails before the tag is checked.
    let encoded = |bytes: &[u8]| Base64::encode_to_string(bytes).unwrap();
    let sl_bytes = sl_sig.signature.to_bytes();
    let unknown_tag = |len: usize| encoded(&[&b"XX"[..], &vec![0; len - 2]].concat());
    let length = "Invalid signature length, the signature may be truncated or corrupted";
    let global_length =
        "Invalid global signature length, the signature may be truncated or corrupted";
    let unsupported = "Unsupported signature algorithm";
    let bad_base64 = "Invalid input for the given encoding";
    let signature_cases = [
        (unknown_tag(sl_bytes.len() + 1), ErrorKind::Encoding, length),
        (unknown_tag(sl_bytes.len()), ErrorKind::Verify, unsupported),
        (unknown_tag(10), ErrorKind::Verify, unsupported),
        (unknown_tag(9), ErrorKind::Encoding, length),
        ("!!!!".to_string(), ErrorKind::Io, bad_base64),
        // The first problem wins: an invalid character, or a byte that doesn't fit.
        (
            format!("{}!", encoded(&[0; 7869])),
            ErrorKind::Encoding,
            length,
        ),
        (
            format!("{}!", encoded(&[0; 7866])),
            ErrorKind::Io,
            bad_base64,
        ),
    ];
    let global_sig_cases = [
        (encoded(&[0; 65]), ErrorKind::Encoding, global_length),
        (encoded(&[0; 63]), ErrorKind::Encoding, global_length),
        ("!!!!".to_string(), ErrorKind::Io, bad_base64),
        (
            format!("{}!", encoded(&[0; 66])),
            ErrorKind::Encoding,
            global_length,
        ),
        (format!("{}!", encoded(&[0; 63])), ErrorKind::Io, bad_base64),
    ];
    let cases = (signature_cases.iter().map(|case| (&sl_lines, 1, case)))
        .chain(global_sig_cases.iter().map(|case| (&lines, 3, case)));
    for (base, index, (line, kind, message)) in cases {
        let mut file = base.clone();
        file[index] = line;
        let err = SignatureBox::from_string(&file.join("\n")).err().unwrap();
        assert_eq!(discriminant(err.kind()), discriminant(kind));
        assert_eq!(err.to_string(), *message);
    }
    for bytes in [&sl_bytes[..], &sl_bytes[..SignatureBones::BYTES]] {
        let err = SignatureBones::from_bytes(bytes).err().unwrap();
        assert!(matches!(err.kind(), ErrorKind::Verify));
        assert!(err.to_string().contains("SignatureBox"));
    }
    assert!(SignatureBones::try_from(sl_sig).is_err());
}

#[test]
fn scrypt_memlimit_bounds() {
    use crate::constants::MEMLIMIT_MAX;
    use crate::helpers::store_u64_le;
    use crate::{ErrorKind, KeyPair};

    let KeyPair { mut sk, .. } =
        KeyPair::generate_encrypted_keypair(KeyAlgorithm::Ed25519, Some("password".to_string()))
            .unwrap();
    for memlimit in [0, 1023, MEMLIMIT_MAX as u64 + 1, u64::MAX] {
        sk.kdf_memlimit_le = store_u64_le(memlimit);
        let err = sk
            .to_box(None)
            .unwrap()
            .into_secret_key(Some("password".to_string()))
            .unwrap_err();
        assert!(matches!(err.kind(), ErrorKind::KDF));
    }
}

#[test]
fn verify_output() {
    use std::io::{Cursor, Write};
    use std::process::Command;

    use crate::{sign, verify, KeyPair, SignatureBox};

    // Large enough to take several reads, and never contains the 0xff separator.
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();

    // libtest doesn't capture what verify() prints, so this test reruns itself in a child process.
    if std::env::var_os("MINISIGN_TEST_OUTPUT").is_some() {
        let separate = || {
            let mut stdout = std::io::stdout();
            stdout.write_all(&[0xff]).unwrap();
            stdout.flush().unwrap();
        };
        for alg in [KeyAlgorithm::SlhDsa, KeyAlgorithm::Ed25519] {
            let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair(alg).unwrap();
            let signature_box =
                sign(None, &sk, Cursor::new(&data), Some("output test"), None).unwrap();

            separate();
            let prefix = b"UNSIGNED PREFIX\n";
            let mut reader = Cursor::new([&prefix[..], &data].concat());
            reader.set_position(prefix.len() as u64);
            verify(&pk, &signature_box, reader, false, true, false).unwrap();

            separate();
            let tampered = Cursor::new(&b"TAMPERED PAYLOAD"[..]);
            assert!(verify(&pk, &signature_box, tampered, false, true, false).is_err());

            separate();
            let forged = signature_box
                .to_string()
                .replace("trusted comment: output test", "trusted comment: forged");
            let forged = SignatureBox::from_string(&forged).unwrap();
            assert!(verify(&pk, &forged, Cursor::new(&data), false, true, false).is_err());
        }
        separate();
        return;
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::verify_output",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("MINISIGN_TEST_OUTPUT", "1")
        .output()
        .unwrap();
    assert!(child.status.success());
    let printed: Vec<&[u8]> = child.stdout.split(|&b| b == 0xff).collect();
    // libtest's header, three cases per algorithm, then libtest's report.
    assert_eq!(printed.len(), 8);
    for alg in 0..2 {
        assert_eq!(printed[1 + 3 * alg], &data[..]);
        assert!(printed[2 + 3 * alg].is_empty());
        assert!(printed[3 + 3 * alg].is_empty());
    }
    let stderr = String::from_utf8(child.stderr).unwrap();
    assert_eq!(stderr.matches("Trusted comment: output test\n").count(), 2);
}

#[test]
fn raw_unencrypted_keypair() {
    use crate::{KeyPair, PublicKey, SecretKey};

    for alg in [KeyAlgorithm::SlhDsa, KeyAlgorithm::Ed25519] {
        let (mut pk_out, mut sk_out) = (vec![], vec![]);
        let KeyPair { pk, sk } =
            KeyPair::generate_and_write_unencrypted_keypair(alg, &mut pk_out, &mut sk_out).unwrap();
        let loaded_pk = PublicKey::from_bytes(&pk_out).unwrap();
        let loaded_sk = SecretKey::from_bytes(&sk_out).unwrap();
        assert_eq!((loaded_pk.algorithm(), loaded_sk.algorithm()), (alg, alg));
        assert_eq!(PublicKey::from_secret_key(&loaded_sk).unwrap(), loaded_pk);
        assert_eq!((loaded_pk, loaded_sk.to_bytes()), (pk, sk.to_bytes()));
    }
}

#[test]
fn corrupted_encrypted_key() {
    use crate::{ErrorKind, KeyPair};

    let password = || Some("password".to_string());
    let KeyPair { sk, .. } =
        KeyPair::generate_encrypted_keypair(KeyAlgorithm::Ed25519, password()).unwrap();
    let mut sk = sk
        .to_box(None)
        .unwrap()
        .into_secret_key(password())
        .unwrap();
    sk.keynum_sk.sk[63] ^= 1;
    // With a matching checksum, the password looks right.
    sk.write_checksum();
    let sk_box = sk.encrypt(b"password").unwrap().to_box(None).unwrap();

    let err = sk_box.clone().into_secret_key(password()).unwrap_err();
    assert_eq!(err.to_string(), "Corrupted key");
    assert!(matches!(err.kind(), ErrorKind::Verify));
    let err = sk_box
        .into_secret_key(Some("wrong".to_string()))
        .unwrap_err();
    assert_eq!(err.to_string(), "Wrong password for that key");
    assert!(matches!(err.kind(), ErrorKind::Verify));
}
