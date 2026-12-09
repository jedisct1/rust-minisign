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
fn pk_key_struct_conversion() {
    use crate::{KeyPair, PublicKey};

    let KeyPair { pk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
    assert_eq!(pk, PublicKey::from_bytes(&pk.to_bytes()).unwrap());
}

#[test]
fn sk_key_struct_conversion() {
    use crate::{KeyPair, SecretKey};

    let KeyPair { sk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
    assert_eq!(sk, SecretKey::from_bytes(&sk.to_bytes()).unwrap());
}

#[test]
fn xor_keynum() {
    use getrandom::fill as getrandom;

    use crate::KeyPair;

    let KeyPair { mut sk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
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
fn public_key_regenerate() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, PublicKey};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
    let pk_regen = PublicKey::from_secret_key(&sk).unwrap();
    assert!(pk_regen.to_base64() == pk.to_base64());

    let data = b"test";
    let sb = sign(None, &sk, Cursor::new(data), None, None).unwrap();
    assert!(verify(&pk_regen, &sb, Cursor::new(data), true, false, false).is_ok());
}

#[test]
fn signature() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
    let data = b"test";
    let signature_box = sign(None, &sk, Cursor::new(data), None, None).unwrap();
    verify(&pk, &signature_box, Cursor::new(data), true, false, false).unwrap();
    let data = b"test2";
    assert!(verify(&pk, &signature_box, Cursor::new(data), true, false, false).is_err());
}

#[test]
fn encrypted_key_signing_fails() {
    use std::io::Cursor;

    use crate::{sign, ErrorKind, KeyPair};

    let KeyPair { sk, .. } =
        KeyPair::generate_encrypted_keypair(Some("password".to_string())).unwrap();
    let data = b"test";
    let result = sign(None, &sk, Cursor::new(data), None, None);

    assert!(result.is_err());
    if let Err(err) = result {
        // Check that we get the specific EncryptedKey error
        match err.kind() {
            ErrorKind::EncryptedKey => {
                // This is expected - we should get an EncryptedKey error
            }
            _ => panic!("Expected EncryptedKey error, got: {:?}", err.kind()),
        }
    }
}

#[test]
fn is_encrypted_detection() {
    use crate::KeyPair;

    let KeyPair {
        sk: unencrypted_sk, ..
    } = KeyPair::generate_unencrypted_keypair().unwrap();
    assert!(!unencrypted_sk.is_encrypted());

    let KeyPair {
        sk: encrypted_sk, ..
    } = KeyPair::generate_encrypted_keypair(Some("password".to_string())).unwrap();
    assert!(encrypted_sk.is_encrypted());
}

#[test]
fn decrypt_key_process() {
    use crate::{KeyPair, SecretKeyBox};

    // Generate encrypted keypair
    let KeyPair {
        sk: encrypted_sk, ..
    } = KeyPair::generate_encrypted_keypair(Some("password".to_string())).unwrap();
    assert!(
        encrypted_sk.is_encrypted(),
        "Generated key should be encrypted"
    );

    // Convert to box
    let sk_box_str = encrypted_sk.to_box(None).unwrap().to_string();
    let sk_box = SecretKeyBox::from_string(&sk_box_str).unwrap();

    // Decrypt the key
    let decrypted_sk = sk_box
        .into_secret_key(Some("password".to_string()))
        .unwrap();
    assert!(
        !decrypted_sk.is_encrypted(),
        "Decrypted key should not be encrypted"
    );
}

#[test]
fn signature_bones() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, SignatureBones};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
    let data = b"test";
    let signature_box = sign(None, &sk, Cursor::new(data), None, None).unwrap();
    let signature_bones: SignatureBones = signature_box.into();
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
    use crate::{KeyPair, SecretKey};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
    _ = pk;
    let sk_box = sk.to_box(None).unwrap();
    let sk2 = SecretKey::from_box(sk_box.clone(), Some("".to_string()));
    assert!(sk2.is_err());
    SecretKey::from_unencrypted_box(sk_box).unwrap();
}

#[test]
fn unencrypted_key_sign_verify_roundtrip() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, SecretKey};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
    let sk_box = sk.to_box(None).unwrap();
    let sk = SecretKey::from_unencrypted_box(sk_box).unwrap();

    let data = b"test";
    let signature_box = sign(None, &sk, Cursor::new(data), None, None).unwrap();
    verify(&pk, &signature_box, Cursor::new(data), true, false, false).unwrap();
}

#[test]
fn empty_password_key_sign_verify_roundtrip() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, SecretKeyBox};

    let KeyPair { pk, sk } = KeyPair::generate_encrypted_keypair(Some("".to_string())).unwrap();
    assert!(sk.is_encrypted());

    let sk_box_str = sk.to_box(None).unwrap().to_string();
    let sk_box = SecretKeyBox::from_string(&sk_box_str).unwrap();
    let sk = sk_box.into_secret_key(Some("".to_string())).unwrap();
    assert!(!sk.is_encrypted());

    let data = b"test";
    let signature_box = sign(None, &sk, Cursor::new(data), None, None).unwrap();
    verify(&pk, &signature_box, Cursor::new(data), true, false, false).unwrap();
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
fn scrypt_memlimit_bounds() {
    use crate::constants::MEMLIMIT_MAX;
    use crate::helpers::store_u64_le;
    use crate::{ErrorKind, KeyPair};

    let KeyPair { mut sk, .. } =
        KeyPair::generate_encrypted_keypair(Some("password".to_string())).unwrap();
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
fn decrypted_key_consistency() {
    use crate::constants::KDF_ALG;
    use crate::{KeyPair, SecretKey};

    let KeyPair { mut sk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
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

    let KeyPair { mut sk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
    assert!(loads(&sk));
    sk.keynum_sk.chk[0] ^= 1;
    assert!(!loads(&sk));
    sk.keynum_sk.chk = [0; CHK_BYTES];
    assert!(loads(&sk));
    sk.keynum_sk.sk[40] ^= 1;
    assert!(!loads(&sk));
}

#[test]
fn secret_key_box_parsing() {
    use crate::{KeyPair, SecretKeyBox};

    let KeyPair { sk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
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
fn corrupted_encrypted_key() {
    use crate::{ErrorKind, KeyPair};

    let password = || Some("password".to_string());
    let KeyPair { sk, .. } = KeyPair::generate_encrypted_keypair(password()).unwrap();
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

#[test]
fn malformed_keys() {
    use crate::{ErrorKind, KeyPair, PublicKey, PublicKeyBox, SecretKey};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
    let pk_bytes = pk.to_bytes();
    let sk_bytes = sk.to_bytes();
    assert!(PublicKey::from_bytes(&pk_bytes[..41]).is_err());
    assert!(PublicKey::from_bytes(&[&pk_bytes[..], &[0]].concat()).is_err());
    assert!(PublicKey::from_bytes(&[b"XX", &pk_bytes[2..]].concat()).is_err());
    assert!(PublicKey::from_bytes(&[b"ED", &pk_bytes[2..]].concat()).is_err());
    assert!(SecretKey::from_bytes(&sk_bytes[..157]).is_err());
    assert!(SecretKey::from_bytes(&[&sk_bytes[..], &[0]].concat()).is_err());
    assert!(SecretKey::from_bytes(&[b"XX", &sk_bytes[2..]].concat()).is_err());
    let bad_key = format!("untrusted comment: x\n!{}", &pk.to_base64()[1..]);
    let err = PublicKey::from_box(PublicKeyBox::from_string(&bad_key).unwrap())
        .err()
        .unwrap();
    assert!(matches!(err.kind(), ErrorKind::Io));
    assert_eq!(
        err.to_string(),
        "Base64 conversion failed - was an actual public key given?: Invalid input for the given encoding"
    );
}

#[test]
fn fallible_box_conversions() {
    use std::convert::TryFrom;

    use crate::{PublicKey, PublicKeyBox, SignatureBox};

    assert!(
        PublicKey::try_from(PublicKeyBox::from_string("untrusted comment: x\nRWQ").unwrap())
            .is_err()
    );
    assert!(SignatureBox::try_from("garbage".to_string()).is_err());
}

#[test]
fn comment_handling() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, SignatureBox};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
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

    let (pk, sk) = (&pk, &sk);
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

#[test]
fn keypair_comment_validation() {
    use crate::KeyPair;

    let (mut pk_out, mut sk_out) = (vec![], vec![]);
    assert!(KeyPair::generate_and_write_encrypted_keypair(
        &mut pk_out,
        &mut sk_out,
        Some("a\nb"),
        Some("password".to_string()),
    )
    .is_err());
    assert!(pk_out.is_empty() && sk_out.is_empty());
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

#[test]
fn sign_checks_the_public_key() {
    use std::io::Cursor;

    use crate::{sign, KeyPair};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
    assert!(sign(Some(&pk), &sk, Cursor::new(b"data"), None, None).is_ok());

    let KeyPair { pk: other_pk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
    let mut other_keynum = pk.clone();
    other_keynum.keynum_pk.keynum[0] ^= 1;
    let mut other_key = pk.clone();
    other_key.keynum_pk.pk[0] ^= 1;
    for pk in [&other_pk, &other_keynum, &other_key] {
        assert!(sign(Some(pk), &sk, Unreadable, None, None).is_err());
    }
}

#[test]
fn verify_checks_the_key_id_first() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair};

    let KeyPair { sk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
    let KeyPair { pk: other_pk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
    let signature_box = sign(None, &sk, Cursor::new(b"data"), None, None).unwrap();
    assert!(verify(&other_pk, &signature_box, Unreadable, true, false, false).is_err());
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
        let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
        let signature_box = sign(None, &sk, Cursor::new(&data), Some("output test"), None).unwrap();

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
    // libtest's header, three cases, then libtest's report.
    assert_eq!(printed.len(), 5);
    assert_eq!(printed[1], &data[..]);
    assert!(printed[2].is_empty());
    assert!(printed[3].is_empty());
    let stderr = String::from_utf8(child.stderr).unwrap();
    assert_eq!(stderr.matches("Trusted comment: output test\n").count(), 1);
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
fn trusted_comment_is_kept_verbatim() {
    use std::io::Cursor;

    use crate::{sign, verify, KeyPair, SignatureBox};

    let KeyPair { pk, sk } = KeyPair::generate_unencrypted_keypair().unwrap();
    let s = sign(None, &sk, Cursor::new(b"data"), Some(" comment \t"), None)
        .unwrap()
        .into_string();
    let signature_box = SignatureBox::from_string(&s).unwrap();
    assert_eq!(signature_box.trusted_comment().unwrap(), " comment \t");
    verify(
        &pk,
        &signature_box,
        Cursor::new(b"data"),
        true,
        false,
        false,
    )
    .unwrap();
}

#[test]
fn malformed_signatures() {
    use std::io::Cursor;
    use std::mem::discriminant;

    use ct_codecs::{Base64, Encoder};

    use crate::{sign, ErrorKind, KeyPair, SignatureBox};

    let KeyPair { sk, .. } = KeyPair::generate_unencrypted_keypair().unwrap();
    let s = sign(None, &sk, Cursor::new(b"data"), None, None)
        .unwrap()
        .into_string();
    let lines: Vec<&str> = s.lines().collect();
    assert!(SignatureBox::from_string(&lines[..3].join("\n")).is_err());

    // Like C minisign, a line too long for any signature fails before the tag is checked.
    let encoded = |bytes: &[u8]| Base64::encode_to_string(bytes).unwrap();
    let unknown_tag = |len: usize| encoded(&[&b"XX"[..], &vec![0; len - 2]].concat());
    let length = "Invalid signature length, the signature may be truncated or corrupted";
    let global_length =
        "Invalid global signature length, the signature may be truncated or corrupted";
    let unsupported = "Unsupported signature algorithm";
    let bad_base64 = "Invalid input for the given encoding";
    let cases = [
        (1, unknown_tag(75), ErrorKind::Encoding, length),
        (1, unknown_tag(74), ErrorKind::Verify, unsupported),
        (1, unknown_tag(10), ErrorKind::Verify, unsupported),
        (1, unknown_tag(9), ErrorKind::Encoding, length),
        (1, "!!!!".to_string(), ErrorKind::Io, bad_base64),
        // The first problem wins: an invalid character, or a byte that doesn't fit.
        (
            1,
            format!("{}!", encoded(&[0; 77])),
            ErrorKind::Encoding,
            length,
        ),
        (
            1,
            format!("{}!", encoded(&[0; 74])),
            ErrorKind::Io,
            bad_base64,
        ),
        (3, encoded(&[0; 65]), ErrorKind::Encoding, global_length),
        (3, encoded(&[0; 63]), ErrorKind::Encoding, global_length),
        (3, "!!!!".to_string(), ErrorKind::Io, bad_base64),
        (
            3,
            format!("{}!", encoded(&[0; 66])),
            ErrorKind::Encoding,
            global_length,
        ),
        (
            3,
            format!("{}!", encoded(&[0; 63])),
            ErrorKind::Io,
            bad_base64,
        ),
    ];
    for (index, line, kind, message) in cases.iter() {
        let mut file = lines.clone();
        file[*index] = line;
        let err = SignatureBox::from_string(&file.join("\n")).err().unwrap();
        assert_eq!(discriminant(err.kind()), discriminant(kind));
        assert_eq!(err.to_string(), *message);
    }
}
