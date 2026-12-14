use crate::{
    constants::ML_DSA_65_TAG,
    crypto_tools::{message_digest::MessageDigest, rng},
    sdk::{
        api::{BytesVec, TofnFatal, TofnResult},
        key::SecretRecoveryKey,
    },
};
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use rand::RngCore;
use zeroize::Zeroize;

/// Byte length of a FIPS 204 encoded ML-DSA-65 verifying key.
pub const PUBLIC_KEY_LENGTH: usize = 1952;

/// Byte length of a FIPS 204 encoded ML-DSA-65 signature.
pub const SIGNATURE_LENGTH: usize = 3309;

pub struct KeyPair(PqdsaKeyPair);

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("encoded_verifying_key", &self.encoded_verifying_key())
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    pub fn encoded_verifying_key(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        let mut encoded_verifying_key = [0; PUBLIC_KEY_LENGTH];
        // The length is checked when the KeyPair is created.
        encoded_verifying_key.copy_from_slice(self.0.public_key().as_ref());
        encoded_verifying_key
    }
}

/// ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6) on a 32-byte seed drawn from the RNG.
/// Unlike [crate::ed25519::keygen], the RNG is not handed to the crypto library, which only
/// takes the seed itself.
pub fn keygen(
    secret_recovery_key: &SecretRecoveryKey,
    session_nonce: &[u8],
) -> TofnResult<KeyPair> {
    let mut rng = rng::rng_seed_signing_key(
        ML_DSA_65_TAG,
        KEYGEN_TAG,
        secret_recovery_key,
        session_nonce,
    )?;

    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let signing_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed);
    seed.zeroize();

    key_pair(signing_key.map_err(|_| TofnFatal)?)
}

fn key_pair(signing_key: PqdsaKeyPair) -> TofnResult<KeyPair> {
    if signing_key.public_key().as_ref().len() != PUBLIC_KEY_LENGTH {
        return Err(TofnFatal);
    }

    Ok(KeyPair(signing_key))
}

/// Returns a ML-DSA-65 signature: pure ML-DSA (not HashML-DSA) with an empty context string,
/// using the hedged (randomized) variant of ML-DSA.Sign, so signing the same message twice gives
/// two different valid signatures.
/// The signature is encoded raw as a [SIGNATURE_LENGTH]-byte array as per [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)
pub fn sign(signing_key: &KeyPair, message_digest: &MessageDigest) -> TofnResult<BytesVec> {
    let mut signature = vec![0; SIGNATURE_LENGTH];

    signing_key
        .0
        .sign(message_digest.as_ref(), &mut signature)
        .map_err(|_| TofnFatal)?;

    Ok(signature)
}

pub fn verify(
    encoded_verifying_key: &[u8; PUBLIC_KEY_LENGTH],
    message_digest: &MessageDigest,
    encoded_signature: &[u8],
) -> TofnResult<bool> {
    let verifying_key = UnparsedPublicKey::new(&ML_DSA_65, encoded_verifying_key);

    if encoded_signature.len() != SIGNATURE_LENGTH {
        return Err(TofnFatal);
    }

    Ok(verifying_key
        .verify(message_digest.as_ref(), encoded_signature)
        .is_ok())
}

/// Domain separation for seeding the RNG
const KEYGEN_TAG: u8 = 0x00;

#[cfg(test)]
mod tests {
    use super::{key_pair, keygen, sign, verify};
    use crate::sdk::key::{dummy_secret_recovery_key, SecretRecoveryKey};
    use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};

    #[test]
    fn keygen_sign_decode_verify() {
        let message_digest = [42; 32].into();

        let key_pair = keygen(&dummy_secret_recovery_key(42), b"tofn nonce").unwrap();
        let mut encoded_signature = sign(&key_pair, &message_digest).unwrap();

        // Correct signature should verify
        let success = verify(
            &key_pair.encoded_verifying_key(),
            &message_digest,
            &encoded_signature,
        )
        .unwrap();

        assert!(success);

        // Signing is hedged: signing again gives another signature, which verifies too.
        let other_signature = sign(&key_pair, &message_digest).unwrap();
        assert_ne!(encoded_signature, other_signature);
        assert!(verify(
            &key_pair.encoded_verifying_key(),
            &message_digest,
            &other_signature
        )
        .unwrap());

        // Tamper with the signature, it should no longer verify.
        *encoded_signature.last_mut().unwrap() += 1;

        let success = verify(
            &key_pair.encoded_verifying_key(),
            &message_digest,
            &encoded_signature,
        )
        .unwrap();

        assert!(!success);
    }

    #[test]
    fn debug_redacts_signing_key() {
        let key_pair = keygen(&dummy_secret_recovery_key(42), b"tofn nonce").unwrap();

        assert_eq!(
            format!("{key_pair:?}"),
            format!(
                "KeyPair {{ encoded_verifying_key: {:?}, .. }}",
                key_pair.encoded_verifying_key()
            )
        );
    }

    /// The same session nonce must give unrelated keys for different schemes.
    #[test]
    fn keygen_domain_separation() {
        use crate::crypto_tools::rng::rng_seed_signing_key;
        use rand::RngCore;

        let secret_recovery_key = dummy_secret_recovery_key(42);
        let encoded_verifying_key = keygen(&secret_recovery_key, b"tofn nonce")
            .unwrap()
            .encoded_verifying_key();

        for other_tag in [0x00, 0x01] {
            let mut other_seed = [0u8; 32];
            rng_seed_signing_key(other_tag, 0x00, &secret_recovery_key, b"tofn nonce")
                .unwrap()
                .fill_bytes(&mut other_seed);
            let other_key_pair =
                key_pair(PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &other_seed).unwrap())
                    .unwrap();

            assert_ne!(
                encoded_verifying_key,
                other_key_pair.encoded_verifying_key()
            );
        }
    }

    /// Interop vector made with Go's `crypto/mldsa` (see `generator` in the file), which axelar-core
    /// also checks: KeyGen_internal(seed) must give exactly `public_key`, `signature` over
    /// `payload_hash` must verify, and a signature made here must verify under `public_key`.
    #[test]
    fn go_crypto_mldsa_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("testdata/mldsa65_vector.json")).unwrap();
        let field = |name: &str| hex::decode(vector[name].as_str().unwrap()).unwrap();

        let keypair =
            key_pair(PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &field("seed")).unwrap()).unwrap();
        let public_key = field("public_key");
        let message_digest: [u8; 32] = field("payload_hash").try_into().unwrap();

        assert_eq!(keypair.encoded_verifying_key().to_vec(), public_key);

        for signature in [
            field("signature"),
            sign(&keypair, &message_digest.into()).unwrap(),
        ] {
            let success = verify(
                &keypair.encoded_verifying_key(),
                &message_digest.into(),
                &signature,
            )
            .unwrap();
            assert!(success);
        }
    }

    /// Check keygen outputs against golden files to catch regressions (such as on updating deps).
    /// Signatures are hedged, so they are checked to verify rather than against the golden file.
    /// The golden public keys were reproduced independently with Go's `crypto/mldsa`, from the seed
    /// HMAC-SHA256(secret_recovery_key, ML_DSA_65_TAG || KEYGEN_TAG || session_nonce) fed to ChaCha20,
    /// and Go's `mldsa.Verify` with an empty context accepted signatures made here.
    #[test]
    fn keygen_sign_known_vectors() {
        struct TestCase {
            secret_recovery_key: SecretRecoveryKey,
            session_nonce: Vec<u8>,
            message_digest: [u8; 32],
        }

        let test_cases = vec![
            TestCase {
                secret_recovery_key: SecretRecoveryKey([0; 64]),
                session_nonce: vec![0; 4],
                message_digest: [42; 32],
            },
            TestCase {
                secret_recovery_key: SecretRecoveryKey([0xff; 64]),
                session_nonce: vec![0xff; 32],
                message_digest: [0xff; 32],
            },
        ];

        let expected_outputs: Vec<Vec<_>> = test_cases
            .into_iter()
            .map(|test_case| {
                let keypair =
                    keygen(&test_case.secret_recovery_key, &test_case.session_nonce).unwrap();
                let encoded_verifying_key = keypair.encoded_verifying_key().to_vec();

                let signature = sign(&keypair, &test_case.message_digest.into()).unwrap();

                let success = verify(
                    &keypair.encoded_verifying_key(),
                    &test_case.message_digest.into(),
                    &signature,
                )
                .unwrap();
                assert!(success);

                [encoded_verifying_key]
                    .into_iter()
                    .map(hex::encode)
                    .collect()
            })
            .collect();

        goldie::assert_json!(expected_outputs);
    }
}
