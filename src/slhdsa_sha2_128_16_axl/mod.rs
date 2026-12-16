//! SLH-DSA-SHA2-128-16-AXL: [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) SLH-DSA (SHA2 functions
//! at security category 1) with a limited-signature parameter set in the style of
//! [NIST SP 800-230 ipd](https://doi.org/10.6028/NIST.SP.800-230.ipd):
//! n = 16, h = 22, d = 1, a = 14, k = 9, lg_w = 2, m = 19. **It is not a NIST parameter set:**
//! the `-AXL` suffix keeps the name SLH-DSA-SHA2-128-16 free for a set NIST may define.
//! It gives 129.5 bits of security (the FORS bound of SP 800-230, Section 3) for up to 2^16
//! signatures, with 32-byte public keys and 3,616-byte signatures.
//!
//! **A key must not make more than [MAX_SIGNATURES] signatures.** This module is stateless, so the
//! caller (tofnd) has to count them.
//!
//! The hypertree is a single XMSS tree of 2^22 leaves, so key generation computes all of it
//! (~10^9 SHA-256 compressions, about 11 s on 16 cores). [KeyPair] keeps that tree
//! ([TREE_CACHE_LENGTH] bytes of leaves, 128 MiB in memory with the inner nodes) so that signing
//! only computes the 9 FORS trees of 2^14 leaves (milliseconds). Callers that re-derive the same
//! key should store [KeyPair::encoded_tree_cache] and use [keygen_with_tree_cache], which rebuilds
//! the key in a fraction of a second.
use crate::{
    constants::SLH_DSA_SHA2_128_16_AXL_TAG,
    crypto_tools::{message_digest::MessageDigest, rng},
    sdk::{
        api::{BytesVec, TofnFatal, TofnResult},
        key::SecretRecoveryKey,
    },
};
use rand::RngCore;
use slh_dsa::{
    signature::{Keypair as _, Verifier as _},
    Sha2_128_16Axl, Signature, SigningKey, VerifyingKey, XmssTreeCache,
};
use std::fmt;
use tracing::error;
use zeroize::Zeroize;

/// Byte length of an encoded verifying key: `PK.seed || PK.root`
pub const PUBLIC_KEY_LENGTH: usize = 32;

/// Byte length of an encoded signature
pub const SIGNATURE_LENGTH: usize = 3616;

/// Most signatures a key may make at 129.5 bits of security
pub const MAX_SIGNATURES: u64 = 1 << 16;

/// Byte length of [KeyPair::encoded_tree_cache]: the 2^22 leaves of the XMSS tree
pub const TREE_CACHE_LENGTH: usize = XmssTreeCache::<Sha2_128_16Axl>::LEAVES_LEN;

/// Byte length of each of `SK.seed`, `SK.prf` and `PK.seed`
const N: usize = 16;

pub struct KeyPair {
    signing_key: SigningKey<Sha2_128_16Axl>,
    tree_cache: XmssTreeCache<Sha2_128_16Axl>,
}

/// Prints only the verifying key: [SigningKey]'s own `Debug` would print the secret seeds.
impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("encoded_verifying_key", &self.encoded_verifying_key())
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    pub fn encoded_verifying_key(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        let mut encoded_verifying_key = [0; PUBLIC_KEY_LENGTH];
        encoded_verifying_key.copy_from_slice(&self.signing_key.verifying_key().to_bytes());
        encoded_verifying_key
    }

    /// The leaves of the key's XMSS tree, for [keygen_with_tree_cache].
    /// They are public data (any of them can appear in a signature), not secret key material.
    pub fn encoded_tree_cache(&self) -> Vec<u8> {
        self.tree_cache.leaves_to_vec()
    }
}

/// `SK.seed || SK.prf || PK.seed`, 48 bytes drawn from the same RNG as the other schemes,
/// with tag [SLH_DSA_SHA2_128_16_AXL_TAG]. The caller must zeroize it.
fn seeds(secret_recovery_key: &SecretRecoveryKey, session_nonce: &[u8]) -> TofnResult<[u8; 3 * N]> {
    let mut rng = rng::rng_seed_signing_key(
        SLH_DSA_SHA2_128_16_AXL_TAG,
        KEYGEN_TAG,
        secret_recovery_key,
        session_nonce,
    )?;

    let mut seeds = [0u8; 3 * N];
    rng.fill_bytes(&mut seeds);
    Ok(seeds)
}

/// `PK.seed`: the first half of the verifying key that [keygen] gives, without computing the XMSS
/// tree. It identifies the key (e.g. to name its stored tree cache); it is public, not secret.
pub fn public_key_seed(
    secret_recovery_key: &SecretRecoveryKey,
    session_nonce: &[u8],
) -> TofnResult<[u8; N]> {
    let mut seeds = seeds(secret_recovery_key, session_nonce)?;
    let mut pk_seed = [0u8; N];
    pk_seed.copy_from_slice(&seeds[2 * N..]);
    seeds.zeroize();
    Ok(pk_seed)
}

/// slh_keygen_internal (FIPS 205, Algorithm 18) on the seeds from [seeds].
/// Computes the whole XMSS tree, on all cores.
pub fn keygen(
    secret_recovery_key: &SecretRecoveryKey,
    session_nonce: &[u8],
) -> TofnResult<KeyPair> {
    let mut seeds = seeds(secret_recovery_key, session_nonce)?;
    let (signing_key, tree_cache) =
        SigningKey::slh_keygen_internal_with_cache(&seeds[..N], &seeds[N..2 * N], &seeds[2 * N..]);
    seeds.zeroize();

    Ok(KeyPair {
        signing_key,
        tree_cache,
    })
}

/// Same as [keygen], but takes the XMSS tree from `encoded_tree_cache` (as returned by
/// [KeyPair::encoded_tree_cache]) instead of computing it.
///
/// Fails unless the resulting key is `encoded_verifying_key`, i.e. if the cache is corrupted or
/// belongs to another key, or if `secret_recovery_key` and `session_nonce` don't give that key.
pub fn keygen_with_tree_cache(
    secret_recovery_key: &SecretRecoveryKey,
    session_nonce: &[u8],
    encoded_verifying_key: &[u8; PUBLIC_KEY_LENGTH],
    encoded_tree_cache: &[u8],
) -> TofnResult<KeyPair> {
    // SK.seed || SK.prf || PK.seed || PK.root, with PK.root from the expected verifying key
    let mut encoded_signing_key = [0u8; 4 * N];
    let mut seeds = seeds(secret_recovery_key, session_nonce)?;
    encoded_signing_key[..3 * N].copy_from_slice(&seeds);
    seeds.zeroize();
    encoded_signing_key[3 * N..].copy_from_slice(&encoded_verifying_key[N..]);

    let signing_key = SigningKey::<Sha2_128_16Axl>::try_from(&encoded_signing_key[..]);
    encoded_signing_key.zeroize();
    let signing_key = signing_key.map_err(|_| TofnFatal)?;

    if signing_key.verifying_key().to_bytes().as_slice() != encoded_verifying_key {
        error!("SLH-DSA seeds don't match the key");
        return Err(TofnFatal);
    }

    // Checks that the leaves hash up to PK.root.
    let tree_cache = signing_key
        .xmss_tree_cache_from_leaves(encoded_tree_cache)
        .map_err(|_| {
            error!("SLH-DSA tree cache doesn't match the key");
            TofnFatal
        })?;

    Ok(KeyPair {
        signing_key,
        tree_cache,
    })
}

/// Returns an SLH-DSA-SHA2-128-16-AXL signature: pure SLH-DSA (not HashSLH-DSA) with an empty context
/// string, hedged with `opt_rand` from the OS RNG, so signing the same message twice gives two
/// different valid signatures. The signature is encoded raw as a [SIGNATURE_LENGTH]-byte array as
/// per FIPS 205.
///
/// The signature is verified before it is returned, as a check of the cached tree.
pub fn sign(signing_key: &KeyPair, message_digest: &MessageDigest) -> TofnResult<BytesVec> {
    let mut opt_rand = [0u8; N];
    rand::rngs::OsRng
        .try_fill_bytes(&mut opt_rand)
        .map_err(|_| {
            error!("failure to get randomness from the OS");
            TofnFatal
        })?;

    let signature = signing_key
        .signing_key
        .try_sign_with_context_cached(
            &signing_key.tree_cache,
            message_digest.as_ref(),
            &[],
            Some(&opt_rand),
        )
        .map_err(|_| TofnFatal)?;

    if signing_key
        .signing_key
        .verifying_key()
        .verify(message_digest.as_ref(), &signature)
        .is_err()
    {
        error!("SLH-DSA signature doesn't verify");
        return Err(TofnFatal);
    }

    Ok(signature.to_vec())
}

pub fn verify(
    encoded_verifying_key: &[u8; PUBLIC_KEY_LENGTH],
    message_digest: &MessageDigest,
    encoded_signature: &[u8],
) -> TofnResult<bool> {
    let verifying_key = VerifyingKey::<Sha2_128_16Axl>::try_from(&encoded_verifying_key[..])
        .map_err(|_| TofnFatal)?;

    if encoded_signature.len() != SIGNATURE_LENGTH {
        return Err(TofnFatal);
    }
    let signature =
        Signature::<Sha2_128_16Axl>::try_from(encoded_signature).map_err(|_| TofnFatal)?;

    Ok(verifying_key
        .verify(message_digest.as_ref(), &signature)
        .is_ok())
}

/// Domain separation for seeding the RNG
const KEYGEN_TAG: u8 = 0x00;

#[cfg(test)]
mod tests {
    use super::{
        keygen, keygen_with_tree_cache, public_key_seed, seeds, sign, verify, KeyPair,
        MAX_SIGNATURES, N, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, TREE_CACHE_LENGTH,
    };
    use crate::sdk::key::{dummy_secret_recovery_key, SecretRecoveryKey};
    use slh_dsa::{Sha2_128_16Axl, SigningKey};

    #[test]
    fn sizes() {
        assert_eq!(PUBLIC_KEY_LENGTH, 32);
        assert_eq!(SIGNATURE_LENGTH, 3616);
        assert_eq!(MAX_SIGNATURES, 65_536);
        assert_eq!(TREE_CACHE_LENGTH, 64 << 20);
    }

    /// Keygen, sign, verify, tampering, and the tree cache, on one key (keygen is the slow part).
    #[test]
    fn keygen_sign_verify_tree_cache() {
        let message_digest = [42; 32].into();

        let key_pair = keygen(&dummy_secret_recovery_key(42), b"tofn nonce").unwrap();
        let encoded_verifying_key = key_pair.encoded_verifying_key();

        // Debug prints only the verifying key, as for ed25519 and ML-DSA-65.
        assert_eq!(
            format!("{key_pair:?}"),
            format!("KeyPair {{ encoded_verifying_key: {encoded_verifying_key:?}, .. }}")
        );

        // PK.seed is the first half of the verifying key.
        assert_eq!(
            public_key_seed(&dummy_secret_recovery_key(42), b"tofn nonce").unwrap(),
            encoded_verifying_key[..N]
        );
        let mut encoded_signature = sign(&key_pair, &message_digest).unwrap();
        assert_eq!(encoded_signature.len(), SIGNATURE_LENGTH);

        // Correct signature should verify
        assert!(verify(&encoded_verifying_key, &message_digest, &encoded_signature).unwrap());

        // Signing is hedged: signing again gives another signature, which verifies too.
        let other_signature = sign(&key_pair, &message_digest).unwrap();
        assert_ne!(encoded_signature, other_signature);
        assert!(verify(&encoded_verifying_key, &message_digest, &other_signature).unwrap());

        // Wrong message
        assert!(!verify(&encoded_verifying_key, &[43; 32].into(), &encoded_signature).unwrap());

        // Tamper with the signature, it should no longer verify.
        *encoded_signature.last_mut().unwrap() ^= 1;
        assert!(!verify(&encoded_verifying_key, &message_digest, &encoded_signature).unwrap());

        // Wrong length is an error
        assert!(verify(
            &encoded_verifying_key,
            &message_digest,
            &encoded_signature[1..]
        )
        .is_err());

        // The key is rebuilt from its tree cache, and signs the same way.
        let encoded_tree_cache = key_pair.encoded_tree_cache();
        assert_eq!(encoded_tree_cache.len(), TREE_CACHE_LENGTH);
        let reloaded = keygen_with_tree_cache(
            &dummy_secret_recovery_key(42),
            b"tofn nonce",
            &encoded_verifying_key,
            &encoded_tree_cache,
        )
        .unwrap();
        assert_eq!(reloaded.encoded_verifying_key(), encoded_verifying_key);
        let signature = sign(&reloaded, &message_digest).unwrap();
        assert!(verify(&encoded_verifying_key, &message_digest, &signature).unwrap());

        // A corrupted cache, a cache of the wrong length, another mnemonic or another nonce fail.
        let mut corrupted = encoded_tree_cache.clone();
        corrupted[1000] ^= 1;
        for (secret_recovery_key, session_nonce, cache) in [
            (
                dummy_secret_recovery_key(42),
                &b"tofn nonce"[..],
                &corrupted[..],
            ),
            (
                dummy_secret_recovery_key(42),
                b"tofn nonce",
                &encoded_tree_cache[1..],
            ),
            (
                dummy_secret_recovery_key(43),
                b"tofn nonce",
                &encoded_tree_cache[..],
            ),
            (
                dummy_secret_recovery_key(42),
                b"tofn nonc3",
                &encoded_tree_cache[..],
            ),
        ] {
            assert!(keygen_with_tree_cache(
                &secret_recovery_key,
                session_nonce,
                &encoded_verifying_key,
                cache
            )
            .is_err());
        }
    }

    /// The same session nonce must give unrelated seeds for different schemes.
    #[test]
    fn keygen_domain_separation() {
        use crate::crypto_tools::rng::rng_seed_signing_key;
        use rand::RngCore;

        let secret_recovery_key = dummy_secret_recovery_key(42);
        let seeds = seeds(&secret_recovery_key, b"tofn nonce").unwrap();

        for other_tag in [0x00, 0x01, 0x02] {
            let mut other_seeds = [0u8; 3 * N];
            rng_seed_signing_key(other_tag, 0x00, &secret_recovery_key, b"tofn nonce")
                .unwrap()
                .fill_bytes(&mut other_seeds);
            assert_ne!(seeds, other_seeds);
        }
    }

    /// Interop vector made with an independent Go implementation of SLH-DSA-SHA2-128-16-AXL (see
    /// `generator` in the file): slh_keygen_internal of the seeds must give exactly `public_key`,
    /// the signatures over `message` must verify, and so must a signature made here.
    #[test]
    fn go_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("testdata/slh_dsa_sha2_128_16_axl_vector.json"))
                .unwrap();
        let field = |name: &str| hex::decode(vector[name].as_str().unwrap()).unwrap();

        let (signing_key, tree_cache) =
            SigningKey::<Sha2_128_16Axl>::slh_keygen_internal_with_cache(
                &field("sk_seed"),
                &field("sk_prf"),
                &field("pk_seed"),
            );
        let key_pair = KeyPair {
            signing_key,
            tree_cache,
        };
        let public_key: [u8; PUBLIC_KEY_LENGTH] = field("public_key").try_into().unwrap();
        let message_digest: [u8; 32] = field("message").try_into().unwrap();

        assert_eq!(key_pair.encoded_verifying_key(), public_key);

        for signature in [
            field("signature_deterministic"),
            field("signature_hedged"),
            sign(&key_pair, &message_digest.into()).unwrap(),
        ] {
            assert!(verify(&public_key, &message_digest.into(), &signature).unwrap());
        }
    }

    /// Check keygen outputs against golden files to catch regressions (such as on updating deps).
    /// Signatures are hedged, so they are checked to verify rather than against the golden file.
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
                let encoded_verifying_key = keypair.encoded_verifying_key();

                let signature = sign(&keypair, &test_case.message_digest.into()).unwrap();
                assert!(verify(
                    &encoded_verifying_key,
                    &test_case.message_digest.into(),
                    &signature
                )
                .unwrap());

                [encoded_verifying_key.to_vec()]
                    .into_iter()
                    .map(hex::encode)
                    .collect()
            })
            .collect();

        goldie::assert_json!(expected_outputs);
    }
}
