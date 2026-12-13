// Domain separation for protocols/schemes
#[cfg(feature = "secp256k1")]
pub const ECDSA_TAG: u8 = 0x00;

#[cfg(feature = "ed25519")]
pub const ED25519_TAG: u8 = 0x01;

#[cfg(feature = "mldsa65")]
pub const ML_DSA_65_TAG: u8 = 0x02;

#[cfg(feature = "mldsa44")]
pub const ML_DSA_44_TAG: u8 = 0x03;
