//! Password hash parsing and verification for HTTP Basic Authentication.
//!
//! Supported hash formats:
//!
//! - Argon2: `$argon2id$v=<v>$m=<m>,t=<t>,p=<p>$<salt_b64>$<hash_b64>`
//!   (also `$argon2i$` and `$argon2d$`)
//! - PBKDF2: `$pbkdf2[-sha256|-sha384|-sha512]?$<iterations>$<salt_b64>$<derived_key_b64>`
//! - PBKDF2 with the parameters of the PHC string format, as the `pbkdf2` crate writes them:
//!   `$pbkdf2[-sha256|-sha512]?$i=<iterations>[,l=<length>]$<salt_b64>$<derived_key_b64>`
//! - scrypt: `$scrypt$ln=<N_log>,r=<r>,p=<p>$<salt_b64>$<hash_b64>`
//!
//! Base64 salt and hash fields accept both padded and unpadded encodings.

use std::num::NonZeroU32;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;

/// The memory that one scrypt verification can use, so that a hostile hash cannot exhaust the
/// memory of the server.
#[cfg(not(feature = "fips"))]
const SCRYPT_MAX_MEM: usize = 32 * 1024 * 1024;

/// Upper bounds for Argon2 cost parameters accepted during verification.
/// These prevent a hostile hash from exhausting server memory or CPU.
#[cfg(not(feature = "fips"))]
const MAX_MEMORY_COST_KIB: u32 = 4 * 1024 * 1024;
#[cfg(not(feature = "fips"))]
const MAX_ITERATIONS: u32 = 32_768;
#[cfg(not(feature = "fips"))]
const MAX_THREADS: u32 = 512;
#[cfg(not(feature = "fips"))]
const MAX_SALT_LEN: usize = 1024;
#[cfg(not(feature = "fips"))]
const MAX_HASH_LEN: usize = 4096;

/// Why a password hash cannot be used. It never has the value, which may be a plain password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum InvalidPasswordHash {
    /// Not a hash of an algorithm that Ferric supports.
    UnknownAlgorithm,
    /// Not of the form that the algorithm has.
    Malformed,
    /// A base64 field is empty or not valid.
    InvalidBase64,
    /// The cost parameters are not valid for the algorithm, or above the limits of Ferric.
    UnusableParameters,
}

impl std::fmt::Display for InvalidPasswordHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnknownAlgorithm => "it is not a hash of a supported algorithm",
            Self::Malformed => "the hash is incomplete or malformed",
            Self::InvalidBase64 => "the salt or the hash is empty or not valid base64",
            Self::UnusableParameters => {
                "the parameters of the hash are invalid, or need more resources than Ferric allows"
            }
        })
    }
}

impl std::error::Error for InvalidPasswordHash {}

/// A password hash that a password can be checked against.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum PasswordHash {
    #[cfg(not(feature = "fips"))]
    Argon2 {
        argon2: argon2::Argon2<'static>,
        salt: Vec<u8>,
        expected: Vec<u8>,
    },
    Pbkdf2 {
        algorithm: aws_lc_rs::pbkdf2::Algorithm,
        iterations: NonZeroU32,
        salt: Vec<u8>,
        expected: Vec<u8>,
    },
    #[cfg(not(feature = "fips"))]
    Scrypt {
        cost: ScryptCost,
        salt: Vec<u8>,
        expected: Vec<u8>,
    },
    #[cfg(not(feature = "fips"))]
    Bcrypt(String),
}

impl std::str::FromStr for PasswordHash {
    type Err = InvalidPasswordHash;

    fn from_str(hash: &str) -> Result<Self, Self::Err> {
        let ident = hash
            .strip_prefix('$')
            .and_then(|rest| rest.split('$').next())
            .ok_or(InvalidPasswordHash::UnknownAlgorithm)?;
        if let Some(algorithm) = pbkdf2_algorithm(ident) {
            return parse_pbkdf2(hash, algorithm);
        }
        // The other algorithms are not approved for FIPS.
        #[cfg(not(feature = "fips"))]
        match ident {
            "argon2id" => return parse_argon2(hash, argon2::Algorithm::Argon2id),
            "argon2i" => return parse_argon2(hash, argon2::Algorithm::Argon2i),
            "argon2d" => return parse_argon2(hash, argon2::Algorithm::Argon2d),
            "scrypt" => return parse_scrypt(hash),
            "2a" | "2b" | "2x" | "2y" => return parse_bcrypt(hash),
            _ => {}
        }
        Err(InvalidPasswordHash::UnknownAlgorithm)
    }
}

impl PasswordHash {
    /// Whether `plain` is the password of this hash.
    pub(crate) fn verify(&self, plain: &str) -> bool {
        match self {
            #[cfg(not(feature = "fips"))]
            Self::Argon2 {
                argon2,
                salt,
                expected,
            } => {
                let mut derived = vec![0u8; expected.len()];
                argon2
                    .hash_password_into(plain.as_bytes(), salt, &mut derived)
                    .is_ok()
                    && are_equal(&derived, expected)
            }
            Self::Pbkdf2 {
                algorithm,
                iterations,
                salt,
                expected,
            } => {
                aws_lc_rs::pbkdf2::verify(*algorithm, *iterations, salt, plain.as_bytes(), expected)
                    .is_ok()
            }
            #[cfg(not(feature = "fips"))]
            Self::Scrypt {
                cost,
                salt,
                expected,
            } => derive_scrypt(plain, salt, *cost, expected.len())
                .is_some_and(|derived| are_equal(&derived, expected)),
            #[cfg(not(feature = "fips"))]
            Self::Bcrypt(hash) => bcrypt::verify(plain, hash).unwrap_or(false),
        }
    }
}

#[cfg(not(feature = "fips"))]
fn are_equal(derived: &[u8], expected: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(derived, expected).is_ok()
}

/// Verify a plaintext password against a stored password hash.
///
/// Returns `false` for a hash that cannot be used.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn verify_password(plain: &str, hash: &str) -> bool {
    hash.parse::<PasswordHash>()
        .is_ok_and(|hash| hash.verify(plain))
}

/// # Errors
///
/// Returns why the hash cannot be used.
#[cfg(not(feature = "fips"))]
fn parse_argon2(
    hash: &str,
    algorithm: argon2::Algorithm,
) -> Result<PasswordHash, InvalidPasswordHash> {
    let segments: Vec<&str> = hash.split('$').collect();
    // `$argon2id$v=<v>$m=<m>,t=<t>,p=<p>$<salt_b64>$<hash_b64>`
    let ["", _, version, params, salt_b64, hash_b64] = segments.as_slice() else {
        return Err(InvalidPasswordHash::Malformed);
    };
    let version = parse_argon2_version(version).ok_or(InvalidPasswordHash::UnusableParameters)?;
    let (m_cost, t_cost, p_cost) =
        parse_argon2_params(params).ok_or(InvalidPasswordHash::UnusableParameters)?;
    let salt = decode_field(salt_b64)?;
    let expected = decode_field(hash_b64)?;
    // Bound the cost parameters so a hostile hash cannot exhaust server
    // memory or CPU during verification.
    if m_cost > MAX_MEMORY_COST_KIB
        || t_cost > MAX_ITERATIONS
        || p_cost > MAX_THREADS
        || !(argon2::MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len())
        || expected.len() > MAX_HASH_LEN
    {
        return Err(InvalidPasswordHash::UnusableParameters);
    }

    // `Params::new` rejects what the C reference rejects: too little memory for the lane count,
    // too short an output, and zero passes or lanes.
    let params = argon2::Params::new(m_cost, t_cost, p_cost, Some(expected.len()))
        .map_err(|_| InvalidPasswordHash::UnusableParameters)?;
    Ok(PasswordHash::Argon2 {
        argon2: argon2::Argon2::new(algorithm, version, params),
        salt,
        expected,
    })
}

/// Parse an Argon2 version segment of the form `v=<version>`.
#[cfg(not(feature = "fips"))]
#[inline]
fn parse_argon2_version(segment: &str) -> Option<argon2::Version> {
    let value = segment.strip_prefix("v=")?;
    match value.parse::<u32>().ok()? {
        0x10 => Some(argon2::Version::V0x10),
        0x13 => Some(argon2::Version::V0x13),
        _ => None,
    }
}

/// Parse an Argon2 params segment of the form `m=<m>,t=<t>,p=<p>`.
#[cfg(not(feature = "fips"))]
#[inline]
fn parse_argon2_params(params: &str) -> Option<(u32, u32, u32)> {
    let mut m_cost = None;
    let mut t_cost = None;
    let mut p_cost = None;
    for pair in params.split(',') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "m" => m_cost = Some(value.parse::<u32>().ok()?),
            "t" => t_cost = Some(value.parse::<u32>().ok()?),
            "p" => p_cost = Some(value.parse::<u32>().ok()?),
            _ => return None,
        }
    }
    Some((m_cost?, t_cost?, p_cost?))
}

/// # Errors
///
/// Returns why the hash cannot be used.
fn parse_pbkdf2(
    hash: &str,
    algorithm: aws_lc_rs::pbkdf2::Algorithm,
) -> Result<PasswordHash, InvalidPasswordHash> {
    let segments: Vec<&str> = hash.split('$').collect();
    let ["", _, params, salt_b64, derived_key_b64] = segments.as_slice() else {
        return Err(InvalidPasswordHash::Malformed);
    };
    // The params segment is either a bare iteration count (e.g. `600000`)
    // or the PHC parameter form (e.g. `i=600000,l=32`).
    let (iterations, expected_length) =
        parse_pbkdf2_params(params).ok_or(InvalidPasswordHash::UnusableParameters)?;
    let salt = decode_field(salt_b64)?;
    let expected = decode_field(derived_key_b64)?;
    if expected_length.is_some_and(|len| u32::try_from(expected.len()) != Ok(len)) {
        return Err(InvalidPasswordHash::Malformed);
    }
    Ok(PasswordHash::Pbkdf2 {
        algorithm,
        iterations,
        salt,
        expected,
    })
}

/// Map a PBKDF2 hash identifier to an AWS-LC algorithm.
#[inline]
fn pbkdf2_algorithm(ident: &str) -> Option<aws_lc_rs::pbkdf2::Algorithm> {
    match ident {
        // SHA-1 is not approved for FIPS.
        #[cfg(not(feature = "fips"))]
        "pbkdf2" => Some(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA1),
        "pbkdf2-sha256" => Some(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256),
        "pbkdf2-sha384" => Some(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA384),
        "pbkdf2-sha512" => Some(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512),
        _ => None,
    }
}

/// Parse a PBKDF2 params segment.
///
/// Accepts a bare iteration count (`600000`) or the PHC parameter
/// form (`i=600000[,l=32]`). Returns the iteration count and, when the `l`
/// parameter is present, the expected derived key length in bytes.
#[inline]
fn parse_pbkdf2_params(params: &str) -> Option<(NonZeroU32, Option<u32>)> {
    if let Ok(iterations) = params.parse::<u32>() {
        return NonZeroU32::new(iterations).map(|iterations| (iterations, None));
    }

    let mut iterations = None;
    let mut length = None;
    for pair in params.split(',') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "i" => iterations = Some(value.parse::<u32>().ok()?),
            "l" => length = Some(value.parse::<u32>().ok()?),
            _ => return None,
        }
    }
    let iterations = NonZeroU32::new(iterations?)?;
    Some((iterations, length))
}

/// The cost parameters N, r and p of scrypt (RFC 7914 section 2).
#[cfg(not(feature = "fips"))]
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScryptCost {
    cost: u64,
    block_size: u64,
    parallelization: u64,
}

#[cfg(not(feature = "fips"))]
impl ScryptCost {
    /// `None` for the parameters that AWS-LC refuses at every verification.
    fn new(cost_log: u32, block_size: u64, parallelization: u64) -> Option<Self> {
        // N is above 1, at most 2^32 and below 2^(128 * r / 8). A larger r has no effect on the
        // second limit.
        let cost_limit = u32::try_from(block_size.checked_mul(16)?).unwrap_or(u32::MAX);
        if cost_log == 0 || cost_log > 32 || cost_log >= cost_limit || parallelization == 0 {
            return None;
        }
        let cost = 1u64 << cost_log;
        // AWS-LC needs N + p + 1 blocks of 128 * r bytes. This also keeps p * r below its limit
        // of 2^30.
        let blocks = cost.checked_add(parallelization)?.checked_add(1)?;
        let memory = blocks.checked_mul(block_size.checked_mul(128)?)?;
        if usize::try_from(memory).ok()? > SCRYPT_MAX_MEM {
            return None;
        }
        Some(Self {
            cost,
            block_size,
            parallelization,
        })
    }
}

/// # Errors
///
/// Returns why the hash cannot be used.
#[cfg(not(feature = "fips"))]
fn parse_scrypt(hash: &str) -> Result<PasswordHash, InvalidPasswordHash> {
    let segments: Vec<&str> = hash.split('$').collect();
    let ["", _, params, salt_b64, hash_b64] = segments.as_slice() else {
        return Err(InvalidPasswordHash::Malformed);
    };
    let cost = parse_scrypt_params(params)
        .and_then(|(cost_log, r, p)| ScryptCost::new(cost_log, r, p))
        .ok_or(InvalidPasswordHash::UnusableParameters)?;
    Ok(PasswordHash::Scrypt {
        cost,
        salt: decode_field(salt_b64)?,
        expected: decode_field(hash_b64)?,
    })
}

#[cfg(not(feature = "fips"))]
fn derive_scrypt(plain: &str, salt: &[u8], cost: ScryptCost, length: usize) -> Option<Vec<u8>> {
    let mut derived = vec![0u8; length];
    // Had to use `aws-lc-sys` directly here, because `aws-lc-rs` doesn't expose
    // scrypt hashing functions
    //
    // SAFETY: `EVP_PBE_scrypt` reads `plain.len()` bytes from `plain` and `salt.len()` bytes
    // from `salt`, and writes exactly `derived.len()` bytes to `derived`. Each pointer comes from
    // a live slice paired with that slice's own length, and all three outlive the call.
    // `ret` is `1` on success.
    #[expect(
        unsafe_code,
        reason = "`aws-lc-rs` does not expose scrypt, and no safe scrypt crate is in Cargo.lock, so this calls `aws-lc-sys` directly"
    )]
    let ret = unsafe {
        aws_lc_sys::EVP_PBE_scrypt(
            plain.as_ptr().cast(),
            plain.len(),
            salt.as_ptr(),
            salt.len(),
            cost.cost,
            cost.block_size,
            cost.parallelization,
            SCRYPT_MAX_MEM,
            derived.as_mut_ptr(),
            derived.len(),
        )
    };
    (ret == 1).then_some(derived)
}

/// Parse a scrypt params segment of the form `ln=<N_log>,r=<r>,p=<p>`.
#[cfg(not(feature = "fips"))]
#[inline]
fn parse_scrypt_params(params: &str) -> Option<(u32, u64, u64)> {
    let mut n_log = None;
    let mut r = None;
    let mut p = None;
    for pair in params.split(',') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "ln" => n_log = Some(value.parse::<u32>().ok()?),
            "r" => r = Some(value.parse::<u64>().ok()?),
            "p" => p = Some(value.parse::<u64>().ok()?),
            _ => return None,
        }
    }
    Some((n_log?, r?, p?))
}

/// # Errors
///
/// Returns why the hash cannot be used.
#[cfg(not(feature = "fips"))]
fn parse_bcrypt(hash: &str) -> Result<PasswordHash, InvalidPasswordHash> {
    let parts: bcrypt::HashParts = hash.parse().map_err(|_| InvalidPasswordHash::Malformed)?;
    // Other costs fail at every verification.
    if !(4..=31).contains(&parts.get_cost()) {
        return Err(InvalidPasswordHash::UnusableParameters);
    }
    Ok(PasswordHash::Bcrypt(hash.to_owned()))
}

/// Decodes a base64 field, with or without padding.
///
/// # Errors
///
/// Returns an error for a field that is empty or not valid.
fn decode_field(input: &str) -> Result<Vec<u8>, InvalidPasswordHash> {
    STANDARD_NO_PAD
        .decode(input.trim_end_matches('='))
        .ok()
        .filter(|bytes| !bytes.is_empty())
        .ok_or(InvalidPasswordHash::InvalidBase64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "fips"))]
    use base64::engine::general_purpose::STANDARD;
    use base64::engine::general_purpose::STANDARD_NO_PAD as B64;

    const PASSWORD: &str = "test";

    #[cfg(not(feature = "fips"))]
    const ARGON2ID_HASH_1: &str = "$argon2id$v=19$m=19456,t=2,p=1$\
        p4ZwOkPffNeVtgmOBgr/ZA$bPiMPdlq3NoWLe0ogU4XBTc/PjXAHAEDuYXSka2xKtU";
    #[cfg(not(feature = "fips"))]
    const ARGON2ID_HASH_2: &str = "$argon2id$v=19$m=19456,t=2,p=1$\
        ZiPoEVmYo3b2r6Y2oZ8+JA$23gV15+t9eGAkldj1mkCEJXmwkxR9uoq65B4bG29I34";
    #[cfg(not(feature = "fips"))]
    const ARGON2ID_HASH_AT_ITERATION_LIMIT: &str = "$argon2id$v=19$m=8,t=32768,p=1$\
        MDEyMzQ1Njc4OWFiY2RlZg$y0mHw6uYXGotbw/TK5ut+StZ9IqaUa34T076UxuTL+s";
    #[cfg(not(feature = "fips"))]
    const ARGON2ID_HASH_ABOVE_ITERATION_LIMIT: &str = "$argon2id$v=19$m=8,t=32769,p=1$\
        MDEyMzQ1Njc4OWFiY2RlZg$7tBRauJiAY5Dt3tlralA/QM/zIkF+Qwia29Dts2zjBY";
    #[cfg(not(feature = "fips"))]
    const SCRYPT_HASH: &str = "$scrypt$ln=14,r=8,p=1$\
        M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=";
    const PBKDF2_SHA256_HASH: &str = "$pbkdf2-sha256$600000$\
        q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=";
    #[cfg(not(feature = "fips"))]
    const BCRYPT_HASH: &str = "$2a$10$\
        pB25l7z4Jx53TWwB7kzCeeKsGmNJ/ewTst8GdmBISV02ZnKZKiMBW";

    /// Re-encode the salt and hash segments (indices 4 and 5) with base64
    /// padding.
    #[cfg(not(feature = "fips"))]
    #[inline]
    fn with_padded_segments(hash: &str) -> String {
        let segments: Vec<&str> = hash.split('$').collect();
        let mut normalized = String::with_capacity(hash.len() + 4);
        for (index, segment) in segments.iter().enumerate() {
            if index > 0 {
                normalized.push('$');
            }
            if index == 4 || index == 5 {
                normalized.push_str(&STANDARD.encode(B64.decode(segment).unwrap()));
            } else {
                normalized.push_str(segment);
            }
        }
        normalized
    }

    /// Strip base64 padding from the salt and hash segments (indices 4 and 5).
    #[inline]
    fn with_unpadded_segments(hash: &str) -> String {
        let segments: Vec<&str> = hash.split('$').collect();
        let mut normalized = String::with_capacity(hash.len());
        for (index, segment) in segments.iter().enumerate() {
            if index > 0 {
                normalized.push('$');
            }
            if index == 4 || index == 5 {
                normalized.push_str(segment.trim_end_matches('='));
            } else {
                normalized.push_str(segment);
            }
        }
        normalized
    }

    #[inline]
    fn verify(plain: &str, hash: &str) -> bool {
        verify_password(plain, hash)
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_argon2id() {
        assert!(verify(PASSWORD, ARGON2ID_HASH_1));
        assert!(verify(PASSWORD, ARGON2ID_HASH_2));
        assert!(!verify("wrong", ARGON2ID_HASH_1));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_argon2id_with_padded_base64() {
        let padded = with_padded_segments(ARGON2ID_HASH_1);
        assert!(padded.split('$').nth(4).unwrap().ends_with("=="));
        assert!(verify(PASSWORD, &padded));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_scrypt() {
        assert!(verify(PASSWORD, SCRYPT_HASH));
        assert!(!verify("wrong", SCRYPT_HASH));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_scrypt_with_unpadded_base64() {
        let unpadded = with_unpadded_segments(SCRYPT_HASH);
        assert!(!unpadded.split('$').nth(4).unwrap().contains('='));
        assert!(verify(PASSWORD, &unpadded));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_bcrypt() {
        assert!(verify(PASSWORD, BCRYPT_HASH));
        assert!(!verify("wrong", BCRYPT_HASH));
    }

    #[test]
    fn verifies_pbkdf2_sha256() {
        assert!(verify(PASSWORD, PBKDF2_SHA256_HASH));
        assert!(!verify("wrong", PBKDF2_SHA256_HASH));
    }

    #[test]
    fn verifies_pbkdf2_sha256_with_unpadded_base64() {
        let unpadded = with_unpadded_segments(PBKDF2_SHA256_HASH);
        assert!(!unpadded.split('$').nth(4).unwrap().contains('='));
        assert!(verify(PASSWORD, &unpadded));
    }

    #[test]
    fn verifies_pbkdf2_phc_params() {
        let with_length = "$pbkdf2-sha256$i=600000,l=32$\
            q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=";
        assert!(verify(PASSWORD, with_length));

        let no_length = "$pbkdf2-sha256$i=600000$\
            q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=";
        assert!(verify(PASSWORD, no_length));
    }

    #[test]
    fn verifies_roundtripped_pbkdf2_variants() {
        let salt = b"salt for pbkdf2 roundtrip";
        for (ident, algorithm) in [
            #[cfg(not(feature = "fips"))]
            ("pbkdf2", aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA1),
            ("pbkdf2-sha256", aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256),
            ("pbkdf2-sha384", aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA384),
            ("pbkdf2-sha512", aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512),
        ] {
            let mut derived = [0u8; 32];
            aws_lc_rs::pbkdf2::derive(
                algorithm,
                NonZeroU32::new(1000).unwrap(),
                salt,
                PASSWORD.as_bytes(),
                &mut derived,
            );
            let hash = format!("${ident}$1000${}${}", B64.encode(salt), B64.encode(derived));
            assert!(verify(PASSWORD, &hash), "failed for {ident}");
            assert!(!verify("wrong", &hash), "failed for {ident}");
        }
    }

    /// Encode an Argon2 hash as a PHC string.
    #[cfg(not(feature = "fips"))]
    #[inline]
    fn argon2_phc_string(
        algorithm: argon2::Algorithm,
        version: argon2::Version,
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
        salt: &[u8],
        hash: &[u8],
    ) -> String {
        let ident = match algorithm {
            argon2::Algorithm::Argon2id => "argon2id",
            argon2::Algorithm::Argon2i => "argon2i",
            argon2::Algorithm::Argon2d => "argon2d",
        };
        let version = match version {
            argon2::Version::V0x10 => 16,
            argon2::Version::V0x13 => 19,
        };
        format!(
            "${ident}$v={version}$m={m_cost},t={t_cost},p={p_cost}${}${}",
            B64.encode(salt),
            B64.encode(hash)
        )
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_roundtripped_argon2_variants() {
        let salt = b"argon2 roundtrip salt";
        let version = argon2::Version::default();
        for (algorithm, ident) in [
            (argon2::Algorithm::Argon2id, "argon2id"),
            (argon2::Algorithm::Argon2i, "argon2i"),
            (argon2::Algorithm::Argon2d, "argon2d"),
        ] {
            let argon2 = argon2::Argon2::new(
                algorithm,
                version,
                argon2::Params::new(19_456, 2, 1, Some(64)).unwrap(),
            );
            let mut derived = vec![0u8; 64];
            argon2
                .hash_password_into(PASSWORD.as_bytes(), salt, &mut derived)
                .unwrap();
            let hash = argon2_phc_string(algorithm, version, 19_456, 2, 1, salt, &derived);
            assert!(verify(PASSWORD, &hash), "failed for {ident}");
            assert!(!verify("wrong", &hash), "failed for {ident}");
        }
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_roundtripped_argon2_v16() {
        let salt = b"argon2 v16 roundtrip";
        let algorithm = argon2::Algorithm::Argon2id;
        let version = argon2::Version::V0x10;
        let argon2 = argon2::Argon2::new(
            algorithm,
            version,
            argon2::Params::new(19_456, 2, 1, Some(64)).unwrap(),
        );
        let mut derived = vec![0u8; 64];
        argon2
            .hash_password_into(PASSWORD.as_bytes(), salt, &mut derived)
            .unwrap();
        let hash = argon2_phc_string(algorithm, version, 19_456, 2, 1, salt, &derived);
        assert!(verify(PASSWORD, &hash));
        assert!(!verify("wrong", &hash));
    }

    /// Hash `PASSWORD` with the cheapest valid Argon2id parameters.
    #[cfg(not(feature = "fips"))]
    fn argon2id_hash(m_cost: u32, t_cost: u32, p_cost: u32, salt: &[u8]) -> String {
        let algorithm = argon2::Algorithm::Argon2id;
        let version = argon2::Version::V0x13;
        let params = argon2::Params::new(m_cost, t_cost, p_cost, Some(32)).unwrap();
        let mut derived = [0u8; 32];
        argon2::Argon2::new(algorithm, version, params)
            .hash_password_into(PASSWORD.as_bytes(), salt, &mut derived)
            .unwrap();
        argon2_phc_string(algorithm, version, m_cost, t_cost, p_cost, salt, &derived)
    }

    // Each invalid parameter would match the digest if it were raised to the
    // nearest valid value instead of rejected.
    #[cfg(not(feature = "fips"))]
    #[test]
    fn rejects_argon2_hashes_with_invalid_parameters() {
        let valid = argon2id_hash(8, 1, 1, b"0123456789abcdef");
        assert!(verify(PASSWORD, &valid), "{valid}");
        for (valid_parameter, invalid_parameter) in [
            ("$v=19$", "$v=18$"),
            ("$m=8,", "$m=4,"),
            (",t=1,", ",t=0,"),
            (",p=1$", ",p=0$"),
        ] {
            let invalid = valid.replacen(valid_parameter, invalid_parameter, 1);
            assert_ne!(invalid, valid);
            assert!(!verify(PASSWORD, &invalid), "{invalid}");
        }
    }

    // Each digest matches its parameters, so only the limits refuse the hashes
    // above them. The memory limit has no such case: a digest above it needs
    // more than 4 GiB to derive. The two hashes for the iteration limit are
    // constants because deriving them takes seconds in a debug build.
    #[cfg(not(feature = "fips"))]
    #[test]
    fn rejects_argon2_hashes_above_the_iteration_and_thread_limits() {
        let salt = b"0123456789abcdef";
        let m_cost = 8 * (MAX_THREADS + 1);
        for (at_limit, above_limit) in [
            (
                ARGON2ID_HASH_AT_ITERATION_LIMIT.to_string(),
                ARGON2ID_HASH_ABOVE_ITERATION_LIMIT.to_string(),
            ),
            (
                argon2id_hash(m_cost, 1, MAX_THREADS, salt),
                argon2id_hash(m_cost, 1, MAX_THREADS + 1, salt),
            ),
        ] {
            assert!(verify(PASSWORD, &at_limit), "{at_limit}");
            assert!(!verify(PASSWORD, &above_limit), "{above_limit}");
        }
    }

    // The salt feeds the digest, so no digest of a too short salt can be derived.
    // The control shows that one more byte is all that the rejected hash lacks.
    #[cfg(not(feature = "fips"))]
    #[test]
    fn rejects_argon2_hashes_with_a_short_salt() {
        let valid = argon2id_hash(8, 1, 1, b"01234567");
        assert!(verify(PASSWORD, &valid), "{valid}");

        let invalid = valid.replacen(&B64.encode(b"01234567"), &B64.encode(b"0123456"), 1);
        assert_ne!(invalid, valid);
        assert!(!verify(PASSWORD, &invalid), "{invalid}");
    }

    #[test]
    fn rejects_malformed_hashes() {
        // Most cases are damaged copies of these hashes.
        assert!(verify(PASSWORD, PBKDF2_SHA256_HASH));
        #[cfg(not(feature = "fips"))]
        for valid in [ARGON2ID_HASH_1, SCRYPT_HASH, BCRYPT_HASH] {
            assert!(verify(PASSWORD, valid), "should accept {valid}");
        }

        let cases = [
            "plaintext",                                             // not hashed
            "$argon2id$v=19$m=19456,t=2,p=1",                        // missing field
            "$argon2id$v=19$m=19456,t=2,p=1$p4ZwOkPffNeVtgmOBgr/ZA", // missing field
            "$argon2x$v=19$m=19456,t=2,p=1$p4ZwOkPffNeVtgmOBgr/ZA$bPiMPdlq3NoWLe0ogU4XBTc/PjXAHAEDuYXSka2xKtU", // wrong variant
            "$argon2id$v=18$m=19456,t=2,p=1$p4ZwOkPffNeVtgmOBgr/ZA$bPiMPdlq3NoWLe0ogU4XBTc/PjXAHAEDuYXSka2xKtU", // wrong version
            "$argon2id$v=19$m=19456,t=2$p4ZwOkPffNeVtgmOBgr/ZA$bPiMPdlq3NoWLe0ogU4XBTc/PjXAHAEDuYXSka2xKtU", // missing field
            "$argon2id$v=19$m=19456,t=2,p=1$x$bPiMPdlq3NoWLe0ogU4XBTc/PjXAHAEDuYXSka2xKtU", // invalid salt
            "$argon2id$v=19$m=99999999999,t=2,p=1$p4ZwOkPffNeVtgmOBgr/ZA$bPiMPdlq3NoWLe0ogU4XBTc/PjXAHAEDuYXSka2xKtU", // extreme parameters!
            "$argon2id$v=19$m=8388608,t=2,p=1$p4ZwOkPffNeVtgmOBgr/ZA$bPiMPdlq3NoWLe0ogU4XBTc/PjXAHAEDuYXSka2xKtU", // over the memory limit
            "$pbkdf2-sha256$600000$!!!$!!!", // "!!!"
            "$pbkdf2-sha256$0$q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // 0 iters
            "$pbkdf2-sha256$99999999999$q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // extreme parameters!
            "$pbkdf2-sha256$x=600000$q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // malformed parameters
            "$pbkdf2-sha256$i=600000,l=16$\
                q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=",
            "$pbkdf2-sha256$600000$$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // "$$"
            "$pbkdf2-sha256$600000$q/OlsSBToMqk35bOAlik5w==$",                     // missing field
            "$pbkdf2-md5$600000$q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // broken algorithm (MD5)
            "$scrypt$ln=0,r=8,p=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // ln = 0
            "$scrypt$ln=100,r=8,p=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // wrong ln
            "$scrypt$ln=14,r=0,p=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // r = 0
            "$scrypt$ln=14,r=8,p=0$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // p = 0
            "$scrypt$ln=14,r=8$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // missing parameter
            "$scrypt$ln=14,r=8,p=1$$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // "$$"
            "$scrypt$ln=14,r=8,p=1$M1J2e6IxMyKOibSPlT0NKw==$",                     // missing field
            "$scrypt$ln=14,r=8,p=1,extra=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // extra parameter
            "$2f$10$pB25l7z4Jx53TWwB7kzCeeKsGmNJ/ewTst8GdmBISV02ZnKZKiMBW", // wrong version
            "$2a$03$pB25l7z4Jx53TWwB7kzCeeKsGmNJ/ewTst8GdmBISV02ZnKZKiMBW", // too few rounds
            "$scrypt$ln=15,r=8,p=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // over the memory limit
            "$scrypt$ln=16,r=1,p=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // N too large for r
            "$2b$10$sdfgkohsdfhjksdfhjkwersfhjkrtsdfghjkm", // bazgraniny... randomly smashed on a keyboard
        ];
        for hash in cases {
            assert!(
                hash.parse::<PasswordHash>().is_err(),
                "should reject {hash}"
            );
            assert!(!verify(PASSWORD, hash), "should reject {hash}");
        }
    }

    // Requirement: a hash that parses can be verified, so AWS-LC takes the costs next to the limits.
    #[cfg(not(feature = "fips"))]
    #[test]
    fn scrypt_derives_at_the_limits() {
        for (cost_log, r, p) in [(14, 8, 1), (1, 1, 1), (15, 1, 1), (14, 15, 1), (1, 1, 1000)] {
            let cost = ScryptCost::new(cost_log, r, p).unwrap();
            assert!(derive_scrypt("test", b"salt", cost, 32).is_some());
        }
        for (cost_log, r, p) in [(15, 8, 1), (14, 16, 1), (1, u64::MAX, 1), (1, 1, u64::MAX)] {
            assert!(ScryptCost::new(cost_log, r, p).is_none());
        }
    }

    #[test]
    fn rejects_unknown_prefixes() {
        assert!(!verify(PASSWORD, ""));
        assert!(!verify(PASSWORD, "$unknown$v=1$m=1$c2FsdA$aGFzaA=="));
        assert!(!verify(PASSWORD, "{SHA}2jmj7l5rSw0yVb/vlWAYkK/YBwk="));
    }

    // Requirement: verifying the fake hash runs the full key derivation, which a
    // malformed hash would skip.
    #[test]
    fn fake_hash_is_verifiable() {
        let fake = crate::stage::FAKE_HASH;
        assert!(verify("fake", fake));
        assert!(!verify("test", fake));
    }
}
