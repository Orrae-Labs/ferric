//! Signed requests (RFC 8555 section 6.2) and the keys that sign them.

use aws_lc_rs::digest::{Digest, SHA256, digest};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use serde::Serialize;

use crate::Error;

/// A signed request body (RFC 7515 section 7.2.2, RFC 8555 section 6.2).
#[derive(Serialize)]
pub(super) struct JoseJson {
    protected: String,
    payload: String,
    signature: String,
}

impl JoseJson {
    pub(super) fn new(
        payload: Option<&impl Serialize>,
        signer: &impl Signer,
        nonce: Option<&str>,
        url: &str,
    ) -> Result<Self, Error> {
        let protected = base64(&Header {
            alg: signer.algorithm(),
            key: signer.key_or_id(),
            nonce,
            url,
        })?;
        let payload = match payload {
            Some(data) => base64(&data)?,
            None => String::new(),
        };

        let combined = format!("{protected}.{payload}");
        let signature = signer.sign(combined.as_bytes())?;
        Ok(Self {
            protected,
            payload,
            signature: BASE64_URL_SAFE_NO_PAD.encode(signature.as_ref()),
        })
    }
}

pub(super) trait Signer: Sync {
    type Signature: AsRef<[u8]>;

    fn algorithm(&self) -> SigningAlgorithm;

    fn key_or_id(&self) -> KeyOrKeyId<'_>;

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error>;
}

fn base64(data: &impl Serialize) -> Result<String, serde_json::Error> {
    Ok(BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(data)?))
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum SigningAlgorithm {
    /// ECDSA using P-256 and SHA-256
    Es256,
    /// HMAC with SHA-256
    Hs256,
}

#[derive(Debug, Serialize)]
pub(super) struct Header<'a> {
    alg: SigningAlgorithm,
    #[serde(flatten)]
    key: KeyOrKeyId<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    url: &'a str,
}

#[derive(Debug, Serialize)]
pub(super) enum KeyOrKeyId<'a> {
    #[serde(rename = "jwk")]
    Key(&'a Jwk),
    #[serde(rename = "kid")]
    KeyId(&'a str),
}

/// The public key of an account, with only the members that a key has to have (RFC 7518 section
/// 6.2.1). Some servers refuse others.
///
/// The order of the fields is that of a thumbprint (RFC 7638 section 3.2).
#[derive(Debug, Serialize)]
pub(super) struct Jwk {
    crv: &'static str,
    kty: &'static str,
    x: String,
    y: String,
}

impl Jwk {
    pub(super) fn new(key: &EcdsaKeyPair) -> Result<Self, Error> {
        // An uncompressed point is the octet 4 followed by both coordinates (SEC 1 section 2.3.3).
        let point = key.public_key().as_ref();
        let (x, y) = point
            .split_first()
            .and_then(|(_, coordinates)| coordinates.split_at_checked(32))
            .ok_or(Error::Crypto)?;
        Ok(Self {
            crv: "P-256",
            kty: "EC",
            x: BASE64_URL_SAFE_NO_PAD.encode(x),
            y: BASE64_URL_SAFE_NO_PAD.encode(y),
        })
    }

    pub(super) fn thumbprint_sha256(&self) -> Result<Digest, serde_json::Error> {
        Ok(digest(&SHA256, &serde_json::to_vec(self)?))
    }
}

#[derive(Debug, Serialize)]
pub(super) struct Empty {}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: some servers refuse members that a key does not need.
    #[test]
    fn a_jwk_has_only_the_required_members() {
        let key = rcgen::KeyPair::generate().unwrap().serialize_der();
        let key =
            EcdsaKeyPair::from_pkcs8(&aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &key)
                .unwrap();
        let jwk = serde_json::to_value(Jwk::new(&key).unwrap()).unwrap();
        let members: Vec<_> = jwk.as_object().unwrap().keys().collect();
        assert_eq!(members, ["crv", "kty", "x", "y"]);
    }
}
