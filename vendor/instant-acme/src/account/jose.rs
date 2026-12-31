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
            Some(payload) => base64(payload)?,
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
    /// ECDSA using P-384 and SHA-384 (RFC 7518 section 3.4)
    Es384,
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
            .and_then(|(_, coordinates)| coordinates.split_at_checked(48))
            .ok_or(Error::Crypto)?;
        Ok(Self {
            crv: "P-384",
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
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED, UnparsedPublicKey,
    };
    use rustls_pki_types::PrivatePkcs8KeyDer;
    use serde_json::{Value, json};

    use super::super::Key;
    use super::*;

    // A P-384 key from `openssl genpkey`. The coordinates of its public key, and the SHA-256 of
    // its canonical JWK (RFC 7638 section 3), come from openssl and Python, not from this crate.
    const P384_KEY: &str = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCds-NjSy7Y118Vpmg8_X3Y7QzcM4mSWi-VqEkJQkEjz9WohMlrvrmzLXKKX2tG2mWhZANiAAQvPFEpm7Y-xwOxKHPNoX8rQZx-OUU844aDQgWSe39iyd2CeMVkpbl7rpMJr5LpfEuNvum4sYhroaNT4NTihtFdCVK41sfKTTHHqG-sR_INTDfgjKxUCqL16ki4JDVYr1k";
    const X: &str = "LzxRKZu2PscDsShzzaF_K0GcfjlFPOOGg0IFknt_YsndgnjFZKW5e66TCa-S6XxL";
    const Y: &str = "jb7puLGIa6GjU-DU4obRXQlSuNbHyk0xx6hvrEfyDUw34IysVAqi9epIuCQ1WK9Z";
    const THUMBPRINT: &str = "YexUxy7XB4l3jC4OBGXcayMwSx3zKQiaNbRc8-4nehk";

    fn pkcs8(base64url: &str) -> PrivatePkcs8KeyDer<'static> {
        BASE64_URL_SAFE_NO_PAD.decode(base64url).unwrap().into()
    }

    fn json_of(base64url: &str) -> Value {
        serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(base64url).unwrap()).unwrap()
    }

    // Requirement: some servers refuse members that a key does not need (RFC 7518 section 6.2.1),
    // and the coordinates of P-384 have 48 bytes.
    #[test]
    fn a_jwk_has_only_the_required_members() {
        let key = Key::from_pkcs8_der(&pkcs8(P384_KEY)).unwrap();
        assert_eq!(
            serde_json::to_value(&key.jwk).unwrap(),
            json!({"crv": "P-384", "kty": "EC", "x": X, "y": Y})
        );
    }

    // Requirement (RFC 8555 section 8.1, RFC 7638): the thumbprint is the SHA-256 digest.
    #[test]
    fn the_thumbprint_is_that_of_the_key() {
        let key = Key::from_pkcs8_der(&pkcs8(P384_KEY)).unwrap();
        assert_eq!(key.thumbprint, THUMBPRINT);
    }

    // Requirement (RFC 7518 section 3.4): an ES384 signature is R and S, 48 bytes each.
    #[test]
    fn a_request_is_signed_with_es384() {
        let (key, key_pkcs8) = Key::generate().unwrap();
        let signed = JoseJson::new(
            Some(&json!({})),
            &key,
            Some("nonce"),
            "https://ca.test/new-account",
        )
        .unwrap();

        let header = json_of(&signed.protected);
        assert_eq!(header["alg"], "ES384");
        assert_eq!(header["jwk"]["crv"], "P-384");
        let signature = BASE64_URL_SAFE_NO_PAD.decode(&signed.signature).unwrap();
        assert_eq!(signature.len(), 96);
        let pair = EcdsaKeyPair::from_pkcs8(
            &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            key_pkcs8.secret_pkcs8_der(),
        )
        .unwrap();
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, pair.public_key().as_ref())
            .verify(
                format!("{}.{}", signed.protected, signed.payload).as_bytes(),
                &signature,
            )
            .unwrap();
    }

    // Requirement: an account key is a P-384 key.
    #[test]
    fn a_key_of_another_curve_is_refused() {
        let other = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .unwrap();
        let other = PrivatePkcs8KeyDer::from(other.as_ref().to_vec());
        assert!(matches!(
            Key::from_pkcs8_der(&other),
            Err(Error::AccountKey)
        ));
    }
}
