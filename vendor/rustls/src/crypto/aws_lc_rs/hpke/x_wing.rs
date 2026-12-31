//! X-Wing, a hybrid of ML-KEM-768 and X25519.
//!
//! See [draft-connolly-cfrg-xwing-kem] and, for its use in HPKE, [draft-ietf-hpke-pq].
//!
//! [draft-connolly-cfrg-xwing-kem]: https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10
//! [draft-ietf-hpke-pq]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05

use aws_lc_rs::digest::SHA256_OUTPUT_LEN;
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::{agreement, digest, kem};
use zeroize::Zeroizing;

use super::{Kem, KemSharedSecret, key_rejected_err};
use crate::Error;
use crate::crypto::aws_lc_rs::unspecified_err;
use crate::crypto::hpke::{EncapsulatedSecret, HpkePrivateKey, HpkePublicKey};

/// `XWingLabel`, which is the drawing `\.//^\`.
const LABEL: &[u8; 6] = br"\.//^\";

const X25519_LEN: usize = 32;

/// The private key is the expanded ML-KEM-768 key of FIPS 203, followed by the X25519 key.
///
/// The drafts store a seed of 32 bytes instead. aws-lc-rs cannot expand a seed, and does not
/// have SHAKE256 either. The format of the private key does not show on the wire.
pub(super) struct XWing;

impl Kem<SHA256_OUTPUT_LEN> for XWing {
    fn encap(
        &self,
        recipient: &HpkePublicKey,
    ) -> Result<(KemSharedSecret<SHA256_OUTPUT_LEN>, EncapsulatedSecret), Error> {
        let (ml_kem_public, x25519_public) = split_x25519(&recipient.0)?;

        let (ml_kem_ciphertext, ml_kem_secret) =
            kem::EncapsulationKey::new(&kem::ML_KEM_768, ml_kem_public)
                .map_err(key_rejected_err)?
                .encapsulate()
                .map_err(unspecified_err)?;

        let ephemeral =
            agreement::PrivateKey::generate(&agreement::X25519).map_err(unspecified_err)?;
        let x25519_ciphertext = ephemeral.compute_public_key().map_err(unspecified_err)?;

        let shared_secret = combine(
            ml_kem_secret.as_ref(),
            &ephemeral,
            x25519_public,
            x25519_ciphertext.as_ref(),
            x25519_public,
        )?;
        let enc = [ml_kem_ciphertext.as_ref(), x25519_ciphertext.as_ref()].concat();
        Ok((shared_secret, EncapsulatedSecret(enc)))
    }

    #[cfg(test)]
    fn test_only_encap(
        &self,
        _: &HpkePublicKey,
        _: &[u8],
    ) -> Result<(KemSharedSecret<SHA256_OUTPUT_LEN>, EncapsulatedSecret), Error> {
        Err(Error::General(
            "aws-lc-rs has no derandomized ML-KEM encapsulation".into(),
        ))
    }

    fn decap(
        &self,
        enc: &EncapsulatedSecret,
        recipient: &HpkePrivateKey,
    ) -> Result<KemSharedSecret<SHA256_OUTPUT_LEN>, Error> {
        let (ml_kem_ciphertext, x25519_ciphertext) = split_x25519(&enc.0)?;
        let (ml_kem_private, x25519_private) = split_x25519(recipient.secret_bytes())?;

        let ml_kem_secret = kem::DecapsulationKey::new(&kem::ML_KEM_768, ml_kem_private)
            .map_err(key_rejected_err)?
            .decapsulate(ml_kem_ciphertext.into())
            .map_err(unspecified_err)?;

        let x25519_private =
            agreement::PrivateKey::from_private_key(&agreement::X25519, x25519_private)
                .map_err(key_rejected_err)?;
        let x25519_public = x25519_private
            .compute_public_key()
            .map_err(unspecified_err)?;

        combine(
            ml_kem_secret.as_ref(),
            &x25519_private,
            x25519_ciphertext,
            x25519_ciphertext,
            x25519_public.as_ref(),
        )
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let ml_kem_private =
            kem::DecapsulationKey::generate(&kem::ML_KEM_768).map_err(unspecified_err)?;
        let ml_kem_public = ml_kem_private
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(unspecified_err)?;
        let ml_kem_private = ml_kem_private.key_bytes().map_err(unspecified_err)?;

        let x25519_private =
            agreement::PrivateKey::generate(&agreement::X25519).map_err(unspecified_err)?;
        let x25519_public = x25519_private
            .compute_public_key()
            .map_err(unspecified_err)?;
        let x25519_private: Curve25519SeedBin<'_> =
            x25519_private.as_be_bytes().map_err(unspecified_err)?;

        Ok((
            HpkePublicKey([ml_kem_public.as_ref(), x25519_public.as_ref()].concat()),
            HpkePrivateKey::from([ml_kem_private.as_ref(), x25519_private.as_ref()].concat()),
        ))
    }
}

/// Splits a key or ciphertext into its ML-KEM part and its X25519 part.
///
/// The length of the first part is checked where it is used.
fn split_x25519(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    bytes
        .split_last_chunk::<X25519_LEN>()
        .map(|(ml_kem, x25519)| (ml_kem, x25519.as_slice()))
        .ok_or(aws_lc_rs::error::Unspecified)
        .map_err(unspecified_err)
}

/// `Combiner(ss_M, ss_X, ct_X, pk_X)`, where `ss_X = X25519(private, peer)`.
fn combine(
    ml_kem_secret: &[u8],
    private: &agreement::PrivateKey,
    peer: &[u8],
    x25519_ciphertext: &[u8],
    x25519_public: &[u8],
) -> Result<KemSharedSecret<SHA256_OUTPUT_LEN>, Error> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
    agreement::agree(
        private,
        peer,
        aws_lc_rs::error::Unspecified,
        |x25519_secret| {
            let input = Zeroizing::new(
                [
                    ml_kem_secret,
                    x25519_secret,
                    x25519_ciphertext,
                    x25519_public,
                    LABEL,
                ]
                .concat(),
            );
            <[u8; SHA256_OUTPUT_LEN]>::try_from(digest::digest(&digest::SHA3_256, &input).as_ref())
                .map(KemSharedSecret)
                .map_err(|_| aws_lc_rs::error::Unspecified)
        },
    )
    .map_err(unspecified_err)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::crypto::aws_lc_rs::hpke::{
        X_WING_HKDF_SHA256_AES_128, X_WING_HKDF_SHA256_CHACHA20_POLY1305,
    };
    use crate::crypto::hpke::Hpke;

    /// [draft-ietf-hpke-pq, appendix A.5], with the seed `skRm` also expanded.
    ///
    /// [draft-ietf-hpke-pq, appendix A.5]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05#appendix-A.5
    #[derive(Deserialize)]
    struct TestVector {
        info: String,
        #[serde(rename = "pkRm")]
        public_key: String,
        #[serde(rename = "skRmExpanded")]
        private_key: String,
        enc: String,
        encryptions: Vec<Encryption>,
    }

    #[derive(Deserialize)]
    struct Encryption {
        aad: String,
        pt: String,
        ct: String,
    }

    fn test_vector() -> TestVector {
        serde_json::from_str(include_str!(
            "../../../testdata/hpke-pq-mlkem768-x25519.json"
        ))
        .unwrap()
    }

    #[test]
    fn opens_the_messages_of_the_draft() {
        let vector = test_vector();
        let mut opener = X_WING_HKDF_SHA256_CHACHA20_POLY1305
            .setup_opener(
                &EncapsulatedSecret(hex::decode(vector.enc).unwrap()),
                &hex::decode(vector.info).unwrap(),
                &HpkePrivateKey::from(hex::decode(vector.private_key).unwrap()),
            )
            .unwrap();

        assert_eq!(vector.encryptions.len(), 10);
        for message in vector.encryptions {
            assert_eq!(
                opener
                    .open(
                        &hex::decode(message.aad).unwrap(),
                        &hex::decode(message.ct).unwrap()
                    )
                    .unwrap(),
                hex::decode(message.pt).unwrap()
            );
        }
    }

    #[test]
    fn seals_to_the_public_key_of_the_draft() {
        let vector = test_vector();
        let public_key = HpkePublicKey(hex::decode(vector.public_key).unwrap());
        let private_key = HpkePrivateKey::from(hex::decode(vector.private_key).unwrap());

        let (enc, sealed) = X_WING_HKDF_SHA256_AES_128
            .seal(b"info", b"aad", b"message", &public_key)
            .unwrap();
        assert_eq!(
            X_WING_HKDF_SHA256_AES_128
                .open(&enc, b"info", b"aad", &sealed, &private_key)
                .unwrap(),
            b"message"
        );
    }

    #[test]
    fn lengths_are_those_of_the_draft() {
        let (public_key, private_key) = XWing.generate_key_pair().unwrap();
        assert_eq!(public_key.0.len(), 1216);
        assert_eq!(private_key.secret_bytes().len(), 2432);
        assert_eq!(XWing.encap(&public_key).unwrap().1.0.len(), 1120);
    }

    #[test]
    fn wrong_lengths_are_refused() {
        let (public_key, private_key) = XWing.generate_key_pair().unwrap();
        let (_, enc) = XWing.encap(&public_key).unwrap();
        assert!(XWing.decap(&enc, &private_key).is_ok());

        for length in [0, 31, 32, 1119, 1121] {
            let mut wrong = enc.0.clone();
            wrong.resize(length, 0);
            assert!(
                XWing
                    .decap(&EncapsulatedSecret(wrong), &private_key)
                    .is_err()
            );
        }
        for length in [0, 31, 32, 1215, 1217] {
            let mut wrong = public_key.0.clone();
            wrong.resize(length, 0);
            assert!(XWing.encap(&HpkePublicKey(wrong)).is_err());
        }
    }
}
