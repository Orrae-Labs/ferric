//! Mutual TLS (mTLS) client certificate storage.
//!
//! When mTLS is enabled and the client presents a certificate, the
//! certificate chain is stored in [`HttpContext::extensions`](crate::HttpContext::extensions)
//! as [`MtlsCertificates`]. Modules can retrieve it to access client
//! certificate details (e.g. Common Name for authentication).

use rasn::types::Oid;
use rasn_pkix::{Certificate, Name, X520CommonName};

/// The client certificate chain from a mutual TLS handshake.
///
/// Stored in [`HttpContext::extensions`](crate::HttpContext::extensions) when
/// mTLS is enabled and the client presents a certificate.
pub struct MtlsCertificates(pub Vec<rustls_pki_types::CertificateDer<'static>>);

impl typemap_rev::TypeMapKey for MtlsCertificates {
    /// The stored value is the certificate chain itself.
    type Value = Self;
}

impl MtlsCertificates {
    /// The common name in the subject of the client certificate.
    ///
    /// A subject goes from the least to the most specific name, as in
    /// `C=US, O=Example, CN=client`, so with several common names, the last one
    /// counts. `None` if there is none, or if it cannot be read as text or has
    /// control characters, which could forge a line in a header or a log.
    #[must_use]
    pub fn common_name(&self) -> Option<String> {
        let certificate = rasn::der::decode::<Certificate>(self.0.first()?).ok()?;
        let Name::RdnSequence(names) = certificate.tbs_certificate.subject;
        let common_name = names
            .iter()
            .flat_map(|name| name.to_vec())
            .rfind(|name| name.r#type == Oid::JOINT_ISO_ITU_T_DS_ATTRIBUTE_TYPE_COMMON_NAME)?;
        // `rasn_pkix::CommonName` allows only `PrintableString`, but most
        // certificates have a `UTF8String`.
        let encoded = rasn::der::encode(&common_name.value).ok()?;
        let text = match rasn::der::decode::<X520CommonName>(&encoded).ok()? {
            X520CommonName::Utf8(text) => text,
            X520CommonName::Printable(text) => String::from_utf8(text.into_vec()).ok()?,
            X520CommonName::Teletex(text) => String::from_utf8(text.into_vec()).ok()?,
            X520CommonName::Bmp(text) => String::from_utf16(&text.into_vec()).ok()?,
            X520CommonName::Universal(text) => utf32_be(text.value.as_bytes())?,
        };
        (!text.chars().any(char::is_control)).then_some(text)
    }
}

fn utf32_be(bytes: &[u8]) -> Option<String> {
    let (characters, []) = bytes.as_chunks::<4>() else {
        return None;
    };
    characters
        .iter()
        .map(|character| char::from_u32(u32::from_be_bytes(*character)))
        .collect()
}

#[cfg(test)]
mod tests {
    use rasn::types::{Any, BitString, SetOf, TeletexString};
    use rasn_pkix::{
        AlgorithmIdentifier, AttributeTypeAndValue, RelativeDistinguishedName,
        SubjectPublicKeyInfo, TbsCertificate, Time, Validity,
    };

    use super::*;
    use crate::HttpContext;
    use crate::variables::resolve_variable;

    const CN: &Oid = Oid::JOINT_ISO_ITU_T_DS_ATTRIBUTE_TYPE_COMMON_NAME;
    const O: &Oid = Oid::JOINT_ISO_ITU_T_DS_ATTRIBUTE_TYPE_ORGANISATION_NAME;

    fn utf8(text: &str) -> Vec<u8> {
        rasn::der::encode(&text.to_owned()).unwrap()
    }

    /// What `{{mtls.cn}}` is for a certificate whose subject has these names, a
    /// relative distinguished name each.
    fn mtls_cn(names: &[&[(&Oid, Vec<u8>)]]) -> String {
        let algorithm = AlgorithmIdentifier {
            algorithm: CN.to_owned(),
            parameters: None,
        };
        let subject = names
            .iter()
            .map(|name| {
                RelativeDistinguishedName::from(SetOf::from_vec(
                    name.iter()
                        .map(|(kind, value)| AttributeTypeAndValue {
                            r#type: (*kind).to_owned(),
                            value: Any::new(value.clone()),
                        })
                        .collect(),
                ))
            })
            .collect();
        let certificate = Certificate {
            tbs_certificate: TbsCertificate {
                version: rasn_pkix::Version::V3,
                serial_number: 1.into(),
                signature: algorithm.clone(),
                issuer: Name::RdnSequence(Vec::new()),
                validity: Validity {
                    not_before: Time::Utc(rasn::types::UtcTime::default()),
                    not_after: Time::Utc(rasn::types::UtcTime::default()),
                },
                subject: Name::RdnSequence(subject),
                subject_public_key_info: SubjectPublicKeyInfo {
                    algorithm: algorithm.clone(),
                    subject_public_key: BitString::new(),
                },
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: None,
            },
            signature_algorithm: algorithm,
            signature_value: BitString::new(),
        };
        let mut ctx = HttpContext::default();
        let der = rasn::der::encode(&certificate).unwrap();
        ctx.insert::<MtlsCertificates>(MtlsCertificates(vec![der.into()]));
        resolve_variable("mtls.cn", &ctx).unwrap()
    }

    // Requirement: the common name is found wherever it is in the subject. If
    // there are several, the most specific one is the client's.
    #[test]
    fn the_common_name_is_the_most_specific_one() {
        let name = |text| (CN, utf8(text));
        let organization = || (O, utf8("Example"));
        assert_eq!(mtls_cn(&[&[name("client")]]), "client");
        assert_eq!(mtls_cn(&[&[organization()], &[name("client")]]), "client");
        assert_eq!(mtls_cn(&[&[name("client")], &[organization()]]), "client");
        assert_eq!(mtls_cn(&[&[organization(), name("client")]]), "client");
        assert_eq!(
            mtls_cn(&[&[name("Users")], &[organization()], &[name("client")]]),
            "client"
        );
        assert_eq!(mtls_cn(&[&[organization()]]), "");
        assert_eq!(mtls_cn(&[]), "");
    }

    #[test]
    fn the_common_name_can_have_any_string_type() {
        let encodings = [
            utf8("Zoë"),
            [&[30, 6][..], b"\0Z\0o\0\xeb"].concat(),
            rasn::der::encode(&TeletexString::from_bytes("Zoë".as_bytes()).unwrap()).unwrap(),
        ];
        for encoding in encodings {
            assert_eq!(mtls_cn(&[&[(CN, encoding)]]), "Zoë");
        }
        let universal = [&[28, 12][..], b"\0\0\0Z\0\0\0o\0\0\0e"].concat();
        assert_eq!(mtls_cn(&[&[(CN, universal)]]), "Zoe");
        // An integer is no name.
        assert_eq!(mtls_cn(&[&[(CN, vec![2, 1, 7])]]), "");
    }

    // Requirement: a name cannot start another line in a header or a log. It is
    // not shortened either, as it would then be that of another client.
    #[test]
    fn a_common_name_with_control_characters_is_not_used() {
        for text in [
            "admin\r\nX-Role: admin",
            "admin\n",
            "admin\0",
            "a\tb",
            "\u{85}",
        ] {
            assert_eq!(mtls_cn(&[&[(CN, utf8(text))]]), "", "{text:?}");
            // An earlier name does not take its place.
            let names = [&[(CN, utf8("Users"))][..], &[(CN, utf8(text))]];
            assert_eq!(mtls_cn(&names), "", "{text:?}");
        }
    }
}
