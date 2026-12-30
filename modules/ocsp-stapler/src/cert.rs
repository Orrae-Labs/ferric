//! Certificate subject identification, SAN extraction and expiry helpers.

use std::time::SystemTime;

use aws_lc_rs::digest::Context;
use rasn::prelude::*;
use rasn_pkix::{Certificate, SubjectAltName, X520CommonName};
use rustls_pki_types::CertificateDer;

/// The most specific common name in the leaf's subject, else `<SPKI xxxxxxxx>`
/// from the first 4 bytes of the SHA-256 hash of its public key, else
/// `<unknown>`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn cert_identifier(chain: &[CertificateDer<'_>]) -> String {
    if let Some(leaf) = chain.first()
        && let Ok(cert) = rasn::der::decode::<Certificate>(leaf)
    {
        let rasn_pkix::Name::RdnSequence(subject) = &cert.tbs_certificate.subject;
        // The subject begins with the least specific part, such as the country.
        if let Some(name) = subject
            .iter()
            .rev()
            .flat_map(|part| part.iter())
            .filter(|part| part.r#type == Oid::JOINT_ISO_ITU_T_DS_ATTRIBUTE_TYPE_COMMON_NAME)
            .find_map(|part| common_name(part.value.as_bytes()))
        {
            return name;
        }

        // Fallback: first 4 bytes of SHA-256 SPKI hash
        let pub_key = &cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .as_raw_slice();
        let mut hash_ctx = Context::new(&aws_lc_rs::digest::SHA256);
        hash_ctx.update(pub_key);
        let hash = hash_ctx.finish();
        // A SHA-256 digest is 32 bytes, so the first 4 always exist.
        let prefix = hash.as_ref().get(..4).unwrap_or_default();
        return format!("<SPKI {}>", hex::encode(prefix));
    }
    "<unknown>".to_string()
}

/// Decodes a common name in one of the string types that RFC 5280 section 4.1.2.4
/// allows in new certificates.
fn common_name(der: &[u8]) -> Option<String> {
    match rasn::der::decode::<X520CommonName>(der).ok()? {
        X520CommonName::Utf8(name) => Some(name),
        X520CommonName::Printable(name) => {
            Some(String::from_utf8_lossy(name.as_bytes()).into_owned())
        }
        X520CommonName::Teletex(_) | X520CommonName::Universal(_) | X520CommonName::Bmp(_) => None,
    }
}

/// When the leaf certificate expires, or `None` when it cannot be parsed.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn expiry(chain: &[CertificateDer<'_>]) -> Option<SystemTime> {
    let certificate = rasn::der::decode::<Certificate>(chain.first()?).ok()?;
    Some(match certificate.tbs_certificate.validity.not_after {
        rasn_pkix::Time::Utc(not_after) => not_after.into(),
        rasn_pkix::Time::General(not_after) => not_after.into(),
    })
}

/// Best-effort extraction of the certificate's primary SAN (DNS name or IP).
///
/// Returns `None` when the leaf certificate has no Subject Alternative Name
/// extension or no suitable entry.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn primary_san(chain: &[CertificateDer<'_>]) -> Option<String> {
    let leaf = chain.first()?;
    let leaf_cert = rasn::der::decode::<Certificate>(leaf).ok()?;
    let extensions = leaf_cert.tbs_certificate.extensions.as_ref()?;

    let san_ext = extensions
        .iter()
        .find(|e| e.extn_id == Oid::JOINT_ISO_ITU_T_DS_CERTIFICATE_EXTENSION_SUBJECT_ALT_NAME)?;
    let sans = rasn::der::decode::<SubjectAltName>(&san_ext.extn_value).ok()?;
    match sans.first()? {
        rasn_pkix::GeneralName::DnsName(dns) => Some(dns.to_string()),
        rasn_pkix::GeneralName::IpAddress(ip) => {
            let octets: &[u8] = ip;
            <[u8; 16]>::try_from(octets).map_or_else(
                |_| {
                    <[u8; 4]>::try_from(octets)
                        .ok()
                        .map(|v4| std::net::IpAddr::from(v4).to_string())
                },
                |v6| Some(std::net::IpAddr::from(v6).to_string()),
            )
        }
        rasn_pkix::GeneralName::OtherName(_)
        | rasn_pkix::GeneralName::Rfc822Name(_)
        | rasn_pkix::GeneralName::X400Address(_)
        | rasn_pkix::GeneralName::DirectoryName(_)
        | rasn_pkix::GeneralName::EdiPartyName(_)
        | rasn_pkix::GeneralName::Uri(_)
        | rasn_pkix::GeneralName::RegisteredId(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use rcgen::DnType;

    use super::*;

    // Requirement: the log names a certificate by its common name, wherever the
    // subject has it, and by its key without one.
    #[test]
    fn a_certificate_is_named_by_its_common_name() {
        let key = rcgen::KeyPair::generate().unwrap();
        let identifier = |subject: &[(DnType, rcgen::DnValue)]| {
            let mut params = rcgen::CertificateParams::default();
            params.distinguished_name = rcgen::DistinguishedName::new();
            for (part, value) in subject {
                params.distinguished_name.push(part.clone(), value.clone());
            }
            cert_identifier(&[params.self_signed(&key).unwrap().der().clone()])
        };
        let organization = (DnType::OrganizationName, "Example".into());
        let printable = rcgen::DnValue::PrintableString("example.com".try_into().unwrap());
        for name in ["example.com".into(), printable] {
            let name = (DnType::CommonName, name);
            assert_eq!(identifier(std::slice::from_ref(&name)), "example.com");
            assert_eq!(identifier(&[organization.clone(), name]), "example.com");
        }
        assert!(identifier(&[organization]).starts_with("<SPKI "));
    }
}
