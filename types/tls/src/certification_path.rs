//! Certification paths with the properties that tell which clients accept them.
//!
//! The formats are those of draft-ietf-tls-trust-anchor-ids-08.

use std::fmt;

use rustls::TrustAnchorId;
use rustls_pki_types::CertificateDer;

const PROPERTIES_LABEL: &str = "CERTIFICATE PROPERTIES";
const CERTIFICATE_LABEL: &str = "CERTIFICATE";

/// The media type of one certification path with its properties.
pub const MEDIA_TYPE: &str = "application/pem-certificate-chain-with-properties";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificationPathError {
    /// The file is not valid PEM.
    Pem,
    /// A PEM section is neither a certificate nor a list of properties.
    UnexpectedSection,
    /// A certificate comes before the first list of properties.
    MissingProperties,
    /// A list of properties has no certificate after it.
    MissingCertificate,
    /// A length in a list of properties does not match its content.
    PropertyLength,
    /// The properties are not in ascending order of their types, or one is there twice.
    PropertyOrder,
    TrustAnchorId,
    TrustAnchorGroups,
}

impl fmt::Display for CertificationPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pem => "the file is not valid PEM",
            Self::UnexpectedSection => {
                "a PEM section is neither a certificate nor certificate properties"
            }
            Self::MissingProperties => "a certificate has no certificate properties before it",
            Self::MissingCertificate => "certificate properties have no certificate after them",
            Self::PropertyLength => "certificate properties are cut off or have extra bytes",
            Self::PropertyOrder => "certificate properties are out of order or repeated",
            Self::TrustAnchorId => "a trust anchor ID is invalid",
            Self::TrustAnchorGroups => "a list of trust anchor groups is invalid",
        })
    }
}

impl std::error::Error for CertificationPathError {}

/// An encoded base-128 integer of any size. Longer encodings are higher numbers,
/// because the shortest encoding is the only valid one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Component<'a> {
    length: usize,
    encoded: &'a [u8],
}

impl<'a> Component<'a> {
    /// The first integer of `bytes`, and the bytes after it.
    fn split_from(bytes: &'a [u8]) -> Option<(Self, &'a [u8])> {
        if bytes.first() == Some(&INFINITY) {
            return None;
        }
        let last = bytes.iter().position(|byte| byte & 0x80 == 0)?;
        let (encoded, rest) = bytes.split_at_checked(last + 1)?;
        let length = encoded.len();
        Some((Self { length, encoded }, rest))
    }
}

/// The highest value of a component without a limit.
const INFINITY: u8 = 0x80;

/// The lowest and the highest value of a component. Without a highest one, there is no limit.
type ComponentRange<'a> = (Component<'a>, Option<Component<'a>>);

/// The IDs of related trust anchor groups, in the binary form of section 5.3.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchorIdPattern(Vec<u8>);

impl TrustAnchorIdPattern {
    fn split_range(pattern: &[u8]) -> Option<(ComponentRange<'_>, &[u8])> {
        let (min, rest) = Component::split_from(pattern)?;
        if let Some(rest) = rest.strip_prefix(&[INFINITY]) {
            return Some(((min, None), rest));
        }
        let (max, rest) = Component::split_from(rest)?;
        Some(((min, Some(max)), rest))
    }

    #[must_use]
    pub fn contains(&self, id: &TrustAnchorId) -> bool {
        let mut pattern = self.0.as_slice();
        let mut id = id.as_ref();
        while !id.is_empty() {
            let Some(((component, rest_of_id), ((min, max), rest_of_pattern))) =
                Component::split_from(id).zip(Self::split_range(pattern))
            else {
                return false;
            };
            if component < min || max.is_some_and(|max| max < component) {
                return false;
            }
            (id, pattern) = (rest_of_id, rest_of_pattern);
        }
        pattern.is_empty()
    }
}

impl TryFrom<&[u8]> for TrustAnchorIdPattern {
    type Error = CertificationPathError;

    fn try_from(pattern: &[u8]) -> Result<Self, Self::Error> {
        let mut rest = pattern;
        while !rest.is_empty() {
            (_, rest) = Self::split_range(rest).ok_or(CertificationPathError::TrustAnchorGroups)?;
        }
        Ok(Self(pattern.to_vec()))
    }
}

/// The `CertificatePropertyList` of a certification path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateProperties {
    trust_anchor_id: Option<TrustAnchorId>,
    trust_anchor_groups: Vec<TrustAnchorIdPattern>,
}

impl CertificateProperties {
    const TRUST_ANCHOR_ID: u16 = 0;
    const TRUST_ANCHOR_GROUPS: u16 = 1;

    pub(crate) const fn new(
        trust_anchor_id: TrustAnchorId,
        trust_anchor_groups: Vec<TrustAnchorIdPattern>,
    ) -> Self {
        Self {
            trust_anchor_id: Some(trust_anchor_id),
            trust_anchor_groups,
        }
    }

    /// The ID of the trust anchor that issued the path.
    #[must_use]
    pub const fn trust_anchor_id(&self) -> Option<&TrustAnchorId> {
        self.trust_anchor_id.as_ref()
    }

    /// Whether there is any trust anchor that a client can request to get the path.
    #[must_use]
    pub const fn can_match(&self) -> bool {
        self.trust_anchor_id.is_some() || !self.trust_anchor_groups.is_empty()
    }

    /// Whether a client that requests the trust anchors `requested` accepts the path.
    #[must_use]
    pub fn matches(&self, requested: &[TrustAnchorId]) -> bool {
        requested.iter().any(|id| {
            self.trust_anchor_id.as_ref() == Some(id)
                || self
                    .trust_anchor_groups
                    .iter()
                    .any(|group| group.contains(id))
        })
    }

    fn parse_trust_anchor_id(id: &[u8]) -> Result<TrustAnchorId, CertificationPathError> {
        let mut rest = id;
        while !rest.is_empty() {
            (_, rest) = Component::split_from(rest).ok_or(CertificationPathError::TrustAnchorId)?;
        }
        TrustAnchorId::new(id.to_vec()).ok_or(CertificationPathError::TrustAnchorId)
    }

    fn parse_trust_anchor_groups(
        list: &[u8],
    ) -> Result<Vec<TrustAnchorIdPattern>, CertificationPathError> {
        const INVALID: CertificationPathError = CertificationPathError::TrustAnchorGroups;

        let (mut patterns, rest) = split_vector(list).ok_or(INVALID)?;
        if patterns.is_empty() || !rest.is_empty() {
            return Err(INVALID);
        }
        let mut groups = Vec::new();
        while let Some((&length, rest)) = patterns.split_first() {
            let (pattern, rest) = rest.split_at_checked(usize::from(length)).ok_or(INVALID)?;
            groups.push(TrustAnchorIdPattern::try_from(pattern)?);
            patterns = rest;
        }
        Ok(groups)
    }
}

/// The content of the vector with a length of 16 bits that `bytes` starts with, and the bytes
/// after it.
fn split_vector(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

impl TryFrom<&[u8]> for CertificateProperties {
    type Error = CertificationPathError;

    /// Decodes a `CertificatePropertyList`. Properties of unknown types are ignored, as the draft
    /// requires.
    fn try_from(list: &[u8]) -> Result<Self, Self::Error> {
        const LENGTH: CertificationPathError = CertificationPathError::PropertyLength;

        let (mut entries, rest) = split_vector(list).ok_or(LENGTH)?;
        if !rest.is_empty() {
            return Err(LENGTH);
        }
        let mut properties = Self::default();
        let mut previous_type = None;
        while !entries.is_empty() {
            let (property_type, rest) = entries.split_first_chunk().ok_or(LENGTH)?;
            let property_type = u16::from_be_bytes(*property_type);
            let (value, rest) = split_vector(rest).ok_or(LENGTH)?;
            if previous_type.is_some_and(|previous| previous >= property_type) {
                return Err(CertificationPathError::PropertyOrder);
            }
            match property_type {
                Self::TRUST_ANCHOR_ID => {
                    properties.trust_anchor_id = Some(Self::parse_trust_anchor_id(value)?);
                }
                Self::TRUST_ANCHOR_GROUPS => {
                    properties.trust_anchor_groups = Self::parse_trust_anchor_groups(value)?;
                }
                _ => {}
            }
            previous_type = Some(property_type);
            entries = rest;
        }
        Ok(properties)
    }
}

/// A certificate, the ones that certify it in order, and their properties. The trust anchor is
/// not in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificationPath {
    pub properties: CertificateProperties,
    pub end_entity: CertificateDer<'static>,
    pub intermediates: Vec<CertificateDer<'static>>,
}

impl CertificationPath {
    /// Reads a PEM credential list (section 7.5): paths that each start with their properties.
    ///
    /// # Errors
    ///
    /// Returns an error if the file has another structure or invalid properties. A file without
    /// any path is an empty list.
    pub fn parse_pem_list(pem: &[u8]) -> Result<Vec<Self>, CertificationPathError> {
        let sections = pem::parse_many(pem).map_err(|_error| CertificationPathError::Pem)?;
        // The parser skips a section without an end.
        let started = pem
            .split(|byte| *byte == b'\n')
            .filter(|line| line.trim_ascii_start().starts_with(b"-----BEGIN "));
        if started.count() != sections.len() {
            return Err(CertificationPathError::Pem);
        }
        let mut sections = sections.into_iter().peekable();
        let mut paths = Vec::new();
        while let Some(section) = sections.next() {
            match section.tag() {
                PROPERTIES_LABEL => {}
                CERTIFICATE_LABEL => return Err(CertificationPathError::MissingProperties),
                _ => return Err(CertificationPathError::UnexpectedSection),
            }
            let properties = CertificateProperties::try_from(section.contents())?;
            let mut certificates = std::iter::from_fn(|| {
                sections
                    .next_if(|section| section.tag() == CERTIFICATE_LABEL)
                    .map(|section| CertificateDer::from(section.into_contents()))
            });
            paths.push(Self {
                properties,
                end_entity: certificates
                    .next()
                    .ok_or(CertificationPathError::MissingCertificate)?,
                intermediates: certificates.collect(),
            });
        }
        Ok(paths)
    }

    /// The certificates in the order in which TLS sends them.
    #[must_use]
    pub fn into_chain(self) -> Vec<CertificateDer<'static>> {
        std::iter::once(self.end_entity)
            .chain(self.intermediates)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The property list of section 7.3 of the draft.
    const EXAMPLE: &str = "ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==";

    fn bytes(hex: &str) -> Vec<u8> {
        assert!(hex.len().is_multiple_of(2));
        (0..hex.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&hex[start..start + 2], 16).unwrap())
            .collect()
    }

    fn id(hex: &str) -> TrustAnchorId {
        TrustAnchorId::new(bytes(hex)).unwrap()
    }

    fn pem_section(label: &str, base64: &str) -> String {
        format!("-----BEGIN {label}-----\n{base64}\n-----END {label}-----\n")
    }

    fn example() -> CertificateProperties {
        let pem = pem::parse(pem_section(PROPERTIES_LABEL, EXAMPLE)).unwrap();
        CertificateProperties::try_from(pem.contents()).unwrap()
    }

    // Requirement: the test vectors of appendix B of the draft.
    #[test]
    fn patterns_contain_the_ids_of_the_draft() {
        let vectors: [(&str, &[&str], &[&str]); 2] = [
            (
                "81fd5981fd597b8348861580",
                &[
                    "81fd597b8615",
                    "81fd59822c8704",
                    "81fd598348868d1f",
                    "81fd59834881ffffffffffffffff7f",
                    "81fd59834882808080808080808000",
                ],
                &[
                    "81fd597b",
                    "81fd597b861500",
                    "81fd5a7b8615",
                    "81fd5983748615",
                    "81fd597b853c",
                    "8081fd597b8615",
                    "81fd597b8695",
                ],
            ),
            (
                "81fd5981fd598280808080808080800182808080808080808003",
                &[
                    "81fd5982808080808080808001",
                    "81fd5982808080808080808002",
                    "81fd5982808080808080808003",
                ],
                &[
                    "81fd5902",
                    "81fd5982808080808080808000",
                    "81fd5982808080808080808004",
                ],
            ),
        ];
        for (pattern, contained, not_contained) in vectors {
            let pattern = TrustAnchorIdPattern::try_from(bytes(pattern).as_slice()).unwrap();
            for hex in contained {
                assert!(pattern.contains(&id(hex)), "{hex}");
            }
            for hex in not_contained {
                assert!(!pattern.contains(&id(hex)), "{hex}");
            }
        }
        for invalid in ["81fd59", "81fd", "81fd5981ffff", "8042"] {
            assert_eq!(
                TrustAnchorIdPattern::try_from(bytes(invalid).as_slice()),
                Err(CertificationPathError::TrustAnchorGroups),
                "{invalid}"
            );
        }
    }

    // Requirement: a path matches its own trust anchor ID and the groups in its patterns. The
    // example of the draft has the ID 32473.1 and the groups 2187.2.{100-200} and
    // 32473.3.{42-}.{100-200}.
    #[test]
    fn properties_match_the_id_and_the_groups() {
        let properties = example();
        assert_eq!(properties.trust_anchor_id(), Some(&id("81fd5901")));
        for (requested, expected) in [
            (vec!["81fd5901"], true),
            (vec!["81fd5902"], false),
            (vec!["910b0264"], true),
            (vec!["910b0263"], false),
            (vec!["81fd59032a64"], true),
            (vec!["81fd59032964"], false),
            (vec!["81fd5902", "81fd5901"], true),
            (vec![], false),
        ] {
            let requested: Vec<_> = requested.into_iter().map(id).collect();
            assert_eq!(properties.matches(&requested), expected, "{requested:?}");
        }
        assert!(!CertificateProperties::default().matches(&[id("81fd5901")]));
    }

    // Requirement: lists that are cut off, have extra bytes, are out of order or have a type
    // twice are errors, and unknown types are not.
    #[test]
    fn invalid_property_lists_are_refused() {
        use CertificationPathError as Error;

        for (list, expected) in [
            ("0000", Ok(CertificateProperties::default())),
            ("000500090001ff", Ok(CertificateProperties::default())),
            ("", Err(Error::PropertyLength)),
            ("0001", Err(Error::PropertyLength)),
            ("000000", Err(Error::PropertyLength)),
            ("000400000001", Err(Error::PropertyLength)),
            ("00080009000000080000", Err(Error::PropertyOrder)),
            ("00080009000000090000", Err(Error::PropertyOrder)),
            ("000400000000", Err(Error::TrustAnchorId)),
            ("0005000000018000", Err(Error::PropertyLength)),
            ("00050000000180", Err(Error::TrustAnchorId)),
            ("000400010000", Err(Error::TrustAnchorGroups)),
            ("0006000100020000", Err(Error::TrustAnchorGroups)),
            ("00080001000400020542", Err(Error::TrustAnchorGroups)),
        ] {
            assert_eq!(
                CertificateProperties::try_from(bytes(list).as_slice()),
                expected,
                "{list}"
            );
        }
    }

    // Requirement: each path starts with its properties, then its certificate, then the
    // certificates that certify it.
    #[test]
    fn a_credential_list_has_one_path_per_property_list() {
        use CertificationPathError as Error;

        let properties = pem_section(PROPERTIES_LABEL, EXAMPLE);
        let no_properties = pem_section(PROPERTIES_LABEL, "AAA=");
        let certificate = |base64| pem_section(CERTIFICATE_LABEL, base64);
        let list = [
            &properties,
            &certificate("AQ=="),
            &certificate("Ag=="),
            &no_properties,
            &certificate("Aw=="),
        ]
        .map(String::as_str)
        .concat();
        let paths = CertificationPath::parse_pem_list(list.as_bytes()).unwrap();
        let chains: Vec<_> = paths
            .into_iter()
            .map(|path| (path.properties.clone(), path.into_chain()))
            .collect();
        assert_eq!(
            chains,
            [
                (example(), vec![vec![1].into(), vec![2].into()]),
                (CertificateProperties::default(), vec![vec![3].into()]),
            ]
        );

        assert_eq!(CertificationPath::parse_pem_list(b""), Ok(Vec::new()));
        for (list, expected) in [
            (certificate("AQ=="), Error::MissingProperties),
            (properties.clone(), Error::MissingCertificate),
            (
                properties.clone() + &no_properties + &certificate("AQ=="),
                Error::MissingCertificate,
            ),
            ("-----BEGIN CERTIFICATE-----\nAQ==".to_string(), Error::Pem),
            (
                properties + &certificate("AQ==") + &pem_section("PRIVATE KEY", "AQ=="),
                Error::UnexpectedSection,
            ),
        ] {
            assert_eq!(
                CertificationPath::parse_pem_list(list.as_bytes()),
                Err(expected)
            );
        }
    }
}
