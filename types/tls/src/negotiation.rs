//! The choice of a certificate by the trust anchors that a client requests.

use std::sync::Arc;

use rustls::TrustAnchorId;
use rustls::server::{ClientHello, ResolvedServerCert, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::certification_path::CertificateProperties;

/// A certificate that only clients get which request its trust anchor.
#[derive(Clone, Debug)]
pub struct NegotiatedCertificate {
    pub properties: CertificateProperties,
    pub certified_key: Arc<CertifiedKey>,
}

/// The first of `candidates` that a client accepts, or else the fallback.
///
/// The trust anchors of all candidates that have a signature scheme of the client go to the
/// client, which can try again with one of them (section 5.6 of
/// draft-ietf-tls-trust-anchor-ids-08).
#[must_use]
pub fn negotiate(
    candidates: &[NegotiatedCertificate],
    client_hello: ClientHello<'_>,
    fallback: impl FnOnce() -> Option<ResolvedServerCert>,
) -> Option<ResolvedServerCert> {
    let Some(requested) = client_hello.trust_anchors() else {
        return fallback();
    };
    let usable = || {
        candidates.iter().filter(|candidate| {
            let key = &candidate.certified_key.key;
            key.choose_scheme(client_hello.signature_schemes())
                .is_some()
        })
    };
    let mut resolved = usable()
        .find(|candidate| candidate.properties.matches(requested))
        .map(|candidate| ResolvedServerCert {
            certified_key: Arc::clone(&candidate.certified_key),
            matches_trust_anchor: true,
            available_trust_anchors: Vec::new(),
        })
        .or_else(fallback)?;
    let mut available: Vec<TrustAnchorId> = Vec::new();
    for id in usable().filter_map(|candidate| candidate.properties.trust_anchor_id()) {
        if !available.contains(id) {
            available.push(id.clone());
        }
    }
    resolved.available_trust_anchors = available;
    Some(resolved)
}

/// Gives a client the first certificate whose trust anchor it requests, or else the one of
/// another resolver.
#[derive(Debug)]
pub struct NegotiatingResolver {
    pub candidates: Vec<NegotiatedCertificate>,
    pub fallback: Arc<dyn ResolvesServerCert>,
}

impl ResolvesServerCert for NegotiatingResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.fallback.resolve(client_hello)
    }

    fn resolve_path(&self, client_hello: ClientHello<'_>) -> Option<ResolvedServerCert> {
        negotiate(&self.candidates, client_hello, || {
            self.fallback.resolve_path(client_hello)
        })
    }
}

#[cfg(test)]
mod tests {
    use rustls::client::ServerTrustAnchors;
    use rustls::{ClientConfig, ClientConnection, Error, ServerConfig, ServerConnection};
    use rustls_pki_types::CertificateDer;

    use super::*;

    fn id(last_component: u8) -> TrustAnchorId {
        TrustAnchorId::new(vec![0x81, 0xfd, 0x59, last_component]).unwrap()
    }

    fn certified_key(algorithm: &'static rcgen::SignatureAlgorithm) -> Arc<CertifiedKey> {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let signing_key = crate::builder::post_quantum_provider()
            .key_provider
            .load_private_key(key.serialize_der().try_into().unwrap())
            .unwrap();
        Arc::new(CertifiedKey::new(
            vec![certificate.der().clone()],
            signing_key,
        ))
    }

    fn candidate(last_component: u8, certified_key: &Arc<CertifiedKey>) -> NegotiatedCertificate {
        let list = [0, 8, 0, 0, 0, 4, 0x81, 0xfd, 0x59, last_component];
        NegotiatedCertificate {
            properties: CertificateProperties::try_from(list.as_slice()).unwrap(),
            certified_key: Arc::clone(certified_key),
        }
    }

    /// The certificate that a client gets, and the answer to its trust anchors.
    fn connect(
        resolver: Arc<dyn ResolvesServerCert>,
        trust_anchors: Option<Vec<TrustAnchorId>>,
    ) -> Result<(CertificateDer<'static>, ServerTrustAnchors), Error> {
        let server: ServerConfig = crate::builder::server_config_builder()?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        let mut server = ServerConnection::new(Arc::new(server))?;
        let mut client: ClientConfig =
            crate::client::unverified_client_config_builder()?.with_no_client_auth();
        client.trust_anchors = trust_anchors;
        let mut client =
            ClientConnection::new(Arc::new(client), "example.com".try_into().unwrap())?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut records = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut records).unwrap();
            }
            let mut records = records.as_slice();
            while !records.is_empty() {
                server.read_tls(&mut records).unwrap();
                server.process_new_packets()?;
            }
            let mut records = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut records).unwrap();
            }
            let mut records = records.as_slice();
            while !records.is_empty() {
                client.read_tls(&mut records).unwrap();
                client.process_new_packets()?;
            }
        }
        let certificate = client.peer_certificates().unwrap()[0].clone();
        Ok((certificate, client.server_trust_anchors().clone()))
    }

    // Requirement (draft-ietf-tls-trust-anchor-ids-08, sections 5.4 to 5.6): a client gets the
    // preferred certificate among those that match, with the mark that it matches, and
    // otherwise the fallback without the mark. Clients that send the extension also get the
    // list of trust anchors.
    #[test]
    fn a_client_gets_the_certificate_that_it_requests() {
        let [fallback, first, second] =
            [(); 3].map(|()| certified_key(&rcgen::PKCS_ECDSA_P384_SHA384));
        let resolver = Arc::new(NegotiatingResolver {
            candidates: vec![
                candidate(1, &first),
                candidate(2, &second),
                candidate(1, &second),
            ],
            fallback: Arc::new(rustls::sign::SingleCertAndKey::from(Arc::clone(&fallback))),
        });
        for (requested, expected, matched) in [
            (None, &fallback, false),
            (Some(vec![]), &fallback, false),
            (Some(vec![id(3)]), &fallback, false),
            (Some(vec![id(2)]), &second, true),
            (Some(vec![id(3), id(1)]), &first, true),
            (Some(vec![id(2), id(1)]), &first, true),
        ] {
            let available = match requested {
                Some(_) => vec![id(1), id(2)],
                None => Vec::new(),
            };
            let answer = connect(resolver.clone(), requested).unwrap();
            assert_eq!(
                answer,
                (
                    expected.cert[0].clone(),
                    ServerTrustAnchors { matched, available }
                )
            );
        }
    }

    // Requirement: a candidate whose signature scheme the client does not support is neither
    // sent nor offered.
    #[test]
    fn a_certificate_without_a_common_signature_scheme_is_left_out() {
        #[derive(Debug)]
        struct UnusableKey;

        impl rustls::sign::SigningKey for UnusableKey {
            fn choose_scheme(
                &self,
                _offered: &[rustls::SignatureScheme],
            ) -> Option<Box<dyn rustls::sign::Signer>> {
                None
            }

            fn algorithm(&self) -> rustls::SignatureAlgorithm {
                rustls::SignatureAlgorithm::ECDSA
            }
        }

        let fallback = certified_key(&rcgen::PKCS_ECDSA_P384_SHA384);
        let unusable = Arc::new(CertifiedKey::new(
            fallback.cert.clone(),
            Arc::new(UnusableKey),
        ));
        let resolver = Arc::new(NegotiatingResolver {
            candidates: vec![candidate(1, &unusable)],
            fallback: Arc::new(rustls::sign::SingleCertAndKey::from(Arc::clone(&fallback))),
        });
        let answer = connect(resolver, Some(vec![id(1)])).unwrap();
        assert_eq!(
            answer,
            (fallback.cert[0].clone(), ServerTrustAnchors::default())
        );
    }

    // Requirement: a resolver cannot claim a match with a client that requested nothing.
    #[test]
    fn a_match_is_only_told_to_clients_that_sent_the_extension() {
        #[derive(Debug)]
        struct AlwaysMatches(Arc<CertifiedKey>);

        impl ResolvesServerCert for AlwaysMatches {
            fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }

            fn resolve_path(&self, _client_hello: ClientHello<'_>) -> Option<ResolvedServerCert> {
                Some(ResolvedServerCert {
                    certified_key: Arc::clone(&self.0),
                    matches_trust_anchor: true,
                    available_trust_anchors: vec![id(1)],
                })
            }
        }

        let resolver = Arc::new(AlwaysMatches(certified_key(&rcgen::PKCS_ECDSA_P384_SHA384)));
        let (_, answer) = connect(resolver.clone(), None).unwrap();
        assert_eq!(answer, ServerTrustAnchors::default());
        let (_, answer) = connect(resolver, Some(Vec::new())).unwrap();
        assert!(answer.matched);
    }
}
