use std::path::PathBuf;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SerialNumber, date_time_ymd,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{CertificateError, RootCertStore};

use super::*;
use crate::builder::post_quantum_provider;

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert: CertificateDer<'static>,
}

impl Ca {
    /// A root, or an intermediate of `parent`.
    fn new(name: &str, parent: Option<(&Self, u64)>) -> Self {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        let cert = if let Some((parent, serial)) = parent {
            params.serial_number = Some(serial.into());
            params.signed_by(&key, &parent.issuer).unwrap()
        } else {
            params.self_signed(&key).unwrap()
        };
        Self {
            cert: cert.der().clone(),
            issuer: Issuer::new(params, key),
        }
    }

    fn client(&self, serial: u64) -> CertificateDer<'static> {
        let mut params = CertificateParams::default();
        params.serial_number = Some(serial.into());
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        params.signed_by(&key, &self.issuer).unwrap().der().clone()
    }

    /// A list with `revoked` that expires at the start of `expiry_year`.
    fn crl(&self, revoked: &[u64], expiry_year: i32) -> String {
        let date = date_time_ymd(2020, 1, 1);
        let revoked_certs = revoked.iter().map(|serial| RevokedCertParams {
            serial_number: SerialNumber::from(*serial),
            revocation_time: date,
            reason_code: None,
            invalidity_date: None,
        });
        CertificateRevocationListParams {
            this_update: date,
            next_update: date_time_ymd(expiry_year, 1, 1),
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: revoked_certs.collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.issuer)
        .unwrap()
        .pem()
        .unwrap()
    }
}

struct Lab {
    dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("crl.pem")
    }

    fn write(&self, content: &str) {
        std::fs::write(self.file(), content).unwrap();
    }

    fn verifier(&self, roots: &[&Ca]) -> Result<RevocationVerifier, ClientCrlError> {
        let mut store = RootCertStore::empty();
        for ca in roots {
            store.add(ca.cert.clone()).unwrap();
        }
        let provider = Arc::new(post_quantum_provider());
        RevocationVerifier::new(
            self.file().to_str().unwrap().to_owned(),
            WebPkiClientVerifier::builder_with_provider(store.into(), provider),
        )
    }
}

fn check(
    verifier: &RevocationVerifier,
    client: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Result<(), CertificateError> {
    match verifier.verify_client_cert(client, intermediates, UnixTime::now()) {
        Ok(_) => Ok(()),
        Err(Error::InvalidCertificate(error)) => Err(error),
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn a_certificate_must_be_covered_by_a_list_and_not_be_on_it() {
    let lab = Lab::new();
    let (first, second) = (Ca::new("first", None), Ca::new("second", None));
    lab.write(&first.crl(&[7], 2100));
    let verifier = lab.verifier(&[&first, &second]).unwrap();
    assert_eq!(check(&verifier, &first.client(8), &[]), Ok(()));
    assert_eq!(
        check(&verifier, &first.client(7), &[]),
        Err(CertificateError::Revoked)
    );
    assert_eq!(
        check(&verifier, &second.client(8), &[]),
        Err(CertificateError::UnknownRevocationStatus)
    );

    lab.write(&(first.crl(&[7], 2100) + &second.crl(&[], 2100)));
    let verifier = lab.verifier(&[&first, &second]).unwrap();
    assert_eq!(check(&verifier, &second.client(8), &[]), Ok(()));
}

#[test]
fn the_whole_chain_is_checked() {
    let lab = Lab::new();
    let root = Ca::new("root", None);
    let intermediate = Ca::new("intermediate", Some((&root, 5)));
    let chain = [intermediate.cert.clone()];
    let client = intermediate.client(8);
    let of_intermediate = intermediate.crl(&[], 2100);
    for (of_root, expected) in [
        (
            String::new(),
            Err(CertificateError::UnknownRevocationStatus),
        ),
        (root.crl(&[5], 2100), Err(CertificateError::Revoked)),
        (root.crl(&[8], 2100), Ok(())),
    ] {
        lab.write(&(of_root + &of_intermediate));
        let verifier = lab.verifier(&[&root]).unwrap();
        assert_eq!(check(&verifier, &client, &chain), expected);
    }
}

#[test]
fn an_expired_list_accepts_no_certificate() {
    let lab = Lab::new();
    let ca = Ca::new("ca", None);
    lab.write(&ca.crl(&[], 2021));
    let verifier = lab.verifier(&[&ca]).unwrap();
    std::assert_matches!(
        check(&verifier, &ca.client(8), &[]),
        Err(CertificateError::ExpiredRevocationListContext { .. })
    );
}

#[test]
fn a_list_with_the_signature_of_another_key_is_refused() {
    let lab = Lab::new();
    let (ca, namesake) = (Ca::new("ca", None), Ca::new("ca", None));
    lab.write(&namesake.crl(&[], 2100));
    let verifier = lab.verifier(&[&ca]).unwrap();
    std::assert_matches!(
        verifier.verify_client_cert(&ca.client(8), &[], UnixTime::now()),
        Err(Error::InvalidCertRevocationList(_))
    );
}

#[test]
fn a_changed_file_counts_from_the_next_handshake() {
    let lab = Lab::new();
    let ca = Ca::new("ca", None);
    lab.write(&ca.crl(&[], 2100));
    let verifier = lab.verifier(&[&ca]).unwrap();
    let (seven, eight) = (ca.client(7), ca.client(8));
    let revoked = Err(CertificateError::Revoked);
    assert_eq!(check(&verifier, &seven, &[]), Ok(()));

    lab.write(&ca.crl(&[7], 2100));
    assert_eq!(check(&verifier, &seven, &[]), revoked);

    // The old list stays in use while there is no other one.
    for unusable in [
        "",
        "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n",
    ] {
        lab.write(unusable);
        assert_eq!(check(&verifier, &seven, &[]), revoked);
        assert_eq!(check(&verifier, &eight, &[]), Ok(()));
    }
    std::fs::remove_file(lab.file()).unwrap();
    assert_eq!(check(&verifier, &seven, &[]), revoked);
    assert_eq!(check(&verifier, &eight, &[]), Ok(()));

    lab.write(&ca.crl(&[8], 2100));
    assert_eq!(check(&verifier, &seven, &[]), Ok(()));
    assert_eq!(check(&verifier, &eight, &[]), revoked);
}

// Requirement: tools that copy a list with its times cannot hide a change.
#[cfg(unix)]
#[test]
fn a_replacement_with_the_same_length_and_time_is_seen() {
    let lab = Lab::new();
    let (old, new) = (lab.file(), lab.dir.path().join("new.pem"));
    let write = |path: &std::path::Path, content: &str| {
        std::fs::write(path, content).unwrap();
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
    };
    write(&old, "old");
    let version = FileVersion::of(old.to_str().unwrap()).unwrap();
    assert_eq!(FileVersion::of(old.to_str().unwrap()).unwrap(), version);
    write(&new, "new");
    std::fs::rename(&new, &old).unwrap();
    assert_ne!(FileVersion::of(old.to_str().unwrap()).unwrap(), version);
}

#[test]
fn unusable_files_are_told_apart() {
    let lab = Lab::new();
    let ca = Ca::new("ca", None);
    let refusal = || lab.verifier(&[&ca]).unwrap_err();
    std::assert_matches!(refusal().reason, UnusableCrlFile::Unreadable(_));
    lab.write("");
    let error = refusal();
    assert!(error.to_string().contains("`client_auth_crl`"), "{error}");
    std::assert_matches!(error.reason, UnusableCrlFile::NoLists);
    lab.write("-----BEGIN X509 CRL-----\nAAAA\n");
    std::assert_matches!(refusal().reason, UnusableCrlFile::MalformedPem(_));
    lab.write("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n");
    std::assert_matches!(
        refusal().reason,
        UnusableCrlFile::Refused(VerifierBuilderError::InvalidCrl(_))
    );
}
