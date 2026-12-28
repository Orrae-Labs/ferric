//! Client certificates in configurations that `ferron-kdl2ferron` has converted.

use std::process::Command;

use ferron_kdl2ferron::{Conversion, convert_file};

use crate::support::{Ca, Ferron, Identity, free_port, get_tls};
use crate::{GLOBAL, Lab};

fn convert(lab: &Lab, kdl: &str) -> Conversion {
    let path = lab.path().join("ferron.kdl");
    std::fs::write(&path, kdl).unwrap();
    convert_file(&path).unwrap()
}

/// Fails unless `ferron validate` accepts `config`.
fn assert_valid(lab: &Lab, config: &str) {
    let path = lab.path().join("converted.conf");
    std::fs::write(&path, config).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ferron"))
        .args(["validate", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    assert!(output.status.success(), "{text}\n{config}");
}

// Requirement: the converted configuration loads, and asks for the client
// certificates that the Ferron 2 configuration asked for.
#[test]
fn client_certificates_are_required_after_a_migration() {
    let lab = Lab::new();
    let (cert, key) = (lab.server.cert.display(), lab.server.key.display());
    let tls = format!("tls \"{cert}\" \"{key}\"");
    let file = format!("tls_client_certificate \"{}\"", lab.ca.cert.display());
    let off = "tls_client_certificate #false";
    let known = lab.ca.client("known");
    let stranger = Ca::new(lab.path(), "stranger").client("edge");
    for (case, (server_wide, host, is_required)) in [
        (format!("globals {{\n{file}\n}}"), tls.clone(), true),
        (format!("* {{\n{file}\n}}"), tls.clone(), true),
        (String::new(), format!("{tls}\n{file}"), true),
        (String::new(), format!("{file}\n{tls}"), true),
        // Ferron 2 ignored the setting of a host.
        (
            format!("globals {{\n{file}\n}}"),
            format!("{tls}\n{off}"),
            true,
        ),
        (
            format!("globals {{\n{file}\n}}\n* {{\n{off}\n}}"),
            tls.clone(),
            false,
        ),
        (String::new(), format!("{tls}\n{off}"), false),
    ]
    .into_iter()
    .enumerate()
    {
        let port = free_port();
        let kdl = format!("{server_wide}\nlocalhost:{port} {{\n{host}\nstatus 200\n}}\n");
        let converted = convert(&lab, &kdl);
        assert!(converted.warnings.is_empty(), "{:?}", converted.warnings);
        assert_valid(&lab, &converted.config);
        let config = format!("{GLOBAL}\n{}", converted.config);
        let _ferron = Ferron::start(lab.path(), &format!("converted-{case}"), port, &config);
        let status = |identity| {
            let response = get_tls(port, &lab.ca.roots(), identity, "localhost", &[]);
            response.ok().map(|response| response.status)
        };
        assert_eq!(status(Some(&known)), Some(200), "{config}");
        let without_certificate = (!is_required).then_some(200);
        assert_eq!(status(None), without_certificate, "{config}");
        assert_eq!(status(Some(&stranger)), without_certificate, "{config}");
    }

    // In Ferron 2, a directive without a value has the value `#true`.
    for system in ["tls_client_certificate #true", "tls_client_certificate"] {
        for kdl in [
            format!("globals {{\n{system}\n}}\napp.test {{\n{tls}\n}}"),
            format!("* {{\n{system}\n}}\napp.test {{\n{tls}\n}}"),
            format!("app.test {{\n{tls}\n{system}\n}}"),
        ] {
            let Conversion { config, warnings } = convert(&lab, &kdl);
            assert_valid(&lab, &config);
            assert!(
                warnings.is_empty() && config.contains("client_auth_ca \"system\""),
                "{config}"
            );
        }
    }
}

// Requirement: a host on another port keeps the TLS settings that Ferron 2 took
// from `*` or `globals`, with and without client certificates.
#[test]
fn hosts_on_other_ports_keep_tls_after_a_migration() {
    let lab = Lab::new();
    let tls_of = |identity: &Identity| {
        let (cert, key) = (identity.cert.display(), identity.key.display());
        format!("tls \"{cert}\" \"{key}\"")
    };
    let tls = tls_of(&lab.server);
    let other_tls = tls_of(&Ca::new(lab.path(), "other").server());
    let file = format!("tls_client_certificate \"{}\"", lab.ca.cert.display());
    let known = lab.ca.client("known");
    let port = free_port();
    let cases = [
        format!("* {{\n{tls}\n}}\nlocalhost:{port} {{\nstatus 200\n}}"),
        format!("globals {{\n{tls}\n}}\nlocalhost:{port} {{\nstatus 200\n}}"),
        format!("* {{\n{tls}\n}}\napp.test,localhost:{port} {{\nstatus 200\n}}"),
        format!("* {{\n{tls}\n}}\n*:{port} {{\nstatus 200\n}}"),
        // The nearest block counts, and only for the hosts on its port.
        format!(
            "* {{\n{other_tls}\n}}\n*:{port} {{\n{tls}\n}}\n\
             app.test,localhost:{port} {{\nstatus 200\n}}"
        ),
        format!(
            "globals {{\n{other_tls}\n}}\n* {{\n{tls}\n}}\nlocalhost:{port} {{\nstatus 200\n}}"
        ),
    ];
    for (case, hosts) in cases.iter().enumerate() {
        for is_required in [false, true] {
            let setting = if is_required { file.as_str() } else { "" };
            let (http, https) = (free_port(), free_port());
            let kdl = format!(
                "globals {{\ndefault_http_port {http}\ndefault_https_port {https}\n{setting}\n}}\n{hosts}\n"
            );
            let Conversion { config, warnings } = convert(&lab, &kdl);
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_valid(&lab, &config);
            let config = format!("{GLOBAL}\n{config}");
            let name = format!("port-{case}-{is_required}");
            let _ferron = Ferron::start(lab.path(), &name, port, &config);
            let status = |identity| {
                let response = get_tls(port, &lab.ca.roots(), identity, "localhost", &[]);
                response.ok().map(|response| response.status)
            };
            assert_eq!(status(Some(&known)), Some(200), "{config}");
            let without_certificate = (!is_required).then_some(200);
            assert_eq!(status(None), without_certificate, "{config}");
        }
    }
}

// Requirement: `auto_tls #false` keeps a host on another port away from the
// automatic certificate of the server, and the tool says that the host does not
// ask for client certificates. A certificate in a file still applies.
#[test]
fn a_host_without_automatic_tls_stays_so_after_a_migration() {
    let lab = Lab::new();
    let file = format!("tls_client_certificate \"{}\"", lab.ca.cert.display());
    let host_with = |globals: &str| {
        let kdl = format!(
            "globals {{\n{file}\n{globals}\n}}\n* {{\nauto_tls\n}}\n\
             app.test:8443 {{\nauto_tls #false\nstatus 200\n}}\n"
        );
        let Conversion { config, warnings } = convert(&lab, &kdl);
        assert_valid(&lab, &config);
        let host = config.split_once("app.test:8443 {").unwrap().1.to_owned();
        (host, warnings)
    };
    let (host, warnings) = host_with("");
    let message = "NOT enforced on `app.test:8443`";
    assert!(
        warnings.iter().any(|warning| warning.contains(message)),
        "{warnings:?}"
    );
    assert!(!host.contains("tls"), "{host}");

    let (cert, key) = (lab.server.cert.display(), lab.server.key.display());
    let (host, warnings) = host_with(&format!("tls \"{cert}\" \"{key}\""));
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(
        host.contains("provider \"manual\"") && host.contains("client_auth true"),
        "{host}"
    );
}

// Requirement: a host that gets its certificate automatically keeps asking for
// client certificates.
#[test]
fn automatic_tls_asks_for_client_certificates_after_a_migration() {
    let lab = Lab::new();
    let file = format!("tls_client_certificate \"{}\"", lab.ca.cert.display());
    let kdl = format!("globals {{\n{file}\n}}\napp.test {{\nstatus 200\n}}\n");
    let Conversion { config, warnings } = convert(&lab, &kdl);
    assert_valid(&lab, &config);
    assert!(warnings.is_empty(), "{warnings:?}");
    // Without a setting for client certificates, this host has none in Ferron 3.
    let host = config.split_once("app.test").unwrap().1;
    assert!(
        host.contains("provider \"acme\"") && host.contains("client_auth true"),
        "{config}"
    );
}

// Requirement: a setting that cannot be converted is reported by the tool and in
// the file.
#[test]
fn client_certificates_that_a_migration_loses_are_reported() {
    let lab = Lab::new();
    let file = format!("tls_client_certificate \"{}\"", lab.ca.cert.display());
    for (kdl, place) in [
        (format!("* {{\n{file}\nstatus 200\n}}\n"), "anywhere"),
        (
            format!("globals {{\n{file}\n}}\napp.test:8080 {{\nstatus 200\n}}\n"),
            "on `app.test:8080`",
        ),
        (
            format!("app.test:8080 {{\n{file}\n}}\n"),
            "on `app.test:8080`",
        ),
        (
            "* {\ntls_client_certificate 1\nstatus 200\n}\n".to_owned(),
            "for `tls_client_certificate`",
        ),
        (
            "* {\ntls_client_certificate #null\nstatus 200\n}\n".to_owned(),
            "for `tls_client_certificate`",
        ),
    ] {
        let Conversion { config, warnings } = convert(&lab, &kdl);
        let message = format!("Client certificates are NOT enforced {place}");
        assert!(
            warnings.iter().any(|warning| warning.contains(&message)),
            "{warnings:?}"
        );
        assert!(config.contains(&message), "{config}");
        assert_valid(&lab, &config);
    }
}

// Requirement: in Ferron 2, a directive without a value has the value `#true`.
#[test]
fn automatic_tls_flags_without_a_value_are_on_after_a_migration() {
    let lab = Lab::new();
    for (flag, expected) in [
        ("auto_tls_on_demand", "on_demand true"),
        ("auto_tls_no_verification", "no_verification true"),
        (
            "auto_tls_on_demand_ask_no_verification",
            "on_demand_ask_no_verification true",
        ),
        (
            "auto_tls_letsencrypt_production",
            "directory \"https://acme-v02.api.letsencrypt.org/directory\"",
        ),
    ] {
        let kdl = format!("app.test {{\nauto_tls\n{flag}\n}}\n");
        let Conversion { config, .. } = convert(&lab, &kdl);
        assert_valid(&lab, &config);
        assert!(config.contains(expected), "{config}");
    }
}
