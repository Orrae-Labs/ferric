//! Client certificates in configurations that `ferric-kdl2ferric` has converted.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ferric_kdl2ferric::{Conversion, convert_file};
use rustls::AlertDescription;

use crate::support::{
    Ca, Ferric, Identity, connect, exchange, free_port, get_tls, tls_refusal, validate,
};
use crate::{GLOBAL, Lab};

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn convert(lab: &Lab, kdl: &str) -> Conversion {
    let path = lab.path().join("ferron.kdl");
    std::fs::write(&path, kdl).unwrap();
    convert_file(&path).unwrap()
}

/// Fails unless `ferric validate` accepts `config`.
fn assert_valid(lab: &Lab, config: &str) {
    let (is_valid, output) = validate(lab.path(), config);
    assert!(is_valid, "{output}\n{config}");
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
        let _ferric = Ferric::start(lab.path(), &format!("converted-{case}"), port, &config);
        let status = |identity| {
            let response = get_tls(port, &lab.ca.roots(), identity, "localhost", &[]);
            response.unwrap().status
        };
        assert_eq!(status(Some(&known)), 200, "{config}");
        for (identity, alert) in [
            (None, AlertDescription::CertificateRequired),
            (Some(&stranger), AlertDescription::UnknownCA),
        ] {
            if is_required {
                let refusal = tls_refusal(port, &lab.ca.roots(), identity);
                assert_eq!(refusal, alert, "{config}");
            } else {
                assert_eq!(status(identity), 200, "{config}");
            }
        }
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
            let _ferric = Ferric::start(lab.path(), &name, port, &config);
            let status = |identity| {
                let response = get_tls(port, &lab.ca.roots(), identity, "localhost", &[]);
                response.unwrap().status
            };
            assert_eq!(status(Some(&known)), 200, "{config}");
            if is_required {
                let refusal = tls_refusal(port, &lab.ca.roots(), None);
                assert_eq!(refusal, AlertDescription::CertificateRequired, "{config}");
            } else {
                assert_eq!(status(None), 200, "{config}");
            }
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
    // Without a setting for client certificates, this host has none in Ferric 3.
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

/// The hash of the password `fake`.
const HASH: &str =
    "$pbkdf2-sha256$600000$qeYaak0VoUEgPTiMip6vZw$n5YRg40xhu3Pl3FQ2lZ1GfhG9YSPVZM0b7iODMzWtM0";
const ALICE: Option<&str> = Some("Authorization: Basic YWxpY2U6ZmFrZQ==");
const BOB: Option<&str> = Some("Authorization: Basic Ym9iOmZha2U=");

/// Sends each request, with an optional header line, to the converted configuration, in which `PORT`, `ALICE`
/// and `BOB` stand for the port and for two `user` directives. Returns the
/// warnings.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn check_requests(lab: &Lab, kdl: &str, requests: &[(&str, Option<&str>, u16)]) -> Vec<String> {
    let port = free_port();
    let kdl = kdl
        .replace("PORT", &port.to_string())
        .replace("ALICE", &format!("user \"alice\" \"{HASH}\""))
        .replace("BOB", &format!("user \"bob\" \"{HASH}\""));
    let Conversion { config, warnings } = convert(lab, &kdl);
    assert_valid(lab, &config);
    // `*` would listen on the default ports in several tests at once.
    let (http, https) = (free_port(), free_port());
    let ports = format!("{{\ndefault_http_port {http}\ndefault_https_port {https}\n}}");
    let config = format!("{GLOBAL}\n{ports}\n{config}");
    let _ferric = Ferric::start(lab.path(), &format!("access-{port}"), port, &config);
    for (target, login, expected) in requests {
        let login = login.map_or_else(String::new, |login| format!("{login}\r\n"));
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{login}\r\n");
        let status = exchange(connect(port).unwrap(), &request).unwrap().status;
        assert_eq!(status, *expected, "{target} {login}\n{config}");
    }
    warnings
}

// Requirement: the users that a `status 401` of Ferron 2 lists are the only ones
// that can log in after a migration, or a warning names the directive.
#[test]
fn only_the_listed_users_can_log_in_after_a_migration() {
    let lab = Lab::new();
    let all = [("/", None, 401), ("/", ALICE, 404), ("/", BOB, 401)];
    for kdl in [
        "localhost:PORT {\nstatus 401 users=\"alice\"\nALICE\nBOB\n}\n",
        "globals {\nALICE\nBOB\n}\nlocalhost:PORT {\nstatus 401 users=\"alice\"\n}\n",
        "* {\nALICE\nBOB\n}\nlocalhost:PORT {\nstatus 401 users=\"alice\"\n}\n",
        "* {\nALICE\nBOB\nstatus 401 users=\"alice\"\n}\nlocalhost:PORT {\n}\n",
        "snippet \"people\" {\nALICE\nBOB\n}\nlocalhost:PORT {\nstatus 401 users=\"alice\"\nuse \"people\"\n}\n",
    ] {
        let warnings = check_requests(&lab, kdl, &all);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    // Nobody can log in.
    let nobody = "localhost:PORT {\nstatus 401 users=\"carol\"\nALICE\nBOB\n}\n";
    let warnings = check_requests(
        &lab,
        nobody,
        &all.map(|(path, login, _)| (path, login, 401)),
    );
    assert!(
        warnings[0].contains("`status 401 users=\"carol\"`"),
        "{warnings:?}"
    );

    // Ferric 3 adds up the users of nested blocks.
    let nested = "localhost:PORT {\nstatus 401\nALICE\nBOB\nlocation \"/a\" {\nstatus 401 users=\"alice\"\n}\n}\n";
    let warnings = check_requests(&lab, nested, &[("/a", None, 401), ("/a", ALICE, 404)]);
    let expected =
        "Every configured user of an outer block is accepted for `status 401 users=\"alice\"`";
    assert!(warnings[0].starts_with(expected), "{warnings:?}");
    let siblings = "localhost:PORT {\nALICE\nBOB\nlocation \"/a\" {\nstatus 401 users=\"alice\"\n}\nlocation \"/a/b\" {\nstatus 401 users=\"bob\"\n}\n}\n";
    let requests = [
        ("/a", BOB, 401),
        ("/a", ALICE, 404),
        ("/a/b", ALICE, 401),
        ("/a/b", BOB, 404),
    ];
    let warnings = check_requests(&lab, siblings, &requests);
    assert_eq!(warnings, Vec::<String>::new());
}

// Requirement: a warning names each `status` that needs a login in only one of Ferron 2 and
// Ferric 3.
#[test]
fn a_status_on_the_other_side_of_the_login_after_a_migration_is_reported() {
    let lab = Lab::new();
    let login = [("/", None, 401), ("/", ALICE, 404)];
    for (statuses, without_login, warning) in [
        (
            "status 401\nstatus 302 url=\"/x\" location=\"/\"",
            302,
            "Ferric 3 answers with `status 302` before it asks for the login",
        ),
        (
            "status 200 url=\"/x\"\nstatus 401",
            401,
            "Ferric 3 asks for the login of `status 401` before it answers with `status 200`",
        ),
    ] {
        let kdl = format!("localhost:PORT {{\nALICE\n{statuses}\n}}\n");
        let requests = [login[0], login[1], ("/x", None, without_login)];
        let warnings = check_requests(&lab, &kdl, &requests);
        assert!(warnings[0].starts_with(warning), "{warnings:?}");
    }
    // Content after the login stays there, and a refusal needs none.
    for (status, without_login, with_login) in [
        ("status 200 url=\"/x\" body=\"x\"", 401, 200),
        ("status 403 url=\"/x\"", 403, 403),
    ] {
        let kdl = format!("localhost:PORT {{\nALICE\nstatus 401\n{status}\n}}\n");
        let requests = [
            login[0],
            login[1],
            ("/x", None, without_login),
            ("/x", ALICE, with_login),
        ];
        let warnings = check_requests(&lab, &kdl, &requests);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

// Requirement: a `status 401` for some paths asks for a login there, and only
// there, after a migration.
#[test]
fn logins_for_some_paths_stay_so_after_a_migration() {
    let lab = Lab::new();
    let warnings = check_requests(
        &lab,
        "localhost:PORT {\nALICE\nBOB\nstatus 401 url=\"/one\" users=\"alice\"\nstatus 401 regex=\"^/two(/|$)|[?]key=\"\n}\n",
        &[
            ("/", None, 404),
            ("/one", None, 401),
            ("/one", ALICE, 404),
            ("/one/more", None, 404),
            ("/two/x", None, 401),
            ("/x/../two", None, 401),
            ("/three?key=1", None, 401),
            ("/two", BOB, 404),
        ],
    );
    let expected = "Every configured user of another `status 401` for the same path is accepted for \
                    `status 401 users=\"alice\"`";
    assert!(warnings[0].starts_with(expected), "{warnings:?}");

    // A list for one path, and all users elsewhere.
    let warnings = check_requests(
        &lab,
        "localhost:PORT {\nALICE\nBOB\nstatus 401 url=\"/one\" users=\"alice\"\nstatus 401\n}\n",
        &[
            ("/one", ALICE, 404),
            ("/one", BOB, 401),
            ("/", None, 401),
            ("/", BOB, 404),
        ],
    );
    assert!(warnings.is_empty(), "{warnings:?}");
}

// Requirement: the address lists of a `status 403` keep their effect after a
// migration, and a warning names each list that Ferric 3 cannot have.
#[test]
fn address_lists_of_a_status_work_after_a_migration() {
    let lab = Lab::new();
    for (status, path, expected) in [
        ("status 403 allowed=\"127.0.0.0/8\"", "/", 200),
        ("status 403 allowed=\"192.0.2.1\"", "/", 403),
        ("status 403 not_allowed=\"127.0.0.1\"", "/", 403),
        (
            "status 403 not_allowed=\"192.0.2.1,192.0.2.128/25\"",
            "/",
            200,
        ),
        ("status 403 url=\"/x\" allowed=\"192.0.2.1\"", "/x", 403),
        ("status 403 url=\"/x\" allowed=\"192.0.2.1\"", "/", 200),
        (
            "status 403 regex=\"^/x\" not_allowed=\"127.0.0.1\"",
            "/xy",
            403,
        ),
    ] {
        let kdl = format!("localhost:PORT {{\n{status}\nstatus 200\n}}\n");
        let warnings = check_requests(&lab, &kdl, &[(path, None, expected)]);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
    for (directives, expected, warning) in [
        (
            "status 401 allowed=\"127.0.0.1\"\nALICE",
            401,
            "`allowed` and `not_allowed` of `status 401` were left out",
        ),
        (
            "status 404 allowed=\"127.0.0.1\"",
            404,
            "`allowed` and `not_allowed` of `status 404` were left out",
        ),
        (
            "status 403 allowed=\"127.0.0.1\"\nstatus 403 url=\"/x\" allowed=\"192.0.2.1\"",
            403,
            "`allowed` and `not_allowed` of `status 403` were left out",
        ),
        (
            "status 403 allowed=\"127.0.0.1\" not_allowed=\"127.0.0.0/8\"",
            403,
            "`status 403` with `allowed` and `not_allowed` became `block`",
        ),
    ] {
        let kdl = format!("localhost:PORT {{\n{directives}\n}}\n");
        let warnings = check_requests(&lab, &kdl, &[("/", None, expected)]);
        assert!(warnings[0].starts_with(warning), "{warnings:?}");
    }
}

// Requirement: a forward proxy that asked for a login is not open to everyone
// after a migration.
#[test]
fn forward_proxies_stay_closed_after_a_migration() {
    let lab = Lab::new();
    let through_proxy = "http://127.0.0.1:9/";
    let open = "forward_proxy {\nallow_domains \"127.0.0.1\"\nallow_ports 9\n}";
    let kdl = format!(
        "*:PORT {{\n{open}\nforward_proxy_auth users=\"alice\" realm=\"Proxy\"\nALICE\nBOB\n}}\n"
    );
    let alice = ALICE.map(|login| format!("Proxy-{login}"));
    let bob = BOB.map(|login| format!("Proxy-{login}"));
    let requests = [
        (through_proxy, None, 407),
        (through_proxy, bob.as_deref(), 407),
        // The login is right, and the default `deny_ips` has the address.
        (through_proxy, alice.as_deref(), 403),
    ];
    let warnings = check_requests(&lab, &kdl, &requests);
    assert!(
        warnings[0].starts_with("`forward_proxy_auth users=\"alice\"` became `basic_auth`"),
        "{warnings:?}"
    );

    for login in ["forward_proxy_auth", "status 401"] {
        let kdl = format!("*:PORT {{\n{open}\n{login}\n}}\n");
        let status = if login == "status 401" { 401 } else { 404 };
        let warnings = check_requests(&lab, &kdl, &[(through_proxy, None, status)]);
        let expected = format!("Nobody can log in for `{login}`");
        assert!(warnings[0].starts_with(&expected), "{warnings:?}");
    }
    let off = "localhost:PORT {\nforward_proxy_auth #false\nstatus 200\n}\n";
    let warnings = check_requests(&lab, off, &[("/", None, 200)]);
    assert!(warnings.is_empty(), "{warnings:?}");
}

// Requirement: a forward proxy that was off stays off after a migration.
#[test]
fn a_forward_proxy_that_is_off_stays_off_after_a_migration() {
    let lab = Lab::new();
    let kdl = "app.test {\nforward_proxy #false {\nallow_ports 80\n}\n}\n";
    let Conversion { config, warnings } = convert(&lab, kdl);
    assert_valid(&lab, &config);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(config.trim_end(), "app.test {\n    forward_proxy false\n}");
}

// Requirement: a condition that Ferric 3 cannot have does not hold for requests
// for which it did not hold in Ferron 2, and a warning names it.
#[test]
fn unsupported_conditions_never_hold_after_a_migration() {
    let lab = Lab::new();
    for subcondition in ["is_rego \"package ferric\"", "is_unknown \"x\""] {
        let kdl = format!(
            "localhost:PORT {{\ncondition \"C\" {{\nis_equal \"{{method}}\" \"GET\"\n{subcondition}\n}}\nif \"C\" {{\nstatus 200\n}}\nif_not \"C\" {{\nstatus 404\n}}\n}}\n"
        );
        let warnings = check_requests(&lab, &kdl, &[("/", None, 404)]);
        assert!(
            warnings[0].starts_with("The condition `C` never holds in Ferric 3"),
            "{warnings:?}"
        );
    }
}

// Requirement: a snippet or file that uses itself gives an error that names it.
#[test]
fn a_loop_of_snippets_or_files_is_an_error() {
    let lab = Lab::new();
    let input = lab.path().join("ferron.kdl");
    let included = lab.path().join("included.kdl");
    let include = |path: &std::path::Path| format!("include \"{}\"\n", path.display());
    std::fs::write(&included, include(&input)).unwrap();
    for (kdl, message) in [
        (
            "snippet \"a\" {\nuse \"b\"\n}\nsnippet \"b\" {\nuse \"a\"\n}\napp.test {\nuse \"a\"\n}\n"
                .to_owned(),
            "the snippet \"a\" uses itself",
        ),
        (
            "snippet \"a\" {\nuse \"a\"\n}\nuse \"a\"\n".to_owned(),
            "the snippet \"a\" uses itself",
        ),
        (include(&input), "ferron.kdl includes itself"),
        (include(&included), "ferron.kdl includes itself"),
    ] {
        std::fs::write(&input, kdl).unwrap();
        let error = convert_file(&input).unwrap_err().to_string();
        assert!(error.contains(message), "{error}");
    }

    // The same snippet and file can be used several times.
    std::fs::write(&included, "other.test {\nstatus 200\n}\n").unwrap();
    let kdl = format!(
        "snippet \"a\" {{\nstatus 200\n}}\none.test {{\nuse \"a\"\n}}\ntwo.test {{\nuse \"a\"\n}}\n{0}{0}",
        include(&included)
    );
    let Conversion { config, .. } = convert(&lab, &kdl);
    assert_eq!(config.matches("status 200").count(), 4, "{config}");
}

// Requirement: `include` finds files next to the one that has it, wherever the
// tool runs, and a warning names one that finds none.
#[test]
fn includes_are_relative_to_their_file_in_a_migration() {
    let lab = Lab::new();
    let directory = lab.path().join("sites[1]");
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("a.kdl"), "include \"b.kdl\"\n").unwrap();
    std::fs::write(
        directory.join("b.kdl"),
        "app.test {\nblock \"192.0.2.1\"\n}\n",
    )
    .unwrap();
    let input = directory.join("ferron.kdl");
    std::fs::write(&input, "include \"a*.kdl\"\n").unwrap();
    let Conversion { config, warnings } = convert_file(&input).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(config.contains("block \"192.0.2.1\""), "{config}");

    let Conversion { config, warnings } = convert(&lab, "include \"none/*.kdl\"\n");
    let message = "`include \"none/*.kdl\"` matches no file";
    assert!(warnings[0].starts_with(message), "{warnings:?}");
    assert!(config.contains(message), "{config}");
}

// Requirement: a line break in the Ferron 2 configuration does not turn the rest
// of a comment into directives.
#[test]
fn comments_stay_on_one_line_in_a_migration() {
    let lab = Lab::new();
    for line_break in ["\\n", "\\r\\n"] {
        let injected = format!("x{line_break}app.test {{ allow \\\"0.0.0.0/0\\\" }}{line_break}#");
        for kdl in [
            format!("app.test {{\n\"{injected}\"\n}}\n"),
            format!("app.test {{\nlocation \"{injected}\" {{\nstatus 200\n}}\n}}\n"),
            format!(
                "app.test {{\nstatus 301 location=\"{{{}}}\"\n}}\n",
                injected.replace(['{', '}'], "")
            ),
            format!("app.test {{\nuser \"a\" \"b\"\nstatus 401 users=\"{injected}\"\n}}\n"),
        ] {
            let Conversion { config, warnings } = convert(&lab, &kdl);
            assert!(
                !config
                    .lines()
                    .any(|line| line.starts_with("app.test { allow")),
                "{config}"
            );
            assert!(!warnings.iter().any(|warning| warning.contains('\n')));
            assert_valid(&lab, &config);
        }
    }
}

// Requirement: a name that would be read as something else is an error.
#[test]
fn names_that_ferric_3_cannot_have_are_an_error_in_a_migration() {
    let lab = Lab::new();
    let input = lab.path().join("ferron.kdl");
    for name in [
        "a b",
        "a\\n}\\n* {\\nallow \\\"0.0.0.0/0\\\"",
        "a;b",
        "a{",
        "",
        // Ferric 3 would read another name, or none.
        "-x",
        "/a",
        "//x",
        "!a",
        "a@example.com",
        "a:b",
        "1abc",
        "a \\\"b\\\"",
    ] {
        for kdl in [
            format!("app.test {{\nstatus 401\nuser \"{name}\" \"hash\"\n}}\n"),
            format!("app.test {{\ncondition \"{name}\" {{\nis_equal \"a\" \"b\"\n}}\n}}\n"),
            format!("app.test {{\nrewrite \"a\" \"b\" \"{name}\"=#true\n}}\n"),
        ] {
            std::fs::write(&input, &kdl).unwrap();
            let error = convert_file(&input).unwrap_err().to_string();
            assert!(error.contains("cannot be a name"), "{error}");
        }
    }
    std::fs::write(&input, "app.test {\nstatus 401\nuser \"use\" \"hash\"\n}\n").unwrap();
    assert!(convert_file(&input).is_err());
    std::fs::write(&input, "\"a.test {\\n}\\nb.test\" {\nstatus 200\n}\n").unwrap();
    assert!(convert_file(&input).is_err());

    let kdl = "\"a.test, [::1]:8080\" {\nstatus 401\nuser \"a-b_1\" \"hash\"\n}\n";
    let Conversion { config, .. } = convert(&lab, kdl);
    assert!(config.contains("a-b_1 \"hash\""), "{config}");
}

// Requirement: the address lists of `*` apply to named hosts after a migration,
// unless the host, or `*` with its port, has a list of its own.
#[test]
fn address_lists_of_every_host_apply_to_named_hosts_after_a_migration() {
    let lab = Lab::new();
    for (blocks, expected) in [
        (
            "* {\nblock \"127.0.0.0/8\"\n}\nlocalhost:PORT {\nstatus 200\n}\n",
            403,
        ),
        (
            "* {\nallow \"192.0.2.1\"\n}\nlocalhost:PORT {\nstatus 200\n}\n",
            403,
        ),
        (
            "*:PORT {\nblock \"127.0.0.1\"\n}\nlocalhost:PORT {\nstatus 200\n}\n",
            403,
        ),
        (
            "* {\nblock \"127.0.0.1\"\n}\n*:PORT {\nstatus 200\n}\n",
            403,
        ),
        (
            "globals {\nblock \"127.0.0.1\"\n}\nlocalhost:PORT {\nstatus 200\n}\n",
            403,
        ),
        // The nearest list counts, and each of the two directives for itself.
        (
            "* {\nblock \"127.0.0.1\"\n}\n*:PORT {\nblock \"192.0.2.1\"\n}\nlocalhost:PORT {\nstatus 200\n}\n",
            200,
        ),
        (
            "* {\nblock \"127.0.0.1\"\n}\nlocalhost:PORT {\nblock \"192.0.2.1\"\nstatus 200\n}\n",
            200,
        ),
        (
            "* {\nallow \"192.0.2.1\"\n}\nlocalhost:PORT {\nblock \"192.0.2.2\"\nstatus 200\n}\n",
            403,
        ),
        (
            "* {\nblock \"127.0.0.1\"\n}\nlocalhost:PORT {\nblock #null\nstatus 200\n}\n",
            200,
        ),
        // Several blocks for one host are one block.
        (
            "* {\nallow \"127.0.0.1\"\n}\nlocalhost:PORT {\nallow \"192.0.2.1\"\n}\nlocalhost:PORT {\nstatus 200\n}\n",
            403,
        ),
        (
            "localhost:PORT {\nblock \"::ffff:127.0.0.1\"\nstatus 200\n}\n",
            403,
        ),
    ] {
        let warnings = check_requests(&lab, blocks, &[("/", None, expected)]);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    // Ferric 3 adds up the lists of `globals` and of a host.
    let kdl = "globals {\nallow \"127.0.0.1\"\n}\n* {\nallow \"192.0.2.1\"\n}\nlocalhost:PORT {\nstatus 200\n}\n";
    let warnings = check_requests(&lab, kdl, &[("/", None, 200)]);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.starts_with("The addresses in an `allow` directive of an outer")),
        "{warnings:?}"
    );
    for kdl in [
        "app.test {\nallow #null\nblock \"192.0.2.1\"\n}\n",
        "* {\nblock \"192.0.2.1\"\n}\napp.test {\nallow #null\n}\n",
    ] {
        let Conversion { warnings, .. } = convert(&lab, kdl);
        assert!(
            warnings[0].starts_with("`allow #null` together"),
            "{warnings:?}"
        );
    }
    let alone = convert(&lab, "app.test {\nallow #null\n}\n");
    assert_eq!(alone.warnings, Vec::<String>::new());

    let kdl = "*:1 {\nblock \"192.0.2.1\"\n}\na.test:2,a.test:1 {\nstatus 200\n}\n";
    let Conversion { warnings, .. } = convert(&lab, kdl);
    assert!(
        warnings[0].contains("get different `block` settings from `*`"),
        "{warnings:?}"
    );
}

/// An authentication backend that lets everyone or nobody in, and counts the
/// requests.
struct Backend {
    port: u16,
    requests: Arc<AtomicUsize>,
}

impl Backend {
    fn start(status: &'static str) -> Self {
        Self::start_for(None, status)
    }

    /// Answers requests for other paths than `path` with 404.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start_for(path: Option<&'static str>, status: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut head = BufReader::new(&stream).lines();
                let start = head.next().map_or_else(String::new, Result::unwrap);
                while head.next().is_some_and(|line| !line.unwrap().is_empty()) {}
                let is_known = path.is_none_or(|path| start.split(' ').nth(1) == Some(path));
                let status = if is_known { status } else { "404 Not Found" };
                counter.fetch_add(1, Ordering::Relaxed);
                let answer =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        Self { port, requests }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

// Requirement: the backend of `auth_to` that Ferron 2 asked for a request is the
// one that is asked after a migration.
#[test]
fn forwarded_authentication_stays_on_after_a_migration() {
    let lab = Lab::new();
    let (open, closed) = (Backend::start("200 OK"), Backend::start("403 Forbidden"));
    let open_url = format!("\"http://127.0.0.1:{}/\"", open.port);
    let closed_url = format!("\"http://127.0.0.1:{}/\"", closed.port);
    let host =
        "localhost:PORT {\nlocation \"/x\" remove_base=#true {\nauth_to_no_verification\n}\n}\n";
    for (blocks, path, expected) in [
        (format!("* {{\nauth_to {closed_url}\n}}\n{host}"), "/", 403),
        (
            format!("globals {{\nauth_to {closed_url}\n}}\n{host}"),
            "/",
            403,
        ),
        (
            format!("*:PORT {{\nauth_to {closed_url}\n}}\n{host}"),
            "/x",
            403,
        ),
        (
            format!(
                "* {{\nauth_to {closed_url}\nauth_to_no_verification\nauth_to_copy \"X-User\"\n}}\n{host}"
            ),
            "/x",
            403,
        ),
        // Only the nearest and last one counts.
        (
            format!(
                "globals {{\nauth_to {closed_url}\n}}\nlocalhost:PORT {{\nauth_to {closed_url}\nauth_to {open_url}\n}}\n"
            ),
            "/",
            404,
        ),
        (
            format!("globals {{\nauth_to {closed_url}\n}}\n* {{\nauth_to #null\n}}\n{host}"),
            "/",
            404,
        ),
        (
            format!("* {{\nauth_to_copy \"X-User\"\n}}\n{host}"),
            "/x",
            404,
        ),
    ] {
        let before = closed.requests();
        let warnings = check_requests(&lab, &blocks, &[(path, None, expected)]);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            closed.requests() - before,
            usize::from(expected == 403),
            "{blocks}"
        );
    }
    assert_eq!(open.requests(), 1);
}

// Requirement: the options of an `auth_to` are kept.
#[test]
fn options_of_forwarded_authentication_are_kept_after_a_migration() {
    let lab = Lab::new();
    let kdl = "globals {\nauth_to_copy \"X-A\" \"X-B\"\n}\napp.test {\nauth_to \"https://a.test/\" unix=\"/a.sock\" limit=5 idle_timeout=2500\nauth_to_no_verification\n}\n";
    let Conversion { config, .. } = convert(&lab, kdl);
    assert_valid(&lab, &config);
    for option in [
        "unix \"/a.sock\"",
        "limit 5",
        "idle_timeout \"2s\"",
        "no_verification true",
        "copy \"X-A\" \"X-B\"",
    ] {
        assert!(config.contains(option), "{config}");
    }
}

// Requirement: CGI programs run after a migration where they ran in Ferron 2,
// and nowhere else.
#[cfg(unix)]
#[test]
fn cgi_stays_on_or_off_after_a_migration() {
    let lab = Lab::new();
    let root = lab.path().join("www");
    std::fs::create_dir_all(root.join("cgi-bin")).unwrap();
    let program = "printf 'Status: 299\\r\\nContent-Type: text/plain\\r\\n\\r\\n'\n";
    for name in ["a.sh", "cgi-bin/a.sh"] {
        std::fs::write(root.join(name), program).unwrap();
    }
    let root = format!("root \"{}\"", root.display());
    let interpreter = "cgi_interpreter \".sh\" \"/bin/sh\"";
    let options =
        format!("{interpreter}\ncgi_extension \".sh\"\ncgi_environment \"NAME\" \"value\"");
    let (on, off) = (299, 200);
    for (blocks, in_directory, elsewhere) in [
        (
            format!("localhost:PORT {{\n{root}\n{options}\n}}\n"),
            off,
            off,
        ),
        (
            format!("globals {{\n{options}\n}}\nlocalhost:PORT {{\n{root}\n}}\n"),
            off,
            off,
        ),
        (
            format!("localhost:PORT {{\n{root}\ncgi #false\n{options}\n}}\n"),
            off,
            off,
        ),
        (
            format!("localhost:PORT {{\n{root}\ncgi\n{interpreter}\n}}\n"),
            on,
            off,
        ),
        (
            format!("localhost:PORT {{\n{root}\n{options}\ncgi\n}}\n"),
            on,
            on,
        ),
        // Each directive comes from the nearest block that has it.
        (
            format!("globals {{\ncgi\n}}\n* {{\n{options}\n}}\nlocalhost:PORT {{\n{root}\n}}\n"),
            on,
            on,
        ),
        (
            format!(
                "globals {{\ncgi\n}}\n* {{\ncgi #false\n}}\nlocalhost:PORT {{\n{root}\n{options}\n}}\n"
            ),
            off,
            off,
        ),
    ] {
        let requests = [
            ("/cgi-bin/a.sh", None, in_directory),
            ("/a.sh", None, elsewhere),
        ];
        let warnings = check_requests(&lab, &blocks, &requests);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

// Requirement: what `*` turns off for named hosts is off after a migration, also
// if `globals` turns it on.
#[test]
fn features_that_every_host_turns_off_stay_off_after_a_migration() {
    let lab = Lab::new();
    let root = lab.path().join("www");
    std::fs::create_dir_all(&root).unwrap();
    let host = format!("localhost:PORT {{\nroot \"{}\"\n}}\n", root.display());
    let listing = [("/", None)];
    for (every_host, expected) in [("directory_listing #false", 403), ("", 200)] {
        let kdl = format!("globals {{\ndirectory_listing\n}}\n* {{\n{every_host}\n}}\n{host}");
        let requests = listing.map(|(path, header)| (path, header, expected));
        let warnings = check_requests(&lab, &kdl, &requests);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    let open = "forward_proxy {\nallow_domains \"127.0.0.1\"\nallow_ports 9\n}";
    let through_proxy = [("http://127.0.0.1:9/", None, 404)];
    let kdl = format!("globals {{\n{open}\n}}\n* {{\nforward_proxy #false\n}}\n{host}");
    let warnings = check_requests(&lab, &kdl, &through_proxy);
    assert!(warnings.is_empty(), "{warnings:?}");
}

// Requirement: the address lists look at the same client address after a
// migration as in Ferron 2.
#[test]
fn trust_in_forwarded_addresses_stays_the_same_after_a_migration() {
    let lab = Lab::new();
    let blocked = Some("X-Forwarded-For: 192.0.2.1");
    let lists = "block \"192.0.2.1\"\nstatus 200";
    for (blocks, expected) in [
        (
            format!("* {{\ntrust_x_forwarded_for\n}}\nlocalhost:PORT {{\n{lists}\n}}\n"),
            403,
        ),
        (
            format!("globals {{\ntrust_x_forwarded_for\n}}\nlocalhost:PORT {{\n{lists}\n}}\n"),
            403,
        ),
        (
            "globals {\ntrust_x_forwarded_for\n}\nlocalhost:PORT {\ntrust_x_forwarded_for #false\nallow \"192.0.2.1\"\nstatus 200\n}\n".to_owned(),
            403,
        ),
        (
            "globals {\ntrust_x_forwarded_for\n}\n* {\ntrust_x_forwarded_for #false\n}\nlocalhost:PORT {\nallow \"192.0.2.1\"\nstatus 200\n}\n".to_owned(),
            403,
        ),
        (
            "localhost:PORT {\ntrust_x_forwarded_for #false\nallow \"127.0.0.1\"\nstatus 200\n}\n".to_owned(),
            200,
        ),
    ] {
        let warnings = check_requests(&lab, &blocks, &[("/", blocked, expected)]);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

// Requirement: a condition about the address of the client holds for the same
// clients after a migration, or a warning names it.
#[test]
fn address_conditions_hold_for_the_same_clients_after_a_migration() {
    let lab = Lab::new();
    let config = |condition: &str| {
        format!(
            "localhost:PORT {{\ncondition \"C\" {{\n{condition}\n}}\nif \"C\" {{\nstatus 200\n}}\nif_not \"C\" {{\nstatus 403\n}}\n}}\n"
        )
    };
    for (list, holds) in [
        ("\"127.0.0.1\"", true),
        ("\"192.0.2.1\" \"127.0.0.1\"", true),
        ("\"127.0.0.0/8\"", true),
        ("\"0.0.0.0/0\"", true),
        ("\"192.0.2.0/24\"", false),
        ("\"127.0.0.11\"", false),
        ("\"::1\" \"2001:db8::/32\"", false),
        ("", false),
    ] {
        for (name, is_negated) in [("is_remote_ip", false), ("is_not_remote_ip", true)] {
            let status = if holds == is_negated { 403 } else { 200 };
            let kdl = config(&format!("{name} {list}"));
            let warnings = check_requests(&lab, &kdl, &[("/", None, status)]);
            assert!(warnings.is_empty(), "{warnings:?}");
        }
    }
    let warnings = check_requests(&lab, &config("is_remote_ip \"::/16\""), &[("/", None, 403)]);
    assert!(
        warnings[0].starts_with("The condition `C` never holds"),
        "{warnings:?}"
    );

    for (name, inside, outside) in [
        ("is_forwarded_for", 200, 403),
        ("is_not_forwarded_for", 403, 200),
    ] {
        let kdl = config(&format!("{name} \"192.0.2.0/24\" \"::1\""));
        let requests = [
            ("X-Forwarded-For: 192.0.2.7", inside),
            ("X-Forwarded-For:  192.0.2.7 , 198.51.100.1", inside),
            ("X-Forwarded-For: ::1", inside),
            ("X-Forwarded-For: 198.51.100.1, 192.0.2.7", outside),
            ("X-Forwarded-For: 192.0.2.777", outside),
            ("X-Other: 192.0.2.7", outside),
        ]
        .map(|(header, status)| ("/", Some(header), status));
        let warnings = check_requests(&lab, &kdl, &requests);
        assert!(
            warnings[0].contains(&format!("without `X-Forwarded-For`, `{name}`")),
            "{warnings:?}"
        );
    }
}

// Requirement: several blocks for the same host, or the same part of it, give the
// same configuration as one block with all their directives.
#[test]
fn blocks_for_the_same_host_are_one_block_in_a_migration() {
    let lab = Lab::new();
    for (every_host, own) in [
        ("allow \"192.0.2.1\"", "allow \"192.0.2.2\""),
        ("block \"192.0.2.1\"", "block #null"),
        ("auth_to #null", "auth_to \"http://127.0.0.1:1\""),
        (
            "auth_to_copy \"X-A\"\nauth_to \"http://127.0.0.1:1\"",
            "auth_to_copy \"X-B\"",
        ),
        ("cgi", "cgi #false"),
        ("cgi\ncgi_extension \".a\"", "cgi_extension \".b\""),
        ("directory_listing", "directory_listing #false"),
        ("forward_proxy", "forward_proxy #false"),
        ("trust_x_forwarded_for", "trust_x_forwarded_for #false"),
        (
            "status 401\nuser \"a\" \"hash\"",
            "status 401 users=\"b\"\nuser \"b\" \"hash\"",
        ),
    ] {
        let every_host = format!("globals {{\ndirectory_listing\n}}\n* {{\n{every_host}\n}}\n");
        let one = format!("{every_host}app.test {{\n{own}\nroot \"/a\"\n}}\n");
        let one = convert(&lab, &one).config;
        for (first, second) in [
            ("app.test", "app.test"),
            ("app.test", "app.test:*"),
            ("\"app.test.\"", "app.test"),
        ] {
            let two = format!("{every_host}{first} {{\n{own}\n}}\n{second} {{\nroot \"/a\"\n}}\n");
            assert_eq!(convert(&lab, &two).config, one);
        }
        let lists = format!(
            "{every_host}app.test,b.test {{\n{own}\n}}\n\"b.test,app.test\" {{\nroot \"/a\"\n}}\n"
        );
        assert_eq!(
            convert(&lab, &lists).config,
            one.replace("app.test", "app.test, b.test")
        );
    }

    let kdl = "\"[::1]:8080,::1,127.0.0.1:81,localhost,*:82,x:83,a.test,*.a.test,b.test:84\" {\nallow \"192.0.2.1\"\n}\n";
    let config = convert(&lab, kdl).config;
    for host in [
        "[::1]:8080, [::1], 127.0.0.1:81, localhost, x:83, a.test, *.a.test, b.test:84 {",
        "*:82 {",
    ] {
        assert!(config.contains(host), "{config}");
    }

    let scopes = |content: &str| {
        let kdl =
            format!("app.test {{\ncondition \"C\" {{\nis_equal \"a\" \"b\"\n}}\n{content}\n}}\n");
        convert(&lab, &kdl).config
    };
    for scope in ["if \"C\"", "location \"/a\" remove_base=#true"] {
        let one = scopes(&format!("{scope} {{\nallow \"192.0.2.1\"\nroot \"/a\"\n}}"));
        let two = scopes(&format!(
            "{scope} {{\nallow \"192.0.2.1\"\n}}\n{scope} {{\nroot \"/a\"\n}}"
        ));
        assert_eq!(one, two);
    }

    // Ferron 2 read the included file last, so its backend counts.
    std::fs::write(
        lab.path().join("other.kdl"),
        "app.test {\nauth_to \"http://127.0.0.1:2\"\n}\n",
    )
    .unwrap();
    let kdl = "include \"other.kdl\"\napp.test {\nauth_to \"http://127.0.0.1:1\"\n}\n";
    let config = convert(&lab, kdl).config;
    assert!(config.contains("http://127.0.0.1:2") && !config.contains("http://127.0.0.1:1"));

    let kdl = "app.test {\ncondition \"C\" {\nis_equal \"a\" \"b\"\n}\n}\napp.test {\ncondition \"C\" {\nis_equal \"a\" \"a\"\n}\n}\n";
    let warnings = convert(&lab, kdl).warnings;
    assert!(
        warnings[0].starts_with("The condition `C` has several definitions"),
        "{warnings:?}"
    );

    // A host can use the conditions of others in the file.
    let condition =
        |method: &str| format!("condition \"C\" {{\nis_equal \"{{method}}\" \"{method}\"\n}}");
    let user = "localhost:PORT {\nif \"C\" {\nstatus 200\n}\n}\n";
    for owner in ["globals", "*", "b.test"] {
        let kdl = format!("{owner} {{\n{}\n}}\n{user}", condition("GET"));
        let warnings = check_requests(&lab, &kdl, &[("/", None, 200)]);
        assert_eq!(warnings, Vec::<String>::new());
    }
    let (get, post) = (condition("GET"), condition("POST"));
    let kdl = format!("b.test {{\n{get}\n}}\nc.test {{\n{post}\n}}\n{user}");
    let warnings = check_requests(&lab, &kdl, &[("/", None, 200)]);
    assert!(
        warnings[0].contains("the condition `C` of other hosts"),
        "{warnings:?}"
    );
}

// Requirement: a warning names the blocks and the directives if Ferron 2 used one
// block for a request and Ferric 3 uses several that differ about access.
#[test]
fn overlapping_blocks_are_reported_in_a_migration() {
    let lab = Lab::new();
    let warnings_for = |content: &str| {
        let conditions = ["C", "D"]
            .map(|name| format!("condition \"{name}\" {{\nis_equal \"{{path}}\" \"/x\"\n}}\n"));
        let kdl = format!("app.test {{\n{}{content}\n}}\n", conditions.concat());
        convert(&lab, &kdl).warnings
    };
    let admin = "location \"/admin\" remove_base=#true";
    for setting in [
        "allow \"192.0.2.1\"",
        "block \"192.0.2.1\"",
        "auth_to #null",
        "cgi",
        "directory_listing",
        "forward_proxy",
        "status 403",
        "abort",
    ] {
        let directive = setting.split(' ').next().unwrap();
        for (one, other) in [
            (admin, "if \"C\""),
            ("if \"C\"", "if \"D\""),
            ("if \"C\"", "if_not \"D\""),
        ] {
            let warnings = warnings_for(&format!(
                "{one} {{\nroot \"/a\"\n}}\n{other} {{\n{setting}\n}}"
            ));
            assert!(
                warnings.iter().any(|warning| {
                    warning.starts_with("For a request that both")
                        && warning.contains(&format!("`{directive}`"))
                }),
                "{one} {other} {setting} {warnings:?}"
            );
        }
        let nested = warnings_for(&format!(
            "{admin} {{\n{setting}\nif \"C\" {{\nroot \"/a\"\n}}\n}}"
        ));
        assert!(
            nested
                .iter()
                .any(|warning| warning.contains("did not get its own settings")),
            "{setting} {nested:?}"
        );
        for apart in [
            format!("if \"C\" {{\n{setting}\n}}\nif_not \"C\" {{\nroot \"/a\"\n}}"),
            format!("{admin} {{\n{setting}\n}}\nlocation \"/a\" {{\nroot \"/a\"\n}}"),
            format!("if \"C\" {{\n{setting}\n}}\nif \"D\" {{\n{setting}\n}}"),
        ] {
            let warnings = warnings_for(&apart);
            assert_eq!(warnings, Vec::<String>::new());
        }
    }
    let warnings = warnings_for("error_config 404 {\nauth_to #null\n}");
    assert!(warnings[0].contains("`handle_error` block"), "{warnings:?}");
}

// Requirement: a condition about the address of the connection does not become one
// about an address that the client chooses.
#[test]
fn address_conditions_do_not_trust_the_client_after_a_migration() {
    let lab = Lab::new();
    let trust = "trust_x_forwarded_for";
    let requests = [
        ("/", Some("X-Forwarded-For: 192.0.2.1"), 403),
        ("/", None, 403),
    ];
    for condition in [
        "is_remote_ip \"192.0.2.1\"",
        "is_not_remote_ip \"192.0.2.1\"",
        "is_equal \"{client_ip}\" \"192.0.2.1\"",
    ] {
        let host = format!(
            "condition \"C\" {{\n{condition}\n}}\nif \"C\" {{\nstatus 200\n}}\nif_not \"C\" {{\nstatus 200\n}}"
        );
        for kdl in [
            format!("globals {{\n{trust}\n}}\nlocalhost:PORT {{\n{host}\n}}\n"),
            format!("* {{\n{trust}\n}}\nlocalhost:PORT {{\n{host}\n}}\n"),
            format!("localhost:PORT {{\n{trust}\n{host}\n}}\n"),
            format!(
                "globals {{\ncondition \"C\" {{\n{condition}\n}}\n}}\nlocalhost:PORT {{\n{trust}\nif_not \"C\" {{\nstatus 200\n}}\n}}\n"
            ),
        ] {
            let warnings = check_requests(&lab, &kdl, &requests);
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.starts_with("The condition `C` looks at the address")),
                "{warnings:?}"
            );
        }
    }

    let kdl = "app.test {\ntrust_x_forwarded_for\nlocation \"/a\" remove_base=#true {\ntrust_x_forwarded_for #false\n}\n}\n";
    let warnings = convert(&lab, kdl).warnings;
    assert!(
        warnings[0].starts_with("Ferric 3 refuses the `client_ip_from_header`"),
        "{warnings:?}"
    );
}

// Requirement: a warning names a host whose requests Ferron 2 could answer with the
// settings of another block.
#[test]
fn blocks_that_came_before_a_host_are_reported_in_a_migration() {
    let lab = Lab::new();
    let allow = "allow \"192.0.2.1\"";
    for (kdl, is_reported) in [
        (format!("*:80 {{\n{allow}\n}}\napp.test {{\n}}\n"), true),
        (format!("*:443 {{\n}}\napp.test {{\n{allow}\n}}\n"), true),
        (
            format!("\"192.0.2.9\" {{\n{allow}\n}}\napp.test {{\n}}\n"),
            true,
        ),
        (
            format!("\"[2001:db8::1]\" {{\n{allow}\n}}\napp.test {{\n}}\n"),
            true,
        ),
        (
            format!(
                "globals {{\ndefault_http_port 8080\n}}\n*:8080 {{\n{allow}\n}}\napp.test {{\n}}\n"
            ),
            true,
        ),
        (
            format!("* {{\n{allow}\n}}\nb.test:80 {{\n}}\napp.test {{\n}}\n"),
            true,
        ),
        (format!("*:8080 {{\n{allow}\n}}\napp.test {{\n}}\n"), false),
        ("*:80 {\nroot \"/a\"\n}\napp.test {\n}\n".to_owned(), false),
        (format!("*:80 {{\n{allow}\n}}\napp.test:80 {{\n}}\n"), false),
    ] {
        let warnings = convert(&lab, &kdl).warnings;
        let message = "In Ferron 2, a request for `app.test` could get";
        let has_warning = warnings.iter().any(|warning| warning.starts_with(message));
        assert_eq!(has_warning, is_reported, "{kdl} {warnings:?}");
    }
}

// Requirement: a condition can compare with a variable on the right.
#[test]
fn variables_on_the_right_stay_variables_after_a_migration() {
    let lab = Lab::new();
    for (subcondition, header, status) in [
        ("is_equal \"a\" \"{header:X-A}\"", "X-A: a", 200),
        ("is_equal \"a\" \"{header:X-A}\"", "X-A: b", 404),
        ("is_not_equal \"a\" \"{header:X-A}\"", "X-A: a", 404),
        ("is_not_equal \"a\" \"{header:X-A}\"", "X-A: b", 200),
        ("is_language \"en\"", "Accept-Language: en", 200),
        ("is_language \"en\"", "Accept-Language: de", 404),
    ] {
        let kdl = format!(
            "localhost:PORT {{\ncondition \"C\" {{\n{subcondition}\n}}\nif \"C\" {{\nstatus 200\n}}\nif_not \"C\" {{\nstatus 404\n}}\n}}\n"
        );
        check_requests(&lab, &kdl, &[("/", Some(header), status)]);
    }
}

// Requirement: a request gets the settings of only the longest `location` for it, as
// in Ferron 2, whatever the order of the blocks is.
#[test]
fn only_the_longest_location_counts_after_a_migration() {
    let lab = Lab::new();
    let site = lab.path().join("site");
    std::fs::create_dir_all(site.join("api")).unwrap();
    for file in ["index.html", "page", "api/file", "file"] {
        std::fs::write(site.join(file), "").unwrap();
    }
    let root = format!("root \"{}\"", site.display());

    // The example of the documentation of Ferron 2.
    let backend = Backend::start_for(Some("/api/users"), "202 Accepted");
    let proxy = |path: &str| format!("proxy \"http://127.0.0.1:{}{path}\"", backend.port);
    let page = format!(
        "location \"/\" {{\n{root}\nrewrite \"^/.*\" \"/\" directory=#false file=#false last=#true\n}}"
    );
    for api in [
        format!(
            "location \"/api\" remove_base=#true {{\n{}\n}}",
            proxy("/api")
        ),
        format!("location \"/api\" {{\n{}\n}}", proxy("/")),
    ] {
        for blocks in [format!("{api}\n{page}"), format!("{page}\n{api}")] {
            let kdl = format!("localhost:PORT {{\n{blocks}\n}}\n");
            let requests = [
                ("/api/users", None, 202),
                ("/api/other", None, 404),
                ("/some/view", None, 200),
                ("/apis", None, 200),
            ];
            let warnings = check_requests(&lab, &kdl, &requests);
            assert_eq!(warnings, Vec::<String>::new());
        }
    }

    // Escapes and slashes do not lead around the longer location.
    let secret = "location \"/api\"REMOVE {\nblock \"127.0.0.1\"\n}";
    let others = format!("location \"/\"REMOVE {{\n{root}\nblock #null\n}}");
    let deeper = format!("location \"/api/file\"REMOVE {{\n{root}\n}}");
    for (first, second) in [
        ("", ""),
        (" remove_base=#true", " remove_base=#true"),
        ("", " remove_base=#true"),
    ] {
        let mut blocks = [
            others.replace("REMOVE", first),
            secret.replace("REMOVE", second),
            deeper.replace("REMOVE", " remove_base=#true"),
        ];
        for _ in 0..2 {
            blocks.reverse();
            let kdl = format!("localhost:PORT {{\n{}\n}}\n", blocks.join("\n"));
            let requests = [
                ("/page", None, 200),
                ("/api", None, 403),
                ("/api/page", None, 403),
                ("/%61pi/page", None, 403),
                ("//api/page", None, 403),
                ("/api%2Fpage", None, 403),
                ("/api/file", None, 200),
            ];
            check_requests(&lab, &kdl, &requests);
        }
    }

    // Ferron 2 did not remove `/a` from the URL here.
    let kdl = "app.test {\nlocation \"/a\" remove_base=#true {\ncgi\n}\nlocation \"/a/b\" {\nroot \"/a\"\n}\n}\n";
    let warnings = convert(&lab, kdl).warnings;
    assert!(
        warnings[0].starts_with("Ferric 3 removes `/a` from the URL"),
        "{warnings:?}"
    );
}
