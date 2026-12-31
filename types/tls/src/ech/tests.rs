use ferric_core::config::ServerConfigurationValue;
use rustls::client::EchConfig;

use super::*;

/// The file in figure 1 of RFC 9934.
const RFC_9934: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEICjd4yGRdsoP9gU7YT7My8DHx1Tjme8GYDXrOMCi8v1V
-----END PRIVATE KEY-----
-----BEGIN ECHCONFIG-----
AD7+DQA65wAgACA8wVN2BtscOl3vQheUzHeIkVmKIiydUhDCliA4iyQRCwAEAAEA
AQALZXhhbXBsZS5jb20AAA==
-----END ECHCONFIG-----
";

struct Directory(tempfile::TempDir);

impl Directory {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn settings(&self, public_name: &'static str) -> EchSettings {
        EchSettings {
            public_name: DnsName::try_from(public_name).unwrap(),
            file: self.file(),
        }
    }

    fn file(&self) -> String {
        self.0.path().join("ech.pem").to_str().unwrap().to_owned()
    }

    fn write(&self, content: &str) {
        fs::write(self.file(), content).unwrap();
    }

    fn read(&self) -> String {
        fs::read_to_string(self.file()).unwrap()
    }

    /// The error for a file with `content`.
    fn error(&self, content: &str) -> String {
        self.write(content);
        let error = self.settings("example.com").load().unwrap_err();
        assert!(error.to_string().contains(&self.file()), "{error}");
        error.problem.to_string()
    }
}

fn entry(
    args: Vec<ServerConfigurationValue>,
    file: Option<ServerConfigurationValue>,
) -> ServerConfigurationBlock {
    let block = |name: &str, args, children| ServerConfigurationBlock {
        directives: Arc::new(
            std::iter::once((
                name.to_owned(),
                vec![ServerConfigurationDirectiveEntry {
                    args,
                    children,
                    span: None,
                }],
            ))
            .collect(),
        ),
        ..Default::default()
    };
    let children = file.map(|file| block("file", vec![file], None));
    block("ech", args, children)
}

fn text(text: &str) -> ServerConfigurationValue {
    ServerConfigurationValue::String(text.to_owned(), None)
}

#[test]
fn the_directive_takes_a_public_name_and_a_file() {
    let none = EchSettings::from_config(&ServerConfigurationBlock::default()).unwrap();
    assert_eq!(none, None);

    let config = entry(vec![text("Public.Example.com")], Some(text("ech.pem")));
    let settings = EchSettings::from_config(&config).unwrap().unwrap();
    assert_eq!(settings.public_name(), "public.example.com");
    assert_eq!(settings.file, "ech.pem");

    for (args, file, expected) in [
        (vec![], Some(text("f")), UnusableEch::InvalidPublicName),
        (
            vec![text("a.example"), text("b.example")],
            Some(text("f")),
            UnusableEch::InvalidPublicName,
        ),
        (
            vec![text("*.example.com")],
            Some(text("f")),
            UnusableEch::InvalidPublicName,
        ),
        // RFC 9849 section 6.1.7: clients ignore a config with an IPv4 address.
        (
            vec![text("192.0.2.1")],
            Some(text("f")),
            UnusableEch::InvalidPublicName,
        ),
        (vec![text("a.example")], None, UnusableEch::NoFile),
        (
            vec![text("a.example")],
            Some(text("")),
            UnusableEch::FileNotOnePath,
        ),
        (
            vec![text("a.example")],
            Some(ServerConfigurationValue::Number(1, None)),
            UnusableEch::FileNotOnePath,
        ),
    ] {
        let error = EchSettings::from_config(&entry(args, file)).unwrap_err();
        assert_eq!(error.to_string(), expected.to_string());
    }
}

/// Requirement: X-Wing comes first, and X25519 is there for clients without it.
#[test]
fn a_missing_file_is_created_and_then_kept() {
    let directory = Directory::new();
    let settings = directory.settings("example.com");
    let created = settings.load().unwrap();
    let content = directory.read();
    let loaded = settings.load().unwrap();
    assert_eq!(directory.read(), content);
    assert_eq!(created.dns_parameter(), loaded.dns_parameter());

    let keys = read_keys(content.as_bytes()).unwrap();
    let methods: Vec<_> = keys.iter().map(|(method, _)| *method).collect();
    assert_eq!(methods, Method::ALL);
    let ids: Vec<_> = keys.iter().map(|(_, key)| key.config_id()).collect();
    assert_ne!(ids[0], ids[1]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(directory.file()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// Requirement: what goes into the DNS can be used by a client with either method.
#[test]
fn clients_can_use_the_dns_parameter() {
    let directory = Directory::new();
    let keys = directory.settings("example.com").load().unwrap();
    for method in Method::ALL {
        let list = BASE64_STANDARD.decode(keys.dns_parameter()).unwrap();
        EchConfig::new(EchConfigListBytes::from(list), method.suites()).unwrap();
    }
}

#[test]
fn the_file_of_rfc_9934_is_read_and_written() {
    let directory = Directory::new();
    directory.write(RFC_9934);
    let keys = directory.settings("example.com").load().unwrap();
    assert_eq!(
        keys.dns_parameter(),
        "AD7+DQA65wAgACA8wVN2BtscOl3vQheUzHeIkVmKIiydUhDCliA4iyQRCwAEAAEAAQALZXhhbXBsZS5jb20AAA=="
    );
    let keys = read_keys(RFC_9934.as_bytes()).unwrap();
    let [(method, key)] = keys.as_slice() else {
        panic!("{keys:?}");
    };
    assert_eq!(encode_key(*method, key), RFC_9934);
}

/// Requirement: to change the keys, new ones are put before the old ones.
#[test]
fn only_the_first_key_of_each_method_is_given_out() {
    let directory = Directory::new();
    let old = directory.settings("example.com").load().unwrap();
    let old_content = directory.read();

    let second = Directory::new();
    let new = second.settings("example.com").load().unwrap();
    let both = [second.read(), old_content].concat();
    second.write(&both);
    let rotated = second.settings("example.com").load().unwrap();
    assert_eq!(rotated.dns_parameter(), new.dns_parameter());
    assert_ne!(rotated.dns_parameter(), old.dns_parameter());

    let split = split_keys(read_keys(both.as_bytes()).unwrap()).unwrap();
    assert_eq!((split.current.len(), split.previous.len()), (2, 2));
}

#[test]
fn unusable_files_are_refused() {
    let directory = Directory::new();
    let (private_key, config) = RFC_9934.split_at(RFC_9934.find("-----BEGIN ECH").unwrap());

    assert_eq!(directory.error(""), "the file has no keys");
    assert_eq!(
        directory.error(private_key),
        "a private key for X25519 has no `ECHCONFIG` block after it"
    );
    assert_eq!(
        directory.error(&[private_key, private_key, config].concat()),
        "a private key for X25519 has no `ECHCONFIG` block after it"
    );
    assert_eq!(
        directory.error(config),
        "expected a private key for X25519 or X-Wing, but found a `ECHCONFIG` block"
    );
    let ed25519 = RFC_9934.replace("MC4CAQAwBQYDK2VuBCIEI", "MC4CAQAwBQYDK2VwBCIEI");
    assert_eq!(
        directory.error(&ed25519),
        "a `PRIVATE KEY` block is not an X25519 key in PKCS#8 format"
    );
    let other_key = RFC_9934.replace("Cjd4yGR", "Cjd4yGS");
    let expected = rustls::Error::from(rustls::EncryptedClientHelloError::NoConfigForKey);
    assert_eq!(directory.error(&other_key), expected.to_string());

    directory.write(RFC_9934);
    let error = directory.settings("other.example").load().unwrap_err();
    assert!(
        matches!(error.problem, FileProblem::OtherPublicName { .. }),
        "{error}"
    );
}

/// Requirement: a start does not wait forever for a server that hangs, and does not
/// go on without the keys either.
#[test]
fn a_lock_that_is_not_released_is_an_error() {
    let directory = Directory::new();
    let _lock = crate::key_file::lock_key_file(&directory.file()).unwrap();
    let settings = directory.settings("example.com");
    let problem = settings.load_within(Duration::from_millis(50)).unwrap_err();
    assert!(matches!(problem, FileProblem::Io(_)), "{problem}");
    assert!(!Path::new(&directory.file()).exists());
}

/// Requirement: the keys can be in a directory that Ferric can't write to.
#[test]
fn an_existing_file_is_not_locked() {
    let directory = Directory::new();
    directory.write(RFC_9934);
    directory.settings("example.com").load().unwrap();
    assert!(!Path::new(&format!("{}.lock", directory.file())).exists());
}
