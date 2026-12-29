use std::{io::Write, path::Path};

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

mod dictionary;
mod lscache;
mod persistence;
mod zones;

/// The second member of `Cache-Status`, such as `hit`, `fwd=miss` or `fwd=bypass`.
/// A revalidated response has `fwd=hit`.
fn cache_outcome(response: &reqwest::Response) -> &str {
    response
        .headers()
        .get("Cache-Status")
        .expect("Cache-Status header missing")
        .to_str()
        .unwrap()
        .split(';')
        .nth(1)
        .expect("Cache-Status must name an outcome")
        .trim()
}

/// A revalidated response does not count, because Ferric asked the origin for it.
fn is_cache_hit(response: &reqwest::Response) -> bool {
    cache_outcome(response) == "hit"
}

async fn create_ferric_container(
    webroot_dir: &Path,
    config_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            webroot_dir.to_string_lossy(),
            "/var/www/ferric",
        ))
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
}

#[tokio::test]
async fn test_cache_hit() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache true
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();
    let response = reqwest::get(format!(
        "http://localhost:{}/test.txt",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    ))
    .await
    .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    common::write_file(webroot_dir.path().join("test.txt"), b"v2").unwrap();
    let response = reqwest::get(format!(
        "http://localhost:{}/test.txt",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    ))
    .await
    .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_private_scope_requires_identity_not_ip() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "private, max-age=60"
        cache true
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();
    let base_url = format!(
        "http://localhost:{}/",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    );

    // Two clients on the same public IP with no identifying cookie must not
    // share private data...
    common::write_file(webroot_dir.path().join("private.txt"), b"one").unwrap();
    let first = reqwest::get(format!("{base_url}private.txt"))
        .await
        .unwrap();
    assert_eq!(first.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(first.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*first.bytes().await.unwrap(), b"one");

    common::write_file(webroot_dir.path().join("private.txt"), b"two").unwrap();
    let second = reqwest::get(format!("{base_url}private.txt"))
        .await
        .unwrap();
    assert_eq!(second.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(second.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*second.bytes().await.unwrap(), b"two");

    // ... while a client with a session cookie, of at least 16 characters, has its own entry.
    let client = reqwest::Client::new();
    let get_with_session = async |session: &str| {
        client
            .get(format!("{base_url}private.txt"))
            .header(reqwest::header::COOKIE, format!("phpsessid={session}"))
            .send()
            .await
            .unwrap()
    };
    assert!(!is_cache_hit(&get_with_session("0123456789abcdef").await));
    common::write_file(webroot_dir.path().join("private.txt"), b"three").unwrap();
    let same_session = get_with_session("0123456789abcdef").await;
    assert!(is_cache_hit(&same_session));
    assert_eq!(&*same_session.bytes().await.unwrap(), b"two");
    let other_session = get_with_session("fedcba9876543210").await;
    assert!(!is_cache_hit(&other_session));
    assert_eq!(&*other_session.bytes().await.unwrap(), b"three");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_expiry() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=2"
        cache true
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();
    let response = reqwest::get(format!(
        "http://localhost:{}/test.txt",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    ))
    .await
    .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    common::write_file(webroot_dir.path().join("test.txt"), b"v2").unwrap();
    let response = reqwest::get(format!(
        "http://localhost:{}/test.txt",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    ))
    .await
    .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v2");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_only_if_cached() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache true
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();
    let client = reqwest::Client::new();
    let url = format!(
        "http://localhost:{}/test.txt",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    );

    // Nothing cached yet: only-if-cached must yield 504 without contacting the origin.
    let response = client
        .get(&url)
        .header("Cache-Control", "only-if-cached")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::GATEWAY_TIMEOUT);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("bypass")
    );

    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    // only-if-cached now hits the fresh stored entry.
    let response = client
        .get(&url)
        .header("Cache-Control", "only-if-cached")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_request_max_age_revalidates() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache true
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();
    let client = reqwest::Client::new();
    let url = format!(
        "http://localhost:{}/test.txt",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    );

    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    // max-age=0 forces revalidation while the stored entry is still fresh.
    // Sleep so the rewritten file gets a new Last-Modified timestamp.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    common::write_file(webroot_dir.path().join("test.txt"), b"v2").unwrap();
    let response = client
        .get(&url)
        .header("Cache-Control", "max-age=0")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(&*response.bytes().await.unwrap(), b"v2");

    // A plain request within the TTL now serves the refreshed entry from cache.
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v2");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_request_no_store() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache true
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("cached.txt"), b"v1").unwrap();
    common::write_file(webroot_dir.path().join("fresh.txt"), b"f1").unwrap();
    let client = reqwest::Client::new();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let response = client
        .get(format!("http://localhost:{port}/cached.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    // A no-store request still serves the fresh stored entry (RFC 9111 section 5.2.1.5).
    let response = client
        .get(format!("http://localhost:{port}/cached.txt"))
        .header("Cache-Control", "no-store")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    // A no-store request that misses is forwarded but its response is not stored.
    let response = client
        .get(format!("http://localhost:{port}/fresh.txt"))
        .header("Cache-Control", "no-store")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let cache_status =
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .to_string();
    assert!(cache_status.contains("fwd=miss"));
    assert!(cache_status.contains("stored=false"));
    assert_eq!(&*response.bytes().await.unwrap(), b"f1");

    // The following request misses again: the no-store response left no entry.
    let response = client
        .get(format!("http://localhost:{port}/fresh.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let cache_status =
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .to_string();
    assert!(cache_status.contains("fwd=miss"));
    assert!(cache_status.contains("stored=true"));

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_purge_authorization() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    // Host a requires basic auth (alice/secret123). Host b has no basic_auth
    // and no allow list. Host c purges via an allow-listed IP.
    config_file
        .as_file_mut()
        .write_all(
            r#"
      a.example.com:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          purge_method
        }
        basic_auth {
          users {
            alice "$argon2id$v=19$m=19456,t=2,p=1$1XZH7AjwFRBV5f1z+BirSw$aHX2OgWWGHjtMy07YE+a6YOK0UQKS7GK5ZUMEcWGE74"
          }
        }
      }

      b.example.com:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          purge_method
        }
      }

      c.example.com:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          purge_method
          purge_allowed_ips "0.0.0.0/0"
        }
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();
    let client = reqwest::Client::new();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let url = || format!("http://localhost:{port}/test.txt");
    let purge = |host: &str| {
        client
            .request(reqwest::Method::from_bytes(b"PURGE").unwrap(), url())
            .header("Host", host)
    };
    let auth_get = |host: &str| {
        client
            .get(url())
            .header("Host", host)
            .basic_auth("alice", Some("secret123"))
    };

    let response = auth_get("a.example.com").send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );

    // PURGE with matching basic auth succeeds.
    let response = purge("a.example.com")
        .basic_auth("alice", Some("secret123"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    // The entry was removed: the next request misses again.
    let response = auth_get("a.example.com").send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );

    // PURGE without credentials on a protected host is rejected by basic_auth.
    let response = purge("a.example.com").send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Foreign basic auth (valid on a.example.com) cannot purge host b, which
    // has no basic_auth block in scope.
    let response = purge("b.example.com")
        .basic_auth("alice", Some("secret123"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);

    // Unauthenticated PURGE on host b is also rejected.
    let response = purge("b.example.com").send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);

    // An allow-listed IP purges without credentials.
    let response = purge("c.example.com").send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_purge_scoped_to_requesting_host() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    // Two hosts share one named cache zone. A PURGE from one host must not
    // touch the other host's entries.
    config_file
        .as_file_mut()
        .write_all(
            r#"
      a.example.com:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          zone "shared"
          purge_method
          purge_allowed_ips "0.0.0.0/0"
        }
      }

      b.example.com:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          zone "shared"
          purge_method
          purge_allowed_ips "0.0.0.0/0"
        }
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();
    let client = reqwest::Client::new();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let url = format!("http://localhost:{port}/test.txt");

    let get = |host: &str| client.get(&url).header("Host", host).send();
    let purge = |host: &str| {
        client
            .request(reqwest::Method::from_bytes(b"PURGE").unwrap(), &url)
            .header("Host", host)
            .send()
    };

    // Both hosts prime the shared zone.
    let response = get("a.example.com").await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let response = get("b.example.com").await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    drop(response);

    // PURGE from host a removes only host a's entry.
    let response = purge("a.example.com").await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    drop(response);

    let response = get("a.example.com").await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    drop(response);

    let response = get("b.example.com").await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    drop(response);

    container.stop().await.unwrap();
}

/// `Host` is chosen by the client, so it must not open the entries that another
/// listener stored behind authentication. A purge reaches both listeners.
#[tokio::test]
async fn test_cache_is_separate_per_listener() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    for (name, text) in [("open", "open page"), ("protected", "protected page")] {
        let root = webroot_dir.path().join(name);
        std::fs::create_dir(&root).unwrap();
        common::write_file(root.join("page.txt"), text.as_bytes()).unwrap();
    }
    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"
      a.test:80 {
        root "/var/www/ferric/open"
        file_cache_control "public, max-age=60"
        cache {
          purge_method
          purge_allowed_ips "0.0.0.0/0"
        }
      }

      a.test:8080 {
        root "/var/www/ferric/protected"
        file_cache_control "public, max-age=60"
        cache
        basic_auth {
          users {
            alice "$argon2id$v=19$m=19456,t=2,p=1$1XZH7AjwFRBV5f1z+BirSw$aHX2OgWWGHjtMy07YE+a6YOK0UQKS7GK5ZUMEcWGE74"
          }
        }
      }
  "#,
        )
        .unwrap();

    let container = common::build_ferric_image()
        .await
        .unwrap()
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_exposed_port(ContainerPort::Tcp(8080))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            webroot_dir.path().to_string_lossy(),
            "/var/www/ferric",
        ))
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
        .unwrap();
    let open_port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let protected_port = container
        .get_host_port_ipv4(ContainerPort::Tcp(8080))
        .await
        .unwrap();

    let client = reqwest::Client::new();
    let request = |method: &str, port: u16| {
        client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("http://localhost:{port}/page.txt"),
            )
            .header("Host", "a.test:8080")
    };
    let get_protected = || request("GET", protected_port).basic_auth("alice", Some("secret123"));

    let response = get_protected().send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "protected page");
    assert!(is_cache_hit(&get_protected().send().await.unwrap()));

    let response = request("GET", open_port).send().await.unwrap();
    assert_eq!(cache_outcome(&response), "fwd=miss");
    assert_eq!(response.text().await.unwrap(), "open page");

    let response = request("PURGE", open_port).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let response = get_protected().send().await.unwrap();
    assert_eq!(cache_outcome(&response), "fwd=miss");

    container.stop().await.unwrap();
}

/// An `if` block can change the response to a URL, so clients that match
/// different blocks must not get each other's response. A purge reaches both.
#[tokio::test]
async fn test_cache_is_separate_per_if_branch() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    for name in ["desktop", "mobile"] {
        let root = webroot_dir.path().join(name);
        std::fs::create_dir(&root).unwrap();
        common::write_file(root.join("page.txt"), name.as_bytes()).unwrap();
    }
    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"
      match mobile {
        request.header.x_device == "mobile"
      }

      a.test:80 {
        root "/var/www/ferric/desktop"
        file_cache_control "public, max-age=60"
        cache {
          purge_method
          purge_allowed_ips "0.0.0.0/0"
        }

        if mobile {
          root "/var/www/ferric/mobile"
        }
      }
  "#,
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let request = |method: &str, device: &str| {
        client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("http://localhost:{port}/page.txt"),
            )
            .header("Host", "a.test")
            .header("X-Device", device)
            .send()
    };
    // The body, and the outcome in `Cache-Status`.
    let get = async |device: &str| {
        let response = request("GET", device).await.unwrap();
        let outcome = cache_outcome(&response).to_owned();
        (response.text().await.unwrap(), outcome)
    };

    for outcome in ["fwd=miss", "hit"] {
        for (device, body) in [("mobile", "mobile"), ("desktop", "desktop")] {
            assert_eq!(get(device).await, (body.to_owned(), outcome.to_owned()));
        }
    }
    // Another client that matches the same blocks shares the response.
    assert_eq!(
        get("tablet").await,
        ("desktop".to_owned(), "hit".to_owned())
    );

    let response = request("PURGE", "desktop").await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    for device in ["mobile", "desktop"] {
        assert_eq!(
            get(device).await,
            (device.to_owned(), "fwd=miss".to_owned())
        );
    }

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_propagation_purge_requires_shared_secret() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      a.example.com:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          purge_method
          purge_allowed_ips "0.0.0.0/0"
          purge_propagation {
            shared_secret "hunter2"
          }
        }
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();
    let client = reqwest::Client::new();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let url = format!("http://localhost:{port}/test.txt");

    let propagated_purge = |secret: Option<&str>| {
        let mut request = client
            .request(reqwest::Method::from_bytes(b"PURGE").unwrap(), &url)
            .header("Host", "a.example.com")
            .header("X-Purge-Source", "propagation");
        if let Some(secret) = secret {
            request = request.header("X-Purge-Secret", secret);
        }
        request.send()
    };

    let response = client
        .get(&url)
        .header("Host", "a.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    // A propagation claim without the secret is rejected.
    let response = propagated_purge(None).await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);

    // So is a claim with the wrong secret.
    let response = propagated_purge(Some("wrong")).await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);

    // The entry survives both rejections.
    let response = client
        .get(&url)
        .header("Host", "a.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));

    // A propagation claim with the matching secret purges.
    let response = propagated_purge(Some("hunter2")).await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let response = client
        .get(&url)
        .header("Host", "a.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_vary() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          vary "X-Test-Header"
        }
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();
    let response = reqwest::Client::new()
        .get(format!(
            "http://localhost:{}/test.txt",
            container
                .get_host_port_ipv4(ContainerPort::Tcp(80))
                .await
                .unwrap()
        ))
        .header("X-Test-Header", "A")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    common::write_file(webroot_dir.path().join("test.txt"), b"v2").unwrap();
    let response = reqwest::Client::new()
        .get(format!(
            "http://localhost:{}/test.txt",
            container
                .get_host_port_ipv4(ContainerPort::Tcp(80))
                .await
                .unwrap()
        ))
        .header("X-Test-Header", "B")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v2");

    let response = reqwest::Client::new()
        .get(format!(
            "http://localhost:{}/test.txt",
            container
                .get_host_port_ipv4(ContainerPort::Tcp(80))
                .await
                .unwrap()
        ))
        .header("X-Test-Header", "A")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_vary_cookies() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          vary_cookies "session_id"
        }
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let client = reqwest::Client::new();
    let base_url = format!(
        "http://localhost:{}",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    );

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();

    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "session_id=abc")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "session_id=abc")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    common::write_file(webroot_dir.path().join("test.txt"), b"v2").unwrap();

    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "session_id=xyz")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v2");

    common::write_file(webroot_dir.path().join("test.txt"), b"v3").unwrap();
    let response = client
        .get(format!("{base_url}/test.txt"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v3");

    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "session_id=abc")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_vary_cookies_multiple() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      *:80 {
        root "/var/www/ferric"
        file_cache_control "public, max-age=60"
        cache {
          vary_cookies "lang"
          vary_cookies "theme"
        }
      }
  "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let client = reqwest::Client::new();
    let base_url = format!(
        "http://localhost:{}",
        container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap()
    );

    common::write_file(webroot_dir.path().join("test.txt"), b"v1").unwrap();

    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "lang=en; theme=dark")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "lang=en; theme=dark")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    common::write_file(webroot_dir.path().join("test.txt"), b"v2").unwrap();
    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "lang=en; theme=light")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v2");

    common::write_file(webroot_dir.path().join("test.txt"), b"v3").unwrap();
    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "lang=fr; theme=dark")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        String::from_utf8_lossy(response.headers().get("Cache-Status").unwrap().as_bytes())
            .contains("miss")
    );
    assert_eq!(&*response.bytes().await.unwrap(), b"v3");

    let response = client
        .get(format!("{base_url}/test.txt"))
        .header("Cookie", "lang=en; theme=dark")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(is_cache_hit(&response));
    assert_eq!(&*response.bytes().await.unwrap(), b"v1");

    container.stop().await.unwrap();
}

async fn create_backend_container(
    network: &str,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let backend_image = common::build_backend_image().await?;
    backend_image
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("backend")
        .start()
        .await
}

struct CacheRevalidationTestContext {
    backend: ContainerAsync<GenericImage>,
    _ferric: ContainerAsync<GenericImage>,
    base_url: String,
    client: reqwest::Client,
    _config_file: tempfile::NamedTempFile,
}

impl CacheRevalidationTestContext {
    async fn new(test_name: &str) -> Self {
        common::ensure_crypto_provider();

        let mut config_file = common::create_temp_file();

        let network = format!("e2e-test-cache-etag-{test_name}");
        let backend = create_backend_container(&network).await.unwrap();

        config_file
            .as_file_mut()
            .write_all(
                br#"
      *:80 {
        proxy "http://backend:3000"
        cache {
          emit_litespeed_headers true
        }
      }
      "#,
            )
            .unwrap();

        let ferric_image = common::build_ferric_image().await.unwrap();
        let ferric = ferric_image
            .with_exposed_port(ContainerPort::Tcp(80))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/")
                    .with_port(ContainerPort::Tcp(80))
                    .with_response_matcher(|_| true),
            )))
            .with_network(&network)
            .with_hostname("ferric")
            .with_mount(Mount::bind_mount(
                config_file.path().to_string_lossy().to_string(),
                "/etc/ferric.conf",
            ))
            .start()
            .await
            .unwrap();

        let port = ferric
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();

        Self {
            backend,
            _ferric: ferric,
            base_url: format!("http://localhost:{port}"),
            client: reqwest::Client::new(),
            _config_file: config_file,
        }
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!(
                "{}/{}",
                self.base_url,
                path.trim_start_matches('/')
            ))
            .send()
            .await
            .unwrap()
    }

    async fn get_with_headers(&self, path: &str, headers: &[(&str, &str)]) -> reqwest::Response {
        let mut req = self.client.get(format!(
            "{}/{}",
            self.base_url,
            path.trim_start_matches('/')
        ));
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        req.send().await.unwrap()
    }

    async fn update_backend_version(&self, id: &str) {
        // Access the backend container directly (not through Ferric) to update
        // the stored version counter. Both containers are on the same network.
        let backend_port = self
            .backend
            .get_host_port_ipv4(ContainerPort::Tcp(3000))
            .await
            .unwrap();
        let resp = reqwest::Client::new()
            .post(format!(
                "http://localhost:{backend_port}/cache-etag/update?id={id}"
            ))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
    }
}

#[tokio::test]
async fn test_cache_etag_revalidation_304() {
    let ctx = CacheRevalidationTestContext::new("revalidate-304").await;

    let resp = ctx.get("/cache-etag?id=reval-304").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("X-LiteSpeed-Cache")
        .expect("X-LiteSpeed-Cache header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cache_status, "miss");
    assert_eq!(resp.text().await.unwrap(), "v1");

    let resp = ctx
        .get_with_headers(
            "/cache-etag?id=reval-304",
            &[("Cache-Control", "max-age=0")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("X-LiteSpeed-Cache")
        .expect("X-LiteSpeed-Cache header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cache_status, "hit");
    let cache_status_header = resp
        .headers()
        .get("Cache-Status")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        cache_status_header.contains("revalidated"),
        "Expected revalidated Cache-Status, got: {cache_status_header}"
    );
    assert_eq!(resp.text().await.unwrap(), "v1");
}

#[tokio::test]
async fn test_cache_etag_content_change() {
    let ctx = CacheRevalidationTestContext::new("content-change").await;

    let resp = ctx.get("/cache-etag?id=content-change").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "v1");

    ctx.update_backend_version("content-change").await;

    let resp = ctx
        .get_with_headers(
            "/cache-etag?id=content-change",
            &[("Cache-Control", "max-age=0")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("X-LiteSpeed-Cache")
        .expect("X-LiteSpeed-Cache header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cache_status, "miss");
    assert_eq!(
        resp.text().await.unwrap(),
        "v2",
        "Should return updated content"
    );

    let resp = ctx.get("/cache-etag?id=content-change").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("X-LiteSpeed-Cache")
        .expect("X-LiteSpeed-Cache header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cache_status, "hit");
    assert_eq!(resp.text().await.unwrap(), "v2");
}

#[tokio::test]
async fn test_cache_no_cache_triggers_revalidation() {
    let ctx = CacheRevalidationTestContext::new("no-cache-reval").await;

    let resp = ctx.get("/cache-etag?id=no-cache-reval").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "v1");

    let resp = ctx
        .get_with_headers(
            "/cache-etag?id=no-cache-reval",
            &[("Cache-Control", "no-cache")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("Cache-Status")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        cache_status.contains("revalidated"),
        "Expected revalidated Cache-Status for no-cache, got: {cache_status}"
    );
    assert_eq!(
        resp.text().await.unwrap(),
        "v1",
        "should return cached content after 304"
    );
}

#[tokio::test]
async fn test_cache_stale_while_revalidate() {
    let ctx = CacheRevalidationTestContext::new("swr").await;
    let backend_port = ctx
        .backend
        .get_host_port_ipv4(ContainerPort::Tcp(3000))
        .await
        .unwrap();
    let backend = reqwest::Client::new();

    let resp = ctx.get("/cache-swr?id=swr-test").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("X-LiteSpeed-Cache")
        .expect("X-LiteSpeed-Cache header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cache_status, "miss");
    assert_eq!(resp.text().await.unwrap(), "swr-v1");

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    // Bump the version to v2 and make the next upstream fetch slow, so the
    // leader stays in flight while a concurrent follower observes the stale
    // entry.
    let resp = backend
        .post(format!(
            "http://localhost:{backend_port}/cache-swr/update?id=swr-test"
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let resp = backend
        .post(format!(
            "http://localhost:{backend_port}/cache-swr/slow?id=swr-test"
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // Fire two concurrent requests. One becomes the leader and revalidates
    // with the backend (v2), the other becomes a follower and is served the
    // stale entry (v1) while the leader is in flight.
    let (first, second) = tokio::join!(
        ctx.get("/cache-swr?id=swr-test"),
        ctx.get("/cache-swr?id=swr-test")
    );
    // Either request can reach the server first, so the fresh response tells
    // which one was the leader.
    let first_is_leader = first
        .headers()
        .get("X-Backend-Version")
        .is_some_and(|version| version == "2");
    let (leader, follower) = if first_is_leader {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(leader.status(), reqwest::StatusCode::OK);
    assert_eq!(follower.status(), reqwest::StatusCode::OK);

    let leader_version = leader
        .headers()
        .get("X-Backend-Version")
        .unwrap()
        .to_str()
        .unwrap();
    let follower_version = follower
        .headers()
        .get("X-Backend-Version")
        .unwrap()
        .to_str()
        .unwrap();

    assert_eq!(
        (leader_version, follower_version),
        ("2", "1"),
        "leader must receive the fresh response and the follower the stale one"
    );

    let leader_status = leader
        .headers()
        .get("Cache-Status")
        .unwrap()
        .to_str()
        .unwrap();
    let follower_status = follower
        .headers()
        .get("Cache-Status")
        .unwrap()
        .to_str()
        .unwrap();

    assert!(
        leader_status.contains("revalidated"),
        "leader Cache-Status should be revalidated, got: {leader_status}"
    );
    assert!(
        follower_status.contains("stale-while-revalidate"),
        "follower Cache-Status should be stale-while-revalidate, got: {follower_status}"
    );
}

#[tokio::test]
async fn test_cache_stale_if_error() {
    let ctx = CacheRevalidationTestContext::new("sie").await;

    let resp = ctx.get("/cache-sie?id=sie-test").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("X-LiteSpeed-Cache")
        .expect("X-LiteSpeed-Cache header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cache_status, "miss");
    assert_eq!(resp.text().await.unwrap(), "sie-v1");

    let backend_port = ctx
        .backend
        .get_host_port_ipv4(ContainerPort::Tcp(3000))
        .await
        .unwrap();
    let resp = reqwest::Client::new()
        .post(format!(
            "http://localhost:{backend_port}/cache-sie/error?id=sie-test"
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let resp = ctx
        .get_with_headers("/cache-sie?id=sie-test", &[("Cache-Control", "max-age=0")])
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("X-LiteSpeed-Cache")
        .expect("X-LiteSpeed-Cache header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cache_status, "hit", "SIE should serve stale as hit");

    let cache_status_header = resp
        .headers()
        .get("Cache-Status")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        cache_status_header.contains("stale-if-error"),
        "Cache-Status should label stale-if-error, got: {cache_status_header}"
    );
    assert!(
        !cache_status_header.contains("stale-while-revalidate"),
        "Cache-Status must not mislabel SIE as stale-while-revalidate, got: {cache_status_header}"
    );

    assert_eq!(
        resp.text().await.unwrap(),
        "sie-v1",
        "SIE should return stale content"
    );
}
