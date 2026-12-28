use std::io::Write;

use testcontainers::core::ContainerPort;

use crate::otlp_setup::{create_ferron_container, create_otlp_container, poll_received};

#[tokio::test]
async fn test_control_plane_global_metadata_in_traces() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = crate::common::create_temp_dir();
    let mut config_file = crate::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"{
  control_plane {
    metadata {
      org_id "12345"
      team "platform"
    }
  }
}

*:80 {
  root "/var/www/ferron"
  observability {
    provider otlp
    service_name "e2e-cross-plane"
    traces "http://otlp:4318/v1/traces" {
      protocol "http/protobuf"
    }
  }
}
"#,
        )
        .unwrap();

    crate::common::write_file(webroot_dir.path().join("index.html"), b"<h1>hello</h1>").unwrap();

    let network = "e2e-test-cross-plane";
    let otlp = create_otlp_container(network).await.unwrap();
    let ferron = create_ferron_container(network, webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let http_port = ferron
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let otlp_port = otlp
        .get_host_port_ipv4(ContainerPort::Tcp(4318))
        .await
        .unwrap();

    let client = reqwest::Client::new();

    let _ = client
        .get(format!("http://localhost:{}/index.html", http_port))
        .send()
        .await
        .unwrap();

    let received_url = format!("http://localhost:{}/received", otlp_port);
    poll_received(&client, &received_url, |json| {
        json["spans"].as_array().is_some_and(|spans| {
            spans.iter().any(|span| {
                let attributes = &span["attributes"];
                attributes["ferron.control_plane.org_id"] == "12345"
                    && attributes["ferron.control_plane.team"] == "platform"
            })
        })
    })
    .await
    .expect("Control plane metadata not found in OTLP trace spans");

    ferron.stop().await.unwrap();
    otlp.stop().await.unwrap();
}

#[tokio::test]
async fn test_control_plane_per_host_metadata_precedence() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = crate::common::create_temp_dir();
    let mut config_file = crate::common::create_temp_file();

    // Global sets org_id to "global", host example.com overrides to "host-specific"
    config_file
        .as_file_mut()
        .write_all(
            br#"{
  control_plane {
    metadata {
      org_id "global"
    }
  }
}

*:80 {
  root "/var/www/ferron"
  observability {
    provider otlp
    service_name "e2e-cross-plane"
    traces "http://otlp:4318/v1/traces" {
      protocol "http/protobuf"
    }
  }
}

example.com:80 {
  control_plane {
    metadata {
      org_id "host-specific"
    }
  }
}
"#,
        )
        .unwrap();

    crate::common::write_file(webroot_dir.path().join("index.html"), b"<h1>hello</h1>").unwrap();

    let network = "e2e-test-cross-plane-host";
    let otlp = create_otlp_container(network).await.unwrap();
    let ferron = create_ferron_container(network, webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let http_port = ferron
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let otlp_port = otlp
        .get_host_port_ipv4(ContainerPort::Tcp(4318))
        .await
        .unwrap();

    let client = reqwest::Client::new();

    let _ = client
        .get(format!("http://localhost:{}/index.html", http_port))
        .header("Host", "example.com")
        .send()
        .await
        .unwrap();

    let received_url = format!("http://localhost:{}/received", otlp_port);
    poll_received(&client, &received_url, |json| {
        json["spans"].as_array().is_some_and(|spans| {
            spans
                .iter()
                .any(|span| span["attributes"]["ferron.control_plane.org_id"] == "host-specific")
        })
    })
    .await
    .expect("Per-host control plane metadata should override global");

    ferron.stop().await.unwrap();
    otlp.stop().await.unwrap();
}

#[tokio::test]
async fn test_control_plane_span_links_in_traces() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = crate::common::create_temp_dir();
    let mut config_file = crate::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"{
  control_plane {
    span_links {
      trace_id "0af7651916cd43dd8448eb211c80319c"
      span_id "00f067aa0ba902b7"
      sampled true
    }
  }
}

*:80 {
  root "/var/www/ferron"
  observability {
    provider otlp
    service_name "e2e-cross-plane"
    traces "http://otlp:4318/v1/traces" {
      protocol "http/protobuf"
    }
  }
}
"#,
        )
        .unwrap();

    crate::common::write_file(webroot_dir.path().join("index.html"), b"<h1>hello</h1>").unwrap();

    let network = "e2e-test-cross-plane-links";
    let otlp = create_otlp_container(network).await.unwrap();
    let ferron = create_ferron_container(network, webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let http_port = ferron
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let otlp_port = otlp
        .get_host_port_ipv4(ContainerPort::Tcp(4318))
        .await
        .unwrap();

    let client = reqwest::Client::new();

    let _ = client
        .get(format!("http://localhost:{}/index.html", http_port))
        .send()
        .await
        .unwrap();

    let received_url = format!("http://localhost:{}/received", otlp_port);
    poll_received(&client, &received_url, |json| {
        json["spans"].as_array().is_some_and(|spans| {
            spans
                .iter()
                .flat_map(|span| span["links"].as_array().into_iter().flatten())
                .any(|link| {
                    link["trace_id"] == "0af7651916cd43dd8448eb211c80319c"
                        && link["span_id"] == "00f067aa0ba902b7"
                })
        })
    })
    .await
    .expect("OTLP collector did not receive spans with the configured span link");

    ferron.stop().await.unwrap();
    otlp.stop().await.unwrap();
}
