#![cfg(unix)]

use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{CmdWaitFor, ExecCommand, Mount},
    runners::AsyncRunner,
};

use e2e::common;

#[expect(
    clippy::future_not_send,
    reason = "the exec result of testcontainers is not Sync, and its exit code is read by reference"
)]
async fn exec_curl_unix(
    container: &ContainerAsync<GenericImage>,
    socket_path: &str,
    host: &str,
    uri: &str,
) -> Result<(u16, String, String), Box<dyn std::error::Error>> {
    let url = format!("http://{host}{uri}");
    let exec = ExecCommand::new(vec![
        "/usr/bin/curl",
        "-s",
        "-S",
        "-w",
        "\n%{http_code}",
        "--unix-socket",
        socket_path,
        &url,
    ])
    .with_cmd_ready_condition(CmdWaitFor::exit());

    let mut result = container.exec(exec).await?;
    let stdout = result.stdout_to_vec().await?;
    let stderr = result.stderr_to_vec().await?;
    let exit_code = result.exit_code().await?;

    let stdout_str = String::from_utf8_lossy(&stdout);
    let stderr_str = String::from_utf8_lossy(&stderr).to_string();

    if exit_code != Some(0) {
        return Err(format!("curl exited with {exit_code:?}, stderr={stderr_str}").into());
    }

    // curl -w prints http_code on last line
    let (body, code_str) = stdout_str
        .rsplit_once('\n')
        .ok_or_else(|| format!("curl printed no status line: {stdout_str:?}"))?;
    let code = code_str
        .parse()
        .map_err(|e| format!("invalid curl status {code_str:?}: {e}"))?;

    Ok((code, body.to_string(), stderr_str))
}

#[expect(
    clippy::future_not_send,
    reason = "the exec result of testcontainers is not Sync, and its exit code is read by reference"
)]
async fn exit_code(container: &ContainerAsync<GenericImage>, command: &[&str]) -> i64 {
    let exec =
        ExecCommand::new(command.iter().copied()).with_cmd_ready_condition(CmdWaitFor::exit());
    let result = container.exec(exec).await.unwrap();
    result
        .exit_code()
        .await
        .unwrap()
        .expect("the command has not exited")
}

#[expect(
    clippy::future_not_send,
    reason = "the exec result of testcontainers is not Sync, and its exit code is read by reference"
)]
async fn wait_for_socket_in_container(container: &ContainerAsync<GenericImage>, socket_path: &str) {
    common::poll_until(async || {
        (exit_code(container, &["test", "-S", socket_path]).await == 0).then_some(())
    })
    .await
    .unwrap_or_else(|_| panic!("no Unix socket at {socket_path} inside the container"));
}

#[expect(
    clippy::future_not_send,
    reason = "the exec result of testcontainers is not Sync, and its exit code is read by reference"
)]
async fn assert_tcp_port_refuses(container: &ContainerAsync<GenericImage>) {
    const COULD_NOT_CONNECT: i64 = 7;
    let command = ["curl", "-s", "--max-time", "5", "http://127.0.0.1:80/"];
    assert_eq!(exit_code(container, &command).await, COULD_NOT_CONNECT);
}

#[tokio::test]
async fn test_unix_absolute() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    common::write_file(
        webroot_dir.path().join("index.html"),
        b"hello from unix absolute",
    )
    .unwrap();

    let container_socket_path = "/tmp/unix/ferron.sock";
    let config_content = format!(
        r#"{{
  unix "{container_socket_path}"
}}
*:80 {{
  root "/var/www/ferron"
}}
"#
    );
    config_file
        .as_file_mut()
        .write_all(config_content.as_bytes())
        .unwrap();

    let ferron_image = common::build_ferron_image().await.unwrap();
    // cannot use "wait", since the spawned Ferron daemon is grandchild (not child)
    // of initial shell
    let container = ferron_image
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            webroot_dir.path().to_string_lossy(),
            "/var/www/ferron",
        ))
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferron.conf",
        ))
        .with_cmd(vec![
            "/bin/sh",
            "-c",
            "ferron daemon -c /etc/ferron.conf --pid-file /tmp/ferron.pid; sleep 1; \
while kill -0 $(cat /tmp/ferron.pid) 2>/dev/null; do sleep 1; done",
        ])
        .start()
        .await
        .unwrap();

    wait_for_socket_in_container(&container, container_socket_path).await;

    assert_tcp_port_refuses(&container).await;

    // HTTP over Unix socket
    let (code, body, stderr) = exec_curl_unix(
        &container,
        container_socket_path,
        "example.com",
        "/index.html",
    )
    .await
    .expect("exec curl over Unix socket should succeed");

    assert_eq!(
        code, 200,
        "Expected 200 over Unix socket, got {code} stderr={stderr}"
    );
    assert!(
        body.contains("hello from unix absolute"),
        "Body mismatch: {body}"
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_unix_relative() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    common::write_file(
        webroot_dir.path().join("index.html"),
        b"hello from unix relative",
    )
    .unwrap();

    // Unix socket relative path would be resolved against server's working
    // directory (/var/log/ferron in Dockerfile.test)
    //
    // So it would be /var/log/ferron/ferron.sock
    let config_content = r#"{
  unix "ferron.sock"
}
*:80 {
  root "/var/www/ferron"
}
"#;
    config_file
        .as_file_mut()
        .write_all(config_content.as_bytes())
        .unwrap();

    let ferron_image = common::build_ferron_image().await.unwrap();
    let container = ferron_image
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            webroot_dir.path().to_string_lossy(),
            "/var/www/ferron",
        ))
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferron.conf",
        ))
        .with_cmd(vec![
            "/bin/sh",
            "-c",
            "ferron daemon -c /etc/ferron.conf --pid-file /tmp/ferron.pid; sleep 1; \
while kill -0 $(cat /tmp/ferron.pid) 2>/dev/null; do sleep 1; done",
        ])
        .start()
        .await
        .unwrap();

    let container_socket_path = "/var/log/ferron/ferron.sock";
    wait_for_socket_in_container(&container, container_socket_path).await;

    // curl resolves --unix-socket relative to its CWD, but we use absolute inside
    // container...
    let (code, body, _) = exec_curl_unix(
        &container,
        container_socket_path,
        "example.com",
        "/index.html",
    )
    .await
    .expect("HTTP over relative Unix socket should succeed");

    assert_eq!(code, 200);
    assert!(body.contains("hello from unix relative"));

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_unix_tcp_disabled() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    common::write_file(webroot_dir.path().join("index.html"), b"unix disables tcp").unwrap();

    let config_content = r#"{
  unix "/tmp/unix/ferron.sock"
}
*:80 {
  root "/var/www/ferron"
}
"#;
    config_file
        .as_file_mut()
        .write_all(config_content.as_bytes())
        .unwrap();

    let ferron_image = common::build_ferron_image().await.unwrap();
    let container = ferron_image
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            webroot_dir.path().to_string_lossy(),
            "/var/www/ferron",
        ))
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferron.conf",
        ))
        .with_cmd(vec![
            "/bin/sh",
            "-c",
            "ferron daemon -c /etc/ferron.conf --pid-file /tmp/ferron.pid; sleep 1; \
while kill -0 $(cat /tmp/ferron.pid) 2>/dev/null; do sleep 1; done",
        ])
        .start()
        .await
        .unwrap();

    let container_socket_path = "/tmp/unix/ferron.sock";
    wait_for_socket_in_container(&container, container_socket_path).await;

    // Unix should work
    let (code, _, _) = exec_curl_unix(
        &container,
        container_socket_path,
        "example.com",
        "/index.html",
    )
    .await
    .unwrap();
    assert_eq!(code, 200);

    assert_tcp_port_refuses(&container).await;

    container.stop().await.unwrap();
}
