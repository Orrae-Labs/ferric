#![cfg(all(target_os = "linux", feature = "fs", feature = "pipe"))]
//! Descriptors that a program started by this process must not get.

use std::collections::BTreeMap;

use zincio::net::{TcpListener, TcpStream, UdpSocket, UnixListener, UnixStream};
use zincio::{DriverKind, RuntimeBuilder};

/// The open descriptors that a new program inherits, with what they refer to.
#[expect(
    clippy::unwrap_used,
    reason = "a failed step must fail the test, and every caller is a test"
)]
fn inherited() -> BTreeMap<u32, String> {
    std::fs::read_dir("/proc/self/fdinfo")
        .unwrap()
        .filter_map(|entry| {
            let number = entry.unwrap().file_name().into_string().unwrap();
            // The directory itself is closed by now.
            let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{number}")).ok()?;
            let flags = info.lines().find_map(|line| line.strip_prefix("flags:"))?;
            let flags = i32::from_str_radix(flags.trim(), 8).unwrap();
            let target = std::fs::read_link(format!("/proc/self/fd/{number}")).ok()?;
            (flags & libc::O_CLOEXEC == 0)
                .then(|| (number.parse().unwrap(), target.display().to_string()))
        })
        .collect()
}

// Requirement: a program inherits only what its parent passes on purpose, whatever the runtime uses
// for its I/O.
#[test]
fn nothing_is_inherited() {
    // What this process got from its own parent
    let before = inherited();
    for driver in [DriverKind::Mio, DriverKind::IoUring] {
        let Ok(runtime) = RuntimeBuilder::new().driver(driver).build() else {
            continue;
        };
        let inherited_here = runtime.block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = tcp.local_addr().unwrap();
            let accept = zincio::spawn(async move { tcp.accept().await.unwrap() });
            let _connected = TcpStream::connect(address).await.unwrap();
            let _accepted = accept.await;

            let path = std::env::temp_dir().join(format!("exec-{}.sock", std::process::id()));
            let unix = UnixListener::bind(&path).unwrap();
            let accept = zincio::spawn(async move { unix.accept().await.unwrap() });
            let _connected_unix = UnixStream::connect(&path).await.unwrap();
            let _accepted_unix = accept.await;
            std::fs::remove_file(&path).unwrap();

            let _udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let _file = zincio::fs::File::open("/proc/self/exe").await.unwrap();
            let _pipe = zincio::io::pipe().unwrap();
            inherited()
        });
        assert_eq!(inherited_here, before);
    }
}
