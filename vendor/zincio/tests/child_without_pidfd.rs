#![cfg(all(target_os = "linux", feature = "process", feature = "time"))]
//! Waiting for a child in a process that can open no more files.

use std::time::Duration;

use zincio::process::Command;
use zincio::time::timeout;
use zincio::RuntimeBuilder;

// Requirement: `wait` returns the status of a child also if there is no descriptor for its pidfd,
// and after a wait that was dropped.
#[test]
fn a_child_is_reaped_without_free_descriptors() {
    let runtime = RuntimeBuilder::new().enable_timer(true).build().unwrap();
    let status = runtime.block_on(async {
        let mut child = Command::new("sleep").arg("0.2").spawn().unwrap();
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is valid for reads during the call.
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        let result = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
        assert_eq!(result, 0);
        let is_early = timeout(Duration::from_millis(20), child.wait())
            .await
            .is_err();
        assert!(is_early);
        assert!(child.try_wait().unwrap().is_none());
        child.wait().await.unwrap()
    });
    assert!(status.success(), "{status}");
}
