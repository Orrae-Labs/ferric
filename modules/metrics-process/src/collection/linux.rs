use ferric_core::cast::u64_to_f64;
use procfs::WithCurrentSystemInfo;

use super::ProcessStateSnapshot;

pub(super) fn read_process_state() -> Option<ProcessStateSnapshot> {
    let process = match procfs::process::Process::myself() {
        Ok(s) => s,
        Err(e) => {
            ferric_core::log_debug!("Failed to read process stats: {}", e);
            return None;
        }
    };
    let stat = match process.stat() {
        Ok(s) => s,
        Err(e) => {
            ferric_core::log_debug!("Failed to read process stats: {}", e);
            return None;
        }
    };

    let tps = u64_to_f64(procfs::ticks_per_second());
    Some(ProcessStateSnapshot {
        cpu_user_time: u64_to_f64(stat.utime) / tps,
        cpu_system_time: u64_to_f64(stat.stime) / tps,
        rss: stat.rss_bytes().get(),
        vms: stat.vsize,
        fds_open: known_fd_count(process.fd_count()),
    })
}

fn known_fd_count(count: procfs::ProcResult<usize>) -> Option<usize> {
    count
        .inspect_err(|e| ferric_core::log_debug!("Failed to count the file descriptors: {}", e))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a count that cannot be read is unknown, not 0, so the metric does not
    // report that all file descriptors were closed.
    #[test]
    fn a_failed_count_is_unknown() {
        let error = procfs::ProcError::PermissionDenied(None);
        assert_eq!(known_fd_count(Err(error)), None);
        assert_eq!(known_fd_count(Ok(3)), Some(3));
    }
}
