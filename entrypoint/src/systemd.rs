//! Status messages for systemd, see `sd_notify(3)`.

use std::ffi::OsStr;
use std::io;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::Duration;

use ferric_core::log_warn;
use nix::time::ClockId;

use crate::supervisor::Supervisor;

const SEND_TIMEOUT: Duration = Duration::from_millis(500);

/// The service manager, if there is one that wants messages.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ServiceManager {
    Listening(UnixDatagram),
    Absent,
}

impl ServiceManager {
    /// Finds the service manager with the variable `NOTIFY_SOCKET`.
    pub(crate) fn from_environment() -> Self {
        let Some(address) = std::env::var_os("NOTIFY_SOCKET").filter(|value| !value.is_empty())
        else {
            return Self::Absent;
        };
        match connect(&address) {
            Ok(socket) => Self::Listening(socket),
            Err(error) => {
                log_warn!(
                    "Cannot reach the service manager at {}: {error}",
                    address.display()
                );
                Self::Absent
            }
        }
    }

    fn send(&self, message: &str) {
        match self {
            Self::Listening(socket) => {
                if let Err(error) = socket.send(message.as_bytes()) {
                    log_warn!("Cannot send a message to the service manager: {error}");
                }
            }
            Self::Absent => {}
        }
    }
}

/// # Errors
///
/// Returns an error if there is no socket at `address`, or if it is not one of this system.
fn connect(address: &OsStr) -> io::Result<UnixDatagram> {
    let address = match address.as_bytes() {
        [b'@', name @ ..] => SocketAddr::from_abstract_name(name)?,
        [b'/', ..] => SocketAddr::from_pathname(address)?,
        _ => return Err(io::ErrorKind::Unsupported.into()),
    };
    let socket = UnixDatagram::unbound()?;
    socket.connect_addr(&address)?;
    // A service manager that does not listen must not keep the server from stopping.
    socket.set_write_timeout(Some(SEND_TIMEOUT))?;
    Ok(socket)
}

impl Supervisor for ServiceManager {
    fn ready(&self, reload_error: Option<&str>) {
        let status = reload_error.map_or_else(
            || "Serving clients".to_owned(),
            |error| {
                // Each line of a message is a variable of its own.
                let error = error.replace(char::is_control, " ");
                format!("The last reload failed: {error}")
            },
        );
        self.send(&format!("READY=1\nSTATUS={status}"));
    }

    fn reloading(&self) {
        match ClockId::CLOCK_MONOTONIC.now() {
            Ok(now) => {
                let now = Duration::from(now).as_micros();
                self.send(&format!(
                    "RELOADING=1\nMONOTONIC_USEC={now}\nSTATUS=Loading the configuration"
                ));
            }
            Err(error) => log_warn!("Cannot tell the service manager about a reload: {error}"),
        }
    }

    /// Also makes systemd wait for as long, if the unit has a shorter limit.
    fn stopping(&self, limit: Duration) {
        self.send(&format!(
            "STOPPING=1\nEXTEND_TIMEOUT_USEC={}\nSTATUS=Waiting for clients",
            limit.as_micros()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: each line of a message is a variable of its own, so an error may not add a line
    // or anything else that is not text.
    #[test]
    fn an_error_cannot_add_to_a_message() {
        let (manager, server) = UnixDatagram::pair().unwrap();
        let service_manager = ServiceManager::Listening(server);
        service_manager.ready(Some("a\r\nSTOPPING=1\u{1b}[31m\u{85}ü"));
        let mut message = [0; 256];
        let length = manager.recv(&mut message).unwrap();
        assert_eq!(
            std::str::from_utf8(message.get(..length).unwrap()).unwrap(),
            "READY=1\nSTATUS=The last reload failed: a  STOPPING=1 [31m ü"
        );
    }
}
