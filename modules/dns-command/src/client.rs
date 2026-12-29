//! DNS client that delegates record changes to an external program.

use std::process::Stdio;

use async_trait::async_trait;
use ferric_dns::{DnsClient, DnsProviderError, DnsRecord, DnsRecordType};

/// DNS client that invokes an external program for each record change.
///
/// The program is run directly (no shell). Record details are passed through
/// environment variables. The program must exit with status `0` to signal
/// success.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CommandDnsClient {
    program: String,
    min_ttl: u32,
}

enum RecordChange<'a> {
    Add(&'a DnsRecord),
    Delete {
        name: &'a str,
        record_type: DnsRecordType,
    },
}

impl RecordChange<'_> {
    /// The value of `FERRIC_DNS_ACTION` passed to the program.
    const fn action(&self) -> &'static str {
        match self {
            Self::Add(_) => "add",
            Self::Delete { .. } => "delete",
        }
    }
}

impl CommandDnsClient {
    pub(crate) const fn new(program: String, min_ttl: u32) -> Self {
        Self { program, min_ttl }
    }

    async fn run(&self, change: RecordChange<'_>) -> Result<(), DnsProviderError> {
        let mut command = tokio::process::Command::new(&self.program);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // An order that ended must not change records later.
            .kill_on_drop(true);

        let action = change.action();
        command.env("FERRIC_DNS_ACTION", action);
        match change {
            RecordChange::Add(record) => {
                command.env("FERRIC_DNS_DOMAIN", &record.name);
                command.env("FERRIC_DNS_RECORD_TYPE", record.record_type.to_string());
                command.env("FERRIC_DNS_RECORD_VALUE", &record.value);
                command.env("FERRIC_DNS_RECORD_TTL", record.ttl.to_string());
            }
            RecordChange::Delete { name, record_type } => {
                command.env("FERRIC_DNS_DOMAIN", name);
                command.env("FERRIC_DNS_RECORD_TYPE", record_type.to_string());
            }
        }

        let output = command.status().await.map_err(|e| {
            DnsProviderError::new(format!("failed to run DNS command '{}': {e}", self.program))
        })?;

        if output.success() {
            Ok(())
        } else {
            Err(DnsProviderError::new(format!(
                "DNS command '{}' exited with status {} for action '{action}'",
                self.program,
                output
                    .code()
                    .map_or_else(|| "signal".to_string(), |c| c.to_string())
            )))
        }
    }
}

#[async_trait]
impl DnsClient for CommandDnsClient {
    fn minimum_ttl(&self) -> u32 {
        self.min_ttl
    }

    async fn update_record(&self, record: &DnsRecord) -> Result<(), DnsProviderError> {
        self.run(RecordChange::Add(record)).await
    }

    async fn delete_record(
        &self,
        name: &str,
        record_type: DnsRecordType,
    ) -> Result<(), DnsProviderError> {
        self.run(RecordChange::Delete { name, record_type }).await
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    /// Write a helper script into a fresh unique temp dir.
    ///
    /// Each test gets its own directory so parallel test execution can never
    /// observe another test's script or log files. The returned `TempDir`
    /// must be kept alive for the duration of the test.
    ///
    /// A child `sh` writes the script, not this process. A file this process
    /// held open for writing would be inherited by a child another test thread
    /// forks at that moment, and until that child execs, running the script
    /// fails with `ETXTBSY` ("Text file busy").
    fn write_script(body: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helper.sh");
        let script_written = std::process::Command::new("sh")
            .arg("-c")
            .arg(r#"printf '#!/bin/sh\n%s\n' "$1" > "$0" && chmod 755 "$0""#)
            .arg(&path)
            .arg(body)
            .status()
            .unwrap();
        assert!(
            script_written.success(),
            "writing {} failed",
            path.display()
        );
        let program = path.to_string_lossy().to_string();
        (dir, program)
    }

    #[tokio::test]
    async fn update_record_passes_env_and_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("env.log");
        let (_script_dir, script) = write_script(&format!(
            "echo \"$FERRIC_DNS_ACTION|$FERRIC_DNS_DOMAIN|$FERRIC_DNS_RECORD_TYPE|$FERRIC_DNS_RECORD_VALUE|$FERRIC_DNS_RECORD_TTL\" >> {}; exit 0",
            log.display()
        ));

        let client = CommandDnsClient::new(script, 60);
        let record = DnsRecord {
            name: "_acme-challenge.example.com".to_string(),
            record_type: DnsRecordType::TXT,
            value: "token-value".to_string(),
            ttl: 120,
        };

        client.update_record(&record).await.unwrap();

        let contents = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            contents.trim(),
            "add|_acme-challenge.example.com|TXT|token-value|120"
        );
    }

    // Requirement: a program gets one value per call, also when a name has
    // several.
    #[tokio::test]
    async fn each_value_is_added_with_its_own_call() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("env.log");
        let (_script_dir, script) = write_script(&format!(
            "echo \"$FERRIC_DNS_ACTION|$FERRIC_DNS_DOMAIN|$FERRIC_DNS_RECORD_VALUE\" >> {}; exit 0",
            log.display()
        ));

        CommandDnsClient::new(script, 60)
            .create_records(
                "_acme-challenge.example.com",
                DnsRecordType::TXT,
                &["one".to_string(), "two".to_string()],
                60,
            )
            .await
            .unwrap();

        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "add|_acme-challenge.example.com|one\nadd|_acme-challenge.example.com|two\n"
        );
    }

    #[tokio::test]
    async fn delete_record_omits_value_and_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("env.log");
        let (_script_dir, script) = write_script(&format!(
            "echo \"$FERRIC_DNS_ACTION|$FERRIC_DNS_RECORD_TYPE|$FERRIC_DNS_RECORD_VALUE|$FERRIC_DNS_RECORD_TTL\" >> {}; exit 0",
            log.display()
        ));

        let client = CommandDnsClient::new(script, 60);
        client
            .delete_record("_acme-challenge.example.com", DnsRecordType::TXT)
            .await
            .unwrap();

        let contents = std::fs::read_to_string(&log).unwrap();
        assert_eq!(contents.trim(), "delete|TXT||");
    }

    #[tokio::test]
    async fn non_zero_exit_is_an_error() {
        let (_script_dir, script) = write_script("exit 3");
        let client = CommandDnsClient::new(script, 60);
        let record = DnsRecord {
            name: "x.example.com".to_string(),
            record_type: DnsRecordType::TXT,
            value: "v".to_string(),
            ttl: 60,
        };
        let err = client.update_record(&record).await.unwrap_err();
        let message = err.to_string();
        assert!(
            !message.contains("failed to run"),
            "script must execute; got spawn error: {message}"
        );
        assert!(
            message.contains("exited with status 3"),
            "unexpected error message: {message}"
        );
    }

    // Requirement: a program that still runs when its order is given up is
    // stopped, so it cannot change records afterwards.
    #[tokio::test]
    async fn a_cancelled_change_stops_the_program() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("alive");
        // The program holds the only write end, so the read ends with it.
        let (_script_dir, script) = write_script(&format!(
            "exec 3> {}; echo started >&3; exec sleep 60",
            fifo.display()
        ));
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let reader = tokio::task::spawn_blocking(move || std::fs::read_to_string(fifo).unwrap());

        let client = CommandDnsClient::new(script, 60);
        let change = client.delete_record("_acme-challenge.example.com", DnsRecordType::TXT);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), change)
                .await
                .is_err()
        );

        let output = tokio::time::timeout(std::time::Duration::from_secs(10), reader).await;
        assert_eq!(output.unwrap().unwrap(), "started\n");
    }
}
