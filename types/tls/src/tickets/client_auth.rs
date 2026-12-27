//! Session tickets that are valid only for one client authentication policy.

use std::sync::Arc;

use aws_lc_rs::digest;
use rustls::RootCertStore;
use rustls::server::ProducesTickets;

/// A ticketer that accepts only the tickets of servers with the same client
/// authentication policy.
///
/// rustls resumes a session without asking for a client certificate, and
/// compares only the server name and cipher suite of the ticket. With shared
/// ticket keys, a client could therefore get a ticket where no certificate, or
/// one of another CA, is needed and use it instead of a certificate here.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ClientAuthTicketer {
    inner: Arc<dyn ProducesTickets>,
    /// Starts the plaintext of every ticket. Servers without client
    /// authentication use tickets without it, which neither side accepts from
    /// the other.
    policy_digest: digest::Digest,
}

impl ClientAuthTicketer {
    /// Wraps `inner` for a server that asks for client certificates of `roots`.
    pub(crate) fn new(
        inner: Arc<dyn ProducesTickets>,
        required: bool,
        roots: &RootCertStore,
    ) -> Self {
        let mut anchors: Vec<Vec<u8>> = roots
            .roots
            .iter()
            .map(|anchor| {
                let constraints = anchor.name_constraints.as_deref().unwrap_or_default();
                let mut encoded = Vec::new();
                for field in [
                    &*anchor.subject,
                    &*anchor.subject_public_key_info,
                    constraints,
                ] {
                    encoded.extend_from_slice(&field.len().to_be_bytes());
                    encoded.extend_from_slice(field);
                }
                encoded
            })
            .collect();
        // The order of the certificates in a CA file has no meaning.
        anchors.sort_unstable();

        let mut context = digest::Context::new(&digest::SHA256);
        context.update(b"ferron client_auth");
        context.update(&[u8::from(required)]);
        for anchor in &anchors {
            context.update(anchor);
        }
        Self {
            inner,
            policy_digest: context.finish(),
        }
    }
}

impl ProducesTickets for ClientAuthTicketer {
    fn enabled(&self) -> bool {
        self.inner.enabled()
    }

    fn lifetime(&self) -> u32 {
        self.inner.lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.inner
            .encrypt(&[self.policy_digest.as_ref(), plain].concat())
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.inner
            .decrypt(cipher)?
            .strip_prefix(self.policy_digest.as_ref())
            .map(<[u8]>::to_vec)
    }
}
