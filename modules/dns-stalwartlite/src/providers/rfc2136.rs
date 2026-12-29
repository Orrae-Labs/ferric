use std::net::ToSocketAddrs;
use std::sync::Arc;

use base64::Engine;
use dns_update_lite::providers::rfc2136::DnsAddress;
use dns_update_lite::{DnsUpdater, TsigAlgorithm};
use ferric_core::providers::Provider;
use ferric_dns::DnsContext;

use crate::client::{DnsStalwartClient, ZoneSource};
use crate::providers::util::required_string;

pub(super) struct Rfc2136DnsProvider;

impl Provider<DnsContext> for Rfc2136DnsProvider {
    fn name(&self) -> &'static str {
        "rfc2136"
    }

    fn execute(&self, ctx: &mut DnsContext) -> Result<(), Box<dyn std::error::Error>> {
        let addr_str = required_string(ctx, "server", "rfc2136")?;
        let url: hyper::Uri = addr_str
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid RFC 2136 server address: {e}"))?;

        let make_address = match url.scheme().map(hyper::http::uri::Scheme::as_str) {
            Some("tcp") => DnsAddress::Tcp,
            Some("udp") => DnsAddress::Udp,
            _ => Err(anyhow::anyhow!("Invalid RFC 2136 server address scheme"))?,
        };
        let host = url
            .authority()
            .map(hyper::http::uri::Authority::as_str)
            .ok_or_else(|| anyhow::anyhow!("Missing RFC 2136 server address hostname"))?;
        let socket_address = host
            .to_socket_addrs()
            .map_err(|e| anyhow::anyhow!("Failed to resolve RFC 2136 server address: {e}"))?
            .next()
            .ok_or_else(|| anyhow::anyhow!("No RFC 2136 server addresses found"))?;
        let addr = make_address(socket_address);

        let key_name = required_string(ctx, "key_name", "rfc2136")?;
        let key = base64::engine::general_purpose::STANDARD
            .decode(required_string(ctx, "key_secret", "rfc2136")?.as_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to decode RFC 2136 key: {e}"))?;

        let tsig_algorithm = tsig_algorithm(&required_string(ctx, "key_algorithm", "rfc2136")?)?;

        ctx.client = Some(Arc::new(DnsStalwartClient::new(
            DnsUpdater::new_rfc2136_tsig(addr, &key_name, key, tsig_algorithm)?,
            ZoneSource::Dns,
            1,
        )));
        Ok(())
    }
}

/// The TSIG algorithm with this name. The names match in any case, like all
/// domain names (RFC 8945 section 6).
///
/// # Errors
///
/// Returns an error that names the algorithms to use instead when `name` is not
/// one that the DNS library can sign with, or one that is insecure.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn tsig_algorithm(name: &str) -> anyhow::Result<TsigAlgorithm> {
    Ok(match name.to_ascii_uppercase().as_str() {
        "HMAC-SHA256" => TsigAlgorithm::HmacSha256,
        "HMAC-SHA384" => TsigAlgorithm::HmacSha384,
        "HMAC-SHA512" => TsigAlgorithm::HmacSha512,
        "HMAC-MD5" | "HMAC-SHA1" => anyhow::bail!(
            "The TSIG algorithm {name} is insecure and not supported. Create a new key for HMAC-SHA256 on the DNS server, and set `key_algorithm \"HMAC-SHA256\"`"
        ),
        _ => anyhow::bail!(
            "The TSIG algorithm {name} is not supported. Use HMAC-SHA256, HMAC-SHA384 or HMAC-SHA512"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement (RFC 8945 section 6): HMAC-MD5 must not be used and HMAC-SHA1
    // is not recommended. The error names the replacement.
    #[test]
    fn insecure_algorithms_are_refused() {
        for name in ["HMAC-MD5", "hmac-md5", "HMAC-SHA1"] {
            let error = tsig_algorithm(name).err().unwrap().to_string();
            assert!(error.contains("HMAC-SHA256"), "{error}");
        }
    }

    // Requirement: every algorithm that is accepted can sign an update.
    #[test]
    fn accepted_algorithms_can_sign() {
        let address = || DnsAddress::Udp(([192, 0, 2, 1], 53).into());
        for name in ["HMAC-SHA256", "hmac-sha256", "HMAC-SHA384", "HMAC-SHA512"] {
            let algorithm = tsig_algorithm(name).unwrap();
            let updater = DnsUpdater::new_rfc2136_tsig(address(), "acme.", vec![1; 32], algorithm);
            assert!(updater.is_ok(), "{name}");
        }
        for name in ["GSS", "HMAC-SHA224", "HMAC-SHA256-128", "HMAC-SHA512-256"] {
            assert!(tsig_algorithm(name).is_err(), "{name}");
        }
    }
}
