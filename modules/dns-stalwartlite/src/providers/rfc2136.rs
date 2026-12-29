use std::net::ToSocketAddrs;
use std::sync::Arc;

use base64::Engine;
use dns_update_lite::providers::rfc2136::DnsAddress;
use dns_update_lite::{DnsUpdater, TsigAlgorithm};
use ferric_core::providers::Provider;
use ferric_dns::DnsContext;

use crate::client::DnsStalwartClient;
use crate::providers::util::required_string;
use crate::validator::{HMAC_MD5_REFUSED, HMAC_SHA1_DISCOURAGED};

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
            1,
        )));
        Ok(())
    }
}

fn tsig_algorithm(name: &str) -> anyhow::Result<TsigAlgorithm> {
    Ok(match name.to_uppercase().as_str() {
        "HMAC-MD5" => anyhow::bail!(HMAC_MD5_REFUSED),
        "GSS" => TsigAlgorithm::Gss,
        "HMAC-SHA1" => {
            ferric_core::log_warn!("{HMAC_SHA1_DISCOURAGED}");
            TsigAlgorithm::HmacSha1
        }
        "HMAC-SHA224" => TsigAlgorithm::HmacSha224,
        "HMAC-SHA256" => TsigAlgorithm::HmacSha256,
        "HMAC-SHA256-128" => TsigAlgorithm::HmacSha256_128,
        "HMAC-SHA384" => TsigAlgorithm::HmacSha384,
        "HMAC-SHA384-192" => TsigAlgorithm::HmacSha384_192,
        "HMAC-SHA512" => TsigAlgorithm::HmacSha512,
        "HMAC-SHA512-256" => TsigAlgorithm::HmacSha512_256,
        _ => anyhow::bail!("Unsupported RFC 2136 TSIG algorithm"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement (RFC 8945 section 6): HMAC-MD5 must not be used, and the error
    // names the replacement. An interpolated value only gets here, not to the
    // validator.
    #[test]
    fn hmac_md5_is_refused() {
        for name in ["HMAC-MD5", "hmac-md5"] {
            let error = tsig_algorithm(name).err().unwrap().to_string();
            assert!(error.contains("HMAC-SHA256"), "{error}");
        }
        assert!(matches!(
            tsig_algorithm("hmac-sha256"),
            Ok(TsigAlgorithm::HmacSha256)
        ));
        assert!(matches!(
            tsig_algorithm("HMAC-SHA1"),
            Ok(TsigAlgorithm::HmacSha1)
        ));
    }
}
