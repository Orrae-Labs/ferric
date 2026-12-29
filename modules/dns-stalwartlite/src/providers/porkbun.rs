use std::sync::Arc;

use dns_update_lite::DnsUpdater;
use ferric_core::providers::Provider;
use ferric_dns::DnsContext;

use crate::client::{DnsStalwartClient, ZoneSource};
use crate::providers::util::required_string;

pub(super) struct PorkbunDnsProvider;

impl Provider<DnsContext> for PorkbunDnsProvider {
    fn name(&self) -> &'static str {
        "porkbun"
    }

    fn execute(&self, ctx: &mut DnsContext) -> Result<(), Box<dyn std::error::Error>> {
        let api_key = required_string(ctx, "api_key", "porkbun")?;
        let secret_key = required_string(ctx, "secret_key", "porkbun")?;

        ctx.client = Some(Arc::new(DnsStalwartClient::new(
            DnsUpdater::new_porkbun(&api_key, &secret_key, None)?,
            ZoneSource::Dns,
            600,
        )));
        Ok(())
    }
}
