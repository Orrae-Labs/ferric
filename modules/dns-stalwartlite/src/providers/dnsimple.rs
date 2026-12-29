use std::sync::Arc;

use dns_update_lite::DnsUpdater;
use ferric_core::providers::Provider;
use ferric_dns::DnsContext;

use crate::client::{DnsStalwartClient, ZoneSource};
use crate::providers::util::required_string;

pub(super) struct DnsimpleDnsProvider;

impl Provider<DnsContext> for DnsimpleDnsProvider {
    fn name(&self) -> &'static str {
        "dnsimple"
    }

    fn execute(&self, ctx: &mut DnsContext) -> Result<(), Box<dyn std::error::Error>> {
        let oauth_token = required_string(ctx, "oauth_token", "dnsimple")?;
        let account_id = required_string(ctx, "account_id", "dnsimple")?;

        ctx.client = Some(Arc::new(DnsStalwartClient::new(
            DnsUpdater::new_dnsimple(&oauth_token, &account_id, None)?,
            ZoneSource::Dns,
            60,
        )));
        Ok(())
    }
}
