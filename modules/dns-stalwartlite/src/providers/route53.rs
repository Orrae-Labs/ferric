use std::sync::Arc;

use dns_update_lite::DnsUpdater;
use dns_update_lite::providers::route53::Route53Config;
use ferric_core::providers::Provider;
use ferric_dns::DnsContext;

use crate::client::{DnsStalwartClient, ZoneSource};
use crate::providers::util::{opt_string, required_string};

pub(super) struct Route53DnsProvider;

impl Provider<DnsContext> for Route53DnsProvider {
    fn name(&self) -> &'static str {
        "route53"
    }

    fn execute(&self, ctx: &mut DnsContext) -> Result<(), Box<dyn std::error::Error>> {
        let config = Route53Config {
            access_key_id: required_string(ctx, "access_key_id", "route53")?,
            secret_access_key: required_string(ctx, "secret_access_key", "route53")?,
            region: opt_string(ctx, "region", "route53")?,
            session_token: opt_string(ctx, "session_token", "route53")?,
            hosted_zone_id: opt_string(ctx, "hosted_zone_id", "route53")?,
            private_zone_only: ctx
                .config
                .directives
                .contains_key("private_zone_only")
                .then(|| ctx.config.get_flag("private_zone_only")),
            endpoint: opt_string(ctx, "endpoint", "route53")?,
        };

        ctx.client = Some(Arc::new(DnsStalwartClient::new(
            DnsUpdater::new_route53(config)?,
            ZoneSource::Provider,
            1,
        )));
        Ok(())
    }
}
