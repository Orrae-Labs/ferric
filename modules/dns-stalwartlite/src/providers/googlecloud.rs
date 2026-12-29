use std::sync::Arc;

use dns_update_lite::DnsUpdater;
use dns_update_lite::providers::google_cloud_dns::GoogleCloudDnsConfig;
use ferric_core::providers::Provider;
use ferric_dns::DnsContext;

use crate::client::{DnsStalwartClient, ZoneSource};
use crate::providers::util::{opt_string, required_string};

pub(super) struct GoogleCloudDnsProvider;

impl Provider<DnsContext> for GoogleCloudDnsProvider {
    fn name(&self) -> &'static str {
        "googlecloud"
    }

    fn execute(&self, ctx: &mut DnsContext) -> Result<(), Box<dyn std::error::Error>> {
        let config = GoogleCloudDnsConfig {
            service_account_json: required_string(ctx, "service_account_json", "googlecloud")?,
            project_id: required_string(ctx, "project_id", "googlecloud")?,
            managed_zone: opt_string(ctx, "managed_zone", "googlecloud")?,
            private_zone: ctx.config.get_flag("private_zone"),
            impersonate_service_account: opt_string(
                ctx,
                "impersonate_service_account",
                "googlecloud",
            )?,
            request_timeout: None,
        };

        ctx.client = Some(Arc::new(DnsStalwartClient::new(
            DnsUpdater::new_google_cloud_dns(config)?,
            ZoneSource::Provider,
            60,
        )));
        Ok(())
    }
}
