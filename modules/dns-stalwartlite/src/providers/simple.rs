//! Simple DNS providers that require only one credential.

super::util::dns_provider!(BunnyDnsProvider, "bunny", "api_key", new_bunny, Dns, 60);
super::util::dns_provider!(
    CloudflareDnsProvider,
    "cloudflare",
    "api_key",
    new_cloudflare,
    Provider,
    60
);
super::util::dns_provider!(
    DesecDnsProvider,
    "desec",
    "auth_token",
    new_desec,
    Provider,
    60
);
super::util::dns_provider!(
    DigitalOceanDnsProvider,
    "digitalocean",
    "auth_token",
    new_digitalocean,
    Dns,
    60
);
