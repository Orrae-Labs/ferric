use std::net::AddrParseError;

use dns_update_lite::{CAARecord, HTTPSRecord, KeyValue, MXRecord, SRVRecord, TLSARecord};
use ferric_dns::{DnsClient, DnsProviderError};

/// How the zone of a record is found.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ZoneSource {
    /// From the SOA record in the DNS.
    Dns,
    /// The API of the provider finds it from the name of the record, or it is
    /// set in the configuration. This also works for a private zone that this
    /// host cannot see.
    Provider,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DnsStalwartClient {
    inner: dns_update_lite::DnsUpdater,
    zone_source: ZoneSource,
    min_ttl: u32,
}

impl DnsStalwartClient {
    pub(crate) const fn new(
        inner: dns_update_lite::DnsUpdater,
        zone_source: ZoneSource,
        min_ttl: u32,
    ) -> Self {
        Self {
            inner,
            zone_source,
            min_ttl,
        }
    }

    /// The name from which the provider finds the zone of the record `name`.
    async fn origin(&self, name: &str) -> Result<String, DnsProviderError> {
        match self.zone_source {
            ZoneSource::Dns => ferric_dns::find_zone(name).await,
            ZoneSource::Provider => Ok(name.to_string()),
        }
    }
}

#[async_trait::async_trait]
impl DnsClient for DnsStalwartClient {
    fn minimum_ttl(&self) -> u32 {
        self.min_ttl
    }

    async fn update_record(&self, record: &ferric_dns::DnsRecord) -> Result<(), DnsProviderError> {
        self.create_records(
            &record.name,
            record.record_type,
            std::slice::from_ref(&record.value),
            record.ttl,
        )
        .await
    }

    // One request with every value, because `set_rrset` replaces the record set.
    async fn create_records(
        &self,
        name: &str,
        record_type: ferric_dns::DnsRecordType,
        values: &[String],
        ttl: u32,
    ) -> Result<(), DnsProviderError> {
        let origin = self.origin(name).await?;
        let ttl = ttl.max(self.min_ttl);
        let records = values
            .iter()
            .map(|value| make_dns_record(record_type, value))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(first) = records.first() else {
            return Ok(());
        };
        let record_type = first.as_type();

        self.inner
            .set_rrset(name, record_type, ttl, records, &origin)
            .await
            .map_err(|e| DnsProviderError::new(e.to_string()))
    }

    async fn delete_record(
        &self,
        name: &str,
        record_type: ferric_dns::DnsRecordType,
    ) -> Result<(), DnsProviderError> {
        let origin = self.origin(name).await?;

        // In `dns_update_lite` 0.5.x, set_rrset with no records deletes the record set.
        self.inner
            .set_rrset(
                name,
                match record_type {
                    ferric_dns::DnsRecordType::A => dns_update_lite::DnsRecordType::A,
                    ferric_dns::DnsRecordType::AAAA => dns_update_lite::DnsRecordType::AAAA,
                    ferric_dns::DnsRecordType::CNAME => dns_update_lite::DnsRecordType::CNAME,
                    ferric_dns::DnsRecordType::TXT => dns_update_lite::DnsRecordType::TXT,
                    ferric_dns::DnsRecordType::MX => dns_update_lite::DnsRecordType::MX,
                    ferric_dns::DnsRecordType::NS => dns_update_lite::DnsRecordType::NS,
                    ferric_dns::DnsRecordType::SRV => dns_update_lite::DnsRecordType::SRV,
                    ferric_dns::DnsRecordType::CAA => dns_update_lite::DnsRecordType::CAA,
                    ferric_dns::DnsRecordType::TLSA => dns_update_lite::DnsRecordType::TLSA,
                    ferric_dns::DnsRecordType::HTTPS => {
                        return Err(DnsProviderError::new("HTTPS record type not supported"));
                    }
                },
                3600,
                vec![],
                origin,
            )
            .await
            .map_err(|e| DnsProviderError::new(e.to_string()))?;

        Ok(())
    }
}

fn make_dns_record(
    record_type: ferric_dns::DnsRecordType,
    value: &str,
) -> Result<dns_update_lite::DnsRecord, DnsProviderError> {
    Ok(match record_type {
        ferric_dns::DnsRecordType::A => dns_update_lite::DnsRecord::A(
            value
                .parse()
                .map_err(|e: AddrParseError| DnsProviderError::new(e.to_string()))?,
        ),
        ferric_dns::DnsRecordType::AAAA => dns_update_lite::DnsRecord::AAAA(
            value
                .parse()
                .map_err(|e: AddrParseError| DnsProviderError::new(e.to_string()))?,
        ),
        ferric_dns::DnsRecordType::CNAME => dns_update_lite::DnsRecord::CNAME(value.to_owned()),
        ferric_dns::DnsRecordType::TXT => dns_update_lite::DnsRecord::TXT(value.to_owned()),
        ferric_dns::DnsRecordType::MX => dns_update_lite::DnsRecord::MX(parse_mx_record(value)?),
        ferric_dns::DnsRecordType::NS => dns_update_lite::DnsRecord::NS(value.to_owned()),
        ferric_dns::DnsRecordType::SRV => dns_update_lite::DnsRecord::SRV(parse_srv_record(value)?),
        ferric_dns::DnsRecordType::CAA => dns_update_lite::DnsRecord::CAA(parse_caa_record(value)?),
        ferric_dns::DnsRecordType::TLSA => {
            dns_update_lite::DnsRecord::TLSA(parse_tlsa_record(value)?)
        }
        ferric_dns::DnsRecordType::HTTPS => {
            dns_update_lite::DnsRecord::HTTPS(parse_https_record(value)?)
        }
    })
}

/// Splits a record value into its fields, which are separated by white space.
///
/// A field, or a part of it, can be in double quotes to contain white space. A
/// backslash takes away the meaning of the next character, or gives a byte with
/// three decimal digits (RFC 1035 section 5.1, RFC 9460 appendix A).
fn record_fields(value: &str) -> Result<Vec<String>, DnsProviderError> {
    let mut fields = Vec::new();
    let mut field: Option<Vec<u8>> = None;
    let mut is_quoted = false;
    let mut rest = value.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            b'"' => {
                is_quoted = !is_quoted;
                field.get_or_insert_default();
            }
            b'\\' => {
                let (escaped, after) = unescape(rest)?;
                rest = after;
                field.get_or_insert_default().push(escaped);
            }
            byte if byte.is_ascii_whitespace() && !is_quoted => fields.extend(field.take()),
            byte => field.get_or_insert_default().push(byte),
        }
    }
    if is_quoted {
        return Err(DnsProviderError::new("record value has an open quote"));
    }
    fields.extend(field);
    fields
        .into_iter()
        .map(|field| {
            String::from_utf8(field)
                .map_err(|_| DnsProviderError::new("record value is not UTF-8 text"))
        })
        .collect()
}

/// Reads what follows a backslash. Returns the byte and the rest of the value.
fn unescape(after_backslash: &[u8]) -> Result<(u8, &[u8]), DnsProviderError> {
    let invalid = || DnsProviderError::new("record value has an invalid escape sequence");
    let (&first, after_first) = after_backslash.split_first().ok_or_else(invalid)?;
    if !first.is_ascii_digit() {
        return Ok((first, after_first));
    }
    let (digits, rest) = after_backslash.split_at_checked(3).ok_or_else(invalid)?;
    let byte = std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(invalid)?;
    Ok((byte, rest))
}

/// Parses an MX record value in the form `<priority> <exchange>`.
fn parse_mx_record(value: &str) -> Result<MXRecord, DnsProviderError> {
    let fields = record_fields(value)?;
    let [priority, exchange] = fields.as_slice() else {
        return Err(DnsProviderError::new("invalid MX record"));
    };
    Ok(MXRecord {
        exchange: exchange.clone(),
        priority: priority
            .parse()
            .map_err(|_| DnsProviderError::new("invalid MX priority"))?,
    })
}

/// Parses an SRV record value in the form `<priority> <weight> <port> <target>`.
fn parse_srv_record(value: &str) -> Result<SRVRecord, DnsProviderError> {
    let invalid = || DnsProviderError::new("invalid SRV record");
    let fields = record_fields(value)?;
    let [priority, weight, port, target] = fields.as_slice() else {
        return Err(invalid());
    };
    Ok(SRVRecord {
        priority: priority.parse().map_err(|_| invalid())?,
        weight: weight.parse().map_err(|_| invalid())?,
        port: port.parse().map_err(|_| invalid())?,
        target: target.clone(),
    })
}

/// Parses a CAA record value in the form `<flags> <tag> <value>` (RFC 8659
/// section 4.1.1). A value with spaces has to be in quotes.
fn parse_caa_record(value: &str) -> Result<CAARecord, DnsProviderError> {
    const ISSUER_CRITICAL: u8 = 0x80;

    let fields = record_fields(value)?;
    let [flags, tag, value] = fields.as_slice() else {
        return Err(DnsProviderError::new("invalid CAA record"));
    };
    let flags: u8 = flags
        .parse()
        .map_err(|_| DnsProviderError::new("invalid CAA flags"))?;
    let issuer_critical = flags & ISSUER_CRITICAL != 0;
    match tag.to_ascii_lowercase().as_str() {
        "iodef" => Ok(CAARecord::Iodef {
            issuer_critical,
            url: value.clone(),
        }),
        "issue" => {
            let (name, options) = parse_caa_issuer(value)?;
            Ok(CAARecord::Issue {
                issuer_critical,
                name,
                options,
            })
        }
        "issuewild" => {
            let (name, options) = parse_caa_issuer(value)?;
            Ok(CAARecord::IssueWild {
                issuer_critical,
                name,
                options,
            })
        }
        _ => Err(DnsProviderError::new("invalid CAA record")),
    }
}

/// Parses `[<issuer>] [; <tag>=<value>]...` (RFC 8659 section 4.2). Without an
/// issuer, no CA may issue.
fn parse_caa_issuer(value: &str) -> Result<(Option<String>, Vec<KeyValue>), DnsProviderError> {
    let (name, parameters) = value.split_once(';').unwrap_or((value, ""));
    let name = Some(name.trim().to_string()).filter(|name| !name.is_empty());
    let options = parameters
        .split(';')
        .map(str::trim)
        .filter(|parameter| !parameter.is_empty())
        .map(|parameter| {
            let (key, value) = parameter
                .split_once('=')
                .ok_or_else(|| DnsProviderError::new("invalid CAA parameter"))?;
            Ok(KeyValue {
                key: key.trim().to_string(),
                value: value.trim().to_string(),
            })
        })
        .collect::<Result<_, DnsProviderError>>()?;
    Ok((name, options))
}

/// Parses a TLSA record value in the form `<usage> <selector> <matching> <hex data>`.
fn parse_tlsa_record(value: &str) -> Result<TLSARecord, DnsProviderError> {
    let invalid = || DnsProviderError::new("invalid TLSA record");
    let fields = record_fields(value)?;
    let [cert_usage, selector, matching, cert_data] = fields.as_slice() else {
        return Err(invalid());
    };
    Ok(TLSARecord {
        cert_usage: match cert_usage.as_str() {
            "0" => dns_update_lite::TlsaCertUsage::PkixTa,
            "1" => dns_update_lite::TlsaCertUsage::PkixEe,
            "2" => dns_update_lite::TlsaCertUsage::DaneTa,
            "3" => dns_update_lite::TlsaCertUsage::DaneEe,
            _ => return Err(invalid()),
        },
        selector: match selector.as_str() {
            "0" => dns_update_lite::TlsaSelector::Full,
            "1" => dns_update_lite::TlsaSelector::Spki,
            _ => return Err(invalid()),
        },
        matching: match matching.as_str() {
            "0" => dns_update_lite::TlsaMatching::Raw,
            "1" => dns_update_lite::TlsaMatching::Sha256,
            "2" => dns_update_lite::TlsaMatching::Sha512,
            _ => return Err(invalid()),
        },
        cert_data: hex::decode(cert_data).map_err(|_| invalid())?,
    })
}

/// Parses an HTTPS record value in the form `<priority> <target> [<key>[=<value>]]...`
/// (RFC 9460 section 2.1). Only the alias form, with the priority 0, can be
/// without parameters.
fn parse_https_record(value: &str) -> Result<HTTPSRecord, DnsProviderError> {
    let invalid = || DnsProviderError::new("invalid HTTPS record");
    let fields = record_fields(value)?;
    let [svc_priority, target_name, params @ ..] = fields.as_slice() else {
        return Err(invalid());
    };
    let svc_priority = svc_priority
        .parse()
        .map_err(|_| DnsProviderError::new("invalid HTTPS priority"))?;
    if params.is_empty() && svc_priority != 0 {
        return Err(invalid());
    }
    let svc_params = params
        .iter()
        .map(|param| {
            let (key, value) = param.split_once('=').unwrap_or((param, ""));
            if key.is_empty() {
                return Err(invalid());
            }
            Ok(KeyValue {
                key: key.to_string(),
                value: value.to_string(),
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(HTTPSRecord {
        svc_priority,
        target_name: target_name.clone(),
        svc_params,
    })
}

#[cfg(test)]
mod tests {
    use dns_update_lite::{
        CAARecord, HTTPSRecord, KeyValue, MXRecord, SRVRecord, TLSARecord, TlsaCertUsage,
        TlsaMatching, TlsaSelector,
    };

    use super::{
        parse_caa_record, parse_https_record, parse_mx_record, parse_srv_record, parse_tlsa_record,
    };

    fn error_text<T: std::fmt::Debug>(result: Result<T, ferric_dns::DnsProviderError>) -> String {
        result.unwrap_err().to_string()
    }

    // Requirement: an MX value is `<priority> <exchange>`.
    #[test]
    fn mx_record_parses_priority_and_exchange() {
        assert_eq!(
            parse_mx_record("10 mx.example.com").unwrap(),
            MXRecord {
                exchange: "mx.example.com".to_string(),
                priority: 10,
            }
        );
    }

    #[test]
    fn mx_record_refuses_missing_exchange_and_bad_priority() {
        assert_eq!(
            error_text(parse_mx_record("mx.example.com")),
            "DNS provider error: invalid MX record"
        );
        assert_eq!(
            error_text(parse_mx_record("ten mx.example.com")),
            "DNS provider error: invalid MX priority"
        );
        assert_eq!(
            error_text(parse_mx_record("65536 mx.example.com")),
            "DNS provider error: invalid MX priority"
        );
        assert_eq!(
            error_text(parse_mx_record("10 mx.example.com extra")),
            "DNS provider error: invalid MX record"
        );
    }

    // Requirement: an SRV value is `<priority> <weight> <port> <target>`.
    #[test]
    fn srv_record_parses_four_fields() {
        assert_eq!(
            parse_srv_record("10 5 443 target.example.com").unwrap(),
            SRVRecord {
                target: "target.example.com".to_string(),
                priority: 10,
                weight: 5,
                port: 443,
            }
        );
    }

    #[test]
    fn srv_record_refuses_wrong_field_count_and_bad_numbers() {
        for value in [
            "10 5 443",
            "10 5 443 target.example.com extra",
            "ten 5 443 target.example.com",
            "10 five 443 target.example.com",
            "10 5 70000 target.example.com",
        ] {
            assert_eq!(
                error_text(parse_srv_record(value)),
                "DNS provider error: invalid SRV record",
                "{value}"
            );
        }
    }

    // Requirement: a CAA value is `<flags> <tag> <value>` with the tag `issue`, `issuewild` or
    // `iodef`, and the highest bit of the flags marks the record as issuer critical.
    #[test]
    fn caa_record_parses_each_tag() {
        assert_eq!(
            parse_caa_record("0 issue letsencrypt.org").unwrap(),
            CAARecord::Issue {
                issuer_critical: false,
                name: Some("letsencrypt.org".to_string()),
                options: vec![],
            }
        );
        assert_eq!(
            parse_caa_record("128 issuewild letsencrypt.org").unwrap(),
            CAARecord::IssueWild {
                issuer_critical: true,
                name: Some("letsencrypt.org".to_string()),
                options: vec![],
            }
        );
        assert_eq!(
            parse_caa_record("0 iodef mailto:security@example.com").unwrap(),
            CAARecord::Iodef {
                issuer_critical: false,
                url: "mailto:security@example.com".to_string(),
            }
        );
    }

    #[test]
    fn caa_record_refuses_bad_flags_tag_and_shape() {
        assert_eq!(
            error_text(parse_caa_record("critical issue letsencrypt.org")),
            "DNS provider error: invalid CAA flags"
        );
        assert_eq!(
            error_text(parse_caa_record("256 issue letsencrypt.org")),
            "DNS provider error: invalid CAA flags"
        );
        assert_eq!(
            error_text(parse_caa_record("0 contactemail security@example.com")),
            "DNS provider error: invalid CAA record"
        );
        assert_eq!(
            error_text(parse_caa_record("0 issue")),
            "DNS provider error: invalid CAA record"
        );
        assert_eq!(
            error_text(parse_caa_record("0")),
            "DNS provider error: invalid CAA record"
        );
    }

    // Requirement: a TLSA value is `<usage 0-3> <selector 0-1> <matching 0-2> <hex data>`.
    #[test]
    fn tlsa_record_parses_four_fields() {
        assert_eq!(
            parse_tlsa_record("3 1 1 abcdef").unwrap(),
            TLSARecord {
                cert_usage: TlsaCertUsage::DaneEe,
                selector: TlsaSelector::Spki,
                matching: TlsaMatching::Sha256,
                cert_data: vec![0xab, 0xcd, 0xef],
            }
        );
        assert_eq!(
            parse_tlsa_record("0 0 2 00").unwrap(),
            TLSARecord {
                cert_usage: TlsaCertUsage::PkixTa,
                selector: TlsaSelector::Full,
                matching: TlsaMatching::Sha512,
                cert_data: vec![0x00],
            }
        );
    }

    #[test]
    fn tlsa_record_refuses_out_of_range_fields_and_bad_data() {
        for value in [
            "4 1 1 abcdef",
            "3 2 1 abcdef",
            "3 1 3 abcdef",
            "3 1 1 xyz",
            "3 1 1",
        ] {
            assert_eq!(
                error_text(parse_tlsa_record(value)),
                "DNS provider error: invalid TLSA record",
                "{value}"
            );
        }
    }

    // Requirement (RFC 9460 section 2.1): an HTTPS value is `<priority> <target> <key=value>...`,
    // with quotes removed from parameter values.
    #[test]
    fn https_record_parses_priority_target_and_params() {
        assert_eq!(
            parse_https_record("1 . alpn=h2,h3 ech=\"AEX+\"").unwrap(),
            HTTPSRecord {
                svc_priority: 1,
                target_name: ".".to_string(),
                svc_params: vec![
                    KeyValue {
                        key: "alpn".to_string(),
                        value: "h2,h3".to_string(),
                    },
                    KeyValue {
                        key: "ech".to_string(),
                        value: "AEX+".to_string(),
                    },
                ],
            }
        );
    }

    #[test]
    fn https_record_refuses_missing_fields() {
        for value in ["1", "1 .", "1 . =h2"] {
            assert_eq!(
                error_text(parse_https_record(value)),
                "DNS provider error: invalid HTTPS record",
                "{value}"
            );
        }
    }

    // Requirement (RFC 1035 section 5.1): any white space separates fields.
    #[test]
    fn fields_can_be_separated_by_several_spaces() {
        assert_eq!(
            parse_mx_record("10  mx.example.com ").unwrap(),
            parse_mx_record("10 mx.example.com").unwrap()
        );
        assert_eq!(
            parse_srv_record("10\t5  443 target.example.com").unwrap(),
            parse_srv_record("10 5 443 target.example.com").unwrap()
        );
        assert_eq!(
            parse_https_record("1  .  alpn=h2  port=8443").unwrap(),
            parse_https_record("1 . alpn=h2 port=8443").unwrap()
        );
    }

    // Requirement (RFC 1035 section 5.1): quotes keep white space in a field, and
    // a backslash escapes one character or gives a byte with three digits.
    #[test]
    fn quotes_and_escapes_are_decoded() {
        assert_eq!(
            super::record_fields(r#"a="b c" "" \"d\032e f\\"#).unwrap(),
            ["a=b c", "", "\"d e", "f\\"]
        );
        for value in ["\"open", "end\\", "\\25", "\\256", "\\255"] {
            assert!(super::record_fields(value).is_err(), "{value}");
        }
    }

    // Requirement (RFC 8659 section 4.1): the critical flag is the highest bit,
    // whatever the other bits are.
    #[test]
    fn caa_critical_flag_is_the_highest_bit() {
        for (flags, critical) in [(0, false), (127, false), (128, true), (129, true)] {
            assert_eq!(
                parse_caa_record(&format!("{flags} iodef mailto:a@example.com")).unwrap(),
                CAARecord::Iodef {
                    issuer_critical: critical,
                    url: "mailto:a@example.com".to_string(),
                },
                "{flags}"
            );
        }
    }

    // Requirement (RFC 8659 sections 4.1 and 4.2): tags match in any case, the
    // value can be quoted, and parameters follow the issuer after a `;`.
    #[test]
    fn caa_issuer_can_have_quotes_and_parameters() {
        assert_eq!(
            parse_caa_record(
                r#"0 ISSUE "letsencrypt.org; validationmethods=dns-01; accounturi=https://a/1""#
            )
            .unwrap(),
            CAARecord::Issue {
                issuer_critical: false,
                name: Some("letsencrypt.org".to_string()),
                options: vec![
                    KeyValue {
                        key: "validationmethods".to_string(),
                        value: "dns-01".to_string(),
                    },
                    KeyValue {
                        key: "accounturi".to_string(),
                        value: "https://a/1".to_string(),
                    },
                ],
            }
        );
        assert_eq!(
            parse_caa_record(r#"0 issue ";""#).unwrap(),
            CAARecord::Issue {
                issuer_critical: false,
                name: None,
                options: vec![],
            }
        );
        assert!(parse_caa_record(r#"0 issue "letsencrypt.org; dns-01""#).is_err());
    }

    // Requirement (RFC 9460 section 2.4.2): an alias has the priority 0 and needs
    // no parameters. Another value never turns into an alias.
    #[test]
    fn https_alias_needs_the_priority_zero() {
        assert_eq!(
            parse_https_record("0 example.net.").unwrap(),
            HTTPSRecord {
                svc_priority: 0,
                target_name: "example.net.".to_string(),
                svc_params: vec![],
            }
        );
        for value in ["abc example.net. alpn=h2", "65536 example.net. alpn=h2"] {
            assert_eq!(
                error_text(parse_https_record(value)),
                "DNS provider error: invalid HTTPS priority",
                "{value}"
            );
        }
    }
}
