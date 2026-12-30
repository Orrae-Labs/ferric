//! Causes of ACME errors, for the log and the background error of a host.

use instant_acme::Problem;

/// What an error type of RFC 8555 section 6.7, RFC 9773 section 7.4 or the ACME
/// profiles extension means. `None` for another type.
fn cause_of_type(problem_type: &str) -> Option<&'static str> {
    Some(
        match problem_type.strip_prefix("urn:ietf:params:acme:error:")? {
            "accountDoesNotExist" => "the CA does not know the ACME account",
            "alreadyReplaced" => "another order already replaced the certificate",
            "badCSR" => {
                "the CA refused the certificate signing request, for example the key algorithm"
            }
            "badNonce" => "the CA refused the nonce of the request",
            "badPublicKey" => "the CA does not support the account key",
            "badSignatureAlgorithm" => {
                "the CA does not support the signature algorithm of the account"
            }
            "caa" => "the CAA records of the domain do not allow this CA",
            "connection" => "the CA could not connect to the server to validate the domain",
            "dns" => "the DNS query of the CA for the domain failed",
            "externalAccountRequired" => "the CA needs an external account binding (`eab`)",
            "incorrectResponse" => {
                "the CA got another response to the challenge than the expected one"
            }
            "invalidContact" | "unsupportedContact" => "the CA refused the `contact` address",
            "invalidProfile" => "the CA does not have the `profile`",
            "malformed" => "the CA could not read the request",
            "orderNotReady" => "the order was not ready to be finalized",
            "rateLimited" => "the rate limit of the CA is exceeded",
            "rejectedIdentifier" => "the CA does not issue certificates for the domain",
            "serverInternal" => "internal error of the CA",
            "tls" => "the CA got a TLS error when it validated the domain",
            "unauthorized" => "the CA refused the authorization for the domain or the account",
            "unsupportedIdentifier" => "the CA does not support this type of domain or IP address",
            "userActionRequired" => {
                "the CA needs an action of the account owner, see the full error"
            }
            _ => return None,
        },
    )
}

/// The cause of a problem document. Subproblems (RFC 8555 section 6.7.1) say
/// more than the problem that has them.
fn problem_cause(problem: &Problem) -> &'static str {
    problem
        .subproblems
        .iter()
        .map(|subproblem| subproblem.r#type.as_deref())
        .chain(std::iter::once(problem.r#type.as_deref()))
        .flatten()
        .find_map(cause_of_type)
        .unwrap_or(match problem.status {
            Some(429) => "the rate limit of the CA is exceeded",
            Some(500..=599) => "internal error of the CA",
            _ => "unknown (see details)",
        })
}

#[must_use]
pub fn acme_error_to_string(error: &instant_acme::Error) -> String {
    if let instant_acme::Error::Api(problem) = error {
        format!("{}\nFull error: {problem}", problem_cause(problem))
    } else {
        error.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cause(problem: &str) -> &'static str {
        problem_cause(&serde_json::from_str(problem).unwrap())
    }

    // Requirement (RFC 8555 section 6.7): the type of a problem says its cause.
    // The detail is for people and does not.
    #[test]
    fn the_cause_is_that_of_the_problem_type() {
        assert_eq!(
            cause(
                r#"{"type":"urn:ietf:params:acme:error:rateLimited","status":429,
                "detail":"too many certificates for tls.example.com, timeout 404"}"#
            ),
            "the rate limit of the CA is exceeded"
        );
        assert_eq!(
            cause(r#"{"type":"about:blank","status":503,"detail":"connection refused"}"#),
            "internal error of the CA"
        );
        assert_eq!(cause(r#"{"detail":"NXDOMAIN"}"#), "unknown (see details)");
    }

    // Requirement (RFC 8555 section 6.7.1): the subproblems hold the errors of
    // the single identifiers.
    #[test]
    fn the_cause_is_that_of_a_subproblem() {
        assert_eq!(
            cause(
                r#"{"type":"urn:ietf:params:acme:error:compound","status":403,
                "subproblems":[{"type":"urn:ietf:params:acme:error:caa",
                "identifier":{"type":"dns","value":"example.com"}}]}"#
            ),
            "the CAA records of the domain do not allow this CA"
        );
    }
}
