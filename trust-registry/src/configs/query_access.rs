//! Who may ask the registry's REST query routes (`POST /authorization`,
//! `POST /recognition` and `POST /trust-tasks`).
//!
//! `ACL_MODE` decides who may reach a registry. Over DIDComm and TSP the
//! mediator enforces it, from the registry's access list. The REST routes do
//! not go through the mediator, so a private registry (`ExplicitAllow`) must
//! not answer them for anyone who can reach the port. A private registry either
//! asks the caller for a bearer JWT from an issuer the operator trusts
//! (`JWT_ISSUER`, for the audience `JWT_AUDIENCE`, which is then required),
//! or, with no issuer, refuses
//! every REST query. A public registry (`ExplicitDeny`) answers them as before.

use affinidi_tdk::messaging::protocols::mediator::acls::AccessListModeType;
use tracing::warn;

/// Who may ask the REST query routes.
///
/// [`Public`](Self::Public) by default, so an embedded registry is unchanged
/// unless its host sets this. The standalone service derives it from
/// `ACL_MODE` and the `JWT_*` variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueryAccess {
    /// Anyone who can reach the service: a public registry.
    #[default]
    Public,
    /// No one: a private registry with no way to authenticate a REST caller.
    /// The routes answer `403`.
    Refused,
    /// Callers that present a bearer JWT issued by this issuer for this
    /// audience (required). Anything else is answered `401`, or `503` while
    /// the issuer's keys cannot be had.
    BearerJwt(JwtQueryAuth),
}

/// The tokens a private registry accepts on its REST query routes.
///
/// The signing keys are the issuer's published JWKS: from `jwks_url` when it
/// is set, otherwise from the issuer's OpenID Connect discovery document
/// (`<issuer>/.well-known/openid-configuration`, its `jwks_uri`).
///
/// ```
/// use trust_registry::configs::{JwtQueryAuth, QueryAccess};
///
/// let access = QueryAccess::BearerJwt(
///     JwtQueryAuth::new("https://login.example.com/realms/registry")
///         .with_audience("trust-registry"),
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JwtQueryAuth {
    /// The token's `iss`, exactly. An `https` URL (`http` only on a loopback
    /// host, for local testing), with no query or fragment.
    pub issuer: String,
    /// The token's `aud` must contain this value. Required:
    /// [`validate`](Self::validate) refuses a setting without one, since a
    /// token the issuer minted for any other service would be accepted too.
    pub audience: Option<String>,
    /// Where to fetch the signing keys, instead of discovering them.
    pub jwks_url: Option<String>,
}

impl JwtQueryAuth {
    /// Tokens from `issuer`, with keys discovered from the issuer until
    /// [`with_jwks_url`](Self::with_jwks_url) says otherwise. The audience
    /// must be set with [`with_audience`](Self::with_audience): the registry
    /// does not start without one.
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: None,
            jwks_url: None,
        }
    }

    /// Only tokens whose `aud` contains `audience`.
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Fetch the signing keys from `jwks_url` instead of discovering them.
    pub fn with_jwks_url(mut self, jwks_url: impl Into<String>) -> Self {
        self.jwks_url = Some(jwks_url.into());
        self
    }

    /// Check the settings, so a bad value stops startup rather than refusing
    /// every query later. Also run when the registry is built, so a host that
    /// builds this directly gets the same checks.
    pub fn validate(&self) -> Result<(), String> {
        // Tokens and discovery documents are compared with these values
        // exactly, so one with stray whitespace would pass here and match
        // nothing later.
        for (name, value) in [
            ("JWT_ISSUER", Some(&self.issuer)),
            ("JWT_AUDIENCE", self.audience.as_ref()),
            ("JWT_JWKS_URL", self.jwks_url.as_ref()),
        ] {
            if let Some(value) = value
                && value.trim() != value
            {
                return Err(format!(
                    "{name} must not have leading or trailing whitespace (got {value:?})"
                ));
            }
        }
        let issuer = check_endpoint("JWT_ISSUER", &self.issuer)?;
        if issuer.query().is_some() || issuer.fragment().is_some() {
            return Err(format!(
                "JWT_ISSUER must not have a query or fragment (got '{}')",
                self.issuer
            ));
        }
        match self.audience.as_deref() {
            None => {
                return Err(
                    "JWT_AUDIENCE must be set with JWT_ISSUER: without it, any token \
                     JWT_ISSUER signs, for any service, would be accepted"
                        .to_string(),
                );
            }
            Some("") => return Err("JWT_AUDIENCE must not be empty".to_string()),
            Some(_) => {}
        }
        if let Some(url) = &self.jwks_url {
            check_endpoint("JWT_JWKS_URL", url)?;
        }
        Ok(())
    }

    /// The OpenID Connect discovery document's URL (OpenID Connect Discovery
    /// 1.0, section 4): the issuer, without a trailing `/`, followed by
    /// `/.well-known/openid-configuration`.
    pub(crate) fn discovery_url(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        )
    }
}

/// Parse `value` as an endpoint the registry fetches keys from or trusts
/// tokens of: `https`, or `http` on a loopback host only (a local issuer in
/// development or a test), and no credentials in the URL. `name` is the
/// setting it came from, for the error.
pub(crate) fn check_endpoint(name: &str, value: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(value)
        .map_err(|e| format!("{name} must be an absolute URL (got '{value}': {e})"))?;
    let loopback = match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => {
            return Err(format!(
                "{name} must be an https URL (http only on a loopback host) (got '{value}')"
            ));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{name} must not carry credentials"));
    }
    Ok(url)
}

/// Decide who may ask the REST query routes from `ACL_MODE` and the `JWT_*`
/// settings. Blank values count as unset.
///
/// | `ACL_MODE`      | `JWT_ISSUER` | REST queries                                 |
/// |-----------------|--------------|----------------------------------------------|
/// | `ExplicitDeny`  | any          | answered for anyone, as before (warns if set) |
/// | `ExplicitAllow` | unset        | refused (`403`)                              |
/// | `ExplicitAllow` | set          | need a bearer JWT for `JWT_AUDIENCE` (startup fails without it) |
pub(crate) fn parse_query_access(
    acl_mode: &AccessListModeType,
    issuer: Option<&str>,
    audience: Option<&str>,
    jwks_url: Option<&str>,
) -> Result<QueryAccess, String> {
    let set = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(String::from);
    let (issuer, audience, jwks_url) = (set(issuer), set(audience), set(jwks_url));

    match acl_mode {
        AccessListModeType::ExplicitDeny => {
            if issuer.is_some() || audience.is_some() || jwks_url.is_some() {
                warn!(
                    "JWT_ISSUER, JWT_AUDIENCE and JWT_JWKS_URL have no effect on a public \
                     registry (ACL_MODE=ExplicitDeny): REST queries are answered for anyone. \
                     Set ACL_MODE=ExplicitAllow to require a bearer token"
                );
            }
            Ok(QueryAccess::Public)
        }
        AccessListModeType::ExplicitAllow => {
            let Some(issuer) = issuer else {
                if audience.is_some() || jwks_url.is_some() {
                    warn!("JWT_AUDIENCE and JWT_JWKS_URL have no effect without JWT_ISSUER");
                }
                return Ok(QueryAccess::Refused);
            };
            let auth = JwtQueryAuth {
                issuer,
                audience,
                jwks_url,
            };
            auth.validate()?;
            Ok(QueryAccess::BearerJwt(auth))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://login.example.com/realms/registry";

    fn private(
        issuer: Option<&str>,
        audience: Option<&str>,
        jwks_url: Option<&str>,
    ) -> Result<QueryAccess, String> {
        parse_query_access(
            &AccessListModeType::ExplicitAllow,
            issuer,
            audience,
            jwks_url,
        )
    }

    #[test]
    fn a_public_registry_answers_anyone_whatever_jwt_is_set() {
        for (issuer, audience) in [(None, None), (Some(ISSUER), Some("registry"))] {
            assert_eq!(
                parse_query_access(&AccessListModeType::ExplicitDeny, issuer, audience, None),
                Ok(QueryAccess::Public)
            );
        }
    }

    #[test]
    fn a_private_registry_without_an_issuer_refuses_rest_queries() {
        assert_eq!(private(None, None, None), Ok(QueryAccess::Refused));
        assert_eq!(private(Some("  "), None, None), Ok(QueryAccess::Refused));
        assert_eq!(
            private(
                None,
                Some("registry"),
                Some("https://login.example.com/jwks")
            ),
            Ok(QueryAccess::Refused)
        );
    }

    #[test]
    fn a_private_registry_with_an_issuer_requires_its_tokens() {
        assert_eq!(
            private(Some(ISSUER), Some(" registry "), None),
            Ok(QueryAccess::BearerJwt(JwtQueryAuth {
                issuer: ISSUER.to_string(),
                audience: Some("registry".to_string()),
                jwks_url: None,
            }))
        );
        assert_eq!(
            private(
                Some(ISSUER),
                Some("registry"),
                Some("https://login.example.com/jwks")
            ),
            Ok(QueryAccess::BearerJwt(JwtQueryAuth {
                issuer: ISSUER.to_string(),
                audience: Some("registry".to_string()),
                jwks_url: Some("https://login.example.com/jwks".to_string()),
            }))
        );
    }

    #[test]
    fn an_issuer_without_an_audience_stops_startup() {
        for audience in [None, Some(""), Some("  ")] {
            let err = private(Some(ISSUER), audience, None).expect_err("no audience");
            assert!(
                err.starts_with("JWT_AUDIENCE must be set"),
                "{audience:?}: {err}"
            );
        }
    }

    #[test]
    fn a_missing_or_blank_audience_set_directly_is_refused() {
        for audience in [None, Some(" ".to_string())] {
            let auth = JwtQueryAuth {
                issuer: ISSUER.to_string(),
                audience,
                jwks_url: None,
            };
            let err = auth.validate().expect_err("no audience");
            assert!(err.starts_with("JWT_AUDIENCE"), "{err}");
        }
    }

    #[test]
    fn an_issuer_that_is_not_an_https_url_stops_startup() {
        for issuer in [
            "login.example.com",
            "http://login.example.com",
            "ftp://login.example.com",
            "https://user:pass@login.example.com",
            "https://user@login.example.com",
            "http://localhost.evil.example",
            "https://login.example.com?tenant=a",
            "https://login.example.com#a",
        ] {
            let err = private(Some(issuer), Some("registry"), None).expect_err(issuer);
            assert!(err.contains("JWT_ISSUER"), "{issuer}: {err}");
        }
    }

    #[test]
    fn a_jwks_url_that_is_not_an_https_url_stops_startup() {
        let err = private(
            Some(ISSUER),
            Some("registry"),
            Some("http://keys.example.com"),
        )
        .expect_err("plain http");
        assert!(err.contains("JWT_JWKS_URL"), "{err}");
    }

    #[test]
    fn http_is_accepted_on_a_loopback_host_only() {
        for issuer in [
            "http://localhost:8080",
            "http://127.0.0.1:8080/realm",
            "http://[::1]:8080",
        ] {
            assert!(
                private(Some(issuer), Some("registry"), None).is_ok(),
                "{issuer}"
            );
        }
    }

    #[test]
    fn the_discovery_url_follows_the_issuer() {
        for (issuer, expected) in [
            (
                "https://login.example.com",
                "https://login.example.com/.well-known/openid-configuration",
            ),
            (
                "https://login.example.com/realms/registry/",
                "https://login.example.com/realms/registry/.well-known/openid-configuration",
            ),
        ] {
            let auth = JwtQueryAuth {
                issuer: issuer.to_string(),
                audience: Some("registry".to_string()),
                jwks_url: None,
            };
            assert_eq!(auth.discovery_url(), expected);
        }
    }
}
