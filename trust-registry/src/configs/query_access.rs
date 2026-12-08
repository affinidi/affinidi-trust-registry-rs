//! Who may ask the registry's REST query routes (`POST /authorization`,
//! `POST /recognition` and `POST /trust-tasks`).
//!
//! `ACL_MODE` decides who may reach a registry. Over DIDComm and TSP the
//! mediator enforces it, from the registry's access list. The REST routes do
//! not go through the mediator, so a private registry (`ExplicitAllow`) must
//! not answer them for anyone who can reach the port. A private registry either
//! asks the caller for a bearer JWT from an issuer the operator trusts
//! (`JWT_ISSUER`, and `JWT_AUDIENCE` when set), or, with no issuer, refuses
//! every REST query. A public registry (`ExplicitDeny`) answers them as before.
//!
//! The issuer is an OpenID Connect issuer, whose keys are its published JWKS,
//! or a `did:webvh` DID, whose keys are the `assertionMethod` keys of its DID
//! document.

use affinidi_tdk::did_common::{DID, DIDMethod};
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
    /// Callers that present a bearer JWT issued by this issuer (for this
    /// audience, when one is set). Anything else is answered `401`, or `503`
    /// while the issuer's keys cannot be had.
    BearerJwt(JwtQueryAuth),
}

/// The tokens a private registry accepts on its REST query routes.
///
/// For an OpenID Connect issuer, the signing keys are its published JWKS:
/// from `jwks_url` when it is set, otherwise from the issuer's discovery
/// document (`<issuer>/.well-known/openid-configuration`, its `jwks_uri`).
/// For a `did:webvh` issuer, they are the keys its DID document lists under
/// `assertionMethod`; a token names one in `kid` (`<did>#<key>` or `#<key>`)
/// and has `typ` `at+jwt`.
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
    /// host, for local testing) with no query or fragment, or a `did:webvh`
    /// DID (not a DID URL).
    pub issuer: String,
    /// The token's `aud` must contain this value. When unset, `aud` is not
    /// checked, so a token the issuer minted for any other service is
    /// accepted here too; the registry warns about that at startup.
    pub audience: Option<String>,
    /// Where to fetch the signing keys, instead of discovering them. Not
    /// with a DID issuer, whose keys are in its DID document.
    pub jwks_url: Option<String>,
}

impl JwtQueryAuth {
    /// Tokens from `issuer`, for any audience and with keys discovered from
    /// the issuer, until [`with_audience`](Self::with_audience) and
    /// [`with_jwks_url`](Self::with_jwks_url) say otherwise.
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
        if self.issuer_did().is_some() {
            check_issuer_did(&self.issuer)?;
            if self.jwks_url.is_some() {
                return Err(
                    "JWT_JWKS_URL cannot be used with a DID JWT_ISSUER: its keys are the ones \
                     its DID document lists"
                        .to_string(),
                );
            }
        } else {
            let issuer = check_endpoint("JWT_ISSUER", &self.issuer)?;
            if issuer.query().is_some() || issuer.fragment().is_some() {
                return Err(format!(
                    "JWT_ISSUER must not have a query or fragment (got '{}')",
                    self.issuer
                ));
            }
        }
        if self
            .audience
            .as_deref()
            .is_some_and(|audience| audience.trim().is_empty())
        {
            return Err("JWT_AUDIENCE must not be empty when it is set".to_string());
        }
        if let Some(url) = &self.jwks_url {
            check_endpoint("JWT_JWKS_URL", url)?;
        }
        Ok(())
    }

    /// The issuer's DID: `Some` when the issuer starts with `did:`.
    /// [`validate`](Self::validate) refuses any DID that is not a `did:webvh`
    /// DID.
    pub(crate) fn issuer_did(&self) -> Option<&str> {
        self.issuer
            .starts_with("did:")
            .then_some(self.issuer.as_str())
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

/// Check that `did` is a `did:webvh` DID the registry can take keys from: a
/// DID with its SCID and host, and no path, query or fragment (a DID, not a
/// DID URL).
fn check_issuer_did(did: &str) -> Result<(), String> {
    let parsed: DID = did
        .parse()
        .map_err(|e| format!("JWT_ISSUER is not a valid DID (got '{did}': {e})"))?;
    match parsed.method_ref() {
        DIDMethod::Webvh { scid, domain, .. } if !scid.is_empty() && !domain.is_empty() => {}
        DIDMethod::Webvh { .. } => {
            return Err(format!(
                "JWT_ISSUER must name the did:webvh SCID and host (got '{did}')"
            ));
        }
        _ => {
            return Err(format!(
                "JWT_ISSUER: only did:webvh DIDs can issue tokens (got '{did}')"
            ));
        }
    }
    if parsed.path_ref().is_some()
        || parsed.query_ref().is_some()
        || parsed.fragment_ref().is_some()
    {
        return Err(format!(
            "JWT_ISSUER must be a DID, without a path, query or fragment (got '{did}')"
        ));
    }
    if let DIDMethod::Webvh { domain, .. } = parsed.method_ref()
        && !is_public_host_name(domain)
    {
        return Err(format!(
            "JWT_ISSUER must name a public host: a did:webvh on an IP address, a single-label \
             name, or a localhost, .local, .internal or home.arpa name is not accepted \
             (got '{did}')"
        ));
    }
    Ok(())
}

/// Whether `domain`, the host part of a did:webvh (with its port, if any, as
/// `%3A<port>`), is a public host name: not an IP literal, not a single
/// label, and not under `localhost`, `local`, `internal` or `home.arpa`. The
/// names are the ones didwebvh-rs's host policy refuses before sending any
/// request (`host_policy::name_is_blocked`), so a DID on one could never
/// resolve; an IP literal is refused here so the issuer is a name whose
/// certificate the resolver checks.
fn is_public_host_name(domain: &str) -> bool {
    let domain = domain.to_ascii_lowercase();
    let host = domain
        .split(['%', ':'])
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return false;
    }
    !["localhost", "local", "internal", "home.arpa"]
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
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
/// | `ExplicitAllow` | set          | need a bearer JWT (`aud` checked when `JWT_AUDIENCE` is set) |
///
/// `JWT_ISSUER` is an OpenID Connect issuer URL or a `did:webvh` DID.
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
    fn an_issuer_without_an_audience_does_not_check_the_audience() {
        for audience in [None, Some(""), Some("  ")] {
            assert_eq!(
                private(Some(ISSUER), audience, None),
                Ok(QueryAccess::BearerJwt(JwtQueryAuth {
                    issuer: ISSUER.to_string(),
                    audience: None,
                    jwks_url: None,
                })),
                "{audience:?}"
            );
        }
    }

    #[test]
    fn a_blank_audience_set_directly_is_refused() {
        let auth = JwtQueryAuth {
            issuer: ISSUER.to_string(),
            audience: Some(" ".to_string()),
            jwks_url: None,
        };
        let err = auth.validate().expect_err("blank audience");
        assert!(err.contains("JWT_AUDIENCE"), "{err}");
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

    const DID_ISSUER: &str =
        "did:webvh:QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE:issuer.example";

    #[test]
    fn a_did_webvh_issuer_is_accepted() {
        for did in [
            DID_ISSUER.to_string(),
            format!("{DID_ISSUER}:dids:registry"),
            "did:webvh:QmScid:issuer.example%3A8443".to_string(),
        ] {
            let access = private(Some(&did), Some("registry"), None).expect(&did);
            let QueryAccess::BearerJwt(auth) = access else {
                panic!("{did}: {access:?}");
            };
            assert_eq!(auth.issuer_did(), Some(did.as_str()));
        }
        // An OpenID Connect issuer is not a DID.
        assert_eq!(JwtQueryAuth::new(ISSUER).issuer_did(), None);
    }

    #[test]
    fn a_did_issuer_must_be_a_did_webvh_and_not_a_did_url() {
        for did in [
            "did:web:issuer.example",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:webvh:QmScid",
            "did:webvh::issuer.example",
            "did:",
            &format!("{DID_ISSUER}#key-1"),
            &format!("{DID_ISSUER}?versionId=1"),
            &format!("{DID_ISSUER}/path"),
        ] {
            let err = private(Some(did), Some("registry"), None).expect_err(did);
            assert!(err.contains("JWT_ISSUER"), "{did}: {err}");
        }
    }

    #[test]
    fn a_did_issuer_must_name_a_public_host() {
        for did in [
            "did:webvh:QmScid:localhost",
            "did:webvh:QmScid:localhost%3A8000",
            "did:webvh:QmScid:LOCALHOST.",
            "did:webvh:QmScid:svc.localhost",
            "did:webvh:QmScid:registry.local",
            "did:webvh:QmScid:api.internal",
            "did:webvh:QmScid:home.arpa",
            "did:webvh:QmScid:registry",
            "did:webvh:QmScid:127.0.0.1",
            "did:webvh:QmScid:203.0.113.7%3A8443",
        ] {
            let err = private(Some(did), Some("registry"), None).expect_err(did);
            assert!(err.contains("JWT_ISSUER"), "{did}: {err}");
        }
    }

    #[test]
    fn a_did_issuer_takes_no_jwks_url() {
        let err = private(
            Some(DID_ISSUER),
            Some("registry"),
            Some("https://keys.example.com/jwks"),
        )
        .expect_err("keys come from the DID document");
        assert!(err.contains("JWT_JWKS_URL"), "{err}");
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
