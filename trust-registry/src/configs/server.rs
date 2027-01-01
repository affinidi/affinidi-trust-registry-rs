use std::path::PathBuf;

use affinidi_did_common::posture::CryptoPosture;

use super::{Configs, loaders::environment::*, query_access::QueryAccess};
use crate::http::limits::HttpLimits;

const DEFAULT_LISTEN_ADDRESS: &str = "0.0.0.0:3232";
pub const DEFAULT_CAPABILITY_STATE_PATH: &str = "./.trust-registry/capabilities.json";
/// Where the admins' did:scid version floors are kept when
/// `ServerConfig::scid_floor_state_path` and `capability_state_path` are unset.
pub const DEFAULT_SCID_FLOOR_STATE_PATH: &str = "./.trust-registry/scid-floors.json";
/// Where the registry's own DID document is kept when
/// `ServerConfig::own_document_state_path` is unset.
pub const DEFAULT_OWN_DOCUMENT_STATE_PATH: &str = "./.trust-registry/own-document.json";

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen_address: String,
    /// Origins the standalone service answers cross-origin browser requests
    /// from. Empty means none (no CORS layer, so browsers allow same-origin
    /// requests only); `["*"]` means any. Otherwise each entry is a serialized
    /// origin such as `https://app.example.com`; see
    /// [`validate_cors_origins`].
    pub cors_allowed_origins: Vec<String>,
    /// Where capability enablement state is persisted.
    ///
    /// `None` means "use [`DEFAULT_CAPABILITY_STATE_PATH`]", which is relative
    /// to the process working directory. A host embedding the registry should
    /// set this explicitly: the default would otherwise land the registry's
    /// state file in whatever directory the host happens to run from, and two
    /// embedded registries in one process would silently share it.
    pub capability_state_path: Option<PathBuf>,
    /// Where the version floors of admins that are did:scid identities are
    /// kept, so a restart cannot bring back a log from before a key rotation
    /// (see [`ScidFloors`](crate::trust_tasks::ScidFloors)).
    ///
    /// `None` means `scid-floors.json` beside the capability state file, or the
    /// file at [`DEFAULT_SCID_FLOOR_STATE_PATH`], relative to the process working
    /// directory, when only that one exists. Keep it on storage that survives a
    /// restart.
    /// A host embedding the registry should set this explicitly, as for
    /// `capability_state_path`.
    pub scid_floor_state_path: Option<PathBuf>,
    /// Where the newest version read of the registry's own DID document is
    /// kept, so an older one is refused after a restart too (see
    /// [`own_did`](crate::own_did)).
    ///
    /// `None` means "use [`DEFAULT_OWN_DOCUMENT_STATE_PATH`]", relative to the
    /// process working directory. Keep it on storage that survives a restart.
    /// A host embedding the registry should set this explicitly, as for
    /// `capability_state_path`: two registries must not share it.
    pub own_document_state_path: Option<PathBuf>,
    /// How often a registry whose capability state is shared with other
    /// replicas (the Redis and DynamoDB backends) re-reads it in the
    /// background, so the dispatcher handles a host reads directly converge
    /// on other replicas' changes. Capability tasks handled by the Trust Task
    /// handler re-read it before they are authorised, whatever this is.
    /// Default [`DEFAULT_REFRESH_INTERVAL`](crate::capabilities::DEFAULT_REFRESH_INTERVAL).
    pub capability_refresh_interval: std::time::Duration,
    /// The lowest cryptographic posture the registry acts on. The posture in
    /// force is the stricter of this and the registry's DID document's, also
    /// after the document changes, so whoever publishes the document cannot
    /// lower it. `None`: the document's alone.
    ///
    /// Above `classical` it needs a registry with a DID; one without is
    /// refused at start. It covers the registry's own replies too: while the
    /// document lists no ML-DSA-65 key the registry holds, they go out
    /// unsigned.
    pub min_crypto_posture: Option<CryptoPosture>,
    /// Bounds on HTTP requests and connections. The body limit applies to the
    /// application routes wherever they are mounted; the rest are applied by
    /// the standalone service.
    pub http_limits: HttpLimits,
    /// Who may ask the REST query routes (`/authorization`, `/recognition`,
    /// `/trust-tasks`) wherever they are mounted. [`QueryAccess::Public`] by
    /// default; the standalone service derives it from `ACL_MODE` and the
    /// `JWT_*` variables.
    pub query_access: QueryAccess,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_address: DEFAULT_LISTEN_ADDRESS.to_string(),
            cors_allowed_origins: Vec::new(),
            capability_state_path: None,
            scid_floor_state_path: None,
            own_document_state_path: None,
            capability_refresh_interval: crate::capabilities::DEFAULT_REFRESH_INTERVAL,
            min_crypto_posture: None,
            http_limits: HttpLimits::default(),
            query_access: QueryAccess::default(),
        }
    }
}

impl ServerConfig {
    /// The capability state path to use, applying the default when unset.
    pub fn capability_state_path(&self) -> PathBuf {
        self.capability_state_path
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CAPABILITY_STATE_PATH))
    }

    /// The did:scid admin floor path to use, applying the default when unset.
    pub fn scid_floor_state_path(&self) -> PathBuf {
        if let Some(path) = &self.scid_floor_state_path {
            return path.clone();
        }
        let beside = self
            .capability_state_path()
            .with_file_name("scid-floors.json");
        let fixed = PathBuf::from(DEFAULT_SCID_FLOOR_STATE_PATH);
        either_file(beside, fixed)
    }

    /// The path of the registry's own DID document, applying the default when
    /// unset.
    pub fn own_document_state_path(&self) -> PathBuf {
        self.own_document_state_path
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_OWN_DOCUMENT_STATE_PATH))
    }
}

/// `first`, unless there is no such file and there is one at `second`. Where that
/// cannot be told of `first`, it stays: reading it then says what is wrong.
fn either_file(first: PathBuf, second: PathBuf) -> PathBuf {
    match first.try_exists() {
        Ok(false) if second.is_file() => second,
        _ => first,
    }
}

#[async_trait::async_trait]
impl Configs for ServerConfig {
    async fn load() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let listen_address = env_or("LISTEN_ADDRESS", DEFAULT_LISTEN_ADDRESS);

        let cors_allowed_origins: Vec<String> = optional_env("CORS_ALLOWED_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        validate_cors_origins(&cors_allowed_origins)
            .map_err(|e| format!("CORS_ALLOWED_ORIGINS: {e}"))?;

        Ok(ServerConfig {
            listen_address,
            cors_allowed_origins,
            capability_state_path: optional_env("TR_CAPABILITY_STATE").map(PathBuf::from),
            scid_floor_state_path: optional_env("TR_SCID_FLOOR_STATE").map(PathBuf::from),
            own_document_state_path: optional_env("TR_OWN_DOCUMENT_STATE").map(PathBuf::from),
            capability_refresh_interval: std::time::Duration::from_secs(positive_env(
                "TR_CAPABILITY_REFRESH_SECS",
                crate::capabilities::DEFAULT_REFRESH_INTERVAL.as_secs(),
            )?),
            min_crypto_posture: std::env::var_os(MIN_CRYPTO_POSTURE_VARIABLE)
                .map(|value| value.to_string_lossy().into_owned())
                .filter(|value| !value.trim().is_empty())
                .map(|value| parse_min_crypto_posture(&value))
                .transpose()?,
            http_limits: HttpLimits::from_env()?,
            query_access: query_access_from_env()?,
        })
    }
}

const MIN_CRYPTO_POSTURE_VARIABLE: &str = "TR_MIN_CRYPTO_POSTURE";

/// A posture an operator wrote. Anything but the three values is an error: a
/// misspelt minimum that was passed over would leave the registry with none.
fn parse_min_crypto_posture(value: &str) -> Result<CryptoPosture, String> {
    [
        CryptoPosture::Classical,
        CryptoPosture::Hybrid,
        CryptoPosture::Pq,
    ]
    .into_iter()
    .find(|posture| posture.as_str() == value.trim())
    .ok_or_else(|| {
        format!(
            "{MIN_CRYPTO_POSTURE_VARIABLE}: '{value}' is not a cryptographic posture; use \
             classical, hybrid or pq, or leave it unset to follow the DID document alone"
        )
    })
}

/// Read [`QueryAccess`] from `ACL_MODE` and the `JWT_*` variables.
///
/// `ACL_MODE` is read here as well as by the DIDComm configuration, because
/// it decides who may ask the REST routes even on a registry that runs no
/// DIDComm listener: a REST-only private registry is still private.
fn query_access_from_env() -> Result<QueryAccess, String> {
    let acl_mode = super::didcomm::parse_acl_mode(optional_env("ACL_MODE").as_deref())?;
    super::query_access::parse_query_access(
        &acl_mode,
        optional_env("JWT_ISSUER").as_deref(),
        optional_env("JWT_AUDIENCE").as_deref(),
        optional_env("JWT_JWKS_URL").as_deref(),
    )
}

/// Check a CORS origin list: empty (no cross-origin access), exactly `*`
/// (any origin), or `http`/`https` origins written as a browser sends them in
/// the `Origin` header (`scheme://host[:port]`, lower-case host, no default
/// port, no path or trailing `/`). An entry in any other form could never
/// match a request, so it is an error naming the entry rather than being
/// dropped.
pub fn validate_cors_origins(origins: &[String]) -> Result<(), String> {
    if origins.iter().any(|o| o == "*") {
        return if origins.len() == 1 {
            Ok(())
        } else {
            Err("'*' allows every origin and cannot be combined with other entries".to_string())
        };
    }
    for origin in origins {
        let parsed =
            url::Url::parse(origin).map_err(|e| format!("'{origin}' is not an origin ({e})"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!("'{origin}' must be an http or https origin"));
        }
        let canonical = parsed.origin().ascii_serialization();
        if canonical != *origin {
            return Err(format!(
                "'{origin}' is not an origin as a browser sends it; did you mean '{canonical}'?"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
// `std::env::{set_var, remove_var}` are unsafe since edition 2024.
#[allow(unsafe_code)]
mod tests {
    use super::validate_cors_origins;
    use super::{DEFAULT_SCID_FLOOR_STATE_PATH, PathBuf, ServerConfig, either_file};
    use super::{QueryAccess, query_access_from_env};
    use crate::configs::JwtQueryAuth;
    use serial_test::serial;

    const QUERY_VARIABLES: [&str; 4] = ["ACL_MODE", "JWT_ISSUER", "JWT_AUDIENCE", "JWT_JWKS_URL"];

    fn query_access_with(vars: &[(&str, &str)]) -> Result<QueryAccess, String> {
        unsafe {
            for k in QUERY_VARIABLES {
                std::env::remove_var(k);
            }
            for (k, v) in vars {
                std::env::set_var(k, v);
            }
        }
        let access = query_access_from_env();
        unsafe {
            for k in QUERY_VARIABLES {
                std::env::remove_var(k);
            }
        }
        access
    }

    /// The environment reaches the REST gate: `ACL_MODE` with the `JWT_*`
    /// variables, whether or not DIDComm is enabled.
    #[test]
    fn the_floors_are_beside_the_capability_state() {
        let at = |capabilities: Option<&str>, floors: Option<&str>| {
            ServerConfig {
                capability_state_path: capabilities.map(PathBuf::from),
                scid_floor_state_path: floors.map(PathBuf::from),
                ..Default::default()
            }
            .scid_floor_state_path()
        };
        let default = PathBuf::from(DEFAULT_SCID_FLOOR_STATE_PATH);
        assert_eq!(at(None, None), default);
        assert_eq!(
            at(Some("/srv/reg/capabilities.json"), None),
            PathBuf::from("/srv/reg/scid-floors.json")
        );
        assert_eq!(
            at(Some("/srv/reg/capabilities.json"), Some("/srv/f.json")),
            PathBuf::from("/srv/f.json")
        );
    }

    #[test]
    fn the_second_file_is_used_only_when_it_is_the_only_one() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (dir.path().join("a.json"), dir.path().join("b.json"));
        let chosen = || either_file(first.clone(), second.clone());
        assert_eq!(chosen(), first);
        std::fs::write(&second, "{}").unwrap();
        assert_eq!(chosen(), second);
        std::fs::write(&first, "").unwrap();
        assert_eq!(chosen(), first, "also a damaged one: it stops the start");
    }

    #[test]
    #[serial]
    fn acl_mode_and_jwt_variables_decide_rest_query_access() {
        assert_eq!(query_access_with(&[]), Ok(QueryAccess::Public));
        assert_eq!(
            query_access_with(&[
                ("ACL_MODE", "ExplicitDeny"),
                ("JWT_ISSUER", "https://id.example")
            ]),
            Ok(QueryAccess::Public)
        );
        assert_eq!(
            query_access_with(&[("ACL_MODE", "explicitallow")]),
            Ok(QueryAccess::Refused)
        );
        assert_eq!(
            query_access_with(&[
                ("ACL_MODE", "ExplicitAllow"),
                ("JWT_ISSUER", "https://id.example"),
                ("JWT_AUDIENCE", "trust-registry"),
            ]),
            Ok(QueryAccess::BearerJwt(JwtQueryAuth {
                issuer: "https://id.example".into(),
                audience: Some("trust-registry".into()),
                jwks_url: None,
            }))
        );
        let err = query_access_with(&[
            ("ACL_MODE", "ExplicitAllow"),
            ("JWT_ISSUER", "https://id.example"),
        ])
        .expect_err("an issuer without an audience");
        assert!(err.starts_with("JWT_AUDIENCE must be set"), "{err}");
        let err = query_access_with(&[("ACL_MODE", "Private")]).expect_err("a typo");
        assert!(err.contains("ACL_MODE"), "{err}");
    }

    /// Through the loader the service runs, so the gate cannot be left
    /// out of the configuration unnoticed.
    #[tokio::test]
    #[serial]
    async fn the_loaded_server_config_carries_the_rest_gate() {
        use crate::configs::Configs;

        let load = |vars: &'static [(&'static str, &'static str)]| async move {
            unsafe {
                for k in QUERY_VARIABLES {
                    std::env::remove_var(k);
                }
                for (k, v) in vars {
                    std::env::set_var(k, v);
                }
            }
            let loaded = super::ServerConfig::load().await.map(|c| c.query_access);
            unsafe {
                for k in QUERY_VARIABLES {
                    std::env::remove_var(k);
                }
            }
            loaded.map_err(|e| e.to_string())
        };
        assert_eq!(
            load(&[("ACL_MODE", "ExplicitAllow")]).await,
            Ok(QueryAccess::Refused)
        );
        assert_eq!(
            load(&[
                ("ACL_MODE", "ExplicitAllow"),
                ("JWT_ISSUER", "https://id.example"),
                ("JWT_AUDIENCE", "trust-registry"),
                ("JWT_JWKS_URL", "https://id.example/keys"),
            ])
            .await,
            Ok(QueryAccess::BearerJwt(
                JwtQueryAuth::new("https://id.example")
                    .with_audience("trust-registry")
                    .with_jwks_url("https://id.example/keys")
            ))
        );
        let err = load(&[
            ("ACL_MODE", "ExplicitAllow"),
            ("JWT_ISSUER", "http://id.example"),
            ("JWT_AUDIENCE", "trust-registry"),
        ])
        .await
        .expect_err("plain http");
        assert!(err.contains("JWT_ISSUER"), "{err}");
    }

    /// Unset and empty follow the document alone; an unknown value stops the
    /// start and names the variable and the values.
    #[tokio::test]
    #[serial]
    async fn the_minimum_posture_is_read_or_refused() {
        use crate::configs::Configs;
        use affinidi_did_common::posture::CryptoPosture::{Classical, Hybrid, Pq};

        let load = async |value: Option<&str>| {
            unsafe {
                match value {
                    Some(value) => std::env::set_var("TR_MIN_CRYPTO_POSTURE", value),
                    None => std::env::remove_var("TR_MIN_CRYPTO_POSTURE"),
                }
            }
            let loaded = super::ServerConfig::load().await;
            unsafe { std::env::remove_var("TR_MIN_CRYPTO_POSTURE") };
            loaded
                .map(|config| config.min_crypto_posture)
                .map_err(|e| e.to_string())
        };
        for (value, expected) in [
            (None, None),
            (Some(""), None),
            (Some("classical"), Some(Classical)),
            (Some("hybrid"), Some(Hybrid)),
            (Some(" pq "), Some(Pq)),
        ] {
            assert_eq!(load(value).await, Ok(expected), "{value:?}");
        }
        for unknown in ["Hybrid", "post-quantum", "none"] {
            let err = load(Some(unknown)).await.expect_err(unknown);
            for part in ["TR_MIN_CRYPTO_POSTURE", unknown, "classical, hybrid or pq"] {
                assert!(err.contains(part), "{err}");
            }
        }
    }

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn empty_wildcard_and_origin_lists_are_accepted() {
        assert!(validate_cors_origins(&[]).is_ok());
        assert!(validate_cors_origins(&list(&["*"])).is_ok());
        assert!(
            validate_cors_origins(&list(&[
                "http://localhost:3000",
                "https://app.example.com",
                "https://[::1]:8443",
            ]))
            .is_ok()
        );
    }

    #[test]
    fn an_entry_that_is_not_an_origin_is_an_error_naming_it() {
        for bad in [
            "localhost:3000",
            "app.example.com",
            "ftp://files.example.com",
            "https://app.example.com/",
            "https://app.example.com/path",
            "https://App.Example.com",
            "https://app.example.com:443",
            "https://user@app.example.com",
            "null",
        ] {
            let err = validate_cors_origins(&list(&["https://ok.example", bad])).expect_err(bad);
            assert!(err.contains(bad), "{bad}: {err}");
        }
    }

    #[test]
    fn a_wildcard_cannot_be_combined_with_origins() {
        let err = validate_cors_origins(&list(&["*", "https://app.example.com"])).unwrap_err();
        assert!(err.contains('*'), "{err}");
    }
}
