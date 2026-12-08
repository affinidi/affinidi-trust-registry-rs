//! The gate in front of the REST query routes (`POST /authorization`,
//! `POST /recognition`, `POST /trust-tasks`), as
//! [`QueryAccess`](crate::configs::QueryAccess) configures it.
//!
//! A private registry (`ACL_MODE=ExplicitAllow`) is private on every channel.
//! The mediator enforces its access list for DIDComm and TSP; this gate does
//! the same for REST, which does not pass through the mediator. With an issuer
//! configured, a caller must present `Authorization: Bearer <JWT>`. The token
//! must be signed by one of the issuer's published keys and carry the
//! configured `iss` and `aud`, a current `exp`, and no future `nbf`.
//! Without an issuer, every REST query is refused. `/.well-known/did.json`,
//! `/health` and the probes are not behind the gate: they say nothing about
//! the records.
//!
//! The gate runs before the route reads the body, so a refused request costs
//! no parsing and no storage lookup.

use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, PublicKeyUse},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use tracing::{debug, info, warn};

use crate::BoxError;
use crate::configs::query_access::check_endpoint;
use crate::configs::{JwtQueryAuth, QueryAccess};
use crate::http::error::AppError;

const REFUSED_DETAIL: &str = "This registry is private and does not answer queries over REST";
const UNAUTHORIZED_DETAIL: &str = "A valid bearer token is required";
const UNAVAILABLE_DETAIL: &str = "Bearer tokens cannot be checked right now; try again later";

/// The signing algorithms a token may use: asymmetric ones only. An HMAC
/// (`HS*`) token is checked with a secret shared with the issuer, which a
/// published key set cannot carry: a symmetric key in a JWKS would let anyone
/// who reads it mint tokens.
const ALLOWED_ALGORITHMS: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// The largest discovery or JWKS document read. Real ones are a few KiB; the
/// bound keeps a misbehaving endpoint from filling memory.
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
/// Fetches of the issuer's documents give up after this long, so a hung
/// issuer cannot hold a request (or startup) open (R1.2).
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long fetched keys are used before they are fetched again, so a key the
/// issuer withdraws stops being accepted.
const KEY_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// The least time between two fetches. A token naming a key the registry does
/// not hold triggers a fetch (the issuer may have rotated its keys); the bound
/// keeps anyone sending made-up key ids from turning the registry into a load
/// generator against the issuer.
const KEY_MIN_REFRESH: Duration = Duration::from_secs(30);

/// Who may pass, built once per registry from its
/// [`QueryAccess`](crate::configs::QueryAccess).
pub(crate) enum QueryGate {
    Open,
    Closed,
    Bearer(Box<JwtVerifier>),
}

impl QueryGate {
    /// The gate for `access`. With a bearer-token issuer, its settings are
    /// checked and its keys fetched once, so a misconfigured issuer shows in
    /// the startup log. A failed fetch does not stop startup: queries are
    /// answered `503` until the keys can be fetched.
    pub(crate) async fn new(access: &QueryAccess) -> Result<Self, BoxError> {
        match access {
            QueryAccess::Public => Ok(Self::Open),
            QueryAccess::Refused => {
                warn!(
                    "REST queries are refused: the registry is private (ACL_MODE=ExplicitAllow) \
                     and no bearer-token issuer is configured (JWT_ISSUER)"
                );
                Ok(Self::Closed)
            }
            QueryAccess::BearerJwt(auth) => {
                auth.validate()?;
                let verifier = JwtVerifier::new(auth.clone(), KeyTiming::default())?;
                info!(
                    issuer = %auth.issuer,
                    audience = %auth.audience,
                    "REST queries need a bearer JWT from the configured issuer"
                );
                verifier.refresh().await;
                Ok(Self::Bearer(Box::new(verifier)))
            }
        }
    }
}

/// The middleware: let the request through to the route, or answer it.
pub(crate) async fn require_query_caller(
    State(gate): State<Arc<QueryGate>>,
    request: Request,
    next: Next,
) -> Response {
    let verifier = match gate.as_ref() {
        QueryGate::Open => return next.run(request).await,
        QueryGate::Closed => {
            return AppError::Forbidden {
                detail: REFUSED_DETAIL.into(),
            }
            .into_response();
        }
        QueryGate::Bearer(verifier) => verifier,
    };
    let outcome = match bearer_token(request.headers()) {
        Ok(token) => verifier.verify(token).await,
        Err(refusal) => Err(refusal),
    };
    match outcome {
        Ok(()) => next.run(request).await,
        Err(Refusal::NoToken) => AppError::Unauthorized {
            detail: UNAUTHORIZED_DETAIL.into(),
            token_sent: false,
        }
        .into_response(),
        Err(Refusal::Invalid(reason)) => {
            // The caller is told only that the token was refused; why is for
            // the operator, and never includes the token itself.
            debug!(%reason, "REST query refused: bearer token not accepted");
            AppError::Unauthorized {
                detail: UNAUTHORIZED_DETAIL.into(),
                token_sent: true,
            }
            .into_response()
        }
        Err(Refusal::KeysUnavailable) => AppError::ServiceUnavailable {
            detail: UNAVAILABLE_DETAIL.into(),
        }
        .into_response(),
    }
}

/// Why a request does not pass.
#[derive(Debug, PartialEq)]
pub(crate) enum Refusal {
    /// No bearer token: no `Authorization` header, or another scheme.
    NoToken,
    /// A token was sent and is not accepted, for the reason given.
    Invalid(String),
    /// The issuer's keys have never been fetched, so no token can be checked.
    KeysUnavailable,
}

/// The token of an `Authorization: Bearer <token>` header (RFC 6750 section
/// 2.1; the scheme is case-insensitive, RFC 9110 section 11.1). More than one
/// `Authorization` header is refused rather than guessed between.
fn bearer_token(headers: &HeaderMap) -> Result<&str, Refusal> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(Refusal::NoToken);
    };
    if values.next().is_some() {
        return Err(Refusal::Invalid(
            "more than one Authorization header".into(),
        ));
    }
    let value = value
        .to_str()
        .map_err(|_| Refusal::Invalid("the Authorization header is not visible ASCII".into()))?;
    let (scheme, token) = value.trim().split_once(' ').unwrap_or((value.trim(), ""));
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(Refusal::NoToken);
    }
    let token = token.trim();
    if token.is_empty() {
        return Err(Refusal::Invalid("the bearer token is empty".into()));
    }
    Ok(token)
}

/// How long keys are kept and how often they may be fetched.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KeyTiming {
    pub(crate) max_age: Duration,
    pub(crate) min_refresh: Duration,
}

impl Default for KeyTiming {
    fn default() -> Self {
        Self {
            max_age: KEY_MAX_AGE,
            min_refresh: KEY_MIN_REFRESH,
        }
    }
}

#[derive(Default)]
struct KeyCache {
    /// The issuer's usable signing keys, as last fetched.
    keys: Option<Arc<[Jwk]>>,
    fetched_at: Option<Instant>,
    /// When a fetch last started, successful or not, for [`KeyTiming::min_refresh`].
    last_attempt: Option<Instant>,
}

/// Checks bearer tokens against one issuer's published keys.
pub(crate) struct JwtVerifier {
    auth: JwtQueryAuth,
    client: reqwest::Client,
    timing: KeyTiming,
    cache: Mutex<KeyCache>,
}

/// The claims read from an accepted token. `iss`, `aud`, `exp` and `nbf` are
/// checked by [`Validation`]; nothing else is needed.
#[derive(Deserialize)]
struct Claims {}

impl JwtVerifier {
    pub(crate) fn new(auth: JwtQueryAuth, timing: KeyTiming) -> Result<Self, BoxError> {
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(FETCH_TIMEOUT)
            // The documents are fetched from the configured or discovered
            // URL only. A redirect could move the key fetch to another host,
            // or from https to http.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            auth,
            client,
            timing,
            cache: Mutex::new(KeyCache::default()),
        })
    }

    /// Accept `token` or say why not.
    pub(crate) async fn verify(&self, token: &str) -> Result<(), Refusal> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| Refusal::Invalid(format!("not a JWT: {e}")))?;
        if !ALLOWED_ALGORITHMS.contains(&header.alg) {
            return Err(Refusal::Invalid(format!(
                "algorithm {:?} is not accepted",
                header.alg
            )));
        }
        let jwk = self.signing_key(header.kid.as_deref(), header.alg).await?;
        let key = DecodingKey::from_jwk(&jwk)
            .map_err(|e| Refusal::Invalid(format!("the issuer's key is not usable: {e}")))?;

        // `Validation::new` accepts that one algorithm only, so the token
        // cannot pick another (no `none`, no RSA/HMAC confusion).
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.auth.issuer]);
        validation.set_audience(&[&self.auth.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map_err(|e| Refusal::Invalid(e.to_string()))?;
        Ok(())
    }

    /// The issuer's key that `kid` names for `alg`, fetching the keys again
    /// when the cached ones are old or do not hold it.
    async fn signing_key(&self, kid: Option<&str>, alg: Algorithm) -> Result<Jwk, Refusal> {
        let (cached, fresh) = {
            let cache = self.lock();
            let fresh = cache
                .fetched_at
                .is_some_and(|at| at.elapsed() < self.timing.max_age);
            (cache.keys.clone(), fresh)
        };
        if fresh && let Some(jwk) = cached.as_deref().and_then(|keys| select(keys, kid, alg)) {
            return Ok(jwk);
        }
        // Old keys, or a key id the registry does not hold (the issuer may
        // have rotated). When a fetch is not due or fails, the last keys
        // fetched are used: an issuer that is down for a while does not take
        // the registry down with it.
        let keys = self.refresh().await.or(cached);
        let Some(keys) = keys else {
            return Err(Refusal::KeysUnavailable);
        };
        select(&keys, kid, alg).ok_or_else(|| {
            Refusal::Invalid(format!(
                "no {alg:?} key of the issuer matches key id {}",
                kid.unwrap_or("(none)")
            ))
        })
    }

    /// Fetch the issuer's keys, unless a fetch started less than
    /// [`KeyTiming::min_refresh`] ago. The new keys, or `None` when no fetch
    /// was made or it failed (logged).
    async fn refresh(&self) -> Option<Arc<[Jwk]>> {
        {
            let mut cache = self.lock();
            if cache
                .last_attempt
                .is_some_and(|at| at.elapsed() < self.timing.min_refresh)
            {
                return None;
            }
            cache.last_attempt = Some(Instant::now());
        } // Not held across the fetch (R1.3).
        match self.fetch_keys().await {
            Ok(keys) => {
                info!(
                    issuer = %self.auth.issuer,
                    keys = keys.len(),
                    "fetched the bearer-token issuer's signing keys"
                );
                let keys: Arc<[Jwk]> = keys.into();
                let mut cache = self.lock();
                cache.keys = Some(keys.clone());
                cache.fetched_at = Some(Instant::now());
                Some(keys)
            }
            Err(error) => {
                warn!(
                    issuer = %self.auth.issuer,
                    %error,
                    "could not fetch the bearer-token issuer's signing keys"
                );
                None
            }
        }
    }

    /// The cache's lock. Every write to it is a plain assignment that cannot
    /// leave it half-updated, so one poisoned by a panic elsewhere is still
    /// consistent and is used as is.
    fn lock(&self) -> MutexGuard<'_, KeyCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn fetch_keys(&self) -> Result<Vec<Jwk>, String> {
        let jwks_url = match &self.auth.jwks_url {
            Some(url) => url.clone(),
            None => self.discover_jwks_url().await?,
        };
        #[derive(Deserialize)]
        struct JwkSet {
            keys: Vec<Value>,
        }
        let set: JwkSet = self.get_json(&jwks_url).await?;
        // Read key by key: an issuer may publish keys this registry has no
        // use for (encryption keys, other key types), and one of them must
        // not make the whole set unreadable.
        let keys: Vec<Jwk> = set
            .keys
            .into_iter()
            .filter_map(|key| serde_json::from_value::<Jwk>(key).ok())
            .filter(is_signing_key)
            .collect();
        if keys.is_empty() {
            return Err(format!("{jwks_url} holds no usable signing key"));
        }
        Ok(keys)
    }

    /// The `jwks_uri` of the issuer's OpenID Connect discovery document.
    async fn discover_jwks_url(&self) -> Result<String, String> {
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            jwks_uri: String,
        }
        let url = self.auth.discovery_url();
        let discovery: Discovery = self.get_json(&url).await?;
        // OpenID Connect Discovery 1.0 section 4.3: the document names the
        // issuer it was fetched for, exactly, or its keys are not this
        // issuer's to trust.
        if discovery.issuer != self.auth.issuer {
            return Err(format!(
                "{url} is for issuer '{}', not '{}'",
                discovery.issuer, self.auth.issuer
            ));
        }
        let jwks = check_endpoint("the discovered jwks_uri", &discovery.jwks_uri)?;
        if self.auth.issuer.starts_with("https:") && jwks.scheme() != "https" {
            return Err(format!(
                "{url} names a jwks_uri that is not https: {}",
                discovery.jwks_uri
            ));
        }
        Ok(discovery.jwks_uri)
    }

    async fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<T, String> {
        let mut response = self
            .client
            .get(url)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("GET {url}: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("GET {url}: {}", response.status()));
        }
        let too_large = || format!("{url} is larger than {MAX_DOCUMENT_BYTES} bytes");
        if response
            .content_length()
            .is_some_and(|length| length > MAX_DOCUMENT_BYTES as u64)
        {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| format!("GET {url}: {e}"))?
        {
            if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|e| format!("{url} is not the expected JSON: {e}"))
    }
}

/// A key the issuer publishes for signatures, of a type this gate accepts.
fn is_signing_key(jwk: &Jwk) -> bool {
    let for_signing = matches!(
        jwk.common.public_key_use,
        None | Some(PublicKeyUse::Signature)
    );
    let allowed_alg = jwk.common.key_algorithm.is_none_or(|alg| {
        Algorithm::from_str(&alg.to_string()).is_ok_and(|alg| ALLOWED_ALGORITHMS.contains(&alg))
    });
    let asymmetric = matches!(
        jwk.algorithm,
        AlgorithmParameters::RSA(_)
            | AlgorithmParameters::EllipticCurve(_)
            | AlgorithmParameters::OctetKeyPair(_)
    );
    for_signing && allowed_alg && asymmetric
}

/// The key among `keys` that verifies `alg` and has the id `kid`. A token
/// without a `kid` is matched only when exactly one key fits, never by trying
/// each in turn.
fn select(keys: &[Jwk], kid: Option<&str>, alg: Algorithm) -> Option<Jwk> {
    let mut fits = keys.iter().filter(|jwk| fits(jwk, alg));
    match kid {
        Some(kid) => fits
            .find(|jwk| jwk.common.key_id.as_deref() == Some(kid))
            .cloned(),
        None => {
            let only = fits.next()?;
            fits.next().is_none().then(|| only.clone())
        }
    }
}

/// Whether `jwk` can verify `alg`: the key type and curve match it, and a key
/// that names its algorithm names this one.
fn fits(jwk: &Jwk, alg: Algorithm) -> bool {
    if let Some(key_alg) = jwk.common.key_algorithm
        && Algorithm::from_str(&key_alg.to_string()).ok() != Some(alg)
    {
        return false;
    }
    match (&jwk.algorithm, alg) {
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512,
        ) => true,
        (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES256) => {
            ec.curve == EllipticCurve::P256
        }
        (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES384) => {
            ec.curve == EllipticCurve::P384
        }
        (AlgorithmParameters::OctetKeyPair(okp), Algorithm::EdDSA) => {
            okp.curve == EllipticCurve::Ed25519
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    //! Through the registry's own router, as a host mounts it, against a
    //! local OpenID Connect issuer.

    use std::sync::atomic::{AtomicUsize, Ordering};

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
    };
    use axum::body::{Body, to_bytes};
    use axum::http::{StatusCode, header::HeaderValue};
    use axum::{Json, Router, routing::get};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;
    use tower::ServiceExt;

    use super::*;
    use crate::TrustRegistry;
    use crate::capabilities::MemoryCapabilityStore;
    use crate::configs::TrustRegistryConfig;
    use crate::domain::*;
    use crate::storage::adapters::local_storage::LocalStorage;
    use crate::storage::repository::TrustRecordAdminRepository;

    const AUDIENCE: &str = "trust-registry";
    const ENTITY: &str = "did:example:entity";
    const AUTHORITY: &str = "did:example:authority";

    /// A key the test issuer signs with, and the JWK it publishes for it.
    struct SigningKey {
        alg: Algorithm,
        kid: String,
        encoding: EncodingKey,
        jwk: Value,
    }

    impl SigningKey {
        fn ed25519(kid: &str) -> Self {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key");
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parses");
            let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
            Self {
                alg: Algorithm::EdDSA,
                kid: kid.into(),
                encoding: EncodingKey::from_ed_der(pkcs8.as_ref()),
                jwk: json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": kid, "use": "sig"}),
            }
        }

        fn p256(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("key");
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
                .expect("parses");
            // An uncompressed point: 0x04, then x and y.
            let point = pair.public_key().as_ref();
            Self {
                alg: Algorithm::ES256,
                kid: kid.into(),
                encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
                jwk: json!({
                    "kty": "EC", "crv": "P-256", "kid": kid, "alg": "ES256",
                    "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
                }),
            }
        }

        fn sign(&self, claims: &Value) -> String {
            let mut header = Header::new(self.alg);
            header.kid = Some(self.kid.clone());
            jsonwebtoken::encode(&header, claims, &self.encoding).expect("signs")
        }
    }

    /// A local OpenID Connect issuer: a discovery document and a JWKS the
    /// test can change, counting the JWKS fetches.
    struct Issuer {
        url: String,
        jwks: Arc<Mutex<Value>>,
        fetches: Arc<AtomicUsize>,
    }

    impl Issuer {
        async fn start(keys: &[&SigningKey]) -> Self {
            Self::start_claiming(None, keys).await
        }

        /// An issuer whose discovery document names `claimed` as its issuer
        /// instead of its own URL.
        async fn start_claiming(claimed: Option<&str>, keys: &[&SigningKey]) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("binds");
            let url = format!("http://{}", listener.local_addr().expect("address"));
            let jwks = Arc::new(Mutex::new(Value::Null));
            let fetches = Arc::new(AtomicUsize::new(0));
            let discovery = json!({
                "issuer": claimed.map_or_else(|| url.clone(), String::from),
                "jwks_uri": format!("{url}/jwks"),
            });
            let (served, counter) = (jwks.clone(), fetches.clone());
            let app = Router::new()
                .route(
                    "/.well-known/openid-configuration",
                    get(move || async move { Json(discovery) }),
                )
                .route(
                    "/jwks",
                    get(move || async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        let jwks = served.lock().expect("jwks").clone();
                        Json(jwks)
                    }),
                );
            tokio::spawn(async move { axum::serve(listener, app).await });
            let issuer = Self { url, jwks, fetches };
            issuer.publish(keys);
            issuer
        }

        fn publish(&self, keys: &[&SigningKey]) {
            let keys: Vec<Value> = keys.iter().map(|k| k.jwk.clone()).collect();
            *self.jwks.lock().expect("jwks") = json!({ "keys": keys });
        }

        fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }

        fn auth(&self) -> JwtQueryAuth {
            JwtQueryAuth {
                issuer: self.url.clone(),
                audience: AUDIENCE.into(),
                jwks_url: None,
            }
        }

        /// Claims that pass every check: change one to fail it.
        fn claims(&self) -> Value {
            json!({
                "iss": self.url,
                "aud": AUDIENCE,
                "sub": "client-1",
                "exp": now() + 300,
            })
        }
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    /// `claims` with `field` set to `value`, or removed when `value` is null.
    fn with(mut claims: Value, field: &str, value: Value) -> Value {
        let object = claims.as_object_mut().expect("an object");
        match value {
            Value::Null => {
                object.remove(field);
            }
            value => {
                object.insert(field.to_string(), value);
            }
        }
        claims
    }

    async fn registry(access: QueryAccess) -> Router {
        let mut config = TrustRegistryConfig::embedded("/tmp/tr-query-auth-test");
        config.server_config.query_access = access;
        config.didcomm_config.did_document = Some(json!({"id": "did:web:registry.example"}));
        let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
        let record = TrustRecordBuilder::new()
            .entity_id(EntityId::new(ENTITY))
            .authority_id(AuthorityId::new(AUTHORITY))
            .action(Action::new("issue"))
            .resource(Resource::new("vc"))
            .recognized(true)
            .authorized(true)
            .record_type(RecordType::Authorization)
            .build()
            .expect("valid record");
        repository.create(record).await.expect("seeded");
        TrustRegistry::builder(config)
            .repository(repository)
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .build()
            .await
            .expect("builds")
            .router()
    }

    struct Answer {
        status: StatusCode,
        challenge: Option<String>,
        body: Value,
    }

    async fn ask(router: &Router, path: &str, authorization: &[&str]) -> Answer {
        let query = json!({
            "entity_id": ENTITY,
            "authority_id": AUTHORITY,
            "action": "issue",
            "resource": "vc",
        });
        let mut request = axum::http::Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(query.to_string()))
            .expect("request");
        for value in authorization {
            request.headers_mut().append(
                header::AUTHORIZATION,
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        let response = router.clone().oneshot(request).await.expect("responds");
        let status = response.status();
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().expect("ascii").to_string());
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Answer {
            status,
            challenge,
            body,
        }
    }

    fn bearer(token: &str) -> String {
        format!("Bearer {token}")
    }

    /// A refusal that says nothing about why: the same `detail` whatever
    /// failed, and the `invalid_token` challenge.
    fn assert_token_refused(answer: &Answer, case: &str) {
        assert_eq!(
            answer.status,
            StatusCode::UNAUTHORIZED,
            "{case}: {}",
            answer.body
        );
        assert_eq!(
            answer.challenge.as_deref(),
            Some(r#"Bearer error="invalid_token""#),
            "{case}"
        );
        assert_eq!(answer.body["title"], "unauthorized", "{case}");
        assert_eq!(answer.body["detail"], UNAUTHORIZED_DETAIL, "{case}");
    }

    #[tokio::test]
    async fn a_public_registry_answers_without_a_token() {
        let router = registry(QueryAccess::Public).await;
        let answer = ask(&router, "/authorization", &[]).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.body["authorized"], true);
    }

    #[tokio::test]
    async fn a_private_registry_without_an_issuer_refuses_every_query_route() {
        let router = registry(QueryAccess::Refused).await;
        for path in ["/authorization", "/recognition", "/trust-tasks"] {
            let answer = ask(&router, path, &[]).await;
            assert_eq!(
                answer.status,
                StatusCode::FORBIDDEN,
                "{path}: {}",
                answer.body
            );
            assert_eq!(answer.body["title"], "forbidden", "{path}");
            assert_eq!(answer.body["detail"], REFUSED_DETAIL, "{path}");
            assert!(answer.body.get("authorized").is_none(), "{path}");
        }
        // Not even a token from somewhere opens it.
        let answer = ask(&router, "/authorization", &["Bearer a.b.c"]).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_did_document_stays_public_on_a_private_registry() {
        let router = registry(QueryAccess::Refused).await;
        let request = axum::http::Request::get("/.well-known/did.json")
            .body(Body::empty())
            .expect("request");
        let response = router.oneshot(request).await.expect("responds");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_token_from_the_issuer_is_answered_on_every_query_route() {
        let ed = SigningKey::ed25519("ed-1");
        let ec = SigningKey::p256("ec-1");
        let issuer = Issuer::start(&[&ed, &ec]).await;
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;

        for key in [&ed, &ec] {
            let token = key.sign(&issuer.claims());
            let answer = ask(&router, "/authorization", &[&bearer(&token)]).await;
            assert_eq!(
                answer.status,
                StatusCode::OK,
                "{}: {}",
                key.kid,
                answer.body
            );
            assert_eq!(answer.body["authorized"], true);
            let answer = ask(&router, "/recognition", &[&bearer(&token)]).await;
            assert_eq!(
                answer.status,
                StatusCode::OK,
                "{}: {}",
                key.kid,
                answer.body
            );
            assert_eq!(answer.body["recognized"], true);
        }
        // `aud` as an array that holds ours, and the scheme in lower case.
        let token = ed.sign(&with(issuer.claims(), "aud", json!(["other", AUDIENCE])));
        let answer = ask(&router, "/authorization", &[&format!("bearer {token}")]).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        // `/trust-tasks` passes the gate to its own handler, which refuses
        // for its own reason (this registry has no DID to answer as).
        let token = ed.sign(&issuer.claims());
        let answer = ask(&router, "/trust-tasks", &[&bearer(&token)]).await;
        assert_ne!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        // Keys fetched once, at startup.
        assert_eq!(issuer.fetches(), 1);
    }

    #[tokio::test]
    async fn a_query_without_a_bearer_token_is_challenged() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;
        let token = ed.sign(&issuer.claims());
        for path in ["/authorization", "/recognition", "/trust-tasks"] {
            for authorization in [&[][..], &["Basic dXNlcjpwYXNz"], &[token.as_str()]] {
                let answer = ask(&router, path, authorization).await;
                assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
                // RFC 6750 section 3.1: no error code when no token was sent.
                assert_eq!(answer.challenge.as_deref(), Some("Bearer"), "{path}");
                assert_eq!(answer.body["detail"], UNAUTHORIZED_DETAIL, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn a_token_that_fails_any_check_is_refused() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;
        let claims = issuer.claims();

        // Same key id as the issuer's key, but a key the issuer never had.
        let impostor = SigningKey::ed25519("ed-1");
        // An HMAC token keyed with a secret the attacker chose.
        let hmac = {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some("ed-1".into());
            let secret = EncodingKey::from_secret(b"a-secret-the-attacker-chose").expect("key");
            jsonwebtoken::encode(&header, &claims, &secret).expect("signs")
        };
        // `alg: none`, unsigned.
        let unsigned = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let valid = ed.sign(&claims);
        let tampered = {
            let mut parts: Vec<&str> = valid.split('.').collect();
            let payload = URL_SAFE_NO_PAD
                .encode(with(claims.clone(), "sub", json!("someone-else")).to_string());
            parts[1] = &payload;
            parts.join(".")
        };

        let cases: Vec<(&str, String)> = vec![
            (
                "expired",
                ed.sign(&with(claims.clone(), "exp", json!(now() - 600))),
            ),
            ("no exp", ed.sign(&with(claims.clone(), "exp", Value::Null))),
            (
                "not yet valid",
                ed.sign(&with(claims.clone(), "nbf", json!(now() + 600))),
            ),
            (
                "another issuer",
                ed.sign(&with(claims.clone(), "iss", json!("https://evil.example"))),
            ),
            (
                "no issuer",
                ed.sign(&with(claims.clone(), "iss", Value::Null)),
            ),
            (
                "another audience",
                ed.sign(&with(claims.clone(), "aud", json!("other-service"))),
            ),
            (
                "no audience",
                ed.sign(&with(claims.clone(), "aud", Value::Null)),
            ),
            ("signed by another key", impostor.sign(&claims)),
            ("unknown key id", SigningKey::ed25519("ed-2").sign(&claims)),
            ("HS256", hmac),
            ("alg none", unsigned),
            ("tampered payload", tampered),
            ("not a JWT", "not-a-jwt".into()),
        ];
        for (case, token) in cases {
            let answer = ask(&router, "/authorization", &[&bearer(&token)]).await;
            assert_token_refused(&answer, case);
        }
        let empty = ask(&router, "/authorization", &["Bearer "]).await;
        assert_token_refused(&empty, "empty token");
        let twice = ask(
            &router,
            "/authorization",
            &[&bearer(&valid), &bearer(&valid)],
        )
        .await;
        assert_token_refused(&twice, "two Authorization headers");
        // The control: the same token alone is accepted.
        let answer = ask(&router, "/authorization", &[&bearer(&valid)]).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }

    #[tokio::test]
    async fn an_unreachable_issuer_is_a_503_not_an_open_door() {
        // A port that was free a moment ago: nothing listens on it.
        let port = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("binds");
            listener.local_addr().expect("address").port()
        };
        let auth = JwtQueryAuth {
            issuer: format!("http://127.0.0.1:{port}"),
            audience: AUDIENCE.into(),
            jwks_url: None,
        };
        let router = registry(QueryAccess::BearerJwt(auth)).await;
        let token = SigningKey::ed25519("ed-1").sign(&json!({
            "iss": format!("http://127.0.0.1:{port}"), "aud": AUDIENCE, "exp": now() + 300,
        }));
        let answer = ask(&router, "/authorization", &[&bearer(&token)]).await;
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.body
        );
        assert_eq!(answer.body["detail"], UNAVAILABLE_DETAIL);
        assert!(answer.body.get("authorized").is_none());
    }

    #[tokio::test]
    async fn keys_from_a_discovery_document_for_another_issuer_are_not_trusted() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start_claiming(Some("https://someone-else.example"), &[&ed]).await;
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;
        let answer = ask(
            &router,
            "/authorization",
            &[&bearer(&ed.sign(&issuer.claims()))],
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.body
        );
        assert_eq!(issuer.fetches(), 0, "the JWKS is never fetched");
    }

    #[tokio::test]
    async fn a_configured_jwks_url_is_used_without_discovery() {
        let ed = SigningKey::ed25519("ed-1");
        // Discovery would name another issuer, so only the JWKS URL can work.
        let issuer = Issuer::start_claiming(Some("https://someone-else.example"), &[&ed]).await;
        let auth = JwtQueryAuth {
            jwks_url: Some(format!("{}/jwks", issuer.url)),
            ..issuer.auth()
        };
        let router = registry(QueryAccess::BearerJwt(auth)).await;
        let answer = ask(
            &router,
            "/authorization",
            &[&bearer(&ed.sign(&issuer.claims()))],
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }

    fn verifier(auth: JwtQueryAuth, min_refresh: Duration) -> JwtVerifier {
        let timing = KeyTiming {
            max_age: KEY_MAX_AGE,
            min_refresh,
        };
        JwtVerifier::new(auth, timing).expect("client")
    }

    #[tokio::test]
    async fn a_rotated_key_is_fetched_when_a_token_names_it() {
        let old = SigningKey::ed25519("old");
        let new = SigningKey::ed25519("new");
        let issuer = Issuer::start(&[&old]).await;
        let verifier = verifier(issuer.auth(), Duration::ZERO);
        assert_eq!(verifier.verify(&old.sign(&issuer.claims())).await, Ok(()));

        issuer.publish(&[&new]);
        assert_eq!(verifier.verify(&new.sign(&issuer.claims())).await, Ok(()));
        assert_eq!(issuer.fetches(), 2);
    }

    #[tokio::test]
    async fn unknown_key_ids_cannot_make_the_registry_hammer_the_issuer() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let verifier = verifier(issuer.auth(), Duration::from_secs(3600));
        assert_eq!(verifier.verify(&ed.sign(&issuer.claims())).await, Ok(()));
        for n in 0..5 {
            let made_up = SigningKey::ed25519(&format!("made-up-{n}"));
            assert!(matches!(
                verifier.verify(&made_up.sign(&issuer.claims())).await,
                Err(Refusal::Invalid(_))
            ));
        }
        assert_eq!(issuer.fetches(), 1);
    }

    #[tokio::test]
    async fn a_token_without_a_key_id_is_matched_only_to_a_single_key() {
        let first = SigningKey::ed25519("first");
        let issuer = Issuer::start(&[&first]).await;
        let verifier = verifier(issuer.auth(), Duration::ZERO);
        let no_kid = jsonwebtoken::encode(
            &Header::new(Algorithm::EdDSA),
            &issuer.claims(),
            &first.encoding,
        )
        .expect("signs");
        assert_eq!(verifier.verify(&no_kid).await, Ok(()));

        // With two keys of the type, the registry does not try each in turn.
        let second = SigningKey::ed25519("second");
        issuer.publish(&[&first, &second]);
        let fresh = JwtVerifier::new(issuer.auth(), KeyTiming::default()).expect("client");
        assert!(matches!(
            fresh.verify(&no_kid).await,
            Err(Refusal::Invalid(_))
        ));
    }

    #[test]
    fn only_asymmetric_signing_keys_are_kept() {
        let parse = |v: Value| serde_json::from_value::<Jwk>(v).expect("a JWK");
        let ed = SigningKey::ed25519("ed").jwk;
        assert!(is_signing_key(&parse(ed.clone())));
        assert!(!is_signing_key(&parse(
            json!({"kty": "oct", "k": "c2VjcmV0", "kid": "h"})
        )));
        assert!(!is_signing_key(&parse(with(
            ed.clone(),
            "use",
            json!("enc")
        ))));
        assert!(!is_signing_key(&parse(with(ed, "alg", json!("HS256")))));
    }

    #[test]
    fn a_key_fits_only_its_own_algorithm_and_curve() {
        let parse = |v: Value| serde_json::from_value::<Jwk>(v).expect("a JWK");
        let ed = parse(SigningKey::ed25519("ed").jwk);
        let ec = parse(SigningKey::p256("ec").jwk);
        assert!(fits(&ed, Algorithm::EdDSA));
        assert!(!fits(&ed, Algorithm::ES256));
        assert!(fits(&ec, Algorithm::ES256));
        // A P-256 key is not a P-384 key, and one that names ES256 is not RS256.
        assert!(!fits(&ec, Algorithm::ES384));
        assert!(!fits(&ec, Algorithm::RS256));
    }
}
