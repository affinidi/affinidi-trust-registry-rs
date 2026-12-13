//! The gate in front of the REST query routes (`POST /authorization`,
//! `POST /recognition`, `POST /trust-tasks`), as
//! [`QueryAccess`](crate::configs::QueryAccess) configures it.
//!
//! A private registry (`ACL_MODE=ExplicitAllow`) is private on every channel.
//! The mediator enforces its access list for DIDComm and TSP; this gate does
//! the same for REST, which does not pass through the mediator. With an issuer
//! configured, a caller must present `Authorization: Bearer <JWT>`. The token
//! must be signed by one of the issuer's published keys and carry the
//! configured `iss` and `aud`, a current `exp` and no future `nbf`. Without an
//! issuer, every REST query is refused; an issuer without an audience stops
//! startup.
//! `/.well-known/did.json`, `/health` and the probes are not behind the gate:
//! they say nothing about the records.
//!
//! The gate runs before the route parses the body or touches storage, so a
//! refused request costs neither.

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
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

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

/// The `typ` header values a token may carry, compared case-insensitively
/// (RFC 7515 section 4.1.9: `application/` may be left out). Explicit typing
/// (RFC 8725 section 3.11) keeps a JWT the issuer minted for another purpose,
/// such as a logout token or a DPoP proof, from passing as an access token.
/// No `typ` at all is accepted, as most issuers send none or `JWT`.
const ALLOWED_TYPES: [&str; 3] = ["jwt", "at+jwt", "application/at+jwt"];

/// The largest discovery or JWKS document read. Real ones are a few KiB; the
/// bound keeps a misbehaving endpoint from filling memory.
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
/// Each fetch of the issuer's documents (discovery, then JWKS) gives up after
/// this long, so a hung issuer cannot hold a fetch, or startup, open (R1.2).
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Keys older than this are fetched again, in the background, so a key the
/// issuer withdraws stops being accepted.
const KEY_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// Keys older than this are not used at all: while the issuer cannot be
/// reached, the keys fetched before stay in use, but not for longer than
/// this, so a key the issuer withdrew does not stay valid for as long as the
/// issuer is unreachable.
const KEY_MAX_STALE: Duration = Duration::from_secs(24 * 60 * 60);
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
    /// the startup log. A failed fetch does not stop startup: queries with a
    /// token are answered `503` until the keys can be fetched.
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
                // jsonwebtoken panics on every check when it cannot tell which
                // crypto backend to use, as when something else in the host's
                // dependency graph enables its other one. Name the one this
                // crate is built with; a host that installed one keeps it.
                let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
                let verifier = JwtVerifier::new(auth.clone(), KeyTiming::default())?;
                info!(
                    issuer = %auth.issuer,
                    audience = auth.audience.as_deref().unwrap_or_default(),
                    "REST queries need a bearer JWT from the configured issuer"
                );
                verifier.keys.refresh().await;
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
            // the operator, and never includes the token itself. Escaped
            // (`?`): the reason can quote the caller's key id.
            debug!(?reason, "REST query refused: bearer token not accepted");
            AppError::Unauthorized {
                detail: UNAUTHORIZED_DETAIL.into(),
                token_sent: true,
            }
            .into_response()
        }
        Err(Refusal::KeysUnavailable) => AppError::ServiceUnavailable {
            detail: UNAVAILABLE_DETAIL.into(),
            retry_after: Some(KEY_MIN_REFRESH),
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
    /// The issuer's keys cannot be had (never fetched, or too old), so no
    /// token can be checked.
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

/// How long keys are used and how often they may be fetched.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KeyTiming {
    /// Older keys are fetched again, and used meanwhile.
    pub(crate) max_age: Duration,
    /// Older keys are not used.
    pub(crate) max_stale: Duration,
    /// The least time between two fetches.
    pub(crate) min_refresh: Duration,
}

impl Default for KeyTiming {
    fn default() -> Self {
        Self {
            max_age: KEY_MAX_AGE,
            max_stale: KEY_MAX_STALE,
            min_refresh: KEY_MIN_REFRESH,
        }
    }
}

/// Checks bearer tokens against one issuer's published keys.
pub(crate) struct JwtVerifier {
    auth: JwtQueryAuth,
    keys: PublishedKeys,
}

/// The claims read from an accepted token. `iss`, `aud`, `exp` and `nbf` are
/// checked by [`Validation`]; nothing else is needed.
#[derive(Deserialize)]
struct Claims {}

impl JwtVerifier {
    pub(crate) fn new(auth: JwtQueryAuth, timing: KeyTiming) -> Result<Self, BoxError> {
        let keys = PublishedKeys::new(&auth, timing)?;
        Ok(Self { auth, keys })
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
        if let Some(typ) = header.typ.as_deref()
            && !ALLOWED_TYPES.iter().any(|t| typ.eq_ignore_ascii_case(t))
        {
            return Err(Refusal::Invalid(format!(
                "token type {typ:?} is not accepted"
            )));
        }
        let key = self
            .keys
            .decoding_key(header.kid.as_deref(), header.alg)
            .await?;

        // `Validation::new` accepts that one algorithm only, so the token
        // cannot pick another (no `none`, no RSA/HMAC confusion).
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.auth.issuer]);
        // `JwtQueryAuth::validate` refuses a setting without an audience; a
        // verifier built without one anyway accepts no token.
        let audience = self
            .auth
            .audience
            .as_deref()
            .ok_or_else(|| Refusal::Invalid("no audience is configured".to_string()))?;
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map_err(|e| Refusal::Invalid(e.to_string()))?;
        Ok(())
    }
}

/// An OpenID Connect issuer's signing keys: fetched from its JWKS, kept for
/// [`KeyTiming::max_age`], fetched again when a token names a key the registry
/// does not hold, and never used past [`KeyTiming::max_stale`].
struct PublishedKeys {
    fetcher: Arc<KeyFetcher>,
    timing: KeyTiming,
    cache: Arc<Mutex<KeyCache>>,
    /// Held by the fetch under way, so a caller that needs the keys waits for
    /// it rather than starting another. A tokio mutex: the fetch holds it
    /// across its awaits.
    in_flight: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct KeyCache {
    /// The issuer's usable signing keys, as last fetched.
    keys: Option<Arc<[PublishedKey]>>,
    fetched_at: Option<Instant>,
    /// When a fetch last started, successful or not, for [`KeyTiming::min_refresh`].
    last_attempt: Option<Instant>,
}

/// One of the issuer's keys, ready to check tokens with.
struct PublishedKey {
    kid: Option<String>,
    /// The algorithms it verifies: its type and curve, narrowed to the one
    /// it names, if it names one.
    algorithms: Vec<Algorithm>,
    key: DecodingKey,
}

impl PublishedKey {
    /// `jwk`, if it is a signing key of a type the gate accepts.
    fn from_jwk(jwk: &Jwk) -> Option<Self> {
        if !is_signing_key(jwk) {
            return None;
        }
        let algorithms: Vec<Algorithm> = ALLOWED_ALGORITHMS
            .into_iter()
            .filter(|alg| fits(jwk, *alg))
            .collect();
        if algorithms.is_empty() {
            return None;
        }
        Some(Self {
            kid: jwk.common.key_id.clone(),
            algorithms,
            key: DecodingKey::from_jwk(jwk).ok()?,
        })
    }
}

impl PublishedKeys {
    fn new(auth: &JwtQueryAuth, timing: KeyTiming) -> Result<Self, BoxError> {
        Ok(Self {
            fetcher: Arc::new(KeyFetcher::new(auth)?),
            timing,
            cache: Arc::new(Mutex::new(KeyCache::default())),
            in_flight: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    /// The issuer's key that `kid` names for `alg`.
    async fn decoding_key(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<DecodingKey, Refusal> {
        let held = self.usable();
        if let Some((keys, age)) = &held
            && let Some(key) = select(keys, kid, alg)
        {
            if *age >= self.timing.max_age {
                // Due for a fetch: answer from the keys held and fetch in the
                // background, so this request does not wait for the issuer.
                drop(self.spawn_refresh());
            }
            return Ok(key.key.clone());
        }
        if held.is_some() {
            // Keys are held and none fits: a key the issuer rotated in, or a
            // made-up key id. Fetch, at most once per `min_refresh`, and wait
            // only for a fetch this request started. Waiting on one already
            // under way would let anyone sending made-up key ids hold request
            // slots for as long as the issuer is slow to answer.
            if let Some(fetch) = self.spawn_refresh() {
                // A panic in the fetch is logged by the runtime.
                drop(fetch.await);
            }
        } else {
            // No keys yet, or too old to use: nothing can be checked without
            // a fetch, so wait for one, or for the one under way.
            self.refresh().await;
        }
        let Some((keys, _)) = self.usable() else {
            return Err(Refusal::KeysUnavailable);
        };
        select(&keys, kid, alg)
            .map(|key| key.key.clone())
            .ok_or_else(|| {
                Refusal::Invalid(format!(
                    "no {alg:?} key of the issuer matches key id {kid:?}"
                ))
            })
    }

    /// The keys held and their age, unless there are none or they are older
    /// than [`KeyTiming::max_stale`].
    fn usable(&self) -> Option<(Arc<[PublishedKey]>, Duration)> {
        let cache = lock(&self.cache);
        let age = cache.fetched_at?.elapsed();
        if age >= self.timing.max_stale {
            return None;
        }
        Some((cache.keys.clone()?, age))
    }

    /// Fetch the keys now, or wait for the fetch under way. A fetch that is
    /// not due ([`KeyTiming::min_refresh`]) is not made.
    async fn refresh(&self) {
        match self.spawn_refresh() {
            // A panic in the fetch is logged by the runtime; the keys held
            // are unchanged.
            Some(fetch) => drop(fetch.await),
            // A fetch is under way: wait for it to end. Or none is due: the
            // lock is free.
            None => drop(self.in_flight.lock().await),
        }
    }

    /// Start a fetch of the keys, unless one is under way or one started
    /// less than [`KeyTiming::min_refresh`] ago. It runs in a task of its
    /// own, so a request that times out or is dropped while waiting for it
    /// does not cancel it: the keys still land in the cache.
    fn spawn_refresh(&self) -> Option<JoinHandle<()>> {
        let in_flight = self.in_flight.clone().try_lock_owned().ok()?;
        {
            let mut cache = lock(&self.cache);
            if cache
                .last_attempt
                .is_some_and(|at| at.elapsed() < self.timing.min_refresh)
            {
                return None;
            }
            cache.last_attempt = Some(Instant::now());
        }
        let (fetcher, cache, max_stale) = (
            self.fetcher.clone(),
            self.cache.clone(),
            self.timing.max_stale,
        );
        Some(tokio::spawn(async move {
            let _in_flight = in_flight;
            let fetched = fetcher.fetch().await;
            store(&cache, fetched, &fetcher.issuer, max_stale);
        }))
    }
}

/// Record the outcome of a fetch. A JWKS that was read holds the issuer's
/// keys, even when none is usable: the keys held before are dropped. A fetch
/// that failed leaves them in place.
fn store(
    cache: &Mutex<KeyCache>,
    fetched: Result<Vec<PublishedKey>, String>,
    issuer: &str,
    max_stale: Duration,
) {
    match fetched {
        Ok(keys) => {
            if keys.is_empty() {
                warn!(
                    issuer,
                    "the bearer-token issuer publishes no signing key this registry accepts \
                     (RSA, ECDSA P-256 or P-384, or Ed25519): every token is refused"
                );
            } else {
                info!(
                    issuer,
                    keys = keys.len(),
                    "fetched the bearer-token issuer's signing keys"
                );
            }
            let mut cache = lock(cache);
            cache.keys = Some(keys.into());
            cache.fetched_at = Some(Instant::now());
        }
        Err(error) => match lock(cache).fetched_at.map(|at| at.elapsed()) {
            None => warn!(
                issuer,
                %error,
                "could not fetch the bearer-token issuer's signing keys: queries with a token \
                 are answered 503 until a fetch succeeds"
            ),
            Some(age) if age >= max_stale => error!(
                issuer,
                %error,
                "could not fetch the bearer-token issuer's signing keys, and the keys fetched \
                 before are too old to use: queries with a token are answered 503"
            ),
            Some(_) => warn!(
                issuer,
                %error,
                "could not fetch the bearer-token issuer's signing keys: the keys fetched \
                 before stay in use"
            ),
        },
    }
}

/// The cache's lock. Every write to it is a plain assignment that cannot
/// leave it half-updated, so one poisoned by a panic elsewhere is still
/// consistent and is used as is.
fn lock(cache: &Mutex<KeyCache>) -> MutexGuard<'_, KeyCache> {
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fetches an issuer's keys: from its JWKS URL, or the one its discovery
/// document names.
struct KeyFetcher {
    issuer: String,
    jwks_url: Option<String>,
    discovery_url: String,
    client: reqwest::Client,
}

impl KeyFetcher {
    fn new(auth: &JwtQueryAuth) -> Result<Self, BoxError> {
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(FETCH_TIMEOUT)
            // The documents are fetched from the configured or discovered
            // URL only. A redirect could move the key fetch to another host,
            // or from https to http.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            issuer: auth.issuer.clone(),
            jwks_url: auth.jwks_url.clone(),
            discovery_url: auth.discovery_url(),
            client,
        })
    }

    async fn fetch(&self) -> Result<Vec<PublishedKey>, String> {
        let jwks_url = match &self.jwks_url {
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
        Ok(set
            .keys
            .into_iter()
            .filter_map(|key| serde_json::from_value::<Jwk>(key).ok())
            .filter_map(|jwk| PublishedKey::from_jwk(&jwk))
            .collect())
    }

    /// The `jwks_uri` of the issuer's OpenID Connect discovery document.
    async fn discover_jwks_url(&self) -> Result<String, String> {
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            jwks_uri: String,
        }
        let url = &self.discovery_url;
        let discovery: Discovery = self.get_json(url).await?;
        // OpenID Connect Discovery 1.0 section 4.3: the document names the
        // issuer it was fetched for, exactly, or its keys are not this
        // issuer's to trust.
        if discovery.issuer != self.issuer {
            return Err(format!(
                "{url} is for issuer {:?}, not {:?}",
                discovery.issuer, self.issuer
            ));
        }
        trusted_jwks_uri(&self.issuer, &discovery.jwks_uri)
            .map_err(|e| format!("{url} names a jwks_uri the registry does not fetch: {e}"))?;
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

/// Whether the registry may fetch keys from a discovered `jwks_uri`: the
/// same rules as a configured URL (`https`, `http` only on a loopback host,
/// no credentials), and `https` whenever the issuer is.
fn trusted_jwks_uri(issuer: &str, jwks_uri: &str) -> Result<(), String> {
    let jwks = check_endpoint("jwks_uri", jwks_uri)?;
    if issuer.starts_with("https:") && jwks.scheme() != "https" {
        return Err(format!(
            "jwks_uri must be https for an https issuer (got {jwks_uri:?})"
        ));
    }
    Ok(())
}

/// A key the issuer publishes for signatures, of a type this gate accepts.
fn is_signing_key(jwk: &Jwk) -> bool {
    let for_signing = matches!(
        jwk.common.public_key_use,
        None | Some(PublicKeyUse::Signature)
    );
    let allowed_alg = jwk.common.key_algorithm.is_none_or(|alg| {
        Algorithm::try_from(alg).is_ok_and(|alg| ALLOWED_ALGORITHMS.contains(&alg))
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
/// without a `kid`, or naming one no key has, is matched only to the single
/// key that fits and publishes no `kid` of its own (some issuers publish one
/// key without an id and still name one in their tokens), never by trying
/// each key in turn.
fn select<'k>(
    keys: &'k [PublishedKey],
    kid: Option<&str>,
    alg: Algorithm,
) -> Option<&'k PublishedKey> {
    let fits = || keys.iter().filter(move |key| key.algorithms.contains(&alg));
    match kid {
        Some(kid) => fits()
            .find(|key| key.kid.as_deref() == Some(kid))
            .or_else(|| single(fits().filter(|key| key.kid.is_none()))),
        None => single(fits()),
    }
}

/// The one item of `items`, if there is exactly one.
fn single<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    let only = items.next()?;
    items.next().is_none().then_some(only)
}

/// Whether `jwk` can verify `alg`: the key type and curve match it, and a key
/// that names its algorithm names this one.
fn fits(jwk: &Jwk, alg: Algorithm) -> bool {
    if let Some(key_alg) = jwk.common.key_algorithm
        && Algorithm::try_from(key_alg).ok() != Some(alg)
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
    //! local OpenID Connect issuer the test controls.

    use std::sync::atomic::{AtomicUsize, Ordering};

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
        RSA_PSS_SHA256, RsaEncoding,
    };
    use axum::body::{Body, Bytes, to_bytes};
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
    use crate::http::error::PROBLEM_JSON;
    use crate::storage::adapters::local_storage::LocalStorage;
    use crate::storage::repository::TrustRecordAdminRepository;

    const AUDIENCE: &str = "trust-registry";
    const ENTITY: &str = "did:example:entity";
    const AUTHORITY: &str = "did:example:authority";

    /// How a test key signs.
    enum Signer {
        /// Through jsonwebtoken, from a PKCS#8 key.
        Jwt(EncodingKey),
        /// By hand: jsonwebtoken signs RSA only from a PKCS#1 key, which
        /// aws-lc-rs does not export.
        Rsa(RsaKeyPair, &'static dyn RsaEncoding),
    }

    /// A key the test issuer signs with, and the JWK it publishes for it.
    struct SigningKey {
        alg: Algorithm,
        kid: String,
        signer: Signer,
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
                signer: Signer::Jwt(EncodingKey::from_ed_der(pkcs8.as_ref())),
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
                signer: Signer::Jwt(EncodingKey::from_ec_der(pkcs8.as_ref())),
                jwk: json!({
                    "kty": "EC", "crv": "P-256", "kid": kid, "alg": "ES256",
                    "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
                }),
            }
        }

        /// A 2048-bit RSA key signing with `alg`: `RS256` or `PS256`. Its
        /// JWK names no `alg`, as Keycloak's and Entra's often do not.
        fn rsa(kid: &str, alg: Algorithm) -> Self {
            let padding: &'static dyn RsaEncoding = match alg {
                Algorithm::RS256 => &RSA_PKCS1_SHA256,
                Algorithm::PS256 => &RSA_PSS_SHA256,
                other => panic!("not an RSA test algorithm: {other:?}"),
            };
            let pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("key");
            let public = pair.public_key();
            let jwk = json!({
                "kty": "RSA", "kid": kid, "use": "sig",
                "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
                "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
            });
            Self {
                alg,
                kid: kid.into(),
                signer: Signer::Rsa(pair, padding),
                jwk,
            }
        }

        fn sign_with(&self, header: &Header, claims: &Value) -> String {
            match &self.signer {
                Signer::Jwt(key) => jsonwebtoken::encode(header, claims, key).expect("signs"),
                Signer::Rsa(pair, padding) => {
                    let input = format!(
                        "{}.{}",
                        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header")),
                        URL_SAFE_NO_PAD.encode(claims.to_string()),
                    );
                    let mut signature = vec![0; pair.public_modulus_len()];
                    pair.sign(
                        *padding,
                        &SystemRandom::new(),
                        input.as_bytes(),
                        &mut signature,
                    )
                    .expect("signs");
                    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
                }
            }
        }

        fn sign(&self, claims: &Value) -> String {
            let mut header = Header::new(self.alg);
            header.kid = Some(self.kid.clone());
            self.sign_with(&header, claims)
        }
    }

    /// How the test issuer answers for its JWKS.
    #[derive(Clone)]
    enum Jwks {
        Serve,
        /// The keys, with this status.
        Fail(u16),
        /// A `302` to `/real-jwks`, which serves the keys.
        Redirect,
        /// The keys, padded past [`MAX_DOCUMENT_BYTES`]; streamed with no
        /// `Content-Length` unless `declared`.
        Oversized {
            declared: bool,
        },
        /// The keys, after this long.
        Slow(Duration),
    }

    /// A local OpenID Connect issuer: a discovery document and a JWKS the
    /// test can change, counting the JWKS fetches.
    struct Issuer {
        url: String,
        jwks: Arc<Mutex<Value>>,
        mode: Arc<Mutex<Jwks>>,
        fetches: Arc<AtomicUsize>,
        redirected_fetches: Arc<AtomicUsize>,
    }

    impl Issuer {
        async fn start(keys: &[&SigningKey]) -> Self {
            Self::start_with(
                |url| json!({"issuer": url, "jwks_uri": format!("{url}/jwks")}),
                keys,
            )
            .await
        }

        /// An issuer whose discovery document names `claimed` as its issuer
        /// instead of its own URL.
        async fn start_claiming(claimed: &str, keys: &[&SigningKey]) -> Self {
            let claimed = claimed.to_string();
            Self::start_with(
                move |url| json!({"issuer": claimed, "jwks_uri": format!("{url}/jwks")}),
                keys,
            )
            .await
        }

        /// An issuer whose discovery document is `discovery(its URL)`.
        async fn start_with(discovery: impl FnOnce(&str) -> Value, keys: &[&SigningKey]) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("binds");
            let url = format!("http://{}", listener.local_addr().expect("address"));
            let discovery = discovery(&url);
            let jwks = Arc::new(Mutex::new(Value::Null));
            let mode = Arc::new(Mutex::new(Jwks::Serve));
            let fetches = Arc::new(AtomicUsize::new(0));
            let redirected_fetches = Arc::new(AtomicUsize::new(0));
            let (served, answer, counter) = (jwks.clone(), mode.clone(), fetches.clone());
            let (real_served, real_counter) = (jwks.clone(), redirected_fetches.clone());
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
                        let mode = answer.lock().expect("mode").clone();
                        jwks_answer(mode, jwks).await
                    }),
                )
                .route(
                    "/real-jwks",
                    get(move || async move {
                        real_counter.fetch_add(1, Ordering::SeqCst);
                        Json(real_served.lock().expect("jwks").clone())
                    }),
                );
            tokio::spawn(async move { axum::serve(listener, app).await });
            let issuer = Self {
                url,
                jwks,
                mode,
                fetches,
                redirected_fetches,
            };
            issuer.publish(keys);
            issuer
        }

        fn publish(&self, keys: &[&SigningKey]) {
            let keys: Vec<Value> = keys.iter().map(|k| k.jwk.clone()).collect();
            self.publish_raw(json!({ "keys": keys }));
        }

        fn publish_raw(&self, jwks: Value) {
            *self.jwks.lock().expect("jwks") = jwks;
        }

        fn answer(&self, mode: Jwks) {
            *self.mode.lock().expect("mode") = mode;
        }

        fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }

        fn auth(&self) -> JwtQueryAuth {
            JwtQueryAuth::new(self.url.clone()).with_audience(AUDIENCE)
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

    async fn jwks_answer(mode: Jwks, jwks: Value) -> Response {
        match mode {
            Jwks::Serve => Json(jwks).into_response(),
            Jwks::Fail(status) => {
                (StatusCode::from_u16(status).expect("status"), Json(jwks)).into_response()
            }
            Jwks::Redirect => {
                (StatusCode::FOUND, [(header::LOCATION, "/real-jwks")]).into_response()
            }
            Jwks::Oversized { declared } => {
                let mut padded = jwks;
                padded["padding"] = json!("x".repeat(MAX_DOCUMENT_BYTES));
                let bytes = padded.to_string().into_bytes();
                if declared {
                    bytes.into_response()
                } else {
                    let chunks: Vec<Result<Bytes, std::io::Error>> = bytes
                        .chunks(4096)
                        .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
                        .collect();
                    Body::from_stream(futures::stream::iter(chunks)).into_response()
                }
            }
            Jwks::Slow(delay) => {
                tokio::time::sleep(delay).await;
                Json(jwks).into_response()
            }
        }
    }

    fn now() -> i64 {
        affinidi_time::unix_seconds(affinidi_time::now())
    }

    /// `claims` with `field` set to `value`, or removed when `value` is null.
    fn with_claim(mut claims: Value, field: &str, value: Value) -> Value {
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

    fn config(access: QueryAccess) -> TrustRegistryConfig {
        let mut config = TrustRegistryConfig::embedded("/tmp/tr-query-auth-test");
        config.server_config.query_access = access;
        config.didcomm_config.did_document = Some(json!({"id": "did:web:registry.example"}));
        config
    }

    async fn registry(access: QueryAccess) -> Router {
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
        TrustRegistry::builder(config(access))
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
        content_type: Option<String>,
        retry_after: Option<String>,
        body: Value,
    }

    async fn ask(router: &Router, path: &str, authorization: &[&str]) -> Answer {
        let query = json!({
            "entity_id": ENTITY,
            "authority_id": AUTHORITY,
            "action": "issue",
            "resource": "vc",
        });
        let values: Vec<HeaderValue> = authorization
            .iter()
            .map(|v| HeaderValue::from_str(v).expect("header value"))
            .collect();
        send(router, path, &values, Body::from(query.to_string())).await
    }

    async fn send(
        router: &Router,
        path: &str,
        authorization: &[HeaderValue],
        body: Body,
    ) -> Answer {
        let mut request = axum::http::Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .expect("request");
        for value in authorization {
            request
                .headers_mut()
                .append(header::AUTHORIZATION, value.clone());
        }
        let response = router.clone().oneshot(request).await.expect("responds");
        let text = |name| {
            response
                .headers()
                .get(name)
                .map(|v: &HeaderValue| v.to_str().expect("ascii").to_string())
        };
        let (challenge, content_type, retry_after) = (
            text(header::WWW_AUTHENTICATE),
            text(header::CONTENT_TYPE),
            text(header::RETRY_AFTER),
        );
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Answer {
            status,
            challenge,
            content_type,
            retry_after,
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
        assert_eq!(answer.content_type.as_deref(), Some(PROBLEM_JSON), "{case}");
        assert_eq!(answer.body["title"], "unauthorized", "{case}");
        assert_eq!(answer.body["detail"], UNAUTHORIZED_DETAIL, "{case}");
    }

    /// `503`, with nothing about the records and no challenge.
    fn assert_unavailable(answer: &Answer, case: &str) {
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{case}: {}",
            answer.body
        );
        assert_eq!(answer.body["title"], "service_unavailable", "{case}");
        assert_eq!(answer.body["detail"], UNAVAILABLE_DETAIL, "{case}");
        assert_eq!(answer.content_type.as_deref(), Some(PROBLEM_JSON), "{case}");
        assert_eq!(answer.retry_after.as_deref(), Some("30"), "{case}");
        assert_eq!(answer.challenge, None, "{case}");
        assert!(answer.body.get("authorized").is_none(), "{case}");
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
            assert_eq!(answer.content_type.as_deref(), Some(PROBLEM_JSON), "{path}");
            assert_eq!(answer.challenge, None, "{path}");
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
        let rs = SigningKey::rsa("rs-1", Algorithm::RS256);
        let ps = SigningKey::rsa("ps-1", Algorithm::PS256);
        let issuer = Issuer::start(&[&ed, &ec, &rs, &ps]).await;
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;

        for key in [&ed, &ec, &rs, &ps] {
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
        let token = ed.sign(&with_claim(
            issuer.claims(),
            "aud",
            json!(["other", AUDIENCE]),
        ));
        let answer = ask(&router, "/authorization", &[&format!("bearer {token}")]).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        // `/trust-tasks` passes the gate to its own handler, which answers
        // for its own reason: this registry has no DID to answer as.
        let token = ed.sign(&issuer.claims());
        let answer = ask(&router, "/trust-tasks", &[&bearer(&token)]).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.body);
        assert_eq!(answer.body["title"], "not_found");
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
                assert_eq!(answer.content_type.as_deref(), Some(PROBLEM_JSON), "{path}");
                assert_eq!(answer.body["detail"], UNAUTHORIZED_DETAIL, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn the_gate_answers_before_the_body_is_parsed() {
        let issuer = Issuer::start(&[&SigningKey::ed25519("ed-1")]).await;
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;
        let answer = send(&router, "/authorization", &[], Body::from("{not json")).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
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
                .encode(with_claim(claims.clone(), "sub", json!("someone-else")).to_string());
            parts[1] = &payload;
            parts.join(".")
        };

        let cases: Vec<(&str, String)> = vec![
            (
                "expired",
                ed.sign(&with_claim(claims.clone(), "exp", json!(now() - 600))),
            ),
            (
                "no exp",
                ed.sign(&with_claim(claims.clone(), "exp", Value::Null)),
            ),
            (
                "not yet valid",
                ed.sign(&with_claim(claims.clone(), "nbf", json!(now() + 600))),
            ),
            (
                "another issuer",
                ed.sign(&with_claim(
                    claims.clone(),
                    "iss",
                    json!("https://evil.example"),
                )),
            ),
            (
                "no issuer",
                ed.sign(&with_claim(claims.clone(), "iss", Value::Null)),
            ),
            (
                "another audience",
                ed.sign(&with_claim(claims.clone(), "aud", json!("other-service"))),
            ),
            (
                "no audience",
                ed.sign(&with_claim(claims.clone(), "aud", Value::Null)),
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
        let not_ascii = HeaderValue::from_bytes(b"Bearer \xff").expect("opaque bytes");
        let body = Body::from(json!({"entity_id": ENTITY}).to_string());
        let answer = send(&router, "/authorization", &[not_ascii], body).await;
        assert_token_refused(&answer, "a header that is not ASCII");
        // The control: the same token alone is accepted.
        let answer = ask(&router, "/authorization", &[&bearer(&valid)]).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }

    #[tokio::test]
    async fn each_refusal_names_the_check_that_failed() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let verifier = verifier(issuer.auth(), Duration::from_secs(3600));
        let claims = issuer.claims();
        let hmac = {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some("ed-1".into());
            let secret = EncodingKey::from_secret(b"secret").expect("key");
            jsonwebtoken::encode(&header, &claims, &secret).expect("signs")
        };
        let cases = [
            (
                ed.sign(&with_claim(claims.clone(), "exp", json!(now() - 600))),
                "ExpiredSignature",
            ),
            (
                ed.sign(&with_claim(claims.clone(), "nbf", json!(now() + 600))),
                "ImmatureSignature",
            ),
            (
                ed.sign(&with_claim(
                    claims.clone(),
                    "iss",
                    json!("https://evil.example"),
                )),
                "InvalidIssuer",
            ),
            (
                ed.sign(&with_claim(claims.clone(), "aud", json!("other"))),
                "InvalidAudience",
            ),
            (
                SigningKey::ed25519("ed-1").sign(&claims),
                "InvalidSignature",
            ),
            (hmac, "is not accepted"),
            (SigningKey::ed25519("ed-2").sign(&claims), "matches key id"),
        ];
        for (token, expected) in cases {
            match verifier.verify(&token).await {
                Err(Refusal::Invalid(reason)) => {
                    assert!(reason.contains(expected), "{expected}: {reason}");
                }
                other => panic!("{expected}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn an_issuer_that_fails_is_a_503_not_an_open_door() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        issuer.answer(Jwks::Fail(500));
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;
        let answer = ask(
            &router,
            "/authorization",
            &[&bearer(&ed.sign(&issuer.claims()))],
        )
        .await;
        assert_unavailable(&answer, "the JWKS answers 500");
    }

    #[tokio::test]
    async fn keys_from_a_discovery_document_for_another_issuer_are_not_trusted() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start_claiming("https://someone-else.example", &[&ed]).await;
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;
        let answer = ask(
            &router,
            "/authorization",
            &[&bearer(&ed.sign(&issuer.claims()))],
        )
        .await;
        assert_unavailable(&answer, "discovery names another issuer");
        assert_eq!(issuer.fetches(), 0, "the JWKS is never fetched");
    }

    #[tokio::test]
    async fn a_discovered_jwks_uri_with_credentials_is_not_fetched() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start_with(
            |url| {
                let jwks = url.replace("http://", "http://user:secret@");
                json!({"issuer": url, "jwks_uri": format!("{jwks}/jwks")})
            },
            &[&ed],
        )
        .await;
        let router = registry(QueryAccess::BearerJwt(issuer.auth())).await;
        let answer = ask(
            &router,
            "/authorization",
            &[&bearer(&ed.sign(&issuer.claims()))],
        )
        .await;
        assert_unavailable(&answer, "jwks_uri with credentials");
        assert_eq!(issuer.fetches(), 0);
    }

    #[test]
    fn an_https_issuer_cannot_send_the_key_fetch_to_http() {
        let https = "https://login.example.com";
        assert!(trusted_jwks_uri(https, "https://keys.example.com/jwks").is_ok());
        assert!(trusted_jwks_uri(https, "http://localhost/jwks").is_err());
        assert!(trusted_jwks_uri(https, "http://keys.example.com/jwks").is_err());
        assert!(trusted_jwks_uri(https, "https://u:p@keys.example.com/jwks").is_err());
        // A local issuer, for development, may use a local http one.
        assert!(trusted_jwks_uri("http://localhost:8080", "http://localhost:8080/jwks").is_ok());
    }

    #[tokio::test]
    async fn a_configured_jwks_url_is_used_without_discovery() {
        let ed = SigningKey::ed25519("ed-1");
        // Discovery would name another issuer, so only the JWKS URL can work.
        let issuer = Issuer::start_claiming("https://someone-else.example", &[&ed]).await;
        let auth = issuer.auth().with_jwks_url(format!("{}/jwks", issuer.url));
        let router = registry(QueryAccess::BearerJwt(auth)).await;
        let answer = ask(
            &router,
            "/authorization",
            &[&bearer(&ed.sign(&issuer.claims()))],
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }

    #[tokio::test]
    async fn a_bearer_setting_a_host_builds_is_checked_at_build() {
        for auth in [
            JwtQueryAuth::new("http://login.example.com").with_audience(AUDIENCE),
            JwtQueryAuth::new("https://login.example.com")
                .with_audience(AUDIENCE)
                .with_jwks_url("http://keys.example.com"),
            JwtQueryAuth::new("https://login.example.com").with_audience(" "),
            JwtQueryAuth::new("https://login.example.com").with_audience("trust-registry "),
            JwtQueryAuth::new(" https://login.example.com").with_audience(AUDIENCE),
            JwtQueryAuth::new("https://login.example.com"),
        ] {
            let built = TrustRegistry::builder(config(QueryAccess::BearerJwt(auth.clone())))
                .repository(Arc::new(LocalStorage::new()))
                .capability_store(Box::new(MemoryCapabilityStore::default()))
                .build()
                .await;
            assert!(built.is_err(), "{auth:?}");
        }
    }

    fn verifier(auth: JwtQueryAuth, min_refresh: Duration) -> JwtVerifier {
        verifier_timed(
            auth,
            KeyTiming {
                min_refresh,
                ..KeyTiming::default()
            },
        )
    }

    fn verifier_timed(auth: JwtQueryAuth, timing: KeyTiming) -> JwtVerifier {
        JwtVerifier::new(auth, timing).expect("client")
    }

    /// Keys that are due for a fetch on every use, may be fetched as often
    /// as asked, and are used for `max_stale`.
    fn always_due(max_stale: Duration) -> KeyTiming {
        KeyTiming {
            max_age: Duration::ZERO,
            max_stale,
            min_refresh: Duration::ZERO,
        }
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
    async fn a_withdrawn_key_is_refused_once_the_keys_are_fetched_again() {
        let old = SigningKey::ed25519("old");
        let new = SigningKey::ed25519("new");
        let issuer = Issuer::start(&[&old]).await;
        let verifier = verifier_timed(issuer.auth(), always_due(KEY_MAX_STALE));
        verifier.keys.refresh().await;
        issuer.publish(&[&new]);

        // Answered from the keys held while they are fetched again.
        let token = old.sign(&issuer.claims());
        assert_eq!(verifier.verify(&token).await, Ok(()));
        verifier.keys.refresh().await;
        match verifier.verify(&token).await {
            Err(Refusal::Invalid(reason)) => assert!(reason.contains("matches key id"), "{reason}"),
            other => panic!("{other:?}"),
        }
        assert!(issuer.fetches() >= 2);
    }

    #[tokio::test]
    async fn an_issuer_outage_keeps_the_last_keys_for_a_while() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let verifier = verifier_timed(issuer.auth(), always_due(KEY_MAX_STALE));
        verifier.keys.refresh().await;
        issuer.answer(Jwks::Fail(500));

        assert_eq!(verifier.verify(&ed.sign(&issuer.claims())).await, Ok(()));
        // A key the registry does not hold is refused, not "unavailable":
        // the keys are known, just old.
        let unknown = SigningKey::ed25519("ed-2").sign(&issuer.claims());
        assert!(matches!(
            verifier.verify(&unknown).await,
            Err(Refusal::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn keys_too_old_to_use_are_unavailable_not_trusted() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let verifier = verifier_timed(issuer.auth(), always_due(Duration::ZERO));
        verifier.keys.refresh().await;
        issuer.answer(Jwks::Fail(500));
        assert_eq!(
            verifier.verify(&ed.sign(&issuer.claims())).await,
            Err(Refusal::KeysUnavailable)
        );
    }

    #[tokio::test]
    async fn a_failing_issuer_is_asked_once_per_min_refresh_and_used_when_back() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        issuer.answer(Jwks::Fail(500));
        let verifier = verifier(issuer.auth(), Duration::from_secs(3600));
        let token = ed.sign(&issuer.claims());
        for _ in 0..5 {
            assert_eq!(verifier.verify(&token).await, Err(Refusal::KeysUnavailable));
        }
        assert_eq!(issuer.fetches(), 1);

        let verifier = verifier_timed(issuer.auth(), always_due(KEY_MAX_STALE));
        assert_eq!(verifier.verify(&token).await, Err(Refusal::KeysUnavailable));
        issuer.answer(Jwks::Serve);
        assert_eq!(verifier.verify(&token).await, Ok(()));
    }

    #[tokio::test]
    async fn a_key_document_that_is_redirected_failing_or_too_large_is_not_used() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let token = ed.sign(&issuer.claims());
        for mode in [
            Jwks::Redirect,
            Jwks::Fail(404),
            Jwks::Oversized { declared: true },
            Jwks::Oversized { declared: false },
        ] {
            issuer.answer(mode);
            let verifier = verifier(issuer.auth(), Duration::ZERO);
            assert_eq!(verifier.verify(&token).await, Err(Refusal::KeysUnavailable));
        }
        assert_eq!(issuer.redirected_fetches.load(Ordering::SeqCst), 0);
        // The control: the same issuer, answering normally.
        issuer.answer(Jwks::Serve);
        let verifier = verifier(issuer.auth(), Duration::ZERO);
        assert_eq!(verifier.verify(&token).await, Ok(()));
    }

    #[tokio::test]
    async fn a_fetch_outlives_the_request_that_started_it_and_is_shared() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        issuer.answer(Jwks::Slow(Duration::from_millis(300)));
        let verifier = verifier(issuer.auth(), Duration::from_secs(3600));
        let token = ed.sign(&issuer.claims());

        // A request that gives up while the keys are fetched.
        let gave_up =
            tokio::time::timeout(Duration::from_millis(20), verifier.verify(&token)).await;
        assert!(gave_up.is_err(), "the fetch is slower than the request");
        // Two more, at once, wait for that fetch rather than starting one.
        let (a, b) = tokio::join!(verifier.verify(&token), verifier.verify(&token));
        assert_eq!((a, b), (Ok(()), Ok(())));
        assert_eq!(issuer.fetches(), 1);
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
        let no_kid = first.sign_with(&Header::new(Algorithm::EdDSA), &issuer.claims());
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

    #[tokio::test]
    async fn keys_that_cannot_sign_are_not_trusted_and_do_not_spoil_the_set() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[]).await;
        let token = ed.sign(&issuer.claims());

        // Only an encryption key: the issuer has no key to accept tokens with.
        issuer.publish_raw(json!({"keys": [with_claim(ed.jwk.clone(), "use", json!("enc"))]}));
        let enc_only = verifier(issuer.auth(), Duration::ZERO);
        assert!(matches!(
            enc_only.verify(&token).await,
            Err(Refusal::Invalid(_))
        ));

        // A key of an unknown type next to a good one.
        issuer.publish_raw(json!({"keys": [{"kty": "XYZ", "kid": "odd"}, ed.jwk.clone()]}));
        let mixed = verifier(issuer.auth(), Duration::ZERO);
        assert_eq!(mixed.verify(&token).await, Ok(()));
    }

    fn parse(jwk: Value) -> Jwk {
        serde_json::from_value(jwk).expect("a JWK")
    }

    #[test]
    fn only_asymmetric_signing_keys_are_kept() {
        let ed = SigningKey::ed25519("ed").jwk;
        assert!(is_signing_key(&parse(ed.clone())));
        assert!(!is_signing_key(&parse(
            json!({"kty": "oct", "k": "c2VjcmV0", "kid": "h"})
        )));
        assert!(!is_signing_key(&parse(with_claim(
            ed.clone(),
            "use",
            json!("enc")
        ))));
        assert!(!is_signing_key(&parse(with_claim(
            ed,
            "alg",
            json!("HS256")
        ))));
    }

    #[test]
    fn a_key_fits_only_its_own_algorithm_and_curve() {
        let ed = parse(SigningKey::ed25519("ed").jwk);
        let ec = parse(SigningKey::p256("ec").jwk);
        // The curve alone decides for an EC key that names no algorithm.
        let ec_any = parse(with_claim(SigningKey::p256("ec").jwk, "alg", Value::Null));
        let p384 = parse(with_claim(
            with_claim(SigningKey::p256("ec").jwk, "alg", Value::Null),
            "crv",
            json!("P-384"),
        ));
        let x25519 = parse(with_claim(
            SigningKey::ed25519("x").jwk,
            "crv",
            json!("X25519"),
        ));
        let rsa = parse(SigningKey::rsa("rs", Algorithm::RS256).jwk);
        let rsa_rs256 = parse(with_claim(rsa_jwk(), "alg", json!("RS256")));

        assert!(fits(&ed, Algorithm::EdDSA));
        assert!(!fits(&ed, Algorithm::ES256));
        assert!(fits(&ec, Algorithm::ES256));
        assert!(!fits(&ec, Algorithm::RS256));
        assert!(fits(&ec_any, Algorithm::ES256));
        assert!(!fits(&ec_any, Algorithm::ES384));
        assert!(fits(&p384, Algorithm::ES384));
        assert!(!fits(&p384, Algorithm::ES256));
        assert!(!fits(&x25519, Algorithm::EdDSA));
        assert!(fits(&rsa, Algorithm::RS256));
        assert!(fits(&rsa, Algorithm::PS512));
        assert!(!fits(&rsa, Algorithm::ES256));
        // A key that names its algorithm verifies that one only.
        assert!(fits(&rsa_rs256, Algorithm::RS256));
        assert!(!fits(&rsa_rs256, Algorithm::PS256));
    }

    fn rsa_jwk() -> Value {
        SigningKey::rsa("rs", Algorithm::RS256).jwk
    }

    #[test]
    fn a_key_id_selects_its_own_key() {
        let keys: Vec<PublishedKey> = ["a", "b"]
            .into_iter()
            .map(|kid| {
                PublishedKey::from_jwk(&parse(SigningKey::ed25519(kid).jwk)).expect("usable")
            })
            .collect();
        for kid in ["a", "b"] {
            let key = select(&keys, Some(kid), Algorithm::EdDSA).expect("selected");
            assert_eq!(key.kid.as_deref(), Some(kid));
        }
        assert!(select(&keys, Some("c"), Algorithm::EdDSA).is_none());
        assert!(select(&keys, Some("a"), Algorithm::ES256).is_none());
        assert!(select(&keys, None, Algorithm::EdDSA).is_none(), "two fit");
    }

    #[test]
    fn a_key_id_falls_back_only_to_a_single_key_without_one() {
        let unnamed = || {
            let mut jwk = SigningKey::ed25519("x").jwk;
            jwk.as_object_mut().expect("object").remove("kid");
            PublishedKey::from_jwk(&parse(jwk)).expect("usable")
        };
        let named =
            || PublishedKey::from_jwk(&parse(SigningKey::ed25519("a").jwk)).expect("usable");

        let keys = vec![unnamed()];
        assert!(select(&keys, Some("1"), Algorithm::EdDSA).is_some());
        assert!(select(&keys, Some("1"), Algorithm::ES256).is_none());
        // A named key still wins, and its id is not borrowed by another.
        let keys = vec![named(), unnamed()];
        let key = select(&keys, Some("a"), Algorithm::EdDSA).expect("selected");
        assert_eq!(key.kid.as_deref(), Some("a"));
        assert!(select(&keys, Some("b"), Algorithm::EdDSA).is_some_and(|k| k.kid.is_none()));
        // Two unnamed keys: no guessing.
        let keys = vec![unnamed(), unnamed()];
        assert!(select(&keys, Some("1"), Algorithm::EdDSA).is_none());
    }

    #[tokio::test]
    async fn a_token_of_another_type_is_refused() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let verifier = verifier(issuer.auth(), Duration::ZERO);
        let typed = |typ: &str| {
            let mut header = Header::new(Algorithm::EdDSA);
            header.kid = Some("ed-1".into());
            header.typ = Some(typ.into());
            ed.sign_with(&header, &issuer.claims())
        };
        for typ in ["JWT", "at+jwt", "application/at+JWT"] {
            assert_eq!(verifier.verify(&typed(typ)).await, Ok(()), "{typ}");
        }
        for typ in ["logout+jwt", "dpop+jwt", "secevent+jwt"] {
            assert!(
                matches!(verifier.verify(&typed(typ)).await, Err(Refusal::Invalid(_))),
                "{typ}"
            );
        }
    }

    #[tokio::test]
    async fn a_made_up_key_id_does_not_wait_on_a_fetch_under_way() {
        let ed = SigningKey::ed25519("ed-1");
        let issuer = Issuer::start(&[&ed]).await;
        let verifier = verifier(issuer.auth(), Duration::ZERO);
        assert_eq!(verifier.verify(&ed.sign(&issuer.claims())).await, Ok(()));

        issuer.answer(Jwks::Slow(Duration::from_secs(2)));
        let made_up = SigningKey::ed25519("made-up").sign(&issuer.claims());
        // The first starts a fetch and waits for it; while it runs, the next
        // is answered at once from the keys held.
        let first = verifier.verify(&made_up);
        let second = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            tokio::time::timeout(Duration::from_millis(500), verifier.verify(&made_up)).await
        };
        let (_, second) = tokio::join!(first, second);
        assert!(
            matches!(second, Ok(Err(Refusal::Invalid(_)))),
            "answered without waiting: {second:?}"
        );
    }
}
