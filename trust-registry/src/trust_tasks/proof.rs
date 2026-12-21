//! Data Integrity proof verification for the Trust Tasks that need a proof.
//!
//! Which tasks need one is the registry's policy, in
//! [`descriptor`](crate::trust_tasks::descriptor): every write (record put and
//! delete, `registry/did/rotate`, capability enable and disable, and the
//! capabilities' write tasks) and `registry/record/query`. This module
//! performs the cryptographic step — verifying the Data Integrity proof
//! against the issuer's resolved key — so a forged or tampered document is
//! rejected, not merely a proofless one. A document with no proof, or with no
//! in-band `issuer` for the proof to be bound to, is refused outright rather
//! than left to the verifier.
//!
//! Verification is backed by [`trust_tasks_proof`]'s Affinidi verifier over a
//! DID-resolver cache of its own ([`build_verifier`]); `did:key` issuers verify
//! offline, `did:web` / `did:webvh` issuers resolve through the cache.
//!
//! A registry write is an operational message (VTI-KEY-084, VTI-KEY-106): it
//! is signed with the writer's `operational` key, carries the proof purpose
//! `authentication`, and the key must be listed under `authentication` in the
//! writer's DID document. [`AuthenticationKeyResolver`] enforces the last part,
//! so a key the writer lists only under `assertionMethod` cannot sign a write.

use std::sync::Arc;

use affinidi_tdk::data_integrity::{DataIntegrityError, ResolvedKey};
use affinidi_tdk::did_common::Document;
use affinidi_tdk::did_common::verification_method::VerificationRelationship;
use affinidi_tdk::did_resolver::DIDCacheClient;
use async_trait::async_trait;
use serde_json::Value;
use trust_tasks_proof::affinidi::{
    CachedDidResolver, ProofPurpose, ProofPurposeResolver, Verifier,
};
use trust_tasks_rs::{DynProofVerifier, RejectReason, TrustTask, erase_verifier};

use crate::trust_tasks::descriptor::descriptor;
use crate::trust_tasks::scid_floors::ScidFloors;

/// The only `proofPurpose` a registry write may carry (VTI-KEY-106).
pub const WRITE_PROOF_PURPOSE: &str = "authentication";

/// Is `vm` one of the methods `doc` lists under `authentication`, by absolute
/// DID URL or relative fragment, referenced or embedded?
pub fn is_authentication_method(doc: &Document, vm: &str) -> bool {
    let fragment = vm.find('#').map(|i| &vm[i..]);
    let refers = |id: &str| id == vm || fragment.is_some_and(|f| id == f);
    doc.authentication
        .iter()
        .any(|relationship| match relationship {
            VerificationRelationship::Reference(id) => refers(id),
            VerificationRelationship::VerificationMethod(method) => refers(method.id.as_str()),
            _ => false,
        })
}

/// Resolves a proof's verification method only when the controlling DID
/// document lists it under `authentication`, whatever `proofPurpose` the proof
/// declares, through [`CachedDidResolver`] (which also requires the method's
/// controller to be the DID that names it).
///
/// A resolution that failed transiently ([`classify_resolver_error`]) is
/// reported as [`RESOLUTION_UNAVAILABLE`], which [`verify_proof`] answers
/// `unavailable` (retryable) rather than `proofInvalid`.
pub struct AuthenticationKeyResolver {
    keys: Arc<dyn ProofPurposeResolver>,
}

impl AuthenticationKeyResolver {
    pub fn new(client: Arc<DIDCacheClient>) -> Self {
        Self::over(Arc::new(CachedDidResolver::new(client)))
    }

    /// Over any resolver that reports its failures as [`CachedDidResolver`]
    /// does.
    fn over(keys: Arc<dyn ProofPurposeResolver>) -> Self {
        Self { keys }
    }
}

#[async_trait]
impl ProofPurposeResolver for AuthenticationKeyResolver {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        _purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        // Every key, ML-DSA included, and every DID method resolves through
        // the resolver cache. An ML-DSA `did:key` or `did:peer` resolves there
        // with affinidi-did-resolver-cache-sdk 0.10.4's `ml-dsa` feature, and
        // trust-tasks-proof 0.46.1's `CachedDidResolver` (with its `ml-dsa`
        // feature) maps the ML-DSA Multikeys and AKP JWKs to their key types.
        //
        // The resolved key fixes the parameter set; the verifier then refuses
        // a cryptosuite that does not match it: ML-DSA-44 verifies only
        // `mldsa44-*`, ML-DSA-65 only `mldsa65-*`, ML-DSA-87 only
        // `mldsa87-jcs-2024`. Before any resolver sees a proof, [`Verifier`]
        // bounds its `proofValue` by the suite's encoding: `mldsa44-*` base64url
        // (`u`, as W3C Quantum-Resistant Cryptosuites v1.0 and
        // affinidi-data-integrity >= 0.10.2 sign it) or base58btc (`z`, as
        // affinidi-data-integrity <= 0.10.1 signed it), `mldsa65-*` only `u`,
        // and `mldsa87-jcs-2024` only `z`.
        self.keys
            .resolve_vm_for_purpose(vm, ProofPurpose::Authentication)
            .await
            .map_err(|error| match &error {
                DataIntegrityError::Resolver(message)
                    if classify_resolver_error(message) == ResolutionFailure::Transient =>
                {
                    // Debug formatting: `vm` is the sender's, and the resolver's
                    // message may quote it, so control characters are escaped
                    // rather than written into the log (CWE-117).
                    tracing::warn!(
                        verification_method = ?vm,
                        reason = ?message,
                        "resolving a Trust Task proof's verification method failed \
                         transiently; answering unavailable so the sender retries"
                    );
                    DataIntegrityError::Resolver(RESOLUTION_UNAVAILABLE.to_string())
                }
                _ => error,
            })
    }
}

/// What [`AuthenticationKeyResolver`] reports in place of a resolution that
/// failed transiently. [`verify_proof`] answers it `unavailable` (retryable):
/// nothing is known to be wrong with the proof.
///
/// A fixed string, compared exactly, so a resolver message carrying text the
/// sender chose (a DID, a URL) cannot pass for it.
pub const RESOLUTION_UNAVAILABLE: &str =
    "resolving the issuer's DID failed transiently; the proof could not be verified now";

/// Whether a failed DID resolution may succeed if tried again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionFailure {
    /// It may pass: a timeout, no response, a connection or DNS failure, an
    /// upstream 5xx / 408 / 429, or the resolver cache itself unavailable.
    Transient,
    /// A definitive answer: the DID is not found or deactivated, its method is
    /// unsupported, it is malformed, its host is refused by the host policy,
    /// the key is not authorised, or anything not known to be transient.
    Definitive,
}

/// What [`CachedDidResolver`] (trust-tasks-proof 0.39) reports when a
/// resolution misses its deadline.
const CACHED_RESOLVER_TIMEOUT: &str =
    "resolving the verificationMethod's DID did not finish in time";
/// The prefix [`CachedDidResolver`] puts before the resolver cache's own
/// error (`DIDCacheError`'s `Display`).
const CACHED_RESOLVER_RESOLVE: &str = "resolve the verificationMethod's DID: ";

/// Classify the message of a [`DataIntegrityError::Resolver`] from
/// [`CachedDidResolver`].
///
/// trust-tasks-proof stringifies the resolver cache's typed `DIDCacheError`
/// (and its own deadline) into that one variant, so this reads the `Display`
/// forms of trust-tasks-proof 0.39 and affinidi-did-resolver-cache-sdk 0.8 /
/// affinidi-did-resolver-traits 0.1. It matches conservatively: only the
/// forms known to be transient are; anything else, including a form a later
/// release introduces, is definitive (`proofInvalid`, as before).
///
/// Known misclassifications, all toward retryable (the sender retries, and
/// the same answer comes back until it gives up):
/// - a `NetworkFetch` with no status covers a failure *after* the host
///   answered as well as no response: a did:web body that cannot be read, or
///   a did:webvh log served with 200 that cannot be decoded, is reported the
///   same way as a DNS failure, so it is transient;
/// - a client in network mode receives every cache-server error, a definitive
///   one included (not found, deactivated), as a `Transport error` string, so
///   it is transient. The registry builds its verifier's client in local mode.
///
/// TODO(#302 follow-up, upstream): ask trust-tasks-proof for a typed
/// resolver error (e.g. a `DataIntegrityError` variant or a source carrying
/// the `DIDCacheError` / `NetworkFetchError`, or an `is_transient()`), so this
/// stops depending on message text. The unit tests below pin each form.
pub fn classify_resolver_error(message: &str) -> ResolutionFailure {
    use ResolutionFailure::{Definitive, Transient};

    if message == CACHED_RESOLVER_TIMEOUT {
        return Transient;
    }
    let Some(cache) = message.strip_prefix(CACHED_RESOLVER_RESOLVE) else {
        // The host policy, the document checks, the key decoding: all about
        // the DID or its document, none about reaching it.
        return Definitive;
    };
    // `DIDCacheError::NetworkTimeout`, `TransportError` (network mode: the
    // cache server unreachable or its connection lost) and `ConfigError` (the
    // resolver cache itself unusable): none says anything about the proof.
    if cache == "Network timeout"
        || cache.starts_with("Transport error: ")
        || cache.starts_with("Config error: ")
    {
        return Transient;
    }
    // `DIDCacheError::NetworkFetch(NetworkFetchError)`.
    if cache.starts_with("DID host ") {
        if cache.ends_with("rate-limited resolution (HTTP 429)") {
            return Transient;
        }
        // "DID host [<url> ]answered HTTP <status>": the last occurrence is
        // the one the error formats, whatever the URL holds.
        return match cache
            .rsplit_once("answered HTTP ")
            .and_then(|(_, status)| status.parse::<u16>().ok())
        {
            Some(status) if status >= 500 || status == 408 || status == 429 => Transient,
            // 404, 410, 403, …: the host answered about the DID.
            _ => Definitive,
        };
    }
    // A fetch that got no response at all: DNS, connect, TLS, reset.
    if cache.starts_with("network fetch failed: ")
        || (cache.starts_with("fetching ") && cache.contains(" failed: "))
    {
        return Transient;
    }
    // `DIDError` (not found, deactivated, malformed, a log that does not
    // verify), `UnsupportedMethod`, `ParsingError`.
    Definitive
}

/// Whether `slug` is one of the registry's own tasks that changes the
/// registry, and so needs a verifiable proof from an admin: the writes in
/// [`descriptor::DESCRIPTORS`](crate::trust_tasks::descriptor::DESCRIPTORS).
///
/// A capability's write tasks are not described there: the
/// [`CapabilitySet`](crate::capabilities::CapabilitySet) classifies them
/// ([`CapabilitySet::is_write`](crate::capabilities::CapabilitySet::is_write)),
/// and the [`TaskHandler`](crate::trust_tasks::TaskHandler) consults both.
pub fn is_write_slug(slug: &str) -> bool {
    descriptor(slug).is_some_and(|d| d.is_write())
}

/// Slugs a caller may only use with a proof bound to its sender, under the
/// same rules as a write: the writes, plus `registry/record/query`, whose
/// answers carry whole records (context included) rather than the yes/no of
/// the public TRQP queries. Derived from
/// [`descriptor::DESCRIPTORS`](crate::trust_tasks::descriptor::DESCRIPTORS).
pub fn requires_proof(slug: &str) -> bool {
    descriptor(slug).is_some_and(|d| d.requires_proof())
}

/// Why a write signed by a non-`did:key` issuer could not be verified while
/// the DID resolver is unavailable. [`verify_proof`] answers it `unavailable`
/// (retryable), not `proofInvalid`: nothing is wrong with the proof.
pub const RESOLVER_UNAVAILABLE: &str =
    "the DID resolver is unavailable, so only did:key issuers can be verified";

/// First delay before rebuilding a DID resolver that could not be built.
const RESOLVER_RETRY_INITIAL: std::time::Duration = std::time::Duration::from_secs(1);
/// Longest delay between attempts to rebuild the DID resolver.
const RESOLVER_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(60);

/// The registry's write-proof verifier: the DID-resolver-backed one, or, while
/// the resolver cannot be built, a `did:key`-only stand-in that a background
/// task replaces as soon as the resolver builds.
///
/// While degraded, a proof whose verification method is not a `did:key` is
/// refused as [`RESOLVER_UNAVAILABLE`] (answered `unavailable`, so a client
/// retries) rather than reported invalid.
pub struct RegistryVerifier {
    resolving: std::sync::RwLock<Option<Arc<dyn DynProofVerifier>>>,
    did_key: Arc<dyn DynProofVerifier>,
}

impl RegistryVerifier {
    fn degraded() -> Self {
        Self {
            resolving: std::sync::RwLock::new(None),
            did_key: erase_verifier(Verifier::for_did_key()),
        }
    }

    fn resolving(verifier: Arc<dyn DynProofVerifier>) -> Self {
        let this = Self::degraded();
        this.install(verifier);
        this
    }

    fn install(&self, verifier: Arc<dyn DynProofVerifier>) {
        *self
            .resolving
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(verifier);
    }

    fn current(&self) -> Option<Arc<dyn DynProofVerifier>> {
        self.resolving
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl DynProofVerifier for RegistryVerifier {
    async fn verify_json(
        &self,
        doc: &TrustTask<Value>,
    ) -> Result<(), trust_tasks_rs::VerificationError> {
        if let Some(verifier) = self.current() {
            return verifier.verify_json(doc).await;
        }
        let did_key = doc.proof.as_ref().is_some_and(|proofs| {
            proofs
                .iter()
                .all(|proof| proof.verification_method.starts_with("did:key:"))
        });
        if did_key {
            self.did_key.verify_json(doc).await
        } else {
            Err(trust_tasks_rs::VerificationError::Other(
                RESOLVER_UNAVAILABLE.to_string(),
            ))
        }
    }
}

/// Build the resolver cache the verifier resolves through. With `floors`, the
/// admins' stored did:scid version floors are seeded into it before it
/// resolves anything, and kept up to date until `shutdown`.
async fn resolver_client(
    floors: Option<&ScidFloors>,
    shutdown: &tokio_util::sync::CancellationToken,
) -> Result<DIDCacheClient, String> {
    use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;

    let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .map_err(|e| e.to_string())?;
    if let Some(floors) = floors.filter(|floors| !floors.is_empty()) {
        let seeded = floors.seed(&client);
        let _writer = floors.persist(&client, shutdown.clone());
        tracing::info!(
            seeded,
            path = %floors.path().display(),
            "did:scid admin version floors seeded"
        );
    }
    Ok(client)
}

/// Build the resolver-backed verifier, accepting only keys the signer lists
/// under `authentication`.
async fn resolver_verifier_with(
    floors: Option<ScidFloors>,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<Arc<dyn DynProofVerifier>, String> {
    let client = resolver_client(floors.as_ref(), &shutdown).await?;
    let resolver = Arc::new(AuthenticationKeyResolver::new(Arc::new(client)));
    Ok(erase_verifier(Verifier::with_resolver(resolver)))
}

/// Build the Data Integrity proof verifier, backed by the Affinidi
/// DID-resolver cache and accepting only keys the signer lists under
/// `authentication`.
///
/// If the resolver cannot be built, start with a `did:key`-only verifier
/// (`did:key` resolves offline, and its only key is by construction its
/// authentication key), report it on `health`, and keep rebuilding the
/// resolver in the background with backoff until it builds or `shutdown` is
/// cancelled; the full verifier is swapped in the moment it does.
///
/// This verifier builds its own resolver cache; it does not share the one the
/// DIDComm stack holds. It keeps no did:scid version floors across a restart:
/// a registry with did:scid admins uses [`build_verifier_with_floors`].
pub async fn build_verifier(
    health: &Arc<crate::health::RegistryHealth>,
    shutdown: &tokio_util::sync::CancellationToken,
) -> Arc<dyn DynProofVerifier> {
    let writer_shutdown = shutdown.clone();
    build_verifier_with(
        move || resolver_verifier_with(None, writer_shutdown.clone()),
        health,
        shutdown,
    )
    .await
}

/// [`build_verifier`], with the admins' did:scid version floors kept across a
/// restart: `floors` are seeded into the resolver before it verifies anything,
/// and each newer version or new source the resolver verifies for an admin's
/// did:scid is written back to the floor file (see [`ScidFloors`]). Without
/// them, after a restart an admin's former host could serve the log from
/// before a key rotation, and the rotated-out key would sign writes again.
pub async fn build_verifier_with_floors(
    health: &Arc<crate::health::RegistryHealth>,
    shutdown: &tokio_util::sync::CancellationToken,
    floors: ScidFloors,
) -> Arc<dyn DynProofVerifier> {
    let writer_shutdown = shutdown.clone();
    build_verifier_with(
        move || resolver_verifier_with(Some(floors.clone()), writer_shutdown.clone()),
        health,
        shutdown,
    )
    .await
}

async fn build_verifier_with<F, Fut>(
    mut build: F,
    health: &Arc<crate::health::RegistryHealth>,
    shutdown: &tokio_util::sync::CancellationToken,
) -> Arc<dyn DynProofVerifier>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<Arc<dyn DynProofVerifier>, String>> + Send,
{
    match build().await {
        Ok(verifier) => {
            health.set_verifier_did_key_only(false);
            Arc::new(RegistryVerifier::resolving(verifier))
        }
        Err(e) => {
            tracing::error!(
                "DID resolver cache unavailable ({e}); Trust Task proof verification is \
                 limited to did:key issuers until it can be built (retrying in the background)"
            );
            health.set_verifier_did_key_only(true);
            let verifier = Arc::new(RegistryVerifier::degraded());
            let target = verifier.clone();
            let health = health.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                let mut delay = RESOLVER_RETRY_INITIAL;
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(delay) => {}
                    }
                    match build().await {
                        Ok(resolving) => {
                            target.install(resolving);
                            health.set_verifier_did_key_only(false);
                            tracing::info!(
                                "DID resolver cache built; Trust Task proof verification \
                                 covers every supported DID method again"
                            );
                            return;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "DID resolver cache still unavailable ({e}); retrying in {delay:?}"
                            );
                            delay = (delay * 2).min(RESOLVER_RETRY_MAX);
                        }
                    }
                }
            });
            verifier
        }
    }
}

/// Cryptographically verify the Data Integrity proof on a document that needs
/// one: a write, or a `registry/record/query` ([`requires_proof`]).
///
/// Public reads pass through unchanged. Such a document must carry a proof
/// ([`RejectReason::ProofRequired`]) and an in-band `issuer` the proof is bound
/// to ([`RejectReason::MalformedRequest`]); both are refused here as well as by
/// [`TaskHandler::authorize_write`](crate::trust_tasks::TaskHandler::authorize_write),
/// so this check is safe to call on its own. A present proof that fails
/// verification is [`RejectReason::ProofInvalid`].
///
/// It is one of the registry's own ([`requires_proof`]) or, given the
/// `capabilities` being served, a capability's write task. Pass the capability
/// set whenever capabilities are served; without it their writes pass through
/// unverified.
pub async fn verify_write_proof(
    verifier: &Arc<dyn DynProofVerifier>,
    capabilities: Option<&crate::capabilities::CapabilitySet>,
    doc: &TrustTask<Value>,
) -> Result<(), RejectReason> {
    let slug = doc.type_uri.slug();
    if !requires_proof(slug) && !capabilities.is_some_and(|c| c.is_write(slug)) {
        return Ok(());
    }
    verify_proof(verifier, doc).await
}

/// [`verify_write_proof`] for a document the caller has already classified as
/// a write, whatever its slug: a capability's write tasks are not in
/// [`is_write_slug`], so this check does not consult it.
pub async fn verify_proof(
    verifier: &Arc<dyn DynProofVerifier>,
    doc: &TrustTask<Value>,
) -> Result<(), RejectReason> {
    if doc.proof.is_none() {
        return Err(RejectReason::ProofRequired);
    }
    if doc.issuer.is_none() {
        return Err(RejectReason::MalformedRequest {
            reason: "a write must name its issuer".to_string(),
        });
    }
    verifier.verify_json(doc).await.map_err(|e| match e {
        trust_tasks_rs::VerificationError::Other(reason) if is_unavailable(&reason) => {
            RejectReason::Unavailable { retry_after: None }
        }
        e => RejectReason::ProofInvalid {
            reason: e.to_string(),
        },
    })?;
    // Which suites writers sign with (an ML-DSA one is post-quantum); the
    // verification method is public, a DID URL.
    for proof in doc.proof.iter().flatten() {
        tracing::info!(
            task = doc.type_uri.slug(),
            cryptosuite = %proof.cryptosuite,
            verification_method = %proof.verification_method,
            "Trust Task proof verified"
        );
    }
    Ok(())
}

/// Whether a verifier's `Other` reason says the proof could not be checked
/// now, rather than that it is wrong: the degraded verifier's
/// [`RESOLVER_UNAVAILABLE`], or [`RESOLUTION_UNAVAILABLE`] as the Affinidi
/// verifier reports it (a `DataIntegrityError::Resolver`, displayed).
fn is_unavailable(reason: &str) -> bool {
    reason == RESOLVER_UNAVAILABLE
        || reason == DataIntegrityError::Resolver(RESOLUTION_UNAVAILABLE.to_string()).to_string()
}

#[cfg(test)]
pub(crate) mod tests {
    // `deprecated`: the superseded 0.1 types name the documents.
    #![allow(clippy::unwrap_used, clippy::expect_used, deprecated)]

    use super::*;
    use crate::trust_tasks::payloads::{RecognitionRequest, RecordPutRequest};
    use affinidi_tdk::did_resolver::errors::{DIDCacheError, NetworkFetchError};
    use trust_tasks_rs::{Payload as _, TypeUri};

    /// A document of `type_uri` carrying a proof that verifies against
    /// nothing. Only the type and the proof are looked at, so the payload is
    /// left empty (raw JSON: neither task's generated type accepts `{}`).
    fn doc_with_dummy_proof(type_uri: TypeUri) -> TrustTask<Value> {
        let mut doc = TrustTask::new("id-1", type_uri, serde_json::json!({}));
        doc.issuer = Some("did:example:admin".to_string());
        // Raw JSON: a proof with a bogus `proofValue`, which is the point.
        doc.proof = Some(
            serde_json::from_value(serde_json::json!({
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "created": "2026-07-09T00:00:00Z",
                "proofPurpose": "assertionMethod",
                "verificationMethod": "did:example:admin#key-1",
                "proofValue": "z0000"
            }))
            .expect("valid proof fixture"),
        );
        doc
    }

    #[tokio::test]
    async fn read_document_skips_verification() {
        let verifier = erase_verifier(Verifier::for_did_key());
        let doc = doc_with_dummy_proof(RecognitionRequest::type_uri());
        assert!(verify_write_proof(&verifier, None, &doc).await.is_ok());
    }

    #[tokio::test]
    async fn write_with_bogus_proof_is_rejected() {
        // A did:key verifier rejects a proof whose verificationMethod is not a
        // resolvable did:key with a valid signature.
        let verifier = erase_verifier(Verifier::for_did_key());
        let doc = doc_with_dummy_proof(RecordPutRequest::type_uri());
        assert!(matches!(
            verify_write_proof(&verifier, None, &doc).await,
            Err(RejectReason::ProofInvalid { .. })
        ));
    }

    #[tokio::test]
    async fn write_without_proof_is_refused() {
        let verifier = erase_verifier(Verifier::for_did_key());
        let mut doc = doc_with_dummy_proof(RecordPutRequest::type_uri());
        doc.proof = None;
        assert!(matches!(
            verify_write_proof(&verifier, None, &doc).await,
            Err(RejectReason::ProofRequired)
        ));
    }

    #[tokio::test]
    async fn write_without_issuer_is_refused() {
        let verifier = erase_verifier(Verifier::for_did_key());
        let mut doc = doc_with_dummy_proof(RecordPutRequest::type_uri());
        doc.issuer = None;
        assert!(matches!(
            verify_write_proof(&verifier, None, &doc).await,
            Err(RejectReason::MalformedRequest { .. })
        ));
    }

    // --- ML-DSA -------------------------------------------------------------

    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use trust_tasks_proof::affinidi::{
        AffinidiDidKeyResolver, CryptoSuite, SignOptions, sign_trust_task,
    };

    /// A `did:key` for `generated`, and the secret renamed to its own
    /// verification method: `did:key:z…#z…` for a classical key,
    /// `did:key:u…#vm` for ML-DSA, whose did:key is base64url with a fixed
    /// `#vm` fragment (w3c-ccg/did-key-spec#78).
    fn did_key_of(generated: Secret) -> (Secret, String) {
        let public = generated.get_public_multikey().expect("multikey");
        let did = format!("did:key:{public}");
        let fragment = if public.starts_with('u') {
            "vm"
        } else {
            public.as_str()
        };
        let mut key = generated;
        key.id = format!("{did}#{fragment}");
        (key, did)
    }

    /// A `registry/record/put` naming `issuer`, signed by `key` under `suite`.
    /// `key.id` is the proof's verification method, whatever key it is.
    async fn signed_put(issuer: &str, key: &Secret, suite: CryptoSuite) -> TrustTask<Value> {
        let mut doc = TrustTask::new("put-1", RecordPutRequest::type_uri(), serde_json::json!({}));
        doc.issuer = Some(issuer.to_string());
        let signed = sign_trust_task(
            &serde_json::to_value(&doc).unwrap(),
            key,
            SignOptions::new()
                .with_proof_purpose(WRITE_PROOF_PURPOSE)
                .with_cryptosuite(suite),
        )
        .await
        .expect("signed");
        serde_json::from_value(signed).unwrap()
    }

    /// `doc` with its proof's `cryptosuite` replaced by `suite`, as a sender
    /// naming another algorithm would send it.
    fn relabelled(doc: &TrustTask<Value>, suite: &str) -> TrustTask<Value> {
        let mut value = serde_json::to_value(doc).unwrap();
        value["proof"]["cryptosuite"] = Value::String(suite.to_string());
        serde_json::from_value(value).unwrap()
    }

    /// `doc` with its proof's `proofValue` re-encoded in multibase `base`:
    /// the same signature bytes, as a signer using that encoding sends them.
    fn reencoded(doc: &TrustTask<Value>, base: multibase::Base) -> TrustTask<Value> {
        let mut value = serde_json::to_value(doc).unwrap();
        let (_, signature) =
            multibase::decode(value["proof"]["proofValue"].as_str().unwrap()).unwrap();
        value["proof"]["proofValue"] = Value::String(multibase::encode(base, signature));
        serde_json::from_value(value).unwrap()
    }

    fn proof_value(doc: &TrustTask<Value>) -> &str {
        &doc.proof.as_ref().unwrap().as_single().unwrap().proof_value
    }

    /// The multibase base [`Verifier`] bounds `suite`'s `proofValue` to:
    /// `mldsa65-*` only base64url, `mldsa87-jcs-2024` only base58btc, and
    /// `mldsa44-*` either (base64url here, as affinidi-data-integrity signs it).
    fn encoding_of(suite: &str) -> multibase::Base {
        if suite.starts_with("mldsa87") {
            multibase::Base::Base58Btc
        } else {
            multibase::Base::Base64Url
        }
    }

    /// The verifier the registry builds, over its own resolver cache.
    async fn resolving_verifier() -> Arc<dyn DynProofVerifier> {
        resolver_verifier_with(None, tokio_util::sync::CancellationToken::new())
            .await
            .expect("the resolver-backed verifier")
    }

    /// The registry's resolver-backed verifier, over a resolver that resolves
    /// `did:key`s offline, as the resolver cache does.
    fn registry_verifier() -> Arc<dyn DynProofVerifier> {
        let resolver = AuthenticationKeyResolver::over(Arc::new(AffinidiDidKeyResolver));
        erase_verifier(Verifier::with_resolver(Arc::new(resolver)))
    }

    async fn refusal_reason(
        verifier: &Arc<dyn DynProofVerifier>,
        doc: &TrustTask<Value>,
    ) -> String {
        match verify_write_proof(verifier, None, doc).await {
            Err(RejectReason::ProofInvalid { reason }) => reason,
            other => panic!("expected proofInvalid, got {other:?}"),
        }
    }

    /// Every verifier the registry uses for a write: its resolver cache, the
    /// `did:key` rules alone, and the degraded `did:key`-only verifier.
    async fn every_verifier() -> [Arc<dyn DynProofVerifier>; 3] {
        [
            resolving_verifier().await,
            registry_verifier(),
            erase_verifier(Verifier::for_did_key()),
        ]
    }

    /// ML-DSA-44 in both encodings: a write signed `mldsa44-jcs-2024` by an
    /// ML-DSA-44 `did:key` verifies whether its `proofValue` is base64url
    /// (`u`, W3C Quantum-Resistant Cryptosuites v1.0, which
    /// affinidi-data-integrity >= 0.10.2 signs) or base58btc (`z`, which
    /// affinidi-data-integrity <= 0.10.1 signed), through every verifier.
    /// Altered after signing, it is refused in either encoding.
    #[tokio::test]
    async fn an_ml_dsa_44_write_verifies_in_either_encoding() {
        let (key, did) = did_key_of(Secret::generate_ml_dsa_44(None, Some(&[44; 32])));
        let signed = signed_put(&did, &key, CryptoSuite::MlDsa44Jcs2024).await;
        assert!(
            proof_value(&signed).starts_with('u'),
            "{:.8}",
            proof_value(&signed)
        );
        let legacy = reencoded(&signed, multibase::Base::Base58Btc);
        assert!(proof_value(&legacy).starts_with('z'));

        for doc in [signed, legacy] {
            for verifier in every_verifier().await {
                verify_write_proof(&verifier, None, &doc)
                    .await
                    .unwrap_or_else(|e| panic!("{:.1}: {e:?}", proof_value(&doc)));
            }
            let mut tampered = doc;
            tampered.id = "put-2".to_string();
            for verifier in every_verifier().await {
                refusal_reason(&verifier, &tampered).await;
            }
        }
    }

    /// ML-DSA-65 and ML-DSA-87: a write signed under the key's own suite
    /// verifies through every verifier, in the one encoding that suite has
    /// (`mldsa65-jcs-2024` base64url, `mldsa87-jcs-2024` base58btc), and is
    /// refused altered after signing. The same signature in the other base is
    /// refused before any key is resolved.
    #[tokio::test]
    async fn ml_dsa_65_and_87_writes_verify_in_their_suites_encoding() {
        for (generated, suite, base, other, prefix) in [
            (
                Secret::generate_ml_dsa_65(None, Some(&[65; 32])),
                CryptoSuite::MlDsa65Jcs2024,
                'u',
                multibase::Base::Base58Btc,
                "'u' prefix",
            ),
            (
                Secret::generate_ml_dsa_87(None, Some(&[87; 32])),
                CryptoSuite::MlDsa87Jcs2024,
                'z',
                multibase::Base::Base64Url,
                "'z' prefix",
            ),
        ] {
            let (key, did) = did_key_of(generated);
            let doc = signed_put(&did, &key, suite).await;
            assert!(proof_value(&doc).starts_with(base), "{suite:?}");

            for verifier in every_verifier().await {
                verify_write_proof(&verifier, None, &doc)
                    .await
                    .unwrap_or_else(|e| panic!("{suite:?}: {e:?}"));
            }

            let mut tampered = doc.clone();
            tampered.id = "put-2".to_string();
            for verifier in every_verifier().await {
                refusal_reason(&verifier, &tampered).await;
            }

            let misencoded = reencoded(&doc, other);
            for verifier in every_verifier().await {
                let reason = refusal_reason(&verifier, &misencoded).await;
                assert!(reason.contains(prefix), "{suite:?}: {reason}");
            }
        }
    }

    /// The same document, altered after signing, is refused: resolving the
    /// key does not skip the signature check.
    #[tokio::test]
    async fn a_tampered_ml_dsa_44_write_is_refused() {
        let (key, did) = did_key_of(Secret::generate_ml_dsa_44(None, Some(&[45; 32])));
        let mut doc = signed_put(&did, &key, CryptoSuite::MlDsa44Jcs2024).await;
        doc.id = "put-2".to_string();
        assert!(matches!(
            verify_write_proof(&registry_verifier(), None, &doc).await,
            Err(RejectReason::ProofInvalid { .. })
        ));
    }

    /// A proof naming `key`'s verification method under `suite`, over a
    /// signature by another (ML-DSA-44) key, its `proofValue` in the encoding
    /// `suite` admits: only the suite and the named key are read before these
    /// refusals, never the signature.
    async fn naming(key: Secret, suite: &str) -> TrustTask<Value> {
        let (named, did) = did_key_of(key);
        let (mut signer, _) = did_key_of(Secret::generate_ml_dsa_44(None, Some(&[46; 32])));
        signer.id = named.id.clone();
        let doc = signed_put(&did, &signer, CryptoSuite::MlDsa44Jcs2024).await;
        reencoded(&relabelled(&doc, suite), encoding_of(suite))
    }

    /// The parameter set is the key's: an ML-DSA key named by another
    /// parameter set's suite is refused, in every pairing.
    #[tokio::test]
    async fn an_ml_dsa_key_under_another_parameter_sets_suite_is_refused() {
        let keys = || {
            [
                (
                    "mldsa44-jcs-2024",
                    Secret::generate_ml_dsa_44(None, Some(&[47; 32])),
                ),
                (
                    "mldsa65-jcs-2024",
                    Secret::generate_ml_dsa_65(None, Some(&[48; 32])),
                ),
                (
                    "mldsa87-jcs-2024",
                    Secret::generate_ml_dsa_87(None, Some(&[49; 32])),
                ),
            ]
        };
        for (own, key) in keys() {
            for (suite, _) in keys() {
                if suite == own {
                    continue;
                }
                let doc = naming(key.clone(), suite).await;
                let reason = refusal_reason(&registry_verifier(), &doc).await;
                assert!(
                    reason.contains("does not match cryptosuite")
                        || reason.contains("not compatible with cryptosuite"),
                    "{own} key under {suite}: {reason}"
                );
            }
        }
    }

    /// A real signature by the right key under another parameter set's suite
    /// is refused too: an ML-DSA-65 proof relabelled `mldsa87-jcs-2024`, and
    /// an ML-DSA-87 proof relabelled `mldsa65-jcs-2024`.
    #[tokio::test]
    async fn a_signed_ml_dsa_proof_relabelled_to_another_parameter_set_is_refused() {
        for (generated, signed_as, relabel) in [
            (
                Secret::generate_ml_dsa_65(None, Some(&[53; 32])),
                CryptoSuite::MlDsa65Jcs2024,
                "mldsa87-jcs-2024",
            ),
            (
                Secret::generate_ml_dsa_87(None, Some(&[54; 32])),
                CryptoSuite::MlDsa87Jcs2024,
                "mldsa65-jcs-2024",
            ),
        ] {
            let (key, did) = did_key_of(generated);
            let doc = reencoded(
                &relabelled(&signed_put(&did, &key, signed_as).await, relabel),
                encoding_of(relabel),
            );
            let reason = refusal_reason(&registry_verifier(), &doc).await;
            assert!(!reason.contains("prefix"), "{relabel}: {reason}");
        }
    }

    /// A did:web (or did:webvh) writer's ML-DSA key verifies, whether its DID
    /// document publishes it as a Multikey or as an RFC 9964 AKP
    /// `publicKeyJwk`, for each parameter set under its own suite:
    /// trust-tasks-proof 0.46.1's `CachedDidResolver` maps them. Altered after
    /// signing, the write is refused.
    #[tokio::test]
    async fn a_did_web_writers_ml_dsa_key_verifies() {
        use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;

        let did = "did:web:writer.example";
        let vm = format!("{did}#key-1");
        for (generated, suite) in [
            (
                Secret::generate_ml_dsa_44(None, Some(&[64; 32])),
                CryptoSuite::MlDsa44Jcs2024,
            ),
            (
                Secret::generate_ml_dsa_65(None, Some(&[65; 32])),
                CryptoSuite::MlDsa65Jcs2024,
            ),
            (
                Secret::generate_ml_dsa_87(None, Some(&[66; 32])),
                CryptoSuite::MlDsa87Jcs2024,
            ),
        ] {
            let mut key = generated;
            key.id = vm.clone();
            let multibase = key.get_public_keymultibase().expect("multikey");
            let mut public_jwk = serde_json::to_value(key.to_ml_dsa_jwk().expect("AKP")).unwrap();
            public_jwk.as_object_mut().unwrap().remove("priv");
            public_jwk.as_object_mut().unwrap().remove("kid");

            for method in [
                serde_json::json!({
                    "id": vm, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": multibase,
                }),
                serde_json::json!({
                    "id": vm, "type": "JsonWebKey", "controller": did,
                    "publicKeyJwk": public_jwk,
                }),
            ] {
                let document: Document = serde_json::from_value(serde_json::json!({
                    "id": did,
                    "verificationMethod": [method],
                    "authentication": [vm],
                }))
                .expect("a DID document");
                let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                    .await
                    .expect("a resolver cache");
                client.add_did_document(did, document).await;
                let resolver = AuthenticationKeyResolver::new(Arc::new(client));
                let verifier = erase_verifier(Verifier::with_resolver(Arc::new(resolver)));

                let doc = signed_put(did, &key, suite).await;
                verify_write_proof(&verifier, None, &doc)
                    .await
                    .unwrap_or_else(|e| panic!("{suite:?} {}: {e:?}", method["type"]));
                let mut tampered = doc;
                tampered.id = "put-2".to_string();
                refusal_reason(&verifier, &tampered).await;
            }
        }
    }

    /// An admin's did:scid version floor outlives a restart. The version the
    /// resolver verified before the restart is in the new resolver before it
    /// resolves anything, so the admin's former host cannot serve the log from
    /// before a key rotation to an empty resolver. Without the floor file, a
    /// fresh resolver knows nothing about the admin.
    #[tokio::test]
    async fn an_admins_did_scid_floor_survives_a_restart() {
        use affinidi_tdk::did_resolver::network_resolvers::{ScidSourceRecord, ScidVersion};
        use tokio_util::sync::CancellationToken;
        const ADMIN: &str = "did:scid:vh:1:QmRestartAdmin";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scid-floors.json");
        let admin_dids = vec![format!("{ADMIN}?src=admin.example.com")];

        // Before the restart: the resolver has verified version 5 of the
        // admin's log, and then found it at a new host.
        let running = CancellationToken::new();
        let floors = ScidFloors::load(&path, &admin_dids).unwrap();
        let before = resolver_client(Some(&floors), &running).await.unwrap();
        before.scid_sources().seed(&ScidSourceRecord {
            did: ADMIN.to_string(),
            sources: Vec::new(),
            version: Some(ScidVersion {
                number: 5,
                id: "5-QmAfterRotation".to_string(),
            }),
        });
        assert!(
            before
                .scid_sources()
                .add_source(&format!("{ADMIN}?src=moved.example.com"))
        );
        let mut written = false;
        for _ in 0..100 {
            if std::fs::read_to_string(&path).is_ok_and(|text| text.contains("5-QmAfterRotation")) {
                written = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            written,
            "the admin's floor was not written before the restart"
        );
        running.cancel();

        // A resolver with no floor file is what the registry had before.
        let empty = resolver_client(None, &CancellationToken::new())
            .await
            .unwrap();
        assert!(empty.scid_sources().record(ADMIN).is_none());

        // After the restart: the registry's resolver starts from the floor.
        let restarted = ScidFloors::load(&path, &admin_dids).unwrap();
        let after = resolver_client(Some(&restarted), &CancellationToken::new())
            .await
            .unwrap();
        let record = after
            .scid_sources()
            .record(ADMIN)
            .expect("the admin's record after the restart");
        assert_eq!(record.version.map(|v| v.number), Some(5));
        assert!(record.sources.iter().any(|s| s == "moved.example.com"));
    }

    /// The resolver cache resolves an ML-DSA `did:key` (1804 to 3552
    /// characters, over its 1000-byte `max_did_size_in_bytes`) to the key it
    /// carries (affinidi-did-resolver-cache-sdk's `ml-dsa` feature, which the
    /// registry turns on), and `CachedDidResolver` maps that key to its
    /// parameter set (trust-tasks-proof 0.46.1 with `ml-dsa`), so the registry
    /// needs no `did:key` path of its own for ML-DSA writers.
    #[tokio::test]
    async fn cached_did_resolver_maps_an_ml_dsa_did_key_to_its_parameter_set() {
        use affinidi_tdk::did_common::document::DocumentExt as _;
        use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;
        use affinidi_tdk::secrets_resolver::secrets::KeyType;

        let client = Arc::new(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .expect("a resolver cache"),
        );
        for (generated, key_type) in [
            (
                Secret::generate_ml_dsa_44(None, Some(&[70; 32])),
                KeyType::MlDsa44,
            ),
            (
                Secret::generate_ml_dsa_65(None, Some(&[71; 32])),
                KeyType::MlDsa65,
            ),
            (
                Secret::generate_ml_dsa_87(None, Some(&[72; 32])),
                KeyType::MlDsa87,
            ),
        ] {
            let multikey = generated.get_public_multikey().expect("multikey");
            let public = generated.get_public_bytes().to_vec();
            let (key, did) = did_key_of(generated);
            assert!(key.id.ends_with("#vm"), "{}", key.id);
            assert!(did.len() > 1000, "{}", did.len());

            let resolved = client
                .resolve(&did)
                .await
                .expect("an ML-DSA did:key resolves");
            assert!(is_authentication_method(&resolved.doc, &key.id));
            let method = resolved
                .doc
                .get_verification_method(&key.id)
                .expect("its verification method");
            assert_eq!(
                method.property_set["publicKeyMultibase"],
                multikey.as_str(),
                "{did}"
            );

            let mapped = AuthenticationKeyResolver::new(client.clone())
                .resolve_vm_for_purpose(&key.id, ProofPurpose::Authentication)
                .await
                .expect("CachedDidResolver maps ML-DSA keys");
            assert_eq!(mapped.key_type, key_type);
            assert_eq!(mapped.public_key_bytes, public);
        }
    }

    /// End to end over the registry's own resolver cache: a write signed by
    /// an ML-DSA `did:key` of each parameter set verifies through the verifier
    /// the registry builds, and the same write altered after signing is
    /// refused.
    #[tokio::test]
    async fn an_ml_dsa_did_key_write_verifies_through_the_registrys_resolver() {
        let verifier = resolving_verifier().await;
        for (generated, suite) in [
            (
                Secret::generate_ml_dsa_44(None, Some(&[73; 32])),
                CryptoSuite::MlDsa44Jcs2024,
            ),
            (
                Secret::generate_ml_dsa_65(None, Some(&[74; 32])),
                CryptoSuite::MlDsa65Jcs2024,
            ),
            (
                Secret::generate_ml_dsa_87(None, Some(&[75; 32])),
                CryptoSuite::MlDsa87Jcs2024,
            ),
        ] {
            let (key, did) = did_key_of(generated);
            let doc = signed_put(&did, &key, suite).await;
            verify_write_proof(&verifier, None, &doc)
                .await
                .unwrap_or_else(|e| panic!("{suite:?}: {e:?}"));

            let mut tampered = doc;
            tampered.id = "put-2".to_string();
            assert!(matches!(
                verify_write_proof(&verifier, None, &tampered).await,
                Err(RejectReason::ProofInvalid { .. })
            ));
        }
    }

    /// Classical keys are unchanged: an Ed25519 and a P-256 `did:key` write
    /// verify through every verifier, under `eddsa-jcs-2022` and
    /// `ecdsa-jcs-2019`, both base58btc; altered after signing, refused.
    #[tokio::test]
    async fn ed25519_and_p256_writes_verify_as_before() {
        for (generated, suite) in [
            (
                Secret::generate_ed25519(None, Some(&[76; 32])),
                CryptoSuite::EddsaJcs2022,
            ),
            (
                Secret::generate_p256(None, Some(&[77; 32][..])).expect("P-256"),
                CryptoSuite::EcdsaJcs2019,
            ),
        ] {
            let (key, did) = did_key_of(generated);
            let doc = signed_put(&did, &key, suite).await;
            assert!(proof_value(&doc).starts_with('z'), "{suite:?}");
            for verifier in every_verifier().await {
                verify_write_proof(&verifier, None, &doc)
                    .await
                    .unwrap_or_else(|e| panic!("{suite:?}: {e:?}"));
            }
            let mut tampered = doc;
            tampered.id = "put-2".to_string();
            for verifier in every_verifier().await {
                refusal_reason(&verifier, &tampered).await;
            }
        }
    }

    /// A `did:peer:2` carrying two ML-DSA keys is refused by the resolver
    /// cache's size guard before it is parsed or resolved, and nothing is
    /// cached; a write naming it is refused as `proofInvalid`, not answered
    /// `unavailable`, so the sender is not invited to retry. The cache leaves
    /// one ML-DSA key per DID uncounted (affinidi-did-resolver-cache-sdk
    /// 0.10.4); 0.10.3 left up to `max_did_parts` uncounted, so anyone could
    /// mint distinct DIDs of many unchecked 2592-byte keys and cost the
    /// registry decoding and cache memory before any proof was checked.
    #[tokio::test]
    async fn a_did_peer_2_with_two_ml_dsa_keys_is_refused_before_resolution() {
        use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;

        let generated = Secret::generate_ml_dsa_87(None, Some(&[74; 32]));
        let multikey = generated.get_public_keymultibase().expect("multikey");
        let x25519 = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let did = format!("did:peer:2.V{multikey}.V{multikey}.E{x25519}");
        let mut key = generated;
        key.id = format!("{did}#key-1");

        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("a resolver cache");
        let err = client.resolve(&did).await.unwrap_err().to_string();
        assert!(err.contains("exceeds the limit"), "{err}");
        // Refused by the size guard, not by parsing: keys no parse would
        // accept, in the same shape, are refused the same way.
        let junk = format!("z{}", "0".repeat(multikey.len() - 1));
        let err = client
            .resolve(&format!("did:peer:2.V{junk}.V{junk}.E{x25519}"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("exceeds the limit"), "{err}");
        let cache = client.get_cache();
        cache.run_pending_tasks().await;
        assert_eq!(cache.entry_count(), 0);

        let verifier = erase_verifier(Verifier::with_resolver(Arc::new(
            AuthenticationKeyResolver::new(Arc::new(client)),
        )));
        let doc = signed_put(&did, &key, CryptoSuite::MlDsa87Jcs2024).await;
        let reason = refusal_reason(&verifier, &doc).await;
        assert!(reason.contains("exceeds the limit"), "{reason}");
    }

    /// A mismatched `alg`: the suite a proof names does not choose the
    /// algorithm. An Ed25519 key's proof relabelled `mldsa44-jcs-2024`, and an
    /// ML-DSA-44 key's relabelled `eddsa-jcs-2022`, are both refused.
    #[tokio::test]
    async fn a_proof_naming_another_algorithm_than_its_key_is_refused() {
        let (ed25519, did) = did_key_of(Secret::generate_ed25519(None, Some(&[51; 32])));
        let doc = relabelled(
            &signed_put(&did, &ed25519, CryptoSuite::EddsaJcs2022).await,
            "mldsa44-jcs-2024",
        );
        let reason = refusal_reason(&registry_verifier(), &doc).await;
        // Refused before the key is resolved: an ML-DSA suite's did:key is
        // base64url, and an Ed25519 did:key is base58btc.
        assert!(
            reason.contains("does not match cryptosuite")
                || reason.contains("expected the 'u' prefix"),
            "{reason}"
        );

        let (ml_dsa, did) = did_key_of(Secret::generate_ml_dsa_44(None, Some(&[52; 32])));
        let doc = relabelled(
            &signed_put(&did, &ml_dsa, CryptoSuite::MlDsa44Jcs2024).await,
            "eddsa-jcs-2022",
        );
        refusal_reason(&registry_verifier(), &doc).await;
    }

    fn document(authentication: Value) -> Document {
        serde_json::from_value(serde_json::json!({
            "id": "did:example:writer",
            "verificationMethod": [{
                "id": "did:example:writer#key-1",
                "type": "Multikey",
                "controller": "did:example:writer",
                "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
            }],
            "authentication": authentication,
            "assertionMethod": ["did:example:writer#key-1"]
        }))
        .expect("valid DID document")
    }

    #[test]
    fn a_key_listed_under_authentication_is_accepted() {
        let doc = document(serde_json::json!(["#key-1"]));
        assert!(is_authentication_method(&doc, "did:example:writer#key-1"));
    }

    #[test]
    fn a_key_listed_only_under_assertion_method_is_refused() {
        let doc = document(serde_json::json!([]));
        assert!(!is_authentication_method(&doc, "did:example:writer#key-1"));
    }

    /// A resolver that cannot be built at start is not given up on: writes by
    /// non-`did:key` issuers are answered `unavailable` (retryable) while it
    /// is missing, health says so, and the resolver is swapped in once a
    /// background attempt succeeds.
    #[tokio::test(start_paused = true)]
    async fn a_failed_resolver_is_retried_and_swapped_in() {
        use crate::health::RegistryHealth;
        use std::sync::atomic::{AtomicU32, Ordering};

        let health = Arc::new(RegistryHealth::new(false));
        let attempts = Arc::new(AtomicU32::new(0));
        let counted = attempts.clone();
        let verifier = build_verifier_with(
            move || {
                let counted = counted.clone();
                async move {
                    if counted.fetch_add(1, Ordering::SeqCst) < 2 {
                        Err("resolver cache unavailable".to_string())
                    } else {
                        // Stands in for the resolver-backed verifier.
                        Ok(erase_verifier(Verifier::for_did_key()))
                    }
                }
            },
            &health,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await;

        assert_eq!(health.to_json()["verifier"], "didKeyOnly");
        assert_eq!(health.to_json()["status"], "degraded");
        let doc = doc_with_dummy_proof(RecordPutRequest::type_uri());
        assert!(
            matches!(
                verify_write_proof(&verifier, None, &doc).await,
                Err(RejectReason::Unavailable { .. })
            ),
            "a did:example proof is not invalid, only unverifiable for now"
        );

        // The paused clock jumps through the backoff.
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(health.to_json()["verifier"], "ok");
        assert!(matches!(
            verify_write_proof(&verifier, None, &doc).await,
            Err(RejectReason::ProofInvalid { .. })
        ));
    }

    /// Stands in for [`CachedDidResolver`]: fails every resolution with
    /// `message`, as it reports a resolver failure.
    struct FailingResolver(String);

    #[async_trait]
    impl ProofPurposeResolver for FailingResolver {
        async fn resolve_vm_for_purpose(
            &self,
            _vm: &str,
            _purpose: ProofPurpose,
        ) -> Result<ResolvedKey, DataIntegrityError> {
            Err(DataIntegrityError::Resolver(self.0.clone()))
        }
    }

    /// The registry's resolver-backed verifier over a resolver that fails
    /// every resolution with `message`.
    pub(crate) fn verifier_failing_with(message: impl Into<String>) -> Arc<dyn DynProofVerifier> {
        let resolver = AuthenticationKeyResolver::over(Arc::new(FailingResolver(message.into())));
        erase_verifier(Verifier::with_resolver(Arc::new(resolver)))
    }

    /// What [`CachedDidResolver`] reports for a resolver cache error `e`: its
    /// `format!("resolve the verificationMethod's DID: {e}")`. The prefix is
    /// copied (it is private to trust-tasks-proof); the cache's part is the
    /// real upstream `Display`, so a rewording there fails these tests.
    pub(crate) fn cache_error(e: DIDCacheError) -> String {
        format!("{CACHED_RESOLVER_RESOLVE}{e}")
    }

    /// A fetch the DID host answered with `status`.
    fn http(status: u16) -> DIDCacheError {
        DIDCacheError::NetworkFetch(
            NetworkFetchError::new(format!("HTTP {status}"))
                .with_url("https://example.com/.well-known/did.jsonl")
                .with_status(status),
        )
    }

    /// trust-tasks-proof 0.39's deadline message. Copied: it is a private
    /// string inside `CachedDidResolver::resolve_for`, with no type behind it
    /// to build it from.
    pub(crate) const TIMEOUT: &str = CACHED_RESOLVER_TIMEOUT;

    /// A DID host answering 404: the DID does not exist.
    pub(crate) fn not_found() -> String {
        cache_error(http(404))
    }

    async fn refusal(message: impl Into<String>) -> Result<(), RejectReason> {
        verify_write_proof(
            &verifier_failing_with(message),
            None,
            &doc_with_dummy_proof(RecordPutRequest::type_uri()),
        )
        .await
    }

    /// #302: trust-tasks-proof's own deadline is not a bad proof.
    #[tokio::test]
    async fn a_resolution_timeout_is_answered_unavailable() {
        assert!(matches!(
            refusal(TIMEOUT).await,
            Err(RejectReason::Unavailable { .. })
        ));
        assert!(matches!(
            refusal(cache_error(DIDCacheError::NetworkTimeout)).await,
            Err(RejectReason::Unavailable { .. })
        ));
    }

    /// #302: a DID host that could not be reached, or answered 5xx, is not a
    /// bad proof.
    #[tokio::test]
    async fn a_network_failure_is_answered_unavailable() {
        for error in [
            // No response at all: DNS, connect, TLS, reset.
            DIDCacheError::NetworkFetch(
                NetworkFetchError::new("dns error: failed to lookup address")
                    .with_url("https://example.com/.well-known/did.json"),
            ),
            DIDCacheError::NetworkFetch(NetworkFetchError::new("connection reset by peer")),
            http(503),
            http(429),
            DIDCacheError::TransportError("not connected".into()),
        ] {
            let message = cache_error(error);
            assert!(
                matches!(
                    refusal(message.clone()).await,
                    Err(RejectReason::Unavailable { .. })
                ),
                "{message}"
            );
        }
    }

    /// A definitive answer about the DID stays `proofInvalid`.
    #[tokio::test]
    async fn a_definitive_resolution_failure_is_answered_proof_invalid() {
        for message in [
            not_found(),
            cache_error(DIDCacheError::DIDError(
                "did:webvh:Qm:example.com is deactivated".into(),
            )),
            cache_error(DIDCacheError::UnsupportedMethod("example".into())),
            cache_error(DIDCacheError::DIDError("Failed to parse DID: bad".into())),
        ] {
            assert!(
                matches!(
                    refusal(message.clone()).await,
                    Err(RejectReason::ProofInvalid { .. })
                ),
                "{message}"
            );
        }
    }

    /// The real resolver, offline: a DID naming a private host (the host
    /// policy) and a DID the cache cannot resolve are definitive.
    #[tokio::test]
    async fn real_definitive_failures_stay_proof_invalid() {
        use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;

        let client = Arc::new(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .expect("local resolver cache"),
        );
        let resolver = AuthenticationKeyResolver::new(client);
        for vm in [
            "did:web:localhost#key-1",
            "did:web:10.0.0.1#key-1",
            "did:example:admin#key-1",
        ] {
            let err = resolver
                .resolve_vm_for_purpose(vm, ProofPurpose::Authentication)
                .await
                .expect_err("does not resolve");
            let DataIntegrityError::Resolver(message) = &err else {
                panic!("{err:?}");
            };
            assert_ne!(message, RESOLUTION_UNAVAILABLE, "{vm}");
            assert_eq!(
                classify_resolver_error(message),
                ResolutionFailure::Definitive,
                "{vm}: {message}"
            );
        }
    }

    /// The classification, form by form, including text a sender controls.
    #[test]
    fn resolver_errors_are_classified_conservatively() {
        use ResolutionFailure::{Definitive, Transient};
        for (message, expected) in [
            (CACHED_RESOLVER_TIMEOUT.to_string(), Transient),
            (cache_error(DIDCacheError::NetworkTimeout), Transient),
            (
                cache_error(DIDCacheError::TransportError(
                    "websocket handshake failed".into(),
                )),
                Transient,
            ),
            (
                cache_error(DIDCacheError::ConfigError("no network address".into())),
                Transient,
            ),
            (
                cache_error(DIDCacheError::NetworkFetch(
                    NetworkFetchError::new("HTTP 502").with_status(502),
                )),
                Transient,
            ),
            (cache_error(http(408)), Transient),
            (
                cache_error(DIDCacheError::NetworkFetch(
                    NetworkFetchError::new("HTTP 429").with_status(429),
                )),
                Transient,
            ),
            (
                cache_error(DIDCacheError::NetworkFetch(
                    NetworkFetchError::new("connection refused").with_url("https://h/x"),
                )),
                Transient,
            ),
            (cache_error(http(404)), Definitive),
            (cache_error(http(410)), Definitive),
            // A URL the sender chose cannot turn a 404 into a 503.
            (
                cache_error(DIDCacheError::NetworkFetch(
                    NetworkFetchError::new("HTTP 404")
                        .with_url("https://h/answered HTTP 503")
                        .with_status(404),
                )),
                Definitive,
            ),
            (
                cache_error(DIDCacheError::DIDError("not found".into())),
                Definitive,
            ),
            // A DID error whose text a sender may shape.
            (
                cache_error(DIDCacheError::DIDError("Network timeout".into())),
                Definitive,
            ),
            (
                cache_error(DIDCacheError::ParsingError("bad json".into())),
                Definitive,
            ),
            (
                format!("{CACHED_RESOLVER_RESOLVE}something new"),
                Definitive,
            ),
            ("resolver error: Network timeout".to_string(), Definitive),
        ] {
            assert_eq!(classify_resolver_error(&message), expected, "{message}");
        }
    }

    /// The marker reaches [`verify_proof`] exactly; a sender cannot forge it
    /// from inside a resolver message.
    #[tokio::test]
    async fn the_unavailable_marker_is_matched_exactly() {
        let forged = cache_error(DIDCacheError::DIDError(RESOLUTION_UNAVAILABLE.into()));
        // Not reclassified by the wrapper (a `DID error`), so not unavailable.
        assert!(matches!(
            refusal(forged).await,
            Err(RejectReason::ProofInvalid { .. })
        ));
    }

    /// A resolver that builds at once is used directly, and health says so.
    #[tokio::test]
    async fn a_resolver_that_builds_is_used_at_once() {
        let health = Arc::new(crate::health::RegistryHealth::new(false));
        let verifier = build_verifier_with(
            || async { Ok(erase_verifier(Verifier::for_did_key())) },
            &health,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await;
        assert_eq!(health.to_json()["verifier"], "ok");
        assert!(matches!(
            verify_write_proof(
                &verifier,
                None,
                &doc_with_dummy_proof(RecordPutRequest::type_uri())
            )
            .await,
            Err(RejectReason::ProofInvalid { .. })
        ));
    }
}
