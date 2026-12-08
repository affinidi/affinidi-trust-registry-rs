//! The signing keys of a bearer-token issuer that is a `did:webvh` DID: the
//! keys its DID document lists under `assertionMethod`.
//!
//! [`DidKeySource::fetch`] resolves the issuer's DID afresh and reads each key
//! listed under `assertionMethod` that the issuer controls. A key listed only
//! under another relationship (`authentication`, `keyAgreement`, …), or one of
//! another DID, is not read. The keys then go through the same cache as an
//! OpenID Connect issuer's JWKS ([`PublishedKeys`](super::PublishedKeys)):
//! fetched at startup, again after an hour, and when a token names a key not
//! held (at most once every 30 seconds), and kept through failed fetches for
//! up to a day.
//!
//! Only the configured DID is resolved, never one a token names: a token's
//! `kid` is only looked up among the keys held ([`DidKeySource::key_id`]), so
//! a caller cannot steer where the registry sends requests. The resolver
//! cache verifies the did:webvh log (its SCID and the signed chain of
//! entries), refuses a deactivated DID, and refuses a host that is not public.
//!
//! A resolution that fails transiently (no answer, a timeout, HTTP 5xx, 408 or
//! 429) leaves the keys held in use. One that fails definitively (not found,
//! deactivated, a log that does not verify) is the DID's answer once it comes
//! twice in a row: its keys are dropped, and every token is refused until it
//! resolves again. The first is taken as a blip (a CDN's `403` during a
//! deploy), so it keeps the keys held, as a transient failure does.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use affinidi_tdk::affinidi_crypto::KeyType;
use affinidi_tdk::data_integrity::ResolvedKey;
use affinidi_tdk::did_resolver::DIDCacheClient;
use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;
use jsonwebtoken::{Algorithm, DecodingKey};
use tracing::{error, warn};
use trust_tasks_proof::affinidi::{CachedDidResolver, ProofPurpose, ProofPurposeResolver};

use super::{FETCH_TIMEOUT, PublishedKey, Refusal};
use crate::BoxError;
use crate::trust_tasks::proof::{ResolutionFailure, classify_cache_error};

/// Reads the `assertionMethod` keys of one issuer DID.
pub(super) struct DidKeySource {
    did: String,
    resolver: CachedDidResolver,
    /// Whether the last resolution was a definitive refusal.
    refused: AtomicBool,
}

impl DidKeySource {
    /// Over a resolver cache of its own.
    pub(super) async fn new(did: &str) -> Result<Self, BoxError> {
        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build()).await?;
        Ok(Self::over(did, Arc::new(client)))
    }

    /// Over `client`, which this clears of the DID before each fetch.
    pub(super) fn over(did: &str, client: Arc<DIDCacheClient>) -> Self {
        Self {
            did: did.to_string(),
            resolver: CachedDidResolver::new(client).with_timeout(FETCH_TIMEOUT),
            refused: AtomicBool::new(false),
        }
    }

    pub(super) fn issuer(&self) -> &str {
        &self.did
    }

    /// The id the keys are held under for the key `kid` names: a DID URL of
    /// the issuer (`<did>#key-1`) or a fragment relative to it (`#key-1`).
    /// Anything else names no key of the issuer.
    pub(super) fn key_id(&self, kid: Option<&str>) -> Result<String, Refusal> {
        let kid = kid.ok_or_else(|| {
            Refusal::Invalid("a token from a DID issuer must name its key (kid)".into())
        })?;
        let fragment = kid.strip_prefix(self.did.as_str()).unwrap_or(kid);
        match fragment.strip_prefix('#') {
            Some(name) if !name.is_empty() => Ok(format!("{}#{name}", self.did)),
            _ => Err(Refusal::Invalid(format!(
                "key id {kid:?} is not a key of the issuer's DID"
            ))),
        }
    }

    /// The issuer's `assertionMethod` keys, from its DID document as it is
    /// now. `Err` when the DID could not be resolved this time; no keys when
    /// it resolved to a definitive failure twice in a row.
    pub(super) async fn fetch(&self) -> Result<Vec<PublishedKey>, String> {
        let client = self.resolver.client();
        // The cache keeps the document only for the key lookups below: when
        // to fetch again is the key cache's decision.
        client.remove(&self.did).await;
        let resolved = match tokio::time::timeout(FETCH_TIMEOUT, client.resolve(&self.did)).await {
            Err(_) => return Err(format!("resolving {} did not finish in time", self.did)),
            Ok(Ok(resolved)) => resolved,
            Ok(Err(e)) => {
                let message = e.to_string();
                if classify_cache_error(&message) == ResolutionFailure::Transient {
                    return Err(format!("resolving {}: {message}", self.did));
                }
                return self.refused(&message);
            }
        };
        if resolved.doc.id.as_str() != self.did {
            return self.refused(&format!(
                "it resolved to the document of {:?}",
                resolved.doc.id.as_str()
            ));
        }
        self.refused.store(false, Ordering::Relaxed);

        let own_key = format!("{}#", self.did);
        let mut keys = Vec::new();
        for listed in &resolved.doc.assertion_method {
            let id = listed.get_id();
            let id = match id.strip_prefix('#') {
                Some(_) => format!("{}{id}", self.did),
                None => id.to_string(),
            };
            // A key of another DID would be resolved from that DID: not one
            // the issuer can vouch for here.
            if !id.starts_with(&own_key) {
                warn!(
                    issuer = %self.did,
                    key = ?id,
                    "the bearer-token issuer's DID lists another DID's key under \
                     assertionMethod: not used"
                );
                continue;
            }
            // From the document just cached: the resolver checks it lists the
            // key under `assertionMethod`, with the issuer as its controller.
            match self
                .resolver
                .resolve_vm_for_purpose(&id, ProofPurpose::AssertionMethod)
                .await
            {
                Ok(key) => match published_key(&id, &key) {
                    Some(key) => keys.push(key),
                    None => warn!(
                        issuer = %self.did,
                        key = ?id,
                        key_type = ?key.key_type,
                        "a key of the bearer-token issuer's DID is of a type tokens are not \
                         checked with (Ed25519, P-256 or P-384): not used"
                    ),
                },
                Err(error) => warn!(
                    issuer = %self.did,
                    key = ?id,
                    %error,
                    "an assertionMethod key of the bearer-token issuer's DID is not usable"
                ),
            }
        }
        Ok(keys)
    }

    /// A definitive refusal to resolve: no keys if the last resolution was
    /// one too, else an error, which keeps the keys held.
    fn refused(&self, why: &str) -> Result<Vec<PublishedKey>, String> {
        if !self.refused.swap(true, Ordering::Relaxed) {
            return Err(format!(
                "resolving {} was refused ({why}); the keys held stay in use unless the next \
                 resolution is refused too",
                self.did
            ));
        }
        error!(
            issuer = %self.did,
            error = %why,
            "the bearer-token issuer's DID does not resolve: every token is refused until it does"
        );
        Ok(Vec::new())
    }
}

/// `key` as a key tokens are checked with, under `id`, for the one algorithm
/// its type signs with.
fn published_key(id: &str, key: &ResolvedKey) -> Option<PublishedKey> {
    // Raw key bytes: 32 octets for Ed25519, a SEC1 point (compressed or not)
    // for the curves, which is what the `der` constructors pass to the
    // verifier as they are.
    let (algorithm, decoding) = match key.key_type {
        KeyType::Ed25519 => (
            Algorithm::EdDSA,
            DecodingKey::from_ed_der(&key.public_key_bytes),
        ),
        KeyType::P256 => (
            Algorithm::ES256,
            DecodingKey::from_ec_der(&key.public_key_bytes),
        ),
        KeyType::P384 => (
            Algorithm::ES384,
            DecodingKey::from_ec_der(&key.public_key_bytes),
        ),
        _ => return None,
    };
    Some(PublishedKey {
        kid: Some(id.to_string()),
        algorithms: vec![algorithm],
        key: decoding,
    })
}

#[cfg(test)]
pub(super) mod tests {
    //! Against a did:webvh resolver the test controls, plugged into a real
    //! resolver cache, so the cache, the `assertionMethod` and controller
    //! checks and the key decoding are the ones the registry runs.

    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    use affinidi_tdk::did_common::DID;
    use affinidi_tdk::did_resolver::errors::NetworkFetchError;
    use affinidi_tdk::did_resolver::{AsyncResolver, MethodName, Resolution, ResolverError};
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm, Ed25519KeyPair,
    };
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::{Value, json};

    use super::*;
    use crate::http::query_auth::ACCESS_TOKEN_TYPE;

    /// The issuer's DID. A public host: the resolver refuses private ones.
    pub(in crate::http::query_auth) const ISSUER: &str =
        "did:webvh:QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE:issuer.example";
    pub(in crate::http::query_auth) const OTHER_DID: &str =
        "did:webvh:QmZyvhYbF5c8kbMHVZ3cDaDy3HpXRmKxQSPEZXLhUq4Fhc:other.example";

    /// One of the issuer's keys: its id fragment, its `publicKeyMultibase`,
    /// and the key that signs tokens with it.
    pub(in crate::http::query_auth) struct DidKey {
        pub(in crate::http::query_auth) fragment: String,
        pub(in crate::http::query_auth) alg: Algorithm,
        multibase: String,
        encoding: EncodingKey,
        controller: String,
    }

    impl DidKey {
        pub(in crate::http::query_auth) fn ed25519(fragment: &str) -> Self {
            let mut seed = [0u8; 32];
            SystemRandom::new().fill(&mut seed).expect("random");
            let secret = Secret::generate_ed25519(None, Some(&seed));
            let pkcs8 = Ed25519KeyPair::from_seed_unchecked(&seed)
                .expect("seed")
                .to_pkcs8()
                .expect("pkcs8");
            Self {
                fragment: fragment.into(),
                alg: Algorithm::EdDSA,
                multibase: secret.get_public_keymultibase().expect("multikey"),
                encoding: EncodingKey::from_ed_der(pkcs8.as_ref()),
                controller: ISSUER.into(),
            }
        }

        /// A P-256 key, published as a compressed point (`zDn…`), the form
        /// did:webvh documents use.
        pub(in crate::http::query_auth) fn p256(fragment: &str) -> Self {
            let secret = Secret::generate_p256(None, None).expect("key");
            let key = Self::ecdsa(
                fragment,
                &secret,
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                Algorithm::ES256,
            );
            assert!(key.multibase.starts_with("zDn"), "compressed");
            key
        }

        pub(in crate::http::query_auth) fn p384(fragment: &str) -> Self {
            let secret = Secret::generate_p384(None, None).expect("key");
            Self::ecdsa(
                fragment,
                &secret,
                &ECDSA_P384_SHA384_FIXED_SIGNING,
                Algorithm::ES384,
            )
        }

        fn ecdsa(
            fragment: &str,
            secret: &Secret,
            curve: &'static EcdsaSigningAlgorithm,
            alg: Algorithm,
        ) -> Self {
            let pair = EcdsaKeyPair::from_private_key_and_public_key(
                curve,
                secret.get_private_bytes(),
                secret.get_public_bytes(),
            )
            .expect("pair");
            Self {
                fragment: fragment.into(),
                alg,
                multibase: secret.get_public_keymultibase().expect("multikey"),
                encoding: EncodingKey::from_ec_der(pair.to_pkcs8v1().expect("pkcs8").as_ref()),
                controller: ISSUER.into(),
            }
        }

        /// The same key, listed with another DID as its controller.
        pub(in crate::http::query_auth) fn controlled_by(self, controller: &str) -> Self {
            Self {
                controller: controller.into(),
                ..self
            }
        }

        pub(in crate::http::query_auth) fn id(&self) -> String {
            format!("{ISSUER}#{}", self.fragment)
        }

        /// `claims`, signed, with `kid` and `typ` in the header.
        pub(in crate::http::query_auth) fn sign_as(
            &self,
            kid: Option<&str>,
            typ: Option<&str>,
            claims: &Value,
        ) -> String {
            let mut header = Header::new(self.alg);
            header.kid = kid.map(String::from);
            header.typ = typ.map(String::from);
            jsonwebtoken::encode(&header, claims, &self.encoding).expect("signs")
        }

        /// `claims` as an access token, naming this key by its DID URL.
        pub(in crate::http::query_auth) fn sign(&self, claims: &Value) -> String {
            self.sign_as(Some(&self.id()), Some(ACCESS_TOKEN_TYPE), claims)
        }

        fn method(&self) -> Value {
            json!({
                "id": self.id(),
                "type": "Multikey",
                "controller": self.controller,
                "publicKeyMultibase": self.multibase,
            })
        }
    }

    /// The issuer's DID document: `assertion` keys listed under
    /// `assertionMethod`, `authentication` keys under `authentication` only.
    pub(in crate::http::query_auth) fn document(
        assertion: &[&DidKey],
        authentication: &[&DidKey],
    ) -> Value {
        let methods: Vec<Value> = assertion
            .iter()
            .chain(authentication)
            .map(|k| k.method())
            .collect();
        let ids = |keys: &[&DidKey]| keys.iter().map(|k| k.id()).collect::<Vec<_>>();
        json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": ISSUER,
            "verificationMethod": methods,
            "assertionMethod": ids(assertion),
            "authentication": ids(authentication),
        })
    }

    /// Serves [`ISSUER`]'s document as the test sets it, or a failure with
    /// the HTTP status the test sets, and records each DID it is asked for.
    #[derive(Clone)]
    pub(in crate::http::query_auth) struct TestWebvh {
        answer: Arc<Mutex<Result<Value, u16>>>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl TestWebvh {
        pub(in crate::http::query_auth) fn serving(document: Value) -> Self {
            Self {
                answer: Arc::new(Mutex::new(Ok(document))),
                asked: Arc::default(),
            }
        }

        pub(in crate::http::query_auth) fn set(&self, answer: Result<Value, u16>) {
            *self.answer.lock().expect("answer") = answer;
        }

        /// How many times a DID was resolved.
        pub(in crate::http::query_auth) fn resolutions(&self) -> usize {
            self.asked.lock().expect("asked").len()
        }

        /// The DIDs resolved, in order.
        pub(in crate::http::query_auth) fn asked(&self) -> Vec<String> {
            self.asked.lock().expect("asked").clone()
        }

        /// The issuer's keys, read through a resolver cache that resolves
        /// did:webvh through this.
        pub(in crate::http::query_auth) async fn source(&self) -> DidKeySource {
            let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .expect("client");
            client.set_resolver(MethodName::Webvh, Box::new(self.clone()));
            DidKeySource::over(ISSUER, Arc::new(client))
        }
    }

    impl AsyncResolver for TestWebvh {
        fn name(&self) -> &str {
            "test-webvh"
        }

        fn resolve<'a>(
            &'a self,
            did: &'a DID,
        ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
            let did = did.to_string();
            self.asked.lock().expect("asked").push(did.clone());
            let answer = self.answer.lock().expect("answer").clone();
            Box::pin(async move {
                if did != ISSUER {
                    return Some(Err(ResolverError::NetworkFetch(
                        NetworkFetchError::new("no such DID".to_string()).with_status(404),
                    )));
                }
                Some(match answer {
                    Ok(document) => Ok(serde_json::from_value(document).expect("a DID document")),
                    Err(status) => Err(ResolverError::NetworkFetch(
                        NetworkFetchError::new(format!("HTTP {status}")).with_status(status),
                    )),
                })
            })
        }
    }

    /// The keys a fetch reads: their ids and algorithms.
    async fn fetched(source: &DidKeySource) -> Result<Vec<(String, Vec<Algorithm>)>, String> {
        let keys = source.fetch().await?;
        Ok(keys
            .into_iter()
            .map(|key| (key.kid.expect("an id"), key.algorithms))
            .collect())
    }

    #[tokio::test]
    async fn a_fetch_reads_the_issuers_assertion_keys_only() {
        let ed = DidKey::ed25519("ed-1");
        let ec = DidKey::p256("ec-1");
        let p384 = DidKey::p384("ec-2");
        let auth_only = DidKey::ed25519("auth-1");
        let webvh = TestWebvh::serving(document(&[&ed, &ec, &p384], &[&auth_only]));
        let source = webvh.source().await;
        assert_eq!(
            fetched(&source).await,
            Ok(vec![
                (ed.id(), vec![Algorithm::EdDSA]),
                (ec.id(), vec![Algorithm::ES256]),
                (p384.id(), vec![Algorithm::ES384]),
            ])
        );
        // One resolution: the key lookups read the document just resolved.
        assert_eq!(webvh.asked(), vec![ISSUER]);
    }

    #[tokio::test]
    async fn relative_references_and_embedded_keys_are_read() {
        let referenced = DidKey::ed25519("ed-1");
        let embedded = DidKey::p256("ec-1");
        let mut doc = document(&[&referenced], &[]);
        doc["assertionMethod"] = json!(["#ed-1", embedded.method()]);
        let source = TestWebvh::serving(doc).source().await;
        assert_eq!(
            fetched(&source).await,
            Ok(vec![
                (referenced.id(), vec![Algorithm::EdDSA]),
                (embedded.id(), vec![Algorithm::ES256]),
            ])
        );
    }

    #[tokio::test]
    async fn keys_the_issuer_does_not_control_are_not_read_nor_resolved() {
        let own = DidKey::ed25519("ed-1");
        let foreign_controller = DidKey::ed25519("ed-2").controlled_by(OTHER_DID);
        let mut doc = document(&[&own, &foreign_controller], &[]);
        let assertion = doc["assertionMethod"].as_array_mut().expect("a list");
        assertion.push(json!(format!("{OTHER_DID}#ed-1")));
        let webvh = TestWebvh::serving(doc);
        let source = webvh.source().await;
        assert_eq!(
            fetched(&source).await,
            Ok(vec![(own.id(), vec![Algorithm::EdDSA])])
        );
        assert_eq!(webvh.asked(), vec![ISSUER], "the other DID is not resolved");
    }

    #[tokio::test]
    async fn a_document_for_another_did_gives_no_keys() {
        let ed = DidKey::ed25519("ed-1");
        let mut doc = document(&[&ed], &[]);
        doc["id"] = json!(OTHER_DID);
        let source = TestWebvh::serving(doc).source().await;
        assert!(fetched(&source).await.is_err(), "the first time");
        assert_eq!(fetched(&source).await, Ok(vec![]));
    }

    #[test]
    fn keys_of_a_type_tokens_are_not_checked_with_are_not_used() {
        for key_type in [KeyType::X25519, KeyType::Secp256k1] {
            assert!(
                published_key(
                    &format!("{ISSUER}#k"),
                    &ResolvedKey::new(key_type, vec![2; 33])
                )
                .is_none(),
                "{key_type:?}"
            );
        }
    }

    #[tokio::test]
    async fn each_fetch_resolves_the_did_afresh() {
        let old = DidKey::ed25519("old");
        let new = DidKey::ed25519("new");
        let webvh = TestWebvh::serving(document(&[&old], &[]));
        let source = webvh.source().await;
        assert_eq!(fetched(&source).await.expect("keys")[0].0, old.id());
        webvh.set(Ok(document(&[&new], &[])));
        assert_eq!(fetched(&source).await.expect("keys")[0].0, new.id());
        assert_eq!(webvh.resolutions(), 2);
    }

    #[tokio::test]
    async fn a_transient_failure_is_an_error_and_a_definitive_one_twice_has_no_keys() {
        let doc = document(&[&DidKey::ed25519("ed-1")], &[]);
        let webvh = TestWebvh::serving(doc.clone());
        let source = webvh.source().await;
        for status in [500, 502, 503, 408, 429] {
            webvh.set(Err(status));
            for _ in 0..2 {
                assert!(fetched(&source).await.is_err(), "HTTP {status}");
            }
        }
        // Each round starts after a resolution, which makes the next
        // refusal a first one.
        for status in [404, 410, 403] {
            webvh.set(Ok(doc.clone()));
            assert_eq!(fetched(&source).await.expect("keys").len(), 1);
            webvh.set(Err(status));
            assert!(fetched(&source).await.is_err(), "the first HTTP {status}");
            assert_eq!(fetched(&source).await, Ok(vec![]), "HTTP {status} again");
        }
    }

    #[tokio::test]
    async fn a_key_id_names_a_key_of_the_issuer_only() {
        let source = TestWebvh::serving(json!({})).source().await;
        for (kid, id) in [
            (format!("{ISSUER}#key-1"), format!("{ISSUER}#key-1")),
            ("#key-1".to_string(), format!("{ISSUER}#key-1")),
        ] {
            assert_eq!(source.key_id(Some(&kid)), Ok(id), "{kid}");
        }
        for kid in [
            None,
            Some("key-1".to_string()),
            Some("#".to_string()),
            Some(ISSUER.to_string()),
            Some(format!("{ISSUER}#")),
            Some(format!("{OTHER_DID}#key-1")),
            Some(format!("{ISSUER}:path#key-1")),
            Some(format!("{ISSUER}.evil.example#key-1")),
            Some(format!("{ISSUER}?versionId=1#key-1")),
            Some(format!("{ISSUER}/path#key-1")),
        ] {
            assert!(
                matches!(source.key_id(kid.as_deref()), Err(Refusal::Invalid(_))),
                "{kid:?}"
            );
        }
    }

    /// A did:webvh published on the web, resolved and its log verified by the
    /// registry's own resolver: its `assertionMethod` keys are read. Needs
    /// the network; `TR_TEST_WEBVH_DID` names another DID to try.
    #[tokio::test]
    #[ignore = "resolves a DID over the network"]
    async fn a_published_did_webvh_gives_its_assertion_keys() {
        let did = std::env::var("TR_TEST_WEBVH_DID").unwrap_or_else(|_| {
            "did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:\
             didwebvh-implementations:implementations:affinidi-didwebvh-rs"
                .to_string()
        });
        let source = DidKeySource::new(&did).await.expect("a resolver");
        let keys = source.fetch().await.expect("resolves");
        assert!(!keys.is_empty(), "{did} lists usable assertionMethod keys");
        for key in &keys {
            let kid = key.kid.as_deref().expect("an id");
            assert!(kid.starts_with(&format!("{did}#")), "{kid}");
        }
    }
}
