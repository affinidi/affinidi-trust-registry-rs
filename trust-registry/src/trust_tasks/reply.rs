//! Signing the registry's replies.
//!
//! Every document the registry sends back — a `#response` or a
//! `trust-task-error` — is an operational message from the registry
//! (VTI-OPS-021, VTI-KEY-106): it names the registry as its `issuer` and
//! carries a Data Integrity proof by the registry's operational key, with the
//! proof purpose `authentication`.
//!
//! A transport that authenticates its sender does not relieve the registry of
//! this. A requester correlates a reply by its `threadId`, which is a value it
//! put on the wire itself, so without a proof anyone who saw a request could
//! answer it. Rejections are signed for the same reason as successes: a forged
//! `permissionDenied` would make a requester give up on a write that would have
//! succeeded, and a requester that accepted unsigned errors would have no way
//! to tell it from the real one.

use std::sync::Arc;

use affinidi_tdk::secrets_resolver::secrets::{KeyType, Secret};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tracing::{debug, info};
use trust_tasks_proof::affinidi::{CryptoSuite, SignOptions, sign_trust_task};
use trust_tasks_rs::TrustTask;

use crate::trust_tasks::proof::WRITE_PROOF_PURPOSE;

/// The registry's operational signing keys, which sign every reply.
///
/// A reply is signed in the family of the suite the request's proof names
/// ([`sign_answering`](Self::sign_answering)), read before that proof is
/// checked (a read's proof is not checked at all):
///
/// - an ML-DSA suite is answered with the profile's ML-DSA key of the same
///   parameter set, else its first ML-DSA key (ML-DSA-87 for a
///   `setup-trust-registry --post-quantum` profile, so an ML-DSA-44 or
///   ML-DSA-65 request gets an `mldsa87-jcs-2024` reply);
/// - every other request (signed with Ed25519 or P-256, unsigned, or under a
///   suite the registry does not know) is answered with the default key.
///
/// The suite only chooses how the requester's own reply is signed: it travels
/// inside the authcrypt envelope (or TLS), so no one else can change it. A
/// requester whose trust-tasks-proof cannot verify ML-DSA cannot sign with it
/// either, so it gets an ML-DSA reply only from a profile with no Ed25519 or
/// P-256 key, whose default key is ML-DSA. A classical profile answers every
/// request with its classical key.
#[derive(Clone)]
pub struct ReplySigner {
    /// Answers every request that is not ML-DSA-signed: the profile's first
    /// Ed25519 or P-256 key, or its first signing key when it holds neither.
    default: SigningKey,
    /// The profile's ML-DSA keys, in profile order, which answer ML-DSA-signed
    /// requests. Empty for a classical profile.
    post_quantum: Vec<SigningKey>,
}

/// The suite of `doc`'s proof, which picks the key that signs the reply.
///
/// Of a proof set, an ML-DSA member's when it has one: the requester signs
/// with ML-DSA, so it can verify it.
pub(crate) fn requested_suite<P>(doc: &TrustTask<P>) -> Option<&str> {
    let suites = || doc.proof.iter().flatten().map(|p| p.cryptosuite.as_str());
    suites()
        .find(|suite| suite.starts_with(ML_DSA_SUITE_PREFIX))
        .or_else(|| suites().next())
}

/// What the name of every ML-DSA cryptosuite starts with.
const ML_DSA_SUITE_PREFIX: &str = "mldsa";

/// One key a reply can be signed with, and the suite it signs.
#[derive(Clone)]
struct SigningKey {
    secret: Arc<Secret>,
    suite: CryptoSuite,
}

impl SigningKey {
    fn new(secret: Secret) -> Option<Self> {
        let suite = suite_for(secret.get_key_type())?;
        Some(Self {
            secret: Arc::new(secret),
            suite,
        })
    }

    fn is_ml_dsa(&self) -> bool {
        matches!(
            self.suite,
            CryptoSuite::MlDsa44Jcs2024 | CryptoSuite::MlDsa65Jcs2024 | CryptoSuite::MlDsa87Jcs2024
        )
    }

    async fn sign<P: Serialize + DeserializeOwned>(
        &self,
        doc: &TrustTask<P>,
    ) -> Result<TrustTask<P>, String> {
        let value = serde_json::to_value(doc).map_err(|e| e.to_string())?;
        let signed = sign_trust_task(
            &value,
            self.secret.as_ref(),
            SignOptions::new()
                .with_proof_purpose(WRITE_PROOF_PURPOSE)
                .with_cryptosuite(self.suite),
        )
        .await
        .map_err(|e| format!("with {}: {e}", self.secret.id))?;
        serde_json::from_value(signed).map_err(|e| e.to_string())
    }
}

impl std::fmt::Debug for ReplySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplySigner")
            .field("verification_method", &self.default.secret.id)
            .field(
                "post_quantum",
                &self
                    .post_quantum
                    .iter()
                    .map(|k| k.secret.id.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// The cryptosuite a key of `key_type` signs with, or `None` for a key that
/// cannot sign a Trust Task (an X25519 key-agreement key, say).
///
/// The suite follows from the key; nothing else chooses it. ML-DSA, one
/// suite per parameter set:
///
/// - ML-DSA-44 signs `mldsa44-jcs-2024` and ML-DSA-65 `mldsa65-jcs-2024`
///   (W3C Quantum-Resistant Cryptosuites);
/// - ML-DSA-87 signs `mldsa87-jcs-2024`, which the W3C suites do not define:
///   affinidi-data-integrity defines it after them (JCS, SHA-512, base58btc)
///   and makes it the suite of an ML-DSA-87 key.
///
/// The `proofValue` is base64url (`u`) for `mldsa44-jcs-2024` and
/// `mldsa65-jcs-2024`, as W3C Quantum-Resistant Cryptosuites v1.0 requires,
/// and base58btc (`z`) for `mldsa87-jcs-2024`, as affinidi-data-integrity
/// 0.10.2 and later sign them. A requester verifying with trust-tasks-proof
/// 0.46.1 or later admits all three; one on an earlier trust-tasks-proof
/// refuses an ML-DSA-44 or ML-DSA-65 reply.
///
/// A key with no suite is passed over: [`ReplySigner::from_profile`] goes on
/// to the profile's next signing key.
fn suite_for(key_type: KeyType) -> Option<CryptoSuite> {
    match key_type {
        KeyType::Ed25519 => Some(CryptoSuite::EddsaJcs2022),
        KeyType::P256 | KeyType::P384 => Some(CryptoSuite::EcdsaJcs2019),
        KeyType::MlDsa44 => Some(CryptoSuite::MlDsa44Jcs2024),
        KeyType::MlDsa65 => Some(CryptoSuite::MlDsa65Jcs2024),
        KeyType::MlDsa87 => Some(CryptoSuite::MlDsa87Jcs2024),
        _ => None,
    }
}

impl ReplySigner {
    /// Sign every reply with `secret`. Its `id` must be a verification method
    /// of the registry's DID, listed there under `authentication`; `None` if
    /// it is not a key type that can sign.
    pub fn new(secret: Secret) -> Option<Self> {
        Some(Self {
            default: SigningKey::new(secret)?,
            post_quantum: Vec::new(),
        })
    }

    /// The operational keys among a DIDComm profile's `secrets`: the signing
    /// keys that are verification methods of `did`. The profile's other keys
    /// are key-agreement keys, which cannot sign. `None` when it holds no
    /// signing key.
    pub fn from_profile(did: &str, secrets: &[Secret]) -> Option<Self> {
        let keys: Vec<SigningKey> = secrets
            .iter()
            .filter(|s| s.id.split('#').next() == Some(did) && s.id.contains('#'))
            .filter_map(|s| SigningKey::new(s.clone()))
            .collect();
        let default = keys
            .iter()
            .find(|k| !k.is_ml_dsa())
            .or_else(|| keys.first())?
            .clone();
        let post_quantum = keys.into_iter().filter(SigningKey::is_ml_dsa).collect();
        Some(Self {
            default,
            post_quantum,
        })
    }

    /// The operational keys of the registry `config` describes: its DIDComm
    /// profile's signing keys.
    pub fn for_config(config: &crate::configs::TrustRegistryConfig) -> Option<Self> {
        let profile = &config.didcomm_config.profile_config;
        Self::from_profile(&profile.did, &profile.secrets)
    }

    /// The verification method that answers requests not signed with ML-DSA.
    pub fn verification_method(&self) -> &str {
        &self.default.secret.id
    }

    /// `doc` with a proof by the key that answers requests not signed with
    /// ML-DSA. `doc.issuer` must already be the DID this key belongs to.
    pub async fn sign<P: Serialize + DeserializeOwned>(
        &self,
        doc: &TrustTask<P>,
    ) -> Result<TrustTask<P>, String> {
        self.default.sign(doc).await
    }

    /// `doc`, a reply to a request whose proof is under `request_cryptosuite`
    /// (`None`: the request carried none), with a proof by the key that
    /// answers it (see [`ReplySigner`]). `doc.issuer` must already be the DID
    /// the keys belong to.
    pub async fn sign_answering<P: Serialize + DeserializeOwned>(
        &self,
        doc: &TrustTask<P>,
        request_cryptosuite: Option<&str>,
    ) -> Result<TrustTask<P>, String> {
        let key = self.key_answering(request_cryptosuite);
        let signed = key.sign(doc).await?;
        debug!(
            reply = %doc.id,
            key = %key.secret.id,
            cryptosuite = %key.suite,
            request_cryptosuite = request_cryptosuite.unwrap_or("none"),
            "Trust Task reply signed"
        );
        Ok(signed)
    }

    /// The key that answers a request whose proof is under
    /// `request_cryptosuite`: an ML-DSA key of the same parameter set when the
    /// profile holds one, else its first ML-DSA key, for an ML-DSA suite; the
    /// default key for anything else, or when the profile has no ML-DSA key.
    ///
    /// The suite is the requester's claim, read whether or not its proof
    /// verifies (a refusal is signed too). Following it is safe: it only
    /// chooses which of the registry's own keys signs, and a requester that
    /// claims an ML-DSA suite it cannot verify refuses only its own reply.
    fn key_answering(&self, request_cryptosuite: Option<&str>) -> &SigningKey {
        match request_cryptosuite {
            Some(suite) if suite.starts_with(ML_DSA_SUITE_PREFIX) => self
                .post_quantum
                .iter()
                .find(|k| k.suite.to_string() == suite)
                .or_else(|| self.post_quantum.first())
                .unwrap_or(&self.default),
            _ => &self.default,
        }
    }

    /// Log, once at startup, which keys sign replies.
    pub(crate) fn log_keys(&self) {
        match self.post_quantum.first() {
            Some(post_quantum) if !self.default.is_ml_dsa() => info!(
                key = %self.default.secret.id,
                suite = %self.default.suite,
                post_quantum_key = %post_quantum.secret.id,
                post_quantum_suite = %post_quantum.suite,
                "Trust Task replies follow the request's proof: a request whose proof names an \
                 ML-DSA suite is answered with the post-quantum key, any other with the \
                 classical key"
            ),
            _ => info!(
                key = %self.default.secret.id,
                suite = %self.default.suite,
                "Trust Task replies are signed with this key"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_operational_key_is_picked_over_the_key_agreement_key() {
        let did = "did:peer:2.Vz6Mk.Ez6LS";
        let mut agreement = Secret::generate_x25519(None, Some(&[2; 32])).expect("x25519");
        agreement.id = format!("{did}#key-2");
        let mut signing = Secret::generate_ed25519(None, Some(&[1; 32]));
        signing.id = format!("{did}#key-1");

        let signer = ReplySigner::from_profile(did, &[agreement, signing]).expect("a signer");
        assert_eq!(signer.verification_method(), format!("{did}#key-1"));
    }

    /// Each ML-DSA parameter set signs with its own suite, in that suite's
    /// encoding, and the reply verifies against the key both through
    /// affinidi-data-integrity directly and through trust-tasks-proof's
    /// verifier, as a requester verifies it.
    #[tokio::test]
    #[allow(deprecated)] // the 0.1 record type names the document
    async fn an_ml_dsa_key_signs_replies_with_its_parameter_sets_suite() {
        use affinidi_data_integrity::{DataIntegrityProof, VerifyOptions, did_vm::DidKeyResolver};
        use trust_tasks_proof::affinidi::Verifier;
        use trust_tasks_rs::{Payload as _, ProofVerifier as _};

        for (throwaway, suite, base) in [
            (
                Secret::generate_ml_dsa_44(None, Some(&[4; 32])),
                "mldsa44-jcs-2024",
                'u',
            ),
            (
                Secret::generate_ml_dsa_65(None, Some(&[5; 32])),
                "mldsa65-jcs-2024",
                'u',
            ),
            (
                Secret::generate_ml_dsa_87(None, Some(&[6; 32])),
                "mldsa87-jcs-2024",
                'z',
            ),
        ] {
            // did:key:u…#vm, the did:key form for ML-DSA
            // (w3c-ccg/did-key-spec#78).
            let public = throwaway.get_public_multikey().expect("multikey");
            let did = format!("did:key:{public}");
            let mut key = throwaway;
            key.id = format!("{did}#vm");

            let signer = ReplySigner::new(key).expect("ML-DSA signs");
            let mut doc = TrustTask::new(
                "reply-1",
                crate::trust_tasks::payloads::RecordPutRequest::type_uri(),
                serde_json::json!({}),
            );
            doc.issuer = Some(did);
            let signed = signer.sign(&doc).await.expect("signed");

            let proof = signed.proof.as_ref().expect("a proof");
            let proof = proof.as_single().expect("one proof");
            assert_eq!(proof.cryptosuite, suite);
            assert!(proof.proof_value.starts_with(base), "{suite}");

            let mut unsigned = serde_json::to_value(&signed).unwrap();
            let proof: DataIntegrityProof =
                serde_json::from_value(unsigned.as_object_mut().unwrap().remove("proof").unwrap())
                    .unwrap();
            proof
                .verify(&unsigned, &DidKeyResolver, VerifyOptions::new())
                .await
                .unwrap_or_else(|e| panic!("{suite}: {e}"));

            Verifier::for_did_key()
                .verify(&signed)
                .await
                .unwrap_or_else(|e| panic!("{suite}: {e:?}"));
        }
    }

    /// The suite is the key's parameter set's, never another's.
    #[test]
    fn each_ml_dsa_parameter_set_has_its_own_suite() {
        assert_eq!(
            suite_for(KeyType::MlDsa44),
            Some(CryptoSuite::MlDsa44Jcs2024)
        );
        assert_eq!(
            suite_for(KeyType::MlDsa65),
            Some(CryptoSuite::MlDsa65Jcs2024)
        );
        assert_eq!(
            suite_for(KeyType::MlDsa87),
            Some(CryptoSuite::MlDsa87Jcs2024)
        );
    }

    /// An ML-DSA key read from an RFC 9964 AKP `privateKeyJwk`, as a profile
    /// bundle may deliver it, signs replies like a generated one.
    #[test]
    fn an_ml_dsa_secret_from_an_akp_jwk_signs_replies() {
        let did = "did:web:registry.example";
        for generated in [
            Secret::generate_ml_dsa_44(Some(&format!("{did}#key-1")), Some(&[7; 32])),
            Secret::generate_ml_dsa_65(Some(&format!("{did}#key-1")), Some(&[8; 32])),
            Secret::generate_ml_dsa_87(Some(&format!("{did}#key-1")), Some(&[9; 32])),
        ] {
            let jwk = generated.to_ml_dsa_jwk().expect("an AKP JWK");
            let read: Secret = serde_json::from_value(serde_json::json!({
                "id": format!("{did}#key-1"),
                "type": "JsonWebKey2020",
                "privateKeyJwk": jwk,
            }))
            .expect("an AKP privateKeyJwk secret");
            assert_eq!(read.get_key_type(), generated.get_key_type());

            let signer = ReplySigner::from_profile(did, &[read]).expect("a signer");
            assert_eq!(signer.verification_method(), format!("{did}#key-1"));
            assert_eq!(
                Some(signer.default.suite),
                suite_for(generated.get_key_type())
            );
        }
    }

    /// A profile as `setup-trust-registry --post-quantum` generates it.
    fn post_quantum_profile(did: &str) -> Vec<Secret> {
        vec![
            Secret::generate_ed25519(Some(&format!("{did}#key-1")), Some(&[1; 32])),
            Secret::generate_x25519(Some(&format!("{did}#key-2")), Some(&[2; 32])).unwrap(),
            Secret::generate_ml_dsa_87(Some(&format!("{did}#key-3")), Some(&[3; 32])),
            Secret::generate_ml_kem_768(Some(&format!("{did}#key-4")), None),
        ]
    }

    /// An ML-DSA-signed request, of any parameter set, is answered with the
    /// ML-DSA-87 key; a classical, unknown or missing suite with the Ed25519
    /// key, whichever order the profile lists them in.
    #[test]
    fn a_reply_follows_the_family_of_the_requests_proof() {
        let did = "did:web:registry.example";
        let mut reversed = post_quantum_profile(did);
        reversed.reverse();
        for secrets in [post_quantum_profile(did), reversed] {
            let signer = ReplySigner::from_profile(did, &secrets).expect("a signer");
            assert_eq!(signer.verification_method(), format!("{did}#key-1"));
            for (request, key, suite) in [
                (
                    Some("mldsa87-jcs-2024"),
                    "key-3",
                    CryptoSuite::MlDsa87Jcs2024,
                ),
                (
                    Some("mldsa44-jcs-2024"),
                    "key-3",
                    CryptoSuite::MlDsa87Jcs2024,
                ),
                (
                    Some("mldsa65-rdfc-2024"),
                    "key-3",
                    CryptoSuite::MlDsa87Jcs2024,
                ),
                (Some("eddsa-jcs-2022"), "key-1", CryptoSuite::EddsaJcs2022),
                (Some("ecdsa-jcs-2019"), "key-1", CryptoSuite::EddsaJcs2022),
                (
                    Some("some-future-suite"),
                    "key-1",
                    CryptoSuite::EddsaJcs2022,
                ),
                (None, "key-1", CryptoSuite::EddsaJcs2022),
            ] {
                let chosen = signer.key_answering(request);
                assert_eq!(chosen.secret.id, format!("{did}#{key}"), "{request:?}");
                assert_eq!(chosen.suite, suite, "{request:?}");
            }
        }
    }

    /// With more than one ML-DSA key, the request's own parameter set answers
    /// it when the profile holds that set.
    #[test]
    fn the_requests_ml_dsa_parameter_set_answers_when_the_profile_has_it() {
        let did = "did:web:registry.example";
        let mut secrets = post_quantum_profile(did);
        secrets.push(Secret::generate_ml_dsa_44(
            Some(&format!("{did}#key-5")),
            Some(&[5; 32]),
        ));
        let signer = ReplySigner::from_profile(did, &secrets).expect("a signer");
        for (request, key) in [
            ("mldsa44-jcs-2024", "key-5"),
            ("mldsa87-jcs-2024", "key-3"),
            ("mldsa65-jcs-2024", "key-3"),
        ] {
            let chosen = signer.key_answering(Some(request));
            assert_eq!(chosen.secret.id, format!("{did}#{key}"), "{request}");
        }
    }

    /// A classical profile answers an ML-DSA-signed request with its classical
    /// key; a profile with only an ML-DSA key answers every request with it.
    #[test]
    fn a_profile_answers_with_the_only_family_it_has() {
        let did = "did:web:registry.example";
        let classical: Vec<Secret> = post_quantum_profile(did).into_iter().take(2).collect();
        let signer = ReplySigner::from_profile(did, &classical).expect("a signer");
        let chosen = signer.key_answering(Some("mldsa87-jcs-2024"));
        assert_eq!(chosen.suite, CryptoSuite::EddsaJcs2022);

        let ml_dsa_only = vec![Secret::generate_ml_dsa_87(
            Some(&format!("{did}#key-1")),
            Some(&[3; 32]),
        )];
        let signer = ReplySigner::from_profile(did, &ml_dsa_only).expect("a signer");
        for request in [None, Some("eddsa-jcs-2022"), Some("mldsa87-jcs-2024")] {
            let chosen = signer.key_answering(request);
            assert_eq!(chosen.suite, CryptoSuite::MlDsa87Jcs2024, "{request:?}");
        }
    }

    /// The proof on the reply is the chosen key's: its suite, its
    /// verification method, the `authentication` purpose.
    #[tokio::test]
    #[allow(deprecated)] // the 0.1 record type names the document
    async fn sign_answering_puts_the_chosen_keys_proof_on_the_reply() {
        use trust_tasks_rs::Payload as _;

        let did = "did:web:registry.example";
        let signer = ReplySigner::from_profile(did, &post_quantum_profile(did)).expect("a signer");
        let mut doc = TrustTask::new(
            "reply-1",
            crate::trust_tasks::payloads::RecordPutRequest::type_uri(),
            serde_json::json!({}),
        );
        doc.issuer = Some(did.to_string());
        for (request, key, suite) in [
            (Some("mldsa87-jcs-2024"), "key-3", "mldsa87-jcs-2024"),
            (None, "key-1", "eddsa-jcs-2022"),
        ] {
            let signed = signer
                .sign_answering(&doc, request)
                .await
                .unwrap_or_else(|e| panic!("{request:?}: {e}"));
            let proof = signed.proof.as_ref().expect("a proof");
            let proof = proof.as_single().expect("one proof");
            assert_eq!(proof.cryptosuite, suite);
            assert_eq!(proof.verification_method, format!("{did}#{key}"));
            assert_eq!(proof.proof_purpose, WRITE_PROOF_PURPOSE);
            assert!(proof.proof_value.starts_with('z'), "{}", proof.proof_value);
        }
    }

    #[test]
    fn a_key_of_another_did_is_never_picked() {
        let mut other = Secret::generate_ed25519(None, Some(&[1; 32]));
        other.id = "did:example:someone-else#key-1".to_string();
        assert!(ReplySigner::from_profile("did:example:registry", &[other]).is_none());
    }
}
