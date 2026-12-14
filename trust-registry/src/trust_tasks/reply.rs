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
use trust_tasks_proof::affinidi::{CryptoSuite, SignOptions, sign_trust_task};
use trust_tasks_rs::TrustTask;

use crate::trust_tasks::proof::WRITE_PROOF_PURPOSE;

/// The registry's operational signing key, which signs every reply.
#[derive(Clone)]
pub struct ReplySigner {
    secret: Arc<Secret>,
    suite: CryptoSuite,
}

impl std::fmt::Debug for ReplySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplySigner")
            .field("verification_method", &self.secret.id)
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
    /// Sign with `secret`. Its `id` must be a verification method of the
    /// registry's DID, listed there under `authentication`; `None` if it is not
    /// a key type that can sign.
    pub fn new(secret: Secret) -> Option<Self> {
        let suite = suite_for(secret.get_key_type())?;
        Some(Self {
            secret: Arc::new(secret),
            suite,
        })
    }

    /// The operational key among a DIDComm profile's `secrets`: the first
    /// signing key that is a verification method of `did`. The profile's other
    /// keys are key-agreement keys, which cannot sign.
    pub fn from_profile(did: &str, secrets: &[Secret]) -> Option<Self> {
        secrets
            .iter()
            .filter(|s| s.id.split('#').next() == Some(did) && s.id.contains('#'))
            .find_map(|s| Self::new(s.clone()))
    }

    /// The operational key of the registry `config` describes: its DIDComm
    /// profile's signing key.
    pub fn for_config(config: &crate::configs::TrustRegistryConfig) -> Option<Self> {
        let profile = &config.didcomm_config.profile_config;
        Self::from_profile(&profile.did, &profile.secrets)
    }

    /// The verification method replies are signed with.
    pub fn verification_method(&self) -> &str {
        &self.secret.id
    }

    /// `doc` with a proof by this key. `doc.issuer` must already be the DID
    /// this key belongs to.
    pub async fn sign<P: Serialize + DeserializeOwned>(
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
        .map_err(|e| e.to_string())?;
        serde_json::from_value(signed).map_err(|e| e.to_string())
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
            assert_eq!(Some(signer.suite), suite_for(generated.get_key_type()));
        }
    }

    #[test]
    fn a_key_of_another_did_is_never_picked() {
        let mut other = Secret::generate_ed25519(None, Some(&[1; 32]));
        other.id = "did:example:someone-else#key-1".to_string();
        assert!(ReplySigner::from_profile("did:example:registry", &[other]).is_none());
    }
}
