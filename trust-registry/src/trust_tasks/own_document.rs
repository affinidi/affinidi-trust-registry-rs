//! The registry's own DID document, which says which of its keys sign and
//! with how many algorithms.
//!
//! Position in a profile says nothing about a key's role: a profile may hold a
//! key that is staged for a rotation, one the document no longer lists, or one
//! that signs attestations only. So the registry reads its keys from the
//! document its peers verify against, by role (`authentication`, narrowed by
//! `keyRoles`), and keeps reading it ([`REFRESH_INTERVAL`]): a posture raised or a key removed
//! after startup is followed without a restart. Keys the registry does not
//! hold yet are not fetched here.

use std::sync::Arc;
use std::time::Duration;

use affinidi_tdk::did_common::Document;
use affinidi_tdk::did_common::verification_method::{VerificationMethod, VerificationRelationship};
use affinidi_tdk::did_resolver::DIDCacheClient;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use affinidi_did_common::scid::strip_scid_src;

use crate::trust_tasks::reply::{OwnPosture, ReplySigner};

/// How often the published document is read again.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// The first delay after a read that failed; it doubles up to
/// [`REFRESH_INTERVAL`].
const RETRY_INITIAL: Duration = Duration::from_secs(1);
/// The deadline of one read.
const READ_TIMEOUT: Duration = Duration::from_secs(15);

/// One verification method the document lists for operational messages.
pub(crate) struct OperationalMethod {
    id: String,
    /// Multicodec and public key, when the method's key can be read.
    key: Option<(u64, Vec<u8>)>,
}

impl OperationalMethod {
    /// Its absolute DID URL.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// Whether `secret` is this method's private half: the same id and, where
    /// the document's key can be read, the same key.
    pub(crate) fn is(&self, secret: &Secret) -> bool {
        if strip_scid_src(&secret.id) != self.id {
            return false;
        }
        match (&self.key, public_key(secret)) {
            (Some(listed), Some(held)) => same_key(listed, &held),
            _ => true,
        }
    }

    /// Whether its key signs a classical suite the registry can sign with.
    pub(crate) fn is_classical(&self) -> bool {
        self.key.as_ref().is_some_and(|(codec, _)| {
            [
                affinidi_encoding::ED25519_PUB,
                affinidi_encoding::P256_PUB,
                affinidi_encoding::P384_PUB,
            ]
            .contains(codec)
        })
    }
}

/// The multicodec and public key of `secret`.
fn public_key(secret: &Secret) -> Option<(u64, Vec<u8>)> {
    let multikey = secret.get_public_multikey().ok()?;
    affinidi_encoding::decode_multikey_with_codec(&multikey).ok()
}

/// Whether two decoded keys are the same. A P-256 or P-384 point may be
/// written compressed or not, so only its x coordinate is compared.
fn same_key(a: &(u64, Vec<u8>), b: &(u64, Vec<u8>)) -> bool {
    let x = |key: &(u64, Vec<u8>)| -> Option<Vec<u8>> {
        let len = match key.0 {
            affinidi_encoding::P256_PUB => 32,
            affinidi_encoding::P384_PUB => 48,
            _ => return None,
        };
        key.1.get(1..=len).map(<[u8]>::to_vec)
    };
    a.0 == b.0 && (a.1 == b.1 || matches!((x(a), x(b)), (Some(a), Some(b)) if a == b))
}

/// The verification methods `document` lists for operational messages, which
/// Trust Task replies are, in the document's order (VTI-KEY-081, VTI-KEY-082):
///
/// - a document with key roles: those `keyRoles.operational` names, else the
///   `authentication` entries that are not `attestation` keys;
/// - any other document: its `authentication` entries.
///
/// Every one must be listed under `authentication`, where a requester looks
/// for the key of a reply's proof. A method marked `revoked`, or whose
/// `expires` has passed or cannot be read, is left out.
pub(crate) fn operational_methods(document: &Document) -> Vec<OperationalMethod> {
    let did = strip_scid_src(document.id.as_str()).into_owned();
    let absolute = |id: &str| match id.strip_prefix('#') {
        Some(fragment) => format!("{did}#{fragment}"),
        None => strip_scid_src(id).into_owned(),
    };
    let listed: Vec<(String, Option<&VerificationMethod>)> = document
        .authentication
        .iter()
        .filter_map(|entry| match entry {
            VerificationRelationship::Reference(id) => {
                let id = absolute(id);
                let method = document
                    .verification_method
                    .iter()
                    .find(|m| absolute(m.id.as_str()) == id);
                Some((id, method))
            }
            VerificationRelationship::VerificationMethod(m) => {
                Some((absolute(m.id.as_str()), Some(m.as_ref())))
            }
            _ => None,
        })
        .collect();
    let role = |name: &str| -> Vec<String> {
        document
            .parameters_set
            .get("keyRoles")
            .and_then(|roles| roles.get(name))
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| match entry {
                serde_json::Value::String(id) => Some(absolute(id)),
                entry => entry.get("id")?.as_str().map(absolute),
            })
            .collect()
    };
    let operational = role("operational");
    let attestation = role("attestation");
    let ids: Vec<String> = if operational.is_empty() {
        listed.iter().map(|(id, _)| id.clone()).collect()
    } else {
        operational
    };
    ids.into_iter()
        .filter(|id| !attestation.contains(id))
        .filter_map(|id| listed.iter().find(|(listed, _)| *listed == id))
        .filter_map(|(id, method)| Some((id, (*method)?)))
        .filter(|(_, method)| in_force(method))
        .map(|(id, method)| OperationalMethod {
            id: id.clone(),
            key: method.decode_public_key().ok(),
        })
        .collect()
}

/// Whether `method` is neither revoked nor expired.
fn in_force(method: &VerificationMethod) -> bool {
    method.revoked.is_none()
        && method.expires.as_deref().is_none_or(|expires| {
            affinidi_time::parse_rfc3339(expires).is_ok_and(|at| at > affinidi_time::now())
        })
}

/// Read the registry's published DID document now and every
/// [`REFRESH_INTERVAL`] until `shutdown`, and let it choose what `signer`
/// signs with. A read that fails keeps what the last one chose and is retried
/// sooner.
pub(crate) fn spawn_refresh(
    signer: ReplySigner,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client: Arc<tokio::sync::OnceCell<DIDCacheClient>> = Arc::default();
        let did = signer.did().to_string();
        refresh(&signer, &shutdown, || {
            let (client, did) = (client.clone(), did.clone());
            async move { resolve(&client, &did).await }
        })
        .await;
    })
}

/// Resolve `did` past the resolver's cache, which would answer with the
/// document read last time.
async fn resolve(
    client: &tokio::sync::OnceCell<DIDCacheClient>,
    did: &str,
) -> Result<Document, String> {
    use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;

    let client = client
        .get_or_try_init(|| DIDCacheClient::new(DIDCacheConfigBuilder::default().build()))
        .await
        .map_err(|e| e.to_string())?;
    client.remove(did).await;
    client
        .resolve(did)
        .await
        .map(|resolved| resolved.doc)
        .map_err(|e| e.to_string())
}

/// The loop behind [`spawn_refresh`], over any way of reading the document.
async fn refresh<F, Fut>(signer: &ReplySigner, shutdown: &CancellationToken, mut read: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Document, String>>,
{
    let mut retry = RETRY_INITIAL;
    loop {
        let document = tokio::select! {
            _ = shutdown.cancelled() => return,
            document = tokio::time::timeout(READ_TIMEOUT, read()) => {
                document.unwrap_or_else(|_| Err(format!("no answer in {READ_TIMEOUT:?}")))
            }
        };
        let adopted = document.and_then(|document| signer.adopt(&document));
        let delay = match adopted {
            Ok(changed) => {
                if changed && signer.holds_keys() {
                    signer.log_keys();
                }
                retry = RETRY_INITIAL;
                REFRESH_INTERVAL
            }
            Err(e) => {
                if signer.posture() == OwnPosture::Unread {
                    warn!(
                        did = signer.did(),
                        "the registry's published DID document could not be read, so its \
                         cryptographic posture is unknown and tasks that need a proof are \
                         answered `unavailable`; trying again in {retry:?}: {e}"
                    );
                } else {
                    debug!(
                        did = signer.did(),
                        "the registry's published DID document could not be read; the signing \
                         keys chosen before stay in use, trying again in {retry:?}: {e}"
                    );
                }
                let delay = retry;
                retry = (retry * 2).min(REFRESH_INTERVAL);
                delay
            }
        };
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

/// DID documents for tests of what a posture and key roles change.
#[cfg(test)]
pub(crate) mod fixtures {
    use affinidi_tdk::did_common::Document;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use serde_json::{Value, json};

    pub(crate) fn ed25519(did: &str, name: &str, seed: u8) -> Secret {
        Secret::generate_ed25519(Some(&format!("{did}#{name}")), Some(&[seed; 32]))
    }

    pub(crate) fn ml_dsa_65(did: &str, name: &str, seed: u8) -> Secret {
        Secret::generate_ml_dsa_65(Some(&format!("{did}#{name}")), Some(&[seed; 32]))
    }

    /// `did`'s document listing `operational` under `authentication`, in that
    /// order, as a key-role identity that declares `posture`; with `None`, one
    /// without key roles or a posture.
    pub(crate) fn document_json(
        did: &str,
        operational: &[&Secret],
        posture: Option<&str>,
    ) -> Value {
        let ids: Vec<&str> = operational.iter().map(|s| s.id.as_str()).collect();
        let methods: Vec<Value> = operational
            .iter()
            .map(|s| {
                json!({
                    "id": s.id,
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": s.get_public_multikey().expect("multikey"),
                })
            })
            .collect();
        let mut document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": methods,
            "authentication": ids,
        });
        if let Some(posture) = posture {
            document["keyRoles"] = json!({ "operational": ids });
            document["cryptoPosture"] = json!(posture);
        }
        document
    }

    pub(crate) fn document(did: &str, operational: &[&Secret], posture: Option<&str>) -> Document {
        parse(document_json(did, operational, posture))
    }

    pub(crate) fn parse(document: Value) -> Document {
        serde_json::from_value(document).expect("a DID document")
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{document, document_json, ed25519, ml_dsa_65, parse};
    use super::*;
    use affinidi_did_common::posture::CryptoPosture;
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering};

    const DID: &str = "did:web:registry.example";

    fn ids(document: &Document) -> Vec<String> {
        operational_methods(document)
            .iter()
            .map(|m| m.id().to_string())
            .collect()
    }

    #[test]
    fn without_key_roles_the_authentication_keys_are_operational() {
        let (a, b) = (ed25519(DID, "a", 1), ed25519(DID, "b", 2));
        assert_eq!(
            ids(&document(DID, &[&b, &a], None)),
            [b.id.clone(), a.id.clone()]
        );
    }

    /// Relative references, as a did:peer document writes them.
    #[test]
    fn relative_references_are_read_as_the_documents_own() {
        let a = ed25519(DID, "key-1", 1);
        let mut json = document_json(DID, &[&a], None);
        json["authentication"] = json!(["#key-1"]);
        let methods = operational_methods(&parse(json));
        assert_eq!(methods.len(), 1);
        assert!(methods[0].is(&a));
    }

    /// `keyRoles` narrows `authentication`, never widens it.
    #[test]
    fn key_roles_choose_among_the_authentication_keys() {
        let (a, b, c) = (
            ed25519(DID, "a", 1),
            ed25519(DID, "b", 2),
            ed25519(DID, "c", 3),
        );
        let mut json = document_json(DID, &[&a, &b, &c], Some("classical"));
        json["keyRoles"] = json!({ "operational": ["#b", "#elsewhere"] });
        assert_eq!(ids(&parse(json.clone())), std::slice::from_ref(&b.id));

        json["keyRoles"] = json!({ "attestation": ["#a"] });
        assert_eq!(ids(&parse(json.clone())), [b.id.clone(), c.id.clone()]);

        json["authentication"] = json!(["#a", "#c"]);
        json["keyRoles"] = json!({ "operational": ["#b"] });
        assert!(ids(&parse(json)).is_empty(), "not under authentication");
    }

    #[test]
    fn revoked_and_expired_methods_are_left_out() {
        let (a, b, c, d) = (
            ed25519(DID, "a", 1),
            ed25519(DID, "b", 2),
            ed25519(DID, "c", 3),
            ed25519(DID, "d", 4),
        );
        let mut json = document_json(DID, &[&a, &b, &c, &d], None);
        json["verificationMethod"][0]["revoked"] = json!("2026-01-01T00:00:00Z");
        json["verificationMethod"][1]["expires"] = json!("2026-01-01T00:00:00Z");
        json["verificationMethod"][2]["expires"] = json!("2999-01-01T00:00:00Z");
        json["verificationMethod"][3]["expires"] = json!("soon");
        assert_eq!(ids(&parse(json)), std::slice::from_ref(&c.id));
    }

    /// The same id with another key is not the held key: a reply signed with
    /// it would not verify.
    #[test]
    fn a_method_is_matched_by_key_as_well_as_id() {
        let listed = ed25519(DID, "a", 1);
        let methods = operational_methods(&document(DID, &[&listed], None));
        assert!(methods[0].is(&listed));
        assert!(!methods[0].is(&ed25519(DID, "a", 2)), "another key");
        assert!(!methods[0].is(&ed25519(DID, "b", 1)), "another id");
    }

    /// A P-256 key is written compressed in a Multikey and as two coordinates
    /// in a JWK.
    #[test]
    fn a_p256_key_matches_in_either_encoding() {
        let held = Secret::generate_p256(Some(&format!("{DID}#a")), None).expect("p256");
        let mut json = document_json(DID, &[&held], None);
        assert!(operational_methods(&parse(json.clone()))[0].is(&held));

        let secret = serde_json::to_value(&held).expect("serialises");
        let mut jwk = secret["privateKeyJwk"].clone();
        assert!(jwk.is_object(), "{:?}", secret.as_object().map(|o| o.len()));
        jwk.as_object_mut().expect("an object").remove("d");
        let method = &mut json["verificationMethod"][0];
        method
            .as_object_mut()
            .expect("an object")
            .remove("publicKeyMultibase");
        method["type"] = json!("JsonWebKey2020");
        method["publicKeyJwk"] = jwk;
        assert!(operational_methods(&parse(json))[0].is(&held));
    }

    /// The posture is taken up when the document can be read, and a read that
    /// fails later keeps it.
    #[tokio::test(start_paused = true)]
    async fn the_document_is_read_until_it_answers_and_again_after() {
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        let signer =
            ReplySigner::from_profile(DID, &[classical.clone(), ml_dsa.clone()]).expect("a signer");
        signer.expect_published_document();
        assert_eq!(signer.posture(), OwnPosture::Unread);

        let reads = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let task = tokio::spawn({
            let (signer, shutdown, reads) = (signer.clone(), shutdown.clone(), reads.clone());
            let hybrid = document(DID, &[&classical, &ml_dsa], Some("hybrid"));
            let other = document("did:web:other.example", &[&classical], None);
            async move {
                refresh(&signer, &shutdown, || {
                    let read = reads.fetch_add(1, Ordering::SeqCst);
                    let answer = match read {
                        0 => Err("not yet".to_string()),
                        1 => Ok(other.clone()),
                        2 => Ok(hybrid.clone()),
                        _ => Err("gone".to_string()),
                    };
                    async move { answer }
                })
                .await;
            }
        });

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            signer.posture(),
            OwnPosture::Unread,
            "another DID's document says nothing about this registry"
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(signer.posture(), OwnPosture::Known(CryptoPosture::Hybrid));
        assert_eq!(reads.load(Ordering::SeqCst), 3);

        tokio::time::sleep(REFRESH_INTERVAL + Duration::from_secs(1)).await;
        assert!(reads.load(Ordering::SeqCst) > 3, "read again");
        assert_eq!(signer.posture(), OwnPosture::Known(CryptoPosture::Hybrid));

        shutdown.cancel();
        task.await.expect("ends with the shutdown token");
    }

    /// The published document is followed while the registry runs, up and down,
    /// and never below the configured minimum; with none, it is followed all
    /// the way.
    #[tokio::test(start_paused = true)]
    async fn a_document_read_again_does_not_go_below_the_minimum() {
        use CryptoPosture::{Classical, Hybrid, Pq};
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        for (minimum, expected) in [
            (None, [Hybrid, Pq, Classical]),
            (Some(Hybrid), [Hybrid, Pq, Hybrid]),
        ] {
            for keys in [vec![], vec![classical.clone(), ml_dsa.clone()]] {
                let mut config = crate::configs::TrustRegistryConfig::embedded("/nonexistent");
                config.didcomm_config.profile_config.did = DID.to_string();
                config.didcomm_config.profile_config.secrets = keys;
                config.server_config.min_crypto_posture = minimum;
                let signer = ReplySigner::for_config(&config).expect("a DID");
                let shutdown = CancellationToken::new();
                let task = tokio::spawn({
                    let (signer, shutdown) = (signer.clone(), shutdown.clone());
                    let mut published = [Some("hybrid"), Some("pq"), None]
                        .map(|posture| document(DID, &[&classical, &ml_dsa], posture))
                        .into_iter();
                    async move {
                        refresh(&signer, &shutdown, || {
                            let answer = published.next().ok_or_else(|| "gone".to_string());
                            async move { answer }
                        })
                        .await;
                    }
                });
                tokio::time::sleep(Duration::from_secs(1)).await;
                for posture in expected {
                    assert_eq!(signer.posture(), OwnPosture::Known(posture), "{minimum:?}");
                    tokio::time::sleep(REFRESH_INTERVAL).await;
                }
                shutdown.cancel();
                task.await.expect("ends with the shutdown token");
            }
        }
    }
}
