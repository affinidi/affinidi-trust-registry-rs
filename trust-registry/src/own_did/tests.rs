use std::collections::VecDeque;
use std::sync::Mutex;

use affinidi_did_common::posture::CryptoPosture;
use async_trait::async_trait;
use serde_json::json;

use super::*;
use crate::trust_tasks::own_document::fixtures::{document_json, ed25519, ml_dsa_65};

const DID: &str = "did:webvh:QmA:registry.example";

/// Answers with what it was given, in order, then "unreachable".
#[derive(Default)]
struct Script(Mutex<VecDeque<Result<PublishedDocument, ReadError>>>);

#[async_trait]
impl DocumentSource for Script {
    async fn read(
        &self,
        _did: &str,
        _newest: Option<&DocumentVersion>,
    ) -> Result<PublishedDocument, ReadError> {
        self.0.lock().unwrap().pop_front().unwrap_or_else(gone)
    }
}

fn gone() -> Result<PublishedDocument, ReadError> {
    Err(ReadError::Unavailable("unreachable".to_string()))
}

fn version(number: u32, branch: &str) -> DocumentVersion {
    DocumentVersion {
        number,
        id: format!("{number}-{branch}"),
    }
}

fn published(
    number: u32,
    branch: &str,
    keys: &[&Secret],
    posture: Option<&str>,
) -> PublishedDocument {
    PublishedDocument {
        document: document_json(DID, keys, posture),
        version: Some(version(number, branch)),
    }
}

struct Registry {
    follower: Follower,
    health: Arc<RegistryHealth>,
    _dir: Option<tempfile::TempDir>,
}

/// Start a registry that keeps its state in `dir`.
fn start(
    dir: &std::path::Path,
    did: &str,
    keys: &[&Secret],
    minimum: Option<CryptoPosture>,
) -> Result<Registry, String> {
    let mut config = TrustRegistryConfig::embedded(dir);
    config.didcomm_config.profile_config.did = did.to_string();
    config.didcomm_config.profile_config.secrets = keys.iter().map(|k| (*k).clone()).collect();
    config.server_config.min_crypto_posture = minimum;
    let signer = ReplySigner::for_config(&config).expect("a DID");
    let health = Arc::new(RegistryHealth::new(false));
    health.attach_reply_signer(signer.clone());
    Ok(Registry {
        follower: Follower::open(
            &config,
            signer,
            Some(Arc::new(Script::default())),
            health.clone(),
        )?,
        health,
        _dir: None,
    })
}

fn fresh(keys: &[&Secret], minimum: Option<CryptoPosture>) -> Registry {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = start(dir.path(), DID, keys, minimum).unwrap();
    registry._dir = Some(dir);
    registry
}

impl Registry {
    fn take(&mut self, published: PublishedDocument) -> Result<(), ReadError> {
        self.follower.take(published).inspect_err(|e| {
            self.follower.failed(e, RETRY_INITIAL);
        })
    }

    fn followed(&self) -> Arc<Followed> {
        self.follower.own.current()
    }

    fn number(&self) -> Option<u32> {
        self.followed().version.as_ref().map(|v| v.number)
    }

    fn posture(&self) -> OwnPosture {
        self.follower.signer.posture()
    }
}

/// An old document, another continuation, and one without a proven version
/// change nothing once a proven one was read, even when the source lets them
/// through.
#[test]
fn only_a_later_version_replaces_the_one_read() {
    let (a, b) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
    let mut registry = fresh(&[&a, &b], None);
    registry
        .take(published(3, "x", &[&a, &b], Some("hybrid")))
        .unwrap();
    assert_eq!(registry.health.to_json()["didDocument"], "ok");
    let good = registry.followed();

    let unproven = PublishedDocument {
        version: None,
        ..published(9, "x", &[&a], None)
    };
    let another = PublishedDocument {
        document: document_json("did:webvh:QmB:registry.example", &[&a], None),
        version: Some(version(9, "x")),
    };
    for (refused, state) in [
        (published(2, "x", &[&a], None), "refused"),
        (published(3, "y", &[&a], None), "refused"),
        (unproven, "unreadable"),
        (another, "unreadable"),
    ] {
        registry.take(refused).unwrap_err();
        assert_eq!(registry.followed(), good);
        assert_eq!(registry.posture(), OwnPosture::Known(CryptoPosture::Hybrid));
        let health = registry.health.to_json();
        assert_eq!(health["didDocument"], state);
        assert_eq!(health["status"] == "degraded", state == "refused");
    }

    registry.take(published(4, "x", &[&a], None)).unwrap();
    assert_eq!(registry.number(), Some(4));
    assert_eq!(registry.health.to_json()["status"], "OK");
}

/// The registry starts on the document last read, and refuses an older one,
/// whether or not the host can be reached.
#[test]
fn a_restart_keeps_the_last_good_document() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
    let mut registry = start(dir.path(), DID, &[&a, &b], None).unwrap();
    registry
        .take(published(2, "x", &[&a, &b], Some("hybrid")))
        .unwrap();
    drop(registry);

    let mut registry = start(dir.path(), DID, &[&a, &b], None).unwrap();
    assert_eq!(registry.number(), Some(2));
    assert_eq!(registry.posture(), OwnPosture::Known(CryptoPosture::Hybrid));
    registry.take(published(1, "x", &[&a], None)).unwrap_err();
    assert_eq!(registry.number(), Some(2));

    let path = dir.path().join("own-document.json");
    std::fs::write(&path, "{").unwrap();
    assert!(start(dir.path(), DID, &[&a, &b], None).is_err());
}

/// The document is in the file before anything acts on it: a crash between the
/// two starts on the new one.
#[test]
fn a_crash_after_the_document_is_saved_continues_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (ed25519(DID, "a", 1), ed25519(DID, "b", 2));
    let mut registry = start(dir.path(), DID, &[&a, &b], None).unwrap();
    registry.take(published(1, "x", &[&a], None)).unwrap();
    // The first step of taking up version 2, and no more.
    let new = published(2, "x", &[&b], None);
    registry.follower.record.newest = Some(Proven {
        version: new.version.unwrap(),
        document: new.document,
    });
    registry.follower.save();
    assert_eq!(registry.number(), Some(1), "nothing acted on it");
    drop(registry);

    let registry = start(dir.path(), DID, &[&a, &b], None).unwrap();
    assert_eq!(registry.number(), Some(2));
    assert!(registry.follower.signer.can_sign());
}

/// A file that cannot be written does not keep the registry on an old document;
/// it is said, and tried again.
#[test]
fn a_document_that_cannot_be_saved_is_followed_and_saved_later() {
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(DID, "a", 1);
    let mut registry = start(dir.path(), DID, &[&a], None).unwrap();
    let good = registry.follower.path.clone();
    std::fs::write(dir.path().join("file"), "").unwrap();
    registry.follower.path = dir.path().join("file").join("own.json");
    registry.take(published(1, "x", &[&a], None)).unwrap();
    assert_eq!(registry.number(), Some(1));
    assert_eq!(registry.health.to_json()["status"], "degraded");

    registry.follower.path = good.clone();
    registry.take(published(1, "x", &[&a], None)).unwrap();
    assert_eq!(registry.health.to_json()["status"], "OK");
    assert!(Record::load(&good, DID).unwrap().newest.is_some());
}

/// The operator's minimum holds against every document read while running. One
/// that lists no key set reaching it is followed, since its peers verify
/// against it, but no reply is signed below the minimum.
#[test]
fn a_document_below_the_minimum_posture_signs_nothing_less() {
    use CryptoPosture::Hybrid;
    let (a, b) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
    let mut registry = fresh(&[&a, &b], Some(Hybrid));
    registry
        .take(published(1, "x", &[&a, &b], Some("hybrid")))
        .unwrap();
    assert!(registry.follower.signer.can_sign());

    // The posture lowered, the keys still there: replies stay hybrid.
    registry
        .take(published(2, "x", &[&a, &b], Some("classical")))
        .unwrap();
    assert_eq!(registry.posture(), OwnPosture::Known(Hybrid));
    assert!(registry.follower.signer.can_sign());

    // The ML-DSA key gone too: no reply is signed by the classical key alone.
    registry.take(published(3, "x", &[&a], None)).unwrap();
    assert_eq!(registry.number(), Some(3));
    assert_eq!(registry.posture(), OwnPosture::Known(Hybrid));
    assert!(!registry.follower.signer.can_sign());
    assert_eq!(registry.health.to_json()["status"], "degraded");
}

/// Keys the registry does not hold are named and never sign.
#[test]
fn a_document_naming_keys_not_held_does_not_switch_to_them() {
    let (a, new) = (ed25519(DID, "a", 1), ed25519(DID, "new", 2));
    let mut registry = fresh(&[&a], None);
    let mut told = registry.follower.own_document().subscribe();
    registry.take(published(1, "x", &[&new, &a], None)).unwrap();
    assert!(told.has_changed().unwrap());
    assert_eq!(
        told.borrow_and_update().missing_keys,
        std::slice::from_ref(&new.id)
    );
    assert!(registry.follower.signer.can_sign(), "with the key it holds");
    assert_eq!(registry.health.to_json()["didDocumentKeys"], "missing");
    assert_eq!(registry.health.to_json()["status"], "OK");

    registry.take(published(2, "x", &[&new], None)).unwrap();
    assert!(!registry.follower.signer.can_sign());
    assert_eq!(registry.health.to_json()["status"], "degraded");

    let mut opens = published(3, "x", &[&a], None);
    opens.document["keyAgreement"] = json!([{
        "id": format!("{DID}#ka"),
        "type": "Multikey",
        "controller": DID,
        "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
    }]);
    registry.take(opens).unwrap();
    assert!(registry.follower.signer.can_sign());
    assert_eq!(registry.followed().missing_keys, [format!("{DID}#ka")]);
    assert_eq!(registry.health.to_json()["status"], "degraded");
}

/// A method that proves no version keeps what it had: the signing key and the
/// posture follow the document, and nothing else does.
#[test]
fn an_unproven_document_only_chooses_keys_and_posture() {
    let did = "did:web:registry.example";
    let (a, b) = (ed25519(did, "a", 1), ml_dsa_65(did, "b", 2));
    let dir = tempfile::tempdir().unwrap();
    let mut registry = start(dir.path(), did, &[&a, &b], None).unwrap();
    registry
        .take(PublishedDocument {
            document: document_json(did, &[&a, &b], Some("hybrid")),
            version: None,
        })
        .unwrap();
    assert_eq!(registry.posture(), OwnPosture::Known(CryptoPosture::Hybrid));
    assert_eq!(*registry.followed(), Followed::default());
    assert_eq!(registry.health.to_json()["didDocument"], "unverified");
    assert!(!dir.path().join("own-document.json").exists());
}

/// Read at the start, again after a failure, at every interval, and when asked.
#[tokio::test(start_paused = true)]
async fn the_document_is_read_again_and_when_asked() {
    let a = ed25519(DID, "a", 1);
    let mut registry = fresh(&[&a], None);
    let source = Arc::new(Script::default());
    source.0.lock().unwrap().extend([
        gone(),
        Ok(published(1, "x", &[&a], None)),
        Ok(published(2, "x", &[&a], None)),
        Ok(published(3, "x", &[&a], None)),
    ]);
    registry.follower.source = source;
    let own = registry.follower.own_document();
    let number = || own.current().version.as_ref().map(|v| v.number);
    let shutdown = CancellationToken::new();
    let task = registry.follower.spawn(shutdown.clone());

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(number(), None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(number(), Some(1));
    tokio::time::sleep(REFRESH_INTERVAL).await;
    assert_eq!(number(), Some(2));
    own.refresh();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(number(), Some(3));

    // Unreachable from now on: the last one stays, and an hour later it is
    // said on /health. (The health clock is not tokio's, so only the state.)
    tokio::time::sleep(REFRESH_INTERVAL * 2).await;
    assert_eq!(number(), Some(3));
    assert_eq!(registry.health.to_json()["didDocument"], "unreadable");
    shutdown.cancel();
    task.await.unwrap();
}
