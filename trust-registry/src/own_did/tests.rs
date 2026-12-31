use std::collections::VecDeque;
use std::sync::Mutex;

use affinidi_did_common::posture::CryptoPosture;
use affinidi_tdk::secrets_resolver::secrets::Secret;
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

/// What this thread logs, from a warning up.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// Record until the guards are dropped. The second subscriber: with one,
    /// tracing asks the thread that first reaches a log line whether to keep it,
    /// and another test's thread says no for all.
    fn start(&self) -> (tracing::Dispatch, tracing::subscriber::DefaultGuard) {
        let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        (second, tracing::subscriber::set_default(subscriber))
    }

    fn lines(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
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
    start_at(dir, did, keys, minimum, "")
}

/// As [`start`], connecting itself to the configured `mediator`, if any.
fn start_at(
    dir: &std::path::Path,
    did: &str,
    keys: &[&Secret],
    minimum: Option<CryptoPosture>,
    mediator: &str,
) -> Result<Registry, String> {
    let mut config = TrustRegistryConfig::embedded(dir);
    config.didcomm_config.mediator_did = mediator.to_string();
    config.didcomm_config.is_enabled = !mediator.is_empty();
    config.didcomm_config.transport_flags.didcomm = !mediator.is_empty();
    config.didcomm_config.profile_config.did = did.to_string();
    config.didcomm_config.profile_config.secrets = keys.iter().map(|k| (*k).clone()).collect();
    config.server_config.min_crypto_posture = minimum;
    let signer = ReplySigner::for_config(&config).expect("a DID");
    let health = Arc::new(RegistryHealth::new(false));
    health.attach_reply_signer(signer.clone());
    let held = HeldKeys::new(&config.didcomm_config.profile_config.secrets);
    Ok(Registry {
        follower: Follower::open(
            &config,
            signer,
            held,
            Some(Arc::new(Script::default())),
            health.clone(),
            config.didcomm_config.is_enabled,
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
        (unproven, "unreadable"),
        (another, "unreadable"),
        (published(2, "x", &[&a], None), "refused"),
        (published(3, "y", &[&a], None), "refused"),
    ] {
        registry.take(refused).unwrap_err();
        assert_eq!(registry.followed(), good);
        assert_eq!(registry.posture(), OwnPosture::Known(CryptoPosture::Hybrid));
        let health = registry.health.to_json();
        assert_eq!(health["didDocument"], state);
        assert_eq!(health["status"] == "degraded", state == "refused");
    }

    // A host that then stops answering does not make it good.
    let e = gone().unwrap_err();
    registry.follower.failed(&e, RETRY_INITIAL);
    assert_eq!(registry.health.to_json()["didDocument"], "refused");
    assert_eq!(registry.health.to_json()["status"], "degraded");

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
/// it is said, and tried again, also while the host serves an old one: after a
/// restart that one is still refused.
#[tokio::test(start_paused = true)]
async fn a_document_that_cannot_be_saved_is_followed_and_saved_later() {
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(DID, "a", 1);
    let mut registry = start(dir.path(), DID, &[&a], None).unwrap();
    let good = registry.follower.path.clone();
    std::fs::write(dir.path().join("file"), "").unwrap();
    let blocked = dir.path().join("file");
    registry.follower.path = blocked.join("own.json");
    let source = Arc::new(Script::default());
    source.0.lock().unwrap().extend([
        Ok(published(2, "x", &[&a], None)),
        Ok(published(1, "x", &[&a], None)),
    ]);
    registry.follower.source = source;
    let (own, health) = (registry.follower.own_document(), registry.health.clone());
    let shutdown = CancellationToken::new();
    let task = registry.follower.spawn(shutdown.clone());
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(own.current().version.as_ref().map(|v| v.number), Some(2));
    assert_eq!(health.to_json()["status"], "degraded");

    // From here on no read succeeds.
    own.refresh();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(health.to_json()["didDocument"], "refused");
    std::fs::remove_file(&blocked).unwrap();
    std::fs::create_dir(&blocked).unwrap();
    tokio::time::sleep(REFRESH_INTERVAL).await;
    shutdown.cancel();
    task.await.unwrap();
    std::fs::rename(blocked.join("own.json"), &good).expect("saved");
    let mut registry = start(dir.path(), DID, &[&a], None).unwrap();
    registry.take(published(1, "x", &[&a], None)).unwrap_err();
    assert_eq!(registry.number(), Some(2));
}

/// Reads that come more often than the next attempt to save do not put it off.
#[tokio::test(start_paused = true)]
async fn reads_do_not_put_off_saving() {
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(DID, "a", 1);
    let mut registry = start(dir.path(), DID, &[&a], None).unwrap();
    let blocked = dir.path().join("file");
    std::fs::write(&blocked, "").unwrap();
    registry.follower.path = blocked.join("own.json");
    let source = Arc::new(Script::default());
    let document = Ok(published(2, "x", &[&a], None));
    source.0.lock().unwrap().push_back(document);
    registry.follower.source = source;
    let own = registry.follower.own_document();
    let shutdown = CancellationToken::new();
    let task = registry.follower.spawn(shutdown.clone());
    tokio::time::sleep(RETRY_INITIAL / 2).await;
    std::fs::remove_file(&blocked).unwrap();
    std::fs::create_dir(&blocked).unwrap();
    for _ in 0..6 {
        own.refresh();
        tokio::time::sleep(RETRY_INITIAL / 2).await;
    }
    assert!(blocked.join("own.json").exists());
    shutdown.cancel();
    task.await.unwrap();
}

/// The same for a move by `MEDIATOR_DID` of a registry whose DID proves no
/// version: a restart would no longer receive at the mediator before.
#[test]
fn a_move_that_cannot_be_saved_is_on_health_without_a_proven_document() {
    let did = "did:web:registry.example";
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(did, "a", 1);
    let start = |mediator| start_at(dir.path(), did, &[&a], None, mediator).unwrap();
    drop(start(A));
    let mut registry = start(B);
    assert_eq!(registry.receives_at(), [B, A]);
    let unproven = || PublishedDocument {
        document: document_json(did, &[&a], None),
        version: None,
    };
    registry.take(unproven()).unwrap();
    assert_eq!(registry.health.to_json()["status"], "OK");
    std::fs::write(dir.path().join("file"), "").unwrap();
    registry.follower.path = dir.path().join("file").join("own.json");
    registry.follower.save();
    assert_eq!(registry.health.to_json()["status"], "degraded");
}

/// Who has the document read again hears how that read ended, and finds what was
/// read. One that fails changes nothing.
#[tokio::test(start_paused = true)]
async fn a_reader_waits_for_the_document_published_now() {
    let (a, b) = (ed25519(DID, "a", 1), ed25519(DID, "b", 2));
    let mut registry = fresh(&[&a, &b], None);
    let source = Arc::new(Script::default());
    let publish = |document| source.0.lock().unwrap().push_back(document);
    publish(Ok(published(1, "x", &[&a], None)));
    registry.follower.source = source.clone();
    let own = registry.follower.own_document();
    let shutdown = CancellationToken::new();
    let task = registry.follower.spawn(shutdown.clone());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let number = || own.current().version.as_ref().map(|v| v.number);
    assert_eq!(number(), Some(1));
    publish(Ok(published(2, "x", &[&b], None)));
    own.read_again().await.unwrap();
    assert_eq!(number(), Some(2));
    publish(Ok(published(1, "x", &[&a], None)));
    own.read_again().await.unwrap_err();
    own.read_again().await.unwrap_err();
    assert_eq!(number(), Some(2));
    shutdown.cancel();
    task.await.unwrap();
    own.read_again().await.unwrap_err();
}

/// Nor is the first mediator known to the next start when it cannot be saved,
/// though none is being left yet.
#[test]
fn a_first_mediator_that_cannot_be_saved_is_on_health() {
    let did = "did:web:registry.example";
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(did, "a", 1);
    let mut registry = start_at(dir.path(), did, &[&a], None, A).unwrap();
    std::fs::write(dir.path().join("file"), "").unwrap();
    registry.follower.path = dir.path().join("file").join("own.json");
    registry.follower.save();
    let document = PublishedDocument {
        document: document_json(did, &[&a], None),
        version: None,
    };
    registry.take(document).unwrap();
    assert_eq!(registry.health.to_json()["status"], "degraded");
}

/// Keys that change while the registry runs sign at once, chosen by the document
/// it follows, and are no longer missing. One that is only staged does not sign.
#[tokio::test(start_paused = true)]
async fn keys_taken_up_while_running_are_used_as_the_document_says() {
    use crate::held_keys::{HeldKey, KeyState};
    let (a, b) = (ed25519(DID, "a", 1), ed25519(DID, "b", 2));
    let mut registry = fresh(&[&a], None);
    let document = published(2, "x", &[&b, &a], None);
    let source = Arc::new(Script::default());
    source.0.lock().unwrap().push_back(Ok(document));
    registry.follower.source = source;
    let (keys, signer) = (
        registry.follower.keys.clone(),
        registry.follower.signer.clone(),
    );
    let (own, health) = (registry.follower.own_document(), registry.health.clone());
    let shutdown = CancellationToken::new();
    let task = registry.follower.spawn(shutdown.clone());
    let settle = || tokio::time::sleep(Duration::from_secs(1));
    settle().await;
    let followed = own.current();
    assert_eq!(followed.missing_keys, std::slice::from_ref(&b.id));
    let listed = followed.listed_keys().unwrap();
    assert_eq!(signer.verification_method(), Some(a.id.clone()));

    let hold = |state| {
        let b = HeldKey::new(b.clone(), state);
        move |held: &[HeldKey]| -> Vec<HeldKey> {
            let others = held.iter().filter(|k| k.id() != b.id()).cloned();
            others.chain([b.clone()]).collect()
        }
    };
    keys.change(&listed, hold(KeyState::Staged)).await.unwrap();
    settle().await;
    assert!(own.current().missing_keys.is_empty());
    assert_eq!(health.to_json()["didDocumentKeys"], "ok");
    assert_eq!(signer.verification_method(), Some(a.id.clone()), "staged");

    keys.change(&listed, hold(KeyState::Active)).await.unwrap();
    settle().await;
    assert_eq!(signer.verification_method(), Some(b.id.clone()));

    // Refused while the document lists no other key: b stays.
    let without = |id: &str| {
        let id = id.to_string();
        move |held: &[HeldKey]| -> Vec<HeldKey> {
            held.iter().filter(|k| k.id() != id).cloned().collect()
        }
    };
    keys.change(&listed, without(&a.id)).await.unwrap();
    keys.change(&listed, without(&b.id)).await.unwrap_err();
    settle().await;
    assert_eq!(signer.verification_method(), Some(b.id.clone()));
    shutdown.cancel();
    task.await.unwrap();
}

/// A change of the keys counts as taken up when the signer uses it and the replies
/// begun with the keys before are signed; also one made before the follower runs.
#[tokio::test(start_paused = true)]
async fn a_change_is_taken_up_when_no_reply_is_signed_with_the_keys_before() {
    use crate::held_keys::{HeldKey, KeyState};
    let (a, b) = (ed25519(DID, "a", 1), ed25519(DID, "b", 2));
    let dir = tempfile::tempdir().unwrap();
    let mut registry = start(dir.path(), DID, &[&a], None).unwrap();
    registry.take(published(2, "x", &[&b], None)).unwrap();
    let keys = registry.follower.keys.clone();
    let signer = registry.follower.signer.clone();
    let listed = registry.follower.own.current().listed_keys().unwrap();
    let hold_b = |_: &[HeldKey]| vec![HeldKey::new(b.clone(), KeyState::Active)];
    keys.change(&listed, hold_b).await.unwrap();
    assert_ne!(signer.verification_method(), Some(b.id.clone()));

    let reply = signer.signing().await;
    let shutdown = CancellationToken::new();
    let task = registry.follower.spawn(shutdown.clone());
    let within = Duration::from_secs(10);
    let early = tokio::time::timeout(within, keys.taken_up()).await;
    assert!(early.is_err(), "a reply is being signed");
    drop(reply);
    let taken_up = tokio::time::timeout(within, keys.taken_up()).await;
    assert!(taken_up.is_ok());
    assert_eq!(signer.verification_method(), Some(b.id.clone()));
    shutdown.cancel();
    task.await.unwrap();
}

/// A document of no proven version that lists a key again it had left out may be
/// an old one: noticed, for a key the registry holds.
#[test]
fn a_signing_key_that_comes_back_without_a_proven_version_is_noticed() {
    let did = "did:web:registry.example";
    let (a, b) = (ed25519(did, "a", 1), ed25519(did, "b", 2));
    let dir = tempfile::tempdir().unwrap();
    let mut registry = start(dir.path(), did, &[&a, &b], None).unwrap();
    let log = Log::default();
    let _logging = log.start();
    let mut take = |keys: &[&Secret]| {
        registry
            .take(PublishedDocument {
                document: document_json(did, keys, None),
                version: None,
            })
            .unwrap();
        registry.follower.listed.clone()
    };
    assert_eq!(take(&[&a]), HashMap::from([(a.id.clone(), true)]));
    assert!(take(&[&b, &a])[&b.id], "a new key is no news");
    assert!(!take(&[&b])[&a.id], "it has left");
    assert_eq!(log.lines(), "", "nothing to warn of so far");
    assert!(take(&[&a, &b])[&a.id], "and is back");
    let warned = log.lines();
    assert!(warned.contains("lists a signing key again"), "{warned}");
    assert!(warned.contains("security_alert=true") && warned.contains(&a.id));
    assert!(!warned.contains(&b.id), "{warned}");
    take(&[&a, &b]);
    assert_eq!(log.lines(), warned, "said once");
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

const A: &str = "did:web:a.example";
const B: &str = "did:web:b.example";

fn at_mediator(number: u32, mediator: &str, key: &Secret) -> PublishedDocument {
    let mut published = published(number, "x", &[key], None);
    published.document["service"] = json!([{
        "id": format!("{DID}#didcomm"),
        "type": "DIDCommMessaging",
        "serviceEndpoint": { "uri": mediator, "accept": ["didcomm/v2"] },
    }]);
    published
}

impl Registry {
    /// The mediators received at.
    fn receives_at(&self) -> Vec<String> {
        let mediators = self.follower.mediators().expect("it connects");
        let mediators = mediators.borrow();
        mediators.iter().map(|m| m.mediator.clone()).collect()
    }
}

/// A new document moves the registry, and an old one replayed, at any moment and
/// after a restart, does not move it back.
#[test]
fn a_document_moves_the_registry_and_an_old_one_does_not_move_it_back() {
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(DID, "a", 1);
    let start = |mediator| start_at(dir.path(), DID, &[&a], None, mediator).unwrap();
    let mut registry = start(A);
    assert_eq!(registry.receives_at(), [A], "before any document was read");
    registry.take(at_mediator(1, A, &a)).unwrap();
    assert_eq!(registry.receives_at(), [A]);

    registry.take(at_mediator(2, B, &a)).unwrap();
    assert_eq!(registry.receives_at(), [B, A]);
    registry.take(at_mediator(1, A, &a)).unwrap_err();
    assert_eq!(registry.receives_at(), [B, A]);
    drop(registry);

    // With the old setting, and the host down or serving the old document.
    let mut registry = start(A);
    assert_eq!(registry.receives_at(), [B, A]);
    registry.take(at_mediator(1, A, &a)).unwrap_err();
    assert_eq!(registry.receives_at(), [B, A]);
}

/// The process ends after the document that moves the registry is saved and
/// before anything acts on it, or before it is saved: the next start receives at
/// both, or at the old one until it reads the document again.
#[test]
fn a_crash_during_the_move_loses_neither_mediator() {
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(DID, "a", 1);
    let start = || start_at(dir.path(), DID, &[&a], None, A).unwrap();
    let mut registry = start();
    registry.take(at_mediator(1, A, &a)).unwrap();
    let before = std::fs::read(dir.path().join("own-document.json")).unwrap();
    registry.take(at_mediator(2, B, &a)).unwrap();
    drop(registry);
    assert_eq!(start().receives_at(), [B, A], "saved in one write");

    std::fs::write(dir.path().join("own-document.json"), before).unwrap();
    let mut registry = start();
    assert_eq!(registry.receives_at(), [A]);
    registry.take(at_mediator(2, B, &a)).unwrap();
    assert_eq!(registry.receives_at(), [B, A]);
}

/// The mediator left is let go of only when its time is over and the registry is
/// connected at the new one.
#[test]
fn the_old_mediator_is_left_only_when_the_new_one_works() {
    use crate::health::MediatorLink;
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(DID, "a", 1);
    let mut registry = start_at(dir.path(), DID, &[&a], None, A).unwrap();
    registry.take(at_mediator(1, A, &a)).unwrap();
    registry.take(at_mediator(2, B, &a)).unwrap();
    drop(registry);
    // Its time is over.
    let path = dir.path().join("own-document.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file["mediators"]["leaving"][0]["until"] = json!(1);
    std::fs::write(&path, file.to_string()).unwrap();

    let mut registry = start_at(dir.path(), DID, &[&a], None, A).unwrap();
    let link = Arc::new(registry.health.link());
    let mediator = registry.follower.mediators().unwrap().borrow()[0].clone();
    registry.health.set_links(vec![MediatorLink {
        mediator,
        health: link.clone(),
    }]);
    registry.follower.leave_mediators();
    assert_eq!(registry.receives_at(), [B, A], "B is not connected yet");
    link.record_mediator_ok();
    registry.follower.leave_mediators();
    assert_eq!(registry.receives_at(), [B]);
    drop(registry);
    let registry = start_at(dir.path(), DID, &[&a], None, A).unwrap();
    assert_eq!(registry.receives_at(), [B], "and stays so");
}

/// Five documents in a row name mediators that do not exist. The one that works
/// is kept, also when the registry was restarted in between.
#[test]
fn wrong_mediators_never_push_out_the_one_that_works() {
    use crate::health::MediatorLink;
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(DID, "a", 1);
    let start = || start_at(dir.path(), DID, &[&a], None, A).unwrap();
    let connect = |registry: &Registry| {
        let in_use = registry.follower.mediators().unwrap().borrow().clone();
        let links = in_use.into_iter().map(|mediator| {
            let health = Arc::new(registry.health.link());
            if mediator.mediator == A {
                health.record_mediator_ok();
            }
            MediatorLink { mediator, health }
        });
        registry.health.set_links(links.collect());
    };
    let mut registry = start();
    registry.take(at_mediator(1, A, &a)).unwrap();
    for number in 2..9 {
        connect(&registry);
        if number == 6 {
            registry.follower.leave_mediators();
            drop(registry);
            // Nothing is connected yet when the next document comes.
            registry = start();
        }
        let wrong = format!("did:web:{number}.example");
        registry.take(at_mediator(number, &wrong, &a)).unwrap();
        let receives_at = registry.receives_at();
        assert_eq!(receives_at[0], wrong);
        assert!(receives_at.contains(&A.to_string()), "{receives_at:?}");
        assert!(receives_at.len() <= 1 + mediators::MAX_LEAVING);
    }
}

/// A document of no proven version moves nothing.
#[test]
fn an_unproven_document_moves_no_mediator() {
    let did = "did:web:registry.example";
    let dir = tempfile::tempdir().unwrap();
    let a = ed25519(did, "a", 1);
    let mut registry = start_at(dir.path(), did, &[&a], None, A).unwrap();
    let mut document = document_json(did, &[&a], None);
    document["service"] = at_mediator(1, B, &a).document["service"].clone();
    registry
        .take(PublishedDocument {
            document,
            version: None,
        })
        .unwrap();
    assert_eq!(registry.receives_at(), [A]);
}
