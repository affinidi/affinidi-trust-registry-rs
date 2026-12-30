//! The registry moves from one mediator to another, over two test mediators:
//! what is sent to either is answered at every step.
//!
//! `#[ignore]`d like the other routed tests:
//!
//! ```text
//! cargo test -p test-trust-registry --features tsp --test mediator_move -- --ignored
//! ```

#![cfg(feature = "tsp")]
#![allow(clippy::unwrap_used, clippy::expect_used, deprecated)]

mod support;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use affinidi_messaging_test_mediator::{TestEnvironment, TestUser};
use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
use affinidi_tdk::messaging::protocols::mediator::acls::AccessListModeType;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use support::{
    inbox_len, recognition_over_didcomm, recognition_over_tsp, relate_with_registry, sample_record,
};
use tokio_util::sync::CancellationToken;
use trust_registry::TrustRegistry;
use trust_registry::configs::storage::StorageConfig;
use trust_registry::configs::{DidcommConfig, ProfileConfig, ServerConfig, TrustRegistryConfig};
use trust_registry::own_did::OwnDocument;
use trust_registry::own_did::read::{
    DocumentSource, DocumentVersion, PublishedDocument, ReadError,
};
use trust_registry::server::ServerHandle;
use trust_registry::storage::adapters::local_storage::LocalStorage;

/// The host of the registry's document, which may serve an old one. The checks
/// of the version are the registry's.
#[derive(Default)]
struct Host(Mutex<Option<PublishedDocument>>);

#[async_trait::async_trait]
impl DocumentSource for Host {
    async fn read(
        &self,
        _did: &str,
        _newest: Option<&DocumentVersion>,
    ) -> Result<PublishedDocument, ReadError> {
        let document = self.0.lock().unwrap().clone();
        document.ok_or_else(|| ReadError::Unavailable("the host is down".to_string()))
    }
}

struct Setup {
    old: TestEnvironment,
    new: TestEnvironment,
    /// A client at each.
    at_old: TestUser,
    at_new: TestUser,
    /// The registry's.
    did: String,
    secrets: Vec<Secret>,
    document: Value,
    host: Arc<Host>,
    dir: tempfile::TempDir,
    tsp: bool,
}

struct Running {
    server: ServerHandle,
    own: OwnDocument,
}

impl Setup {
    async fn new(tsp: bool) -> Self {
        let old = TestEnvironment::spawn_with_direct_delivery()
            .await
            .expect("the old mediator");
        let new = TestEnvironment::spawn_with_direct_delivery()
            .await
            .expect("the new mediator");
        // It names no mediator: one that reads in a did:peer that the registry
        // is at another mediator relays there. The host's document names one.
        let keys = vec![
            (PeerKeyRole::Verification, KeyType::Ed25519),
            (PeerKeyRole::Encryption, KeyType::X25519),
        ];
        let (did, secrets) = DID::generate_did_peer(keys, None).unwrap();
        old.mediator.register_local_did(&did).await.unwrap();
        new.mediator.register_local_did(&did).await.unwrap();
        let resolved = old.tdk.did_resolver().resolve(&did).await.unwrap();
        Self {
            at_old: old.add_user("client").await.unwrap(),
            at_new: new.add_user("client").await.unwrap(),
            document: serde_json::to_value(&resolved.doc).unwrap(),
            old,
            new,
            did,
            secrets,
            host: Arc::default(),
            dir: tempfile::tempdir().unwrap(),
            tsp,
        }
    }

    /// Have the host serve version `number` of the document, naming `mediator`.
    fn serves(&self, number: u32, mediator: &TestEnvironment) {
        let mut document = self.document.clone();
        document["service"] = json!([{
            "id": format!("{}#didcomm", self.did),
            "type": "DIDCommMessaging",
            "serviceEndpoint": { "uri": mediator.mediator.did(), "accept": ["didcomm/v2"] },
        }]);
        *self.host.0.lock().unwrap() = Some(PublishedDocument {
            document,
            version: Some(DocumentVersion {
                number,
                id: format!("{number}-test"),
            }),
        });
    }

    /// Start the registry with `mediator` as its `MEDIATOR_DID`.
    async fn start(&self, mediator: &TestEnvironment) -> Running {
        let mut didcomm_config = DidcommConfig {
            is_enabled: true,
            acl_mode: AccessListModeType::ExplicitDeny,
            profile_config: ProfileConfig {
                did: self.did.clone(),
                alias: "Trust Registry".to_string(),
                secrets: self.secrets.clone(),
            },
            mediator_did: mediator.mediator.did().to_string(),
            messaging_store_path: Some(self.dir.path().to_path_buf()),
            ..Default::default()
        };
        didcomm_config.transport_flags.tsp = self.tsp;
        let registry = TrustRegistry::builder(TrustRegistryConfig {
            server_config: ServerConfig {
                listen_address: "127.0.0.1:0".to_string(),
                own_document_state_path: Some(self.state()),
                ..Default::default()
            },
            storage_config: StorageConfig::default(),
            didcomm_config,
        })
        .repository(Arc::new(
            LocalStorage::with_records(vec![sample_record()]).unwrap(),
        ))
        .own_document_source(self.host.clone())
        .shutdown(CancellationToken::new())
        .build()
        .await
        .expect("build the registry");
        Running {
            own: registry.own_document().expect("it follows its DID").clone(),
            server: registry.serve().await.expect("serve the registry"),
        }
    }

    fn state(&self) -> std::path::PathBuf {
        self.dir.path().join("own-document.json")
    }

    /// Both mediators' clients are answered.
    async fn answers_at_both(&self, step: &str) {
        let (old, new) = tokio::join!(
            recognition_over_didcomm(&self.old, &self.at_old, &self.did),
            recognition_over_didcomm(&self.new, &self.at_new, &self.did),
        );
        assert!(old.recognized && new.recognized, "{step}");
    }
}

impl Running {
    fn health(&self) -> Value {
        self.server.health().to_json()
    }

    /// The mediators received at, and why.
    fn mediators(&self) -> Vec<(String, String)> {
        let text = |v: &Value| v.as_str().unwrap().to_string();
        let health = self.health();
        let of = |m: &Value| (text(&m["did"]), text(&m["role"]));
        let mediators = health["mediators"].as_array();
        mediators.map_or(Vec::new(), |all| all.iter().map(of).collect())
    }

    async fn until(&self, what: &str, holds: impl Fn(&Self) -> bool) {
        for _ in 0..200 {
            if holds(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("not {what}: {}", self.health());
    }
}

/// Let the time of the mediator that is being left be over.
fn end_the_hold(state: &Path) {
    let mut file: Value = serde_json::from_slice(&std::fs::read(state).unwrap()).unwrap();
    file["mediators"]["leaving"][0]["until"] = json!(1);
    std::fs::write(state, file.to_string()).unwrap();
}

async fn a_move_loses_no_message(tsp: bool) {
    let s = Setup::new(tsp).await;
    let did = |env: &TestEnvironment| env.mediator.did().to_string();
    let named = |env, role: &str| (did(env), role.to_string());
    let version = |r: &Running| r.own.current().version.as_ref().map(|v| v.number);

    // At the old mediator only.
    s.serves(1, &s.old);
    let registry = s.start(&s.old).await;
    let reply = recognition_over_didcomm(&s.old, &s.at_old, &s.did).await;
    assert!(reply.recognized);
    registry
        .until("on version 1", |r| version(r) == Some(1))
        .await;
    assert!(registry.mediators().is_empty(), "one is not listed");
    registry.server.shutdown().await;

    // The operator names the new one. The document does not yet.
    let registry = s.start(&s.new).await;
    s.answers_at_both("before the document is published").await;
    assert_eq!(
        registry.mediators(),
        [named(&s.old, "current"), named(&s.new, "next")]
    );

    // The document moves while messages are on their way.
    let moved = async {
        s.serves(2, &s.new);
        registry.own.refresh();
        registry
            .until("on version 2", |r| version(r) == Some(2))
            .await;
    };
    tokio::join!(moved, s.answers_at_both("while the document changes"));
    s.answers_at_both("after the document changed").await;
    let after = [named(&s.new, "current"), named(&s.old, "leaving")];
    assert_eq!(registry.mediators(), after);

    // The host serves the old document again.
    s.serves(1, &s.old);
    registry.own.refresh();
    registry
        .until("refused", |r| r.health()["didDocument"] == "refused")
        .await;
    assert_eq!(registry.mediators(), after);
    s.answers_at_both("with the old document replayed").await;

    // A restart in the middle, still with the old document: what reached either
    // mediator meanwhile is answered.
    registry.server.shutdown().await;
    let restart = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        s.start(&s.new).await
    };
    let (registry, ()) = tokio::join!(restart, s.answers_at_both("over a restart"));
    assert_eq!(registry.mediators(), after);
    registry.server.shutdown().await;

    // The time is over: the old connection is closed, the new one goes on.
    end_the_hold(&s.state());
    let registry = s.start(&s.new).await;
    registry
        .until("at one", |r| {
            r.mediators().is_empty() && r.health()["writes"] != "starting"
        })
        .await;
    let reply = recognition_over_didcomm(&s.new, &s.at_new, &s.did).await;
    assert!(reply.recognized);
    let sent = tokio::time::timeout(
        Duration::from_secs(4),
        recognition_over_didcomm(&s.old, &s.at_old, &s.did),
    );
    sent.await.expect_err("nobody receives at the old one");
    assert_eq!(
        inbox_len(&s.old, &s.did, &s.secrets).await,
        1,
        "it waits there"
    );

    registry.server.shutdown().await;
    s.old.shutdown().await.ok();
    s.new.shutdown().await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through two mediators; run with --ignored"]
async fn a_move_loses_no_message_over_didcomm() {
    a_move_loses_no_message(false).await;
}

/// The same on the receive path of a registry that serves TSP, whose
/// connections share one relationship store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through two mediators; run with --ignored"]
async fn a_move_loses_no_message_with_tsp_on() {
    a_move_loses_no_message(true).await;
}

/// TSP messages are answered at both mediators, and the relationships formed at
/// either are kept over a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through two mediators; run with --ignored"]
async fn tsp_is_answered_at_both_mediators_during_a_move() {
    let s = Setup::new(true).await;
    let both = async || {
        let (old, new) = tokio::join!(
            recognition_over_tsp(&s.old, &s.at_old, &s.did),
            recognition_over_tsp(&s.new, &s.at_new, &s.did),
        );
        assert!(old.recognized && new.recognized);
    };
    s.serves(1, &s.old);
    let registry = s.start(&s.new).await;
    registry
        .until("at both", |r| {
            r.mediators().len() == 2 && r.health()["writes"] == "ok"
        })
        .await;
    tokio::join!(
        relate_with_registry(&s.old, &s.at_old, &s.did),
        relate_with_registry(&s.new, &s.at_new, &s.did),
    );
    both().await;
    s.serves(2, &s.new);
    registry.own.refresh();
    registry
        .until("moved", |r| {
            r.mediators()[0].1 == "current" && r.mediators()[1].1 == "leaving"
        })
        .await;
    both().await;
    registry.server.shutdown().await;
    let registry = s.start(&s.new).await;
    both().await;
    registry.server.shutdown().await;
    s.old.shutdown().await.ok();
    s.new.shutdown().await.ok();
}

/// A mediator that cannot be reached, named by the document, takes nothing from
/// the one that works, and the old one is not closed when its time is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through two mediators; run with --ignored"]
async fn a_mediator_that_is_down_does_not_end_the_old_connection() {
    let s = Setup::new(false).await;
    s.serves(1, &s.old);
    let registry = s.start(&s.old).await;
    registry
        .until("on version 1", |r| r.own.current().version.is_some())
        .await;
    s.new.mediator.shutdown();
    s.serves(2, &s.new);
    registry.own.refresh();
    registry
        .until("at both", |r| r.mediators().len() == 2)
        .await;
    let reply = recognition_over_didcomm(&s.old, &s.at_old, &s.did).await;
    assert!(reply.recognized);
    registry.server.shutdown().await;

    end_the_hold(&s.state());
    let registry = s.start(&s.old).await;
    registry
        .until("read again", |r| r.health()["didDocument"] == "ok")
        .await;
    let reply = recognition_over_didcomm(&s.old, &s.at_old, &s.did).await;
    assert!(reply.recognized);
    assert_eq!(registry.mediators().len(), 2);
    registry.server.shutdown().await;
    s.old.shutdown().await.ok();
}
