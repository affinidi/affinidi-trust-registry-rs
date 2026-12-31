//! The registry's keys change while it is connected: the open mediator
//! connection opens what is sealed to a key from the moment it is held, and no
//! longer once it is gone.
//!
//! `#[ignore]`d like the other routed tests:
//!
//! ```text
//! cargo test -p test-trust-registry --features tsp --test live_keys -- --ignored
//! ```

#![cfg(feature = "tsp")]
#![allow(clippy::unwrap_used, clippy::expect_used, deprecated)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_test_mediator::{TestEnvironment, TestUser};
use affinidi_tdk::did_common::Document;
use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
use affinidi_tdk::messaging::protocols::mediator::acls::AccessListModeType;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use support::{
    recognition_over_didcomm, recognition_over_tsp, relate_with_registry, sample_record,
};
use tokio_util::sync::CancellationToken;
use trust_registry::TrustRegistry;
use trust_registry::configs::storage::StorageConfig;
use trust_registry::configs::{DidcommConfig, ProfileConfig, ServerConfig, TrustRegistryConfig};
use trust_registry::health::WriteStatus;
use trust_registry::held_keys::{HeldKey, HeldKeys, KeyState, Listed};
use trust_registry::storage::adapters::local_storage::LocalStorage;

/// The registry's document lists no more than what stays.
struct Original(Vec<Secret>);

impl Listed for Original {
    fn lists(&self, key: &Secret) -> bool {
        self.0.iter().any(|k| k.id == key.id)
    }
    fn may_list(&self, key: &Secret) -> bool {
        self.lists(key)
    }
}

/// The registry's DID, and the document its peers read.
struct Identity {
    did: String,
    secrets: Vec<Secret>,
    document: Value,
}

impl Identity {
    async fn new(env: &TestEnvironment) -> Self {
        let keys = vec![
            (PeerKeyRole::Verification, KeyType::Ed25519),
            (PeerKeyRole::Encryption, KeyType::X25519),
        ];
        let (did, secrets) = DID::generate_did_peer(keys, None).unwrap();
        env.mediator.register_local_did(&did).await.unwrap();
        let resolved = env.tdk.did_resolver().resolve(&did).await.unwrap();
        Self {
            document: serde_json::to_value(&resolved.doc).unwrap(),
            did,
            secrets,
        }
    }

    /// Have the clients seal to `key`, or to the original one.
    async fn seal_to(&self, env: &TestEnvironment, key: Option<&Secret>) {
        let mut document = self.document.clone();
        if let Some(key) = key {
            let methods = document["verificationMethod"].as_array_mut().unwrap();
            methods.push(json!({
                "id": key.id,
                "type": "Multikey",
                "controller": self.did,
                "publicKeyMultibase": key.get_public_multikey().unwrap(),
            }));
            // First, and beside the one the registry still sends with.
            let listed = document["keyAgreement"].as_array_mut().unwrap();
            listed.insert(0, json!(key.id));
        }
        let document: Document = serde_json::from_value(document).unwrap();
        let mut resolver = env.tdk.did_resolver().clone();
        resolver.add_did_document(&self.did, document).await;
    }
}

async fn start(
    env: &TestEnvironment,
    identity: &Identity,
    tsp: bool,
    dir: &std::path::Path,
) -> (HeldKeys, trust_registry::server::ServerHandle) {
    let mut didcomm_config = DidcommConfig {
        is_enabled: true,
        acl_mode: AccessListModeType::ExplicitDeny,
        profile_config: ProfileConfig {
            did: identity.did.clone(),
            alias: "Trust Registry".to_string(),
            secrets: identity.secrets.clone(),
        },
        mediator_did: env.mediator.did().to_string(),
        messaging_store_path: Some(dir.to_path_buf()),
        ..Default::default()
    };
    didcomm_config.transport_flags.tsp = tsp;
    let registry = TrustRegistry::builder(TrustRegistryConfig {
        server_config: ServerConfig {
            listen_address: "127.0.0.1:0".to_string(),
            own_document_state_path: Some(dir.join("own-document.json")),
            ..Default::default()
        },
        storage_config: StorageConfig::default(),
        didcomm_config,
    })
    .repository(Arc::new(
        LocalStorage::with_records(vec![sample_record()]).unwrap(),
    ))
    .shutdown(CancellationToken::new())
    .build()
    .await
    .expect("build the registry");
    let keys = registry.held_keys().clone();
    let server = registry.serve().await.expect("serve the registry");
    (keys, server)
}

async fn ask(env: &TestEnvironment, client: &TestUser, did: &str, over_tsp: bool) {
    let reply = if over_tsp {
        recognition_over_tsp(env, client, did).await
    } else {
        recognition_over_didcomm(env, client, did).await
    };
    assert!(reply.recognized);
}

/// `tsp`: the registry serves TSP, on its other receive path. `over_tsp`: the
/// client asks over it.
async fn keys_change_under_an_open_connection(tsp: bool, over_tsp: bool) {
    let env = TestEnvironment::spawn_with_direct_delivery().await.unwrap();
    let identity = Identity::new(&env).await;
    let client = env.add_user("client").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (keys, server) = start(&env, &identity, tsp, dir.path()).await;
    if over_tsp {
        relate_with_registry(&env, &client, &identity.did).await;
    }
    ask(&env, &client, &identity.did, over_tsp).await;

    // Held beside the old one, before any document of the registry lists it.
    let new = Secret::generate_x25519(Some(&format!("{}#new", identity.did)), None).unwrap();
    let held = HeldKey::new(new.clone(), KeyState::Staged);
    let listed = Original(identity.secrets.clone());
    keys.change(&listed, |keys| {
        keys.iter().cloned().chain([held.clone()]).collect()
    })
    .await
    .unwrap();
    keys.taken_up().await;
    // A peer that reads the new document before the registry does.
    identity.seal_to(&env, Some(&new)).await;
    ask(&env, &client, &identity.did, over_tsp).await;
    // Active in a document the registry follows no more: it does not say so to
    // the connection, which must try the key all the same.
    keys.change(&listed, |keys| {
        let stays = keys.iter().filter(|key| key.public() != held.public());
        let active = HeldKey::new(new.clone(), KeyState::Active);
        stays.cloned().chain([active]).collect()
    })
    .await
    .unwrap();
    keys.taken_up().await;
    ask(&env, &client, &identity.did, over_tsp).await;
    // One that still has the old.
    identity.seal_to(&env, None).await;
    ask(&env, &client, &identity.did, over_tsp).await;

    // Taken out again, it opens nothing; the other is not touched.
    keys.change(&listed, |keys| {
        let stays = keys.iter().filter(|key| key.public() != held.public());
        stays.cloned().collect()
    })
    .await
    .unwrap();
    keys.taken_up().await;
    identity.seal_to(&env, Some(&new)).await;
    let unopened = ask(&env, &client, &identity.did, over_tsp);
    tokio::time::timeout(Duration::from_secs(4), unopened)
        .await
        .expect_err("no key opens it");
    identity.seal_to(&env, None).await;
    ask(&env, &client, &identity.did, over_tsp).await;
    assert_eq!(server.health().write_status(), WriteStatus::Ok);

    server.shutdown().await;
    env.shutdown().await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through the mediator; run with --ignored"]
async fn keys_change_under_an_open_didcomm_connection() {
    keys_change_under_an_open_connection(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through the mediator; run with --ignored"]
async fn keys_change_for_didcomm_with_tsp_on() {
    keys_change_under_an_open_connection(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through the mediator; run with --ignored"]
async fn keys_change_under_an_open_tsp_connection() {
    keys_change_under_an_open_connection(true, true).await;
}

async fn until(server: &trust_registry::server::ServerHandle, status: WriteStatus) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while server.health().write_status() != status {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the status never became {status:?}"));
}

/// With its keys withdrawn the registry leaves the mediator, whatever its document
/// lists, and comes back when it is given keys.
async fn a_registry_without_keys_leaves_the_mediator(tsp: bool) {
    let env = TestEnvironment::spawn_with_direct_delivery().await.unwrap();
    let identity = Identity::new(&env).await;
    let client = env.add_user("client").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (keys, server) = start(&env, &identity, tsp, dir.path()).await;
    ask(&env, &client, &identity.did, false).await;
    assert_eq!(server.health().write_status(), WriteStatus::Ok);

    keys.withdraw().await;
    assert!(keys.current().is_empty() && keys.withdrawn());
    // Every connection and the signer are done with them. The connections are closed
    // after that.
    tokio::time::timeout(Duration::from_secs(15), keys.taken_up())
        .await
        .expect("the connections have let go of the keys");
    until(&server, WriteStatus::Unavailable).await;
    let unanswered = ask(&env, &client, &identity.did, false);
    tokio::time::timeout(Duration::from_secs(4), unanswered)
        .await
        .expect_err("nobody receives");

    let given = identity.secrets.iter().cloned();
    let given: Vec<HeldKey> = given.map(|k| HeldKey::new(k, KeyState::Active)).collect();
    let listed = Original(identity.secrets.clone());
    keys.change(&listed, |_| given).await.unwrap();
    assert!(!keys.withdrawn());
    until(&server, WriteStatus::Ok).await;
    ask(&env, &client, &identity.did, false).await;

    server.shutdown().await;
    env.shutdown().await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through the mediator; run with --ignored"]
async fn a_registry_without_keys_leaves_the_mediator_over_didcomm() {
    a_registry_without_keys_leaves_the_mediator(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trips through the mediator; run with --ignored"]
async fn a_registry_without_keys_leaves_the_mediator_with_tsp_on() {
    a_registry_without_keys_leaves_the_mediator(true).await;
}
