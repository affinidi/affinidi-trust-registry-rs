//! A TSP-enabled registry (`transport_flags.tsp`) against a test mediator
//! (`--features tsp`): it receives on the delivery-layer path
//! (`trust_registry::messaging::service`), and must still answer DIDComm, and
//! release its mediator socket and messaging store when it shuts down.
//!
//! `#[ignore]`d like the other routed tests (the test mediator needs Redis):
//!
//! ```text
//! cargo test -p test-trust-registry --features tsp --test tsp_delivery -- --ignored
//! ```

#![cfg(feature = "tsp")]
// `deprecated`: queries with the superseded `registry/recognition/0.1` on
// purpose (the registry still serves it).
#![allow(clippy::unwrap_used, clippy::expect_used, deprecated)]

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_test_mediator::{TestEnvironment, TestMediatorUser};
use affinidi_tdk::messaging::protocols::mediator::acls::AccessListModeType;
use support::{inbox_len, recognition_over_didcomm, sample_record};
use tokio_util::sync::CancellationToken;
use trust_registry::configs::storage::StorageConfig;
use trust_registry::configs::{
    AdminConfig, DidcommConfig, ProfileConfig, ServerConfig, TrustRegistryConfig,
};
use trust_registry::health::WriteStatus;
use trust_registry::messaging::kv::MessagingStore;
use trust_registry::server::{ServerHandle, serve};
use trust_registry::storage::adapters::local_storage::LocalStorage;
use trust_registry::storage::repository::TrustRecordAdminRepository;

/// A registry with TSP enabled, as `TestTrustRegistryBuilder::spawn_with_mediator`
/// builds one but with `transport_flags.tsp` set and its messaging store at
/// `store`.
async fn spawn_tsp_registry(
    env: &TestEnvironment,
    identity: &TestMediatorUser,
    store: &Path,
) -> ServerHandle {
    let repository = Arc::new(LocalStorage::with_records(vec![sample_record()]).unwrap());
    let mut didcomm_config = DidcommConfig {
        is_enabled: true,
        acl_mode: AccessListModeType::ExplicitDeny,
        profile_config: ProfileConfig {
            did: identity.did.clone(),
            alias: "Trust Registry".to_string(),
            secrets: identity.secrets.clone(),
        },
        mediator_did: env.mediator.did().to_string(),
        admin_config: AdminConfig::default(),
        messaging_store_path: Some(store.to_path_buf()),
        ..Default::default()
    };
    didcomm_config.transport_flags.tsp = true;
    let config = Arc::new(TrustRegistryConfig {
        server_config: ServerConfig {
            listen_address: "127.0.0.1:0".to_string(),
            own_document_state_path: Some(store.join("own-document.json")),
            ..Default::default()
        },
        storage_config: StorageConfig::default(),
        didcomm_config,
    });
    let repository: Arc<dyn TrustRecordAdminRepository> = repository;
    serve(config, repository, CancellationToken::new())
        .await
        .expect("serve the registry")
}

/// A TSP-enabled registry answers DIDComm: the delivery-layer path used to
/// take messages off the socket before anything consumed them, and answered
/// none until a reconnect. Shut down and rebuilt in the same process with the
/// same DID and store, it answers again: the first instance released its
/// mediator socket and closed its messaging store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_tsp_enabled_registry_answers_didcomm_and_can_be_rebuilt() {
    let env = TestEnvironment::spawn().await.expect("spawn test mediator");
    let identity = env
        .mediator
        .add_user("trust-registry")
        .await
        .expect("mint the registry identity");
    let client = env.add_user("client").await.expect("add client");
    let store = std::env::temp_dir().join(format!("tr-tsp-delivery-{}", uuid::Uuid::new_v4()));

    let first = spawn_tsp_registry(&env, &identity, &store).await;
    let reply = recognition_over_didcomm(&env, &client, &identity.did).await;
    assert!(reply.recognized, "first instance");
    first.shutdown().await;
    // The SDK's background delete queue is dropped when the ATM shuts down,
    // so the registry deletes what it handled directly before it stops: the
    // mediator holds nothing for it to handle a second time. Polled, because
    // with REST enabled `ServerHandle::shutdown` does not yet wait for the
    // listener's teardown.
    let mut left = usize::MAX;
    for _ in 0..20 {
        left = inbox_len(&env, &identity.did, &identity.secrets).await;
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(
        left, 0,
        "a handled message was left at the mediator by the shutdown"
    );

    let second = spawn_tsp_registry(&env, &identity, &store).await;
    let reply = recognition_over_didcomm(&env, &client, &identity.did).await;
    assert!(reply.recognized, "rebuilt instance");
    assert_eq!(
        second.health().write_status(),
        WriteStatus::Ok,
        "the rebuilt instance's listener failed: {}",
        second.health().to_json()
    );
    second.shutdown().await;

    env.shutdown().await.ok();
    std::fs::remove_dir_all(&store).ok();
}

/// A listener that cannot start is started again, and answers what reached the
/// mediator meanwhile. Its first starts fail here on the messaging store,
/// which another holder has open; a mediator that is down takes the same path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_listener_that_failed_to_start_recovers_by_itself() {
    let env = TestEnvironment::spawn().await.expect("spawn test mediator");
    let identity = env
        .mediator
        .add_user("trust-registry")
        .await
        .expect("mint the registry identity");
    let client = env.add_user("client").await.expect("add client");
    let store = tempfile::tempdir().expect("tempdir");
    // Where the registry keeps the store of the alias "Trust Registry".
    let path = store.path().join("Trust_Registry");
    let held = MessagingStore::open(path.to_str().unwrap()).expect("hold the store");

    let registry = spawn_tsp_registry(&env, &identity, store.path()).await;
    let health = registry.health().clone();
    tokio::time::timeout(Duration::from_secs(10), async {
        while health.write_status() != WriteStatus::Unavailable {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the failed start is reported");

    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(held);
    });
    let reply = recognition_over_didcomm(&env, &client, &identity.did).await;
    release.await.unwrap();
    assert!(reply.recognized, "answered once the listener was up");
    assert_eq!(health.write_status(), WriteStatus::Ok);

    registry.shutdown().await;
    env.shutdown().await.ok();
}
