//! The pickup listener's delivery semantics, driven through
//! [`Listener::dispatch`] with a fake handler and an ATM that has no mediator
//! (so nothing reaches a network; acks are attempted and fail, which the
//! listener tolerates by design).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use affinidi_tdk::common::{TDKSharedState, config::TDKConfig};
use affinidi_tdk::messaging::config::ATMConfig;
use serde_json::json;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::delivery::Claim;
use super::mediator_functions::{Work, lock_ledger};
use super::*;

/// What the fake handler does with each message.
#[derive(Clone, Copy)]
enum Behaviour {
    Succeed,
    Fail,
    /// Wait for `release` before succeeding.
    Block,
}

struct Fake {
    behaviour: Behaviour,
    calls: AtomicUsize,
    running: AtomicUsize,
    release: Notify,
}

impl Fake {
    fn new(behaviour: Behaviour) -> Self {
        Self {
            behaviour,
            calls: AtomicUsize::new(0),
            running: AtomicUsize::new(0),
            release: Notify::new(),
        }
    }
}

#[async_trait]
impl MessageHandler for Fake {
    async fn handle(
        &self,
        _atm: &Arc<ATM>,
        _profile: &Arc<ATMProfile>,
        _message: Message,
        _meta: UnpackMetadata,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.running.fetch_add(1, Ordering::SeqCst);
        if let Behaviour::Block = self.behaviour {
            self.release.notified().await;
        }
        self.running.fetch_sub(1, Ordering::SeqCst);
        match self.behaviour {
            Behaviour::Fail => Err("repository unavailable".into()),
            _ => Ok(()),
        }
    }
}

async fn listener(behaviour: Behaviour, max_inflight: usize) -> (Arc<Listener<Fake>>, Arc<Fake>) {
    let tdk = TDKSharedState::new(
        TDKConfig::builder()
            .with_load_environment(false)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let atm = Arc::new(
        ATM::new(ATMConfig::builder().build().unwrap(), Arc::new(tdk))
            .await
            .unwrap(),
    );
    let profile = Arc::new(
        ATMProfile::new(
            &atm,
            Some("registry".into()),
            "did:example:registry".into(),
            None,
        )
        .await
        .unwrap(),
    );
    let fake = Arc::new(Fake::new(behaviour));
    let listener = Listener::new(atm, profile, fake.clone(), CancellationToken::new())
        .with_max_inflight(max_inflight);
    (Arc::new(listener), fake)
}

fn work() -> Work {
    let message = Message::build(
        "m".to_string(),
        "https://example.org/x".to_string(),
        json!({}),
    )
    .finalize();
    Work::DidComm(Box::new(message), Box::default())
}

/// What a fresh copy of `id` would get, without disturbing it for long: a
/// `Dispatch` answer is a claim, so it is released again.
fn peek(listener: &Listener<Fake>, id: &str) -> Claim {
    let mut ledger = lock_ledger(&listener.ledger);
    let claim = ledger.claim(id, Instant::now());
    if claim == Claim::Dispatch {
        ledger.release(id);
    }
    claim
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_handled_message_is_marked_for_ack_and_not_handled_again() {
    let (listener, fake) = listener(Behaviour::Succeed, 4).await;
    listener.dispatch("m1".into(), work()).await;
    until("the handler to finish", || {
        peek(&listener, "m1") == Claim::AlreadyHandled
    })
    .await;
    // The offline sync fetches it again because the ack has not landed.
    listener.dispatch("m1".into(), work()).await;
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_failing_handler_leaves_the_message_queued_for_redelivery() {
    let (listener, fake) = listener(Behaviour::Fail, 4).await;
    listener.dispatch("m1".into(), work()).await;
    until("the handler to run", || {
        fake.calls.load(Ordering::SeqCst) == 1
    })
    .await;
    // Not acked: a redelivery is dispatched again.
    until("the failure to be recorded", || {
        peek(&listener, "m1") == Claim::Dispatch
    })
    .await;
    listener.dispatch("m1".into(), work()).await;
    until("the retry", || fake.calls.load(Ordering::SeqCst) == 2).await;
}

#[tokio::test]
async fn a_message_fetched_by_both_consumers_is_handled_once() {
    let (listener, fake) = listener(Behaviour::Block, 4).await;
    // The live stream takes it…
    listener.dispatch("m1".into(), work()).await;
    until("the handler to start", || {
        fake.running.load(Ordering::SeqCst) == 1
    })
    .await;
    // …and the offline sync fetches it before the ack.
    listener.dispatch("m1".into(), work()).await;
    assert_eq!(peek(&listener, "m1"), Claim::InFlight);
    fake.release.notify_waiters();
    until("the handler to finish", || {
        peek(&listener, "m1") == Claim::AlreadyHandled
    })
    .await;
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_message_beyond_the_handler_limit_waits_for_a_slot() {
    let (listener, fake) = listener(Behaviour::Block, 1).await;
    listener.dispatch("m1".into(), work()).await;
    until("the first handler to start", || {
        fake.running.load(Ordering::SeqCst) == 1
    })
    .await;

    let second = tokio::spawn({
        let listener = listener.clone();
        async move { listener.dispatch("m2".into(), work()).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !second.is_finished(),
        "the second message was taken while the only slot was busy"
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);

    fake.release.notify_waiters();
    second.await.unwrap();
    until("the second handler to start", || {
        fake.calls.load(Ordering::SeqCst) == 2
    })
    .await;
    fake.release.notify_waiters();
}

#[tokio::test]
async fn shutdown_while_waiting_for_a_slot_leaves_the_message_unclaimed() {
    let (listener, fake) = listener(Behaviour::Block, 1).await;
    listener.dispatch("m1".into(), work()).await;
    until("the first handler to start", || {
        fake.running.load(Ordering::SeqCst) == 1
    })
    .await;
    let second = tokio::spawn({
        let listener = listener.clone();
        async move { listener.dispatch("m2".into(), work()).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    listener.shutdown.cancel();
    second.await.unwrap();
    assert_eq!(peek(&listener, "m2"), Claim::Dispatch);
    fake.release.notify_waiters();
}

#[tokio::test]
async fn the_receive_loop_ends_on_shutdown() {
    let (listener, _) = listener(Behaviour::Succeed, 1).await;
    listener.shutdown.cancel();
    let result = tokio::time::timeout(Duration::from_secs(5), listener.receive_until_shutdown())
        .await
        .expect("the receive loop observes the shutdown token");
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test]
async fn a_profile_without_a_live_transport_ends_the_receive_loop_with_an_error() {
    // No mediator, so no websocket: the SDK answers `ProfileError` at once.
    // Retrying that would spin for the life of the process.
    let (listener, _) = listener(Behaviour::Succeed, 1).await;
    let result = tokio::time::timeout(Duration::from_secs(5), listener.receive_until_shutdown())
        .await
        .expect("a dead profile ends the receive loop instead of spinning");
    assert!(result.is_err());
}

/// A queued message the SDK could not unpack (`(None, id)`) is not acked at
/// once: the SDK does not say whether the failure was transient (R1.6). It is
/// kept for the next sync until it has failed often enough, for long enough,
/// and then deleted as undeliverable.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn an_unpackable_queued_message_is_kept_then_given_up_on() {
    use super::delivery::{Ack, GIVE_UP_ATTEMPTS, GIVE_UP_MIN_AGE};

    let (listener, fake) = listener(Behaviour::Succeed, 1).await;
    let start = Instant::now();
    let mut now = start;
    for _ in 0..GIVE_UP_ATTEMPTS {
        assert_eq!(
            listener.undeliverable_at("bad", now).await,
            Some(Ack::Retain),
            "kept before the age bound"
        );
        now += Duration::from_secs(30);
    }
    // Failed often enough; once it has also been failing long enough, it goes.
    let late = start + GIVE_UP_MIN_AGE;
    assert_eq!(
        listener.undeliverable_at("bad", late).await,
        Some(Ack::GiveUp)
    );
    // A copy still queued (the delete did not land) is deleted again.
    assert_eq!(listener.undeliverable_at("bad", late).await, Some(Ack::Now));
    // Nothing reached a handler.
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

/// An undecodable copy of a message another copy of which is being handled
/// is left to that handler.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn an_unpackable_copy_of_an_in_flight_message_is_left_alone() {
    let (listener, fake) = listener(Behaviour::Block, 1).await;
    listener.dispatch("m1".into(), work()).await;
    until("the handler to start", || {
        fake.running.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(listener.undeliverable_at("m1", Instant::now()).await, None);
    fake.release.notify_waiters();
}

/// A handled message's id is kept for the shutdown flush, which sends its
/// deletion directly rather than trusting the background handler's queue to
/// be sent before the connection closes.
#[tokio::test]
async fn a_handled_message_is_kept_for_the_shutdown_flush() {
    let (listener, _fake) = listener(Behaviour::Succeed, 4).await;
    listener.dispatch("m1".into(), work()).await;
    until("the ack to be recorded", || {
        let ids = listener.acks.take_recent(Instant::now());
        let found = ids.iter().any(|id| id == "m1");
        for id in ids {
            listener.acks.record(&id, Instant::now());
        }
        found
    })
    .await;

    // The flush takes them (its direct deletes fail here: no mediator).
    listener.flush_acks().await;
    assert!(listener.acks.take_recent(Instant::now()).is_empty());
}

#[test]
fn recent_acks_forget_ids_outside_the_window() {
    let acks = mediator_functions::RecentAcks::default();
    let start = Instant::now();
    acks.record("old", start);
    acks.record("new", start + mediator_functions::RECENT_ACK_WINDOW);
    let later = start + mediator_functions::RECENT_ACK_WINDOW + Duration::from_secs(1);
    assert_eq!(acks.take_recent(later), vec!["new".to_string()]);
}

/// Closing the registry's own connection is bounded, even when there is no
/// mediator to say goodbye to.
#[tokio::test]
async fn closing_an_owned_connection_is_bounded() {
    let (listener, _fake) = listener(Behaviour::Succeed, 4).await;
    tokio::time::timeout(
        CONNECTION_CLOSE_TIMEOUT + Duration::from_secs(5),
        close_owned_connection(&listener.atm),
    )
    .await
    .expect("bounded");
}

/// A `did:peer:2` with `key` (multibase) under `V` and a fresh X25519 key
/// under `E`; the X25519 secret is named `#key-2`, as the DID resolves it.
fn peer_did(
    signing_multibase: String,
) -> (String, affinidi_tdk::secrets_resolver::secrets::Secret) {
    use affinidi_tdk::did_common::{DID, PeerCreateKey, PeerKeyPurpose};
    use affinidi_tdk::secrets_resolver::secrets::Secret;

    let mut x25519 = Secret::generate_x25519(None, None).unwrap();
    let keys = [
        PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, signing_multibase),
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Encryption,
            x25519.get_public_keymultibase().unwrap(),
        ),
    ];
    let (did, _) = DID::generate_peer(&keys, None).unwrap();
    let did = did.to_string();
    x25519.id = format!("{did}#key-2");
    (did, x25519)
}

/// A DIDComm message signed with an ML-DSA key and authcrypted, from a
/// `did:peer:2` holding that key, unpacks and verifies through an ATM with the
/// registry's (default) unpack policy, which resolves the sender through the
/// resolver cache. Such a DID is over 1800 characters, past the cache's
/// 1000-byte `max_did_size_in_bytes`: it resolves only with the cache's
/// `ml-dsa` feature, which does not count an ML-DSA key the DID carries.
#[tokio::test]
async fn an_ml_dsa_signed_message_from_a_did_peer_unpacks_and_verifies() {
    use affinidi_tdk::affinidi_crypto::jose::key_agreement::{
        Curve, PrivateKeyAgreement, PublicKeyAgreement,
    };
    use affinidi_tdk::didcomm::jwe::encrypt::authcrypt;
    use affinidi_tdk::didcomm::jws::{sign::sign_ml_dsa, verify::MlDsaParameterSet};
    use affinidi_tdk::secrets_resolver::{SecretsResolver, secrets::Secret};

    let tdk = TDKSharedState::new(
        TDKConfig::builder()
            .with_load_environment(false)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let registry_ed25519 = Secret::generate_ed25519(None, None);
    let (registry_did, registry_x25519) =
        peer_did(registry_ed25519.get_public_keymultibase().unwrap());
    tdk.secrets_resolver().insert(registry_x25519.clone()).await;
    let atm = ATM::new(ATMConfig::builder().build().unwrap(), Arc::new(tdk))
        .await
        .unwrap();

    for (set, seed) in [
        (MlDsaParameterSet::MlDsa44, [44u8; 32]),
        (MlDsaParameterSet::MlDsa65, [65u8; 32]),
        (MlDsaParameterSet::MlDsa87, [87u8; 32]),
    ] {
        let signing = match set {
            MlDsaParameterSet::MlDsa44 => Secret::generate_ml_dsa_44(None, Some(&seed)),
            MlDsaParameterSet::MlDsa65 => Secret::generate_ml_dsa_65(None, Some(&seed)),
            _ => Secret::generate_ml_dsa_87(None, Some(&seed)),
        };
        let (did, sender_x25519) = peer_did(signing.get_public_keymultibase().unwrap());
        assert!(did.len() > 1000, "{set}: {}", did.len());
        let signer_kid = format!("{did}#key-1");

        let payload = json!({
            "id": format!("mldsa-{}", seed[0]),
            "type": "https://didcomm.org/test/1.0/msg",
            "from": did,
            "to": [registry_did],
            "body": {},
        })
        .to_string();
        let seal = |signed: String| {
            authcrypt(
                signed.as_bytes(),
                &sender_x25519.id,
                &PrivateKeyAgreement::from_raw_bytes(
                    Curve::X25519,
                    sender_x25519.get_private_bytes(),
                )
                .unwrap(),
                &[(
                    registry_x25519.id.as_str(),
                    &PublicKeyAgreement::from_raw_bytes(
                        Curve::X25519,
                        registry_x25519.get_public_bytes(),
                    )
                    .unwrap(),
                )],
            )
            .unwrap()
        };

        let jwe = seal(sign_ml_dsa(payload.as_bytes(), &signer_kid, set, &seed).unwrap());
        let (message, meta) = atm
            .unpack(&jwe)
            .await
            .unwrap_or_else(|e| panic!("{set}: {e}"));
        assert_eq!(message.from.as_deref(), Some(did.as_str()));
        assert!(meta.authenticated && meta.non_repudiation, "{set}");
        assert_eq!(meta.sign_from.as_deref(), Some(signer_kid.as_str()));

        // Signed by another key of the same parameter set, as this DID's key.
        let forged = seal(sign_ml_dsa(payload.as_bytes(), &signer_kid, set, &[1; 32]).unwrap());
        assert!(atm.unpack(&forged).await.is_err(), "{set}");
    }
}

/// A party with a hosted DID whose document the registry's own builder makes
/// from `secrets`, as `setup-trust-registry` and the runtime publish it.
struct HostedParty {
    did: String,
    secrets: Vec<affinidi_tdk::secrets_resolver::secrets::Secret>,
    doc: serde_json::Value,
}

/// The ML-KEM keys a [`hosted_party`] publishes.
#[derive(Clone, Copy, Debug)]
enum MlKem {
    /// None: a classical party.
    None,
    /// ML-KEM-768 only, as a party made before ML-KEM-1024.
    Only768,
    /// ML-KEM-768 and ML-KEM-1024, as `setup-trust-registry --post-quantum`
    /// generates them.
    Both,
}

/// `did` with Ed25519 `#key-1` and X25519 `#key-2`, plus ML-KEM-768 `#key-4`
/// and ML-KEM-1024 `#key-5` as `ml_kem` says, each through JSON as a profile
/// bundle delivers it.
fn hosted_party(did: &str, ml_kem: MlKem) -> HostedParty {
    use crate::didcomm::did_document::{TransportFlags, build_did_document_value};
    use affinidi_tdk::secrets_resolver::secrets::Secret;

    let mut secrets = vec![
        Secret::generate_ed25519(Some(&format!("{did}#key-1")), None),
        Secret::generate_x25519(Some(&format!("{did}#key-2")), None).unwrap(),
    ];
    if matches!(ml_kem, MlKem::Only768 | MlKem::Both) {
        secrets.push(Secret::generate_ml_kem_768(
            Some(&format!("{did}#key-4")),
            None,
        ));
    }
    if matches!(ml_kem, MlKem::Both) {
        secrets.push(Secret::generate_ml_kem_1024(
            Some(&format!("{did}#key-5")),
            None,
        ));
    }
    let secrets: Vec<Secret> =
        serde_json::from_value(serde_json::to_value(&secrets).unwrap()).unwrap();
    let doc = build_did_document_value(
        did,
        &secrets,
        "did:web:mediator.example",
        None,
        TransportFlags::default(),
    )
    .unwrap();
    HostedParty {
        did: did.to_string(),
        secrets,
        doc,
    }
}

/// An ATM holding `party`'s secrets that resolves DIDs through `resolver`.
async fn atm_for(
    party: &HostedParty,
    resolver: &affinidi_tdk::did_resolver::DIDCacheClient,
) -> ATM {
    use affinidi_tdk::secrets_resolver::SecretsResolver;

    let tdk = TDKSharedState::new(
        TDKConfig::builder()
            .with_load_environment(false)
            .with_did_resolver(resolver.clone())
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    for secret in &party.secrets {
        tdk.secrets_resolver().insert(secret.clone()).await;
    }
    ATM::new(ATMConfig::builder().build().unwrap(), Arc::new(tdk))
        .await
        .unwrap()
}

/// The JWE `alg` of a packed DIDComm message.
fn jwe_alg(packed: &str) -> String {
    use base64::Engine as _;
    let jwe: serde_json::Value = serde_json::from_str(packed).unwrap();
    let protected = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(jwe["protected"].as_str().unwrap())
        .unwrap();
    let header: serde_json::Value = serde_json::from_slice(&protected).unwrap();
    header["alg"].as_str().unwrap().to_string()
}

/// With the ML-KEM keys the registry's builder publishes (and the
/// `pq-hybrid` accept profile it adds with them), a peer whose document opts
/// in the same way authcrypts to the registry with the hybrid envelope, to the
/// recipient's strongest ML-KEM key (1024, then 768), and the receiver's
/// unpack opens it with its ML-KEM secret and reports it as post-quantum. Both
/// directions: a request to the registry and its reply to the client. Either
/// document without an ML-KEM key keeps standard DIDComm v2.1, and the
/// receiver still opens it.
#[tokio::test]
async fn a_peer_that_opts_in_too_authcrypts_to_the_registry_with_the_hybrid_envelope() {
    use affinidi_tdk::did_common::Document;
    use affinidi_tdk::did_resolver::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use affinidi_tdk::didcomm::Message;

    const PQ_1024: &str = "ECDH-1PU+MLKEM1024+A256KW";
    const PQ_768: &str = "ECDH-1PU+MLKEM768+A256KW";
    const CLASSICAL: &str = "ECDH-1PU+A256KW";
    for (registry_keys, client_keys, to_registry, to_client) in [
        (MlKem::Both, MlKem::Both, PQ_1024, PQ_1024),
        (MlKem::Both, MlKem::Only768, PQ_1024, PQ_768),
        (MlKem::Only768, MlKem::Both, PQ_768, PQ_1024),
        (MlKem::Both, MlKem::None, CLASSICAL, CLASSICAL),
        (MlKem::None, MlKem::Both, CLASSICAL, CLASSICAL),
    ] {
        let registry = hosted_party("did:web:registry.example", registry_keys);
        let client = hosted_party("did:web:client.example", client_keys);
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        for party in [&registry, &client] {
            let doc: Document = serde_json::from_value(party.doc.clone()).unwrap();
            resolver.add_did_document(&party.did, doc).await;
        }

        for (sender, recipient, expected_alg) in [
            (&client, &registry, to_registry),
            (&registry, &client, to_client),
        ] {
            let case = format!(
                "registry={registry_keys:?} client={client_keys:?} to {}",
                recipient.did
            );
            let message = Message::build(
                "pq-1".to_string(),
                "https://didcomm.org/test/1.0/msg".to_string(),
                json!({}),
            )
            .from(sender.did.clone())
            .to(recipient.did.clone())
            .finalize();
            let (packed, _) = atm_for(sender, &resolver)
                .await
                .pack_encrypted(&message, &recipient.did, Some(&sender.did), None)
                .await
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(jwe_alg(&packed), expected_alg, "{case}");

            let (unpacked, meta) = atm_for(recipient, &resolver)
                .await
                .unpack(&packed)
                .await
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(unpacked.id, "pq-1", "{case}");
            assert_eq!(unpacked.from.as_deref(), Some(sender.did.as_str()));
            assert!(meta.authenticated && !meta.anonymous_sender, "{case}");
            assert_eq!(meta.post_quantum, expected_alg != CLASSICAL, "{case}");
        }
    }
}
