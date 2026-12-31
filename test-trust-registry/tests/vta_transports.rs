//! The registry's calls to its VTA over a mediator (`--features vta`, and `tsp`
//! for those over TSP).
//!
//! A stand-in for the VTA answers `contexts/secrets/1.0` or 2.0 and `rotate-keys/1.0` on
//! a test mediator, and the registry's own `startup_profile` and `rotate_did`
//! reach it there. The stand-in's DID document names the mediator, which is all
//! the registry has to find it by.

#![cfg(feature = "vta")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use affinidi_messaging_sdk::messages::fetch::FetchOptions;
use affinidi_messaging_test_mediator::{TestEnvironment, TestMediator, TestUser};
use affinidi_tdk::didcomm::Message;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use trust_registry::configs::vta::{RotateError, VtaConfig, rotate_did};
use trust_tasks_didcomm::ENVELOPE_TYPE;
use trust_tasks_proof::affinidi::{SignOptions, sign_trust_task};
use trust_tasks_rs::{ErrorPayload, RejectReason, TrustTask};
use vta_sdk::trust_tasks::{TASK_CONTEXTS_SECRETS_1_0, TASK_CONTEXTS_SECRETS_2_0};

const ADOPTED: &str = "https://trusttasks.org/spec/vta/contexts/secrets/adopted/0.2";
const CHANGED: &str = "https://trusttasks.org/spec/vta/contexts/secrets/changed/0.2";

/// The DID whose keys the stand-in holds.
const REGISTRY: &str = "did:webvh:QmRegistry:example.com";

/// The answer to one request, signed by the VTA as a real one signs it.
async fn answer(vta: &TestUser, request: &TrustTask<Value>, behaviour: &Behaviour) -> Value {
    let refusal = behaviour.refusal;
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let sealed = behaviour.sealed.load(SeqCst);
    let task = request.type_uri.to_string();
    let withdrawn = behaviour.withdrawn.load(SeqCst);
    let mut reply = if task.contains("/contexts/get/") {
        serde_json::to_value(request.respond_with(
            id,
            json!({
                "id": request.payload["id"],
                "name": "a context",
                "did": *behaviour.context_did.lock().unwrap(),
                "basePath": "m/26'/2'/0'",
                "index": 0,
                "createdAt": "2026-01-01T00:00:00Z",
                "updatedAt": "2026-01-01T00:00:00Z",
            }),
        ))
    } else if withdrawn && task == TASK_CONTEXTS_SECRETS_2_0 {
        serde_json::to_value(request.reject_with(
            id,
            RejectReason::TaskFailed {
                reason: "the context has no DID whose keys may be used".to_string(),
                details: None,
            },
        ))
    } else if sealed && task.contains("/trust-task-discovery/") {
        serde_json::to_value(request.respond_with(
            id,
            json!({ "supportedTypes": [
                TASK_CONTEXTS_SECRETS_1_0, TASK_CONTEXTS_SECRETS_2_0, ADOPTED,
            ] }),
        ))
    } else if task == ADOPTED {
        serde_json::to_value(request.respond_with(
            id,
            json!({
                "changeId": request.payload["changeId"],
                "phase": request.payload["phase"],
                "recordedAt": "2026-01-01T00:00:00Z",
            }),
        ))
    } else if sealed && task == TASK_CONTEXTS_SECRETS_2_0 {
        serde_json::to_value(request.respond_with(id, sealed_keys(vta, request).await))
    } else if task == TASK_CONTEXTS_SECRETS_1_0 {
        // The keys of the context's DID: here, the registry's one signing key.
        let key = Secret::generate_ed25519(None, Some(&[42; 32]));
        serde_json::to_value(request.respond_with(
            id,
            json!({
                "did": REGISTRY,
                "secrets": [{
                    "keyId": format!("{REGISTRY}#key-0"),
                    "keyType": "ed25519",
                    "privateKeyMultibase": key.get_private_keymultibase().unwrap(),
                }],
            }),
        ))
    } else if !task.contains("/rotate-keys/") {
        // The reachability check: any answer will do.
        serde_json::to_value(request.reject_with(
            id,
            RejectReason::UnsupportedType {
                type_uri: request.type_uri.to_string(),
            },
        ))
    } else if behaviour.fails_after_rotating {
        serde_json::to_value(request.reject_with(
            id,
            RejectReason::InternalError {
                reason: "the VTA's store failed".to_string(),
            },
        ))
    } else if let Some(reason) = refusal {
        serde_json::to_value(request.reject_with(
            id,
            ErrorPayload::from(RejectReason::TaskFailed {
                reason: reason.to_string(),
                details: Some(json!({ "reason": "conflict" })),
            }),
        ))
    } else {
        serde_json::to_value(request.respond_with(
            id,
            json!({
                "did": request.payload["did"],
                "newScid": "QmRegistry",
                "newVersionId": "2-QmNew",
                "newLogEntry": "{}",
                "updateKeysCount": 1,
                "preRotationKeyCount": 1,
            }),
        ))
    }
    .expect("serialise the reply");
    if behaviour.denied.load(SeqCst) && task.contains("/contexts/secrets/") {
        let refused = request.reject_with(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            RejectReason::TaskFailed {
                reason: "not entitled".to_string(),
                details: None,
            },
        );
        reply = serde_json::to_value(refused).expect("serialise the reply");
        reply["payload"]["code"] = json!("permissionDenied");
    }
    if withdrawn && task == TASK_CONTEXTS_SECRETS_2_0 {
        reply["payload"]["code"] = json!("vta/contexts/secrets:failedPrecondition");
    }
    signed(vta, &reply).await
}

/// `document`, signed by the VTA.
async fn signed(vta: &TestUser, document: &Value) -> Value {
    let key = vta
        .secrets
        .iter()
        .find(|secret| secret.id.ends_with("#key-1"))
        .expect("the VTA has a verification key");
    sign_trust_task(
        document,
        key,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .expect("sign it")
}

/// The registry's keys, one of them staged, sealed as `vta/contexts/secrets/2.0`
/// has them.
async fn sealed_keys(vta: &TestUser, request: &TrustTask<Value>) -> Value {
    use vta_sdk::sealed_transfer::{
        AssertionProof, ContextSecretsSealed, InMemoryNonceStore, MlKem1024PublicKey,
        ProducerAssertion, Recipient, SealedPayloadV1, armor, seal_payload_to,
    };
    let key = |name: &str, seed: u8, state: &str| {
        let key = Secret::generate_ed25519(None, Some(&[seed; 32]));
        json!({
            "keyId": format!("{REGISTRY}#{name}"),
            "keyType": "ed25519",
            "privateKeyMultibase": key.get_private_keymultibase().unwrap(),
            "state": state,
        })
    };
    let keys = json!({
        "did": REGISTRY,
        "bundleVersion": 3,
        "secrets": [key("key-0", 42, "active"), key("key-1", 43, "staged")],
    });
    let keys = ContextSecretsSealed::new(serde_json::from_value(keys).expect("a bundle"));
    let digest = keys.bundle_digest().expect("a digest");
    let sealing_key = request.payload["sealingKey"].as_str().expect("a key");
    let sealed = seal_payload_to(
        &Recipient::MlKem1024(MlKem1024PublicKey::from_multibase(sealing_key).unwrap()),
        *uuid::Uuid::new_v4().as_bytes(),
        ProducerAssertion {
            producer_did: vta.did.clone(),
            proof: AssertionProof::PinnedOnly,
        },
        &SealedPayloadV1::ContextSecrets(Box::new(keys)),
        &InMemoryNonceStore::new(),
    )
    .await
    .expect("sealed");
    json!({
        "did": REGISTRY,
        "bundleVersion": 3,
        "bundleDigest": digest,
        "sealedSecrets": armor::encode(&sealed),
    })
}

/// What the stand-in does.
#[derive(Default)]
struct Behaviour {
    /// It serves `vta/contexts/secrets/2.0` too, and says so when asked.
    sealed: AtomicBool,
    /// It says that the context has no DID whose keys may be used.
    withdrawn: AtomicBool,
    /// It refuses the keys to the caller.
    denied: AtomicBool,
    /// The DID it says the context has, when asked for that.
    context_did: std::sync::Mutex<Option<String>>,
    /// The DID it tells that its keys change, until that one answers.
    tells: std::sync::Mutex<Option<String>>,
    /// The answers.
    adopted: std::sync::Mutex<Vec<Value>>,
    refusal: Option<&'static str>,
    /// It rotates, fails afterwards, and says so.
    fails_after_rotating: bool,
    /// It never reads what arrives over TSP.
    #[cfg(feature = "tsp")]
    deaf_to_tsp: bool,
    /// What it did not read.
    #[cfg(feature = "tsp")]
    unheard: AtomicUsize,
    /// How long it takes to answer. [`NEVER`]: it rotates, and the reply is lost.
    answers_after_ms: AtomicU64,
    /// How many it was asked for.
    rotations: AtomicUsize,
    /// How each task other than the reachability check arrived.
    #[cfg(feature = "tsp")]
    over_tsp: std::sync::Mutex<Vec<(String, bool)>>,
}

impl Behaviour {
    /// Note a request, wait as long as the VTA is to take, and say whether it
    /// answers.
    async fn take(&self, request: &TrustTask<Value>, _tsp: bool) -> bool {
        let task = request.type_uri.to_string();
        #[cfg(feature = "tsp")]
        if !task.contains("/ping/") {
            self.over_tsp.lock().unwrap().push((task.clone(), _tsp));
        }
        if task == ADOPTED {
            *self.tells.lock().unwrap() = None;
            self.adopted.lock().unwrap().push(request.payload.clone());
        }
        if task.contains("/rotate-keys/") {
            self.rotations.fetch_add(1, SeqCst);
            match self.answers_after_ms.load(SeqCst) {
                NEVER => return false,
                ms => tokio::time::sleep(Duration::from_millis(ms)).await,
            }
        }
        true
    }
}

const NEVER: u64 = u64::MAX;

/// Answer every Trust Task sent to `vta`, each once.
async fn serve(env: Arc<TestEnvironment>, vta: TestUser, behaviour: Arc<Behaviour>) {
    // Fetching does not delete, and gives ten by default.
    let everything = FetchOptions {
        limit: 100,
        ..Default::default()
    };
    #[cfg(feature = "tsp")]
    let mut frames = std::collections::HashSet::new();
    let mut seen = std::collections::HashSet::new();
    let mut told = tokio::time::Instant::now();
    loop {
        // Again and again: another connection of the registry has what waits for it
        // deleted.
        let to = behaviour.tells.lock().unwrap().clone();
        if let Some(to) = to
            && told.elapsed() > Duration::from_secs(2)
        {
            tell(&env, &vta, &behaviour, &to).await;
            told = tokio::time::Instant::now();
        }
        let fetched = env
            .atm
            .fetch_messages(&vta.profile, &everything)
            .await
            .expect("fetch messages");
        for item in fetched.success {
            let Some(packed) = item.msg else { continue };
            #[cfg(feature = "tsp")]
            if env.atm.tsp().is_tsp(&packed) {
                if !frames.insert(item.msg_id) {
                    continue;
                }
                if behaviour.deaf_to_tsp {
                    behaviour.unheard.fetch_add(1, SeqCst);
                } else {
                    tsp_frame(&env, &vta, &behaviour, &packed).await;
                }
                continue;
            }
            let Ok((message, _)) = env.atm.unpack(&packed).await else {
                continue;
            };
            if message.typ != ENVELOPE_TYPE {
                continue;
            }
            let from = message.from.clone().expect("authcrypted");
            let request: TrustTask<Value> =
                serde_json::from_value(message.body).expect("a Trust Task");
            if !seen.insert(request.id.to_string()) {
                continue;
            }
            if !behaviour.take(&request, false).await {
                continue;
            }
            let reply = Message::new(ENVELOPE_TYPE, answer(&vta, &request, &behaviour).await)
                .from(vta.did.clone())
                .to(vec![from.clone()])
                .thid(message.thid.unwrap_or(message.id));
            let (packed, _) = env
                .atm
                .pack_encrypted(&reply, &from, Some(&vta.did), None)
                .await
                .expect("pack the reply");
            env.atm
                .forward_and_send_message(
                    &vta.profile,
                    false,
                    &packed,
                    None,
                    env.mediator.did(),
                    &from,
                    None,
                    None,
                    false,
                )
                .await
                .expect("send the reply");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Tell `to` that a key was added, over the transport it used last.
async fn tell(env: &TestEnvironment, vta: &TestUser, _behaviour: &Behaviour, to: &str) {
    let now = std::time::SystemTime::now();
    let written = |at| affinidi_time::format_rfc3339_secs(at).unwrap();
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let new = format!("{REGISTRY}#key-1");
    let notice = json!({
        "id": id,
        "type": CHANGED,
        "issuer": vta.did,
        "recipient": to,
        "issuedAt": written(now),
        "payload": {
            "changeId": "urn:uuid:5f0e7d21-6c3b-4a9e-9d10-2b3c4d5e6f70",
            "did": REGISTRY,
            "contextId": "trust-registry",
            "phase": "deliver",
            "add": [new],
            "challenges": [{ "keyId": new, "nonce": vta_sdk::sealed_transfer::possession::fresh_nonce() }],
            "adoptBefore": written(now + Duration::from_secs(3600)),
        },
    });
    let notice = signed(vta, &notice).await;
    #[cfg(feature = "tsp")]
    if _behaviour
        .over_tsp
        .lock()
        .unwrap()
        .last()
        .is_some_and(|(_, tsp)| *tsp)
    {
        let notice = trust_tasks_tsp::Envelope::from_document(notice).to_bytes();
        let sent = env.atm.tsp().send(&vta.profile, to, &notice).await;
        sent.expect("send the notice");
        return;
    }
    let message = Message::new(ENVELOPE_TYPE, notice)
        .from(vta.did.clone())
        .to(vec![to.to_string()]);
    let message = message.thid(id);
    let packed = env
        .atm
        .pack_encrypted(&message, to, Some(&vta.did), None)
        .await;
    let (packed, _) = packed.expect("pack the notice");
    let mediator = env.mediator.did();
    let sent = env.atm.forward_and_send_message(
        &vta.profile,
        false,
        &packed,
        None,
        mediator,
        to,
        None,
        None,
        false,
    );
    sent.await.expect("send the notice");
}

/// Take one TSP frame as a VTA does: accept the relationship a caller invites it
/// to, and answer a Trust Task.
#[cfg(feature = "tsp")]
async fn tsp_frame(env: &TestEnvironment, vta: &TestUser, behaviour: &Behaviour, packed: &str) {
    use affinidi_messaging_sdk::protocols::tsp::{InboundTsp, RelationshipState};
    use trust_tasks_tsp::Envelope;

    let tsp = env.atm.tsp();
    let frame = tsp.decode(packed).expect("a TSP frame");
    match tsp.unpack_message(&vta.profile, &frame).await {
        Ok(InboundTsp::Control {
            control,
            sender,
            thread_digest,
        }) => {
            let noted = tsp
                .record_incoming_control(&vta.profile, &sender, &control)
                .await
                .expect("record the control message");
            if noted.state == RelationshipState::InviteReceived {
                tsp.accept_relationship(&vta.profile, &sender, thread_digest)
                    .await
                    .expect("accept the relationship");
            }
        }
        Ok(InboundTsp::Application { payload, sender }) => {
            let request: TrustTask<Value> = Envelope::from_bytes(&payload)
                .and_then(Envelope::into_trust_task)
                .expect("a Trust Task");
            if behaviour.take(&request, true).await {
                let reply = answer(vta, &request, behaviour).await;
                tsp.send(
                    &vta.profile,
                    &sender,
                    &Envelope::from_document(reply).to_bytes(),
                )
                .await
                .expect("send the reply");
            }
        }
        // A frame from a relationship since replaced.
        Ok(_) | Err(_) => {}
    }
}

/// A VTA reachable only through the mediator, and the registry's settings for
/// it.
struct Setup {
    env: Arc<TestEnvironment>,
    config: VtaConfig,
    behaviour: Arc<Behaviour>,
    /// At the VTA's URL, which nothing may connect to.
    rest: tokio::net::TcpListener,
    server: tokio::task::JoinHandle<()>,
}

/// `seed` and `did` are the test's own: a DID's rotations are shared by the
/// whole process.
async fn setup(seed: u8, behaviour: Behaviour) -> Setup {
    let env = TestEnvironment::spawn().await.expect("spawn test mediator");
    let vta = env.add_user("vta").await.expect("add the VTA");
    setup_with(env, vta, seed, "didcomm", behaviour).await
}

async fn setup_with(
    env: TestEnvironment,
    vta: TestUser,
    seed: u8,
    transports: &str,
    behaviour: Behaviour,
) -> Setup {
    let env = Arc::new(env);

    let rest = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", rest.local_addr().unwrap());
    let config = VtaConfig {
        credential: serde_json::from_value(credential(&env, seed, &vta.did, &url).await).unwrap(),
        context_id: "trust-registry".to_string(),
        did: None,
        url_override: Some(url),
        transports: transports.parse().expect("transports"),
        alias: "Trust Registry".to_string(),
    };
    let behaviour = Arc::new(behaviour);
    let server = tokio::spawn(serve(env.clone(), vta, behaviour.clone()));
    Setup {
        env,
        config,
        behaviour,
        rest,
        server,
    }
}

/// The credential a VTA issues, a did:key and its private key, whose DID may use
/// the mediator.
async fn credential(env: &TestEnvironment, seed: u8, vta_did: &str, url: &str) -> Value {
    let key = Secret::generate_ed25519(None, Some(&[seed; 32]));
    let did = format!("did:key:{}", key.get_public_keymultibase().unwrap());
    env.mediator
        .register_local_did(&did)
        .await
        .expect("register the credential's DID");
    json!({
        "did": did,
        "privateKeyMultibase": key.get_private_keymultibase().unwrap(),
        "vtaDid": vta_did,
        "vtaUrl": url,
    })
}

impl Setup {
    async fn rotate(&self, reference: &str, did: &str) -> Outcome {
        rotate_did(Some(&self.config), reference, did, None, None).await
    }

    fn rotations(&self) -> usize {
        self.behaviour.rotations.load(SeqCst)
    }

    async fn end(self) {
        self.server.abort();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), self.rest.accept())
                .await
                .is_err(),
            "the VTA's URL was contacted"
        );
        self.env.mediator.shutdown();
    }
}

type Outcome = Result<(String, String, String), RotateError>;

/// Two rotations, one after the other.
async fn rotate_twice(seed: u8, did: &str, refusal: Option<&'static str>) -> Vec<Outcome> {
    let s = setup(
        seed,
        Behaviour {
            refusal,
            ..Default::default()
        },
    )
    .await;
    let outcomes = vec![s.rotate("first", did).await, s.rotate("second", did).await];
    assert_eq!(s.rotations(), 2);
    s.end().await;
    outcomes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_rotation_reaches_the_vta_over_didcomm() {
    let registry = "did:webvh:QmRotated:example.com";
    for outcome in rotate_twice(7, registry, None).await {
        let (did, _, version) = outcome.expect("rotated");
        assert_eq!(did, registry);
        assert_eq!(version, "2-QmNew");
    }
}

/// The VTA's refusal to rotate keys the registry holds is final over DIDComm
/// too: asking again changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_refused_rotation_over_didcomm_is_not_retryable() {
    let refusal = "vta/webvh:heldElsewhere: its keys were exported";
    for outcome in rotate_twice(8, "did:webvh:QmRefused:example.com", Some(refusal)).await {
        let err = outcome.expect_err("refused");
        assert!(!err.transient, "{err}");
        assert!(err.reason.contains("heldElsewhere"), "{err}");
    }
}

/// A rotation whose caller stopped waiting before the VTA was asked is never
/// asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_rotation_nobody_waits_for_is_not_started() {
    let s = setup(9, Behaviour::default()).await;
    let did = "did:webvh:QmGone:example.com";
    for request in ["a", "b", "c"] {
        tokio::time::timeout(Duration::from_millis(1), s.rotate(request, did))
            .await
            .expect_err("no VTA is reached in a millisecond");
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(s.rotations(), 0);
    // Nothing is left in the way of one that is waited for.
    s.rotate("a", did).await.expect("rotated");
    assert_eq!(s.rotations(), 1);
    s.end().await;
}

/// Once asked, a rotation runs on without its caller. Another is refused while
/// it does, and the same request again gets its outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_running_rotation_is_not_repeated() {
    let s = setup(10, Behaviour::default()).await;
    s.behaviour.answers_after_ms.store(4_000, SeqCst);
    let did = "did:webvh:QmRunning:example.com";
    tokio::select! {
        early = s.rotate("first", did) => panic!("{early:?}"),
        () = async {
            while s.rotations() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        } => {}
    }
    let busy = s.rotate("second", did).await.expect_err("one at a time");
    assert!(!busy.transient, "{busy}");
    assert!(busy.reason.contains("already running"), "{busy}");

    s.rotate("first", did)
        .await
        .expect("the first one's outcome");
    s.rotate("first", did).await.expect("and again");
    assert_eq!(s.rotations(), 1);
    s.end().await;
}

/// The VTA rotates and its reply is lost: repeating the request would rotate
/// again, so it is not retryable, and the answer comes within the message
/// handlers' 30 seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_lost_reply_is_not_retryable() {
    let s = setup(11, Behaviour::default()).await;
    s.behaviour.answers_after_ms.store(NEVER, SeqCst);
    let did = "did:webvh:QmLost:example.com";
    let started = std::time::Instant::now();
    let lost = s.rotate("first", did).await.expect_err("no answer");
    assert!(started.elapsed() < Duration::from_secs(25));
    assert!(!lost.transient && lost.outcome_unknown, "{lost}");
    s.rotate("second", did).await.expect_err("still running");
    assert_eq!(s.rotations(), 1);
    s.end().await;
}

/// A VTA that rotated and then failed does not say so: `internalError` is no
/// refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_failure_after_rotating_is_not_a_refusal() {
    let behaviour = Behaviour {
        fails_after_rotating: true,
        ..Default::default()
    };
    let s = setup(13, behaviour).await;
    let did = "did:webvh:QmFailed:example.com";
    let failed = s.rotate("first", did).await.expect_err("it failed");
    assert!(!failed.transient && failed.outcome_unknown, "{failed}");
    s.rotate("first", did).await.expect_err("the same outcome");
    assert_eq!(s.rotations(), 1);
    s.end().await;
}

/// The connection is closed after a rotation: the mediator takes one socket in
/// all, and a caller with another DID gets it next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn the_connection_is_closed_after_a_rotation() {
    let mediator = TestMediator::builder()
        .max_websocket_connections(1)
        .spawn()
        .await
        .expect("spawn test mediator");
    let env = TestEnvironment::new(mediator).await.expect("environment");
    let vta = env.add_user("vta").await.expect("add the VTA");
    let mut s = setup_with(env, vta, 14, "didcomm", Behaviour::default()).await;
    s.rotate("first", "did:webvh:QmClosedA:example.com")
        .await
        .expect("rotated");

    let url = s.config.url_override.clone().expect("a URL");
    let next = credential(&s.env, 15, &s.config.credential.vta_did, &url).await;
    s.config.credential = serde_json::from_value(next).unwrap();
    s.rotate("second", "did:webvh:QmClosedB:example.com")
        .await
        .expect("the first connection was left open");
    s.end().await;
}

/// A VTA that offers TSP and does not answer there is reached over DIDComm, in
/// time for the rotation to be answered.
#[cfg(feature = "tsp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_vta_silent_over_tsp_is_reached_over_didcomm() {
    use affinidi_messaging_sdk::{ATM, config::ATMConfig, profiles::ATMProfile};
    use affinidi_tdk::common::{TDKSharedState, config::TDKConfig};
    use affinidi_tdk::did_resolver::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole, PeerService, PeerServiceEndpoint};
    use affinidi_tdk::secrets_resolver::SecretsResolver;

    let mut env = TestEnvironment::spawn_with_direct_delivery()
        .await
        .expect("spawn test mediator");
    // A did:peer naming the mediator twice is longer than the test client's
    // resolver takes by default.
    let resolver = DIDCacheConfigBuilder::default()
        .with_max_did_size_in_bytes(4_096)
        .build();
    let tdk = TDKConfig::builder()
        .with_load_environment(false)
        .with_did_resolver(DIDCacheClient::new(resolver).await.unwrap())
        .build()
        .unwrap();
    env.tdk = Arc::new(TDKSharedState::new(tdk).await.unwrap());
    env.atm = ATM::new(ATMConfig::builder().build().unwrap(), env.tdk.clone())
        .await
        .unwrap();
    // Both transports, at the same mediator.
    let mediator = env.mediator.did().to_string();
    let service = |type_: &str, id: &str| PeerService {
        type_: type_.to_string(),
        endpoint: PeerServiceEndpoint::Uri(mediator.clone()),
        id: Some(id.to_string()),
    };
    let keys = vec![
        (PeerKeyRole::Verification, KeyType::Ed25519),
        (PeerKeyRole::Encryption, KeyType::X25519),
    ];
    let services = vec![service("TSPTransport", "#tsp"), service("dm", "#didcomm")];
    let (did, secrets) = DID::generate_did_peer_with_services(keys, Some(services)).unwrap();
    env.tdk.secrets_resolver().insert_vec(&secrets).await;
    env.mediator.register_local_did(&did).await.unwrap();
    let profile = ATMProfile::new(&env.atm, Some("vta".into()), did.clone(), Some(mediator))
        .await
        .unwrap();
    let vta = TestUser {
        profile: env.atm.profile_add(&profile, false).await.unwrap(),
        did,
        alias: "vta".to_string(),
        secrets,
    };

    let behaviour = Behaviour {
        deaf_to_tsp: true,
        ..Default::default()
    };
    let s = setup_with(env, vta, 16, "tsp,didcomm,rest", behaviour).await;
    let did = "did:webvh:QmSilent:example.com";
    s.rotate("first", did).await.expect("rotated over DIDComm");
    assert_eq!(s.rotations(), 1);
    assert!(s.behaviour.unheard.load(SeqCst) > 0, "TSP was not tried");
    let seen = s.behaviour.over_tsp.lock().unwrap().clone();
    assert!(seen.iter().all(|(_, tsp)| !tsp), "{seen:?}");
    s.end().await;
}

/// With every transport allowed, a VTA that offers TSP is reached over TSP, for
/// the startup fetch and for a rotation, and its URL is not contacted.
#[cfg(feature = "tsp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_vta_that_offers_tsp_is_reached_over_tsp() {
    use trust_registry::configs::{secret_store, vta};

    // TSP between two users of one mediator is delivered directly.
    let env = TestEnvironment::spawn_with_direct_delivery()
        .await
        .expect("spawn test mediator");
    let user = env.add_tsp_mediated_user("vta").await.expect("add the VTA");
    let s = setup_with(env, user, 12, "tsp,didcomm,rest", Behaviour::default()).await;

    let dir = tempfile::tempdir().expect("tempdir");
    let store = secret_store::secrets_config_from_env().expect("no secret store configured");
    for _ in 0..2 {
        let cache = vta::VtaSecretCache::new(store.clone(), dir.path().to_path_buf());
        let (profile, keys) = vta::startup_profile(&s.config, cache)
            .await
            .expect("the keys");
        assert_eq!(profile.did, REGISTRY);
        assert!(profile.secrets.is_empty(), "they are in one place");
        assert_eq!(keys.secrets().len(), 1);
    }
    let (did, _, _) = s.rotate("first", REGISTRY).await.expect("rotated");
    assert_eq!(did, REGISTRY);

    let seen = s.behaviour.over_tsp.lock().unwrap().clone();
    // Each start asks what the VTA serves, then for the keys.
    assert_eq!(seen.len(), 5, "{seen:?}");
    assert!(seen.iter().all(|(_, tsp)| *tsp), "{seen:?}");
    s.end().await;
}

/// A VTA that serves `vta/contexts/secrets/2.0` is asked with nothing else, at the
/// first start and at one after it stopped serving 2.0: that one goes on with the
/// kept keys. A staged key is not among those that sign.
#[cfg(feature = "tsp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn the_keys_come_sealed_and_are_never_asked_for_in_the_old_way_again() {
    use trust_registry::configs::{secret_store, vta};

    let behaviour = Behaviour::default();
    behaviour.sealed.store(true, SeqCst);
    let env = TestEnvironment::spawn().await.expect("spawn test mediator");
    let user = env.add_user("vta").await.expect("add the VTA");
    let s = setup_with(env, user, 17, "didcomm", behaviour).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let start = async || {
        let mut store = secret_store::secrets_config_from_env().expect("none configured");
        store.allow_plaintext = true;
        let cache = vta::VtaSecretCache::new(store, dir.path().to_path_buf());
        let (_, keys) = vta::startup_profile(&s.config, cache).await.expect("keys");
        let ids = keys.secrets().into_iter().map(|key| key.id.clone());
        ids.collect::<Vec<_>>()
    };
    let active = [format!("{REGISTRY}#key-0")];
    assert_eq!(start().await, active);
    s.behaviour.sealed.store(false, SeqCst);
    assert_eq!(start().await, active);

    let seen = s.behaviour.over_tsp.lock().unwrap().clone();
    let asked = |uri: &str| seen.iter().filter(|(task, _)| task == uri).count();
    assert_eq!(asked(TASK_CONTEXTS_SECRETS_2_0), 2, "{seen:?}");
    assert_eq!(asked(TASK_CONTEXTS_SECRETS_1_0), 0, "{seen:?}");
    s.end().await;
}

/// The VTA's signed word that the context has no DID whose keys may be used takes
/// the kept keys from the registry when that context gave them, or is the one of
/// its DID, and from no other context.
#[cfg(feature = "tsp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn only_the_registrys_own_context_withdraws_its_keys() {
    use trust_registry::configs::{secret_store, vta};

    let behaviour = Behaviour::default();
    behaviour.sealed.store(true, SeqCst);
    let env = TestEnvironment::spawn().await.expect("spawn test mediator");
    let user = env.add_user("vta").await.expect("add the VTA");
    let mut s = setup_with(env, user, 18, "didcomm", behaviour).await;
    let own = s.config.context_id.clone();

    // The context asked, the DID it has, and whether the keys go.
    let cases = [
        ("another", Some("did:webvh:QmOther:example.com"), false),
        ("another", None, false),
        ("another", Some(REGISTRY), true),
        (own.as_str(), None, true),
    ];
    for (context, context_did, goes) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        let start = async |config: &VtaConfig| {
            let mut store = secret_store::secrets_config_from_env().expect("none configured");
            store.allow_plaintext = true;
            let cache = vta::VtaSecretCache::new(store, dir.path().to_path_buf());
            let (profile, keys) = vta::startup_profile(config, cache).await.expect("starts");
            assert_eq!(profile.did, REGISTRY);
            keys.secrets().len()
        };
        s.behaviour.withdrawn.store(false, SeqCst);
        s.config.context_id = own.clone();
        assert_eq!(start(&s.config).await, 1);

        s.behaviour.withdrawn.store(true, SeqCst);
        *s.behaviour.context_did.lock().unwrap() = context_did.map(str::to_string);
        s.config.context_id = context.to_string();
        // None is in use, whether they are destroyed or only held.
        assert_eq!(start(&s.config).await, 0, "{context} {context_did:?}");
        // The VTA gives the same keys again. No start uses them before the DID document
        // was read, which nobody serves here, unless they had only been held.
        let left = if goes { 0 } else { 1 };
        s.behaviour.withdrawn.store(false, SeqCst);
        s.config.context_id = own.clone();
        assert_eq!(start(&s.config).await, left, "{context} {context_did:?}");
    }
    s.end().await;
}

/// A refusal closes the way back to `vta/contexts/secrets/1.0` only when 2.0 was asked:
/// an older VTA that refused once is asked with 1.0 again.
#[cfg(feature = "tsp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn an_old_vta_that_refused_once_is_asked_again() {
    use trust_registry::configs::{secret_store, vta};
    let env = TestEnvironment::spawn().await.expect("spawn test mediator");
    let user = env.add_user("vta").await.expect("add the VTA");
    let s = setup_with(env, user, 19, "didcomm", Behaviour::default()).await;
    let dir = tempfile::tempdir().expect("tempdir");
    // How often it was asked with 1.0 and with 2.0, after a start.
    let start = async || {
        let mut store = secret_store::secrets_config_from_env().expect("none configured");
        store.allow_plaintext = true;
        let cache = vta::VtaSecretCache::new(store, dir.path().to_path_buf());
        let started = vta::startup_profile(&s.config, cache).await;
        started.expect("starts, on the kept keys if need be");
        let seen = s.behaviour.over_tsp.lock().unwrap().clone();
        let asked = |uri: &str| seen.iter().filter(|(task, _)| task == uri).count();
        (
            asked(TASK_CONTEXTS_SECRETS_1_0),
            asked(TASK_CONTEXTS_SECRETS_2_0),
        )
    };
    assert_eq!(start().await, (1, 0));
    s.behaviour.denied.store(true, SeqCst);
    assert_eq!(start().await, (2, 0));
    s.behaviour.denied.store(false, SeqCst);
    assert_eq!(start().await, (3, 0));

    // It serves 2.0 from now on, and refuses that once.
    s.behaviour.sealed.store(true, SeqCst);
    s.behaviour.denied.store(true, SeqCst);
    assert_eq!(start().await, (3, 1));
    s.behaviour.denied.store(false, SeqCst);
    s.behaviour.sealed.store(false, SeqCst);
    assert_eq!(start().await, (3, 2));
    s.end().await;
}

/// The host of the registry's document.
struct Host(Value);

#[async_trait::async_trait]
impl trust_registry::own_did::read::DocumentSource for Host {
    async fn read(
        &self,
        _did: &str,
        _newest: Option<&trust_registry::own_did::read::DocumentVersion>,
    ) -> Result<
        trust_registry::own_did::read::PublishedDocument,
        trust_registry::own_did::read::ReadError,
    > {
        use trust_registry::own_did::read::{DocumentVersion, PublishedDocument};
        Ok(PublishedDocument {
            document: self.0.clone(),
            version: Some(DocumentVersion {
                number: 1,
                id: "1-test".to_string(),
            }),
        })
    }
}

/// A running registry hears from its VTA that a key was added, fetches it, and proves
/// that it holds it.
async fn a_notice_is_answered(env: TestEnvironment, user: TestUser, seed: u8, transports: &str) {
    use trust_registry::configs::{
        DidcommConfig, ServerConfig, TrustRegistryConfig, secret_store, storage::StorageConfig, vta,
    };
    use trust_registry::storage::adapters::local_storage::LocalStorage;

    let behaviour = Behaviour::default();
    behaviour.sealed.store(true, SeqCst);
    let s = setup_with(env, user, seed, transports, behaviour).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = secret_store::secrets_config_from_env().expect("none configured");
    store.allow_plaintext = true;
    let cache = vta::VtaSecretCache::new(store, dir.path().to_path_buf());
    let (profile_config, keys) = vta::startup_profile(&s.config, cache).await.expect("keys");
    let active = Secret::generate_ed25519(None, Some(&[42; 32]));
    let id = format!("{REGISTRY}#key-0");
    let host = Host(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": REGISTRY,
        "verificationMethod": [{
            "id": id, "type": "Multikey", "controller": REGISTRY,
            "publicKeyMultibase": active.get_public_keymultibase().unwrap(),
        }],
        "authentication": [id],
        "assertionMethod": [id],
    }));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let _registry = trust_registry::TrustRegistry::builder(TrustRegistryConfig {
        server_config: ServerConfig {
            own_document_state_path: Some(dir.path().join("own-document.json")),
            ..Default::default()
        },
        storage_config: StorageConfig::default(),
        didcomm_config: DidcommConfig {
            profile_config,
            vta: Some(Arc::new(s.config.clone())),
            vta_keys: Some(Arc::new(keys)),
            ..Default::default()
        },
    })
    .repository(Arc::new(LocalStorage::with_records(vec![]).unwrap()))
    .own_document_source(Arc::new(host))
    .shutdown(shutdown.clone())
    .build()
    .await
    .expect("build the registry");

    *s.behaviour.tells.lock().unwrap() = Some(s.config.credential.did.clone());
    tokio::time::timeout(Duration::from_secs(60), async {
        while s.behaviour.adopted.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("it answers");
    let answer = s.behaviour.adopted.lock().unwrap()[0].clone();
    assert_eq!(answer["phase"], "loaded");
    assert_eq!(answer["did"], REGISTRY);
    assert_eq!(answer["proofs"][0]["keyId"], format!("{REGISTRY}#key-1"));
    shutdown.cancel();
    s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_notice_over_didcomm_is_answered() {
    let env = TestEnvironment::spawn().await.expect("spawn test mediator");
    let user = env.add_user("vta").await.expect("add the VTA");
    a_notice_is_answered(env, user, 20, "didcomm").await;
}

#[cfg(feature = "tsp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "routed round-trip through the mediator; run with --ignored"]
async fn a_notice_over_tsp_is_answered() {
    let env = TestEnvironment::spawn_with_direct_delivery()
        .await
        .expect("spawn test mediator");
    let user = env.add_tsp_mediated_user("vta").await.expect("add the VTA");
    a_notice_is_answered(env, user, 21, "tsp").await;
}
