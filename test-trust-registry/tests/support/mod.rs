//! What the tests of a registry at a mediator have in common.

// Not every test file uses all of it.
#![allow(dead_code)]

use std::time::Duration;

use affinidi_messaging_sdk::messages::fetch::FetchOptions;
use affinidi_messaging_test_mediator::{TestEnvironment, TestUser};
use affinidi_tdk::didcomm::Message;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::Value;
use trust_registry::domain::{
    Action, AuthorityId, EntityId, RecordType, Resource, TrustRecord, TrustRecordBuilder,
};
use trust_registry::trust_tasks::payloads::{RecognitionRequest, RecognitionResponse};
use trust_tasks_didcomm::ENVELOPE_TYPE;
use trust_tasks_rs::{Payload as _, TrustTask};

pub fn sample_record() -> TrustRecord {
    TrustRecordBuilder::new()
        .entity_id(EntityId::new("did:example:entity"))
        .authority_id(AuthorityId::new("did:example:authority"))
        .action(Action::new("issue"))
        .resource(Resource::new("vc"))
        .recognized(true)
        .authorized(true)
        .record_type(RecordType::Authorization)
        .build()
        .expect("valid record")
}

/// How many messages the mediator holds in the inbox of `did`, read over REST
/// (no websocket, so it does not compete with a running registry).
pub async fn inbox_len(env: &TestEnvironment, did: &str, secrets: &[Secret]) -> usize {
    use affinidi_messaging_sdk::messages::Folder;
    use affinidi_tdk::messaging::profiles::ATMProfile;
    use affinidi_tdk::secrets_resolver::SecretsResolver;

    for secret in secrets.iter().cloned() {
        env.tdk.secrets_resolver().insert(secret).await;
    }
    let alias = "registry-inbox-check";
    let profile = ATMProfile::new(
        &env.atm,
        Some(alias.to_string()),
        did.to_string(),
        Some(env.mediator.did().to_string()),
    )
    .await
    .expect("registry profile");
    let profile = env
        .atm
        .profile_add(&profile, false)
        .await
        .expect("register profile");
    let listed = env
        .atm
        .list_messages(&profile, Folder::Inbox)
        .await
        .expect("list the registry's inbox");
    env.atm.profile_remove(alias).await.ok();
    listed.len()
}

/// Send a `trqp` recognition query over DIDComm and wait for the reply on its
/// thread.
pub async fn recognition_over_didcomm(
    env: &TestEnvironment,
    client: &TestUser,
    tr_did: &str,
) -> RecognitionResponse {
    let request = recognition_request(client, tr_did);
    let message = Message::new(ENVELOPE_TYPE, serde_json::to_value(&request).unwrap())
        .from(client.did.clone())
        .to(vec![tr_did.to_string()])
        .thid(request.id.clone());
    let (packed, _) = env
        .atm
        .pack_encrypted(&message, tr_did, Some(&client.did), None)
        .await
        .expect("pack_encrypted");
    env.atm
        .forward_and_send_message(
            &client.profile,
            false,
            &packed,
            None,
            env.mediator.did(),
            tr_did,
            None,
            None,
            false,
        )
        .await
        .expect("forward to trust registry");

    for _ in 0..40 {
        let fetched = env
            .atm
            .fetch_messages(&client.profile, &FetchOptions::default())
            .await
            .expect("fetch messages");
        for item in fetched.success {
            let Some(packed) = item.msg else { continue };
            let Ok((message, _)) = env.atm.unpack(&packed).await else {
                continue;
            };
            if message.typ != ENVELOPE_TYPE {
                continue;
            }
            let reply: TrustTask<Value> = serde_json::from_value(message.body).unwrap();
            if reply.thread_id.as_deref() == Some(request.id.as_str()) {
                return serde_json::from_value(reply.payload).expect("a recognition response");
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("no DIDComm reply from the registry within the timeout");
}

/// A query for the [`sample_record`].
fn recognition_request(client: &TestUser, tr_did: &str) -> TrustTask<Value> {
    let payload: RecognitionRequest = RecognitionRequest::builder()
        .entity_id("did:example:entity")
        .authority_id("did:example:authority")
        .action("issue")
        .resource("vc")
        .try_into()
        .expect("valid recognition request");
    let mut request = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        RecognitionRequest::type_uri(),
        serde_json::to_value(payload).unwrap(),
    );
    request.issuer = Some(client.did.clone());
    request.recipient = Some(tr_did.to_string());
    request.issued_at = Some(trust_tasks_rs::issued_at_now());
    request
}

/// Form the TSP relationship Spec Rev 3 §7.2.2 requires before any
/// application message: `client` invites the registry, which accepts any
/// authenticated VID, and `client` records the accept. Without it the
/// registry discards the client's Trust Tasks, as specified.
#[cfg(feature = "tsp")]
pub async fn relate_with_registry(env: &TestEnvironment, client: &TestUser, tr_did: &str) {
    use affinidi_messaging_sdk::messages::DeleteMessageRequest;

    env.atm
        .tsp()
        .form_relationship(&client.profile, tr_did)
        .await
        .expect("send the relationship invite");
    for _ in 0..40 {
        let inbox = env
            .atm
            .fetch_messages(&client.profile, &FetchOptions::default())
            .await
            .expect("fetch messages");
        if let Some(element) = inbox.success.first()
            && let Some(stored) = element.msg.as_ref()
        {
            // Consume it, so it is not mistaken for a reply later.
            env.atm
                .delete_messages_direct(
                    &client.profile,
                    &DeleteMessageRequest {
                        message_ids: vec![element.msg_id.clone()],
                    },
                )
                .await
                .expect("delete the accept");
            let qb2 = env.atm.tsp().decode(stored).expect("decode the accept");
            let (control, sender, _digest) = env
                .atm
                .tsp()
                .unpack_control(&client.profile, &qb2)
                .await
                .expect("unpack the accept");
            assert_eq!(sender, tr_did, "the accept came from another VID");
            env.atm
                .tsp()
                .record_incoming_control(&client.profile, tr_did, &control)
                .await
                .expect("record the accept");
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("the registry did not accept the TSP relationship");
}

/// As [`recognition_over_didcomm`], over TSP. The client has a relationship with
/// the registry ([`relate_with_registry`]).
#[cfg(feature = "tsp")]
pub async fn recognition_over_tsp(
    env: &TestEnvironment,
    client: &TestUser,
    tr_did: &str,
) -> RecognitionResponse {
    let request = recognition_request(client, tr_did);
    let envelope =
        serde_json::json!({ "type": trust_tasks_tsp::ENVELOPE_TYPE, "document": request });
    let bytes = serde_json::to_vec(&envelope).unwrap();
    let tsp = env.atm.tsp();
    tsp.send(&client.profile, tr_did, &bytes)
        .await
        .expect("tsp send");
    for _ in 0..40 {
        let fetched = env
            .atm
            .fetch_messages(&client.profile, &FetchOptions::default())
            .await
            .expect("fetch messages");
        for item in fetched.success {
            let Some(stored) = item.msg.filter(|stored| tsp.is_tsp(stored)) else {
                continue;
            };
            let Ok((payload, _)) = tsp.unpack(&client.profile, &stored).await else {
                continue;
            };
            let envelope: Value = serde_json::from_slice(&payload).unwrap();
            let reply: TrustTask<Value> =
                serde_json::from_value(envelope["document"].clone()).unwrap();
            if reply.thread_id.as_deref() == Some(request.id.as_str()) {
                return serde_json::from_value(reply.payload).expect("a recognition response");
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("no TSP reply from the registry within the timeout");
}
