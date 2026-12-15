//! Record management over the `registry/record/*` Trust Tasks.
//!
//! Writes are operational messages signed with the admin's authentication key
//! (`proofPurpose` `authentication`) and may only name the
//! admin's own DID as `authority_id` (or an authority the registry's
//! `ADMIN_AUTHORITIES` grants it). The key is the admin's first Ed25519 or
//! P-256 key unless `TEST_CLIENT_SIGNING_KEY` names another one, an ML-DSA
//! key for a post-quantum signature ([`TaskSigner`]).

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use affinidi_tdk::{
    didcomm::Message,
    messaging::{ATM, profiles::ATMProfile},
    secrets_resolver::secrets::{KeyType, Secret},
};
use serde::Serialize;
use serde_json::{Map, Value};
use trust_tasks_didcomm::ENVELOPE_TYPE;
use trust_tasks_proof::affinidi::{CryptoSuite, SignOptions, sign_trust_task};
use trust_tasks_rs::{ErrorPayload, ErrorResponse, Payload, TrustTask};
use uuid::Uuid;

use crate::specs::registry::record::{
    delete::v0_2 as delete, put::v0_3 as put, query::v0_3 as query,
};

pub struct CommonCrudInput {
    pub atm: Arc<ATM>,
    pub profile: Arc<ATMProfile>,
    /// The admin's key that signs every Trust Task.
    pub signer: Arc<TaskSigner>,
    pub trust_registry_did: String,
    /// The record the request is about.
    pub record: RecordInput,
}

/// The record key (and type) a request names; builds each request's payload.
pub struct RecordInput {
    pub entity_id: String,
    pub authority_id: String,
    pub action: String,
    pub resource: String,
    pub record_type: String,
}

type BoxError = Box<dyn std::error::Error>;

/// The admin key that signs this client's Trust Tasks, and the cryptosuite it
/// signs under, which follows from the key.
#[derive(Debug)]
pub struct TaskSigner {
    secret: Secret,
    suite: CryptoSuite,
}

impl TaskSigner {
    /// The key `named` names among the admin's `secrets` (its id, `#fragment`
    /// or bare fragment, e.g. `key-3`), or, when `named` is `None` or blank,
    /// the admin's first Ed25519 or P-256 key.
    ///
    /// An error, never a fallback to another key, when the admin has no such
    /// key or it cannot sign a Trust Task (an X25519 or ML-KEM key-agreement
    /// key, say): the operator asked for this key.
    pub fn choose(did: &str, secrets: &[Secret], named: Option<&str>) -> Result<Self, String> {
        let Some(key) = named.map(str::trim).filter(|key| !key.is_empty()) else {
            return secrets
                .iter()
                .filter(|secret| secret.id.split_once('#').is_some_and(|(id, _)| id == did))
                .find(|secret| matches!(secret.get_key_type(), KeyType::Ed25519 | KeyType::P256))
                .and_then(|secret| Self::new(secret.clone()))
                .ok_or_else(|| {
                    "the admin has no Ed25519 or P-256 key to sign with: name one, or an ML-DSA \
                     key, in TEST_CLIENT_SIGNING_KEY"
                        .to_string()
                });
        };
        let id = match key.split_once('#') {
            Some((key_did, _)) if !key_did.is_empty() => key.to_string(),
            _ => format!("{did}#{}", key.trim_start_matches('#')),
        };
        let secret = secrets
            .iter()
            .find(|secret| secret.id == id && id.starts_with(&format!("{did}#")))
            .ok_or_else(|| format!("TEST_CLIENT_SIGNING_KEY: the admin has no key {id}"))?;
        Self::new(secret.clone()).ok_or_else(|| {
            format!(
                "TEST_CLIENT_SIGNING_KEY: {id} is a {:?} key, which cannot sign a Trust Task: \
                 name an Ed25519, P-256 or ML-DSA key",
                secret.get_key_type()
            )
        })
    }

    fn new(secret: Secret) -> Option<Self> {
        let suite = match secret.get_key_type() {
            KeyType::Ed25519 => CryptoSuite::EddsaJcs2022,
            KeyType::P256 => CryptoSuite::EcdsaJcs2019,
            KeyType::MlDsa44 => CryptoSuite::MlDsa44Jcs2024,
            KeyType::MlDsa65 => CryptoSuite::MlDsa65Jcs2024,
            KeyType::MlDsa87 => CryptoSuite::MlDsa87Jcs2024,
            _ => return None,
        };
        Some(Self { secret, suite })
    }

    /// The signing key's id, the proof's `verificationMethod`.
    pub fn verification_method(&self) -> &str {
        &self.secret.id
    }

    /// The cryptosuite the key signs under.
    pub fn suite(&self) -> CryptoSuite {
        self.suite
    }

    /// `doc`, signed for `proofPurpose` `authentication`.
    async fn sign(&self, doc: &Value) -> Result<Value, BoxError> {
        Ok(sign_trust_task(
            doc,
            &self.secret,
            SignOptions::new()
                .with_cryptosuite(self.suite)
                .with_proof_purpose("authentication"),
        )
        .await?)
    }
}

impl RecordInput {
    /// The `registry/record/put/0.3` record at this input's key. `context`, the
    /// record's opaque governance context, must be a JSON object.
    fn record(
        &self,
        recognized: bool,
        authorized: bool,
        context: Option<Value>,
    ) -> Result<put::TrustRecord, BoxError> {
        let context = match context {
            None => Map::new(),
            Some(Value::Object(context)) => context,
            Some(_) => return Err("a record's context must be a JSON object".into()),
        };
        Ok(put::TrustRecord::builder()
            .entity_id(self.entity_id.clone())
            .authority_id(self.authority_id.clone())
            .action(self.action.clone())
            .resource(self.resource.clone())
            .recognized(Some(recognized))
            .authorized(Some(authorized))
            .record_type(self.record_type.parse::<put::RecordType>()?)
            // trust-tasks-build 0.4 generates the member as an `Option`, so
            // an empty context is left out here, as before.
            .context((!context.is_empty()).then_some(context))
            .try_into()?)
    }

    /// A `registry/record/put/0.3` request for this input's record.
    fn put(
        &self,
        recognized: bool,
        authorized: bool,
        context: Option<Value>,
        expected_existing: bool,
    ) -> Result<put::Payload, BoxError> {
        Ok(put::Payload::builder()
            .record(self.record(recognized, authorized, context)?)
            .expected_existing(Some(expected_existing))
            .try_into()?)
    }

    /// A `registry/record/query/0.3` request for exactly this input's key.
    fn read(&self) -> Result<query::Payload, BoxError> {
        Ok(query::Payload::builder()
            .entity_id(Some(self.entity_id.clone()))
            .authority_id(Some(self.authority_id.clone()))
            .action(Some(self.action.clone()))
            .resource(Some(self.resource.clone()))
            .try_into()?)
    }

    /// A `registry/record/delete/0.2` request for this input's key.
    fn delete(&self) -> Result<delete::Payload, BoxError> {
        Ok(delete::Payload::builder()
            .entity_id(self.entity_id.clone())
            .authority_id(self.authority_id.clone())
            .action(self.action.clone())
            .resource(self.resource.clone())
            .try_into()?)
    }
}

/// Create a record; refused if its key already exists.
pub async fn create_record(
    input: CommonCrudInput,
    recognized: bool,
    authorized: bool,
    context: Option<Value>,
) -> Result<String, BoxError> {
    let payload = input.record.put(recognized, authorized, context, false)?;
    send_trust_task(&input, payload).await
}

/// Replace a record; refused if its key does not exist.
pub async fn update_record(
    input: CommonCrudInput,
    recognized: bool,
    authorized: bool,
    context: Option<Value>,
) -> Result<String, BoxError> {
    let payload = input.record.put(recognized, authorized, context, true)?;
    send_trust_task(&input, payload).await
}

pub async fn delete_record(input: CommonCrudInput) -> Result<String, BoxError> {
    let payload = input.record.delete()?;
    send_trust_task(&input, payload).await
}

pub async fn read_record(input: CommonCrudInput) -> Result<String, BoxError> {
    let payload = input.record.read()?;
    send_trust_task(&input, payload).await
}

/// List the records held under the input's authority.
pub async fn list_records(input: CommonCrudInput) -> Result<String, BoxError> {
    let payload: query::Payload = query::Payload::builder()
        .authority_id(Some(input.record.authority_id.clone()))
        .try_into()?;
    send_trust_task(&input, payload).await
}

/// Build the Trust Task, sign it, and send it to the registry in the DIDComm
/// Trust Task envelope. Reads are signed too: `registry/record/query` is only
/// answered for an admin, under the same rules as a write.
///
/// Returns the document id, which the registry's reply carries as its
/// `threadId` (and as the envelope's `thid`).
async fn send_trust_task<P: Payload + Serialize>(
    input: &CommonCrudInput,
    payload: P,
) -> Result<String, BoxError> {
    let did = input.profile.inner.did.clone();
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", Uuid::new_v4()),
        P::type_uri(),
        payload,
    );
    doc.issuer = Some(did.clone());
    doc.recipient = Some(input.trust_registry_did.clone());
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());

    let body = input.signer.sign(&serde_json::to_value(&doc)?).await?;

    println!(
        "\nSending Trust Task: {}/{}.{}",
        doc.type_uri.slug(),
        doc.type_uri.major(),
        doc.type_uri.minor()
    );
    println!("   Document ID: {}", doc.id);
    println!(
        "   Signed: {} with {}",
        input.signer.suite(),
        input.signer.verification_method()
    );
    println!(
        "   Payload: {}",
        serde_json::to_string_pretty(&doc.payload)?
    );

    let message_id = Uuid::new_v4().to_string();
    let message = Message::build(message_id.clone(), ENVELOPE_TYPE.to_string(), body)
        .from(did.clone())
        .to(input.trust_registry_did.clone())
        .thid(doc.id.clone())
        .finalize();

    let packed_msg = input
        .atm
        .pack_encrypted(&message, &input.trust_registry_did, Some(&did), Some(&did))
        .await?;

    let mediator = input
        .profile
        .to_tdk_profile()
        .mediator
        .clone()
        .ok_or("missing mediator")?;
    input
        .atm
        .forward_and_send_message(
            &input.profile,
            false,
            &packed_msg.0,
            Some(&message_id),
            &mediator,
            &input.trust_registry_did,
            None,
            None,
            false,
        )
        .await?;
    println!("Trust Task sent");
    Ok(doc.id)
}

/// How the registry answered a Trust Task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// A `#response` document.
    Response(Value),
    /// A `trust-task-error` document (or anything else that is not a
    /// `#response`), with its `code`.
    Error { code: String, document: Value },
}

/// Wait up to `timeout` for the registry's reply to the Trust Task whose id is
/// `thread_id`. Other messages that arrive meanwhile (replies to earlier
/// requests, say) are taken off the mediator and reported, not matched.
pub async fn await_reply(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    thread_id: &str,
    timeout: Duration,
) -> Result<Reply, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("no reply to {thread_id} within {timeout:?}").into());
        }
        let Some((message, meta)) = atm
            .message_pickup()
            .live_stream_next(profile, Some(remaining), true)
            .await?
        else {
            continue;
        };
        let body_thread = message.body.get("threadId").and_then(Value::as_str);
        if message.thid.as_deref() != Some(thread_id) && body_thread != Some(thread_id) {
            println!(
                "   (ignoring a message of type {} for thread {:?})",
                message.typ, message.thid
            );
            continue;
        }
        println!("   reply envelope: {}", envelope(meta.post_quantum));
        println!("   reply signed: {}", reply_proof(&message.body));
        return Ok(classify(message.body));
    }
}

/// The suite and key of the reply's proof, as the registry put it there (this
/// client does not verify it). The registry answers a Trust Task whose proof
/// names an ML-DSA suite with ML-DSA, any other with its classical key.
fn reply_proof(document: &Value) -> String {
    let field = |name: &str| {
        document
            .pointer(&format!("/proof/{name}"))
            .and_then(Value::as_str)
    };
    match (field("cryptosuite"), field("verificationMethod")) {
        (Some(suite), Some(key)) => format!("{suite} with {key}"),
        _ => "no proof".to_string(),
    }
}

/// How the reply was encrypted, as the SDK's unpack reports it: hybrid only
/// when every layer this client opened was. A layer is hybrid when both its
/// sender's and its recipient's DID documents opt in, so a reply the registry
/// encrypted hybrid but delivered through a mediator with no ML-KEM key reads
/// as not hybrid on every layer, rather than as classical.
fn envelope(post_quantum: bool) -> &'static str {
    if post_quantum {
        "hybrid post-quantum on every layer (ML-KEM + X25519)"
    } else {
        "not hybrid on every layer"
    }
}

fn classify(document: Value) -> Reply {
    let Ok(doc) = serde_json::from_value::<TrustTask<Value>>(document.clone()) else {
        return Reply::Error {
            code: "unexpected-document-type".to_string(),
            document,
        };
    };
    if doc.type_uri.is_response() {
        return Reply::Response(document);
    }
    let code = if doc.type_uri.slug() == ErrorPayload::type_uri().slug() {
        serde_json::from_value::<ErrorResponse>(document.clone())
            .map(|error| error.payload.code.to_string())
            .unwrap_or_else(|_| "unknown".to_string())
    } else {
        "unexpected-document-type".to_string()
    };
    Reply::Error { code, document }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use trust_tasks_rs::{ErrorPayload, StandardCode};

    /// A request the registry would answer.
    fn request() -> TrustTask<delete::Payload> {
        let payload: delete::Payload = delete::Payload::builder()
            .entity_id("did:example:entity")
            .authority_id("did:example:authority")
            .action("issue")
            .resource("vc")
            .try_into()
            .unwrap();
        TrustTask::new("urn:uuid:1", delete::Payload::type_uri(), payload)
    }

    #[test]
    fn a_response_document_is_a_response() {
        let response: delete::Response = delete::Response::builder().ok(true).try_into().unwrap();
        let doc = serde_json::to_value(request().respond_with("urn:uuid:2", response)).unwrap();
        assert_eq!(classify(doc.clone()), Reply::Response(doc));
    }

    #[test]
    fn an_error_document_carries_its_code() {
        let doc = serde_json::to_value(request().reject_with(
            "urn:uuid:2",
            ErrorPayload::new(StandardCode::PermissionDenied),
        ))
        .unwrap();
        assert_eq!(
            classify(doc.clone()),
            Reply::Error {
                code: "permissionDenied".to_string(),
                document: doc
            }
        );
    }

    #[test]
    fn anything_else_is_not_mistaken_for_success() {
        // Raw JSON: a document of a type no specification here defines.
        let doc = serde_json::json!({ "type": "https://example.com/other", "payload": {} });
        assert!(matches!(
            classify(doc),
            Reply::Error { code, .. } if code == "unexpected-document-type"
        ));
    }

    /// The requests the demo sends keep their wire form (R3.6).
    #[test]
    fn requests_keep_their_wire_form() {
        let input = RecordInput {
            entity_id: "did:example:entity".to_string(),
            authority_id: "did:example:authority".to_string(),
            action: "issue".to_string(),
            resource: "vc".to_string(),
            record_type: "authorization".to_string(),
        };
        // No context: none on the wire, as the hand-built body (which set it
        // only when given) also did.
        let put = input.put(true, false, None, false).unwrap();
        assert_eq!(
            serde_json::to_string(&put).unwrap(),
            r#"{"expectedExisting":false,"record":{"action":"issue","authorityId":"did:example:authority","authorized":false,"entityId":"did:example:entity","recognized":true,"recordType":"authorization","resource":"vc"}}"#
        );
        // An empty context is now omitted too (the hand-built body sent
        // `"context":{}`); the registry reads an absent and an empty context
        // alike.
        let put = input
            .put(true, false, Some(serde_json::json!({})), true)
            .unwrap();
        assert!(!serde_json::to_string(&put).unwrap().contains("context"));
        let with_context = input
            .put(
                true,
                false,
                Some(serde_json::json!({ "tier": "gold" })),
                true,
            )
            .unwrap();
        assert_eq!(
            serde_json::to_value(&with_context).unwrap()["record"]["context"],
            serde_json::json!({ "tier": "gold" })
        );
        assert_eq!(
            serde_json::to_string(&input.delete().unwrap()).unwrap(),
            r#"{"action":"issue","authorityId":"did:example:authority","entityId":"did:example:entity","resource":"vc"}"#
        );
        assert_eq!(
            serde_json::to_string(&input.read().unwrap()).unwrap(),
            r#"{"action":"issue","authorityId":"did:example:authority","entityId":"did:example:entity","resource":"vc"}"#
        );
    }

    /// An admin made by `setup-trust-registry --post-quantum`, without its
    /// ML-KEM key: Ed25519 `#key-1`, X25519 `#key-2`, ML-DSA-87 `#key-3`.
    fn post_quantum_admin(did: &str) -> Vec<Secret> {
        vec![
            Secret::generate_ed25519(Some(&format!("{did}#key-1")), None),
            Secret::generate_x25519(Some(&format!("{did}#key-2")), None).unwrap(),
            Secret::generate_ml_dsa_87(Some(&format!("{did}#key-3")), None),
        ]
    }

    #[test]
    fn the_named_key_signs_and_the_first_classical_key_otherwise() {
        let did = "did:web:admin.example";
        let secrets = post_quantum_admin(did);
        for unnamed in [None, Some(""), Some("  ")] {
            let signer = TaskSigner::choose(did, &secrets, unnamed).unwrap();
            assert_eq!(signer.verification_method(), format!("{did}#key-1"));
            assert_eq!(signer.suite(), CryptoSuite::EddsaJcs2022);
        }
        for named in ["key-3", "#key-3", " key-3 ", &format!("{did}#key-3")] {
            let signer = TaskSigner::choose(did, &secrets, Some(named))
                .unwrap_or_else(|e| panic!("{named:?}: {e}"));
            assert_eq!(signer.verification_method(), format!("{did}#key-3"));
            assert_eq!(signer.suite(), CryptoSuite::MlDsa87Jcs2024);
        }
    }

    /// Never a fallback to another key.
    #[test]
    fn a_named_key_that_cannot_sign_is_an_error() {
        let did = "did:web:admin.example";
        let secrets = post_quantum_admin(did);
        for (named, why) in [
            ("key-9", "has no key"),
            ("did:web:other.example#key-3", "has no key"),
            ("key-2", "cannot sign"),
        ] {
            let err = TaskSigner::choose(did, &secrets, Some(named)).unwrap_err();
            assert!(
                err.starts_with("TEST_CLIENT_SIGNING_KEY: "),
                "{named}: {err}"
            );
            assert!(err.contains(why), "{named}: {err}");
        }
        // No classical key and none named: say how to name one.
        let ml_dsa_only = &secrets[2..];
        let err = TaskSigner::choose(did, ml_dsa_only, None).unwrap_err();
        assert!(err.contains("TEST_CLIENT_SIGNING_KEY"), "{err}");
    }

    /// The proof a named ML-DSA-87 key puts on a Trust Task.
    #[tokio::test]
    async fn an_ml_dsa_key_signs_the_task_under_mldsa87_jcs_2024() {
        let did = "did:web:admin.example";
        let signer = TaskSigner::choose(did, &post_quantum_admin(did), Some("key-3")).unwrap();
        let mut task = request();
        task.issuer = Some(did.to_string());
        let signed = signer
            .sign(&serde_json::to_value(task).unwrap())
            .await
            .unwrap();
        assert_eq!(signed["proof"]["cryptosuite"], "mldsa87-jcs-2024");
        assert_eq!(
            signed["proof"]["verificationMethod"],
            format!("{did}#key-3")
        );
        assert_eq!(signed["proof"]["proofPurpose"], "authentication");
        assert_eq!(signed["id"], "urn:uuid:1");
    }

    /// The reply's suite and key are read from its proof; a reply without
    /// one says so.
    #[test]
    fn reply_proof_names_the_suite_and_key_or_none() {
        let signed = serde_json::json!({"proof": {
            "cryptosuite": "mldsa87-jcs-2024",
            "verificationMethod": "did:web:registry.example#key-3",
        }});
        assert_eq!(
            reply_proof(&signed),
            "mldsa87-jcs-2024 with did:web:registry.example#key-3"
        );
        assert_eq!(reply_proof(&serde_json::json!({})), "no proof");
    }

    /// The envelope line claims hybrid only when every layer was, and does
    /// not call a partly hybrid reply classical.
    #[test]
    fn envelope_says_hybrid_only_when_every_layer_was() {
        assert_eq!(
            envelope(true),
            "hybrid post-quantum on every layer (ML-KEM + X25519)"
        );
        assert_eq!(envelope(false), "not hybrid on every layer");
        assert!(!envelope(false).contains("classical"));
    }
}
