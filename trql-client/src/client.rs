//! The typed query client: builds request documents, delegates the exchange to
//! a [`TrqlTransport`], and owns all document semantics (correlation, error
//! mapping, payload typing) so every binding behaves identically.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_time::Rfc3339Timestamp;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use trust_tasks_rs::{ErrorPayload, Payload, StandardCode, TrustTask};

use crate::answer::{AuthorizationAnswer, RecognitionAnswer, SpecVersion};
use crate::error::TrqlError;
use crate::payloads::{v0_1, v0_2};
use crate::transport::TrqlTransport;

/// Slug of the framework's reserved error document type.
const ERROR_SLUG: &str = "trust-task-error";

/// Map a generated-payload builder failure onto [`TrqlError::Config`].
///
/// The generated request types are `#[non_exhaustive]`, so they are assembled
/// through their builders, which validate at `try_into()`. Every field this
/// client sets is a required one it always supplies, so a failure here means
/// the client and the spec crate disagree about the payload shape — a build-
/// time contract problem, not anything the peer did.
fn payload_build_error(err: impl std::fmt::Display) -> TrqlError {
    TrqlError::Config(format!("could not build query payload: {err}"))
}

/// The query's evaluation time as the RFC 3339 text it goes on the wire as:
/// UTC (`Z`) with as many fractional-second digits as it needs (none, 3, 6 or
/// 9), the form this client has always sent. A time RFC 3339 cannot write
/// (a year outside 0000–9999) is the caller's configuration error.
fn wire_time(time: Option<SystemTime>) -> Result<Option<Rfc3339Timestamp>, TrqlError> {
    time.map(Rfc3339Timestamp::from_system_time)
        .transpose()
        .map_err(|e| TrqlError::Config(format!("query time cannot be sent: {e}")))
}

/// How one spec version spells the members of the question on its response.
///
/// Every `registry/authorization` and `registry/recognition` version requires
/// the four tuple members on the response, verbatim from the request, which is
/// what makes an echo check possible without knowing which query is in
/// flight. The authority is always the second. The evaluation time the query
/// asked for (`context.time`) is echoed in `as_of`.
struct Spelling {
    tuple: [&'static str; 4],
    as_of: &'static str,
}
const SPELLING_V0_1: Spelling = Spelling {
    tuple: ["entity_id", "authority_id", "action", "resource"],
    as_of: "time_requested",
};
const SPELLING_V0_2: Spelling = Spelling {
    tuple: ["entityId", "authorityId", "action", "resource"],
    as_of: "asOf",
};

/// What a query asked, captured from the request as it went on the wire.
struct Asked {
    tuple: [Value; 4],
    time: Option<SystemTime>,
}

/// Whether `err` is a registry saying it does not speak this version of a task
/// it does know: the SPEC §8.3 signal to downgrade.
fn is_unsupported_version(err: &TrqlError) -> bool {
    matches!(err, TrqlError::Rejected { code, .. } if *code == StandardCode::UnsupportedVersion.into())
}

/// The TRQP 4-tuple every registry query is keyed on, plus the optional
/// evaluation context.
///
/// Build it with [`TrqpQuery::new`] and the [`at`](Self::at) /
/// [`locator`](Self::locator) setters. The struct is `#[non_exhaustive]`, so
/// context members can be added without breaking callers.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TrqpQuery {
    /// DID of the entity whose trust is being checked.
    pub entity_id: String,
    /// DID of the governing authority.
    pub authority_id: String,
    /// The action being checked (e.g. `issue`, `git.commit.sign`).
    pub action: String,
    /// The resource the action applies to.
    pub resource: String,
    /// Evaluate as of this instant instead of "now", when set.
    pub time: Option<SystemTime>,
    /// Authority-defined record-location hint.
    pub locator: Option<String>,
}

impl TrqpQuery {
    /// A query over the TRQP 4-tuple, evaluated at the registry's current time.
    pub fn new(
        entity_id: impl Into<String>,
        authority_id: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
    ) -> Self {
        Self {
            entity_id: entity_id.into(),
            authority_id: authority_id.into(),
            action: action.into(),
            resource: resource.into(),
            time: None,
            locator: None,
        }
    }

    /// Request evaluation as of `time` instead of the registry's current time.
    ///
    /// The answer must then say it holds for exactly `time` (its `as_of`):
    /// one that omits it, or names another instant, is refused as
    /// [`TrqlError::AnswerMismatch`] rather than returned as if it answered
    /// this question.
    ///
    /// The comparison is exact, except that an echo written with fewer
    /// fractional-second digits (whole seconds, milliseconds) matches the
    /// asked time truncated to that precision. A time in whole seconds
    /// compares the same under every registry.
    pub fn at(mut self, time: SystemTime) -> Self {
        self.time = Some(time);
        self
    }

    /// Attach an authority-defined locator hint.
    pub fn locator(mut self, locator: impl Into<String>) -> Self {
        self.locator = Some(locator.into());
        self
    }

    fn has_context(&self) -> bool {
        self.time.is_some() || self.locator.is_some()
    }
}

/// Transport-agnostic Trust Registry query client.
///
/// Holds one [`TrqlTransport`] and the registry's DID (the `recipient` stamped
/// on every request — the registry rejects documents addressed to anyone
/// else). Swapping HTTPS for DIDComm or TSP changes only the transport handed
/// to [`TrqlClient::new`].
pub struct TrqlClient {
    transport: Arc<dyn TrqlTransport>,
    registry_did: String,
    client_did: Option<String>,
    referred_by: Option<String>,
    /// Set once this registry has answered a 0.2 query with
    /// `unsupportedVersion`, so later queries go straight to 0.1 rather than
    /// paying the extra round trip each time. A client is for one registry;
    /// one that upgrades is still answered correctly at 0.1.
    v0_1_only: AtomicBool,
}

impl TrqlClient {
    /// A client that queries the registry identified by `registry_did` over
    /// `transport`.
    pub fn new(transport: Arc<dyn TrqlTransport>, registry_did: impl Into<String>) -> Self {
        Self {
            transport,
            registry_did: registry_did.into(),
            client_did: None,
            referred_by: None,
            v0_1_only: AtomicBool::new(false),
        }
    }

    /// Set the in-band `issuer` on outbound documents. Optional over HTTPS
    /// (the registry treats queries as anonymous reads); DIDComm and TSP
    /// authenticate the sender at the transport layer regardless.
    pub fn with_client_did(mut self, did: impl Into<String>) -> Self {
        self.client_did = Some(did.into());
        self
    }

    /// Record that this client reached the registry by following a
    /// [`crate::registry_referral`] in `origin_did`'s document, and hold every
    /// answer to that provenance.
    ///
    /// This is step 5 of `DID_SERVICE_DISCOVERY.md` §4 — *closing the loop* —
    /// made structural instead of advisory. With it set, an answer whose
    /// `authority_id` is anything other than `origin_did` is rejected as
    /// [`TrqlError::ReferralNotClosed`] rather than returned.
    ///
    /// A referral is a self-assertion: anyone can publish a DID document
    /// naming any registry, so a followed referral establishes *where to ask*
    /// and nothing about the answer. Authority flows registry → subject, and
    /// only the registry answering for `origin_did` completes that direction.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use trql_client::{TrqlClient, TrqlError, TrqlTransport, registry_referral};
    /// # /// Stands in for your DID resolver.
    /// # async fn resolve(_did: &str) -> Result<serde_json::Value, TrqlError> { unimplemented!() }
    /// # async fn demo(
    /// #     vtc_did: &str,
    /// #     transport: Arc<dyn TrqlTransport>,
    /// # ) -> Result<TrqlClient, TrqlError> {
    ///
    /// let doc = resolve(vtc_did).await?;
    /// let client = match registry_referral(&doc) {
    ///     // One hop: build the transport from the registry's own document.
    ///     Some(registry) => TrqlClient::new(transport, registry).referred_by(vtc_did),
    ///     // The document is the registry's own.
    ///     None => TrqlClient::new(transport, vtc_did),
    /// };
    /// # Ok(client)
    /// # }
    /// ```
    pub fn referred_by(mut self, origin_did: impl Into<String>) -> Self {
        self.referred_by = Some(origin_did.into());
        self
    }

    /// Ask whether `entity` is authorized by `authority` for `action` on
    /// `resource`.
    ///
    /// Sent as `registry/authorization/0.2`; a registry that answers
    /// `unsupportedVersion` is asked again at 0.1, and remembered. A registry
    /// with no matching record answers `authorized: false`: absence is a
    /// denial, not an error.
    pub async fn authorization(&self, query: TrqpQuery) -> Result<AuthorizationAnswer, TrqlError> {
        if !self.v0_1_only.load(Ordering::Relaxed) {
            match self.authorization_v0_2(&query).await {
                Err(e) if is_unsupported_version(&e) => {
                    self.v0_1_only.store(true, Ordering::Relaxed)
                }
                answered => return answered,
            }
        }
        self.authorization_v0_1(&query).await
    }

    /// Ask whether `entity` is recognized by `authority` for `action` on
    /// `resource`. Versions as for [`authorization`](Self::authorization).
    pub async fn recognition(&self, query: TrqpQuery) -> Result<RecognitionAnswer, TrqlError> {
        if !self.v0_1_only.load(Ordering::Relaxed) {
            match self.recognition_v0_2(&query).await {
                Err(e) if is_unsupported_version(&e) => {
                    self.v0_1_only.store(true, Ordering::Relaxed)
                }
                answered => return answered,
            }
        }
        self.recognition_v0_1(&query).await
    }

    async fn authorization_v0_2(
        &self,
        query: &TrqpQuery,
    ) -> Result<AuthorizationAnswer, TrqlError> {
        let time = wire_time(query.time)?;
        let context: Option<v0_2::AuthorizationQueryContext> = query
            .has_context()
            .then(|| {
                v0_2::AuthorizationQueryContext::builder()
                    .time(time.clone())
                    .locator(query.locator.clone())
                    .extra(std::collections::HashMap::new())
                    .try_into()
            })
            .transpose()
            .map_err(payload_build_error)?;
        let payload: v0_2::AuthorizationRequest = v0_2::AuthorizationRequest::builder()
            .entity_id(query.entity_id.clone())
            .authority_id(query.authority_id.clone())
            .action(query.action.clone())
            .resource(query.resource.clone())
            .context(context)
            .try_into()
            .map_err(payload_build_error)?;
        let r: v0_2::AuthorizationResponse = self.send_query(payload, &SPELLING_V0_2).await?;
        Ok(AuthorizationAnswer {
            entity_id: r.entity_id,
            authority_id: r.authority_id,
            action: r.action,
            resource: r.resource,
            authorized: r.authorized,
            evaluated_at: r.evaluated_at.system_time(),
            as_of: r.as_of.map(|t| t.system_time()),
            message: r.message.map(|m| m.to_string()),
            version: SpecVersion::V0_2,
        })
    }

    async fn authorization_v0_1(
        &self,
        query: &TrqpQuery,
    ) -> Result<AuthorizationAnswer, TrqlError> {
        let time = wire_time(query.time)?;
        let context: Option<v0_1::AuthorizationQueryContext> = query
            .has_context()
            .then(|| {
                v0_1::AuthorizationQueryContext::builder()
                    .time(time.clone())
                    .locator(query.locator.clone())
                    .extra(std::collections::HashMap::new())
                    .try_into()
            })
            .transpose()
            .map_err(payload_build_error)?;
        let payload: v0_1::AuthorizationRequest = v0_1::AuthorizationRequest::builder()
            .entity_id(query.entity_id.clone())
            .authority_id(query.authority_id.clone())
            .action(query.action.clone())
            .resource(query.resource.clone())
            .context(context)
            .try_into()
            .map_err(payload_build_error)?;
        let r: v0_1::AuthorizationResponse = self.send_query(payload, &SPELLING_V0_1).await?;
        Ok(AuthorizationAnswer {
            entity_id: r.entity_id,
            authority_id: r.authority_id,
            action: r.action,
            resource: r.resource,
            authorized: r.authorized,
            evaluated_at: r.time_evaluated.system_time(),
            as_of: r.time_requested.map(|t| t.system_time()),
            message: r.message.map(|m| m.to_string()),
            version: SpecVersion::V0_1,
        })
    }

    async fn recognition_v0_2(&self, query: &TrqpQuery) -> Result<RecognitionAnswer, TrqlError> {
        let time = wire_time(query.time)?;
        let context: Option<v0_2::RecognitionQueryContext> = query
            .has_context()
            .then(|| {
                v0_2::RecognitionQueryContext::builder()
                    .time(time.clone())
                    .locator(query.locator.clone())
                    .extra(std::collections::HashMap::new())
                    .try_into()
            })
            .transpose()
            .map_err(payload_build_error)?;
        let payload: v0_2::RecognitionRequest = v0_2::RecognitionRequest::builder()
            .entity_id(query.entity_id.clone())
            .authority_id(query.authority_id.clone())
            .action(query.action.clone())
            .resource(query.resource.clone())
            .context(context)
            .try_into()
            .map_err(payload_build_error)?;
        let r: v0_2::RecognitionResponse = self.send_query(payload, &SPELLING_V0_2).await?;
        Ok(RecognitionAnswer {
            entity_id: r.entity_id,
            authority_id: r.authority_id,
            action: r.action,
            resource: r.resource,
            recognized: r.recognized,
            evaluated_at: r.evaluated_at.system_time(),
            as_of: r.as_of.map(|t| t.system_time()),
            message: r.message.map(|m| m.to_string()),
            version: SpecVersion::V0_2,
        })
    }

    async fn recognition_v0_1(&self, query: &TrqpQuery) -> Result<RecognitionAnswer, TrqlError> {
        let time = wire_time(query.time)?;
        let context: Option<v0_1::RecognitionQueryContext> = query
            .has_context()
            .then(|| {
                v0_1::RecognitionQueryContext::builder()
                    .time(time.clone())
                    .locator(query.locator.clone())
                    .extra(std::collections::HashMap::new())
                    .try_into()
            })
            .transpose()
            .map_err(payload_build_error)?;
        let payload: v0_1::RecognitionRequest = v0_1::RecognitionRequest::builder()
            .entity_id(query.entity_id.clone())
            .authority_id(query.authority_id.clone())
            .action(query.action.clone())
            .resource(query.resource.clone())
            .context(context)
            .try_into()
            .map_err(payload_build_error)?;
        let r: v0_1::RecognitionResponse = self.send_query(payload, &SPELLING_V0_1).await?;
        Ok(RecognitionAnswer {
            entity_id: r.entity_id,
            authority_id: r.authority_id,
            action: r.action,
            resource: r.resource,
            recognized: r.recognized,
            evaluated_at: r.time_evaluated.system_time(),
            as_of: r.time_requested.map(|t| t.system_time()),
            message: r.message.map(|m| m.to_string()),
            version: SpecVersion::V0_1,
        })
    }

    /// Build the request document for `payload`, run one exchange, and
    /// validate the reply: correlated (`threadId` == request `id`), then
    /// either the matching `#response` document or a `trust-task-error`
    /// mapped to [`TrqlError::Rejected`]. A `#response` must additionally
    /// answer the question that was asked (tuple and, when one was asked for,
    /// evaluation time), and close any referral this client was built with.
    async fn send_query<Req, Resp>(
        &self,
        payload: Req,
        spelling: &Spelling,
    ) -> Result<Resp, TrqlError>
    where
        Req: Payload + Serialize,
        Resp: DeserializeOwned,
    {
        let body = serde_json::to_value(&payload)
            .map_err(|e| TrqlError::Contract(format!("request payload did not serialize: {e}")))?;
        // Capture the question before `body` is moved into the request
        // document; the reply is checked against what we actually put on the
        // wire.
        let asked = Asked {
            tuple: spelling
                .tuple
                .map(|field| body.get(field).cloned().unwrap_or(Value::Null)),
            time: body
                .get("context")
                .and_then(|context| context.get("time"))
                .and_then(parse_instant),
        };
        let id = new_task_id();
        let mut request = TrustTask::new(id.clone(), Req::type_uri(), body);
        request.recipient = Some(self.registry_did.clone());
        request.issuer = self.client_did.clone();
        request.issued_at = Some(trust_tasks_rs::issued_at_now());
        let request_slug = request.type_uri.slug().to_string();

        let reply = self.transport.exchange(request).await?;

        // Correlation is checked, never assumed: an uncorrelated document is
        // someone else's reply and must not be interpreted as ours.
        if reply.thread_id.as_deref() != Some(id.as_str()) {
            return Err(TrqlError::Contract(format!(
                "uncorrelated reply: threadId {:?} does not match request id {id}",
                reply.thread_id
            )));
        }

        if reply.type_uri.slug() == ERROR_SLUG {
            let error: ErrorPayload = serde_json::from_value(reply.payload).map_err(|e| {
                TrqlError::Contract(format!("trust-task-error payload did not parse: {e}"))
            })?;
            return Err(TrqlError::Rejected {
                code: error.code,
                retryable: error.retryable,
                retry_after: error.retry_after.map(|t| t.system_time()),
                message: error.message,
            });
        }

        if !(reply.type_uri.is_response() && reply.type_uri.slug() == request_slug) {
            return Err(TrqlError::Contract(format!(
                "unexpected reply type `{}` to a `{request_slug}` request",
                reply.type_uri
            )));
        }

        self.check_answers_our_question(spelling, &asked, &reply.payload)?;

        serde_json::from_value(reply.payload)
            .map_err(|e| TrqlError::Contract(format!("response payload did not parse: {e}")))
    }

    /// Reject a reply that answers a different question than the one asked, or
    /// that fails to close the referral this client followed.
    ///
    /// Correlation (`threadId`) proves a reply belongs to our exchange but not
    /// what it is an answer *about*. TRQP responses echo the queried tuple
    /// precisely so the asker can tell; nothing checked that echo before, so a
    /// registry — or anything able to shape its reply — could substitute the
    /// subject of an authorization decision and be believed.
    ///
    /// A tuple member the reply omits is *not* treated as a mismatch here: all
    /// four are required by the response schema, so absence fails in the
    /// deserialization immediately below. That keeps a malformed payload
    /// reported as a contract violation rather than as a substituted answer,
    /// and either way the query fails closed.
    ///
    /// The evaluation time is different: the schemas make `as_of` optional, so
    /// a registry that ignored `context.time` and answered for its own clock
    /// would pass every other check. When the query asked for a time, the
    /// reply must echo that same instant; absent or different, it is an
    /// [`TrqlError::AnswerMismatch`]. (An `as_of` that is present but not a
    /// timestamp at all is left to the deserialization, a contract error.)
    fn check_answers_our_question(
        &self,
        spelling: &Spelling,
        asked: &Asked,
        answered: &Value,
    ) -> Result<(), TrqlError> {
        for (&field, asked) in spelling.tuple.iter().zip(&asked.tuple) {
            let Some(answered) = answered.get(field) else {
                continue;
            };
            if answered != asked {
                return Err(TrqlError::AnswerMismatch {
                    field,
                    asked: render(asked),
                    answered: render(answered),
                });
            }
        }

        if let Some(asked_time) = asked.time {
            let echoed = answered.get(spelling.as_of).filter(|v| !v.is_null());
            let mismatch = |answered: String| TrqlError::AnswerMismatch {
                field: spelling.as_of,
                asked: render_instant(asked_time),
                answered,
            };
            match echoed {
                None => return Err(mismatch("<absent>".to_string())),
                Some(value) => {
                    if let Some(echoed_time) = parse_instant(value)
                        && !echoes_instant(asked_time, echoed_time, value)
                    {
                        return Err(mismatch(render_instant(echoed_time)));
                    }
                }
            }
        }

        // Closing the loop (DID_SERVICE_DISCOVERY.md §4 step 5). The echo check
        // above proves the registry answered the authority we named; this
        // proves the authority we named is the one that referred us here. A
        // caller that follows a referral and then asks about some other
        // authority has learned nothing about the referral.
        if let Some(origin) = self.referred_by.as_deref() {
            let answered = answered.get(spelling.tuple[1]).and_then(Value::as_str);
            if answered != Some(origin) {
                return Err(TrqlError::ReferralNotClosed {
                    origin: origin.to_string(),
                    answered: answered.unwrap_or("<absent>").to_string(),
                });
            }
        }

        Ok(())
    }
}

/// A timestamp member, parsed the way the response payload's deserialization
/// parses it, so the comparison is between instants rather than spellings
/// (`Z` and `+00:00` name the same one). `None` when it is not a timestamp.
fn parse_instant(value: &Value) -> Option<SystemTime> {
    value
        .as_str()
        .and_then(|text| affinidi_time::parse_rfc3339(text).ok())
}

/// An instant for an error message: RFC 3339 in UTC, or the raw `SystemTime`
/// for one RFC 3339 cannot write.
fn render_instant(time: SystemTime) -> String {
    affinidi_time::format_rfc3339(time).unwrap_or_else(|_| format!("{time:?}"))
}

/// The fraction of a second `time` lies past the whole second at or before
/// it, in nanoseconds (also before the epoch, where it counts up from the
/// earlier second).
fn subsec_nanos(time: SystemTime) -> u32 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => after.subsec_nanos(),
        Err(before) => (1_000_000_000 - before.duration().subsec_nanos()) % 1_000_000_000,
    }
}

/// Whether `echoed` (spelled `raw` on the wire) is the instant `asked`, at the
/// precision the echo is written in.
///
/// A registry may write timestamps with fewer fractional-second digits than
/// the client sent (whole seconds, or milliseconds). An echo equal to the
/// asked time truncated to the echo's own precision is the same answer
/// written more coarsely; any other difference, including one in a digit the
/// echo does write, is a different instant.
fn echoes_instant(asked: SystemTime, echoed: SystemTime, raw: &Value) -> bool {
    if asked == echoed {
        return true;
    }
    let digits = raw.as_str().map_or(9, fractional_digits);
    if digits >= 9 {
        return false;
    }
    let unit = 10u32.pow(9 - digits);
    let nanos = subsec_nanos(asked);
    asked.checked_sub(Duration::from_nanos(u64::from(nanos % unit))) == Some(echoed)
}

/// How many fractional-second digits an RFC 3339 timestamp is written with.
fn fractional_digits(timestamp: &str) -> u32 {
    let Some((_, time)) = timestamp.split_once(['T', 't', ' ']) else {
        return 0;
    };
    match time.split_once('.') {
        Some((_, rest)) => {
            let n = rest.bytes().take_while(u8::is_ascii_digit).count();
            u32::try_from(n).unwrap_or(9)
        }
        None => 0,
    }
}

/// Render a tuple member for an error message.
///
/// These are strings on the wire, so the common case prints bare; anything
/// else prints as the JSON it actually was, which is the detail an operator
/// needs when a registry answers with the wrong shape rather than the wrong
/// value.
fn render(value: &Value) -> String {
    match value.as_str() {
        Some(s) => s.to_string(),
        None => value.to_string(),
    }
}

/// A fresh document id: `urn:uuid:` and a random (version 4) UUID, in every
/// build (RFC 4122 syntax, so anything that validates `urn:uuid:` accepts it,
/// and unpredictable, so ids neither collide across processes nor can be
/// guessed).
fn new_task_id() -> String {
    format!("urn:uuid:{}", uuid::Uuid::new_v4())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use trust_tasks_rs::RejectReason;

    /// A transport that answers every request with a canned closure.
    struct MockTransport<F>(F)
    where
        F: Fn(TrustTask<Value>) -> Result<TrustTask<Value>, TrqlError> + Send + Sync;

    #[async_trait::async_trait]
    impl<F> TrqlTransport for MockTransport<F>
    where
        F: Fn(TrustTask<Value>) -> Result<TrustTask<Value>, TrqlError> + Send + Sync,
    {
        fn kind(&self) -> crate::TransportKind {
            crate::TransportKind::Https
        }

        async fn exchange(&self, request: TrustTask<Value>) -> Result<TrustTask<Value>, TrqlError> {
            (self.0)(request)
        }
    }

    fn client_over<F>(f: F) -> TrqlClient
    where
        F: Fn(TrustTask<Value>) -> Result<TrustTask<Value>, TrqlError> + Send + Sync + 'static,
    {
        TrqlClient::new(Arc::new(MockTransport(f)), "did:example:registry")
    }

    use crate::payloads::{v0_1, v0_2};
    use crate::specs::registry::{authorization, recognition};

    /// The registry's evaluation time in every canned answer.
    fn evaluated() -> Rfc3339Timestamp {
        "2026-07-16T00:00:00Z".parse().unwrap()
    }

    fn instant(s: &str) -> Rfc3339Timestamp {
        s.parse().unwrap()
    }

    /// The request payload, parsed as the generated type the client sent.
    fn sent<P: DeserializeOwned>(request: &TrustTask<Value>) -> P {
        serde_json::from_value(request.payload.clone()).expect("a generated request payload")
    }

    /// The reply document to `request` carrying `payload`, a generated
    /// response type.
    fn reply_with<P: Serialize>(request: &TrustTask<Value>, payload: P) -> TrustTask<Value> {
        request.respond_with(
            "urn:uuid:reply".to_string(),
            serde_json::to_value(payload).unwrap(),
        )
    }

    /// A 0.2 authorization answer echoing the request's tuple, with `edit`
    /// applied to the generated builder (to substitute a member, add `asOf`).
    fn authorization_answer(
        request: &TrustTask<Value>,
        authorized: bool,
        edit: impl FnOnce(
            authorization::v0_2::builder::Response,
        ) -> authorization::v0_2::builder::Response,
    ) -> TrustTask<Value> {
        let asked: v0_2::AuthorizationRequest = sent(request);
        let response: v0_2::AuthorizationResponse = edit(
            v0_2::AuthorizationResponse::builder()
                .entity_id(asked.entity_id)
                .authority_id(asked.authority_id)
                .action(asked.action)
                .resource(asked.resource)
                .authorized(authorized)
                .evaluated_at(evaluated()),
        )
        .try_into()
        .unwrap();
        reply_with(request, response)
    }

    /// [`authorization_answer`] for `registry/recognition/0.2`.
    fn recognition_answer(
        request: &TrustTask<Value>,
        recognized: bool,
        edit: impl FnOnce(recognition::v0_2::builder::Response) -> recognition::v0_2::builder::Response,
    ) -> TrustTask<Value> {
        let asked: v0_2::RecognitionRequest = sent(request);
        let response: v0_2::RecognitionResponse = edit(
            v0_2::RecognitionResponse::builder()
                .entity_id(asked.entity_id)
                .authority_id(asked.authority_id)
                .action(asked.action)
                .resource(asked.resource)
                .recognized(recognized)
                .evaluated_at(evaluated()),
        )
        .try_into()
        .unwrap();
        reply_with(request, response)
    }

    /// A 0.1 authorization answer echoing the request's tuple, with `edit`
    /// applied to the generated builder.
    fn authorization_answer_v0_1(
        request: &TrustTask<Value>,
        edit: impl FnOnce(
            authorization::v0_1::builder::Response,
        ) -> authorization::v0_1::builder::Response,
    ) -> TrustTask<Value> {
        let asked: v0_1::AuthorizationRequest = sent(request);
        let response: v0_1::AuthorizationResponse = edit(
            v0_1::AuthorizationResponse::builder()
                .entity_id(asked.entity_id)
                .authority_id(asked.authority_id)
                .action(asked.action)
                .resource(asked.resource)
                .authorized(true)
                .time_evaluated(evaluated()),
        )
        .try_into()
        .unwrap();
        reply_with(request, response)
    }

    fn authorized_response(request: &TrustTask<Value>, authorized: bool) -> TrustTask<Value> {
        authorization_answer(request, authorized, |b| b)
    }

    fn query() -> TrqpQuery {
        TrqpQuery::new("did:example:e", "did:example:a", "issue", "vc")
    }

    #[tokio::test]
    async fn authorization_round_trip_stamps_recipient_and_parses_reply() {
        let client = client_over(|req| {
            assert_eq!(req.recipient.as_deref(), Some("did:example:registry"));
            assert!(req.issued_at.is_some());
            assert_eq!(req.type_uri.slug(), "registry/authorization");
            Ok(authorized_response(&req, true))
        });
        let response = client.authorization(query()).await.unwrap();
        assert!(response.authorized);
        assert_eq!(response.entity_id, "did:example:e");
    }

    #[tokio::test]
    async fn uncorrelated_reply_is_a_contract_error() {
        let client = client_over(|req| {
            let mut reply = authorized_response(&req, true);
            reply.thread_id = Some("urn:uuid:someone-else".to_string());
            Ok(reply)
        });
        let err = client.authorization(query()).await.unwrap_err();
        assert!(matches!(err, TrqlError::Contract(_)), "got: {err}");
        assert!(!err.is_retryable());
    }

    #[tokio::test]
    async fn error_document_maps_to_rejected_with_code() {
        let client = client_over(|req| {
            let error_doc = req.reject_with(
                "urn:uuid:err".to_string(),
                RejectReason::PermissionDenied {
                    reason: "not allowed".to_string(),
                },
            );
            // The seam carries untyped documents; reserialize like a wire hop.
            let as_value = serde_json::to_value(&error_doc).unwrap();
            Ok(serde_json::from_value(as_value).unwrap())
        });
        let err = client.authorization(query()).await.unwrap_err();
        match err {
            TrqlError::Rejected { retryable, .. } => assert!(!retryable),
            other => panic!("expected Rejected, got {other}"),
        }
    }

    #[tokio::test]
    async fn wrong_response_type_is_a_contract_error() {
        let client = client_over(|req| {
            let mut reply = authorized_response(&req, true);
            reply.type_uri = v0_1::RecognitionResponse::type_uri();
            Ok(reply)
        });
        let err = client.authorization(query()).await.unwrap_err();
        assert!(matches!(err, TrqlError::Contract(_)), "got: {err}");
    }

    #[tokio::test]
    async fn malformed_response_payload_is_a_contract_error_not_transport() {
        let client = client_over(|req| {
            // `authorized` missing: the strict payload must fail to parse.
            // Raw JSON: a payload the generated response type cannot express.
            let payload = serde_json::json!({ "unexpected": true });
            Ok(req.respond_with("urn:uuid:reply".to_string(), payload))
        });
        let err = client.authorization(query()).await.unwrap_err();
        assert!(matches!(err, TrqlError::Contract(_)), "got: {err}");
        assert!(!err.is_retryable());
    }

    #[tokio::test]
    async fn recognition_parses_recognized_flag() {
        let client = client_over(|req| Ok(recognition_answer(&req, false, |b| b)));
        let response = client.recognition(query()).await.unwrap();
        assert!(!response.recognized, "absence of trust reads as false");
    }

    #[tokio::test]
    async fn query_context_is_sent_when_time_is_set() {
        let at = asked_time();
        let client = client_over(|req| {
            assert_eq!(
                req.payload["context"]["time"], "2026-01-01T00:00:00Z",
                "context.time must be carried on the wire"
            );
            Ok(answer_as_of(&req, Some("2026-01-01T00:00:00Z")))
        });
        client.authorization(query().at(at)).await.unwrap();
    }

    /// `context.time` keeps the text chrono's `DateTime<Utc>` wrote before
    /// this crate moved to `SystemTime`: UTC `Z`, with as many fractional
    /// digits as the instant needs (none, 3, 6 or 9).
    #[tokio::test]
    async fn query_time_is_written_as_before() {
        for text in [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.500Z",
            "2026-01-01T00:00:00.000123Z",
            "2026-01-01T00:00:00.123456789Z",
        ] {
            let at = affinidi_time::parse_rfc3339(text).unwrap();
            let client = client_over(move |req| {
                assert_eq!(req.payload["context"]["time"], text);
                Ok(answer_as_of(&req, Some(text)))
            });
            let answer = client.authorization(query().at(at)).await.unwrap();
            assert_eq!(answer.as_of, Some(at));
        }
    }

    #[test]
    fn subsec_nanos_counts_from_the_earlier_second() {
        let at = |text| affinidi_time::parse_rfc3339(text).unwrap();
        assert_eq!(subsec_nanos(at("2026-01-01T00:00:00.25Z")), 250_000_000);
        assert_eq!(subsec_nanos(at("1969-12-31T23:59:59.25Z")), 250_000_000);
        assert_eq!(subsec_nanos(at("1969-12-31T23:59:59Z")), 0);
    }

    // --- answering the question that was asked ------------------------------

    /// An otherwise well-formed, correctly correlated answer with one tuple
    /// member rewritten.
    fn answer_substituting(
        request: &TrustTask<Value>,
        field: &str,
        value: &str,
    ) -> TrustTask<Value> {
        let value = value.to_string();
        authorization_answer(request, true, |b| match field {
            "entityId" => b.entity_id(value),
            "authorityId" => b.authority_id(value),
            "action" => b.action(value),
            "resource" => b.resource(value),
            other => panic!("not a tuple member: {other}"),
        })
    }

    #[tokio::test]
    async fn answer_for_a_different_authority_is_rejected() {
        let client = client_over(|req| {
            Ok(answer_substituting(
                &req,
                "authorityId",
                "did:example:other-authority",
            ))
        });
        let err = client.authorization(query()).await.unwrap_err();
        match err {
            TrqlError::AnswerMismatch {
                field,
                ref asked,
                ref answered,
            } => {
                assert_eq!(field, "authorityId");
                assert_eq!(asked, "did:example:a");
                assert_eq!(answered, "did:example:other-authority");
            }
            other => panic!("expected AnswerMismatch, got {other}"),
        }
        assert!(!err.is_retryable(), "a substituted answer is not transient");
    }

    #[tokio::test]
    async fn answer_for_a_different_entity_is_rejected() {
        let client = client_over(|req| {
            Ok(answer_substituting(
                &req,
                "entityId",
                "did:example:someone-else",
            ))
        });
        let err = client.authorization(query()).await.unwrap_err();
        assert!(
            matches!(
                err,
                TrqlError::AnswerMismatch {
                    field: "entityId",
                    ..
                }
            ),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn answer_for_a_different_action_or_resource_is_rejected() {
        for (field, value) in [("action", "revoke"), ("resource", "some-other-repo")] {
            let client = client_over(move |req| Ok(answer_substituting(&req, field, value)));
            let err = client.authorization(query()).await.unwrap_err();
            assert!(
                matches!(err, TrqlError::AnswerMismatch { field: f, .. } if f == field),
                "substituting {field} was not caught: {err}"
            );
        }
    }

    /// A denial is the answer an attacker would most like to see substituted
    /// in the other direction, so the check must not be limited to grants.
    #[tokio::test]
    async fn a_denial_must_also_answer_the_question_asked() {
        let client = client_over(|req| {
            Ok(authorization_answer(&req, false, |b| {
                b.authority_id("did:example:other")
            }))
        });
        let err = client.authorization(query()).await.unwrap_err();
        assert!(
            matches!(err, TrqlError::AnswerMismatch { .. }),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn recognition_answers_are_checked_too() {
        let client = client_over(|req| {
            Ok(recognition_answer(&req, true, |b| {
                b.authority_id("did:example:other")
            }))
        });
        let err = client.recognition(query()).await.unwrap_err();
        assert!(
            matches!(err, TrqlError::AnswerMismatch { .. }),
            "got: {err}"
        );
    }

    /// An omitted tuple member is a malformed payload, not a substituted
    /// answer. It still fails — the response schema requires all four — but it
    /// is reported as the contract violation it is.
    #[tokio::test]
    async fn omitted_tuple_member_is_a_contract_error_not_a_mismatch() {
        let client = client_over(|req| {
            let mut reply = authorized_response(&req, true);
            // Raw JSON: a payload missing a required member, which the
            // generated response type cannot express.
            reply
                .payload
                .as_object_mut()
                .expect("response payload is an object")
                .remove("authorityId");
            Ok(reply)
        });
        let err = client.authorization(query()).await.unwrap_err();
        assert!(matches!(err, TrqlError::Contract(_)), "got: {err}");
    }

    // --- closing the referral loop (DID_SERVICE_DISCOVERY.md §4 step 5) -----

    #[tokio::test]
    async fn referral_closes_when_the_registry_answers_for_the_origin() {
        let client =
            client_over(|req| Ok(authorized_response(&req, true))).referred_by("did:example:a");
        let response = client.authorization(query()).await.unwrap();
        assert!(response.authorized);
    }

    /// The registry echoes our query faithfully — so the tuple check passes —
    /// but we asked about an authority other than the one whose document
    /// referred us here. The referral is left unconfirmed, and an unconfirmed
    /// referral is an unverified redirect.
    #[tokio::test]
    async fn referral_that_the_answer_does_not_confirm_is_rejected() {
        let client = client_over(|req| Ok(authorized_response(&req, true)))
            .referred_by("did:example:referring-vtc");
        let err = client.authorization(query()).await.unwrap_err();
        match err {
            TrqlError::ReferralNotClosed {
                ref origin,
                ref answered,
            } => {
                assert_eq!(origin, "did:example:referring-vtc");
                assert_eq!(answered, "did:example:a");
            }
            other => panic!("expected ReferralNotClosed, got {other}"),
        }
        assert!(!err.is_retryable());
    }

    /// Without `referred_by` nothing changes: the endpoint path (a registry
    /// describing its own surface) never had a referral to close.
    #[tokio::test]
    async fn endpoint_path_is_unaffected_by_the_referral_check() {
        let client = client_over(|req| Ok(authorized_response(&req, true)));
        assert!(client.authorization(query()).await.unwrap().authorized);
    }

    // --- version fallback --------------------------------------------------

    /// A registry from before 0.2: rejects 0.2 with `unsupportedVersion` and
    /// answers 0.1 in snake_case. Counts the 0.2 attempts.
    fn pre_0_2_registry(
        attempts_0_2: Arc<std::sync::atomic::AtomicUsize>,
        authority_answered: &'static str,
    ) -> TrqlClient {
        client_over(move |req| {
            if req.type_uri.minor() == 2 {
                attempts_0_2.fetch_add(1, Ordering::Relaxed);
                return Err(TrqlError::Rejected {
                    code: StandardCode::UnsupportedVersion.into(),
                    retryable: false,
                    retry_after: None,
                    message: None,
                });
            }
            Ok(authorization_answer_v0_1(&req, |b| {
                if authority_answered.is_empty() {
                    b
                } else {
                    b.authority_id(authority_answered)
                }
            }))
        })
    }

    #[tokio::test]
    async fn a_0_2_registry_is_answered_at_0_2() {
        let client = client_over(|req| {
            assert_eq!(req.type_uri.minor(), 2, "0.2 is asked first");
            assert!(req.payload.get("entityId").is_some());
            Ok(authorized_response(&req, true))
        });
        let answer = client.authorization(query()).await.unwrap();
        assert_eq!(answer.version, SpecVersion::V0_2);
        assert!(answer.authorized);
    }

    #[tokio::test]
    async fn unsupported_version_falls_back_to_0_1_once() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client = pre_0_2_registry(attempts.clone(), "");
        let first = client.authorization(query()).await.unwrap();
        assert_eq!(first.version, SpecVersion::V0_1);
        assert!(first.authorized);
        assert_eq!(first.entity_id, "did:example:e");
        // Remembered: the next query (of either kind) goes straight to 0.1.
        client.authorization(query()).await.unwrap();
        client.recognition(query()).await.ok();
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
    }

    /// Only `unsupportedVersion` means "downgrade". Any other rejection is the
    /// registry's answer, and asking again in an older form must not route
    /// around it.
    #[tokio::test]
    async fn other_rejections_are_not_retried_at_0_1() {
        for code in [
            StandardCode::UnsupportedType,
            StandardCode::PermissionDenied,
        ] {
            let asked_0_1 = Arc::new(AtomicBool::new(false));
            let seen = asked_0_1.clone();
            let client = client_over(move |req| {
                if req.type_uri.minor() == 1 {
                    seen.store(true, Ordering::Relaxed);
                }
                Err(TrqlError::Rejected {
                    code: code.into(),
                    retryable: false,
                    retry_after: None,
                    message: None,
                })
            });
            let err = client.authorization(query()).await.unwrap_err();
            assert!(matches!(err, TrqlError::Rejected { .. }), "{err}");
            assert!(
                !asked_0_1.load(Ordering::Relaxed),
                "{code:?} must not fall back"
            );
        }
    }

    /// The fallback path holds answers to the same checks: here the 0.1
    /// registry answers for another authority.
    #[tokio::test]
    async fn the_0_1_path_still_checks_the_answer() {
        let client = pre_0_2_registry(Arc::default(), "did:example:other");
        match client.authorization(query()).await {
            Err(TrqlError::AnswerMismatch { field, .. }) => assert_eq!(field, "authority_id"),
            other => panic!("expected AnswerMismatch, got {other:?}"),
        }
        let client = pre_0_2_registry(Arc::default(), "").referred_by("did:example:vtc");
        assert!(matches!(
            client.authorization(query()).await,
            Err(TrqlError::ReferralNotClosed { .. })
        ));
    }

    /// Every version this client sends, and the response it reads back,
    /// resolves to a schema generated from `trust-tasks.lock`.
    ///
    /// trust-tasks-rs is built without its prebuilt spec families, so
    /// `trust_tasks_rs::schema_index` does not know these URIs; the client
    /// must not depend on it. This fails if the lock and the versions the
    /// client speaks drift apart, or if a generated type loses its schema.
    #[test]
    fn every_sent_type_uri_resolves_to_a_generated_schema() {
        use crate::payloads::{v0_1, v0_2};

        fn check<Req: Payload, Resp: Payload + DeserializeOwned>() -> String {
            let uri = Req::type_uri().to_string();
            for schema in [Req::PAYLOAD_SCHEMA, Resp::PAYLOAD_SCHEMA] {
                let schema = schema.unwrap_or_else(|| panic!("{uri}: no generated schema"));
                let schema: serde_json::Value =
                    serde_json::from_str(schema).expect("schema is JSON");
                assert!(schema.is_object(), "{uri}: schema is not an object");
            }
            // Raw JSON: a non-object, which no generated type can express.
            assert!(
                serde_json::from_value::<Resp>(serde_json::json!("not a payload")).is_err(),
                "{uri}: response type accepted a non-object"
            );
            uri
        }

        let mut sent = vec![
            check::<v0_1::AuthorizationRequest, v0_1::AuthorizationResponse>(),
            check::<v0_2::AuthorizationRequest, v0_2::AuthorizationResponse>(),
            check::<v0_1::RecognitionRequest, v0_1::RecognitionResponse>(),
            check::<v0_2::RecognitionRequest, v0_2::RecognitionResponse>(),
        ];
        sent.sort();
        let mut pinned: Vec<String> = include_str!("../trust-tasks.lock")
            .lines()
            .filter_map(|l| l.strip_prefix("type_uri = \""))
            .map(|l| l.trim_end_matches('"').to_string())
            .collect();
        pinned.sort();
        assert_eq!(sent, pinned, "the client sends exactly the locked versions");
    }

    // --- answering for the time that was asked -----------------------------

    fn asked_time() -> SystemTime {
        affinidi_time::parse_rfc3339("2026-01-01T00:00:00Z").unwrap()
    }

    /// A 0.2 answer echoing `as_of` (or none).
    fn answer_as_of(request: &TrustTask<Value>, as_of: Option<&str>) -> TrustTask<Value> {
        let mut reply = authorization_answer(request, true, |b| b.as_of(as_of.map(instant)));
        // Raw JSON: the generated type writes one canonical spelling of an
        // instant (`Z`); these tests are about the spelling of the echo (an
        // offset of `+00:00`), so the exact string goes on the wire.
        if let Some(as_of) = as_of
            && reply.payload["asOf"] != as_of
        {
            reply.payload["asOf"] = Value::String(as_of.to_string());
        }
        reply
    }

    #[tokio::test]
    async fn an_answer_for_the_time_asked_is_accepted() {
        // The same instant in another spelling is the same answer.
        for echoed in ["2026-01-01T00:00:00Z", "2026-01-01T00:00:00+00:00"] {
            let client = client_over(move |req| Ok(answer_as_of(&req, Some(echoed))));
            let answer = client
                .authorization(query().at(asked_time()))
                .await
                .unwrap();
            assert_eq!(answer.as_of, Some(asked_time()));
        }
    }

    /// A registry that ignores `context.time` and answers for its own clock
    /// omits `as_of`; that is not an answer to "as of then".
    #[tokio::test]
    async fn time_asked_but_not_echoed_is_rejected() {
        let client = client_over(|req| Ok(answer_as_of(&req, None)));
        match client.authorization(query().at(asked_time())).await {
            Err(TrqlError::AnswerMismatch {
                field, answered, ..
            }) => {
                assert_eq!(field, "asOf");
                assert_eq!(answered, "<absent>");
            }
            other => panic!("expected AnswerMismatch, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn time_asked_but_another_time_echoed_is_rejected() {
        let client = client_over(|req| Ok(answer_as_of(&req, Some("2026-07-16T00:00:00Z"))));
        let err = client
            .authorization(query().at(asked_time()))
            .await
            .unwrap_err();
        assert!(
            matches!(err, TrqlError::AnswerMismatch { field: "asOf", .. }),
            "got: {err}"
        );
        assert!(!err.is_retryable());

        let client = client_over(|req| {
            Ok(recognition_answer(&req, true, |b| {
                b.as_of(Some(instant("2025-12-31T23:59:59Z")))
            }))
        });
        assert!(matches!(
            client.recognition(query().at(asked_time())).await,
            Err(TrqlError::AnswerMismatch { field: "asOf", .. })
        ));
    }

    /// A sub-second time asked, echoed at the registry's coarser precision,
    /// is the same answer; a difference in a digit the echo writes is not.
    #[tokio::test]
    async fn a_coarser_echo_of_a_sub_second_time_is_accepted() {
        let asked = affinidi_time::parse_rfc3339("2026-01-01T00:00:00.123456789Z").unwrap();
        for (echoed, ok) in [
            ("2026-01-01T00:00:00.123456789Z", true),
            ("2026-01-01T00:00:00.123Z", true),
            ("2026-01-01T00:00:00Z", true),
            ("2026-01-01T00:00:00.124Z", false),
            ("2026-01-01T00:00:01Z", false),
            ("2026-01-01T00:00:00.123456788Z", false),
        ] {
            let client = client_over(move |req| Ok(answer_as_of(&req, Some(echoed))));
            let result = client.authorization(query().at(asked)).await;
            assert_eq!(result.is_ok(), ok, "{echoed}: {result:?}");
        }
    }

    #[test]
    fn fractional_digits_are_counted() {
        assert_eq!(fractional_digits("2026-01-01T00:00:00Z"), 0);
        assert_eq!(fractional_digits("2026-01-01T00:00:00.5+01:00"), 1);
        assert_eq!(fractional_digits("2026-01-01T00:00:00.123456789Z"), 9);
    }

    /// No time asked, nothing to check: an `as_of` the registry volunteers is
    /// passed through.
    #[tokio::test]
    async fn without_a_time_asked_as_of_is_not_required() {
        let client = client_over(|req| Ok(answer_as_of(&req, None)));
        assert_eq!(client.authorization(query()).await.unwrap().as_of, None);
    }

    /// The 0.1 fallback spells it `time_requested`, and is held to the same.
    #[tokio::test]
    async fn the_0_1_path_checks_time_requested() {
        for (echoed, ok) in [
            (Some("2026-01-01T00:00:00Z"), true),
            (Some("2026-07-16T00:00:00Z"), false),
            (None, false),
        ] {
            let client = client_over(move |req| {
                if req.type_uri.minor() == 2 {
                    return Err(TrqlError::Rejected {
                        code: StandardCode::UnsupportedVersion.into(),
                        retryable: false,
                        retry_after: None,
                        message: None,
                    });
                }
                assert_eq!(req.payload["context"]["time"], "2026-01-01T00:00:00Z");
                Ok(authorization_answer_v0_1(&req, |b| {
                    b.time_requested(echoed.map(instant))
                }))
            });
            let result = client.authorization(query().at(asked_time())).await;
            if ok {
                assert_eq!(result.unwrap().version, SpecVersion::V0_1);
            } else {
                assert!(
                    matches!(
                        result,
                        Err(TrqlError::AnswerMismatch {
                            field: "time_requested",
                            ..
                        })
                    ),
                    "{echoed:?}: {result:?}"
                );
            }
        }
    }

    // --- document ids --------------------------------------------------------

    /// Every build (the default HTTPS-only one included) sends a real random
    /// UUID under `urn:uuid:`.
    #[tokio::test]
    async fn request_ids_are_random_v4_uuids() {
        let ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = ids.clone();
        let client = client_over(move |req| {
            seen.lock().unwrap().push(req.id.clone());
            Ok(authorized_response(&req, true))
        });
        client.authorization(query()).await.unwrap();
        client.authorization(query()).await.unwrap();
        let ids = ids.lock().unwrap();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        for id in ids.iter() {
            let uuid = id
                .strip_prefix("urn:uuid:")
                .unwrap_or_else(|| panic!("{id} is not a urn:uuid"));
            let uuid = uuid::Uuid::parse_str(uuid).unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(uuid.get_version(), Some(uuid::Version::Random), "{id}");
            assert_eq!(uuid.get_variant(), uuid::Variant::RFC4122, "{id}");
        }
    }
}
