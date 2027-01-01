//! Listening to the VTA for its notices, and answering them.
//!
//! A mediator holds one connection for each DID, and every request to the VTA is made
//! with the registry's one credential. So whoever listens gives way to the others:
//! see [`Turn`].

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{OwnedMutexGuard, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use vta_sdk::client::VtaClient;
use vta_sdk::didcomm_session::ConnectOptions;
use vta_sdk::error::VtaError;
use vta_sdk::protocol::matching::{Protocol, ServiceCapabilities};
use vta_sdk::resolver::shared_did_resolver_from_env;
use vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_2_0;

use super::VtaConfig;
use super::release::{CLOSE_WITHIN, CONNECT_WITHIN, Connection};
use crate::key_change::{ADOPTED, CHANGED};
use crate::key_fetch::{Answered, Listened};

/// Longest to keep one connection.
const LISTEN_FOR: Duration = Duration::from_secs(60 * 60);
/// Longest wait for one message.
const SLICE_SECS: u64 = 30;
/// Longest to wait for the VTA to take an answer.
const ANSWER_SECS: u64 = 30;
/// How many messages are looked through for a notice when the connection closes.
const LEFT: usize = 8;

/// The turns to connect with one credential.
#[derive(Default)]
struct Turns {
    turn: Arc<tokio::sync::Mutex<()>>,
    /// How many wait for it or have it, without the one who listens.
    wanted: watch::Sender<usize>,
}

fn turns_of(did: &str) -> Arc<Turns> {
    static TURNS: LazyLock<Mutex<HashMap<String, Arc<Turns>>>> = LazyLock::new(Mutex::default);
    let mut turns = TURNS.lock().unwrap_or_else(PoisonError::into_inner);
    turns.entry(did.to_string()).or_default().clone()
}

/// The turn to connect to a VTA with one credential, kept as long as this is. The
/// mediator allows one connection for each DID: a second would push out the first.
pub(super) struct Turn {
    turns: Arc<Turns>,
    turn: Option<OwnedMutexGuard<()>>,
}

impl Turn {
    /// Wait for the turn with the credential of `did`. Whoever listens lets go.
    pub(super) async fn of(did: &str) -> Self {
        let turns = turns_of(did);
        turns.wanted.send_modify(|wanted| *wanted += 1);
        // From here on it is counted off again, also when the caller stops waiting.
        let mut this = Self { turns, turn: None };
        this.turn = Some(this.turns.turn.clone().lock_owned().await);
        this
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        // Before the turn goes, or the one who listens would give way to nobody.
        self.turns.wanted.send_modify(|wanted| *wanted -= 1);
    }
}

impl VtaConfig {
    /// Give the VTA's notices to `heard`, unchecked, until another request needs the
    /// connection or `gone`.
    pub(super) async fn listen_until(
        self,
        gone: CancellationToken,
        heard: mpsc::Sender<Value>,
    ) -> Result<Listened, String> {
        let turns = turns_of(&self.credential.did);
        let _turn = tokio::select! {
            _ = gone.cancelled() => return Ok(Listened::GaveWay),
            turn = turns.turn.clone().lock_owned() => turn,
        };
        let mut wanted = turns.wanted.subscribe();
        let give_way = async {
            tokio::select! {
                _ = gone.cancelled() => {}
                _ = wanted.wait_for(|wanted| *wanted > 0) => {}
                _ = tokio::time::sleep(LISTEN_FOR) => {}
            }
        };
        tokio::pin!(give_way);
        let client = tokio::select! {
            biased;
            _ = &mut give_way => return Ok(Listened::GaveWay),
            client = tokio::time::timeout(CONNECT_WITHIN, self.connect_to_listen()) => client,
        };
        let client = match client {
            Ok(Ok(Some(client))) => client,
            Ok(Ok(None)) => return Ok(Listened::NotServed),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(format!("no connection within {CONNECT_WITHIN:?}")),
        };
        let ended = tokio::select! {
            biased;
            _ = &mut give_way => Ok(Listened::GaveWay),
            ended = hear(&client, &heard) => ended,
        };
        // What has arrived is gone from the mediator.
        let closing = async {
            for _ in 0..LEFT {
                let Ok(Some(message)) = client.receive_next(0).await else {
                    break;
                };
                pass_on(&message, &heard);
            }
            client.shutdown().await;
        };
        if tokio::time::timeout(CLOSE_WITHIN, closing).await.is_err() {
            debug!("the connection that listens to the VTA was not closed in {CLOSE_WITHIN:?}");
        }
        ended
    }

    /// A connection over a mediator that keeps what waits there: other connections
    /// have it deleted. `None` when the VTA has no mediator the registry may use.
    async fn connect_to_listen(&self) -> Result<Option<VtaClient>, String> {
        let (tsp, didcomm) = mediators_of(&self.credential.vta_did).await?;
        let allowed = |mediator: Option<String>, protocol| {
            mediator.filter(|_| self.transports.contains(protocol))
        };
        let credential = &self.credential;
        let (did, vta) = (&credential.did, &credential.vta_did);
        let key = &credential.private_key_multibase;
        let mut failed = None;
        if let Some(mediator) = allowed(tsp, Protocol::Tsp) {
            match VtaClient::connect_tsp(did, key, vta, &mediator, None).await {
                Ok(client) => return Ok(Some(client)),
                Err(e) => failed = Some(e),
            }
        }
        if let Some(mediator) = allowed(didcomm, Protocol::Didcomm) {
            let keep = ConnectOptions::keep_inbox();
            let connecting =
                VtaClient::connect_didcomm_with_options(did, key, vta, &mediator, None, keep);
            match connecting.await {
                Ok(client) => return Ok(Some(client)),
                Err(e) => failed = Some(e),
            }
        }
        failed.map_or(Ok(None), |e| Err(e.to_string()))
    }

    /// Send the answer to a notice.
    pub(super) async fn send_answer(self, payload: Value) -> Result<Answered, String> {
        let connection = Connection::open(&self, CONNECT_WITHIN).await;
        let connection = connection.map_err(|e| format!("{e:?}"))?;
        let client = &connection.client;
        // The whole reply, verified as the VTA's: a refusal says what to do next.
        let reply = client
            .dispatch_trust_task_document(ADOPTED, payload, ANSWER_SECS)
            .await;
        connection.close().await;
        let reply = reply.map_err(|e| e.to_string())?;
        if reply["type"].as_str() == Some(&format!("{ADOPTED}#response")) {
            return Ok(Answered::Recorded);
        }
        let code = reply["payload"]["code"].as_str().unwrap_or("no code");
        Ok(Answered::Refused(code.to_string()))
    }
}

/// The mediators the VTA's DID document names for TSP and DIDComm. A DID that does not
/// resolve is an error, not a VTA without one: that would be asked again much later.
/// `vta_sdk::session::resolve_vta_endpoint` does not tell the two apart.
async fn mediators_of(vta_did: &str) -> Result<(Option<String>, Option<String>), String> {
    let resolver = shared_did_resolver_from_env().await;
    let resolver = resolver.map_err(|e| format!("no DID resolver: {e}"))?;
    let resolved = resolver.resolve(vta_did).await;
    let resolved = resolved.map_err(|e| format!("the VTA's DID does not resolve: {e}"))?;
    let document = serde_json::to_value(&resolved.doc).map_err(|e| e.to_string())?;
    let named = ServiceCapabilities::from_did_document(&document);
    let mediator = |named: Option<String>| named.filter(|m| m.starts_with("did:"));
    Ok((mediator(named.tsp), mediator(named.didcomm)))
}

/// Pass on the notices that come over `client`, if the VTA takes answers to them.
async fn hear(client: &VtaClient, heard: &mpsc::Sender<Value>) -> Result<Listened, String> {
    let served = client.supported_trust_tasks(&["vta/contexts/secrets/*"]);
    let served = served.await.map_err(|e| e.to_string())?.supported_types;
    let serves = |uri: &str| served.iter().any(|served| served == uri);
    if !serves(TASK_CONTEXTS_SECRETS_2_0) || !serves(ADOPTED) {
        return Ok(Listened::NotServed);
    }
    info!("the registry listens to its VTA for changes of its keys");
    loop {
        match client.receive_next(SLICE_SECS).await {
            Ok(Some(message)) => pass_on(&message, heard),
            Ok(None) => {}
            Err(VtaError::UnsupportedTransport(_)) => return Ok(Listened::NotServed),
            Err(e) => return Err(format!("the connection to the VTA ended: {e}")),
        }
    }
}

fn pass_on(message: &str, heard: &mpsc::Sender<Value>) {
    if let Some(notice) = notice_in(message)
        && heard.try_send(notice).is_err()
    {
        debug!("a notice of changed keys is dropped, since others wait; the VTA repeats it");
    }
}

/// The notice in a message: one that came by TSP is the document, one by DIDComm has
/// it as its body.
fn notice_in(message: &str) -> Option<Value> {
    let mut message: Value = serde_json::from_str(message).ok()?;
    let is_notice = |value: &Value| value["type"].as_str() == Some(CHANGED);
    if is_notice(&message) {
        return Some(message);
    }
    let body = message.get_mut("body")?.take();
    is_notice(&body).then_some(body)
}

#[cfg(test)]
mod tests {
    use vta_sdk::credentials::CredentialBundle;

    use super::*;

    async fn listen_to(vta_did: &str) -> Result<Listened, String> {
        let vta = VtaConfig {
            credential: CredentialBundle::new("did:key:holder", "not used", vta_did),
            context_id: "ctx-1".to_string(),
            did: None,
            url_override: None,
            transports: "tsp,didcomm,rest".parse().expect("transports"),
            alias: "test".to_string(),
        };
        let (heard, _notices) = mpsc::channel(1);
        vta.listen_until(CancellationToken::new(), heard).await
    }

    /// A failure is tried again soon, a VTA without a mediator only after an hour.
    #[tokio::test]
    async fn a_did_that_does_not_resolve_is_a_failure() {
        // No name under `.invalid` exists (RFC 2606).
        let failed = listen_to("did:web:vta.invalid").await;
        let why = failed.expect_err("not a VTA without a mediator");
        assert!(why.contains("the VTA's DID does not resolve"), "{why}");
    }

    #[tokio::test]
    async fn a_document_that_names_no_mediator_is_not_a_failure() {
        let vta = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        assert_eq!(listen_to(vta).await, Ok(Listened::NotServed));
    }
}
