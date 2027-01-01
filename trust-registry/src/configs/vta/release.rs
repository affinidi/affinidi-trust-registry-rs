//! Asking the VTA for the registry's keys, at the start and while it runs, and
//! keeping them.
//!
//! With `vta/contexts/secrets/2.0`, whose answer is sealed to this request and
//! says the state of each key. It needs no more at the VTA than the right
//! `context-secrets-release` for the one context; an administrator's
//! `key-export` serves too. Version 1.0 is asked for only at the start, and only
//! of a VTA that does not serve 2.0 and never gave this context's keys with it:
//! after an answer to 2.0 the same keys must not be asked for with less protection
//! (2.0, producer item 2). A refusal is such an answer too, except one that says
//! nothing of 2.0: a plain `permissionDenied` while the registry runs, which a VTA
//! without 2.0 can give before it looks at the request.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use affinidi_did_common::scid::same_reference;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use vta_sdk::client::{ContextSecretsRelease, VtaClient};
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::error::VtaError;
use vta_sdk::integration::authenticate;
use vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_2_0;

use super::kept::ReleasedBy;
use super::listen::Turn;
use super::{KeptKeys, VtaConfig, VtaSecretCache, fell_back_to_rest, log_transport};
use crate::key_fetch::{Answered, FetchError, KeySource, KeyStore, Listened};

/// Longest to reach the VTA while the registry runs. The connect divides it among
/// the transports.
pub(super) const CONNECT_WITHIN: Duration = Duration::from_secs(15);
/// The same at the start, which has nothing else to do.
const CONNECT_AT_START_WITHIN: Duration = Duration::from_secs(30);
/// Longest to wait for the connection to close, after the answer.
pub(super) const CLOSE_WITHIN: Duration = Duration::from_secs(5);

/// The registry's one connection to its VTA.
pub(super) struct Connection {
    pub(super) client: VtaClient,
    /// Over REST, for want of a better transport.
    fell_back: bool,
    _turn: Turn,
}

impl Connection {
    pub(super) async fn open(vta: &VtaConfig, within: Duration) -> Result<Self, FetchError> {
        let turn = Turn::of(&vta.credential.did).await;
        let mut config = vta.service_config();
        config.auth.timeout = Some(within);
        let client = authenticate(&config).await.map_err(failed)?;
        log_transport("the registry's keys", &client, vta.transports);
        Ok(Self {
            fell_back: fell_back_to_rest(&client, vta.transports),
            client,
            _turn: turn,
        })
    }

    pub(super) async fn close(self) {
        let client = self.client;
        let closing = tokio::spawn(async move { client.shutdown().await });
        if tokio::time::timeout(CLOSE_WITHIN, closing).await.is_err() {
            warn!("the connection to the VTA was not closed within {CLOSE_WITHIN:?}");
        }
    }
}

fn failed(e: VtaError) -> FetchError {
    match e {
        // The SDK makes it only from a refusal whose proof is the VTA's.
        VtaError::ContextKeysWithdrawn(_) => FetchError::Withdrawn,
        e if e.is_auth() => FetchError::Refused(e.to_string()),
        e => FetchError::Failed(e.to_string()),
    }
}

/// The same for the answer to a request with 2.0. A VTA without it can refuse the
/// caller before it looks at the request, so that says nothing of 2.0.
fn no_keys(e: VtaError) -> FetchError {
    match e {
        VtaError::KeysNotReleasable(_) => FetchError::Denied(e.to_string()),
        e => failed(e),
    }
}

/// `why`, in answer to a request with 2.0. `fell_back`: it was asked over REST, for want
/// of a better transport. Only a refusal of the caller depends on the transport: what the
/// VTA says of the keys themselves holds over each.
fn over_transport(why: FetchError, fell_back: bool) -> FetchError {
    match why {
        FetchError::Refused(e) if fell_back => FetchError::RefusedOverRest(e),
        why => why,
    }
}

/// Why there are no keys at the start.
pub(super) struct NotGiven {
    pub(super) why: FetchError,
    /// Whether it is in answer to a request with 2.0, which the VTA serves.
    pub(super) sealed: bool,
}

impl From<VtaError> for NotGiven {
    /// Of a request other than one with 2.0.
    fn from(e: VtaError) -> Self {
        Self {
            why: failed(e),
            sealed: false,
        }
    }
}

/// Run `asking` to its end in a task of its own: given up half-way, the
/// connection would stay open and push out the next one.
async fn finish<T: Send + 'static>(
    asking: impl Future<Output = Result<T, FetchError>> + Send + 'static,
) -> Result<T, FetchError> {
    tokio::spawn(asking)
        .await
        .unwrap_or_else(|e| Err(FetchError::Failed(e.to_string())))
}

#[async_trait]
impl KeySource for VtaConfig {
    fn released_by(&self) -> ReleasedBy {
        ReleasedBy {
            vta: self.credential.vta_did.clone(),
            context: self.context_id.clone(),
        }
    }

    async fn fetch(&self, did: &str) -> Result<ContextSecretsRelease, FetchError> {
        let (vta, did) = (self.clone(), did.to_string());
        finish(async move {
            let connection = Connection::open(&vta, CONNECT_WITHIN).await?;
            let answer = connection
                .client
                .fetch_context_secrets_sealed(&vta.context_id, None)
                .await;
            let fell_back = connection.fell_back;
            connection.close().await;
            let release = answer.map_err(|e| over_transport(no_keys(e), fell_back))?;
            if !same_reference(release.did(), &did) {
                let theirs = release.did();
                return Err(FetchError::other_did(theirs, &did, &vta.context_id));
            }
            Ok(release)
        })
        .await
    }

    async fn context_did(&self) -> Result<Option<String>, FetchError> {
        self.clone().ask_context_did().await
    }

    fn holder(&self) -> String {
        self.credential.did.clone()
    }

    async fn listen(&self, heard: mpsc::Sender<Value>) -> Result<Listened, String> {
        // A task of its own, which closes the connection also when this is given up.
        let gone = CancellationToken::new();
        let _guard = gone.clone().drop_guard();
        let listening = tokio::spawn(self.clone().listen_until(gone, heard));
        listening.await.unwrap_or_else(|e| Err(e.to_string()))
    }

    async fn answer(&self, payload: Value) -> Result<Answered, String> {
        let answering = tokio::spawn(self.clone().send_answer(payload));
        answering.await.unwrap_or_else(|e| Err(e.to_string()))
    }
}

impl VtaConfig {
    /// The DID the context has, in the VTA's own signed answer.
    async fn ask_context_did(self) -> Result<Option<String>, FetchError> {
        finish(async move {
            let connection = Connection::open(&self, CONNECT_WITHIN).await?;
            let context = connection.client.get_context(&self.context_id).await;
            connection.close().await;
            Ok(context.map_err(failed)?.did)
        })
        .await
    }
}

/// What the VTA gives at the start.
pub(super) enum Given {
    Release(ContextSecretsRelease),
    /// By `vta/contexts/secrets/1.0`.
    Bundle(DidSecretsBundle),
}

/// Ask for the keys of whichever DID the context has. `sealed_before`: the VTA has
/// answered 2.0 before.
pub(super) async fn at_start(vta: &VtaConfig, sealed_before: bool) -> Result<Given, NotGiven> {
    let vta = vta.clone();
    let unsealed = |why| NotGiven { why, sealed: false };
    let asked = finish(async move {
        let connection = Connection::open(&vta, CONNECT_AT_START_WITHIN).await?;
        let given = ask_at_start(&connection.client, &vta.context_id, sealed_before).await;
        let fell_back = connection.fell_back;
        connection.close().await;
        Ok(given.map_err(|refused| match refused.sealed {
            true => NotGiven {
                why: over_transport(refused.why, fell_back),
                ..refused
            },
            false => refused,
        }))
    });
    asked.await.map_err(unsealed)?
}

async fn ask_at_start(
    client: &VtaClient,
    context: &str,
    sealed_before: bool,
) -> Result<Given, NotGiven> {
    // Found out without asking for keys.
    let sealed = sealed_before || {
        match client
            .supported_trust_tasks(&["vta/contexts/secrets/*"])
            .await
        {
            Ok(served) => {
                let mut served = served.supported_types.iter();
                served.any(|uri| uri == TASK_CONTEXTS_SECRETS_2_0)
            }
            // An older VTA, that cannot say either.
            Err(VtaError::UnsupportedTaskType { .. }) => false,
            Err(e) => return Err(e.into()),
        }
    };
    if sealed {
        let release = client.fetch_context_secrets_sealed(context, None).await;
        return release.map(Given::Release).map_err(|e| NotGiven {
            why: no_keys(e),
            sealed: true,
        });
    }
    info!("the VTA does not serve vta/contexts/secrets/2.0; asking with 1.0");
    let bundle = client.fetch_did_secrets_bundle(context).await;
    Ok(Given::Bundle(bundle?))
}

/// The registry's keys, and where it keeps them. The only place besides the
/// running registry that has them: a key that goes is not left in the
/// configuration.
pub struct VtaKeys {
    cache: VtaSecretCache,
    now: Mutex<KeptKeys>,
    /// Whether the VTA gave them at this start; else they are from the cache.
    fresh: bool,
    /// Whether the cache could not be written when that was last tried.
    unwritable: AtomicBool,
}

impl std::fmt::Debug for VtaKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VtaKeys")
            .field("now", &self.now())
            .field("fresh", &self.fresh)
            .finish_non_exhaustive()
    }
}

impl VtaKeys {
    pub(super) fn new(
        cache: VtaSecretCache,
        start: KeptKeys,
        fresh: bool,
        unwritable: bool,
    ) -> Self {
        Self {
            cache,
            now: Mutex::new(start),
            fresh,
            unwritable: AtomicBool::new(unwritable),
        }
    }

    /// The secrets of the keys in use now. Those of the profile that
    /// [`startup_profile`](super::startup_profile) returns are here, and not in it.
    pub fn secrets(&self) -> Vec<Secret> {
        self.now().active()
    }

    pub(crate) fn now(&self) -> KeptKeys {
        let now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        now.clone()
    }

    fn set(&self, keys: &KeptKeys) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = keys.clone();
    }

    /// Whether a change of the keys cannot be recorded for the next start.
    pub(crate) fn unwritable(&self) -> bool {
        if self.unwritable.load(Ordering::Relaxed) && matches!(self.cache.writable(), Some(Ok(())))
        {
            self.unwritable.store(false, Ordering::Relaxed);
        }
        self.unwritable.load(Ordering::Relaxed)
    }

    pub(crate) fn fresh(&self) -> bool {
        self.fresh
    }
}

#[async_trait]
impl KeyStore for VtaKeys {
    async fn save(&self, keys: &KeptKeys) -> Result<(), String> {
        if keys.stops_some_of(&self.now()) {
            // What may not be used is not, also when that cannot be written down.
            self.set(keys);
        }
        if keys.is_awaited() {
            // The cache has another DID's keys, until there are some to replace them.
            self.set(keys);
            return Ok(());
        }
        // Without a cache, which was warned about at the start, the next start
        // asks the VTA again.
        if self.cache.check().is_ok() {
            let saved = self.cache.save(keys).await;
            self.unwritable.store(saved.is_err(), Ordering::Relaxed);
            saved?;
        }
        self.set(keys);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use vta_sdk::client::loopback::LoopbackSink;
    use vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0;

    use super::*;

    /// A VTA that serves these versions; `None`: it does not say which.
    struct Vta {
        serves: Option<Vec<&'static str>>,
        /// It refuses the keys to the registry.
        refuses: bool,
        asked: Mutex<Vec<String>>,
    }

    impl LoopbackSink for Vta {
        fn dispatch(&self, uri: &str, _: &Value) -> Result<Value, VtaError> {
            self.asked.lock().unwrap().push(uri.to_string());
            if self.refuses && uri.contains("/contexts/secrets/") {
                return Err(VtaError::Forbidden("no".to_string()));
            }
            if uri == TASK_CONTEXTS_SECRETS_1_0 {
                return Ok(json!({ "did": "did:web:registry.example", "secrets": [] }));
            }
            match &self.serves {
                Some(serves) => Ok(json!({ "supportedTypes": serves })),
                None => Err(VtaError::UnsupportedTaskType {
                    type_uri: uri.to_string(),
                    served_versions: Vec::new(),
                }),
            }
        }
    }

    /// Whether keys were given with 1.0, and whether it was asked for them.
    async fn start(serves: Option<Vec<&'static str>>, sealed_before: bool) -> (bool, bool) {
        let vta = Arc::new(Vta {
            serves,
            refuses: false,
            asked: Mutex::default(),
        });
        let client = VtaClient::loopback(vta.clone() as Arc<dyn LoopbackSink>);
        let given = ask_at_start(&client, "registry", sealed_before).await;
        let asked = vta.asked.lock().unwrap();
        let classical = asked.iter().any(|uri| uri == TASK_CONTEXTS_SECRETS_1_0);
        (matches!(given, Ok(Given::Bundle(_))), classical)
    }

    /// 1.0 is asked only of a VTA that serves no other and never gave the keys with
    /// 2.0. That the request with 2.0 fails here, for want of an identity to sign
    /// with, makes no difference.
    #[tokio::test]
    async fn keys_are_asked_with_1_0_only_when_2_0_is_not_served() {
        let both = || Some(vec![TASK_CONTEXTS_SECRETS_1_0, TASK_CONTEXTS_SECRETS_2_0]);
        let old = || Some(vec![TASK_CONTEXTS_SECRETS_1_0]);
        assert_eq!(start(both(), false).await, (false, false));
        assert_eq!(start(old(), true).await, (false, false));
        assert_eq!(start(None, true).await, (false, false));
        assert_eq!(start(old(), false).await, (true, true));
        assert_eq!(start(None, false).await, (true, true));
    }

    /// Over REST for want of a better transport, a refusal of the caller is not one of
    /// its credential. Over TSP or DIDComm it is, and so is what the VTA says of the keys
    /// over any transport.
    #[test]
    fn only_a_refusal_over_rest_is_put_down_to_the_transport() {
        let refused = || FetchError::Refused("no".to_string());
        let over_rest = FetchError::RefusedOverRest("no".to_string());
        assert_eq!(over_transport(refused(), true), over_rest);
        assert_eq!(over_transport(refused(), false), refused());
        for why in [
            FetchError::Withdrawn,
            FetchError::Denied("no".to_string()),
            FetchError::Failed("no".to_string()),
        ] {
            assert_eq!(over_transport(why.clone(), true), why);
        }
    }

    /// A refusal is an answer to 2.0 only when that was asked: a VTA without it would
    /// never be asked again with what it serves.
    #[tokio::test]
    async fn a_refusal_of_1_0_is_none_of_2_0() {
        for serves in [Some(vec![TASK_CONTEXTS_SECRETS_1_0]), None] {
            let vta = Arc::new(Vta {
                serves,
                refuses: true,
                asked: Mutex::default(),
            });
            let client = VtaClient::loopback(vta as Arc<dyn LoopbackSink>);
            let given = ask_at_start(&client, "registry", false).await;
            let refused = given.err().expect("refused");
            assert!(matches!(refused.why, FetchError::Refused(_)));
            assert!(!refused.sealed);
        }
    }
}
