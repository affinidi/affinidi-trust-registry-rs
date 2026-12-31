//! Following the registry's own published DID document while it runs.
//!
//! The document is read at the start and every [`REFRESH_INTERVAL`]. What it
//! says is taken up without a restart: the posture and the choice among the
//! signing keys held, the document served at `/.well-known/did.json`, and the
//! comparison of the transports it advertises with those served.
//!
//! For a registry with its own mediator connection, it also decides which
//! mediators it receives at ([`mediators`]).
//!
//! # Which document counts
//!
//! - One whose version the DID method proves ([`read`]), and which continues the
//!   newest version read before. It is written to a file first
//!   ([`ServerConfig::own_document_state_path`](crate::configs::ServerConfig::own_document_state_path)),
//!   so an older one is refused after a restart too.
//! - One of a method that proves no version (`did:web`, say) chooses among the
//!   signing keys held and sets the posture, never below the operator's minimum,
//!   as before; its peers verify against it too. The transports it advertises
//!   are compared as well, and a mediator it still names is not left yet. It
//!   changes nothing else.
//! - An older one, one of another history, and one that cannot be read change
//!   nothing: the registry goes on with the last good one, and says so in its
//!   log and on `/health`.
//!
//! # Keys the registry does not hold
//!
//! They never sign: [`ReplySigner::adopt`] chooses among the keys held. They
//! are named in the log and on `/health`. When the [`HeldKeys`] change while the
//! registry runs, the choice is made again at once.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use affinidi_did_common::scid::same_reference;
use affinidi_tdk::did_common::Document;
use serde_json::Value;
use tokio::sync::{Notify, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

pub mod mediators;
pub mod read;
mod record;

use crate::configs::TrustRegistryConfig;
use crate::didcomm::transport_capability::AdvertisedCheck;
use crate::health::{DidDocumentState, RegistryHealth};
use crate::held_keys::{HeldKeys, Listed, User};
use crate::trust_tasks::own_document::{ListedKeys, key_agreement_methods, operational_methods};
use crate::trust_tasks::reply::{OwnPosture, ReplySigner};
use mediators::{MediatorInUse, named_in};
use read::{DocumentSource, DocumentVersion, PublishedDocument, ReadError};
use record::{Proven, Record};

/// How often the published document is read again.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// The first delay after a read that failed; it doubles up to
/// [`REFRESH_INTERVAL`].
const RETRY_INITIAL: Duration = Duration::from_secs(1);
/// The deadline of one read.
const READ_TIMEOUT: Duration = Duration::from_secs(15);

/// The published document the registry acts on.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Followed {
    /// The newest document of a proven version; `None` until one was read.
    pub document: Option<Arc<Value>>,
    /// Its version.
    pub version: Option<DocumentVersion>,
    /// The keys it lists for operational messages or key agreement that the
    /// registry does not hold.
    pub missing_keys: Vec<String>,
}

impl Followed {
    /// What [`HeldKeys::change`] checks the keys against; `None` until a
    /// document of a proven version was read.
    pub fn listed_keys(&self) -> Option<impl Listed + use<>> {
        self.listed()
    }

    pub(crate) fn listed(&self) -> Option<ListedKeys> {
        let document = parse(self.document.as_deref()?).ok()?;
        Some(ListedKeys::of(&document))
    }
}

/// A handle on the registry's own DID document. Clones share it.
#[derive(Debug, Clone)]
pub struct OwnDocument {
    current: Arc<watch::Sender<Arc<Followed>>>,
    wake: Arc<Notify>,
    /// Who waits for the next read to begin, and to end.
    waiting: Arc<Mutex<Vec<Answer>>>,
}

/// Told how a read ended.
type Answer = oneshot::Sender<Result<(), String>>;

impl OwnDocument {
    /// What the registry acts on now.
    pub fn current(&self) -> Arc<Followed> {
        self.current.borrow().clone()
    }

    /// Be told of every change from now on.
    pub fn subscribe(&self) -> watch::Receiver<Arc<Followed>> {
        self.current.subscribe()
    }

    /// Have the published document read now rather than at the next interval,
    /// after publishing one, say. Returns at once.
    pub fn refresh(&self) {
        self.wake.notify_one();
    }

    /// Have the published document read, and wait for it. [`current`](Self::current)
    /// is then what is published now.
    ///
    /// # Errors
    /// It could not be read, or the one read is not to be used, such as one that is
    /// older than the last.
    pub async fn read_again(&self) -> Result<(), String> {
        let (answer, answered) = oneshot::channel();
        self.waiting().push(answer);
        self.wake.notify_one();
        // One may be under way.
        match tokio::time::timeout(READ_TIMEOUT * 3, answered).await {
            Ok(Ok(read)) => read,
            _ => Err("nothing reads it".to_string()),
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Vec<Answer>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(all(test, feature = "vta"))]
impl OwnDocument {
    /// One that nothing but [`follow`](Self::follow) changes.
    pub(crate) fn fixed(followed: Followed) -> Self {
        Self {
            current: Arc::new(watch::Sender::new(Arc::new(followed))),
            wake: Arc::default(),
            waiting: Arc::default(),
        }
    }

    /// Answer every [`read_again`](Self::read_again) from now on with `read`, in the
    /// place of the [`Follower`].
    pub(crate) fn answer(&self, read: impl Fn() -> Result<(), String> + Send + 'static) {
        let own = self.clone();
        tokio::spawn(async move {
            loop {
                own.wake.notified().await;
                for answer in std::mem::take(&mut *own.waiting()) {
                    let _ = answer.send(read());
                }
            }
        });
    }

    pub(crate) fn follow(&self, followed: Followed) {
        self.current.send_replace(Arc::new(followed));
    }
}

/// Reads the document and has the registry act on it. The only writer of
/// everything it changes.
pub(crate) struct Follower {
    own: OwnDocument,
    source: Arc<dyn DocumentSource>,
    signer: ReplySigner,
    keys: HeldKeys,
    /// Whether the registry asks its VTA for a key it misses.
    fetches_keys: bool,
    /// For [`run`](Self::run), from the beginning: a host can change the keys
    /// before the task first runs.
    user: Option<User>,
    /// The last good document, to choose among other keys by.
    document: Option<Document>,
    health: Arc<RegistryHealth>,
    advertised: AdvertisedCheck,
    record: Record,
    path: PathBuf,
    /// Where the registry receives; `None` when a host connects it, or nothing
    /// does.
    mediators: Option<watch::Sender<Vec<MediatorInUse>>>,
    /// The record in memory is not in the file.
    unsaved: bool,
    /// For a DID that proves no version: whether the last document read lists
    /// each held signing key that one has listed.
    listed: HashMap<String, bool>,
    state: Option<DidDocumentState>,
}

impl Follower {
    /// Start from the document last read, of the registry whose `keys` `signer`
    /// chooses among. `connects`: the registry opens its mediator connection itself,
    /// so the document and the configuration say which.
    ///
    /// # Errors
    /// The file that keeps it cannot be read.
    pub(crate) fn open(
        config: &TrustRegistryConfig,
        signer: ReplySigner,
        keys: HeldKeys,
        source: Option<Arc<dyn DocumentSource>>,
        health: Arc<RegistryHealth>,
        connects: bool,
    ) -> Result<Self, String> {
        let path = config.server_config.own_document_state_path();
        let record = Record::load(&path, signer.did())?;
        // `signer` was made with the keys there are now.
        let user = keys.user();
        user.has_taken_up();
        let mut follower = Self {
            own: OwnDocument {
                current: Arc::new(watch::Sender::default()),
                wake: Arc::default(),
                waiting: Arc::default(),
            },
            source: source.unwrap_or_else(|| Arc::new(read::Network::default())),
            signer,
            keys,
            #[cfg(feature = "vta")]
            fetches_keys: config.didcomm_config.fetches_keys(),
            #[cfg(not(feature = "vta"))]
            fetches_keys: false,
            user: Some(user),
            document: None,
            health,
            advertised: AdvertisedCheck::new(&config.didcomm_config),
            record,
            path,
            mediators: None,
            unsaved: false,
            listed: HashMap::new(),
            state: None,
        };
        let configured = &config.didcomm_config.mediator_did;
        if connects && !configured.is_empty() {
            let before = follower.record.mediators.clone();
            follower.record.mediators.configure(configured, now());
            // The document on record may have been read by a start that did not
            // connect, or served other transports.
            if let Some(newest) = &follower.record.newest {
                let named = named_in(&newest.document, follower.advertised.served());
                follower.record.mediators.name(named, now());
            }
            // So that the next start knows of a mediator configured before it.
            if follower.record.mediators != before {
                follower.save();
            }
            follower.mediators = Some(watch::Sender::new(follower.record.mediators.in_use()));
        }
        if let Some(newest) = follower.record.newest.clone() {
            let document = parse(&newest.document)?;
            follower.signer.adopt(&document)?;
            follower.document = Some(document.clone());
            follower.publish(&newest, &document);
            follower.health.expect_did_document();
            info!(
                did = follower.signer.did(),
                version = newest.version.id,
                "starting on the DID document last read"
            );
        }
        Ok(follower)
    }

    pub(crate) fn own_document(&self) -> OwnDocument {
        self.own.clone()
    }

    /// The mediators to receive at, now and as they change; `None` when the
    /// registry opens no connection.
    pub(crate) fn mediators(&self) -> Option<watch::Receiver<Vec<MediatorInUse>>> {
        self.mediators.as_ref().map(watch::Sender::subscribe)
    }

    /// Read the document now, every [`REFRESH_INTERVAL`], and when asked to
    /// ([`OwnDocument::refresh`]), until `shutdown`. A task of its own: a
    /// document published through this registry's messages is not waited for by
    /// the handler of one.
    pub(crate) fn spawn(self, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(shutdown))
    }

    async fn run(mut self, shutdown: CancellationToken) {
        let mut retry = RETRY_INITIAL;
        let mut save_retry = RETRY_INITIAL;
        // Kept over the reads, so that none of them puts it off.
        let mut next_save = None;
        let Some(mut keys) = self.user.take() else {
            return;
        };
        loop {
            // Only a read that begins now says what is published now.
            let waiting = std::mem::take(&mut *self.own.waiting());
            let read = loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return,
                    true = keys.changed() => {}
                    read = self.read() => break read,
                }
                self.take_up_keys().await;
                keys.has_taken_up();
            };
            let read = read.and_then(|published| self.take(published));
            for answer in waiting {
                let _ = answer.send(match &read {
                    Ok(()) => Ok(()),
                    Err(e) => Err(e.to_string()),
                });
            }
            let delay = match read {
                Ok(()) => {
                    retry = RETRY_INITIAL;
                    REFRESH_INTERVAL
                }
                Err(e) => {
                    self.failed(&e, retry);
                    let delay = retry;
                    retry = (retry * 2).min(REFRESH_INTERVAL);
                    delay
                }
            };
            self.leave_mediators();
            let next_read = tokio::time::Instant::now() + delay;
            // Apart from the reads: a host that serves an old document must not
            // keep the new one out of the file until the next restart.
            loop {
                if !self.unsaved {
                    save_retry = RETRY_INITIAL;
                    next_save = None;
                }
                let save_at =
                    *next_save.get_or_insert_with(|| tokio::time::Instant::now() + save_retry);
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = self.own.wake.notified() => break,
                    true = keys.changed() => {
                        self.take_up_keys().await;
                        keys.has_taken_up();
                    }
                    _ = tokio::time::sleep_until(next_read) => break,
                    _ = tokio::time::sleep_until(save_at), if self.unsaved => {
                        self.save();
                        save_retry = (save_retry * 2).min(REFRESH_INTERVAL);
                        next_save = None;
                    }
                }
            }
        }
    }

    /// Note which mediators work, and stop receiving at those whose time is
    /// over or that are too many.
    fn leave_mediators(&mut self) {
        if self.mediators.is_none() {
            return;
        }
        let (working, connected) = self.health.connections();
        let mediators = &mut self.record.mediators;
        let noted = mediators.connected(&connected, &working);
        let expired = mediators.expire(now(), self.health.receives_at_current());
        let limited = mediators.limit(&working);
        if noted || expired || limited {
            self.save();
            self.move_mediators();
        }
    }

    /// Have the listeners follow the record.
    fn move_mediators(&self) {
        let Some(mediators) = &self.mediators else {
            return;
        };
        let in_use = self.record.mediators.in_use();
        mediators.send_if_modified(|current| {
            let changed = *current != in_use;
            if changed {
                info!(mediators = ?in_use, "the mediators the registry receives at change");
                *current = in_use;
            }
            changed
        });
    }

    async fn read(&self) -> Result<PublishedDocument, ReadError> {
        let newest = self.record.newest.as_ref().map(|n| &n.version);
        tokio::time::timeout(READ_TIMEOUT, self.source.read(self.signer.did(), newest))
            .await
            .unwrap_or_else(|_| {
                Err(ReadError::Unavailable(format!(
                    "no answer in {READ_TIMEOUT:?}"
                )))
            })
    }

    /// Act on a document that was read.
    fn take(&mut self, published: PublishedDocument) -> Result<(), ReadError> {
        let unusable = ReadError::Unavailable;
        let document = parse(&published.document).map_err(unusable)?;
        if !same_reference(document.id.as_str(), self.signer.did()) {
            return Err(unusable(format!(
                "it is the document of {}, not of {}",
                document.id,
                self.signer.did()
            )));
        }
        let state = match published.version {
            Some(version) => {
                self.continues(&version)?;
                self.take_proven(
                    Proven {
                        version,
                        document: published.document,
                    },
                    &document,
                )?;
                DidDocumentState::Ok
            }
            None if self.record.newest.is_some() => {
                return Err(unusable(
                    "its version is not proven, and one with a proven version was read before"
                        .to_string(),
                ));
            }
            None => {
                self.adopt(&document)?;
                self.notice_returning_keys(&document);
                self.advertised
                    .check(Some(&published.document), &self.health);
                let named = named_in(&published.document, self.advertised.served());
                if self.mediators.is_some() && self.record.mediators.still_named(&named, now()) {
                    self.save();
                    self.move_mediators();
                }
                // A did:key or did:peer is its own document: it cannot be old.
                let fixed = ["did:key:", "did:peer:"]
                    .iter()
                    .any(|method| self.signer.did().starts_with(method));
                if fixed {
                    DidDocumentState::Ok
                } else {
                    DidDocumentState::Unverified
                }
            }
        };
        self.set_state(state);
        Ok(())
    }

    /// Whether `version` is the newest read, or a later one. A
    /// [`DocumentSource`] checks this, and more; a mistake in one must not take
    /// the registry back.
    fn continues(&self, version: &DocumentVersion) -> Result<(), ReadError> {
        let Some(newest) = self.record.newest.as_ref().map(|n| &n.version) else {
            return Ok(());
        };
        if version.number < newest.number {
            return Err(ReadError::Older {
                read: Some(version.number),
                newest: newest.number,
            });
        }
        if version.number == newest.number && version.id != newest.id {
            return Err(ReadError::Forked {
                newest: newest.id.clone(),
            });
        }
        Ok(())
    }

    /// Take up a proven document. In the file first: after a crash anywhere
    /// from here on, the registry starts on it.
    fn take_proven(&mut self, proven: Proven, document: &Document) -> Result<(), ReadError> {
        let before = self.record.newest.as_ref().map(|n| n.version.clone());
        let new = before.as_ref() != Some(&proven.version);
        if new {
            self.record.newest = Some(proven.clone());
            if self.mediators.is_some() {
                let named = named_in(&proven.document, self.advertised.served());
                let (working, connected) = self.health.connections();
                let mediators = &mut self.record.mediators;
                mediators.connected(&connected, &working);
                mediators.name(named, now());
                mediators.limit(&working);
            }
            self.save();
        }
        self.adopt(document)?;
        self.publish(&proven, document);
        self.move_mediators();
        if new {
            info!(
                did = self.signer.did(),
                version = proven.version.id,
                before = before.map(|v| v.id),
                "the registry follows a new version of its DID document"
            );
        }
        Ok(())
    }

    /// Sign with the keys held now, and say which are missing. When it returns, no
    /// reply is signed with another key any more.
    async fn take_up_keys(&mut self) {
        match self
            .signer
            .hold(&self.keys.active(), self.document.as_ref())
        {
            Ok(true) => self.signer.log_keys(),
            Ok(false) => {}
            // The document was adopted before.
            Err(e) => error!("the registry's signing keys could not be chosen: {e}"),
        }
        if let (Some(proven), Some(document)) = (self.record.newest.clone(), self.document.clone())
        {
            self.publish(&proven, &document);
        }
        self.signer.settled().await;
    }

    /// Let the document choose the signing keys and the posture.
    fn adopt(&mut self, document: &Document) -> Result<(), ReadError> {
        let changed = self
            .signer
            .adopt(document)
            .map_err(ReadError::Unavailable)?;
        if changed && self.signer.holds_keys() {
            self.signer.log_keys();
        }
        self.document = Some(document.clone());
        Ok(())
    }

    /// Say when a document without a proven version lists a signing key again
    /// that one before it had left out. It may be an old document, and the key
    /// one that was taken out of use; the registry cannot tell. Known only since
    /// the start.
    fn notice_returning_keys(&mut self, document: &Document) {
        let methods = operational_methods(document);
        for key in &self.keys.active() {
            let now = methods.iter().any(|method| method.is(key));
            match self.listed.get_mut(&key.id) {
                Some(listed) => {
                    if now && !*listed {
                        warn!(
                            security_alert = true,
                            did = self.signer.did(),
                            key = key.id,
                            "the registry's DID document lists a signing key again that it had \
                             left out, and the registry signs with it. The DID method proves no \
                             version, so this may be an old document. If the key was taken out \
                             of use, remove it from the registry's key store and restart"
                        );
                    }
                    *listed = now;
                }
                None if now => {
                    self.listed.insert(key.id.clone(), true);
                }
                None => {}
            }
        }
    }

    /// Tell the rest of the registry of a proven document.
    fn publish(&mut self, proven: &Proven, document: &Document) {
        self.advertised.check(Some(&proven.document), &self.health);
        let held = self.keys.current();
        let not_held = |methods: Vec<crate::trust_tasks::own_document::ListedMethod>| {
            methods
                .into_iter()
                .filter(|method| !held.iter().any(|held| method.is(held.secret())))
                .map(|method| method.id().to_string())
                .collect::<Vec<_>>()
        };
        // A registry that holds no keys at all, such as one that only answers
        // over HTTP, misses none.
        let (missing_keys, cannot_decrypt) = if held.is_empty() {
            (Vec::new(), false)
        } else {
            let decrypts = not_held(key_agreement_methods(document));
            let cannot_decrypt = !decrypts.is_empty();
            let mut missing = not_held(operational_methods(document));
            missing.extend(decrypts);
            (missing, cannot_decrypt)
        };
        let followed = Followed {
            document: Some(Arc::new(proven.document.clone())),
            version: Some(proven.version.clone()),
            missing_keys,
        };
        if *self.own.current() == followed {
            return;
        }
        if !followed.missing_keys.is_empty() {
            let next = if self.fetches_keys {
                "The VTA is asked for them"
            } else {
                "Restart the registry once its key store holds them"
            };
            warn!(
                did = self.signer.did(),
                keys = ?followed.missing_keys,
                "the registry's DID document lists keys the registry does not hold: it does not \
                 sign with them and cannot open messages sealed to them. {next}"
            );
        }
        self.health
            .set_did_document_keys(followed.missing_keys.is_empty(), cannot_decrypt);
        self.own.current.send_replace(Arc::new(followed));
    }

    fn save(&mut self) {
        match self.record.save(&self.path) {
            Ok(()) => self.unsaved = false,
            Err(e) if self.unsaved => {
                debug!("what the registry follows of its DID document is still not saved: {e}");
            }
            Err(e) => {
                error!(
                    "what the registry follows of its DID document could not be saved: {e}. The \
                     registry acts on it, but a restart would accept an older document and not \
                     know the mediators in use before; it is tried again until it succeeds"
                );
                self.unsaved = true;
            }
        }
        // Without a proven version there is no older document to keep out. The
        // next start leaves the mediator configured now only if it knows of it.
        let matters = self.record.newest.is_some() || self.record.mediators.is_configured();
        self.health
            .set_did_document_unsaved(self.unsaved && matters);
    }

    /// Nothing changes. Said in the log when it begins, not each time.
    fn failed(&mut self, e: &ReadError, retry: Duration) {
        let did = self.signer.did().to_string();
        let state = match e {
            ReadError::Unavailable(_) => DidDocumentState::Unreadable,
            ReadError::Older { .. } | ReadError::Forked { .. } => DidDocumentState::Refused,
            ReadError::Deactivated => DidDocumentState::Deactivated,
        };
        // A host that no longer answers takes nothing back of what was read:
        // only a good document does.
        let stands = state == DidDocumentState::Unreadable
            && matches!(
                self.state,
                Some(DidDocumentState::Refused | DidDocumentState::Deactivated)
            );
        let first = !stands && self.set_state(state);
        // Until one is read there is nothing to go on with.
        self.advertised.check(None, &self.health);
        if state == DidDocumentState::Refused && first {
            error!(
                security_alert = true,
                did,
                "the registry's published DID document is refused: {e}. The registry goes on \
                 with the last good one. Its peers may be reading the refused one: check the \
                 host the DID is published on. If the older document is the intended one, \
                 publish it again as a new version"
            );
        } else if state == DidDocumentState::Deactivated && first {
            error!(
                did,
                "the registry's DID is deactivated: its peers no longer accept its replies. The \
                 registry goes on with the last good document; give it another DID or stop it"
            );
        } else if self.signer.posture() == OwnPosture::Unread {
            warn!(
                did,
                "the registry's published DID document could not be read, so its cryptographic \
                 posture is unknown and tasks that need a proof are answered `unavailable`; \
                 trying again in {retry:?}: {e}"
            );
        } else if first && self.record.newest.is_some() {
            warn!(
                did,
                "the registry's published DID document could not be read; the registry goes on \
                 with the last good one, trying again in {retry:?}: {e}"
            );
        } else {
            debug!(
                did,
                "the registry's published DID document could not be read; the signing keys \
                 chosen before stay in use, trying again in {retry:?}: {e}"
            );
        }
    }

    /// Report `state`; whether it is another than before.
    fn set_state(&mut self, state: DidDocumentState) -> bool {
        self.health.set_did_document(state);
        self.state.replace(state) != Some(state)
    }
}

/// Whether the method of `did` proves which version of its document one is.
#[cfg(feature = "vta")]
pub(crate) fn proves_versions(did: &str) -> bool {
    did.starts_with("did:webvh:") || did.starts_with("did:scid:")
}

/// What the document of `did` lists that is published now, before the registry
/// follows it. For a DID whose method [proves no version](proves_versions).
///
/// # Errors
/// It could not be read, or is another DID's.
#[cfg(feature = "vta")]
pub(crate) async fn listed_now(did: &str) -> Result<ListedKeys, String> {
    let network = read::Network::default();
    let read = tokio::time::timeout(READ_TIMEOUT, network.read(did, None))
        .await
        .map_err(|_| format!("no answer in {READ_TIMEOUT:?}"))?;
    let document = parse(&read.map_err(|e| e.to_string())?.document)?;
    if !same_reference(document.id.as_str(), did) {
        return Err(format!("it is the document of {}", document.id));
    }
    Ok(ListedKeys::of(&document))
}

/// Seconds since 1970.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn parse(document: &Value) -> Result<Document, String> {
    serde_json::from_value(document.clone()).map_err(|e| format!("it is not a DID document: {e}"))
}

#[cfg(test)]
mod tests;
