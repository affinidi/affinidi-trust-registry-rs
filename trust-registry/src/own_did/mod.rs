//! Following the registry's own published DID document while it runs.
//!
//! The document is read at the start and every [`REFRESH_INTERVAL`]. What it
//! says is taken up without a restart: the posture and the choice among the
//! signing keys held, the document served at `/.well-known/did.json`, and the
//! comparison of the transports it advertises with those served.
//!
//! # Which document counts
//!
//! - One whose version the DID method proves ([`read`]), and which continues the
//!   newest version read before. It is written to a file first
//!   ([`ServerConfig::own_document_state_path`](crate::configs::ServerConfig::own_document_state_path)),
//!   so an older one is refused after a restart too.
//! - One of a method that proves no version (`did:web`, say) chooses among the
//!   signing keys held and sets the posture, never below the operator's minimum,
//!   as before; its peers verify against it too. It changes nothing else.
//! - An older one, one of another history, and one that cannot be read change
//!   nothing: the registry goes on with the last good one, and says so in its
//!   log and on `/health`.
//!
//! # Keys the registry does not hold
//!
//! They never sign: [`ReplySigner::adopt`] chooses among the keys held. They
//! are named in the log and on `/health`. A part that fetches keys while the
//! registry runs waits on [`OwnDocument::subscribe`] for
//! [`Followed::missing_keys`], takes up the keys, and has the document read
//! again ([`OwnDocument::refresh`]).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use affinidi_did_common::scid::same_reference;
use affinidi_tdk::did_common::Document;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::Value;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

pub mod read;
mod record;

use crate::configs::TrustRegistryConfig;
use crate::didcomm::transport_capability::AdvertisedCheck;
use crate::health::{DidDocumentState, RegistryHealth};
use crate::trust_tasks::own_document::{key_agreement_methods, operational_methods};
use crate::trust_tasks::reply::{OwnPosture, ReplySigner};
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

/// A handle on the registry's own DID document. Clones share it.
#[derive(Debug, Clone)]
pub struct OwnDocument {
    current: Arc<watch::Sender<Arc<Followed>>>,
    wake: Arc<Notify>,
}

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
}

/// Reads the document and has the registry act on it. The only writer of
/// everything it changes.
pub(crate) struct Follower {
    own: OwnDocument,
    source: Arc<dyn DocumentSource>,
    signer: ReplySigner,
    /// The keys held, for naming those that are not.
    secrets: Vec<Secret>,
    health: Arc<RegistryHealth>,
    advertised: AdvertisedCheck,
    record: Record,
    path: PathBuf,
    /// The record in memory is not in the file.
    unsaved: bool,
    state: Option<DidDocumentState>,
}

impl Follower {
    /// Start from the document last read, of the registry whose keys `signer`
    /// chooses.
    ///
    /// # Errors
    /// The file that keeps it cannot be read.
    pub(crate) fn open(
        config: &TrustRegistryConfig,
        signer: ReplySigner,
        source: Option<Arc<dyn DocumentSource>>,
        health: Arc<RegistryHealth>,
    ) -> Result<Self, String> {
        let path = config.server_config.own_document_state_path();
        let record = Record::load(&path, signer.did())?;
        let mut follower = Self {
            own: OwnDocument {
                current: Arc::new(watch::Sender::default()),
                wake: Arc::default(),
            },
            source: source.unwrap_or_else(|| Arc::new(read::Network::default())),
            signer,
            secrets: config.didcomm_config.profile_config.secrets.clone(),
            health,
            advertised: AdvertisedCheck::new(&config.didcomm_config),
            record,
            path,
            unsaved: false,
            state: None,
        };
        if let Some(newest) = follower.record.newest.clone() {
            let document = parse(&newest.document)?;
            follower.signer.adopt(&document)?;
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

    /// Read the document now, every [`REFRESH_INTERVAL`], and when asked to
    /// ([`OwnDocument::refresh`]), until `shutdown`. A task of its own: a
    /// document published through this registry's messages is not waited for by
    /// the handler of one.
    pub(crate) fn spawn(self, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(shutdown))
    }

    async fn run(mut self, shutdown: CancellationToken) {
        let mut retry = RETRY_INITIAL;
        loop {
            let read = tokio::select! {
                _ = shutdown.cancelled() => return,
                read = self.read() => read,
            };
            let delay = match read.and_then(|published| self.take(published)) {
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
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = self.own.wake.notified() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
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
                self.advertised
                    .check(Some(&published.document), &self.health);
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
        if self.unsaved {
            self.save();
        }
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
                read: version.number,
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
            self.save();
        }
        self.adopt(document)?;
        self.publish(&proven, document);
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

    /// Let the document choose the signing keys and the posture.
    fn adopt(&self, document: &Document) -> Result<(), ReadError> {
        let changed = self
            .signer
            .adopt(document)
            .map_err(ReadError::Unavailable)?;
        if changed && self.signer.holds_keys() {
            self.signer.log_keys();
        }
        Ok(())
    }

    /// Tell the rest of the registry of a proven document.
    fn publish(&mut self, proven: &Proven, document: &Document) {
        self.advertised.check(Some(&proven.document), &self.health);
        let not_held = |methods: Vec<crate::trust_tasks::own_document::ListedMethod>| {
            methods
                .into_iter()
                .filter(|method| !self.secrets.iter().any(|held| method.is(held)))
                .map(|method| method.id().to_string())
                .collect::<Vec<_>>()
        };
        // A registry that holds no keys at all, such as one that only answers
        // over HTTP, misses none.
        let (missing_keys, cannot_decrypt) = if self.secrets.is_empty() {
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
            warn!(
                did = self.signer.did(),
                keys = ?followed.missing_keys,
                "the registry's DID document lists keys the registry does not hold: it does not \
                 sign with them and cannot open messages sealed to them. Restart the registry \
                 once its key store holds them"
            );
        }
        self.health
            .set_did_document_keys(followed.missing_keys.is_empty(), cannot_decrypt);
        self.own.current.send_replace(Arc::new(followed));
    }

    fn save(&mut self) {
        match self.record.save(&self.path) {
            Ok(()) => self.unsaved = false,
            Err(e) => {
                error!(
                    "the registry's DID document could not be saved: {e}. The registry acts on \
                     it, but a restart would accept an older one; trying again at the next read"
                );
                self.unsaved = true;
            }
        }
        self.health.set_did_document_unsaved(self.unsaved);
    }

    /// Nothing changes. Said in the log when it begins, not each time.
    fn failed(&mut self, e: &ReadError, retry: Duration) {
        let did = self.signer.did().to_string();
        let state = match e {
            ReadError::Unavailable(_) => DidDocumentState::Unreadable,
            ReadError::Older { .. } | ReadError::Forked { .. } => DidDocumentState::Refused,
            ReadError::Deactivated => DidDocumentState::Deactivated,
        };
        let first = self.set_state(state);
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

fn parse(document: &Value) -> Result<Document, String> {
    serde_json::from_value(document.clone()).map_err(|e| format!("it is not a DID document: {e}"))
}

#[cfg(test)]
mod tests;
