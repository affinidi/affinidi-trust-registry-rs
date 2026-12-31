//! Taking up new private keys from the VTA while the registry runs.
//!
//! When the registry's DID document lists a key it does not hold, or it started
//! on the keys of an earlier start, it asks the VTA for its keys. A release is used only after
//!
//! 1. it was checked against the newest DID document of a proven version, the one
//!    the registry acts on: every active key must be the one the document lists;
//! 2. it was seen that the registry still has what the document promises
//!    ([`HeldKeys::check`]);
//! 3. it was saved, so that a restart finds the same keys.
//!
//! A step that fails leaves the keys, and the file, as they were.
//!
//! # How often it asks
//!
//! Whoever publishes the document must not be able to drive requests to the VTA:
//! see [`Pace`]. What fails after the answer is tried again without asking again.
//!
//! # Keys that go
//!
//! A replaced key decrypts until the date the VTA gave, then it is destroyed. One
//! that a newer release leaves out, and the document does not list, was withdrawn
//! and is destroyed at once. One the document still lists is kept: the release may
//! be incomplete. The VTA is then asked again, until the document drops the key or
//! the VTA releases it.
//!
//! No answer but a release takes a single key away: not a refusal, not an empty
//! release, and not one that is incomplete.
//!
//! # When all are withdrawn
//!
//! One refusal is not a failure but the decision of the DID's owner: that the
//! context has no DID whose keys may be used, with the VTA's proof
//! ([`FetchError::Withdrawn`]). When it is about these keys ([`Withdrawal`]), the
//! registry stops signing, closes its mediator connections, and destroys its keys
//! in memory and in the offline cache, whatever its DID document lists. It
//! remembers their public keys, and uses none of them again. The VTA is asked for
//! new ones from then on, and the registry comes back with these by itself.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use affinidi_did_common::scid::same_reference;
use async_trait::async_trait;
use serde_json::Value;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use vta_sdk::client::ContextSecretsRelease;

use crate::configs::vta::{KeptKey, KeptKeys, ReleasedBy};
use crate::health::{KeysRefused, RegistryHealth};
use crate::held_keys::{HeldKeys, Listed};
use crate::own_did::OwnDocument;
use crate::trust_tasks::reply::ReplySigner;

pub(crate) use withdrawal::Withdrawal;

mod withdrawal;

/// The shortest time between two requests to the VTA, and the longest.
const ASK_AGAIN_FIRST: Duration = Duration::from_secs(60);
const ASK_AGAIN_MAX: Duration = Duration::from_secs(60 * 60);
/// The same for another attempt to save or load what the VTA gave.
const APPLY_AGAIN_FIRST: Duration = Duration::from_secs(1);
const APPLY_AGAIN_MAX: Duration = Duration::from_secs(5 * 60);
/// Longest to wait until the signer and the connections use changed keys.
const TAKEN_UP_WITHIN: Duration = Duration::from_secs(10);
/// Longest between two looks at the clock: it can be set, and a wait cannot.
const LOOK_AT_THE_CLOCK: Duration = Duration::from_secs(60 * 60);

/// Why the VTA gave no keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// It says, with its proof, that the context has no DID whose keys may be
    /// used.
    Withdrawn,
    /// It refuses the credential, or its access to the context.
    Refused(String),
    /// Anything else. It says nothing about the keys.
    Failed(String),
}

/// Where the keys come from.
#[async_trait]
pub(crate) trait KeySource: Send + Sync {
    /// The VTA and the context it asks.
    fn released_by(&self) -> ReleasedBy;

    /// The keys of `did`, which has to be the context's.
    async fn fetch(&self, did: &str) -> Result<ContextSecretsRelease, FetchError>;

    /// The DID the context has. Nothing but the VTA's own proven answer is one.
    async fn context_did(&self) -> Result<Option<String>, FetchError>;
}

/// Where they are kept over a restart.
#[async_trait]
pub(crate) trait KeyStore: Send + Sync {
    async fn save(&self, keys: &KeptKeys) -> Result<(), String>;
}

/// When the VTA may be asked: at once, then after a minute, and each time after
/// twice as long, up to an hour. An hour without a request starts it again.
#[derive(Debug)]
struct Pace {
    next: Instant,
    wait: Duration,
}

impl Pace {
    fn new() -> Self {
        Self {
            next: Instant::now(),
            wait: ASK_AGAIN_FIRST,
        }
    }

    fn asked(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.next) >= ASK_AGAIN_MAX {
            self.wait = ASK_AGAIN_FIRST;
        }
        self.next = now + self.wait;
        self.wait = (self.wait * 2).min(ASK_AGAIN_MAX);
    }
}

/// Why a release was not taken up.
enum NotTaken {
    /// It is not one to use. Another may be.
    Refused(String),
    /// It could not be saved or loaded, and can be tried again.
    Failed(String),
}

/// Keeps the held keys those the VTA and the DID document say.
pub(crate) struct KeyFetch {
    keys: HeldKeys,
    signer: ReplySigner,
    document: OwnDocument,
    source: Arc<dyn KeySource>,
    store: Arc<dyn KeyStore>,
    health: Arc<RegistryHealth>,
    kept: KeptKeys,
    /// Whether to ask though no key is missing: the start had no answer.
    refresh: bool,
    /// A release still to be saved and loaded, and when to try again.
    pending: Option<(ContextSecretsRelease, Instant)>,
    /// The withdrawal is not in the file, and when to try again.
    unsaved: Option<Instant>,
    apply_again: Duration,
    /// When to ask though nothing is wanted: only so does a running registry hear
    /// of a withdrawal.
    regular: Instant,
}

impl KeyFetch {
    /// `kept`: the keys `keys` was made with; `fresh`: the VTA gave them at this
    /// start.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        keys: HeldKeys,
        signer: ReplySigner,
        document: OwnDocument,
        source: Arc<dyn KeySource>,
        store: Arc<dyn KeyStore>,
        health: Arc<RegistryHealth>,
        kept: KeptKeys,
        fresh: bool,
    ) -> Self {
        Self {
            refresh: !fresh || kept.incomplete(),
            // The start may not have been able to.
            unsaved: kept.is_withdrawn().then(Instant::now),
            regular: Instant::now() + ASK_AGAIN_MAX,
            keys,
            signer,
            document,
            source,
            store,
            health,
            kept,
            pending: None,
            apply_again: APPLY_AGAIN_FIRST,
        }
    }

    pub(crate) fn spawn(self, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(shutdown))
    }

    async fn run(mut self, shutdown: CancellationToken) {
        let mut document = self.document.subscribe();
        let mut pace = Pace::new();
        loop {
            self.drop_expired().await;
            let followed = document.borrow_and_update().clone();
            // Without a document of a proven version no release can be checked.
            let wants = followed.document.is_some()
                && self.pending.is_none()
                && (self.refresh || !followed.missing_keys.is_empty());
            let mut wake = Instant::now() + self.until_next_expiry();
            if let Some((_, again)) = &self.pending {
                wake = wake.min(*again);
            } else {
                wake = wake.min(self.regular);
                if wants {
                    wake = wake.min(pace.next);
                }
            }
            if let Some(again) = self.unsaved {
                wake = wake.min(again);
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                changed = document.changed() => match changed {
                    Ok(()) => continue,
                    Err(_) => return,
                },
                _ = tokio::time::sleep_until(wake) => {}
            }
            let now = Instant::now();
            if self.unsaved.is_some_and(|again| again <= now) {
                self.save_withdrawal().await;
            } else if let Some((release, _)) = self.pending.take_if(|(_, at)| *at <= now) {
                self.take_up(release).await;
            } else if self.pending.is_none() && ((wants && pace.next <= now) || self.regular <= now)
            {
                // The regular ones do not count: no document brings them about.
                if wants && pace.next <= now {
                    pace.asked();
                }
                self.regular = now + ASK_AGAIN_MAX;
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    fetched = self.source.fetch(self.kept.did()) => self.answered(fetched).await,
                }
            }
        }
    }

    async fn answered(&mut self, fetched: Result<ContextSecretsRelease, FetchError>) {
        match fetched {
            Ok(release) => {
                if !self.kept.is_withdrawn() {
                    self.health.set_keys_refused(None);
                }
                if self.document.current().document.is_some() {
                    self.take_up(release).await;
                } else if self.kept.is_withdrawn() {
                    warn!(
                        did = self.kept.did(),
                        "the VTA gives the registry new keys. No version of its DID document is \
                         proven to check them against, so they are used after a restart"
                    );
                }
            }
            Err(FetchError::Withdrawn) if self.kept.is_withdrawn() => {
                info!("the registry's keys are still withdrawn; the VTA is asked again");
            }
            Err(FetchError::Withdrawn) => {
                let withdrawal = Withdrawal::of(&self.kept, &*self.source).await;
                if withdrawal.is_of_these_keys(&self.kept) {
                    self.withdraw().await;
                } else {
                    self.health
                        .set_keys_refused(Some(KeysRefused::OfAnotherContext));
                }
                self.refresh = true;
            }
            Err(FetchError::Refused(e) | FetchError::Failed(e)) => {
                let missing = &self.document.current().missing_keys;
                if missing.is_empty() {
                    info!(
                        "the VTA gave no keys. None is missing, so the registry goes on with \
                         those of an earlier start; the VTA is asked again: {e}"
                    );
                } else {
                    warn!(
                        ?missing,
                        "the registry's DID document lists keys the registry does not hold, and \
                         the VTA did not give them; it is asked again: {e}"
                    );
                }
            }
        }
    }

    /// Give up every key.
    async fn withdraw(&mut self) {
        self.signer.withdraw();
        self.keys.withdraw().await;
        // Older than the refusal.
        self.pending = None;
        let ids: Vec<String> = self
            .kept
            .keys()
            .iter()
            .map(|key| key.held().id().to_string())
            .collect();
        self.kept = self.kept.withdraw();
        self.health.set_keys_refused(Some(KeysRefused::Withdrawn));
        error!(
            security_alert = true,
            did = self.kept.did(),
            keys = ?ids,
            "the VTA has withdrawn the registry's keys. The registry has stopped signing and \
             receiving as its DID, and destroys the keys in memory and in the VTA offline \
             cache. It cannot erase other copies: earlier versions and backups the secret store \
             keeps, and what was given to it in PROFILE_CONFIG or a profile bundle. To use the \
             DID again, give it new keys at the VTA; the registry asks for them"
        );
        self.apply_again = APPLY_AGAIN_FIRST;
        self.save_withdrawal().await;
        self.wait_until_taken_up().await;
    }

    async fn save_withdrawal(&mut self) {
        self.unsaved = match self.store.save(&self.kept).await {
            Ok(()) => {
                self.apply_again = APPLY_AGAIN_FIRST;
                None
            }
            Err(e) => {
                error!(
                    security_alert = true,
                    did = self.kept.did(),
                    "the withdrawn keys could not be taken out of the VTA offline cache; trying \
                     again in {:?}: {e}",
                    self.apply_again
                );
                let again = Instant::now() + self.apply_again;
                self.apply_again = (self.apply_again * 2).min(APPLY_AGAIN_MAX);
                Some(again)
            }
        };
    }

    async fn wait_until_taken_up(&self) {
        if tokio::time::timeout(TAKEN_UP_WITHIN, self.keys.taken_up())
            .await
            .is_err()
        {
            warn!("a mediator connection has not taken up the registry's changed keys yet");
        }
    }

    async fn take_up(&mut self, release: ContextSecretsRelease) {
        match self.apply(&release).await {
            Ok(()) => {
                self.apply_again = APPLY_AGAIN_FIRST;
                self.refresh = self.kept.incomplete();
            }
            Err(NotTaken::Refused(e)) => {
                self.apply_again = APPLY_AGAIN_FIRST;
                error!(
                    did = self.kept.did(),
                    version = release.bundle_version(),
                    "the keys the VTA released are not used, and the registry goes on with \
                     those it holds: {e}"
                );
            }
            Err(NotTaken::Failed(e)) => {
                error!(
                    did = self.kept.did(),
                    "the keys the VTA released are not used yet; trying again in {:?}: {e}",
                    self.apply_again
                );
                self.pending = Some((release, Instant::now() + self.apply_again));
                self.apply_again = (self.apply_again * 2).min(APPLY_AGAIN_MAX);
            }
        }
    }

    async fn apply(&mut self, release: &ContextSecretsRelease) -> Result<(), NotTaken> {
        let followed = self.document.current();
        let (Some(document), Some(listed)) = (&followed.document, followed.listed_keys()) else {
            return Err(NotTaken::Refused(
                "no DID document of a proven version was read".to_string(),
            ));
        };
        if release.is_empty() {
            return Err(NotTaken::Refused("the release has no keys".to_string()));
        }
        let document = under(document, release.did());
        release.check_against(&document).map_err(|e| {
            // The VTA can know of a newer one.
            self.document.refresh();
            let version = followed.version.as_ref().map(|v| v.id.as_str());
            NotTaken::Refused(format!(
                "they are not those of version {} of the DID document: {e}",
                version.unwrap_or_default()
            ))
        })?;
        let (after, left_out) = self
            .kept
            .after(release, &self.source.released_by())
            .map_err(NotTaken::Refused)?;
        let after = self.sort_out(after, left_out, &listed)?;
        self.change(after, &listed).await
    }

    /// What becomes of the keys a newer release leaves out. One the document does
    /// not list either was withdrawn and goes. One it still lists stays: the
    /// release is incomplete, or, for a signing key, the VTA has gone over to
    /// another. The VTA is asked again, and the key goes when the document drops
    /// it.
    fn sort_out(
        &self,
        after: KeptKeys,
        left_out: Vec<KeptKey>,
        listed: &dyn Listed,
    ) -> Result<KeptKeys, NotTaken> {
        let (stay, go): (Vec<_>, Vec<_>) = left_out
            .into_iter()
            .partition(|key| listed.may_list(key.held().secret()));
        for key in &go {
            warn!(
                key = key.held().id(),
                public = key.held().public(),
                "the VTA no longer releases this key, and the DID document does not list it: it \
                 is destroyed"
            );
        }
        if !stay.is_empty() && !self.kept.incomplete() {
            let ids: Vec<&str> = stay.iter().map(|key| key.held().id()).collect();
            warn!(
                did = self.kept.did(),
                keys = ?ids,
                "the VTA did not release keys that the registry's DID document lists. The \
                 registry keeps them until the document drops them, and asks the VTA again"
            );
        }
        let after = after.keeping(stay);
        if after.active().is_empty() {
            return Err(NotTaken::Refused("none of them is in use".to_string()));
        }
        self.keys
            .check(listed, &after.held())
            .map_err(NotTaken::Refused)?;
        Ok(after)
    }

    /// Save `after`, then hold it.
    async fn change(&mut self, after: KeptKeys, listed: &dyn Listed) -> Result<(), NotTaken> {
        if after.same(&self.kept) {
            return Ok(());
        }
        self.store.save(&after).await.map_err(|e| {
            NotTaken::Failed(format!("they could not be saved for the next start: {e}"))
        })?;
        if let Err(e) = self.keys.change(listed, |_| after.held()).await {
            // The next start is to find what is held now.
            if let Err(e) = self.store.save(&self.kept).await {
                error!("the keys held could not be saved again: {e}");
            }
            return Err(NotTaken::Failed(e.to_string()));
        }
        let ids = |keys: &KeptKeys| -> Vec<String> {
            let ids = keys.keys().iter().map(|key| key.held().id().to_string());
            ids.collect()
        };
        info!(
            did = self.kept.did(),
            before = ?ids(&self.kept),
            now = ?ids(&after),
            "the registry's private keys changed"
        );
        self.kept = after;
        self.unsaved = None;
        // Which keys are missing is known again once the follower has seen these.
        self.wait_until_taken_up().await;
        if self.signer.withdrawn() {
            self.signer.given_keys();
            self.health.set_keys_refused(None);
            info!(
                did = self.kept.did(),
                "the registry has new keys and acts as its DID again"
            );
        }
        Ok(())
    }

    /// Destroy the replaced keys whose date has passed, once the document no
    /// longer lists them.
    async fn drop_expired(&mut self) {
        let Some(listed) = self.document.current().listed_keys() else {
            return;
        };
        let after = self
            .kept
            .without(|key| key.expired() && !listed.lists(key.held().secret()));
        if let Err(NotTaken::Refused(e) | NotTaken::Failed(e)) = self.change(after, &listed).await {
            warn!("a key whose time is over is still held: {e}");
        }
    }

    fn until_next_expiry(&self) -> Duration {
        let now = SystemTime::now();
        let ends = self.kept.keys().iter().filter_map(KeptKey::hold_until);
        ends.filter_map(|until| until.duration_since(now).ok())
            .min()
            .map_or(LOOK_AT_THE_CLOCK, |until| until.min(LOOK_AT_THE_CLOCK))
    }
}

/// `document` with its DID written as `did`. A `did:scid` can carry the place its
/// log is read from (`?src=`), which the document leaves out and the ids of the
/// released keys may not.
fn under<'d>(document: &'d Value, did: &str) -> Cow<'d, Value> {
    fn rename(value: &mut Value, old: &str, new: &str) {
        match value {
            Value::String(s) => {
                if let Some(rest) = s.strip_prefix(old)
                    && (rest.is_empty() || rest.starts_with('#'))
                {
                    *s = format!("{new}{rest}");
                }
            }
            Value::Array(all) => all.iter_mut().for_each(|v| rename(v, old, new)),
            Value::Object(all) => all.values_mut().for_each(|v| rename(v, old, new)),
            _ => {}
        }
    }
    match document["id"].as_str() {
        Some(id) if id != did && same_reference(id, did) => {
            let mut renamed = document.clone();
            rename(&mut renamed, id, did);
            Cow::Owned(renamed)
        }
        _ => Cow::Borrowed(document),
    }
}

#[cfg(test)]
mod tests;
