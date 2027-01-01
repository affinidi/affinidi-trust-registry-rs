//! Taking up new private keys from the VTA while the registry runs.
//!
//! The registry asks its VTA for its keys when its DID document lists one it does
//! not hold, or holds only as staged, and when it started on the keys of an earlier
//! start. A release is used only after
//!
//! 1. the DID document was read again, and every active key of the release is the
//!    one it lists: whoever publishes the document may have changed it since, and one
//!    that cannot be read says nothing about a key;
//! 2. it was seen that the registry still has what the document promises
//!    ([`HeldKeys::check`]);
//! 3. it was saved, so that a restart finds the same keys.
//!
//! A step that fails leaves the keys, and the file, as they were.
//!
//! # How often it asks
//!
//! Whoever publishes the document must not be able to drive requests to the VTA:
//! see [`Pace`]. What fails after the answer is tried again without asking again,
//! for an hour.
//!
//! # Keys that go
//!
//! What a release takes away, and when it is incomplete and takes nothing, is
//! [`KeptKeys::after`]'s to say. A replaced key decrypts until the date the VTA
//! gave, then it is destroyed.
//!
//! Nothing else takes a key away: not a refusal, not an empty release, and not one
//! older than the last.
//!
//! # When all are withdrawn
//!
//! One refusal is not a failure but the decision of the DID's owner: that the
//! context has no DID whose keys may be used, with the VTA's proof
//! ([`FetchError::Withdrawn`]). When it is about these keys ([`Withdrawal`]), the
//! registry stops signing, closes its mediator connections, and destroys its keys
//! in memory and in the offline cache, whatever its DID document lists. While it is
//! not known whose keys the refusal is about, they are held and not used. The VTA is
//! asked for keys from then on, and the registry comes back with these by itself.
//!
//! The VTA gives that answer also when the DID was only taken off its context, which
//! can be put right. So the registry takes one of the old keys again when the VTA
//! releases it later and the document lists it, unless it had seen that the context
//! still had the DID ([`KeyFetch::withdrawn_again`]).
//!
//! # When the document revokes some
//!
//! Those are destroyed at once and never taken again, whoever gives them. The others
//! stay, and what replaces them comes into use with a release, as in any change.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use affinidi_did_common::scid::same_reference;
use affinidi_tdk::secrets_resolver::secrets::{KeyType, Secret};
use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use vta_sdk::client::ContextSecretsRelease;

use crate::configs::vta::{After, KeptKey, KeptKeys, ReleasedBy, refused_keys, refused_over_rest};
use crate::health::{KeysRefused, RegistryHealth};
use crate::held_keys::{HeldKey, HeldKeys, KeyState, Listed};
use crate::own_did::{Followed, OwnDocument, proves_versions};
use crate::trust_tasks::own_document::ListedKeys;
use crate::trust_tasks::reply::ReplySigner;

pub(crate) use following::{Answered, Listened};
pub(crate) use withdrawal::Withdrawal;

mod following;
mod withdrawal;

/// The shortest time between two requests to the VTA, and the longest.
const ASK_AGAIN_FIRST: Duration = Duration::from_secs(60);
const ASK_AGAIN_MAX: Duration = Duration::from_secs(60 * 60);
/// The longest while no key of a type the document lists is in use.
const ASK_AGAIN_URGENT: Duration = Duration::from_secs(5 * 60);
/// The same for another attempt to save or load what the VTA gave.
const APPLY_AGAIN_FIRST: Duration = Duration::from_secs(1);
const APPLY_AGAIN_MAX: Duration = Duration::from_secs(5 * 60);
/// How long to try it, before the VTA is asked for what it has now.
const APPLY_FOR: Duration = Duration::from_secs(60 * 60);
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
    /// The same over REST, which was used because neither TSP nor DIDComm reached the
    /// VTA. The right `context-secrets-release` holds over those two only, so this does
    /// not say that the credential or the context is wrong.
    RefusedOverRest(String),
    /// It says that these keys may not leave it, in answer to
    /// `vta/contexts/secrets/2.0`.
    Denied(String),
    /// It gave keys, and they are of another DID than the registry's: they are not
    /// taken. What is wrong, and what to do.
    OtherDid(String),
    /// Anything else. It says nothing about the keys.
    Failed(String),
}

impl FetchError {
    /// The `context` has the DID `theirs`, and the registry is `ours`.
    pub(crate) fn other_did(theirs: &str, ours: &str, context: &str) -> Self {
        Self::OtherDid(format!(
            "the VTA context '{context}', which TR_VTA_CONTEXT_ID names, has the DID {theirs}, \
             and this registry is {ours}: the keys of that context are not taken. Correct \
             TR_VTA_CONTEXT_ID; or, if the registry is to have that DID from now on, set TR_DID \
             to it"
        ))
    }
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

    /// The DID of the credential, to which notices are addressed.
    fn holder(&self) -> String;

    /// Give what may be a notice of changed keys to `heard`, unchecked. It ends when the
    /// connection does, or another request needs it.
    async fn listen(&self, heard: mpsc::Sender<Value>) -> Result<Listened, String>;

    /// Answer a notice.
    async fn answer(&self, payload: Value) -> Result<Answered, String>;
}

/// Where they are kept over a restart.
#[async_trait]
pub(crate) trait KeyStore: Send + Sync {
    async fn save(&self, keys: &KeptKeys) -> Result<(), String>;
}

/// When the VTA may be asked: at once, then after a minute, and each time after
/// twice as long, up to an hour. An hour in which it could have been asked and was
/// not starts it again.
#[derive(Debug)]
struct Pace {
    next: Instant,
    wait: Duration,
    last: Option<Instant>,
}

impl Pace {
    fn new() -> Self {
        Self {
            next: Instant::now(),
            wait: ASK_AGAIN_FIRST,
            last: None,
        }
    }

    fn next(&self, urgent: bool) -> Instant {
        match self.last {
            Some(last) if urgent => self.next.min(last + ASK_AGAIN_URGENT),
            _ => self.next,
        }
    }

    fn asked(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.next) >= ASK_AGAIN_MAX {
            self.wait = ASK_AGAIN_FIRST;
        }
        self.last = Some(now);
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

/// Whether the document lists a key the registry holds and does not use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waits {
    No,
    /// Beside another of its type that is in use.
    Beside,
    /// And no other of its type is in use.
    WithoutAKey,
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
    /// Since when it is.
    pending_since: Option<Instant>,
    /// The keys last reported as missing in a release.
    reported: Vec<String>,
    /// Whether the context still had the DID after the VTA had refused its keys.
    had_the_did: bool,
    /// The keys given up are still in the file, and when to try again.
    unsaved: Option<Instant>,
    apply_again: Duration,
    /// Keys given up could not be taken from an open connection.
    still_connected: bool,
    /// The VTA's notices, when they are followed.
    following: Option<following::Following>,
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
            unsaved: kept.is_stopped().then(Instant::now),
            regular: Instant::now() + ASK_AGAIN_MAX,
            keys,
            signer,
            document,
            source,
            store,
            health,
            kept,
            had_the_did: false,
            pending: None,
            pending_since: None,
            apply_again: APPLY_AGAIN_FIRST,
            still_connected: false,
            following: None,
            reported: Vec::new(),
        }
    }

    pub(crate) fn spawn(self, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(shutdown))
    }

    async fn run(mut self, shutdown: CancellationToken) {
        let mut document = self.document.subscribe();
        let mut pace = Pace::new();
        let mut notices = self.listen(&shutdown);
        loop {
            if self.drop_revoked().await {
                // The DID's controller did this, not whoever serves the document, and a key
                // goes only once: what replaces it is asked for at once.
                self.regular = Instant::now();
            }
            self.drop_expired().await;
            let followed = document.borrow_and_update().clone();
            let waits = self.waits_for_a_release(&followed);
            // Without a document of a proven version no release can be checked.
            let wants = followed.document.is_some()
                && self.pending.is_none()
                && (self.refresh || waits != Waits::No || !followed.missing_keys.is_empty());
            let next = pace.next(waits == Waits::WithoutAKey);
            let mut wake = Instant::now() + self.until_next_expiry();
            if let Some((_, again)) = &self.pending {
                wake = wake.min(*again);
            } else {
                wake = wake.min(self.regular);
                if wants {
                    wake = wake.min(next);
                }
            }
            if let Some(again) = self.unsaved {
                wake = wake.min(again);
            }
            let follow = self.following.as_ref().and_then(|f| f.again);
            if let Some(again) = follow {
                wake = wake.min(again);
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                heard = following::next_of(&mut notices) => {
                    match heard {
                        Some(notice) => self.hear(notice).await,
                        None => notices = None,
                    }
                    continue;
                }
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
            } else if follow.is_some_and(|again| again <= now) {
                self.follow(&shutdown).await;
            } else if self.pending.is_none() && ((wants && next <= now) || self.regular <= now) {
                // The regular ones do not count: no document brings them about.
                if wants && next <= now {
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
                self.had_the_did = false;
                self.health.set_vta_refuses_keys(false);
                if self.document.current().document.is_some() {
                    self.take_up(release).await;
                } else if !release.is_empty() && !self.kept.is_stopped() {
                    self.health.set_keys_refused(None);
                } else if self.kept.is_stopped() {
                    let then = match proves_versions(self.kept.did()) {
                        true => "it asks for them again once it has read its DID document",
                        false => {
                            "no version of its DID document is proven to check them against, so \
                             they are used after a restart"
                        }
                    };
                    warn!(
                        did = self.kept.did(),
                        "the VTA releases keys to the registry, which holds none it may use: {then}"
                    );
                }
            }
            Err(FetchError::Withdrawn) if self.kept.keys().is_empty() => {
                info!("the registry's keys are still withdrawn; the VTA is asked again");
                self.withdrawn_again().await;
            }
            Err(FetchError::Withdrawn) => self.refused().await,
            Err(FetchError::Denied(e)) => {
                // Not to be asked for with less protection after a restart.
                let by = self.source.released_by();
                if !self.kept.sealed_by(&by) {
                    self.kept = self.kept.clone().refused_by(&by);
                    if let Err(e) = self.store.save(&self.kept).await {
                        warn!("that the VTA refused the keys could not be saved: {e}");
                    }
                }
                self.refused_them(&e);
            }
            Err(FetchError::OtherDid(e)) => {
                self.health.set_vta_refuses_keys(true);
                if self.kept.is_halted() || self.kept.is_awaited() {
                    let refused = KeysRefused::OfAnotherContext;
                    self.health.set_keys_refused(Some(refused));
                }
                self.gave_none(&e);
            }
            Err(FetchError::Refused(e)) => self.refused_them(&e),
            Err(FetchError::RefusedOverRest(e)) => self.gave_none(&refused_over_rest(&e)),
            Err(FetchError::Failed(e)) => self.gave_none(&e),
        }
    }

    /// The VTA was reached and refuses. That says nothing of the keys held, but the
    /// registry would not hear of a change or a withdrawal of them either.
    fn refused_them(&self, e: &str) {
        self.health.set_vta_refuses_keys(true);
        let e = refused_keys(&self.source.released_by(), Some(&self.kept), e);
        if self.kept.is_stopped() || !self.document.current().missing_keys.is_empty() {
            return self.gave_none(&e);
        }
        warn!(
            "the registry goes on with its keys, which the VTA does not confirm; the VTA is asked \
             again: {e}"
        );
    }

    fn gave_none(&self, e: &str) {
        if self.kept.is_stopped() {
            return warn!(
                "the VTA gave no keys, and the registry has none it may use; the VTA is asked \
                 again: {e}"
            );
        }
        let missing = &self.document.current().missing_keys;
        if missing.is_empty() {
            info!(
                "the VTA gave no keys. None is missing, so the registry goes on with those of an \
                 earlier start; the VTA is asked again: {e}"
            );
        } else {
            warn!(
                ?missing,
                "the registry's DID document lists keys the registry does not hold, and the VTA \
                 did not give them; it is asked again: {e}"
            );
        }
    }

    /// The VTA says, with its proof, that the context has no DID whose keys may be
    /// used. The registry stops using the keys at once, before it finds out whose they
    /// are.
    async fn refused(&mut self) {
        let by = self.source.released_by();
        self.refresh = true;
        if !self.kept.given_by(&by) && !self.kept.is_stopped() {
            let after = self.kept.halted().refused_by(&by);
            self.stop_using(after, KeysRefused::Undecided).await;
        }
        let withdrawal = Withdrawal::of(&self.kept, &*self.source).await;
        if withdrawal.is_of_these_keys(&self.kept) {
            let after = self.kept.withdraw().refused_by(&by);
            self.give_up(after, "the VTA has withdrawn them").await;
        } else {
            self.health.set_keys_refused(Some(withdrawal.refused()));
        }
    }

    /// Hold only `after`, though the document may list what goes: `why` proves that it
    /// may not be used. In memory first, then in the file.
    async fn give_up(&mut self, after: KeptKeys, why: &str) {
        let stays = after.held();
        let goes = |key: &HeldKey| !stays.iter().any(|left| left.public() == key.public());
        let held = self.kept.held();
        let ids: Vec<&str> = held
            .iter()
            .filter(|key| goes(key))
            .map(HeldKey::id)
            .collect();
        let none_left = after.is_stopped();
        let did = after.did().to_string();
        error!(
            security_alert = true,
            did,
            keys = ?ids,
            "the registry gives up these private keys: {why}. It destroys them in memory and in \
             the VTA offline cache. It cannot erase other copies: earlier versions and backups \
             the secret store keeps, and what was given to it in PROFILE_CONFIG or a profile \
             bundle"
        );
        if none_left {
            error!(
                security_alert = true,
                did,
                "no key is left in use: the registry has stopped signing and receiving as its \
                 DID, until the VTA releases keys that the DID document lists. The registry asks \
                 for them"
            );
        }
        self.stop_using(after, KeysRefused::Withdrawn).await;
    }

    /// Hold `after`, whatever the document lists, in memory first. `refused`: what
    /// `/health` says when none of them is in use.
    async fn stop_using(&mut self, after: KeptKeys, refused: KeysRefused) {
        if after.is_stopped() {
            self.signer.withdraw();
            self.health.set_keys_refused(Some(refused));
        }
        self.still_connected |= !self.keys.give_up(after.held()).await;
        // Older than this.
        self.pending = None;
        self.pending_since = None;
        self.kept = after;
        self.refresh = true;
        self.had_the_did = false;
        self.apply_again = APPLY_AGAIN_FIRST;
        self.save_withdrawal().await;
        self.wait_until_taken_up().await;
    }

    /// The VTA refuses the keys again. A context can lose its DID by mistake, and the keys
    /// are then taken again when it has it back. When the context had the DID before a
    /// refusal and after it, the keys themselves are withdrawn, or the DID is deactivated, and
    /// that is for good.
    async fn withdrawn_again(&mut self) {
        if !self.kept.may_come_back() {
            return;
        }
        let context = self.source.context_did().await;
        let has_it = matches!(&context, Ok(Some(did)) if same_reference(did, self.kept.did()));
        // Seen before the refusal and after it.
        if has_it && self.had_the_did {
            self.kept = self.kept.withdrawn_for_good();
            return self.save_withdrawal().await;
        }
        self.had_the_did = has_it;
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
                    "the keys given up could not be taken out of the VTA offline cache; trying \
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

    /// Whether the document lists a key that the registry holds without using it.
    /// Only a release says that it may.
    fn waits_for_a_release(&self, followed: &Followed) -> Waits {
        let Some(listed) = followed.listed_keys() else {
            return Waits::No;
        };
        let held = self.kept.held();
        let lists = |key: &&HeldKey| listed.lists(key.secret());
        let (used, unused): (Vec<_>, Vec<_>) = held
            .iter()
            .filter(lists)
            .partition(|key| key.state() == KeyState::Active);
        let kind = |key: &HeldKey| key.secret().get_key_type();
        let alone = |key: &&HeldKey| !used.iter().any(|other| kind(other) == kind(key));
        if unused.iter().any(alone) {
            Waits::WithoutAKey
        } else if unused.iter().any(|key| key.state() == KeyState::Staged) {
            Waits::Beside
        } else {
            Waits::No
        }
    }

    async fn take_up(&mut self, release: ContextSecretsRelease) {
        let since = *self.pending_since.get_or_insert_with(Instant::now);
        let applied = self.apply(&release).await;
        if !matches!(applied, Err(NotTaken::Failed(_))) {
            self.pending_since = None;
            self.apply_again = APPLY_AGAIN_FIRST;
        }
        match applied {
            Ok(()) => {
                // Nothing else takes it back.
                self.health.set_keys_refused(None);
                self.refresh = self.kept.incomplete();
                self.note_loaded(&release);
            }
            Err(NotTaken::Refused(e)) => {
                error!(
                    did = self.kept.did(),
                    version = release.bundle_version(),
                    "the keys the VTA released are not used, and the registry goes on with \
                     those it holds: {e}"
                );
            }
            Err(NotTaken::Failed(e)) if since.elapsed() >= APPLY_FOR => {
                error!(
                    did = self.kept.did(),
                    "the keys the VTA released could not be used for {APPLY_FOR:?}; it is asked \
                     for those it has now: {e}"
                );
                self.pending_since = None;
                self.apply_again = APPLY_AGAIN_FIRST;
                self.refresh = true;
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
        if release.is_empty() {
            self.refresh = true;
            return Err(NotTaken::Refused(
                "the release has no keys, and the VTA is asked again".to_string(),
            ));
        }
        self.document.read_again().await.map_err(|e| {
            NotTaken::Failed(format!(
                "the DID document they are checked against could not be read: {e}"
            ))
        })?;
        self.drop_revoked().await;
        let followed = self.document.current();
        let (Some(document), Some(listed)) = (&followed.document, followed.listed()) else {
            return Err(NotTaken::Refused(
                "no DID document of a proven version was read".to_string(),
            ));
        };
        if !document["id"]
            .as_str()
            .is_some_and(|id| same_reference(id, release.did()))
        {
            return Err(NotTaken::Refused("they are of another DID".to_string()));
        }
        let after = self
            .kept
            .after(release, &self.source.released_by(), Some(&listed))
            .map_err(NotTaken::Refused)?;
        for key in &after.released {
            listed
                .fits(key.held().secret(), key.is_active())
                .map_err(|e| {
                    let version = followed.version.as_ref().map(|v| v.id.as_str());
                    NotTaken::Refused(format!(
                        "they are not those of version {} of the DID document: {e}",
                        version.unwrap_or_default()
                    ))
                })?;
        }
        if after.kept.active().is_empty() {
            return Err(NotTaken::Refused("none of them is in use".to_string()));
        }
        self.can_do_without(&after, document)
            .map_err(NotTaken::Refused)?;
        let listed = WithoutReplaced {
            listed,
            replaced: &after.replaced,
        };
        self.keys
            .check(&listed, &after.kept.held())
            .map_err(NotTaken::Refused)?;
        self.report_missing(&after.missing);
        for key in &after.destroyed {
            warn!(
                key = key.held().id(),
                public = key.held().public(),
                "the VTA no longer releases this key, and has replaced it or the DID document \
                 does not list it: it is destroyed"
            );
        }
        self.change(after.kept, &listed).await
    }

    /// Whether the registry can sign as its `document` asks without the keys the VTA has
    /// replaced by some of another algorithm.
    fn can_do_without(&self, after: &After, document: &Value) -> Result<(), String> {
        let gone = after.last_of_their_type();
        if gone.is_empty() {
            return Ok(());
        }
        let ids: Vec<&str> = gone.iter().map(|key| key.held().id()).collect();
        let can = self.signer.could_sign_with(&after.kept.active(), document);
        can.map_err(|e| {
            format!(
                "the VTA has replaced {ids:?} by a key of another algorithm, and the registry \
                 cannot sign without it as its DID document or TR_MIN_CRYPTO_POSTURE asks. It \
                 keeps the old key and does not tell the VTA that it has switched. Nothing is \
                 lost while the change stays open. To end it, confirm it at the VTA (`pnm \
                 did-mgmt key-changes advance`), and then add a key of the old algorithm to the \
                 DID; replies can go out unsigned in between: {e}"
            )
        })
    }

    /// Once for each set of them.
    fn report_missing(&mut self, missing: &[KeptKey]) {
        let ids: Vec<String> = missing.iter().map(|k| k.held().id().to_string()).collect();
        if !ids.is_empty() && ids != self.reported {
            warn!(
                did = self.kept.did(),
                keys = ?ids,
                "the VTA did not release keys that the registry's DID document lists. The \
                 registry keeps every key until the document drops them or the VTA releases \
                 them, and asks the VTA again"
            );
        }
        self.reported = ids;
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
        if self.signer.withdrawn() && !self.keys.withdrawn() {
            self.signer.given_keys();
            self.health.set_keys_refused(None);
            info!(
                did = self.kept.did(),
                "the registry has keys in use and acts as its DID again"
            );
        }
        Ok(())
    }

    /// Destroy the keys the DID document marks as revoked, whatever the VTA
    /// releases. Its history proves that the DID's controller did it.
    /// Whether there were any.
    async fn drop_revoked(&mut self) -> bool {
        let Some(listed) = self.document.current().listed() else {
            return false;
        };
        let after = self.kept.without_revoked(&listed);
        let any = after.keys().len() < self.kept.keys().len();
        if any {
            self.give_up(after, "the DID document marks them as revoked")
                .await;
        }
        any
    }

    /// Destroy the replaced keys whose date has passed, once the document no
    /// longer lists them.
    async fn drop_expired(&mut self) {
        if !self.kept.keys().iter().any(KeptKey::expired) {
            return;
        }
        // Nothing proves the document of another method, which the registry does not
        // follow: the VTA's date is all there is.
        if !proves_versions(self.kept.did()) {
            let after = self.kept.without(KeptKey::expired);
            return self.drop_to(after, &NothingListed).await;
        }
        let Some(listed) = self.document.current().listed_keys() else {
            return;
        };
        let over = |key: &KeptKey, listed: &dyn Listed| {
            key.expired() && !listed.lists_for_any_use(key.held().secret())
        };
        if !self.kept.keys().iter().any(|key| over(key, &listed)) {
            return;
        }
        if let Err(e) = self.document.read_again().await {
            warn!(
                "a key whose time is over is still held, since the DID document could not be \
                 read to see that it is not listed: {e}"
            );
            return;
        }
        let Some(listed) = self.document.current().listed_keys() else {
            return;
        };
        let after = self.kept.without(|key| over(key, &listed));
        self.drop_to(after, &listed).await;
    }

    async fn drop_to(&mut self, after: KeptKeys, listed: &dyn Listed) {
        if let Err(NotTaken::Refused(e) | NotTaken::Failed(e)) = self.change(after, listed).await {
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

/// What the document lists, less the signing keys the VTA has replaced: these may go
/// before the document drops them.
struct WithoutReplaced<'a> {
    listed: ListedKeys,
    replaced: &'a [KeptKey],
}

impl WithoutReplaced<'_> {
    fn is_replaced(&self, key: &Secret) -> bool {
        self.replaced.iter().any(|old| {
            let old = old.held();
            old.id() == key.id
                && key
                    .get_public_multikey()
                    .is_ok_and(|key| key == old.public())
        })
    }
}

impl Listed for WithoutReplaced<'_> {
    fn lists(&self, key: &Secret) -> bool {
        !self.is_replaced(key) && self.listed.lists(key)
    }
    fn may_list(&self, key: &Secret) -> bool {
        !self.is_replaced(key) && self.listed.may_list(key)
    }
    fn lists_for_any_use(&self, key: &Secret) -> bool {
        !self.is_replaced(key) && self.listed.lists_for_any_use(key)
    }
    fn revokes(&self, key: &Secret) -> bool {
        self.listed.revokes(key)
    }
}

/// For a DID whose document the registry does not follow.
struct NothingListed;

impl Listed for NothingListed {
    fn lists(&self, _: &Secret) -> bool {
        false
    }
    fn may_list(&self, _: &Secret) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
