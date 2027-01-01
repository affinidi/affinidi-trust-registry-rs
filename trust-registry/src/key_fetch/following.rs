//! Following a change the VTA makes to the registry's keys
//! ([`key_change`](crate::key_change)).
//!
//! 1. A notice is heard. It is kept with the keys, so that neither a restart nor a
//!    late one undoes it. Keys it revokes are destroyed at once.
//! 2. The keys are fetched at once and taken up as after any other request.
//! 3. The VTA gets its answer when what it says is true: the keys are saved, and the
//!    signer and every connection use them. Until then it gets none, and the
//!    registry tries again.
//!
//! One change is followed at a time, the one of the newest notice. The VTA repeats a
//! notice it has no answer to.

use std::collections::BTreeSet;
use std::time::UNIX_EPOCH;

use tokio::sync::mpsc;
use tracing::debug;

use super::*;
use crate::key_change::{self, Change, Expected, Ignored, Notice, Phase, same_id};

/// How long to wait before the change is looked at again, and the longest.
const FOLLOW_AGAIN_FIRST: Duration = Duration::from_secs(30);
const FOLLOW_AGAIN_MAX: Duration = Duration::from_secs(60 * 60);
/// The longest wait after a failure to listen: once the VTA is back, its notice of a
/// revoked key must not wait long.
const LISTEN_AGAIN_MAX: Duration = Duration::from_secs(5 * 60);
/// How many notices are remembered, so that one sent again does nothing.
const REMEMBERED: usize = 256;
/// How many wait to be read.
const WAITING: usize = 8;
/// A connection that lasted so long was a good one.
const LISTENED_WELL: Duration = Duration::from_secs(5 * 60);
/// The shortest time between two warnings of a notice that is not believed: anybody
/// can send one.
const WARN_AGAIN: Duration = Duration::from_secs(60);

/// How listening ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listened {
    /// Another request needs the connection, or it was open long enough.
    GaveWay,
    /// The VTA takes no answer, or cannot be listened to.
    NotServed,
}

/// What the VTA said to an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answered {
    Recorded,
    /// The code of its refusal.
    Refused(String),
}

/// Why the VTA gets no answer.
#[derive(Debug, PartialEq, Eq)]
enum Undone {
    Yet(String),
    /// This release cannot do or prove it.
    Ever(String),
}

/// What is remembered of the change besides the change itself.
pub(super) struct Following {
    verifier: Arc<dyn trust_tasks_rs::DynProofVerifier>,
    heard: VecDeque<String>,
    warned: Option<Instant>,
    /// When to go on with the change.
    pub(super) again: Option<Instant>,
    wait: Duration,
    /// The digest of the release taken up since the last notice.
    loaded: Option<String>,
}

impl Following {
    fn begin(&mut self) {
        self.loaded = None;
        self.wait = FOLLOW_AGAIN_FIRST;
        self.again = Some(Instant::now());
    }
}

/// Listen to `source` for the VTA's notices until `shutdown`.
async fn listen(
    source: Arc<dyn KeySource>,
    heard: mpsc::Sender<Value>,
    shutdown: CancellationToken,
) {
    let mut wait = FOLLOW_AGAIN_FIRST;
    loop {
        let since = Instant::now();
        let listened = tokio::select! {
            _ = shutdown.cancelled() => return,
            listened = source.listen(heard.clone()) => listened,
        };
        if since.elapsed() >= LISTENED_WELL {
            wait = FOLLOW_AGAIN_FIRST;
        }
        let pause = match listened {
            Ok(Listened::GaveWay) => {
                wait = FOLLOW_AGAIN_FIRST;
                Duration::from_secs(1)
            }
            Ok(Listened::NotServed) => ASK_AGAIN_MAX,
            Err(e) => {
                warn!(
                    "the registry does not hear of key changes at its VTA for now; trying again \
                     in {wait:?}: {e}"
                );
                let this = wait;
                wait = (wait * 2).min(LISTEN_AGAIN_MAX);
                this
            }
        };
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = heard.closed() => return,
            _ = tokio::time::sleep(pause) => {}
        }
    }
}

pub(super) async fn next_of(notices: &mut Option<mpsc::Receiver<Value>>) -> Option<Value> {
    match notices {
        Some(notices) => notices.recv().await,
        None => std::future::pending().await,
    }
}

/// Seconds since 1970.
fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

impl KeyFetch {
    /// Listen for the VTA's notices, whose proofs `verifier` checks, and follow them.
    pub(crate) fn hearing(mut self, verifier: Arc<dyn trust_tasks_rs::DynProofVerifier>) -> Self {
        // One from before a restart may still be owed its answer.
        let owed = self.kept.change().is_some_and(|c| c.owes_answer(now()));
        self.following = Some(Following {
            verifier,
            heard: VecDeque::new(),
            warned: None,
            again: owed.then(Instant::now),
            wait: FOLLOW_AGAIN_FIRST,
            loaded: None,
        });
        self
    }

    pub(super) fn listen(&self, shutdown: &CancellationToken) -> Option<mpsc::Receiver<Value>> {
        self.following.as_ref()?;
        let (heard, notices) = mpsc::channel(WAITING);
        tokio::spawn(listen(self.source.clone(), heard, shutdown.clone()));
        Some(notices)
    }

    /// Note which release was taken up, for the answer.
    pub(super) fn note_loaded(&mut self, release: &ContextSecretsRelease) {
        // An incomplete one does not count as loaded.
        let complete = !self.kept.incomplete();
        if let Some(following) = &mut self.following {
            following.loaded = complete.then(|| release.bundle_digest().to_string());
        }
    }

    /// Take a notice.
    pub(super) async fn hear(&mut self, document: Value) {
        let Some(following) = &mut self.following else {
            return;
        };
        let id = document["id"].as_str().unwrap_or_default().to_string();
        let (by, holder) = (self.source.released_by(), self.source.holder());
        let expected = Expected {
            vta: &by.vta,
            holder: &holder,
            context: &by.context,
            did: self.kept.did(),
        };
        let followed = self.kept.change();
        let read = key_change::read(document, expected, followed, &following.verifier, now()).await;
        let notice = match read {
            Ok(notice) => notice,
            Err(Ignored::Late(why)) => return debug!("a notice of changed keys is ignored: {why}"),
            Err(Ignored::NotBelieved(why)) => {
                let quiet = following.warned.is_some_and(|at| at.elapsed() < WARN_AGAIN);
                if !quiet {
                    following.warned = Some(Instant::now());
                    warn!(
                        security_alert = true,
                        "a notice of changed keys is not believed, and ignored: {why}"
                    );
                }
                return;
            }
        };
        // Only now: one that is not the VTA's must not stand in for one that is.
        if following.heard.contains(&id) {
            return;
        }
        if following.heard.len() == REMEMBERED {
            following.heard.pop_front();
        }
        following.heard.push_back(id);
        // Given before the notice.
        self.pending = None;
        self.pending_since = None;
        match notice {
            Notice::Follow(change) => self.begin(*change).await,
            Notice::Unreadable(why) => {
                warn!(
                    did = self.kept.did(),
                    "the VTA sent a notice of changed keys that this release cannot follow. The \
                     keys are fetched, and the VTA gets no answer: upgrade the registry, or have \
                     an administrator confirm the change at the VTA: {why}"
                );
                self.regular = Instant::now();
            }
        }
    }

    async fn begin(&mut self, mut change: Change) {
        if change.phase() == Phase::Revoke {
            self.revoke(&change).await;
            if self.kept.change().is_some_and(|c| change.is_older_than(c)) {
                // It does not take the place of the newer one. The VTA repeats it for
                // its answer.
                self.regular = Instant::now();
                return;
            }
        } else {
            info!(
                did = self.kept.did(),
                change = change.id(),
                phase = ?change.phase(),
                keys = ?change.new_ids(),
                "the VTA changes the registry's keys; they are fetched"
            );
        }
        change.note_in_use(|change| self.kept.signing_beside(change));
        let after = self.kept.following(change);
        if self.unsaved.is_some() {
            // Written together with what is gone.
            self.kept = after;
        } else if let Err(e) = self.store.save(&after).await {
            warn!(
                "the notice of changed keys could not be saved, so the VTA gets no answer to it; \
                 it repeats it: {e}"
            );
            self.regular = Instant::now();
            return;
        } else {
            self.kept = after;
        }
        if let Some(following) = &mut self.following {
            following.begin();
        }
    }

    /// Destroy the keys that `change` revokes, before anything else is done.
    async fn revoke(&mut self, change: &Change) {
        error!(
            security_alert = true,
            did = self.kept.did(),
            change = change.id(),
            keys = ?change.old_ids(),
            "the VTA revokes keys of the registry's DID: they are destroyed now, and those that \
             take their place are fetched"
        );
        let public = |key: &KeptKey| key.held().public().to_string();
        let named = |key: &&KeptKey| change.takes_away(key.held());
        // The key that takes the place of a revoked one can have its id, and be held
        // already when the notice comes late or again.
        let followed = self.kept.change();
        let newer = followed.filter(|c| change.is_older_than(c));
        let shared =
            |key: &&KeptKey| change.adds(key.held()) || newer.is_some_and(|c| c.adds(key.held()));
        let same = followed.filter(|c| c.id() == change.id() && c.phase() == Phase::Revoke);
        // When the keys of this revocation, or of a newer change, were taken up, it is that
        // key.
        // Before, only the document can tell the two apart, and only when it is newer than
        // the one before the notice: that one could still list the revoked key.
        let number = |f: &Followed| f.version.as_ref().map(|version| version.number);
        let before = number(&self.document.current());
        let loaded = self.following.as_ref().is_some_and(|f| f.loaded.is_some());
        let taken_up = newer.or(same).is_some_and(|c| c.is_settled() || loaded);
        let mut listed = None;
        if self
            .kept
            .keys()
            .iter()
            .filter(named)
            .any(|key| shared(&key))
            && !taken_up
            && self.document.read_again().await.is_ok()
            && number(&self.document.current()) > before
        {
            listed = self.document.current().listed();
        }
        let is_listed = |key: &KeptKey| {
            let listed = listed.as_ref();
            listed.is_some_and(|l| l.lists_for_any_use(key.held().secret()))
        };
        let mut gone = BTreeSet::new();
        // Which of two it is cannot be told. It goes, and the VTA may give it again.
        let mut unsure = BTreeSet::new();
        for key in self.kept.keys().iter().filter(named) {
            match shared(&key) {
                false => gone.insert(public(key)),
                true if taken_up => false,
                true if listed.is_none() => unsure.insert(public(key)),
                true if !is_listed(key) => gone.insert(public(key)),
                true => false,
            };
        }
        if gone.is_empty() && unsure.is_empty() {
            return;
        }
        let is_in = |keys: &BTreeSet<String>, key: &KeptKey| keys.contains(key.held().public());
        let after = self.kept.revoked_by_the_vta(|key| is_in(&gone, key));
        let after = after.without(|key| is_in(&unsure, key));
        self.give_up(after, "the VTA has revoked them").await;
    }

    /// Go on with the change: fetch its keys if that is still to be done, and answer
    /// the VTA once what the answer says is true.
    pub(super) async fn follow(&mut self, shutdown: &CancellationToken) {
        let change = self.kept.change().filter(|c| c.owes_answer(now())).cloned();
        let Some(following) = &mut self.following else {
            return;
        };
        let Some(change) = change else {
            following.again = None;
            return;
        };
        following.again = Some(Instant::now() + following.wait);
        following.wait = (following.wait * 2).min(FOLLOW_AGAIN_MAX);
        if following.loaded.is_none() && self.pending.is_none() {
            self.regular = Instant::now() + ASK_AGAIN_MAX;
            tokio::select! {
                _ = shutdown.cancelled() => return,
                fetched = self.source.fetch(self.kept.did()) => self.answered(fetched).await,
            }
        }
        if let Err(e) = self.document.read_again().await {
            return warn!(
                change = change.id(),
                "the VTA gets no answer yet to its change of the registry's keys: the DID \
                 document could not be read: {e}"
            );
        }
        let payload = match self.answer_to(&change).await {
            Ok(payload) => payload,
            Err(Undone::Yet(why)) => {
                return warn!(
                    change = change.id(),
                    "the VTA gets no answer yet to its change of the registry's keys: {why}"
                );
            }
            Err(Undone::Ever(why)) => {
                warn!(
                    change = change.id(),
                    "this release cannot confirm this step of the VTA's change of the registry's \
                     keys. Have an administrator confirm it at the VTA (`pnm did-mgmt \
                     key-changes advance`): {why}"
                );
                return self.settle(change).await;
            }
        };
        let says = change.phase().answer();
        let answered = tokio::select! {
            _ = shutdown.cancelled() => return,
            answered = self.source.answer(payload) => answered,
        };
        match answered {
            Ok(Answered::Recorded) => {
                info!(
                    change = change.id(),
                    says, "the VTA recorded the registry's answer to its change of keys"
                );
                self.settle(change).await;
            }
            Ok(Answered::Refused(code)) => {
                warn!(
                    change = change.id(),
                    says, code, "the VTA refused the answer"
                );
                match code.strip_prefix("vta/contexts/secrets/adopted:") {
                    Some(
                        "unknownChange" | "phaseOutOfOrder" | "notHolderOfRecord" | "notReady",
                    ) => {
                        self.settle(change).await;
                    }
                    // The release may be another by now: load it, and answer that.
                    _ => self.loaded_again(),
                }
            }
            Err(e) => warn!(
                change = change.id(),
                says, "the answer did not reach the VTA; trying again: {e}"
            ),
        }
    }

    fn loaded_again(&mut self) {
        if let Some(following) = &mut self.following {
            following.loaded = None;
        }
    }

    async fn settle(&mut self, mut change: Change) {
        change.settle();
        self.kept = self.kept.following(change);
        if let Some(following) = &mut self.following {
            following.again = None;
        }
        if let Err(e) = self.store.save(&self.kept).await {
            // After a restart the VTA is told again, and says that it knows.
            warn!("that the change of keys was answered could not be saved: {e}");
        }
    }

    /// What to answer to `change`; an error while it would not be true.
    async fn answer_to(&mut self, change: &Change) -> Result<Value, Undone> {
        let not_yet = |why: &str| Undone::Yet(why.to_string());
        let loaded = self.following.as_ref().and_then(|f| f.loaded.clone());
        let digest = loaded.ok_or_else(|| not_yet("the VTA has not given all of its keys"))?;
        if change.phase() == Phase::Retire {
            self.let_go(change).await?;
        }
        if self.unsaved.is_some() {
            return Err(not_yet("the keys that go are still in the offline cache"));
        }
        if self.still_connected {
            return Err(not_yet(
                "a mediator connection may still have keys that were given up. Restart the \
                 registry",
            ));
        }
        let taken_up = tokio::time::timeout(TAKEN_UP_WITHIN, self.keys.taken_up());
        if taken_up.await.is_err() {
            return Err(not_yet("a mediator connection has not taken up the keys"));
        }
        let listed = self.document.current().listed();
        let listed = listed.ok_or_else(|| not_yet("the DID document has not been read"))?;
        // What is in use, not what was to be.
        let held = self.keys.current();
        for id in change.held_ids() {
            let fits = |key: &&HeldKey| {
                key.state() == KeyState::Active
                    || change.phase() == Phase::Deliver && key.state() == KeyState::Staged
            };
            let key = held.iter().filter(|key| same_id(key.id(), id)).find(fits);
            let key = key.ok_or_else(|| {
                Undone::Yet(format!("the VTA has not given {id} as the change needs it"))
            })?;
            if change.is_a_raise() && change.adds(key) && !can_be_raised_with(key) {
                return Err(Undone::Ever(format!(
                    "the registry does not sign with {id} beside another key"
                )));
            }
            if change.phase() == Phase::Switch {
                self.uses(change, key, &held, &listed)?;
            }
        }
        for key in held.iter().filter(|key| change.takes_away(key)) {
            let in_use = key.state() == KeyState::Active && !change.adds(key);
            if change.revokes(key) {
                return Err(Undone::Yet(format!("{} is still held", key.id())));
            }
            if change.phase() == Phase::Retire && in_use {
                return Err(Undone::Yet(format!(
                    "the VTA still gives {} for use",
                    key.id()
                )));
            }
        }
        let did = self.kept.did();
        let answer = change.answer(did, &digest, &held).await;
        answer.map_err(Undone::Ever)
    }

    /// Whether the registry signs with `key`, or is reached at it and sends with it.
    ///
    /// Not while it signs any reply with a key that the change may replace. Of several signing
    /// keys of one type it signs with the first the document lists. That can be one the change
    /// leaves alone, and is enough once those it replaces are gone.
    fn uses(
        &self,
        change: &Change,
        key: &HeldKey,
        held: &[HeldKey],
        listed: &ListedKeys,
    ) -> Result<(), Undone> {
        let used = match key.decrypts() {
            true => listed.lists(key.secret()),
            false => {
                let signs = |key: &HeldKey| self.signer.signs_with(key.public());
                let mut old = held.iter().filter(|old| change.may_replace(old));
                signs(key) && !old.any(signs)
                    || self.signer.can_sign()
                        && listed.lists(key.secret())
                        && change.old_signing_keys_are_gone(held)
            }
        };
        if !used {
            return Err(Undone::Yet(format!("{} is not in use", key.id())));
        }
        if key.secret().get_key_type() != KeyType::X25519 {
            // Nothing is sent with a post-quantum key-agreement key.
            return Ok(());
        }
        match listed.sends_with(held) {
            Some(first) if first.public() == key.public() => Ok(()),
            first => Err(Undone::Ever(format!(
                "the registry receives with {}, and sends with {}, which its DID document lists \
                 first",
                key.id(),
                first.map_or("none", HeldKey::id)
            ))),
        }
    }

    /// Destroy the signing keys that retire: they have nothing left to decrypt.
    async fn let_go(&mut self, change: &Change) -> Result<(), Undone> {
        let after = self.kept.without(|key| {
            let held = key.held();
            change.takes_away(held) && !held.decrypts() && held.state() != KeyState::Active
        });
        let Some(listed) = self.document.current().listed() else {
            return Ok(());
        };
        let changed = self.change(after, &listed).await;
        changed.map_err(|e| match e {
            NotTaken::Refused(e) | NotTaken::Failed(e) => Undone::Yet(e),
        })
    }
}

/// Whether the reply signer signs with `key` beside a classical one. A key that
/// decrypts is beside every other anyway.
fn can_be_raised_with(key: &HeldKey) -> bool {
    key.decrypts() || key.secret().get_key_type() == KeyType::MlDsa65
}
