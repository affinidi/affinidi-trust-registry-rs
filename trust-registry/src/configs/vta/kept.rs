//! The keys the registry keeps from its VTA, with the state of each, and the
//! offline cache that keeps them over a restart.
//!
//! The file is the [`DidSecretsBundle`] releases before this one wrote, with the
//! keys in use as its `secrets`, and beside them `held`: the version of the
//! release and the keys that only decrypt. An older registry reads the first
//! part and is not given a key it would sign with too early or too late.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde::{Deserialize, Serialize};
use tracing::warn;
use vta_sdk::client::{ContextSecretsRelease, ReleasedKeyState};
use vta_sdk::did_key::secret_from_entry;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};

use crate::held_keys::{HeldKey, KeyState, Listed};
use crate::key_change::{Change, Phase, same_id};

/// A key and its state at the VTA.
#[derive(Clone, Debug)]
pub(crate) struct KeptKey {
    entry: SecretEntry,
    held: HeldKey,
    state: ReleasedKeyState,
    /// A release that lacked it gave another in its place: it only decrypts, until
    /// a later release decides.
    replaced: bool,
    /// Not used, since the VTA may have withdrawn it, until it releases it again.
    halted: bool,
}

impl KeptKey {
    fn new(entry: SecretEntry, state: ReleasedKeyState) -> Result<Self, String> {
        let secret = secret_from_entry(&entry)
            .map_err(|e| format!("the key {} cannot be loaded: {e}", entry.key_id))?;
        let held = match state {
            ReleasedKeyState::Active => KeyState::Active,
            ReleasedKeyState::Retiring { .. } => KeyState::Retiring,
            // A state this build does not know signs nothing either.
            _ => KeyState::Staged,
        };
        Ok(Self {
            held: HeldKey::new(secret, held),
            entry,
            state,
            replaced: false,
            halted: false,
        })
    }

    /// These change nothing for one that is not active: it does not sign anyway.
    fn set_replaced(&mut self, replaced: bool) {
        self.set(replaced, self.halted);
    }

    fn halt(&mut self) {
        self.set(self.replaced, true);
    }

    fn set(&mut self, replaced: bool, halted: bool) {
        if self.is_active() {
            (self.replaced, self.halted) = (replaced, halted);
            let state = match self.in_use() {
                true => KeyState::Active,
                false => KeyState::Retiring,
            };
            self.held = HeldKey::new(self.held.secret().clone(), state);
        }
    }

    pub(crate) fn held(&self) -> &HeldKey {
        &self.held
    }

    /// As a cache keeps it.
    pub(super) fn to_value(&self) -> Result<serde_json::Value, String> {
        serde_json::to_value(&self.entry).map_err(|e| e.to_string())
    }

    /// Whether it retires and its hold is over.
    pub(crate) fn expired(&self) -> bool {
        !self.state.keep_at(SystemTime::now())
    }

    /// When its hold ends, for a retiring key.
    pub(crate) fn hold_until(&self) -> Option<SystemTime> {
        match self.state {
            ReleasedKeyState::Retiring { hold_until } => Some(hold_until),
            _ => None,
        }
    }

    /// Whether the VTA gave it as active.
    pub(crate) fn is_active(&self) -> bool {
        self.state == ReleasedKeyState::Active
    }

    /// Whether the registry may sign with it.
    fn in_use(&self) -> bool {
        self.is_active() && !self.replaced && !self.halted
    }

    /// Two keys are the same when both the id and the public key are.
    fn same_key(&self, other: &Self) -> bool {
        self.held.public() == other.held.public() && self.held.id() == other.held.id()
    }

    fn same(&self, other: &Self) -> bool {
        self.same_key(other)
            && self.state == other.state
            && self.replaced == other.replaced
            && self.halted == other.halted
    }
}

/// The VTA and the context that keys were released for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReleasedBy {
    pub(crate) vta: String,
    pub(crate) context: String,
}

#[cfg(test)]
impl ReleasedBy {
    pub(crate) fn of(context: &str) -> Self {
        Self {
            vta: "did:web:vta.example".to_string(),
            context: context.to_string(),
        }
    }
}

/// Why a key was given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Why {
    /// The VTA withdrew it. It is taken again only when the VTA releases it later and
    /// the document lists it.
    Withdrawn,
    /// The VTA withdrew it, and not because its context lost the DID. It is never
    /// taken again.
    WithdrawnForGood,
    /// The DID's document marked it as revoked. It is never taken again.
    Revoked,
}

/// A key that was given up, which outlives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct GivenUp {
    public: String,
    why: Why,
}

/// Everything the registry keeps for its DID.
#[derive(Clone, Debug)]
pub(crate) struct KeptKeys {
    did: String,
    /// `None`: a file that does not say.
    by: Option<ReleasedBy>,
    /// The `bundleVersion` of the last release that was complete; `None` when the
    /// keys came without one (`vta/contexts/secrets/1.0`).
    version: Option<u64>,
    /// Who made a release after that one, when it lacked a key still in use.
    incomplete: Option<ReleasedBy>,
    /// Who answered `vta/contexts/secrets/2.0` with a refusal since then.
    refused: Option<ReleasedBy>,
    keys: Vec<KeptKey>,
    given_up: Vec<GivenUp>,
    /// The change of the VTA's last notice.
    change: Option<Change>,
    /// The registry started without keys, though not because they were withdrawn.
    awaited: bool,
}

/// The part of the file beside the [`DidSecretsBundle`].
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Held {
    released_by: Option<ReleasedBy>,
    bundle_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    incomplete: Option<ReleasedBy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refused: Option<ReleasedBy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    given_up: Vec<GivenUp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    change: Option<Change>,
    keys: Vec<Waiting>,
}

/// A key that is not in use for signing.
#[derive(Serialize, Deserialize)]
struct Waiting {
    #[serde(flatten)]
    entry: SecretEntry,
    /// Seconds since 1970, for a retiring key; none for a staged one.
    #[serde(default, rename = "holdUntil", skip_serializing_if = "Option::is_none")]
    hold_until: Option<u64>,
    /// Active at the VTA, as far as the registry knows, and not used to sign.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    replaced: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    halted: bool,
}

#[derive(Serialize, Deserialize)]
struct File {
    #[serde(flatten)]
    bundle: DidSecretsBundle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    held: Option<Held>,
}

impl KeptKeys {
    /// None yet, for `did`, from `by`.
    pub(crate) fn none(did: &str, by: ReleasedBy) -> Self {
        Self {
            did: did.to_string(),
            by: Some(by),
            version: None,
            incomplete: None,
            refused: None,
            keys: Vec::new(),
            given_up: Vec::new(),
            change: None,
            awaited: false,
        }
    }

    /// None yet, for a registry that starts without and asks for them.
    pub(crate) fn awaited(did: &str, by: ReleasedBy) -> Self {
        Self {
            awaited: true,
            ..Self::none(did, by)
        }
    }

    /// Whether `did` never had a key here.
    pub(crate) fn is_awaited(&self) -> bool {
        self.awaited && self.keys.is_empty() && self.given_up.is_empty()
    }

    /// The keys of a `bundle` that says nothing of states: all are active.
    pub(crate) fn of_bundle(
        bundle: &DidSecretsBundle,
        by: Option<ReleasedBy>,
    ) -> Result<Self, String> {
        let keys = bundle.secrets.iter();
        let keys = keys.map(|entry| KeptKey::new(entry.clone(), ReleasedKeyState::Active));
        Ok(Self {
            did: bundle.did.clone(),
            by,
            version: None,
            incomplete: None,
            refused: None,
            keys: keys.collect::<Result<_, _>>()?,
            given_up: Vec::new(),
            change: None,
            awaited: false,
        })
    }

    pub(crate) fn from_json(json: &str) -> Result<Self, String> {
        let file: File = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut kept = Self::of_bundle(&file.bundle, None)?;
        if let Some(held) = file.held {
            kept.by = held.released_by;
            kept.version = held.bundle_version;
            kept.incomplete = held.incomplete;
            kept.refused = held.refused;
            kept.given_up = held.given_up;
            kept.change = held.change;
            for key in held.keys {
                let state = match key.hold_until {
                    Some(until) => ReleasedKeyState::Retiring {
                        hold_until: UNIX_EPOCH + Duration::from_secs(until),
                    },
                    None if key.replaced || key.halted => ReleasedKeyState::Active,
                    None => ReleasedKeyState::Staged,
                };
                let mut kept_key = KeptKey::new(key.entry, state)?;
                kept_key.set(key.replaced, key.halted);
                kept.keys.push(kept_key);
            }
        }
        Ok(kept)
    }

    pub(crate) fn to_json(&self) -> Result<String, String> {
        let (active, waiting): (Vec<&KeptKey>, Vec<&KeptKey>) =
            self.keys.iter().partition(|key| key.in_use());
        let seconds = |at: SystemTime| {
            at.duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        };
        let file = File {
            bundle: DidSecretsBundle {
                did: self.did.clone(),
                secrets: active.iter().map(|key| key.entry.clone()).collect(),
            },
            held: Some(Held {
                released_by: self.by.clone(),
                bundle_version: self.version,
                incomplete: self.incomplete.clone(),
                refused: self.refused.clone(),
                given_up: self.given_up.clone(),
                change: self.change.clone(),
                keys: waiting
                    .iter()
                    .map(|key| Waiting {
                        entry: key.entry.clone(),
                        hold_until: key.hold_until().map(seconds),
                        replaced: key.replaced,
                        halted: key.halted,
                    })
                    .collect(),
            }),
        };
        serde_json::to_string(&file).map_err(|e| e.to_string())
    }

    pub(crate) fn did(&self) -> &str {
        &self.did
    }

    /// The version of the last release `by` made; one of another VTA or context
    /// says nothing about it.
    pub(crate) fn version_by(&self, by: &ReleasedBy) -> Option<u64> {
        self.version.filter(|_| self.by.as_ref() == Some(by))
    }

    /// Whether `by` gave these keys, as far as is on record.
    pub(crate) fn given_by(&self, by: &ReleasedBy) -> bool {
        self.by.as_ref() == Some(by)
    }

    /// The context that gave these keys, as far as is on record.
    pub(crate) fn context(&self) -> Option<&str> {
        self.by.as_ref().map(|by| by.context.as_str())
    }

    /// None of these keys any more, since the VTA withdrew them.
    pub(crate) fn withdraw(&self) -> Self {
        let mut after = self.without(|_| true);
        for key in &self.keys {
            after.give_up(key.held.public(), Why::Withdrawn);
        }
        after
    }

    /// Never take again what the VTA withdrew.
    pub(crate) fn withdrawn_for_good(&self) -> Self {
        let mut after = self.clone();
        for gone in &mut after.given_up {
            if gone.why == Why::Withdrawn {
                gone.why = Why::WithdrawnForGood;
            }
        }
        after
    }

    /// These without those that `document` revokes, which are never taken again.
    pub(crate) fn without_revoked(&self, document: &dyn Listed) -> Self {
        let revoked = |key: &KeptKey| document.revokes(key.held.secret());
        let mut after = self.without(revoked);
        for key in self.keys.iter().filter(|key| revoked(key)) {
            after.give_up(key.held.public(), Why::Revoked);
        }
        after
    }

    /// These without the keys `gone` names, which the VTA has revoked one by one.
    pub(crate) fn revoked_by_the_vta(&self, gone: impl Fn(&KeptKey) -> bool) -> Self {
        let mut after = self.without(&gone);
        for key in self.keys.iter().filter(|key| gone(key)) {
            after.give_up(key.held.public(), Why::WithdrawnForGood);
        }
        after
    }

    fn give_up(&mut self, public: &str, why: Why) {
        match self.given_up.iter_mut().find(|gone| gone.public == public) {
            Some(gone) => gone.why = why,
            None => self.given_up.push(GivenUp {
                public: public.to_string(),
                why,
            }),
        }
    }

    fn why_given_up(&self, public: &str) -> Option<Why> {
        let gone = self.given_up.iter().find(|gone| gone.public == public);
        gone.map(|gone| gone.why)
    }

    /// Whether the DID's document marked the key `public` as revoked.
    pub(super) fn is_revoked(&self, public: &str) -> bool {
        self.why_given_up(public) == Some(Why::Revoked)
    }

    /// Whether the VTA withdrew keys that it may give again.
    pub(crate) fn may_come_back(&self) -> bool {
        self.given_up.iter().any(|gone| gone.why == Why::Withdrawn)
    }

    /// These, none of them in use until the VTA releases it again.
    pub(crate) fn halted(&self) -> Self {
        let mut after = self.clone();
        after.keys.iter_mut().for_each(KeptKey::halt);
        after
    }

    /// Whether no key is in use, since the VTA or the document said that they may not
    /// be, or since the registry's own are [awaited](Self::awaited). Some can still be held.
    pub(crate) fn is_stopped(&self) -> bool {
        let any = self.awaited || !self.keys.is_empty() || !self.given_up.is_empty();
        any && !self.keys.iter().any(KeptKey::in_use)
    }

    /// Whether they are stopped without being known to be withdrawn.
    pub(crate) fn is_halted(&self) -> bool {
        self.is_stopped() && self.keys.iter().any(|key| key.halted)
    }

    /// Whether these are the keys `before` less some that may not be used any more.
    pub(super) fn stops_some_of(&self, before: &Self) -> bool {
        let fewer = self.given_up != before.given_up && self.keys.len() < before.keys.len();
        let stopped = self.is_stopped() && !before.is_stopped();
        (fewer || stopped) && self.keys.iter().all(|key| before.has(key.held.public()))
    }

    /// Take of `released` what may be, and leave the rest out: a key that `document`
    /// revokes, now or before, and one the VTA had withdrawn, unless `document` lists
    /// it.
    fn admit(&mut self, released: &mut Vec<KeptKey>, document: Option<&dyn Listed>) {
        released.retain(|key| {
            let (public, secret) = (key.held.public(), key.held.secret());
            if document.is_some_and(|d| d.revokes(secret)) {
                self.give_up(public, Why::Revoked);
            }
            let revoked = |change: &Change| change.revokes(&key.held);
            let why = match self.why_given_up(public) {
                // Its id is not proof for good: a later key can have it.
                None | Some(Why::Withdrawn) if self.change.as_ref().is_some_and(revoked) => {
                    "the VTA has said that it is revoked"
                }
                None => return true,
                Some(Why::Withdrawn) if document.is_some_and(|d| d.lists(secret)) => return true,
                Some(Why::Withdrawn) => {
                    "the VTA had withdrawn it, and the DID document is not known to list it"
                }
                Some(Why::WithdrawnForGood) => "the VTA had withdrawn it for good",
                Some(Why::Revoked) => "the DID document has marked it as revoked",
            };
            warn!(
                key = key.held.id(),
                public, "a key the VTA released is left out: {why}"
            );
            false
        });
    }

    /// These, less what was given up `before` and may not be taken.
    pub(crate) fn knowing(mut self, before: &Self, document: Option<&dyn Listed>) -> Self {
        let mut keys = std::mem::take(&mut self.keys);
        self.given_up = before.given_up.clone();
        self.change = before.change.clone();
        self.admit(&mut keys, document);
        self.keys = keys;
        self.forget_returned();
        self
    }

    /// Those the VTA withdrew and gave again are not given up any more.
    fn forget_returned(&mut self) {
        let keys = &self.keys;
        let held = |gone: &GivenUp| keys.iter().any(|key| key.held.public() == gone.public);
        self.given_up
            .retain(|gone| gone.why != Why::Withdrawn || !held(gone));
    }

    /// Whether `by` ever answered `vta/contexts/secrets/2.0`.
    pub(crate) fn sealed_by(&self, by: &ReleasedBy) -> bool {
        self.version_by(by).is_some()
            || self.incomplete.as_ref() == Some(by)
            || self.refused.as_ref() == Some(by)
    }

    /// These, when `by` has refused them in an answer to `vta/contexts/secrets/2.0`.
    pub(crate) fn refused_by(mut self, by: &ReleasedBy) -> Self {
        self.refused = Some(by.clone());
        self
    }

    /// The secrets of the keys in use.
    pub(crate) fn active(&self) -> Vec<Secret> {
        let active = self.keys.iter().filter(|key| key.in_use());
        active.map(|key| key.held.secret().clone()).collect()
    }

    pub(crate) fn keys(&self) -> &[KeptKey] {
        &self.keys
    }

    pub(super) fn has(&self, public: &str) -> bool {
        self.keys.iter().any(|key| key.held.public() == public)
    }

    pub(crate) fn held(&self) -> Vec<HeldKey> {
        self.keys.iter().map(|key| key.held.clone()).collect()
    }

    /// Whether nothing would change with `other`.
    pub(crate) fn same(&self, other: &Self) -> bool {
        self.version == other.version
            && self.by == other.by
            && self.incomplete == other.incomplete
            && self.refused == other.refused
            && self.given_up == other.given_up
            && self.keys.len() == other.keys.len()
            && self.keys.iter().zip(&other.keys).all(|(a, b)| a.same(b))
    }

    /// What to keep after `release`, made by `by` (`vta/contexts/secrets/2.0`,
    /// producer item 7). `document`: the DID's, read just now; `None` when it could
    /// not be, and then no key is known to be out of use.
    ///
    /// The release is **incomplete** when it lacks, in every state, a key the
    /// document lists, that is held as active or that it would otherwise withdraw.
    /// Then nothing is destroyed, no key takes another state, and the version is not
    /// recorded. Its active keys are held beside the others, and a missing key only
    /// decrypts when one of them takes its place.
    ///
    /// Otherwise a release of a higher version withdraws what it lacks: one made to
    /// the holder of record every such key, any other only those held as active.
    ///
    /// # Errors
    /// The release is older than the one held, or one of its keys cannot be loaded.
    /// Going on with the rest would leave the registry unable to open messages
    /// sealed to it.
    pub(crate) fn after(
        &self,
        release: &ContextSecretsRelease,
        by: &ReleasedBy,
        document: Option<&dyn Listed>,
    ) -> Result<After, String> {
        let version = release.bundle_version();
        let before = self.version_by(by);
        if let Some(before) = before.filter(|before| version < *before) {
            return Err(format!(
                "the release has version {version}, lower than {before}, that of the keys held. \
                 A VTA restored from a backup gives such a one"
            ));
        }
        let mut before_it = self.clone();
        let mut released = loaded(release)?;
        before_it.admit(&mut released, document);
        for key in &mut released {
            self.hold_as_long_as_said(key);
        }
        // A signing key that retires is of no use, so one that is not held is not taken:
        // it may have been destroyed because it retired.
        released.retain(|key| {
            key.hold_until().is_none()
                || key.held.decrypts()
                || self.keys.iter().any(|held| held.same_key(key))
        });
        let taken = released.clone();
        // One whose date has passed is not taken again, though the VTA still has it.
        released.retain(|key| {
            let over = |d: &dyn Listed| key.expired() && !d.lists_for_any_use(key.held.secret());
            !document.is_some_and(over) || self.keys.iter().any(|held| held.same_key(key))
        });
        let newer = before.is_none_or(|before| version > before);
        let holder = release.shows_holder_of_record();
        let withdraws = |key: &KeptKey| newer && (key.is_active() || holder);

        let lacking = self
            .keys
            .iter()
            .filter(|key| !released.iter().any(|new| new.same_key(key)));
        let mut missing: Vec<KeptKey> = lacking
            .clone()
            .filter(|key| key.is_active() || withdraws(key))
            .filter(|key| document.is_none_or(|d| d.lists_for_any_use(key.held.secret())))
            .cloned()
            .collect();
        let replaced = self.replaced_among(&missing, &released, document);
        missing.retain(|key| !replaced.iter().any(|old| old.same_key(key)));
        if !missing.is_empty() {
            return Ok(before_it.beside(released, missing, by, document));
        }

        // The same private key under another id is not destroyed.
        let gone = lacking.filter(|key| {
            let mut released = released.iter();
            !released.any(|new| new.held.public() == key.held.public())
        });
        let (destroyed, stay): (Vec<_>, Vec<_>) = gone.cloned().partition(withdraws);
        let mut keys = released;
        keys.extend(stay);
        let mut kept = Self {
            did: self.did.clone(),
            by: Some(by.clone()),
            version: Some(version),
            incomplete: None,
            refused: None,
            keys,
            given_up: before_it.given_up,
            change: before_it.change,
            awaited: false,
        };
        kept.forget_returned();
        Ok(After {
            kept,
            released: taken,
            missing,
            replaced,
            destroyed,
        })
    }

    /// The signing keys the VTA gave as active, by public key, less the new ones of
    /// `change`.
    pub(crate) fn signing_beside(&self, change: &Change) -> BTreeSet<String> {
        // The new key can have the id of the one it replaces.
        let is_old = |key: &KeptKey| {
            !change.adds(&key.held)
                || self.keys.iter().any(|other| {
                    other.held.id() == key.held.id()
                        && other.held.public() != key.held.public()
                        && (other.held.state() == KeyState::Staged || key.replaced)
                })
        };
        let signing = self.keys.iter().filter(|key| !key.held.decrypts());
        let old = signing.filter(|key| key.is_active() && is_old(key));
        old.map(|key| key.held.public().to_string()).collect()
    }

    /// Those of the keys `lacking` in a release that the VTA has replaced, by its notice
    /// (`vta/contexts/secrets/2.0`, "A replaced signing key"). The document may go on
    /// listing them for a while.
    ///
    /// The VTA makes one new key for each it replaces, perhaps of another algorithm. A
    /// `switch` does not name the old ones, so when more signing keys are lacking than are
    /// new, it is not known which of them were replaced, and none counts as that. Those that
    /// an earlier release of the same change took away are counted too.
    fn replaced_among(
        &self,
        lacking: &[KeptKey],
        released: &[KeptKey],
        document: Option<&dyn Listed>,
    ) -> Vec<KeptKey> {
        let (Some(change), Some(document)) = (&self.change, document) else {
            return Vec::new();
        };
        let given = |id: &String| {
            released.iter().find(|new| {
                same_id(new.held.id(), id) && new.is_active() && document.lists(new.held.secret())
            })
        };
        let Some(new) = change
            .new_ids()
            .iter()
            .map(given)
            .collect::<Option<Vec<_>>>()
        else {
            return Vec::new();
        };
        let signing = |key: &&KeptKey| !key.held.decrypts();
        let is_held = |new: &&KeptKey| {
            let mut lacking = lacking.iter();
            lacking.any(|old| old.held.public() == new.held.public())
        };
        let new = new.into_iter().filter(signing).filter(|new| !is_held(new));
        let (new, old) = (new.count(), lacking.iter().filter(signing).count());
        let gone = change.signing_keys_gone(|public| {
            let mut there = self.keys.iter().chain(released);
            there.any(|key| key.held.public() == public)
        });
        if new == 0 || change.phase() == Phase::Switch && gone + old > new {
            return Vec::new();
        }
        let replaced = lacking.iter().filter(|old| change.may_replace(&old.held));
        replaced.cloned().collect()
    }

    /// A retiring key is held until the latest date it was given: by this release, one
    /// before it, or the notice.
    fn hold_as_long_as_said(&self, key: &mut KeptKey) {
        let ReleasedKeyState::Retiring { hold_until } = key.state else {
            return;
        };
        let held = self.keys.iter().find(|held| held.same_key(key));
        let change = self.change.as_ref().filter(|c| c.takes_away(&key.held));
        let noticed = change.and_then(Change::hold_until);
        let latest = held
            .and_then(KeptKey::hold_until)
            .into_iter()
            .chain(noticed.map(|until| UNIX_EPOCH + Duration::from_secs(until)))
            .fold(hold_until, SystemTime::max);
        key.state = ReleasedKeyState::Retiring { hold_until: latest };
    }

    pub(crate) fn change(&self) -> Option<&Change> {
        self.change.as_ref()
    }

    /// These, following `change`.
    pub(crate) fn following(&self, change: Change) -> Self {
        Self {
            change: Some(change),
            ..self.clone()
        }
    }

    /// What to keep after an incomplete release by `by`, of the keys `released`,
    /// that lacks those `missing`.
    fn beside(
        &self,
        released: Vec<KeptKey>,
        missing: Vec<KeptKey>,
        by: &ReleasedBy,
        document: Option<&dyn Listed>,
    ) -> After {
        let mut kept = self.clone();
        let taken = released.clone();
        kept.incomplete = Some(by.clone());
        let new: Vec<KeptKey> = released.into_iter().filter(KeptKey::is_active).collect();
        if let Some(document) = document {
            for key in &mut kept.keys {
                let is_missing = missing.iter().any(|missing| missing.same_key(key));
                let replaces = |new: &KeptKey| {
                    let kind = |key: &KeptKey| key.held.secret().get_key_type();
                    // Two keys in use cannot have one id.
                    (is_missing && kind(new) == kind(key)
                        || new.held.id() == key.held.id() && new.held.public() != key.held.public())
                        && document.lists(new.held.secret())
                };
                let replaced = new.iter().any(replaces);
                if is_missing || replaced {
                    key.set_replaced(replaced);
                }
            }
        }
        for new in new {
            let mut held = kept.keys.iter_mut();
            match held.find(|key| key.held.public() == new.held.public()) {
                Some(key) if key.same_key(&new) => *key = new,
                Some(_) => {}
                None => kept.keys.push(new),
            }
        }
        kept.forget_returned();
        After {
            kept,
            released: taken,
            missing,
            replaced: Vec::new(),
            destroyed: Vec::new(),
        }
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.incomplete.is_some()
    }

    /// These without the keys `gone` names.
    pub(crate) fn without(&self, gone: impl Fn(&KeptKey) -> bool) -> Self {
        let mut kept = self.clone();
        kept.keys.retain(|key| !gone(key));
        kept
    }
}

impl After {
    /// The replaced keys that leave no key of their algorithm in use.
    pub(crate) fn last_of_their_type(&self) -> Vec<&KeptKey> {
        let kind = |key: &KeptKey| key.held.secret().get_key_type();
        let keys = &self.kept.keys;
        let stays = |old: &KeptKey| {
            keys.iter()
                .any(|key| key.in_use() && kind(key) == kind(old))
        };
        self.replaced.iter().filter(|old| !stays(old)).collect()
    }
}

/// What a release makes of the keys held: see [`KeptKeys::after`].
pub(crate) struct After {
    pub(crate) kept: KeptKeys,
    /// The keys of the release, less those left out.
    pub(crate) released: Vec<KeptKey>,
    /// Those the release lacks though they are in use.
    pub(crate) missing: Vec<KeptKey>,
    /// Those it lacks because the VTA has replaced them, though the document lists them.
    pub(crate) replaced: Vec<KeptKey>,
    /// Those that go.
    pub(crate) destroyed: Vec<KeptKey>,
}

/// The keys of `release`, less those of a type this registry does not know.
fn loaded(release: &ContextSecretsRelease) -> Result<Vec<KeptKey>, String> {
    let mut keys = Vec::new();
    for key in release.keys() {
        let Some(key_type) = key.sdk_key_type() else {
            warn!(
                key = key.key_id(),
                "the VTA released a key of a type this registry does not know; it is left out"
            );
            continue;
        };
        let entry = SecretEntry {
            key_id: key.key_id().to_string(),
            key_type,
            private_key_multibase: key.private_key_multibase().to_string(),
        };
        keys.push(KeptKey::new(entry, key.state())?);
    }
    Ok(keys)
}
