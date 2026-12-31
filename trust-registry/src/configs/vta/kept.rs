//! The keys the registry keeps from its VTA, with the state of each, and the
//! offline cache that keeps them over a restart.
//!
//! The file is the [`DidSecretsBundle`] releases before this one wrote, with the
//! keys in use as its `secrets`, and beside them `held`: the version of the
//! release and the keys that only decrypt. An older registry reads the first
//! part and is not given a key it would sign with too early or too late.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde::{Deserialize, Serialize};
use tracing::warn;
use vta_sdk::client::{ContextSecretsRelease, ReleasedKeyState};
use vta_sdk::did_key::secret_from_entry;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};

use crate::held_keys::{HeldKey, KeyState, Listed};

/// A key and its state at the VTA.
#[derive(Clone, Debug)]
pub(crate) struct KeptKey {
    entry: SecretEntry,
    held: HeldKey,
    state: ReleasedKeyState,
    /// A release that lacked it gave another in its place: it only decrypts, until
    /// a later release decides.
    replaced: bool,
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
        })
    }

    /// Changes nothing for one that is not active: it does not sign anyway.
    fn set_replaced(&mut self, replaced: bool) {
        if self.is_active() {
            self.replaced = replaced;
            let state = match replaced {
                true => KeyState::Retiring,
                false => KeyState::Active,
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
        self.is_active() && !self.replaced
    }

    /// Two keys are the same when both the id and the public key are.
    fn same_key(&self, other: &Self) -> bool {
        self.held.public() == other.held.public() && self.held.id() == other.held.id()
    }

    fn same(&self, other: &Self) -> bool {
        self.same_key(other) && self.state == other.state && self.replaced == other.replaced
    }
}

/// The VTA and the context that keys were released for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReleasedBy {
    pub(crate) vta: String,
    pub(crate) context: String,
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
    keys: Vec<KeptKey>,
    /// The public keys that were withdrawn, which are never used again.
    withdrawn: Vec<String>,
    /// Those of them the DID's log marks as revoked.
    revoked: Vec<String>,
}

/// The part of the file beside the [`DidSecretsBundle`].
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Held {
    released_by: Option<ReleasedBy>,
    bundle_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    incomplete: Option<ReleasedBy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    withdrawn: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revoked: Vec<String>,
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
            keys: Vec::new(),
            withdrawn: Vec::new(),
            revoked: Vec::new(),
        }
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
            keys: keys.collect::<Result<_, _>>()?,
            withdrawn: Vec::new(),
            revoked: Vec::new(),
        })
    }

    pub(crate) fn from_json(json: &str) -> Result<Self, String> {
        let file: File = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut kept = Self::of_bundle(&file.bundle, None)?;
        if let Some(held) = file.held {
            kept.by = held.released_by;
            kept.version = held.bundle_version;
            kept.incomplete = held.incomplete;
            kept.withdrawn = held.withdrawn;
            kept.revoked = held.revoked;
            for key in held.keys {
                let state = match key.hold_until {
                    Some(until) => ReleasedKeyState::Retiring {
                        hold_until: UNIX_EPOCH + Duration::from_secs(until),
                    },
                    None if key.replaced => ReleasedKeyState::Active,
                    None => ReleasedKeyState::Staged,
                };
                let mut kept_key = KeptKey::new(key.entry, state)?;
                kept_key.set_replaced(key.replaced);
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
                withdrawn: self.withdrawn.clone(),
                revoked: self.revoked.clone(),
                keys: waiting
                    .iter()
                    .map(|key| Waiting {
                        entry: key.entry.clone(),
                        hold_until: key.hold_until().map(seconds),
                        replaced: key.replaced,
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

    /// None of these keys any more, and never again.
    pub(crate) fn withdraw(&self) -> Self {
        let keys = self.keys.iter().map(|key| key.held.public().to_string());
        let mut withdrawn = self.withdrawn.clone();
        withdrawn.extend(keys);
        Self {
            did: self.did.clone(),
            by: self.by.clone(),
            version: self.version,
            incomplete: self.incomplete.clone(),
            keys: Vec::new(),
            withdrawn,
            revoked: self.revoked.clone(),
        }
    }

    pub(super) fn is_revoked(&self, public: &str) -> bool {
        self.revoked.iter().any(|key| key == public)
    }

    /// These without the keys `gone` names, which are never used again.
    pub(crate) fn revoked(&self, gone: impl Fn(&KeptKey) -> bool) -> Self {
        let mut kept = self.without(|key| gone(key));
        for key in self.keys.iter().filter(|key| gone(key)) {
            kept.withdrawn.push(key.held.public().to_string());
            kept.revoked.push(key.held.public().to_string());
        }
        kept
    }

    /// Whether the keys were withdrawn, and none given since.
    pub(crate) fn is_withdrawn(&self) -> bool {
        self.keys.is_empty() && !self.withdrawn.is_empty()
    }

    /// # Errors
    /// One of `keys` was withdrawn.
    fn refuses(&self, keys: &[KeptKey]) -> Result<(), String> {
        let mut keys = keys.iter();
        match keys.find(|key| self.withdrawn.iter().any(|w| w == key.held.public())) {
            None => Ok(()),
            Some(key) => Err(format!(
                "the VTA gave the key {} again, which it had withdrawn; give the DID new keys",
                key.held.id()
            )),
        }
    }

    /// These, knowing which keys were withdrawn `before`.
    ///
    /// # Errors
    /// One of them was.
    pub(crate) fn not_withdrawn(mut self, before: &Self) -> Result<Self, String> {
        before.refuses(&self.keys)?;
        self.withdrawn = before.withdrawn.clone();
        self.revoked = before.revoked.clone();
        Ok(self)
    }

    /// Whether `by` ever answered `vta/contexts/secrets/2.0` with keys.
    pub(crate) fn sealed_by(&self, by: &ReleasedBy) -> bool {
        self.version_by(by).is_some() || self.incomplete.as_ref() == Some(by)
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
    /// The release is older than the one held, or one of its keys was withdrawn
    /// before or cannot be loaded.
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
        let mut released = loaded(release)?;
        self.refuses(&released)?;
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
        let missing: Vec<KeptKey> = lacking
            .clone()
            .filter(|key| key.is_active() || withdraws(key))
            .filter(|key| document.is_none_or(|d| d.lists_for_any_use(key.held.secret())))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Ok(self.beside(released, missing, by, document));
        }

        // The same private key under another id is not destroyed.
        let gone = lacking.filter(|key| {
            let mut released = released.iter();
            !released.any(|new| new.held.public() == key.held.public())
        });
        let (destroyed, stay): (Vec<_>, Vec<_>) = gone.cloned().partition(withdraws);
        let mut keys = released;
        keys.extend(stay);
        Ok(After {
            kept: Self {
                did: self.did.clone(),
                by: Some(by.clone()),
                version: Some(version),
                incomplete: None,
                keys,
                withdrawn: self.withdrawn.clone(),
                revoked: self.revoked.clone(),
            },
            missing,
            destroyed,
        })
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
        After {
            kept,
            missing,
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

/// What a release makes of the keys held: see [`KeptKeys::after`].
pub(crate) struct After {
    pub(crate) kept: KeptKeys,
    /// Those the release lacks though they are in use.
    pub(crate) missing: Vec<KeptKey>,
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
