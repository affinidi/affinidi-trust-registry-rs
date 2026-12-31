//! The keys the registry keeps from its VTA, with the state of each, and the
//! offline cache that keeps them over a restart.
//!
//! The file is the [`DidSecretsBundle`] releases before this one wrote, with the
//! keys in use as its `secrets`, and beside them `held`: the version of the
//! release and the keys that only decrypt. An older registry reads the first
//! part and is not given a key it would sign with too early or too late.

use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde::{Deserialize, Serialize};
use tracing::warn;
use vta_sdk::client::{ContextSecretsRelease, ReleasedKeyState};
use vta_sdk::did_key::secret_from_entry;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};

use crate::held_keys::{HeldKey, KeyState};

/// A key and its state at the VTA.
#[derive(Clone, Debug)]
pub(crate) struct KeptKey {
    entry: SecretEntry,
    held: HeldKey,
    state: ReleasedKeyState,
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
        })
    }

    pub(crate) fn held(&self) -> &HeldKey {
        &self.held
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

    pub(crate) fn is_active(&self) -> bool {
        self.state == ReleasedKeyState::Active
    }

    fn same(&self, other: &Self) -> bool {
        self.held.public() == other.held.public()
            && self.held.id() == other.held.id()
            && self.state == other.state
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
    /// The `bundleVersion` of the last release; `None` when the keys came
    /// without one (`vta/contexts/secrets/1.0`).
    version: Option<u64>,
    /// Whether that release left out a key that is kept all the same. The next one
    /// is then compared again, also when its version is the same.
    incomplete: bool,
    keys: Vec<KeptKey>,
    /// The public keys that were withdrawn, which are never used again.
    withdrawn: Vec<String>,
}

/// The part of the file beside the [`DidSecretsBundle`].
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Held {
    released_by: Option<ReleasedBy>,
    bundle_version: Option<u64>,
    #[serde(default)]
    incomplete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    withdrawn: Vec<String>,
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
            incomplete: false,
            keys: Vec::new(),
            withdrawn: Vec::new(),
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
            incomplete: false,
            keys: keys.collect::<Result<_, _>>()?,
            withdrawn: Vec::new(),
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
            for key in held.keys {
                let state = match key.hold_until {
                    Some(until) => ReleasedKeyState::Retiring {
                        hold_until: UNIX_EPOCH + Duration::from_secs(until),
                    },
                    None => ReleasedKeyState::Staged,
                };
                kept.keys.push(KeptKey::new(key.entry, state)?);
            }
        }
        Ok(kept)
    }

    pub(crate) fn to_json(&self) -> Result<String, String> {
        let (active, waiting): (Vec<&KeptKey>, Vec<&KeptKey>) =
            self.keys.iter().partition(|key| key.is_active());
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
                incomplete: self.incomplete,
                withdrawn: self.withdrawn.clone(),
                keys: waiting
                    .iter()
                    .map(|key| Waiting {
                        entry: key.entry.clone(),
                        hold_until: key.hold_until().map(seconds),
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
            incomplete: false,
            keys: Vec::new(),
            withdrawn,
        }
    }

    /// Whether the keys were withdrawn, and none given since.
    pub(crate) fn is_withdrawn(&self) -> bool {
        self.keys.is_empty() && !self.withdrawn.is_empty()
    }

    /// These, knowing which keys were withdrawn `before`.
    ///
    /// # Errors
    /// One of them was.
    pub(crate) fn not_withdrawn(mut self, before: &Self) -> Result<Self, String> {
        let mut keys = self.keys.iter();
        if let Some(key) = keys.find(|k| before.withdrawn.iter().any(|w| w == k.held.public())) {
            return Err(format!(
                "the VTA gave the key {} again, which it had withdrawn; give the DID new keys",
                key.held.id()
            ));
        }
        self.withdrawn = before.withdrawn.clone();
        Ok(self)
    }

    /// The secrets of the keys in use.
    pub(crate) fn active(&self) -> Vec<Secret> {
        let active = self.keys.iter().filter(|key| key.is_active());
        active.map(|key| key.held.secret().clone()).collect()
    }

    pub(crate) fn keys(&self) -> &[KeptKey] {
        &self.keys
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

    /// What to keep after `release`, made by `by`, and the keys it leaves out. What
    /// becomes of these is for the caller, who knows the DID document.
    ///
    /// A key is known by its public key: the id of one that went can have been
    /// given to another. Only a release of a higher version than the one loaded
    /// leaves anything out (`vta/contexts/secrets/2.0`, producer item 7): one made
    /// to the holder of record every key it does not have, any other only those held
    /// as active.
    ///
    /// # Errors
    /// A released key cannot be loaded. Going on with the rest would leave the
    /// registry unable to open messages sealed to it. Or it was withdrawn before.
    pub(crate) fn after(
        &self,
        release: &ContextSecretsRelease,
        by: &ReleasedBy,
    ) -> Result<(Self, Vec<KeptKey>), String> {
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
        let released = publics(&keys);
        let newer = self.incomplete
            || self
                .version_by(by)
                .is_none_or(|version| release.bundle_version() > version);
        let mut left_out = Vec::new();
        for key in &self.keys {
            if released.contains(key.held.public()) {
                continue;
            }
            if newer && (key.is_active() || release.shows_holder_of_record()) {
                left_out.push(key.clone());
            } else {
                keys.push(key.clone());
            }
        }
        let after = Self {
            did: self.did.clone(),
            by: Some(by.clone()),
            version: Some(release.bundle_version()),
            incomplete: false,
            keys,
            withdrawn: Vec::new(),
        };
        Ok((after.not_withdrawn(self)?, left_out))
    }

    /// These, and those of the keys the release `left_out` that are kept.
    pub(crate) fn keeping(mut self, left_out: Vec<KeptKey>) -> Self {
        self.incomplete = !left_out.is_empty();
        self.keys.extend(left_out);
        self
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.incomplete
    }

    /// These without the keys `gone` names.
    pub(crate) fn without(&self, gone: impl Fn(&KeptKey) -> bool) -> Self {
        let mut kept = self.clone();
        kept.keys.retain(|key| !gone(key));
        kept
    }
}

fn publics(keys: &[KeptKey]) -> HashSet<String> {
    keys.iter()
        .map(|key| key.held.public().to_string())
        .collect()
}
