//! A change the VTA makes to the registry's keys: its notice
//! (`vta/contexts/secrets/changed/0.2`) and what the registry answers
//! (`vta/contexts/secrets/adopted/0.2`).
//!
//! The VTA publishes a new key only once the registry has proved that it holds it,
//! and removes an old one only once the registry says it has gone over to the new
//! one. A notice brings no key: the registry fetches them, and their states in the
//! release decide. Only a `revoke` takes keys away by itself.
//!
//! This file reads notices and makes answers. When to answer is
//! [`key_fetch`](crate::key_fetch)'s to say.

use std::collections::BTreeSet;
use std::sync::Arc;

use affinidi_data_integrity::signer::Signer as _;
use affinidi_did_common::scid::same_reference;
use affinidi_tdk::secrets_resolver::secrets::{KeyType, Secret};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use trust_tasks_rs::{DynProofVerifier, TrustTask};
use vta_sdk::sealed_transfer::hpke::{MlKem1024Secret, XWingSecret};
use vta_sdk::sealed_transfer::possession::{self, OpeningKey};

use crate::held_keys::HeldKey;
use crate::trust_tasks::proof::verify_proof;

/// The notice. A later version is one more `type`, with a schema of its own.
pub(crate) const CHANGED: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_CHANGED_0_2;
/// The answer.
pub(crate) const ADOPTED: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_2;

/// A notice issued longer ago is not followed: the VTA repeats, as a new document,
/// one it still wants answered.
const MAX_AGE: u64 = 24 * 60 * 60;
/// How far the VTA's clock may be ahead.
const MAX_AHEAD: u64 = 5 * 60;
/// How long after `adoptBefore` an answer is still tried: the VTA takes a late one
/// while the change is open.
const LATE: u64 = 7 * 24 * 60 * 60;

/// Where a change stands, in the order the phases come. `Revoke` is a change of
/// its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Phase {
    Deliver,
    Switch,
    Retire,
    Revoke,
}

impl Phase {
    /// What the registry says when it has done it.
    pub(crate) fn answer(self) -> &'static str {
        match self {
            Self::Deliver => "loaded",
            Self::Switch => "switched",
            Self::Retire => "retired",
            Self::Revoke => "revoked",
        }
    }
}

/// What the VTA asks as proof that a key is held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Challenge {
    /// For a key-agreement key: open this value.
    Sealed {
        key_id: String,
        suite: String,
        enc: String,
        ciphertext: String,
    },
    /// For a signing key: sign this nonce.
    Sign { key_id: String, nonce: String },
}

impl Challenge {
    fn key_id(&self) -> &str {
        match self {
            Self::Sealed { key_id, .. } | Self::Sign { key_id, .. } => key_id,
        }
    }
}

/// What a notice says, once it was held to its schema.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    change_id: String,
    phase: Phase,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    switch: Vec<String>,
    #[serde(default)]
    retire: Vec<String>,
    #[serde(default)]
    revoke: Vec<String>,
    hold_until: Option<String>,
    carried: Option<Vec<String>>,
    #[serde(default)]
    challenges: Vec<Challenge>,
    adopt_before: String,
}

/// The change being followed. It is kept in the offline cache, also when it is
/// done: a notice from before must not undo it after a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Change {
    change_id: String,
    phase: Phase,
    /// The ids of the keys to load, or to use from `switch` on.
    new: Vec<String>,
    /// Those of the keys that retire or are revoked.
    #[serde(default)]
    old: Vec<String>,
    /// The public keys of the signing keys in use when the VTA first said to switch,
    /// without the new ones: the notice does not name those it replaces.
    #[serde(default)]
    replaces: BTreeSet<String>,
    /// Until when the retired ones decrypt (Unix seconds).
    #[serde(default)]
    hold_until: Option<u64>,
    /// The keys that stay in use beside the new ones, in a raise of the DID's
    /// cryptographic posture.
    #[serde(default)]
    carried: Option<Vec<String>>,
    #[serde(default)]
    challenges: Vec<Challenge>,
    issued_at: u64,
    adopt_before: u64,
    /// Nothing more is sent for this phase.
    #[serde(default)]
    settled: bool,
}

/// Why a notice changes nothing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ignored {
    /// It is not shown to be the VTA's, or is about something else.
    NotBelieved(String),
    /// It is the VTA's, and too old to say anything.
    Late(&'static str),
}

/// What an authentic notice asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Notice {
    Follow(Box<Change>),
    /// It cannot be read further. The keys are fetched all the same.
    Unreadable(String),
}

/// Whose notices count, and about what.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Expected<'a> {
    pub(crate) vta: &'a str,
    /// The DID of the registry's credential.
    pub(crate) holder: &'a str,
    pub(crate) context: &'a str,
    pub(crate) did: &'a str,
}

/// Read `document`, given the change followed until now.
///
/// It counts only with a proof of the VTA the registry's credential names, addressed
/// to that credential, about the registry's own DID and context.
pub(crate) async fn read(
    document: Value,
    expected: Expected<'_>,
    followed: Option<&Change>,
    verifier: &Arc<dyn DynProofVerifier>,
    now: u64,
) -> Result<Notice, Ignored> {
    let not_believed = Ignored::NotBelieved;
    let doc: TrustTask<Value> = serde_json::from_value(document)
        .map_err(|e| not_believed(format!("it is no Trust Task document ({e})")))?;
    if doc.type_uri.to_string() != CHANGED {
        return Err(not_believed("it is no notice of changed keys".into()));
    }
    if doc.issuer.as_deref() != Some(expected.vta) {
        return Err(not_believed(format!(
            "it is issued by {:?}, not by the VTA",
            doc.issuer
        )));
    }
    if doc.recipient.as_deref() != Some(expected.holder) {
        return Err(not_believed(format!(
            "it is addressed to {:?}, not to the registry's credential",
            doc.recipient
        )));
    }
    verify_proof(verifier, &doc)
        .await
        .map_err(|e| not_believed(format!("its proof does not verify ({e:?})")))?;
    let payload = &doc.payload;
    let about = payload["did"].as_str().unwrap_or_default();
    if !same_reference(about, expected.did)
        || payload["contextId"].as_str() != Some(expected.context)
    {
        return Err(not_believed(format!(
            "it is about {} in the context {}",
            payload["did"], payload["contextId"]
        )));
    }
    let issued_at = serde_json::to_value(&doc)
        .ok()
        .and_then(|doc| seconds(doc["issuedAt"].as_str()?))
        .ok_or_else(|| not_believed("it does not say when it was issued".into()))?;
    if issued_at > now.saturating_add(MAX_AHEAD) {
        return Err(not_believed("it was issued in the future".into()));
    }
    if issued_at.saturating_add(MAX_AGE) < now {
        return Err(Ignored::Late("it is more than a day old"));
    }

    // The VTA's from here on: whatever it says, the keys are fetched.
    let unreadable = |why: String| Ok(Notice::Unreadable(why));
    if let Err(why) = check_schema(payload) {
        return unreadable(why);
    }
    let notice: Payload = match serde_json::from_value(payload.clone()) {
        Ok(notice) => notice,
        Err(e) => return unreadable(e.to_string()),
    };
    let same = followed.filter(|change| change.change_id == notice.change_id);
    if same.is_some_and(|change| notice.phase < change.phase) {
        return Err(Ignored::Late("the change is past this phase"));
    }
    // One that comes late must not take the place of a newer one, of this change or
    // of another. A revocation is never too late.
    if notice.phase != Phase::Revoke && followed.is_some_and(|c| issued_at < c.issued_at) {
        return Err(Ignored::Late("a newer notice was heard"));
    }
    let Some(adopt_before) = seconds(&notice.adopt_before) else {
        return unreadable("its adoptBefore cannot be read".into());
    };
    let hold_until = notice.hold_until.as_deref().map(seconds);
    if hold_until == Some(None) {
        return unreadable("its holdUntil cannot be read".into());
    }
    if let Err(why) = check_keys(expected.did, &notice) {
        return unreadable(why);
    }
    Ok(Notice::Follow(Box::new(Change {
        change_id: notice.change_id,
        phase: notice.phase,
        new: match notice.switch.is_empty() {
            true => notice.add,
            false => notice.switch,
        },
        old: match notice.phase {
            Phase::Retire => notice.retire,
            Phase::Revoke => notice.revoke,
            Phase::Deliver | Phase::Switch => Vec::new(),
        },
        // Those of the first notice: by the next the registry has gone over.
        replaces: same
            .filter(|change| change.phase == Phase::Switch && notice.phase == Phase::Switch)
            .map(|change| change.replaces.clone())
            .unwrap_or_default(),
        hold_until: hold_until.flatten(),
        carried: notice.carried,
        challenges: notice.challenges,
        issued_at,
        adopt_before,
        settled: false,
    })))
}

/// Unix seconds of an RFC 3339 time.
fn seconds(at: &str) -> Option<u64> {
    let at = affinidi_time::parse_rfc3339(at).ok()?;
    let since = at.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(since.as_secs())
}

/// Hold a notice to the schema this release knows. A newer VTA may send members it
/// does not know: what such a notice asks is not known either, so it gets no answer.
fn check_schema(payload: &Value) -> Result<(), String> {
    let schema = vta_sdk::specs::schema_index::schema_for(CHANGED)
        .ok_or("this build has no schema of the notice")?;
    trust_tasks_rs::validate::against_schema(schema, payload)
        .map_err(|e| format!("it does not match the schema this release knows: {e:?}"))
}

/// The rules the schema cannot state: only keys of `did`, the members of its phase,
/// and one challenge for each key delivered; or, for a raise that adds none, one for
/// a key it keeps.
fn check_keys(did: &str, notice: &Payload) -> Result<(), String> {
    let carried = notice.carried.as_deref().unwrap_or_default();
    let ours = |id: &String| {
        let (of, fragment) = id.split_once('#').unwrap_or((id, ""));
        !fragment.is_empty() && same_reference(of, did)
    };
    let lists = [&notice.add, &notice.switch, &notice.retire, &notice.revoke];
    if !lists.into_iter().flatten().chain(carried).all(ours) {
        return Err("it names a key that is not of the registry's DID".into());
    }
    if notice.hold_until.is_some() != (notice.phase == Phase::Retire) {
        return Err("only a retire notice has holdUntil".into());
    }
    if notice.revoke.is_empty() == (notice.phase == Phase::Revoke) {
        return Err("only a revoke notice names revoked keys".into());
    }
    if notice.phase != Phase::Deliver {
        return Ok(());
    }
    let challenged = notice.challenges.iter().map(Challenge::key_id);
    let named = |id: &str| challenged.clone().filter(|c| same_id(c, id)).count();
    let fits = if notice.add.is_empty() {
        notice.challenges.len() == 1 && carried.iter().any(|id| named(id) == 1)
    } else {
        notice.challenges.len() == notice.add.len() && notice.add.iter().all(|id| named(id) == 1)
    };
    match fits {
        true => Ok(()),
        false => Err("its challenges are not one for each new key".into()),
    }
}

/// Whether two ids name the same method. The DID of one can say where its log is
/// read from (`?src=`).
pub(crate) fn same_id(a: &str, b: &str) -> bool {
    match (a.split_once('#'), b.split_once('#')) {
        (Some((did, a)), Some((other, b))) => a == b && same_reference(did, other),
        _ => a == b,
    }
}

fn names(ids: &[String], key: &HeldKey) -> bool {
    ids.iter().any(|id| same_id(id, key.id()))
}

impl Change {
    pub(crate) fn id(&self) -> &str {
        &self.change_id
    }

    pub(crate) fn phase(&self) -> Phase {
        self.phase
    }

    pub(crate) fn new_ids(&self) -> &[String] {
        &self.new
    }

    pub(crate) fn old_ids(&self) -> &[String] {
        &self.old
    }

    pub(crate) fn hold_until(&self) -> Option<u64> {
        self.hold_until
    }

    pub(crate) fn is_older_than(&self, other: &Self) -> bool {
        self.issued_at < other.issued_at
    }

    /// Whether the DID's cryptographic posture is being raised.
    pub(crate) fn is_a_raise(&self) -> bool {
        self.carried.is_some()
    }

    /// Whether `key` is one to load, or to use.
    pub(crate) fn adds(&self, key: &HeldKey) -> bool {
        names(&self.new, key)
    }

    /// Whether `key` has the id of one that retires or is revoked.
    pub(crate) fn takes_away(&self, key: &HeldKey) -> bool {
        names(&self.old, key)
    }

    /// Whether `key` has the id of one that is revoked, and of no other.
    pub(crate) fn revokes(&self, key: &HeldKey) -> bool {
        self.phase == Phase::Revoke && self.takes_away(key) && !self.adds(key)
    }

    /// The ids of the keys the answer says are held: the new ones, and those of a
    /// raise that stay.
    pub(crate) fn held_ids(&self) -> impl Iterator<Item = &str> {
        let new = self.new.iter().filter(|_| self.phase != Phase::Revoke);
        let carried = self.carried.iter().flatten();
        new.chain(carried).map(String::as_str)
    }

    /// Whether an answer is still owed at `now`.
    pub(crate) fn owes_answer(&self, now: u64) -> bool {
        !self.settled && now <= self.adopt_before.saturating_add(LATE)
    }

    pub(crate) fn is_settled(&self) -> bool {
        self.settled
    }

    pub(crate) fn settle(&mut self) {
        self.settled = true;
    }

    /// Note the signing keys among `held` that a `switch` replaces: those the VTA gave as
    /// active, and not the new ones. Once only. The notice does not name them, so none of a type is
    /// noted when more are in use than there are new ones held.
    pub(crate) fn note_replaced(&mut self, held: &[HeldKey]) {
        use crate::held_keys::KeyState::{Active, Staged};
        if self.phase != Phase::Switch || !self.replaces.is_empty() {
            return;
        }
        // The new key can have the id of the one it replaces.
        let is_new = |key: &HeldKey| {
            let mut held = held.iter();
            self.adds(key) && !held.any(|new| new.id() == key.id() && new.state() == Staged)
        };
        let stays = |key: &HeldKey| names(self.carried.as_deref().unwrap_or_default(), key);
        let kind = |key: &HeldKey| key.secret().get_key_type();
        let goes = |key: &&HeldKey| {
            key.state() == Active && !key.decrypts() && !is_new(key) && !stays(key)
        };
        let replaced: Vec<&HeldKey> = held.iter().filter(goes).collect();
        let new = |key: &&HeldKey| self.adds(key) && (key.state() == Staged || is_new(key));
        let clear = |old: &&&HeldKey| {
            let old_ones = replaced.iter().filter(|key| kind(key) == kind(old));
            let new_ones = held.iter().filter(new).filter(|key| kind(key) == kind(old));
            old_ones.count() <= new_ones.count()
        };
        let replaces = replaced.iter().filter(clear);
        self.replaces = replaces.map(|key| key.public().to_string()).collect();
    }

    /// Whether the VTA has said that `new`, which it released as active and the
    /// document lists, takes the place of the signing key `old`. Then `old` is not
    /// missing in a release that lacks it.
    ///
    /// A finished `retire` says nothing about a later key.
    pub(crate) fn replaces(&self, old: &HeldKey, new: &HeldKey) -> bool {
        let says_so = match self.phase {
            Phase::Switch => self.replaces.contains(old.public()),
            Phase::Retire => !self.settled && self.takes_away(old),
            Phase::Deliver | Phase::Revoke => false,
        };
        says_so
            && !old.decrypts()
            && self.adds(new)
            && new.public() != old.public()
            && new.secret().get_key_type() == old.secret().get_key_type()
    }

    /// The answer that names the release `bundle_digest`, with a proof of every key
    /// the VTA challenged, out of `held`.
    ///
    /// # Errors
    /// A key cannot be proved.
    pub(crate) async fn answer(
        &self,
        did: &str,
        bundle_digest: &str,
        held: &[HeldKey],
    ) -> Result<Value, String> {
        let mut payload = json!({
            "changeId": self.change_id,
            "did": did,
            "phase": self.phase.answer(),
            "bundleDigest": bundle_digest,
        });
        if self.phase != Phase::Deliver {
            return Ok(payload);
        }
        let mut proofs = Vec::with_capacity(self.challenges.len());
        for challenge in &self.challenges {
            let id = challenge.key_id();
            // More than one can have the id: the one that is being added counts.
            let mut keys = held.iter().filter(|key| same_id(key.id(), id));
            let first = keys.next().ok_or_else(|| format!("{id} is not held"))?;
            let staged = |key: &&HeldKey| key.state() == crate::held_keys::KeyState::Staged;
            let key = keys.chain([first]).find(staged).unwrap_or(first);
            proofs.push(self.prove(did, challenge, key).await?);
        }
        payload["proofs"] = proofs.into();
        if self.is_a_raise() {
            payload["raiseReady"] = true.into();
        }
        Ok(payload)
    }

    async fn prove(
        &self,
        did: &str,
        challenge: &Challenge,
        key: &HeldKey,
    ) -> Result<Value, String> {
        let id = challenge.key_id();
        match challenge {
            Challenge::Sign { nonce, .. } if !key.decrypts() => {
                let message = possession::signing_input(&self.change_id, did, id, nonce)
                    .map_err(|e| e.to_string())?;
                let signature = key.secret().sign(&message).await;
                let signature = signature.map_err(|e| format!("{id} does not sign: {e}"))?;
                let signature = affinidi_encoding::encode_base58btc(&signature);
                Ok(json!({ "keyId": id, "signature": signature }))
            }
            Challenge::Sealed {
                suite,
                enc,
                ciphertext,
                ..
            } if key.decrypts() => {
                let value = open(key.secret(), &self.change_id, suite, enc, ciphertext)
                    .map_err(|e| format!("the value sealed to {id} does not open: {e}"))?;
                Ok(json!({ "keyId": id, "value": value }))
            }
            _ => Err(format!("{id} is challenged as a key of another kind")),
        }
    }
}

/// Open a value the VTA sealed to `key`, and write it as the answer has it.
fn open(
    key: &Secret,
    change_id: &str,
    suite: &str,
    enc: &str,
    ciphertext: &str,
) -> Result<String, String> {
    fn exactly<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], String> {
        let bytes = bytes.try_into();
        bytes.map_err(|_| "the private key has an unexpected length".to_string())
    }
    let bytes = key.get_private_bytes();
    let open = |key: OpeningKey<'_>| {
        possession::open_value(&key, change_id, suite, enc, ciphertext)
            .map(|value| URL_SAFE_NO_PAD.encode(value.as_slice()))
            .map_err(|e| e.to_string())
    };
    match key.get_key_type() {
        KeyType::X25519 => open(OpeningKey::X25519(exactly(bytes)?)),
        KeyType::MlKem768X25519 => open(OpeningKey::XWing(&XWingSecret::from_bytes(*exactly(
            bytes,
        )?))),
        KeyType::MlKem1024 => {
            // The VTA releases the expanded key, and the SDK opens only with the seed.
            let seed: &[u8; 64] = bytes.try_into().map_err(|_| {
                "this release cannot prove an ML-KEM-1024 key in its expanded form".to_string()
            })?;
            open(OpeningKey::MlKem1024(&MlKem1024Secret::from_bytes(*seed)))
        }
        _ => Err("nothing can be sealed to a key of this type".to_string()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
