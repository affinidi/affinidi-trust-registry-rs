//! The private keys an identity holds, which can change while it is in use.
//!
//! Clones share one set of keys, and one secrets resolver that every messaging
//! connection of the identity uses. A change reaches the open connections
//! without a reconnect.
//!
//! # What a key may do
//!
//! | State | Signs | Decrypts |
//! |---|---|---|
//! | [`Staged`](KeyState::Staged): held before the DID document lists it | no | yes |
//! | [`Active`](KeyState::Active) | when the document lists it | yes |
//! | [`Retiring`](KeyState::Retiring): kept for messages still on their way | no | yes |
//!
//! Which key-agreement key names the sender of a DIDComm message is not decided
//! here: the messaging SDK takes the first one the document lists and the registry
//! holds, whatever its state.
//!
//! # Changing the keys
//!
//! [`HeldKeys::change`] is the only way, and does all of it or nothing. A key is
//! known by its **public key**: a key and the one that replaces it can have the
//! same id. A change that would leave the identity without a key its DID document
//! promises is refused before anything is touched ([`Listed`]).
//!
//! The connections find a key by its id alone. So two keys can be active only
//! under different ids, and of two others with one id a connection has one.
//!
//! The connections' resolver has the new keys when `change` returns. The signer
//! and the connections take up the rest a moment later;
//! [`HeldKeys::taken_up`] waits for them.
//!
//! Nothing here depends on the rest of the registry.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use affinidi_tdk::secrets_resolver::ThreadedSecretsResolver;
use affinidi_tdk::secrets_resolver::errors::SecretsResolverError;
use affinidi_tdk::secrets_resolver::secrets::{KeyType, Secret};
use tokio::sync::{Mutex, watch};
use tracing::{error, warn};

/// What a held key is used for now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// Held before the DID document lists it: it decrypts, and never signs.
    Staged,
    /// In use.
    Active,
    /// Replaced: it decrypts what was sealed to it before, and never signs.
    Retiring,
}

/// One held key. `Debug` leaves the private key out.
#[derive(Clone)]
pub struct HeldKey {
    secret: Secret,
    public: String,
    state: KeyState,
}

impl HeldKey {
    pub fn new(secret: Secret, state: KeyState) -> Self {
        let public = secret.get_public_multikey().unwrap_or_else(|e| {
            // Only itself is the same key then.
            warn!(
                key = secret.id,
                "the public half of a held key cannot be read: {e}"
            );
            format!("unreadable, held as {}", secret.id)
        });
        Self {
            secret,
            public,
            state,
        }
    }

    pub fn id(&self) -> &str {
        &self.secret.id
    }

    /// The public key as a multikey: what tells this key from any other.
    pub fn public(&self) -> &str {
        &self.public
    }

    pub fn state(&self) -> KeyState {
        self.state
    }

    pub fn secret(&self) -> &Secret {
        &self.secret
    }

    /// Whether it opens messages. Every other key signs.
    pub fn decrypts(&self) -> bool {
        matches!(
            self.secret.get_key_type(),
            KeyType::X25519 | KeyType::MlKem768 | KeyType::MlKem1024 | KeyType::MlKem768X25519
        )
    }

    /// Whether a messaging connection needs it. One that may not sign is not
    /// handed to a connection, which would sign with it.
    fn for_messaging(&self) -> bool {
        self.state == KeyState::Active || self.decrypts()
    }
}

impl std::fmt::Debug for HeldKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldKey")
            .field("id", &self.id())
            .field("public", &self.public)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// What the identity's DID document lists. Only one whose version is proven may
/// allow a key to go.
pub trait Listed: Sync {
    /// Whether the document lists `key` for the use it has, with its public key.
    fn lists(&self, key: &Secret) -> bool;
    /// Whether it may: also when it lists the id with a key that cannot be read.
    fn may_list(&self, key: &Secret) -> bool;
    /// The same for every use a document can list a key for, also one the identity
    /// does not have. A key listed for any is not out of use.
    fn lists_for_any_use(&self, key: &Secret) -> bool {
        self.may_list(key)
    }
    /// Whether it marks `key` as revoked, whichever id it has there. An id alone, or a
    /// key that cannot be read, is no proof.
    fn revokes(&self, _key: &Secret) -> bool {
        false
    }
}

/// Why the keys did not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeError {
    /// It would leave the identity without a key its document lists, or it makes
    /// no sense.
    Refused(String),
    /// The keys could not be handed to the connections. Worth trying again.
    Failed(String),
}

impl std::fmt::Display for ChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(why) => write!(f, "the change of keys is refused: {why}"),
            Self::Failed(why) => write!(f, "the keys could not be changed: {why}"),
        }
    }
}

impl std::error::Error for ChangeError {}

/// The keys of one identity. Clones share them.
#[derive(Clone)]
pub struct HeldKeys {
    current: Arc<watch::Sender<Numbered>>,
    /// The number of the last change each user has taken up.
    users: Arc<watch::Sender<HashMap<u64, u64>>>,
    /// Made when the first connection asks for it. Locked for the whole of a
    /// change, so there is one at a time.
    resolver: Arc<Mutex<Option<ThreadedSecretsResolver>>>,
}

/// The keys, and how many changes led to them.
#[derive(Clone)]
struct Numbered {
    change: u64,
    /// See [`HeldKeys::withdrawn`].
    withdrawn: bool,
    keys: Arc<[HeldKey]>,
}

/// Something that works with the keys and has to act on each change of them,
/// until it is dropped. See [`HeldKeys::taken_up`].
pub struct User {
    id: u64,
    users: Arc<watch::Sender<HashMap<u64, u64>>>,
    changes: watch::Receiver<Numbered>,
    /// The change it is acting on.
    acting_on: u64,
}

impl User {
    /// Wait for the next change. `false` when there will be none.
    pub async fn changed(&mut self) -> bool {
        let changed = self.changes.changed().await.is_ok();
        self.acting_on = self.changes.borrow_and_update().change;
        changed
    }

    /// The change [`changed`](Self::changed) last returned for, or the keys
    /// there were at first, are in use now, and nothing before them.
    pub fn has_taken_up(&self) {
        self.users.send_modify(|users| {
            users.insert(self.id, self.acting_on);
        });
    }
}

impl Drop for User {
    fn drop(&mut self) {
        self.users.send_modify(|users| {
            users.remove(&self.id);
        });
    }
}

impl std::fmt::Debug for HeldKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HeldKeys").field(&self.current()).finish()
    }
}

impl HeldKeys {
    /// Hold `secrets`, all in use.
    pub fn new(secrets: &[Secret]) -> Self {
        let keys = secrets.iter().cloned();
        Self::with_states(
            keys.map(|s| HeldKey::new(s, KeyState::Active))
                .collect::<Vec<_>>(),
        )
    }

    /// Hold `keys` as they were before a restart.
    pub fn with_states(keys: Vec<HeldKey>) -> Self {
        for id in shared_ids(&keys) {
            warn!(
                key = id,
                "the key store holds two active keys with this id. The reply signer and the \
                 mediator connections can use different ones, and no key can be changed until \
                 one of the two is gone"
            );
        }
        Self {
            current: Arc::new(watch::Sender::new(Numbered {
                change: 1,
                withdrawn: false,
                keys: keys.into(),
            })),
            users: Arc::default(),
            resolver: Arc::default(),
        }
    }

    /// Hold `keys`, none of them in use, since those in use were
    /// [given up](Self::give_up) before a restart.
    pub fn after_withdrawal(keys: Vec<HeldKey>) -> Self {
        let keys = Self::with_states(keys);
        keys.current.send_modify(|current| current.withdrawn = true);
        keys
    }

    /// Whether the keys in use were [given up](Self::give_up), and none has come into
    /// use since.
    pub fn withdrawn(&self) -> bool {
        self.current.borrow().withdrawn
    }

    /// Wait until [`withdrawn`](Self::withdrawn) is `withdrawn`.
    pub(crate) async fn until_withdrawn_is(&self, withdrawn: bool) {
        let mut current = self.current.subscribe();
        // Fails only without a sender, and `self` has one.
        let _ = current.wait_for(|now| now.withdrawn == withdrawn).await;
    }

    pub fn current(&self) -> Arc<[HeldKey]> {
        self.current.borrow().keys.clone()
    }

    /// Be told of every change from now on, and be waited for: say with
    /// [`User::has_taken_up`] when the keys there are now are in use, and after
    /// each change.
    pub fn user(&self) -> User {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut changes = self.current.subscribe();
        let acting_on = changes.borrow_and_update().change;
        self.users.send_modify(|users| {
            users.insert(id, 0);
        });
        User {
            id,
            users: self.users.clone(),
            changes,
            acting_on,
        }
    }

    /// Wait until everything that uses the keys uses those held now: the signer,
    /// with the replies it had begun, and every open connection. No answer to
    /// the VTA that a key is loaded, or gone, is true before.
    ///
    /// Waits for as long as one does not. Set a limit.
    pub async fn taken_up(&self) {
        let now = self.current.borrow().change;
        let mut users = self.users.subscribe();
        // Fails only without a sender, and `self` has one.
        let _ = users
            .wait_for(|users| users.values().all(|taken| *taken >= now))
            .await;
    }

    /// The secrets of the active keys.
    pub fn active(&self) -> Vec<Secret> {
        self.current()
            .iter()
            .filter(|key| key.state == KeyState::Active)
            .map(|key| key.secret.clone())
            .collect()
    }

    /// The ids of all keys that decrypt. A TSP connection has to be told: by
    /// itself it tries those the document lists, and deletes a message none of
    /// them opens. All of them, since the document can drop a key before the
    /// registry hears that it retires.
    pub fn decryption_ids(&self) -> Vec<String> {
        let current = self.current();
        let mut ids: Vec<String> = by_id(&current)
            .into_values()
            .filter(|key| key.decrypts())
            .map(|key| key.id().to_string())
            .collect();
        ids.sort();
        ids
    }

    /// The secrets resolver of every messaging connection, which holds the keys
    /// now and after each change.
    ///
    /// # Errors
    /// It does not answer.
    pub async fn resolver(&self) -> Result<ThreadedSecretsResolver, SecretsResolverError> {
        let mut slot = self.resolver.lock().await;
        if let Some(resolver) = &*slot {
            return Ok(resolver.clone());
        }
        let (resolver, _task) = ThreadedSecretsResolver::new(None).await;
        let current = self.current();
        let secrets: Vec<Secret> = by_id(&current)
            .into_values()
            .map(|key| key.secret.clone())
            .collect();
        resolver.try_insert_vec(&secrets).await?;
        *slot = Some(resolver.clone());
        Ok(resolver)
    }

    /// Whether [`change`](Self::change) would accept `after`.
    ///
    /// # Errors
    /// Why not.
    pub fn check(&self, document: &dyn Listed, after: &[HeldKey]) -> Result<(), String> {
        keeps_what_is_needed(&self.current(), after, document)
    }

    /// Hold what `edit` makes of the keys held now. `document` is the one of the
    /// newest proven version: read it just before.
    ///
    /// When it returns, every connection finds the new keys and no longer the ones
    /// that went. Until [`taken_up`](Self::taken_up) returns too, a reply can still
    /// be signed with a key that went, and a TSP connection does not try a new one.
    /// Once a change has begun it is finished, also when the caller stops waiting.
    ///
    /// # Errors
    /// See [`ChangeError`]. The keys held and the signer are then as before. So are
    /// the connections, unless giving them the old keys back failed too, which is
    /// logged as an error.
    pub async fn change(
        &self,
        document: &dyn Listed,
        edit: impl FnOnce(&[HeldKey]) -> Vec<HeldKey>,
    ) -> Result<(), ChangeError> {
        let resolver = self.resolver.clone().lock_owned().await;
        let before = self.current();
        let after = edit(&before);
        keeps_what_is_needed(&before, &after, document).map_err(ChangeError::Refused)?;
        let connected = by_id(&after);
        for key in after.iter().filter(|key| key.decrypts()) {
            if connected.get(key.id()).map(|other| &other.public) != Some(&key.public) {
                warn!(
                    key = key.id(),
                    "another held key has the same id: messages sealed to this one cannot be \
                     opened"
                );
            }
        }
        drop(connected);
        let current = self.current.clone();
        // A task of its own: dropped half-way, the connections would have other
        // keys than the signer.
        let changing = tokio::spawn(async move {
            if let Some(resolver) = &*resolver
                && let Err(e) = load(resolver, &before, &after).await
            {
                if let Err(e) = load(resolver, &after, &before).await {
                    error!(
                        "a change of keys failed, and the keys held before could not be handed \
                         to the connections again: {e}"
                    );
                }
                return Err(ChangeError::Failed(e.to_string()));
            }
            current.send_modify(|current| {
                current.change += 1;
                current.withdrawn &= !any_in_use(&after);
                current.keys = after.into();
            });
            Ok(())
        });
        changing
            .await
            .unwrap_or_else(|e| Err(ChangeError::Failed(e.to_string())))
    }

    /// Hold no key any more: see [`give_up`](Self::give_up).
    pub async fn withdraw(&self) {
        self.give_up(|_| true).await;
    }

    /// Hold the keys `gone` names no more, whatever the document lists: their owner has
    /// said, provably, that they may not be used. [`change`](Self::change) is for
    /// everything else, and refuses to leave the identity without a key it needs.
    ///
    /// When none is left in use, the registry closes the mediator connections it opened
    /// itself, until one is.
    ///
    /// Returns whether every open connection has let go of them.
    pub async fn give_up(&self, gone: impl Fn(&HeldKey) -> bool) -> bool {
        let mut resolver = self.resolver.clone().lock_owned().await;
        let before = self.current();
        let after: Arc<[HeldKey]> = before.iter().filter(|key| !gone(key)).cloned().collect();
        let left = after.clone();
        self.current.send_modify(|current| {
            current.change += 1;
            current.withdrawn = !any_in_use(&left);
            current.keys = left;
        });
        // To its end, also when the caller stops waiting.
        let removing = tokio::spawn(async move {
            if let Some(connected) = &*resolver
                && let Err(e) = load(connected, &before, &after).await
            {
                error!("the keys given up could not be taken from the mediator connections: {e}");
                *resolver = None;
                return false;
            }
            true
        });
        removing.await.unwrap_or_else(|e| {
            error!("taking the keys given up from the mediator connections failed: {e}");
            false
        })
    }
}

fn any_in_use(keys: &[HeldKey]) -> bool {
    keys.iter().any(|key| key.state == KeyState::Active)
}

/// The ids that more than one active key has.
fn shared_ids(keys: &[HeldKey]) -> Vec<&str> {
    let active = keys.iter().filter(|key| key.state == KeyState::Active);
    let mut seen = HashSet::new();
    active
        .map(HeldKey::id)
        .filter(|id| !seen.insert(*id))
        .collect()
}

/// The keys a connection gets. It knows a key by its id alone, so of two keys
/// with the same id it gets one: the active one, else the later.
fn by_id(keys: &[HeldKey]) -> HashMap<&str, &HeldKey> {
    let mut chosen: HashMap<&str, &HeldKey> = HashMap::new();
    for key in keys.iter().filter(|key| key.for_messaging()) {
        let slot = chosen.entry(key.id()).or_insert(key);
        if slot.state != KeyState::Active {
            *slot = key;
        }
    }
    chosen
}

/// Have `resolver`, which holds the keys of `before`, hold those of `after`.
async fn load(
    resolver: &ThreadedSecretsResolver,
    before: &[HeldKey],
    after: &[HeldKey],
) -> Result<(), SecretsResolverError> {
    let (before, after) = (by_id(before), by_id(after));
    // All of them, for the way back from a change that failed half-way.
    let secrets: Vec<Secret> = after.values().map(|key| key.secret.clone()).collect();
    resolver.try_insert_vec(&secrets).await?;
    for id in before.keys().filter(|id| !after.contains_key(*id)) {
        #[cfg(test)]
        if id.ends_with("#cannot-go") {
            return Err(SecretsResolverError::SecretsTaskClosed);
        }
        resolver.try_remove_secret(id).await?;
    }
    Ok(())
}

/// Whether a change from `before` to `after` leaves the identity able to do what
/// its document promises.
///
/// An active key that the document lists goes only when another active one of its
/// type stays that the document lists too. One it does not list promises nothing
/// and can always go, also when the one listed in its place is not held yet: it
/// may have been revoked.
fn keeps_what_is_needed(
    before: &[HeldKey],
    after: &[HeldKey],
    document: &dyn Listed,
) -> Result<(), String> {
    let is_active = |key: &&HeldKey| key.state == KeyState::Active;
    for (i, key) in after.iter().enumerate() {
        let others = &after[..i];
        if others.iter().any(|other| other.public == key.public) {
            return Err(format!("it holds {} twice", key.id()));
        }
    }
    // The connections would have one of them, and the signer perhaps the other.
    if let Some(id) = shared_ids(after).first() {
        return Err(format!("two active keys have the id {id}"));
    }
    let stays: Vec<&HeldKey> = after.iter().filter(is_active).collect();
    for gone in before.iter().filter(is_active) {
        // Under another id it does not answer to the one the document lists.
        let same = |key: &&HeldKey| key.public == gone.public && key.id() == gone.id();
        if stays.iter().any(same) || !document.may_list(&gone.secret) {
            continue;
        }
        let replaces = |key: &&HeldKey| {
            key.secret.get_key_type() == gone.secret.get_key_type() && document.lists(&key.secret)
        };
        if !stays.iter().any(replaces) {
            return Err(format!(
                "without {} the registry holds no other key of its type that its DID document \
                 lists",
                gone.id()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use KeyState::{Active, Retiring, Staged};

    const DID: &str = "did:webvh:QmA:registry.example";

    /// A kind of key: makes one of it, by id and seed.
    type Make = fn(&str, u8) -> Secret;

    /// The kinds an identity needs, one of each and beside it another decrypting
    /// one.
    const KINDS: [(&str, Make); 4] = [
        ("signing", |id, seed| {
            Secret::generate_ed25519(Some(id), Some(&[seed; 32]))
        }),
        ("post-quantum signing", |id, seed| {
            Secret::generate_ml_dsa_65(Some(id), Some(&[seed; 32]))
        }),
        ("key agreement", |id, seed| {
            Secret::generate_x25519(Some(id), Some(&[seed; 32])).unwrap()
        }),
        ("post-quantum key agreement", |id, seed| {
            Secret::generate_ml_kem_1024(Some(id), Some(&[seed; 64]))
        }),
    ];

    fn id(name: &str) -> String {
        format!("{DID}#{name}")
    }

    /// A document that lists these keys.
    struct Lists(Vec<Secret>);

    impl Listed for Lists {
        fn lists(&self, key: &Secret) -> bool {
            let public = |key: &Secret| key.get_public_multikey().unwrap();
            self.0
                .iter()
                .any(|l| l.id == key.id && public(l) == public(key))
        }
        fn may_list(&self, key: &Secret) -> bool {
            self.lists(key)
        }
    }

    /// One key of each kind, named by the kind.
    fn one_of_each() -> Vec<Secret> {
        KINDS
            .iter()
            .map(|(name, make)| make(&id(name), 1))
            .collect()
    }

    fn states(keys: &HeldKeys) -> Vec<(String, KeyState)> {
        let current = keys.current();
        current
            .iter()
            .map(|k| (k.public.clone(), k.state))
            .collect()
    }

    async fn loaded(resolver: &ThreadedSecretsResolver, id: &str) -> Option<String> {
        let secret = resolver.try_get_secret(id).await.unwrap()?;
        Some(secret.get_public_multikey().unwrap())
    }

    /// A key is held beside the old one, used, and takes its place, for each
    /// kind; the connections' resolver follows, and never has a key to sign with
    /// that may not.
    #[tokio::test]
    async fn a_key_replaces_another_in_steps() {
        for (kind, make) in KINDS {
            let all = one_of_each();
            let keys = HeldKeys::new(&all);
            let resolver = keys.resolver().await.unwrap();
            let old = HeldKey::new(make(&id(kind), 1), Active);
            let new = HeldKey::new(make(&id("new"), 2), Staged);
            let decrypts = new.decrypts();
            let both: Vec<Secret> = all.iter().chain([&new.secret]).cloned().collect();

            keys.change(&Lists(all.clone()), |held| {
                held.iter().cloned().chain([new.clone()]).collect()
            })
            .await
            .unwrap();
            assert_eq!(loaded(&resolver, &id("new")).await.is_some(), decrypts);
            assert_eq!(keys.active().len(), all.len(), "{kind}: staged");
            let named = keys.decryption_ids();
            assert_eq!(named.contains(&id("new")), decrypts);
            assert_eq!(named.contains(&id(kind)), decrypts, "active");

            let to = |public: String, state| {
                move |held: &[HeldKey]| -> Vec<HeldKey> {
                    let of = |k: &HeldKey| HeldKey {
                        state: if k.public == public { state } else { k.state },
                        ..k.clone()
                    };
                    held.iter().map(of).collect()
                }
            };
            keys.change(&Lists(both.clone()), to(new.public.clone(), Active))
                .await
                .unwrap();
            assert_eq!(
                loaded(&resolver, &id("new")).await,
                Some(new.public.clone())
            );
            keys.change(&Lists(both.clone()), to(old.public.clone(), Retiring))
                .await
                .unwrap();
            assert_eq!(loaded(&resolver, &id(kind)).await.is_some(), decrypts);
            keys.change(&Lists(both), |held| {
                let stays = held.iter().filter(|k| k.public != old.public);
                stays.cloned().collect()
            })
            .await
            .unwrap();
            assert_eq!(loaded(&resolver, &id(kind)).await, None, "{kind}: gone");
            assert_eq!(keys.active().len(), all.len());
        }
    }

    /// Without the replacement in the document, or without one at all, a key
    /// stays, whatever its kind, and is used as before.
    #[tokio::test]
    async fn the_last_usable_key_of_a_kind_stays() {
        for (kind, make) in KINDS {
            let all = one_of_each();
            let keys = HeldKeys::new(&all);
            let resolver = keys.resolver().await.unwrap();
            let new = HeldKey::new(make(&id("new"), 2), Active);
            let old = HeldKey::new(make(&id(kind), 1), Active);
            let before = states(&keys);
            for replacement in [None, Some(new.clone())] {
                let e = keys
                    .change(&Lists(all.clone()), |held| {
                        let stays = held.iter().filter(|k| k.public != old.public);
                        stays.cloned().chain(replacement).collect()
                    })
                    .await
                    .unwrap_err();
                assert!(matches!(e, ChangeError::Refused(_)), "{kind}: {e}");
                assert_eq!(states(&keys), before);
                assert_eq!(loaded(&resolver, &id(kind)).await, Some(old.public.clone()));
                assert_eq!(loaded(&resolver, &id("new")).await, None);
            }
        }
    }

    /// A replacement with the id of the key it replaces is another key: taking
    /// out the old one leaves it, and taking it out does not pass for the old.
    #[tokio::test]
    async fn a_key_is_known_by_its_public_key_and_not_by_its_id() {
        for (kind, make) in KINDS {
            let mut all = one_of_each();
            let keys = HeldKeys::new(&all);
            let resolver = keys.resolver().await.unwrap();
            let old = HeldKey::new(make(&id(kind), 1), Active);
            let new = HeldKey::new(make(&id(kind), 2), Staged);
            keys.change(&Lists(all.clone()), |held| {
                held.iter().cloned().chain([new.clone()]).collect()
            })
            .await
            .unwrap();
            assert_eq!(loaded(&resolver, &id(kind)).await, Some(old.public.clone()));

            all.retain(|k| k.id != id(kind));
            all.push(new.secret.clone());
            keys.change(&Lists(all.clone()), |held| {
                let stays = held.iter().filter(|k| k.public != old.public);
                let used = |k: &HeldKey| HeldKey {
                    state: Active,
                    ..k.clone()
                };
                stays.map(used).collect()
            })
            .await
            .unwrap();
            assert_eq!(loaded(&resolver, &id(kind)).await, Some(new.public.clone()));
            assert!(
                !states(&keys)
                    .iter()
                    .any(|(public, _)| *public == old.public)
            );

            let e = keys
                .change(&Lists(all), |held| {
                    let stays = held.iter().filter(|k| k.public != new.public);
                    stays.cloned().chain([old.clone()]).collect()
                })
                .await
                .unwrap_err();
            assert!(matches!(e, ChangeError::Refused(_)), "{kind}: {e}");
        }
    }

    /// When the connections cannot be given the keys, nothing has changed.
    #[tokio::test]
    async fn a_change_that_fails_leaves_the_keys_as_they_were() {
        for (kind, make) in KINDS {
            let mut all = one_of_each();
            let keys = HeldKeys::new(&all);
            keys.resolver().await.unwrap().stop().await;
            let before = states(&keys);
            let new = make(&id("new"), 2);
            all.push(new.clone());
            let listed = Lists(all);
            let changed = keys.change(&listed, |held| {
                let stays = held.iter().filter(|k| k.id() != id(kind));
                stays.cloned().chain([HeldKey::new(new, Active)]).collect()
            });
            let e = changed.await.unwrap_err();
            assert!(matches!(e, ChangeError::Failed(_)), "{kind}: {e}");
            assert_eq!(states(&keys), before);
        }
    }

    /// Nor when it fails after the connections have the new keys.
    #[tokio::test]
    async fn a_change_that_fails_half_way_is_taken_back() {
        for (_, make) in KINDS {
            let mut all = one_of_each();
            let (stuck, new) = (make(&id("cannot-go"), 8), make(&id("new"), 9));
            all.push(stuck.clone());
            let keys = HeldKeys::new(&all);
            let resolver = keys.resolver().await.unwrap();
            let before = states(&keys);
            all.push(new.clone());
            let listed = Lists(all);
            let change = keys.change(&listed, |held| {
                let stays = held.iter().filter(|k| k.id() != stuck.id);
                let new = HeldKey::new(new.clone(), Active);
                stays.cloned().chain([new]).collect()
            });
            let failed = change.await;
            assert!(matches!(failed, Err(ChangeError::Failed(_))));
            assert_eq!(states(&keys), before);
            assert!(resolver.try_get_secret(&new.id).await.unwrap().is_none());
            assert!(resolver.try_get_secret(&stuck.id).await.unwrap().is_some());
        }
    }

    /// Whoever asked for a change may stop waiting: signer and connections still
    /// end up with the same keys.
    #[tokio::test]
    async fn a_change_nobody_waits_for_is_finished() {
        let mut all = one_of_each();
        let keys = HeldKeys::new(&all);
        let resolver = keys.resolver().await.unwrap();
        let new = Secret::generate_ed25519(Some(&id("new")), Some(&[9; 32]));
        all.push(new.clone());
        let listed = Lists(all);
        let mut user = keys.user();
        let change = keys.change(&listed, |held| {
            let new = HeldKey::new(new.clone(), Active);
            held.iter().cloned().chain([new]).collect()
        });
        assert!(futures::FutureExt::now_or_never(change).is_none());
        assert!(user.changed().await);
        assert!(resolver.try_get_secret(&new.id).await.unwrap().is_some());
        assert!(keys.current().iter().any(|k| k.id() == new.id));
    }

    /// A key the document no longer lists can go, whatever its kind, also while the
    /// one listed in its place is missing: it may have been revoked. Not when the
    /// document lists its id with a key that cannot be read.
    #[tokio::test]
    async fn a_key_the_document_dropped_can_go_without_a_replacement() {
        struct Unreadable(Lists);
        impl Listed for Unreadable {
            fn lists(&self, key: &Secret) -> bool {
                self.0.lists(key)
            }
            fn may_list(&self, _: &Secret) -> bool {
                true
            }
        }
        for (kind, make) in KINDS {
            let mut all = one_of_each();
            let keys = HeldKeys::new(&all);
            let resolver = keys.resolver().await.unwrap();
            all.retain(|k| k.id != id(kind));
            all.push(make(&id("missing"), 2));
            let without = |held: &[HeldKey]| -> Vec<HeldKey> {
                held.iter()
                    .filter(|k| k.id() != id(kind))
                    .cloned()
                    .collect()
            };
            let unreadable = Unreadable(Lists(all.clone()));
            let refused = keys.change(&unreadable, without).await;
            assert!(matches!(refused, Err(ChangeError::Refused(_))), "{kind}");
            keys.change(&Lists(all), without).await.unwrap();
            assert_eq!(loaded(&resolver, &id(kind)).await, None, "{kind}");
        }
    }

    /// Signer and connections could choose differently among two active keys with
    /// one id, so there are never two, in whatever order they come.
    #[tokio::test]
    async fn two_active_keys_never_have_the_same_id() {
        for (kind, make) in KINDS {
            let all = one_of_each();
            let keys = HeldKeys::new(&all);
            let resolver = keys.resolver().await.unwrap();
            let before = states(&keys);
            let new = HeldKey::new(make(&id(kind), 2), Active);
            let listed = Lists(all);
            for first in [true, false] {
                let change = keys.change(&listed, |held| {
                    let mut held = held.to_vec();
                    held.insert(if first { 0 } else { held.len() }, new.clone());
                    held
                });
                let e = change.await.unwrap_err();
                assert!(matches!(e, ChangeError::Refused(_)), "{kind}: {e}");
                assert_eq!(states(&keys), before);
                assert_ne!(loaded(&resolver, &id(kind)).await, Some(new.public.clone()));
            }
        }
    }

    /// The same key under another id is no longer the one the document lists.
    #[tokio::test]
    async fn a_listed_key_keeps_its_id() {
        for (kind, make) in KINDS {
            let mut all = one_of_each();
            let keys = HeldKeys::new(&all);
            let before = states(&keys);
            let renamed = HeldKey::new(make(&id("renamed"), 1), Active);
            let rename = |held: &[HeldKey]| -> Vec<HeldKey> {
                let others = held.iter().filter(|k| k.id() != id(kind)).cloned();
                others.chain([renamed.clone()]).collect()
            };
            let refused = keys.change(&Lists(all.clone()), rename).await;
            assert!(matches!(refused, Err(ChangeError::Refused(_))), "{kind}");
            assert_eq!(states(&keys), before);
            // Once the document lists it under the new id, it is.
            all.retain(|k| k.id != id(kind));
            all.push(renamed.secret.clone());
            keys.change(&Lists(all), rename).await.unwrap();
        }
    }

    /// A key store can hold two active keys with one id.
    #[test]
    fn active_keys_that_share_an_id_are_found() {
        let key = |name, seed, state| {
            HeldKey::new(
                Secret::generate_ed25519(Some(&id(name)), Some(&[seed; 32])),
                state,
            )
        };
        let keys = [
            key("a", 1, Active),
            key("a", 2, Staged),
            key("b", 3, Active),
            key("b", 4, Active),
        ];
        assert_eq!(shared_ids(&keys), [id("b")]);
        assert!(shared_ids(&keys[..3]).is_empty());
    }

    /// Waiting for a change ends when each user of the keys has taken up that one,
    /// or is gone.
    #[tokio::test]
    async fn a_change_is_taken_up_when_every_user_says_so() {
        use futures::FutureExt;
        let all = one_of_each();
        let keys = HeldKeys::new(&all);
        let (mut signer, connection) = (keys.user(), keys.user());
        assert!(keys.taken_up().now_or_never().is_none(), "none has begun");
        signer.has_taken_up();
        connection.has_taken_up();
        assert!(keys.taken_up().now_or_never().is_some());

        let listed = Lists(all);
        let add = |seed: u8| {
            let name = id(&format!("n{seed}"));
            let new = Secret::generate_ed25519(Some(&name), Some(&[seed; 32]));
            let new = HeldKey::new(new, Staged);
            move |held: &[HeldKey]| -> Vec<HeldKey> { held.iter().cloned().chain([new]).collect() }
        };
        keys.change(&listed, add(7)).await.unwrap();
        assert!(signer.changed().await);
        keys.change(&listed, add(8)).await.unwrap();
        signer.has_taken_up();
        drop(connection);
        assert!(keys.taken_up().now_or_never().is_none(), "the one before");
        assert!(signer.changed().await);
        assert!(keys.taken_up().now_or_never().is_none(), "not yet");
        signer.has_taken_up();
        assert!(keys.taken_up().now_or_never().is_some());
    }

    #[test]
    fn a_private_key_is_never_shown() {
        let secret = Secret::generate_ed25519(Some(&id("a")), Some(&[1; 32]));
        let private = secret.get_private_keymultibase().unwrap();
        let shown = format!("{:?}", HeldKeys::new(&[secret]));
        assert!(shown.contains(&id("a")) && !shown.contains(&private));
    }
}
