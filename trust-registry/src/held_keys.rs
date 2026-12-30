//! The private keys an identity holds, which can change while it is in use.
//!
//! Clones share one set of keys, and one secrets resolver that every messaging
//! connection of the identity uses. A change reaches the open connections
//! without a reconnect.
//!
//! # What a key may do
//!
//! | State | Signs, or names the sender | Decrypts |
//! |---|---|---|
//! | [`Staged`](KeyState::Staged): held before the DID document lists it | no | yes |
//! | [`Active`](KeyState::Active) | when the document lists it | yes |
//! | [`Retiring`](KeyState::Retiring): kept for messages still on their way | no | yes |
//!
//! # Changing the keys
//!
//! [`HeldKeys::change`] is the only way, and does all of it or nothing. A key is
//! known by its **public key**: a key and the one that replaces it can have the
//! same id. A change that would leave the identity without a key its DID document
//! promises is refused before anything is touched ([`Listed`]).
//!
//! Nothing here depends on the rest of the registry.

use std::collections::HashMap;
use std::sync::Arc;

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
pub trait Listed {
    /// Whether the document lists `key` for the use it has, with its public key.
    fn lists(&self, key: &Secret) -> bool;
    /// Whether it lists any key of the type of `key` for that use.
    fn lists_type_of(&self, key: &Secret) -> bool;
}

/// Why the keys did not change. They are as they were before.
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
    current: Arc<watch::Sender<Arc<[HeldKey]>>>,
    /// Made when the first connection asks for it. Locked for the whole of a
    /// change, so there is one at a time.
    resolver: Arc<Mutex<Option<ThreadedSecretsResolver>>>,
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
        Self {
            current: Arc::new(watch::Sender::new(keys.into())),
            resolver: Arc::default(),
        }
    }

    pub fn current(&self) -> Arc<[HeldKey]> {
        self.current.borrow().clone()
    }

    /// Be told of every change from now on.
    pub fn subscribe(&self) -> watch::Receiver<Arc<[HeldKey]>> {
        self.current.subscribe()
    }

    /// The secrets of the active keys.
    pub fn active(&self) -> Vec<Secret> {
        self.current()
            .iter()
            .filter(|key| key.state == KeyState::Active)
            .map(|key| key.secret.clone())
            .collect()
    }

    /// The ids of the keys that decrypt although the document need not list
    /// them. A TSP connection has to be told of these.
    pub fn unlisted_decryption_ids(&self) -> Vec<String> {
        let current = self.current();
        let mut ids: Vec<String> = by_id(&current)
            .into_values()
            .filter(|key| key.state != KeyState::Active)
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

    /// Hold what `edit` makes of the keys held now. `document` is the one of the
    /// newest proven version.
    ///
    /// Done when it returns: the connections have the new keys and no longer the
    /// ones that went. Once it has begun it is finished, also when the caller
    /// stops waiting. Only the ids of those the document need not list
    /// ([`unlisted_decryption_ids`](Self::unlisted_decryption_ids)) reach a TSP
    /// connection a moment later. On an error every key held before is still held and used.
    ///
    /// # Errors
    /// See [`ChangeError`].
    pub async fn change(
        &self,
        document: &dyn Listed,
        edit: impl FnOnce(&[HeldKey]) -> Vec<HeldKey>,
    ) -> Result<(), ChangeError> {
        let resolver = self.resolver.clone().lock_owned().await;
        let before = self.current();
        let after = edit(&before);
        keeps_what_is_needed(&before, &after, document).map_err(ChangeError::Refused)?;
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
            current.send_replace(after.into());
            Ok(())
        });
        changing
            .await
            .unwrap_or_else(|e| Err(ChangeError::Failed(e.to_string())))
    }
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
/// Of each type of which an active key goes, one that the document lists must
/// stay active, unless the document lists none of that type; and so must one key
/// that signs, or decrypts, whatever the type.
fn keeps_what_is_needed(
    before: &[HeldKey],
    after: &[HeldKey],
    document: &dyn Listed,
) -> Result<(), String> {
    for (i, key) in after.iter().enumerate() {
        if after[..i].iter().any(|other| other.public == key.public) {
            return Err(format!("it holds {} twice", key.id()));
        }
    }
    let active = |keys: &[HeldKey]| -> Vec<HeldKey> {
        let keys = keys.iter().filter(|key| key.state == KeyState::Active);
        keys.cloned().collect()
    };
    let stays = active(after);
    let connected = by_id(after);
    let usable: Vec<&HeldKey> = stays
        .iter()
        .filter(|key| document.lists(&key.secret))
        // The connections know one key by an id.
        .filter(|key| connected.get(key.id()).map(|k| &k.public) == Some(&key.public))
        .collect();
    for gone in active(before) {
        if stays.iter().any(|key| key.public == gone.public) {
            continue;
        }
        let of_type = |key: &&&HeldKey| key.secret.get_key_type() == gone.secret.get_key_type();
        let what = if gone.decrypts() { "decrypts" } else { "signs" };
        if document.lists_type_of(&gone.secret) && !usable.iter().any(|key| of_type(&key)) {
            return Err(format!(
                "without {} the registry holds no other key of its type that its DID document \
                 lists",
                gone.id()
            ));
        }
        if !usable.iter().any(|key| key.decrypts() == gone.decrypts()) {
            return Err(format!(
                "without {} the registry holds no key that {what} and that its DID document lists",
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
        fn lists_type_of(&self, key: &Secret) -> bool {
            self.0
                .iter()
                .any(|l| l.get_key_type() == key.get_key_type())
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
            let unlisted = keys.unlisted_decryption_ids();
            assert_eq!(unlisted.contains(&id("new")), decrypts);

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
        let mut changed = keys.subscribe();
        let change = keys.change(&listed, |held| {
            let new = HeldKey::new(new.clone(), Active);
            held.iter().cloned().chain([new]).collect()
        });
        assert!(futures::FutureExt::now_or_never(change).is_none());
        changed.changed().await.unwrap();
        assert!(resolver.try_get_secret(&new.id).await.unwrap().is_some());
        assert!(keys.current().iter().any(|k| k.id() == new.id));
    }

    /// A document that no longer lists a type of key lets the last one go, as
    /// long as another still does its work.
    #[tokio::test]
    async fn a_type_the_document_gave_up_can_go() {
        let all = one_of_each();
        let keys = HeldKeys::new(&all);
        let without = |kind: &str| {
            let kind = id(kind);
            move |held: &[HeldKey]| -> Vec<HeldKey> {
                held.iter().filter(|k| k.id() != kind).cloned().collect()
            }
        };
        let listed = |kind: &str| Lists(all.iter().filter(|k| k.id != id(kind)).cloned().collect());
        for kind in ["post-quantum signing", "key agreement"] {
            keys.change(&listed(kind), without(kind)).await.unwrap();
        }
        // Now each that is left is the last that signs, or decrypts.
        for kind in ["signing", "post-quantum key agreement"] {
            let gone = keys.change(&listed(kind), without(kind)).await;
            assert!(matches!(gone, Err(ChangeError::Refused(_))), "{kind}");
        }
    }

    #[test]
    fn a_private_key_is_never_shown() {
        let secret = Secret::generate_ed25519(Some(&id("a")), Some(&[1; 32]));
        let private = secret.get_private_keymultibase().unwrap();
        let shown = format!("{:?}", HeldKeys::new(&[secret]));
        assert!(shown.contains(&id("a")) && !shown.contains(&private));
    }
}
