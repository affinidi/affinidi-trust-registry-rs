use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::json;
use tokio::time::sleep;

use super::*;
use crate::held_keys::HeldKey;
use crate::held_keys::KeyState::{self, Active, Retiring, Staged};
use crate::own_did::Followed;
use crate::own_did::read::DocumentVersion;

const DID: &str = "did:webvh:QmA:registry.example";
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Its name, whether it decrypts, what the VTA calls it, and how to make one.
type Kind = (&'static str, bool, &'static str, fn(&str, u8) -> Secret);

const KINDS: [Kind; 4] = [
    ("signing", false, "ed25519", |id, seed| {
        Secret::generate_ed25519(Some(id), Some(&[seed; 32]))
    }),
    ("pq-signing", false, "mldsa65", |id, seed| {
        Secret::generate_ml_dsa_65(Some(id), Some(&[seed; 32]))
    }),
    ("agreement", true, "x25519", |id, seed| {
        Secret::generate_x25519(Some(id), Some(&[seed; 32])).unwrap()
    }),
    ("pq-agreement", true, "mlkem1024", |id, seed| {
        Secret::generate_ml_kem_1024(Some(id), Some(&[seed; 64]))
    }),
];

fn make(kind: &str, id: &str, seed: u8) -> Secret {
    let kind = KINDS.iter().find(|k| k.0 == kind).unwrap();
    kind.3(&format!("{DID}#{id}"), seed)
}

/// One of each kind, named by it.
fn one_of_each() -> Vec<Secret> {
    KINDS.iter().map(|k| make(k.0, k.0, 1)).collect()
}

fn public(key: &Secret) -> String {
    key.get_public_multikey().unwrap()
}

/// `all` with `new` in the place of the key called `kind`.
fn replaced(all: &[Secret], kind: &str, new: &Secret) -> Vec<Secret> {
    let id = format!("{DID}#{kind}");
    let of = |key: &Secret| if key.id == id { new } else { key }.clone();
    all.iter().map(of).collect()
}

fn document(keys: &[Secret]) -> Value {
    let decrypts = |key: &Secret| HeldKey::new(key.clone(), Active).decrypts();
    let ids = |of: bool| -> Vec<String> {
        let keys = keys.iter().filter(|key| decrypts(key) == of);
        keys.map(|key| key.id.clone()).collect()
    };
    let methods = keys.iter().map(|key| {
        json!({
            "id": key.id,
            "type": "Multikey",
            "controller": DID,
            "publicKeyMultibase": public(key),
        })
    });
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": DID,
        "verificationMethod": methods.collect::<Vec<_>>(),
        "authentication": ids(false),
        "keyAgreement": ids(true),
    })
}

/// What a VTA releases: `active` and `waiting`, with the date of those that
/// retire.
fn release(
    version: u64,
    active: &[Secret],
    waiting: &[(Secret, Option<SystemTime>)],
) -> ContextSecretsRelease {
    let entry = |key: &Secret, state: &str| {
        let kind = |k: &&Kind| k.3("x", 1).get_key_type() == key.get_key_type();
        json!({
            "keyId": key.id,
            "keyType": KINDS.iter().find(kind).unwrap().2,
            "privateKeyMultibase": key.get_private_keymultibase().unwrap(),
            "state": state,
        })
    };
    let mut secrets: Vec<Value> = active.iter().map(|key| entry(key, "active")).collect();
    for (key, until) in waiting {
        secrets.push(match until {
            None => entry(key, "staged"),
            Some(until) => {
                let mut entry = entry(key, "retiring");
                entry["holdUntil"] = json!(affinidi_time::format_rfc3339_secs(*until).unwrap());
                entry
            }
        });
    }
    let bundle = json!({ "did": DID, "bundleVersion": version, "secrets": secrets });
    ContextSecretsRelease::from_cleartext_for_tests(serde_json::from_value(bundle).unwrap())
        .unwrap()
}

/// Answers what `answer` makes, and counts.
struct Vta {
    asked: Mutex<Vec<Instant>>,
    answer: Box<dyn Fn() -> Result<ContextSecretsRelease, FetchError> + Send + Sync>,
    by: Mutex<ReleasedBy>,
    context_did: Mutex<Result<Option<String>, FetchError>>,
}

#[async_trait]
impl KeySource for Vta {
    fn released_by(&self) -> ReleasedBy {
        self.by.lock().unwrap().clone()
    }

    async fn context_did(&self) -> Result<Option<String>, FetchError> {
        self.context_did.lock().unwrap().clone()
    }

    async fn fetch(&self, did: &str) -> Result<ContextSecretsRelease, FetchError> {
        assert_eq!(did, DID);
        self.asked.lock().unwrap().push(Instant::now());
        (self.answer)()
    }
}

fn by() -> ReleasedBy {
    ReleasedBy {
        vta: "did:web:vta.example".to_string(),
        context: "registry".to_string(),
    }
}

/// Keeps what is saved as the cache writes it.
#[derive(Default)]
struct Store {
    saved: Mutex<Vec<String>>,
    full: AtomicBool,
}

#[async_trait]
impl KeyStore for Store {
    async fn save(&self, keys: &KeptKeys) -> Result<(), String> {
        if self.full.load(Ordering::SeqCst) {
            return Err("no space".to_string());
        }
        self.saved.lock().unwrap().push(keys.to_json().unwrap());
        Ok(())
    }
}

impl Store {
    fn last(&self) -> KeptKeys {
        KeptKeys::from_json(self.saved.lock().unwrap().last().expect("saved")).unwrap()
    }
}

/// A registry that holds `active`, of release 2.
#[derive(Clone)]
struct Registry {
    keys: HeldKeys,
    document: OwnDocument,
    store: Arc<Store>,
    vta: Arc<Vta>,
    health: Arc<RegistryHealth>,
    signer: ReplySigner,
}

impl Registry {
    fn new(
        active: &[Secret],
        fresh: bool,
        answer: impl Fn() -> Result<ContextSecretsRelease, FetchError> + Send + Sync + 'static,
    ) -> (Self, KeyFetch) {
        let none = KeptKeys::none(DID, by());
        let (kept, _) = none.after(&release(2, active, &[]), &by()).unwrap();
        let registry = Self {
            keys: HeldKeys::with_states(kept.held()),
            document: OwnDocument::fixed(Followed::default()),
            store: Arc::default(),
            vta: Arc::new(Vta {
                asked: Mutex::default(),
                answer: Box::new(answer),
                by: Mutex::new(by()),
                context_did: Mutex::new(Ok(Some("not asked for".to_string()))),
            }),
            health: Arc::new(RegistryHealth::new(true)),
            signer: ReplySigner::from_profile(DID, active).unwrap(),
        };
        registry.lists(1, active);
        let fetch = registry.fetch(kept, fresh);
        (registry, fetch)
    }

    fn fetch(&self, kept: KeptKeys, fresh: bool) -> KeyFetch {
        KeyFetch::new(
            self.keys.clone(),
            self.signer.clone(),
            self.document.clone(),
            self.vta.clone(),
            self.store.clone(),
            self.health.clone(),
            kept,
            fresh,
        )
    }

    /// Whether `/health` says so.
    fn reported(&self, what: &str) -> bool {
        self.health.to_json().to_string().contains(what)
    }

    /// As the registry's follower does, tell of each change of the keys which are
    /// still missing.
    fn follow(&self, version: u32, keys: &[Secret]) -> tokio::task::JoinHandle<()> {
        self.lists(version, keys);
        let mut user = self.keys.user();
        user.has_taken_up();
        let (registry, keys) = (self.clone(), keys.to_vec());
        tokio::spawn(async move {
            while user.changed().await {
                registry.lists(version, &keys);
                user.has_taken_up();
            }
        })
    }

    /// Follow a document that lists `keys`.
    fn lists(&self, version: u32, keys: &[Secret]) {
        let held = self.states();
        let missing = keys.iter().filter(|key| {
            let public = public(key);
            !held.iter().any(|(held, _)| *held == public)
        });
        self.document.follow(Followed {
            document: Some(Arc::new(document(keys))),
            version: Some(DocumentVersion {
                number: version,
                id: format!("{version}-Qm"),
            }),
            missing_keys: missing.map(|key| key.id.clone()).collect(),
        });
    }

    fn states(&self) -> Vec<(String, KeyState)> {
        let held = self.keys.current();
        held.iter()
            .map(|k| (k.public().to_string(), k.state()))
            .collect()
    }

    fn state_of(&self, key: &Secret) -> Option<KeyState> {
        let public = public(key);
        let states = self.states();
        states.iter().find(|(k, _)| *k == public).map(|(_, s)| *s)
    }

    fn asked(&self) -> usize {
        self.vta.asked.lock().unwrap().len()
    }
}

fn states_of(kept: &KeptKeys) -> Vec<(String, KeyState)> {
    let held = kept.held();
    held.iter()
        .map(|k| (k.public().to_string(), k.state()))
        .collect()
}

fn in_an_hour() -> SystemTime {
    SystemTime::now() + HOUR
}

/// Whatever its kind, a key the document lists and the registry misses is
/// fetched, saved and held; the replaced one retires. One request does it.
#[tokio::test(start_paused = true)]
async fn a_missing_key_is_fetched_saved_and_used() {
    for (kind, ..) in KINDS {
        let old = one_of_each();
        let new = make(kind, "new", 2);
        let now = replaced(&old, kind, &new);
        let retired = make(kind, kind, 1);
        let released = {
            let (now, retired) = (now.clone(), retired.clone());
            move || Ok(release(3, &now, &[(retired.clone(), Some(in_an_hour()))]))
        };
        let (registry, fetch) = Registry::new(&old, true, released);
        let stop = CancellationToken::new();
        let running = fetch.spawn(stop.clone());
        sleep(HOUR / 2).await;
        assert_eq!(registry.asked(), 0, "{kind}: none is missing");

        registry.follow(2, &now);
        sleep(HOUR * 3 / 4).await;
        assert_eq!(registry.asked(), 1, "{kind}");
        assert_eq!(registry.state_of(&new), Some(Active));
        assert_eq!(registry.state_of(&retired), Some(Retiring));
        // A restart finds the same.
        assert_eq!(states_of(&registry.store.last()), registry.states());
        stop.cancel();
        running.await.unwrap();
    }
}

/// A start on kept keys asks until the VTA has answered once.
#[tokio::test(start_paused = true)]
async fn a_start_on_kept_keys_asks_until_there_is_an_answer() {
    let all = one_of_each();
    let up = Arc::new(AtomicBool::new(false));
    let answer = {
        let (all, up) = (all.clone(), up.clone());
        move || match up.load(Ordering::SeqCst) {
            true => Ok(release(2, &all, &[])),
            false => Err(FetchError::Failed("down".to_string())),
        }
    };
    let (registry, fetch) = Registry::new(&all, false, answer);
    let running = fetch.spawn(CancellationToken::new());
    sleep(Duration::from_secs(1)).await;
    assert_eq!(registry.asked(), 1, "at once");
    sleep(HOUR).await;
    let before = registry.asked();
    assert!(before > 3);
    up.store(true, Ordering::SeqCst);
    sleep(HOUR).await;
    let settled = registry.asked();
    sleep(HOUR * 10).await;
    assert_eq!(registry.asked(), settled + 10, "once an hour");
    running.abort();
}

/// However often the document changes, and whatever it lists, the VTA is asked
/// after a minute, two, four and so on, and then once an hour. The regular
/// requests are among these.
#[tokio::test(start_paused = true)]
async fn a_changing_document_does_not_drive_the_requests() {
    let all = one_of_each();
    let (registry, fetch) = Registry::new(&all, true, || Err(FetchError::Failed("no".into())));
    let running = fetch.spawn(CancellationToken::new());
    for version in 2..122 {
        let other = make("signing", &format!("k{version}"), 9);
        registry.lists(version, &replaced(&all, "signing", &other));
        sleep(Duration::from_secs(300)).await;
    }
    let asked = registry.vta.asked.lock().unwrap().clone();
    // Ten hours.
    assert!((6..=16).contains(&asked.len()), "{}", asked.len());
    for (i, two) in asked.windows(2).enumerate() {
        let least = ASK_AGAIN_FIRST * 2u32.pow(i.min(5) as u32);
        assert!(two[1] - two[0] >= least, "request {i}");
    }
    running.abort();
}

/// Nothing changes, in memory or on disk, for a release that does not fit the
/// document the registry follows, is empty, or lacks a key it cannot do without.
#[tokio::test]
async fn a_release_that_does_not_fit_changes_nothing() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let (registry, mut fetch) = Registry::new(&all, false, || unreachable!());
        let before = registry.states();
        let same_id = make(kind, kind, 2);
        let new_id = make(kind, "new", 2);
        for keys in [
            replaced(&all, kind, &same_id),
            replaced(&all, kind, &new_id),
            Vec::new(),
        ] {
            fetch.take_up(release(3, &keys, &[])).await;
            assert_eq!(registry.states(), before, "{kind}");
        }
        assert!(registry.store.saved.lock().unwrap().is_empty());
        assert!(
            fetch.pending.is_none() && fetch.refresh,
            "another is asked for"
        );

        // Incomplete: the others are taken up, and this one stays.
        let mut incomplete = all.clone();
        incomplete.retain(|key| !key.id.ends_with(&format!("#{kind}")));
        fetch.take_up(release(3, &incomplete, &[])).await;
        let mut now = registry.states();
        let mut before = before;
        now.sort_by(|a, b| a.0.cmp(&b.0));
        before.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(now, before, "{kind}");
    }
}

/// A replacement with the id of the key it replaces is another key.
#[tokio::test]
async fn a_replacement_with_the_same_id_takes_its_place() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
        let (old, new) = (make(kind, kind, 1), make(kind, kind, 2));
        let now = replaced(&all, kind, &new);
        registry.lists(2, &now);
        fetch.take_up(release(3, &now, &[])).await;
        assert_eq!(registry.state_of(&new), Some(Active), "{kind}");
        assert_eq!(registry.state_of(&old), None, "{kind}");
        assert_eq!(states_of(&registry.store.last()), registry.states());
    }
}

/// A key a newer release leaves out is destroyed once the document has dropped
/// it; an older release, of a VTA that was restored, takes nothing away.
#[tokio::test]
async fn only_a_newer_release_takes_a_key_away() {
    for (kind, ..) in KINDS {
        let mut both = one_of_each();
        let second = make(kind, "second", 2);
        both.push(second.clone());
        let only = one_of_each();
        let (registry, mut fetch) = Registry::new(&both, true, || unreachable!());
        registry.lists(2, &only);
        fetch.take_up(release(1, &only, &[])).await;
        assert_eq!(registry.state_of(&second), Some(Active), "{kind}: older");
        fetch.take_up(release(1, &only, &[])).await;
        assert_eq!(registry.state_of(&second), Some(Active), "{kind}: the same");
        fetch.take_up(release(2, &only, &[])).await;
        assert_eq!(registry.state_of(&second), None, "{kind}: newer");
        assert!(
            !states_of(&registry.store.last())
                .iter()
                .any(|k| k.0 == public(&second))
        );
    }
}

/// A key the document still lists is not destroyed because a release leaves it out,
/// also when another of its kind is active. The new one is used, and the VTA is
/// asked until the document drops the old one; a restart in between changes nothing.
#[tokio::test(start_paused = true)]
async fn a_listed_key_a_release_leaves_out_is_kept() {
    for (kind, ..) in KINDS {
        let old = one_of_each();
        let new = make(kind, "new", 2);
        let now = replaced(&old, kind, &new);
        let mut both = old.clone();
        both.push(new.clone());
        let first = make(kind, kind, 1);
        let released = {
            let now = now.clone();
            move || Ok(release(3, &now, &[]))
        };
        let (registry, fetch) = Registry::new(&old, true, released);
        let follower = registry.follow(2, &both);
        let running = fetch.spawn(CancellationToken::new());
        sleep(HOUR * 5).await;
        assert_eq!(registry.state_of(&first), Some(Active), "{kind}");
        assert_eq!(registry.state_of(&new), Some(Active), "{kind}");
        assert!(registry.asked() > 5, "{kind}: it asks again");
        let saved = registry.store.last();
        assert_eq!(states_of(&saved), registry.states());
        running.abort();

        // The start after it still asks, without a missing key.
        let after = registry.fetch(saved, true);
        follower.abort();
        registry.follow(3, &now);
        let running = after.spawn(CancellationToken::new());
        sleep(Duration::from_secs(20)).await;
        assert_eq!(registry.state_of(&first), None, "{kind}");
        let asked = registry.asked();
        sleep(HOUR * 3 / 4).await;
        assert_eq!(registry.asked(), asked, "{kind}: it is settled");
        running.abort();
    }
}

/// What cannot be saved is not used. It is saved later, without another request.
#[tokio::test(start_paused = true)]
async fn a_release_that_cannot_be_saved_waits() {
    let all = one_of_each();
    let new = make("agreement", "new", 2);
    let now = replaced(&all, "agreement", &new);
    let released = {
        let now = now.clone();
        move || Ok(release(3, &now, &[]))
    };
    let (registry, fetch) = Registry::new(&all, true, released);
    registry.store.full.store(true, Ordering::SeqCst);
    registry.follow(2, &now);
    let before = registry.states();
    let running = fetch.spawn(CancellationToken::new());
    sleep(HOUR / 2).await;
    assert_eq!(registry.states(), before);
    registry.store.full.store(false, Ordering::SeqCst);
    sleep(APPLY_AGAIN_MAX * 2).await;
    assert_eq!(registry.state_of(&new), Some(Active));
    assert_eq!(registry.asked(), 1);
    running.abort();
}

/// When the connections do not take the keys, the file goes back too.
#[tokio::test]
async fn a_release_that_cannot_be_loaded_is_taken_out_of_the_file_again() {
    let mut all = one_of_each();
    // The hook of the held keys for a failure half-way.
    all.push(make("agreement", "cannot-go", 7));
    let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
    let _connection = registry.keys.resolver().await.unwrap();
    let before = registry.states();
    let mut now = one_of_each();
    now.push(make("agreement", "new", 2));
    registry.lists(2, &now);
    fetch.take_up(release(3, &now, &[])).await;
    assert_eq!(registry.states(), before);
    assert_eq!(registry.store.saved.lock().unwrap().len(), 2);
    assert_eq!(states_of(&registry.store.last()), before);
    assert!(fetch.pending.is_some());
}

/// A retiring key goes on its date, from the file too.
#[tokio::test]
async fn a_retiring_key_goes_when_its_time_is_over() {
    for (kind, decrypts, ..) in KINDS {
        if !decrypts {
            continue;
        }
        let all = one_of_each();
        let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
        let (old, new) = (make(kind, kind, 1), make(kind, "new", 2));
        let now = replaced(&all, kind, &new);
        registry.lists(2, &now);
        let soon = SystemTime::now() + Duration::from_secs(3);
        fetch
            .take_up(release(3, &now, &[(old.clone(), Some(soon))]))
            .await;
        fetch.drop_expired().await;
        assert_eq!(registry.state_of(&old), Some(Retiring), "{kind}");
        assert!(fetch.until_next_expiry() <= Duration::from_secs(3));
        std::thread::sleep(Duration::from_secs(3));
        fetch.drop_expired().await;
        assert_eq!(registry.state_of(&old), None, "{kind}");
        assert_eq!(states_of(&registry.store.last()), registry.states());
    }
}

/// A staged key decrypts at once and signs only when a later release says so.
#[tokio::test]
async fn a_staged_key_is_held_before_the_document_lists_it() {
    let all = one_of_each();
    let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
    let new = make("signing", "new", 2);
    fetch
        .take_up(release(3, &all, &[(new.clone(), None)]))
        .await;
    assert_eq!(registry.state_of(&new), Some(Staged));
    let now = replaced(&all, "signing", &new);
    registry.lists(2, &now);
    fetch.take_up(release(4, &now, &[])).await;
    assert_eq!(registry.state_of(&new), Some(Active));
}

/// On a withdrawal every key goes, whatever its state and though the document
/// lists it: from memory, from the signer and from the file, which remembers which
/// they were. No other refusal does any of it.
#[tokio::test]
async fn a_withdrawal_destroys_every_key() {
    let all = one_of_each();
    let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
    let waiting = [
        (make("agreement", "old", 5), Some(in_an_hour())),
        (make("signing", "next", 6), None),
    ];
    fetch.take_up(release(3, &all, &waiting)).await;
    let before = registry.states();
    assert_eq!(before.len(), all.len() + 2);
    for other in ["no", "withdrawn", "failedPrecondition"] {
        let other = other.to_string();
        fetch
            .answered(Err(FetchError::Refused(other.clone())))
            .await;
        fetch.answered(Err(FetchError::Failed(other))).await;
        assert_eq!(registry.states(), before);
        assert!(!registry.signer.withdrawn());
    }

    let user = registry.keys.user();
    fetch.pending = Some((release(4, &all, &[]), Instant::now()));
    drop(user);
    fetch.answered(Err(FetchError::Withdrawn)).await;
    assert!(registry.states().is_empty() && registry.keys.withdrawn());
    assert!(registry.signer.withdrawn() && !registry.signer.can_sign());
    assert!(fetch.pending.is_none() && fetch.refresh);
    assert!(registry.reported("keys are withdrawn"));

    let file = registry.store.saved.lock().unwrap().last().unwrap().clone();
    let gone = all.iter().chain(waiting.iter().map(|(key, _)| key));
    for key in gone {
        assert!(!file.contains(&key.get_private_keymultibase().unwrap()));
        assert!(file.contains(&public(key)));
    }
    // One who read the keys before cannot bring them back to the signer.
    registry.signer.hold(&all, None).unwrap();
    assert!(!registry.signer.can_sign());
}

/// A context that did not give the keys is asked for its DID. It speaks for the
/// registry's keys only when that is the registry's.
#[tokio::test]
async fn the_word_of_another_context_counts_only_for_its_own_did() {
    let cases = [
        (Ok(Some(DID.to_string())), true),
        (Ok(Some("did:webvh:QmB:other.example".to_string())), false),
        (Ok(None), false),
        (Err(FetchError::Failed("down".to_string())), false),
        (Err(FetchError::Withdrawn), false),
    ];
    for (context_did, withdrawn) in cases {
        let all = one_of_each();
        let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
        let mut other = by();
        other.context = "another".to_string();
        *registry.vta.by.lock().unwrap() = other;
        *registry.vta.context_did.lock().unwrap() = context_did.clone();
        let before = registry.states();
        fetch.answered(Err(FetchError::Withdrawn)).await;
        assert_eq!(registry.signer.withdrawn(), withdrawn, "{context_did:?}");
        assert!(fetch.refresh, "it is asked again");
        if withdrawn {
            assert!(registry.states().is_empty());
        } else {
            assert_eq!(registry.states(), before, "{context_did:?}");
            assert!(registry.store.saved.lock().unwrap().is_empty());
            assert!(registry.reported("may not be the one of its DID"));
        }
    }
}

/// A withdrawal that cannot be written down counts all the same, and is written
/// down as soon as it can be.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_does_not_wait_for_the_file() {
    let (registry, fetch) = Registry::new(&one_of_each(), true, || Err(FetchError::Withdrawn));
    registry.store.full.store(true, Ordering::SeqCst);
    let running = fetch.spawn(CancellationToken::new());
    // Nothing is missing: the regular request is what finds it out.
    sleep(HOUR + Duration::from_secs(20)).await;
    assert!(registry.states().is_empty());
    assert!(registry.store.saved.lock().unwrap().is_empty());
    registry.store.full.store(false, Ordering::SeqCst);
    sleep(APPLY_AGAIN_MAX * 2).await;
    assert!(registry.store.last().is_withdrawn());
    running.abort();
}

/// The way back is new keys, which the document lists. None of the old ones is
/// taken again, in this process or after a restart.
#[tokio::test(start_paused = true)]
async fn new_keys_bring_the_registry_back_and_old_ones_do_not() {
    let old = one_of_each();
    for (kind, ..) in KINDS {
        let mut new: Vec<Secret> = KINDS.iter().map(|k| make(k.0, "new", 2)).collect();
        for (key, k) in new.iter_mut().zip(KINDS) {
            key.id = format!("{DID}#new-{}", k.0);
        }
        // One of the old ones among them, under another id.
        let mut mixed = new.clone();
        let mut again = make(kind, kind, 1);
        again.id = format!("{DID}#again");
        mixed.push(again);
        let given = Arc::new(Mutex::new(Err(FetchError::Withdrawn)));
        let answer = {
            let given = given.clone();
            move || match &*given.lock().unwrap() {
                Ok((version, keys)) => {
                    let keys: &Vec<Secret> = keys;
                    Ok(release(*version, keys, &[]))
                }
                Err(e) => Err(FetchError::clone(e)),
            }
        };
        let (registry, mut fetch) = Registry::new(&old, true, answer.clone());
        fetch.answered(Err(FetchError::Withdrawn)).await;
        let saved = registry.store.last();
        assert!(saved.is_withdrawn());
        drop(fetch);

        // After a restart.
        let registry = Registry {
            keys: HeldKeys::none_after_withdrawal(),
            ..registry
        };
        let fetch = registry.fetch(saved, false);
        registry.lists(3, &mixed);
        *given.lock().unwrap() = Ok((3, mixed.clone()));
        let running = fetch.spawn(CancellationToken::new());
        sleep(HOUR * 2).await;
        assert!(registry.states().is_empty(), "{kind}");
        assert!(registry.signer.withdrawn(), "{kind}");

        registry.lists(4, &new);
        *given.lock().unwrap() = Ok((4, new.clone()));
        sleep(HOUR + Duration::from_secs(60)).await;
        assert_eq!(registry.states().len(), new.len(), "{kind}");
        assert!(!registry.signer.withdrawn() && !registry.keys.withdrawn());
        assert!(!registry.reported("withdrawn"));
        let saved = registry.store.last();
        assert!(!saved.is_withdrawn());
        // Not forgotten when there are new ones.
        let one = replaced(&new, "none", &new[0]);
        let mut mixed = one;
        mixed.push(make(kind, kind, 1));
        assert!(saved.after(&release(5, &mixed, &[]), &by()).is_err());
        running.abort();
    }
}

/// A `did:scid` release can name its keys with the place the log is read from.
#[test]
fn a_document_is_read_under_the_name_the_vta_uses() {
    let did = "did:scid:vh:1:QmA";
    let with_src = format!("{did}?src=registry.example");
    let document = json!({
        "id": did,
        "keyAgreement": [format!("{did}#a"), "#b"],
        "other": format!("{did}x"),
    });
    let renamed = under(&document, &with_src).into_owned();
    assert_eq!(renamed["id"], json!(with_src));
    assert_eq!(
        renamed["keyAgreement"],
        json!([format!("{with_src}#a"), "#b"])
    );
    assert_eq!(renamed["other"], document["other"]);
    let another = under(&document, "did:scid:vh:1:QmB");
    assert_eq!(*another, document);
}
