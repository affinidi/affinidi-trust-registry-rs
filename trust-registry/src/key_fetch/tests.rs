use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use tokio::time::sleep;

use super::*;
use crate::held_keys::HeldKey;
use crate::held_keys::KeyState::{self, Active, Retiring, Staged};
use crate::key_change::tests::{CONTEXT, HOLDER, vta_did};
use crate::own_did::Followed;
use crate::own_did::read::DocumentVersion;

mod notices;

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

/// The same, with `revoked` marked as that; those not among `keys` are no longer
/// named by a relationship.
fn document_revoking(keys: &[Secret], revoked: &[Secret]) -> Value {
    let mut document = document(keys);
    let methods = document["verificationMethod"].as_array_mut().unwrap();
    for key in revoked {
        methods.retain(|method| method["id"] != json!(key.id));
        methods.push(json!({
            "id": key.id,
            "type": "Multikey",
            "controller": DID,
            "publicKeyMultibase": public(key),
            "revoked": "2026-01-01T00:00:00Z",
        }));
    }
    document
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
    /// Where it sends its notices.
    heard: Mutex<Option<mpsc::Sender<Value>>>,
    /// How often it was listened to, and after what time each connection ends.
    listened: AtomicUsize,
    ends_after: Mutex<Option<Duration>>,
    /// It has no mediator, or takes no answers.
    not_served: AtomicBool,
    /// The answers it got, and what it says to the next.
    answers: Mutex<Vec<Value>>,
    says: Mutex<Result<Answered, String>>,
}

#[async_trait]
impl KeySource for Vta {
    fn released_by(&self) -> ReleasedBy {
        self.by.lock().unwrap().clone()
    }

    async fn context_did(&self) -> Result<Option<String>, FetchError> {
        self.context_did.lock().unwrap().clone()
    }

    fn holder(&self) -> String {
        HOLDER.to_string()
    }

    async fn listen(&self, heard: mpsc::Sender<Value>) -> Result<Listened, String> {
        *self.heard.lock().unwrap() = Some(heard.clone());
        self.listened.fetch_add(1, Ordering::SeqCst);
        if self.not_served.load(Ordering::SeqCst) {
            return Ok(Listened::NotServed);
        }
        let ends_after = *self.ends_after.lock().unwrap();
        if let Some(ends_after) = ends_after {
            sleep(ends_after).await;
            return Err("the mediator closed it".to_string());
        }
        heard.closed().await;
        Ok(Listened::GaveWay)
    }

    async fn answer(&self, payload: Value) -> Result<Answered, String> {
        self.answers.lock().unwrap().push(payload);
        self.says.lock().unwrap().clone()
    }

    async fn fetch(&self, did: &str) -> Result<ContextSecretsRelease, FetchError> {
        assert_eq!(did, DID);
        self.asked.lock().unwrap().push(Instant::now());
        (self.answer)()
    }
}

fn by() -> ReleasedBy {
    ReleasedBy {
        vta: vta_did(),
        context: CONTEXT.to_string(),
    }
}

/// Keeps what is saved as the cache writes it.
struct Store {
    saved: Mutex<Vec<String>>,
    full: AtomicBool,
    /// How many more times it can be written.
    room: AtomicUsize,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            saved: Mutex::default(),
            full: AtomicBool::new(false),
            room: AtomicUsize::new(usize::MAX),
        }
    }
}

#[async_trait]
impl KeyStore for Store {
    async fn save(&self, keys: &KeptKeys) -> Result<(), String> {
        if self.full.load(Ordering::SeqCst) {
            return Err("no space".to_string());
        }
        let room = self.room.load(Ordering::SeqCst);
        if room == 0 {
            return Err("no space".to_string());
        }
        if room < usize::MAX {
            self.room.store(room - 1, Ordering::SeqCst);
        }
        self.saved.lock().unwrap().push(keys.to_json().unwrap());
        Ok(())
    }
}

impl Store {
    fn full_after(&self, times: usize) {
        self.room.store(times, Ordering::SeqCst);
    }

    fn last(&self) -> KeptKeys {
        KeptKeys::from_json(self.saved.lock().unwrap().last().expect("saved")).unwrap()
    }
}

/// A registry that holds `active`, of release 2.
#[derive(Clone)]
struct Registry {
    keys: HeldKeys,
    document: OwnDocument,
    /// What is published, when it is not what `document` has.
    published: Arc<Mutex<Option<Published>>>,
    store: Arc<Store>,
    vta: Arc<Vta>,
    health: Arc<RegistryHealth>,
    signer: ReplySigner,
    /// The posture its document declares.
    declares: Arc<Mutex<Option<&'static str>>>,
}

/// A version and its keys; `None`: it cannot be read.
type Published = Option<(u32, Vec<Secret>)>;

impl Registry {
    fn new(
        active: &[Secret],
        fresh: bool,
        answer: impl Fn() -> Result<ContextSecretsRelease, FetchError> + Send + Sync + 'static,
    ) -> (Self, KeyFetch) {
        let none = KeptKeys::none(DID, by());
        let release = release(2, active, &[]);
        let kept = none.after(&release, &by(), None).unwrap().kept;
        let registry = Self {
            keys: HeldKeys::with_states(kept.held()),
            document: OwnDocument::fixed(Followed::default()),
            published: Arc::default(),
            store: Arc::default(),
            vta: Arc::new(Vta {
                asked: Mutex::default(),
                answer: Box::new(answer),
                by: Mutex::new(by()),
                context_did: Mutex::new(Ok(Some("not asked for".to_string()))),
                heard: Mutex::default(),
                listened: AtomicUsize::new(0),
                ends_after: Mutex::default(),
                not_served: AtomicBool::default(),
                answers: Mutex::default(),
                says: Mutex::new(Ok(Answered::Recorded)),
            }),
            health: Arc::new(RegistryHealth::new(true)),
            signer: ReplySigner::from_profile(DID, active).unwrap(),
            declares: Arc::default(),
        };
        registry.lists(1, active);
        let reader = registry.clone();
        registry.document.answer(move || {
            let published = reader.published.lock().unwrap().clone();
            match published {
                None => {}
                Some(Some((version, keys))) => reader.lists(version, &keys),
                Some(None) => return Err("unreachable".to_string()),
            }
            Ok(())
        });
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
        self.revokes(version, keys, &[]);
    }

    /// Follow a document that lists `keys`, and has `revoked` marked as that.
    fn revokes(&self, version: u32, keys: &[Secret], revoked: &[Secret]) {
        let held = self.states();
        let is_revoked = |key: &Secret| revoked.iter().any(|r| r.id == key.id);
        let missing = keys.iter().filter(|key| !is_revoked(key)).filter(|key| {
            let public = public(key);
            !held.iter().any(|(held, _)| *held == public)
        });
        let mut document = document_revoking(keys, revoked);
        if let Some(posture) = *self.declares.lock().unwrap() {
            document["cryptoPosture"] = json!(posture);
            document["keyRoles"] = json!({
                "operational": document["authentication"],
                "messaging": document["keyAgreement"],
            });
        }
        self.document.follow(Followed {
            document: Some(Arc::new(document)),
            version: Some(DocumentVersion {
                number: version,
                id: format!("{version}-Qm"),
            }),
            missing_keys: missing.map(|key| key.id.clone()).collect(),
        });
    }

    fn states(&self) -> Vec<(String, KeyState)> {
        states_in(&self.keys.current())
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

/// By public key: the file has another order.
fn states_in(held: &[HeldKey]) -> Vec<(String, KeyState)> {
    let states = held.iter().map(|k| (k.public().to_string(), k.state()));
    let mut states: Vec<_> = states.collect();
    states.sort_by(|a, b| a.0.cmp(&b.0));
    states
}

fn states_of(kept: &KeptKeys) -> Vec<(String, KeyState)> {
    states_in(&kept.held())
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
        assert_eq!(registry.states(), before, "{kind}");
        assert!(fetch.refresh, "{kind}: it asks again");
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
/// it. An older one, of a VTA that was restored, is not used at all: it could bring
/// back a key that went.
#[tokio::test]
async fn only_a_newer_release_takes_a_key_away() {
    for (kind, ..) in KINDS {
        let mut both = one_of_each();
        let second = make(kind, "second", 2);
        both.push(second.clone());
        let only = one_of_each();
        let (registry, mut fetch) = Registry::new(&both, true, || unreachable!());
        registry.lists(2, &only);
        let third = make("agreement", "third", 3);
        let waiting = [(third.clone(), Some(in_an_hour()))];
        fetch.take_up(release(1, &only, &waiting)).await;
        assert_eq!(registry.state_of(&second), Some(Active), "{kind}: older");
        assert_eq!(registry.state_of(&third), None, "{kind}: older");
        assert!(registry.store.saved.lock().unwrap().is_empty(), "{kind}");
        fetch.take_up(release(2, &only, &[])).await;
        assert_eq!(registry.state_of(&second), Some(Active), "{kind}: the same");
        fetch.take_up(release(3, &only, &[])).await;
        assert_eq!(registry.state_of(&second), None, "{kind}: newer");
        assert!(
            !states_of(&registry.store.last())
                .iter()
                .any(|k| k.0 == public(&second))
        );
    }
}

/// A key the document still lists is not destroyed because a release leaves it out,
/// also when another of its kind is active. The new one is used in its place, and the
/// VTA is asked until the document drops the old one; a restart in between changes
/// nothing.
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
        assert_eq!(registry.state_of(&first), Some(Retiring), "{kind}");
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
    assert_eq!(registry.asked(), 1);
    // After an hour the VTA is asked for what it has then.
    sleep(HOUR).await;
    assert_eq!(registry.asked(), 2);
    registry.store.full.store(false, Ordering::SeqCst);
    sleep(APPLY_AGAIN_MAX * 2).await;
    assert_eq!(registry.state_of(&new), Some(Active));
    assert_eq!(registry.asked(), 2);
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
        // A VTA that has it still does not bring it back.
        fetch
            .take_up(release(3, &now, &[(old.clone(), Some(soon))]))
            .await;
        assert_eq!(registry.state_of(&old), None, "{kind}: again");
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

/// The usual order of a change: the new key is staged, the document goes over to it,
/// the VTA releases it as active and the old one as retiring, and that one goes on its
/// date. The registry finds out by itself, whatever the VTA does first.
#[tokio::test(start_paused = true)]
async fn a_key_released_ahead_of_a_change_comes_into_use() {
    for (kind, ..) in KINDS {
        // The clock is real, and waiting for it takes time: one is enough.
        let hold = if kind == "agreement" {
            Duration::from_secs(10)
        } else {
            HOUR
        };
        let old = one_of_each();
        let (first, new) = (make(kind, kind, 1), make(kind, "new", 2));
        let now = replaced(&old, kind, &new);
        let switched = Arc::new(AtomicBool::new(false));
        let released = {
            let (old, now, first) = (old.clone(), now.clone(), first.clone());
            let (new, switched) = (new.clone(), switched.clone());
            // It names one date, however often it is asked.
            let ends = std::sync::OnceLock::new();
            move || {
                Ok(match switched.load(Ordering::SeqCst) {
                    false => release(3, &old, &[(new.clone(), None)]),
                    true => {
                        let ends = *ends.get_or_init(|| SystemTime::now() + hold);
                        release(4, &now, &[(first.clone(), Some(ends))])
                    }
                })
            }
        };
        let (registry, fetch) = Registry::new(&old, false, released);
        let running = fetch.spawn(CancellationToken::new());
        sleep(HOUR).await;
        assert_eq!(registry.state_of(&new), Some(Staged), "{kind}");
        assert_eq!(registry.state_of(&first), Some(Active), "{kind}");
        assert_eq!(registry.asked(), 1, "{kind}: nothing to ask for");

        registry.follow(2, &now);
        sleep(HOUR).await;
        assert_eq!(registry.state_of(&new), Some(Staged), "{kind}: not yet");
        // Without another key of its kind it does not wait an hour for the next.
        switched.store(true, Ordering::SeqCst);
        let step = Duration::from_secs(5);
        let until = tokio::time::Instant::now() + ASK_AGAIN_URGENT;
        while registry.state_of(&new) != Some(Active) && tokio::time::Instant::now() < until {
            sleep(step).await;
        }
        assert_eq!(registry.state_of(&new), Some(Active), "{kind}");
        assert_eq!(registry.state_of(&first), Some(Retiring), "{kind}");
        assert_eq!(states_of(&registry.store.last()), registry.states());

        if hold < HOUR {
            std::thread::sleep(hold + Duration::from_secs(1));
            sleep(HOUR * 2).await;
            assert_eq!(registry.state_of(&first), None, "{kind}");
        }
        let asked = registry.asked();
        sleep(HOUR * 2).await;
        let regular = asked + 2;
        assert_eq!(registry.asked(), regular, "{kind}: it is settled");
        running.abort();
    }
}

/// An incomplete release destroys nothing, changes the state of no key and does not
/// count as loaded: not for a key that is listed no more, nor one that waits, nor
/// one whose time runs. Its active keys are used.
#[tokio::test]
async fn an_incomplete_release_takes_nothing_away() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let mut before = all.clone();
        let unlisted = make("agreement", "unlisted", 5);
        before.push(unlisted.clone());
        let (registry, mut fetch) = Registry::new(&before, true, || unreachable!());
        let (waits, hold) = (make(kind, "waits", 6), make("agreement", "hold", 7));
        let waiting = [(waits.clone(), None), (hold.clone(), Some(in_an_hour()))];
        fetch.take_up(release(3, &before, &waiting)).await;
        registry.lists(2, &all);
        let held = registry.states();

        // Without the key of this kind, and with one of another as retiring.
        let other = if kind == "signing" {
            "pq-signing"
        } else {
            "signing"
        };
        let retires = make(other, other, 1);
        let mut fewer = all.clone();
        fewer.retain(|key| key.id != make(kind, kind, 1).id && key.id != retires.id);
        for version in [4, 5] {
            let waiting = [(retires.clone(), Some(in_an_hour()))];
            fetch.take_up(release(version, &fewer, &waiting)).await;
            assert_eq!(registry.states(), held, "{kind}");
            assert!(fetch.refresh);
            assert_eq!(fetch.kept.version_by(&by()), Some(3), "{kind}");
        }

        // Nor does an older one, which has them all.
        fetch.take_up(release(2, &all, &[])).await;
        assert_eq!(registry.states(), held, "{kind}");

        // One that takes its place is used, and the missing one only decrypts.
        let new = make(kind, "new", 2);
        let mut both = all.clone();
        both.push(new.clone());
        registry.lists(3, &both);
        fewer.extend([new.clone(), retires]);
        fetch.take_up(release(6, &fewer, &[])).await;
        assert_eq!(registry.state_of(&new), Some(Active), "{kind}");
        let missing = make(kind, kind, 1);
        assert_eq!(registry.state_of(&missing), Some(Retiring), "{kind}");
        assert_eq!(registry.state_of(&unlisted), Some(Active), "{kind}");
        assert_eq!(states_of(&registry.store.last()), registry.states());
        assert_eq!(fetch.kept.version_by(&by()), Some(3), "{kind}");

        // The VTA releases it again: it is what it was, and the release is complete.
        fetch.take_up(release(7, &both, &waiting)).await;
        assert_eq!(registry.state_of(&missing), Some(Active), "{kind}");
        assert_eq!(registry.state_of(&unlisted), None, "{kind}");
        assert!(!fetch.refresh);
    }
}

/// A staged or retiring key an incomplete release lacks keeps its state, and its
/// date, over a restart too, and whatever the next incomplete release has.
#[tokio::test]
async fn a_key_that_does_not_sign_never_becomes_active_by_its_absence() {
    for (kind, ..) in KINDS {
        for date in [None, Some(in_an_hour())] {
            let all = one_of_each();
            let waits = make(kind, "waits", 6);
            let mut listed = all.clone();
            listed.push(waits.clone());
            let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
            // Held before: a signing key that retires is not taken otherwise.
            for date in [None, date] {
                let waiting = [(waits.clone(), date)];
                fetch.take_up(release(3, &all, &waiting)).await;
            }
            registry.lists(2, &listed);
            let held = registry.states();

            // Of the holder of record, with another active key of the type.
            let hold = make("agreement", "hold", 7);
            let holds = [(hold, Some(in_an_hour()))];
            fetch.take_up(release(4, &all, &holds)).await;
            assert!(fetch.kept.incomplete(), "{kind}");
            assert_eq!(registry.states(), held, "{kind}");
            let read = KeptKeys::from_json(&fetch.kept.to_json().unwrap()).unwrap();
            assert!(states_of(&read) == states_of(&fetch.kept), "{kind}");
            let dates =
                |kept: &KeptKeys| kept.keys().iter().filter_map(KeptKey::hold_until).count();
            assert_eq!(dates(&read), usize::from(date.is_some()), "{kind}");

            // And without one.
            fetch.kept = read;
            let mut fewer = all.clone();
            fewer.retain(|key| key.id != make(kind, kind, 1).id);
            fetch.take_up(release(5, &fewer, &holds)).await;
            assert_eq!(registry.states(), held, "{kind}");
        }
    }
}

/// No key goes, by a release or by its date, on a document read earlier: it is read
/// again, and what cannot be read says nothing.
#[tokio::test]
async fn a_key_goes_only_by_the_document_published_now() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let (first, new) = (make(kind, kind, 1), make(kind, "new", 2));
        let now = replaced(&all, kind, &new);
        let mut both = all.clone();
        both.push(new.clone());
        let publish = |registry: &Registry, published: Published| {
            *registry.published.lock().unwrap() = Some(published);
        };

        // The last one read lists the first key no more; the one published now does.
        let (registry, mut fetch) = Registry::new(&both, true, || unreachable!());
        registry.lists(2, &now);
        publish(&registry, None);
        fetch.take_up(release(3, &now, &[])).await;
        assert!(fetch.pending.is_some(), "{kind}: tried again");
        assert_eq!(registry.state_of(&first), Some(Active), "{kind}");
        publish(&registry, Some((3, both.clone())));
        fetch.take_up(release(3, &now, &[])).await;
        assert!(registry.state_of(&first).is_some(), "{kind}");
        publish(&registry, Some((4, now.clone())));
        fetch.take_up(release(3, &now, &[])).await;
        assert_eq!(registry.state_of(&first), None, "{kind}");

        // The same for a key whose date has passed.
        let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
        registry.lists(2, &now);
        let past = SystemTime::now() - HOUR;
        fetch
            .take_up(release(3, &now, &[(first.clone(), Some(past))]))
            .await;
        for published in [None, Some((3, both.clone()))] {
            registry.lists(2, &now);
            publish(&registry, published);
            fetch.drop_expired().await;
            assert_eq!(registry.state_of(&first), Some(Retiring), "{kind}");
        }
        registry.lists(4, &now);
        publish(&registry, None);
        fetch.drop_expired().await;
        assert_eq!(registry.state_of(&first), Some(Retiring), "{kind}");
        publish(&registry, Some((4, now.clone())));
        fetch.drop_expired().await;
        assert_eq!(registry.state_of(&first), None, "{kind}");
    }
}

/// A key the document lists for another use than the registry's own is in use.
#[tokio::test]
async fn a_key_listed_for_another_use_stays() {
    let all = one_of_each();
    let attests = make("signing", "attests", 5);
    let mut before = all.clone();
    before.push(attests.clone());
    let (registry, mut fetch) = Registry::new(&before, true, || unreachable!());
    let mut document = document(&before);
    let others: Vec<String> = all
        .iter()
        .filter(|key| !HeldKey::new((*key).clone(), Active).decrypts())
        .map(|key| key.id.clone())
        .collect();
    document["authentication"] = json!(others);
    document["assertionMethod"] = json!([attests.id]);
    let follow = |document: &Value| {
        registry.document.follow(Followed {
            document: Some(Arc::new(document.clone())),
            version: None,
            missing_keys: Vec::new(),
        });
    };
    follow(&document);
    fetch.take_up(release(3, &all, &[])).await;
    assert!(registry.state_of(&attests).is_some());
    assert!(fetch.refresh);
    // Marked as revoked it is not.
    let mut methods = document["verificationMethod"].as_array().unwrap().clone();
    for method in &mut methods {
        if method["id"] == json!(attests.id) {
            method["revoked"] = json!("2026-01-01T00:00:00Z");
        }
    }
    document["verificationMethod"] = json!(methods);
    follow(&document);
    fetch.take_up(release(3, &all, &[])).await;
    assert_eq!(registry.state_of(&attests), None);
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

/// A key the document marks as revoked goes, whatever the VTA releases, and is not
/// taken again. When all are, the registry stops.
#[tokio::test(start_paused = true)]
async fn a_key_the_document_revokes_is_destroyed() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let key = make(kind, kind, 1);
        let given = all.clone();
        let (registry, fetch) = Registry::new(&all, true, move || Ok(release(3, &given, &[])));
        let running = fetch.spawn(CancellationToken::new());
        registry.revokes(2, &all, std::slice::from_ref(&key));
        // The regular request brings the key again.
        sleep(HOUR * 3).await;
        assert!(registry.asked() > 0);
        assert_eq!(registry.state_of(&key), None, "{kind}");
        assert_eq!(registry.states().len(), all.len() - 1, "{kind}");
        assert!(!registry.signer.withdrawn());
        let file = registry.store.last().to_json().unwrap();
        assert!(!file.contains(&key.get_private_keymultibase().unwrap()));

        registry.revokes(3, &all, &all);
        sleep(HOUR).await;
        assert!(registry.states().is_empty() && registry.signer.withdrawn());
        assert!(registry.store.last().is_stopped());
        running.abort();
    }
}

/// The refusal of a context that did not give the keys stops the registry at once. Only
/// when it has the registry's DID are the keys destroyed. Else they are held, unused,
/// also after a restart, until the VTA releases them.
#[tokio::test(start_paused = true)]
async fn the_refusal_of_another_context_stops_and_keeps_the_keys() {
    let down = || FetchError::Failed("down".to_string());
    let cases = [
        (Ok(Some(DID.to_string())), None),
        (
            Ok(Some("did:webvh:QmB:other.example".to_string())),
            Some("not the one of the registry's DID"),
        ),
        (Ok(None), Some("not the one of the registry's DID")),
        (Err(down()), Some("not known yet")),
        (Err(FetchError::Withdrawn), Some("not known yet")),
        (Err(FetchError::Refused("no".into())), Some("not known yet")),
    ];
    for (context_did, waits) in cases {
        let all = one_of_each();
        let (vta, answer) = given(Err(FetchError::Withdrawn));
        let (registry, fetch) = Registry::new(&all, true, answer);
        registry.vta.by.lock().unwrap().context = "another".to_string();
        *registry.vta.context_did.lock().unwrap() = context_did.clone();
        let running = fetch.spawn(CancellationToken::new());
        sleep(HOUR + Duration::from_secs(5)).await;
        assert!(registry.signer.withdrawn() && registry.keys.withdrawn());
        assert!(registry.keys.active().is_empty(), "{context_did:?}");
        let held = registry.states().len();
        let Some(says) = waits else {
            assert_eq!(held, 0);
            running.abort();
            continue;
        };
        assert_eq!(held, all.len(), "{context_did:?}");
        assert!(registry.reported(says), "{context_did:?}");
        for wrong in ["keys are withdrawn", "go out unsigned"] {
            assert!(!registry.reported(wrong), "{wrong}: {context_did:?}");
        }
        assert!(
            registry.reported("TR_VTA_CONTEXT_ID"),
            "it names the setting"
        );
        *vta.lock().unwrap() = Err(down());
        sleep(ASK_AGAIN_URGENT * 3).await;
        assert!(registry.reported(says), "an outage takes nothing back");
        running.abort();

        let (registry, fetch) = restarted(&registry);
        assert_eq!(registry.states().len(), all.len());
        assert!(registry.store.last().is_halted());
        let running = fetch.spawn(CancellationToken::new());
        // One that lacks a key says nothing of it: only the others are used.
        *vta.lock().unwrap() = Ok(release(3, &all[1..], &[]));
        sleep(HOUR).await;
        assert_eq!(registry.keys.active().len(), all.len() - 1);
        *vta.lock().unwrap() = Ok(release(4, &all, &[]));
        sleep(HOUR).await;
        assert_eq!(registry.keys.active().len(), all.len(), "{context_did:?}");
        assert!(!registry.signer.withdrawn() && !registry.keys.withdrawn());
        assert!(!registry.reported(says));
        running.abort();
    }
}

/// While it waits to know whose keys are refused, the answer that the context has the
/// registry's DID destroys them.
#[tokio::test]
async fn held_keys_are_destroyed_once_they_are_known_to_be_withdrawn() {
    let (registry, mut fetch) = Registry::new(&one_of_each(), true, || unreachable!());
    registry.vta.by.lock().unwrap().context = "another".to_string();
    *registry.vta.context_did.lock().unwrap() = Err(FetchError::Failed("down".to_string()));
    fetch.answered(Err(FetchError::Withdrawn)).await;
    assert!(!registry.states().is_empty());
    *registry.vta.context_did.lock().unwrap() = Ok(Some(DID.to_string()));
    fetch.answered(Err(FetchError::Withdrawn)).await;
    assert!(registry.states().is_empty());
    assert!(registry.store.last().keys().is_empty());
}

/// A VTA that ever answered the sealed request, also with a refusal, is not asked for
/// the keys with less protection at a start.
#[tokio::test]
async fn a_refusal_is_an_answer_to_the_sealed_request() {
    for (says, answered) in [
        (FetchError::Withdrawn, true),
        (FetchError::Denied("no".to_string()), true),
        (FetchError::Refused("no".to_string()), false),
        (FetchError::Failed("no".to_string()), false),
    ] {
        let all = one_of_each();
        let (registry, _) = Registry::new(&all, true, || unreachable!());
        // As version 1.0 gave them.
        let entry = json!({
            "key_id": all[0].id,
            "key_type": "ed25519",
            "private_key_multibase": all[0].get_private_keymultibase().unwrap(),
        });
        let bundle = json!({ "did": DID, "secrets": [entry] });
        let bundle = serde_json::from_value(bundle).unwrap();
        let kept = KeptKeys::of_bundle(&bundle, Some(by())).unwrap();
        assert!(!kept.sealed_by(&by()));
        registry.store.save(&kept).await.unwrap();
        let mut fetch = registry.fetch(kept, true);
        fetch.answered(Err(says.clone())).await;
        assert_eq!(registry.store.last().sealed_by(&by()), answered, "{says:?}");
    }
}

/// A VTA that refuses, as it does for a wrong context, is a warning on `/health` and no
/// failure while the registry has its keys. An unreachable one is none, and the next
/// release ends it.
#[tokio::test]
async fn a_refusal_is_a_warning_while_the_keys_are_held() {
    let all = one_of_each();
    for refusal in [FetchError::Refused, FetchError::Denied] {
        let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
        let of = |what: &str| registry.health.to_json()[what].clone();
        let status = of("status");
        fetch.answered(Err(FetchError::Failed("down".into()))).await;
        assert!(of("vtaKeys").is_null() && of("warning").is_null());

        let before = registry.states();
        fetch.answered(Err(refusal("no such context".into()))).await;
        assert_eq!(of("vtaKeys"), "refused");
        let warning = of("warning").to_string();
        assert!(warning.contains("TR_VTA_CONTEXT_ID"), "{warning}");
        // Neither the context nor what the VTA said is for everyone to read.
        assert!(!warning.contains(&format!("'{CONTEXT}'")) && !warning.contains("no such"));
        assert_eq!(of("status"), status);
        assert_eq!(registry.states(), before);
        // It was the last answer.
        fetch.answered(Err(FetchError::Failed("down".into()))).await;
        assert_eq!(of("vtaKeys"), "refused");

        fetch.answered(Ok(release(3, &all, &[]))).await;
        assert_eq!(of("vtaKeys"), "ok");
        assert!(of("warning").is_null());
    }
}

/// Refused over REST, because nothing better reached the VTA: like a VTA that was not
/// reached, it is no warning on `/health`, and does not end one either.
#[tokio::test]
async fn a_refusal_over_rest_is_as_if_the_vta_were_not_reached() {
    let all = one_of_each();
    let (registry, mut fetch) = Registry::new(&all, true, || unreachable!());
    let of = |what: &str| registry.health.to_json()[what].clone();
    let (status, before) = (of("status"), registry.states());
    let over_rest = || Err(FetchError::RefusedOverRest("no".into()));
    fetch.answered(over_rest()).await;
    assert!(of("vtaKeys").is_null() && of("warning").is_null());
    assert_eq!((of("status"), registry.states()), (status, before));

    fetch.answered(Err(FetchError::Refused("no".into()))).await;
    fetch.answered(over_rest()).await;
    assert_eq!(of("vtaKeys"), "refused");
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
    assert!(registry.store.last().is_stopped());
    running.abort();
}

/// The answer of a VTA, which a test changes.
type Given = Arc<Mutex<Result<ContextSecretsRelease, FetchError>>>;

fn given(first: Result<ContextSecretsRelease, FetchError>) -> (Given, impl Fn() -> GivenNow) {
    let given = Arc::new(Mutex::new(first));
    let answer = given.clone();
    (given, move || match &*answer.lock().unwrap() {
        Ok(release) => Ok(again(release)),
        Err(e) => Err(e.clone()),
    })
}

type GivenNow = Result<ContextSecretsRelease, FetchError>;

/// The same release once more: it has no `Clone`.
fn again(release: &ContextSecretsRelease) -> ContextSecretsRelease {
    ContextSecretsRelease::from_cleartext_for_tests(release.bundle().clone()).unwrap()
}

/// One of each kind under new ids.
fn next_of_each() -> Vec<Secret> {
    let next = KINDS.iter().map(|k| make(k.0, &format!("next-{}", k.0), 2));
    next.collect()
}

/// A revocation is not kept waiting by the requests before it, whose pace is down to one
/// an hour; and with no key in use, the VTA is asked every five minutes.
#[tokio::test(start_paused = true)]
async fn a_revocation_does_not_wait_for_its_turn() {
    let (old, next) = (one_of_each(), next_of_each());
    let (registry, mut fetch) =
        Registry::new(&old, true, || Err(FetchError::Failed("down".into())));
    let ahead: Vec<_> = next.iter().map(|key| (key.clone(), None)).collect();
    fetch.take_up(release(3, &old, &ahead)).await;
    let running = fetch.spawn(CancellationToken::new());
    let another = make("signing", "another", 3);
    registry.lists(2, &[old.clone(), vec![another]].concat());
    sleep(HOUR * 10).await;
    // The next turn is almost an hour away.
    let before = registry.asked();
    while registry.asked() == before {
        sleep(Duration::from_secs(1)).await;
    }
    let asked = registry.asked();
    // Sooner than any other rule would have it ask.
    sleep(ASK_AGAIN_URGENT / 5).await;
    assert_eq!(registry.asked(), asked);

    registry.revokes(3, &next, &old);
    sleep(Duration::from_secs(5)).await;
    assert_eq!(registry.asked(), asked + 1);
    assert!(registry.keys.withdrawn());
    sleep(HOUR).await;
    assert!(
        registry.asked() >= asked + 12,
        "{}",
        registry.asked() - asked
    );
    running.abort();
}

/// Started without keys, since the cache had another DID's: the registry asks until the
/// VTA answers, also when the context is a wrong one at first, and then uses its own.
#[tokio::test(start_paused = true)]
async fn awaited_keys_are_used_once_the_vta_gives_them() {
    let own = one_of_each();
    let (vta, answer) = given(Err(FetchError::Failed("down".to_string())));
    let (registry, _) = Registry::new(&own, true, answer);
    let registry = Registry {
        keys: HeldKeys::after_withdrawal(Vec::new()),
        ..registry
    };
    registry.signer.withdraw();
    let refused = Some(KeysRefused::NotGivenYet);
    registry.health.set_keys_refused(refused);
    assert!(registry.reported("TR_DID"));
    let running = registry
        .fetch(KeptKeys::awaited(DID, by()), false)
        .spawn(CancellationToken::new());
    sleep(HOUR).await;
    assert!(registry.asked() > 1 && registry.keys.withdrawn());

    *vta.lock().unwrap() = Err(FetchError::other_did("did:web:other", DID, CONTEXT));
    sleep(HOUR * 2).await;
    assert!(registry.keys.withdrawn());
    assert!(registry.reported("TR_VTA_CONTEXT_ID"));

    *vta.lock().unwrap() = Ok(release(1, &own, &[]));
    let follower = registry.follow(1, &own);
    sleep(HOUR * 2).await;
    assert!(!registry.keys.withdrawn());
    assert_eq!(registry.states().len(), own.len());
    assert!(!registry.reported("TR_VTA_CONTEXT_ID"));
    assert_eq!(registry.store.last().did(), DID);
    follower.abort();
    running.abort();
}

/// What the registry keeps for a restart, started again on it.
fn restarted(registry: &Registry) -> (Registry, KeyFetch) {
    let kept = registry.store.last();
    let keys = match kept.is_stopped() {
        true => HeldKeys::after_withdrawal(kept.held()),
        false => HeldKeys::with_states(kept.held()),
    };
    let signer = ReplySigner::from_profile(DID, &one_of_each()).unwrap();
    if keys.withdrawn() {
        signer.withdraw();
    }
    let registry = Registry {
        keys,
        signer,
        ..registry.clone()
    };
    let fetch = registry.fetch(kept, false);
    (registry, fetch)
}

/// The emergency change: the new keys were handed over ahead, and the document then
/// revokes the old ones and lists the new. Only the old ones go, for good. The new
/// ones come into use with the VTA's next release, though it still has an old one.
#[tokio::test(start_paused = true)]
async fn keys_handed_over_ahead_replace_revoked_ones() {
    let kinds = KINDS.iter().map(|k| vec![k.0]);
    let every: Vec<&str> = KINDS.iter().map(|k| k.0).collect();
    for revoked in kinds.chain([every]) {
        for restart in [false, true] {
            let old = one_of_each();
            let next = next_of_each();
            let goes = |key: &&Secret| {
                let name = key.id.split_once('#').unwrap().1;
                revoked.contains(&name.trim_start_matches("next-"))
            };
            let (old_go, next_come): (Vec<Secret>, Vec<Secret>) = (
                old.iter().filter(goes).cloned().collect(),
                next.iter().filter(goes).cloned().collect(),
            );
            let stay: Vec<Secret> = old.iter().filter(|key| !goes(key)).cloned().collect();
            let now: Vec<Secret> = stay.iter().chain(&next_come).cloned().collect();
            let (vta, answer) = given(Err(FetchError::Failed("down".to_string())));
            let (registry, mut fetch) = Registry::new(&old, true, answer);
            let ahead: Vec<_> = next.iter().map(|key| (key.clone(), None)).collect();
            fetch.take_up(release(3, &old, &ahead)).await;
            assert_eq!(registry.states().len(), old.len() + next.len());

            let mut running = fetch.spawn(CancellationToken::new());
            registry.revokes(2, &now, &old_go);
            sleep(Duration::from_secs(5)).await;
            assert_eq!(registry.asked(), 1, "it is asked at once: {revoked:?}");
            let mut registry = registry;
            if restart {
                running.abort();
                let (again, fetch) = restarted(&registry);
                registry = again;
                running = fetch.spawn(CancellationToken::new());
                sleep(Duration::from_secs(5)).await;
            }
            for key in &old_go {
                assert_eq!(registry.state_of(key), None);
            }
            for key in &next {
                assert_eq!(registry.state_of(key), Some(Staged), "{revoked:?}");
            }
            let none_in_use = stay.is_empty();
            assert_eq!(registry.keys.withdrawn(), none_in_use);
            assert_eq!(registry.signer.withdrawn(), none_in_use);
            assert_eq!(registry.reported("withdrawn or revoked"), none_in_use);

            // The VTA has not heard of the revocation of one of them.
            let left = [(old_go[0].clone(), Some(in_an_hour() + HOUR * 100))];
            *vta.lock().unwrap() = Ok(release(4, &now, &left));
            sleep(ASK_AGAIN_URGENT + Duration::from_secs(5)).await;
            for key in &now {
                assert_eq!(registry.state_of(key), Some(Active), "{revoked:?}");
            }
            for key in &old_go {
                assert_eq!(registry.state_of(key), None);
            }
            assert!(!registry.keys.withdrawn() && !registry.signer.withdrawn());
            assert!(!registry.reported("withdrawn or revoked"));
            let file = registry.store.saved.lock().unwrap().last().unwrap().clone();
            for key in &old_go {
                assert!(!file.contains(&key.get_private_keymultibase().unwrap()));
            }
            running.abort();
        }
    }
}

/// A revoked key in a release is left out, and the others are used. It stays out when
/// the document no longer has it, or lists it again.
#[tokio::test]
async fn a_revoked_key_in_a_release_does_not_keep_the_others_out() {
    for (kind, ..) in KINDS {
        let old = one_of_each();
        let bad = make(kind, kind, 1);
        let new = make(kind, "new", 2);
        let now = replaced(&old, kind, &new);
        let mut both = now.clone();
        both.push(bad.clone());
        // Held before or not.
        for held in [true, false] {
            let (registry, mut fetch) = match held {
                true => Registry::new(&old, true, || unreachable!()),
                false => Registry::new(
                    &replaced(&old, kind, &make(kind, kind, 9)),
                    true,
                    || unreachable!(),
                ),
            };
            registry.revokes(2, &now, std::slice::from_ref(&bad));
            fetch.take_up(release(3, &both, &[])).await;
            assert_eq!(registry.state_of(&new), Some(Active), "{kind} {held}");
            assert_eq!(registry.state_of(&bad), None, "{kind} {held}");
            for (version, listed) in [(3, &now), (4, &both)] {
                registry.lists(version, listed);
                fetch.take_up(release(version.into(), &both, &[])).await;
                assert_eq!(registry.state_of(&new), Some(Active));
                assert_eq!(registry.state_of(&bad), None, "{kind} {held} {version}");
            }
            let (registry, mut fetch) = restarted(&registry);
            fetch.take_up(release(5, &both, &[])).await;
            assert_eq!(registry.state_of(&bad), None, "{kind} {held}");
        }
    }
}

/// A revoked key goes at once, also when that cannot be written down, which is tried
/// again soon.
#[tokio::test(start_paused = true)]
async fn a_revocation_does_not_wait_for_the_file() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let bad = make(kind, kind, 1);
        let given = all.clone();
        let (registry, fetch) = Registry::new(&all, true, move || Ok(release(3, &given, &[])));
        registry.store.full.store(true, Ordering::SeqCst);
        let running = fetch.spawn(CancellationToken::new());
        registry.revokes(2, &all, std::slice::from_ref(&bad));
        sleep(Duration::from_millis(10)).await;
        assert_eq!(registry.state_of(&bad), None, "{kind}");
        assert_eq!(registry.states().len(), all.len() - 1);
        assert!(registry.store.saved.lock().unwrap().is_empty());
        registry.store.full.store(false, Ordering::SeqCst);
        sleep(Duration::from_secs(30)).await;
        let saved = registry.store.last();
        assert_eq!(states_of(&saved), registry.states());
        running.abort();
    }
}

/// Keys the VTA withdrew are taken again when it releases them later, but only those
/// that the document lists and does not revoke; also after a restart.
#[tokio::test(start_paused = true)]
async fn withdrawn_keys_come_back_when_released_and_listed() {
    let old = one_of_each();
    let lost = [
        Ok(None),
        Ok(Some("did:webvh:QmB:other.example".to_string())),
        Err(FetchError::Failed("down".to_string())),
    ];
    for ((kind, ..), context_did) in KINDS.iter().zip(lost.iter().cycle()) {
        let one = make(kind, kind, 1);
        let new = make(kind, "new", 2);
        let (vta, answer) = given(Err(FetchError::Withdrawn));
        let (registry, mut fetch) = Registry::new(&old, true, answer);
        *registry.vta.context_did.lock().unwrap() = context_did.clone();
        // Of before the refusal.
        fetch.pending = Some((release(2, &old, &[]), Instant::now()));
        fetch.answered(Err(FetchError::Withdrawn)).await;
        let running = fetch.spawn(CancellationToken::new());
        sleep(HOUR * 5).await;
        assert!(registry.states().is_empty() && registry.keys.withdrawn());
        running.abort();

        let (registry, fetch) = restarted(&registry);
        let running = fetch.spawn(CancellationToken::new());
        // The same version: nothing had changed but the DID of the context.
        *vta.lock().unwrap() = Ok(release(2, &old, &[]));
        registry.lists(2, &replaced(&old, kind, &new));
        sleep(HOUR * 2).await;
        assert_eq!(registry.state_of(&one), None, "{kind} is not listed");
        assert_eq!(registry.states().len(), old.len() - 1, "{kind}");
        registry.lists(3, &old);
        sleep(HOUR * 2).await;
        assert_eq!(registry.state_of(&one), Some(Active), "{kind}");
        assert!(!registry.keys.withdrawn() && !registry.signer.withdrawn());
        assert!(!registry.reported("withdrawn"));
        assert!(!registry.store.last().may_come_back());
        running.abort();

        // The next withdrawal is one again, and what is then revoked is gone for good.
        let (registry, mut fetch) = restarted(&registry);
        fetch.answered(Err(FetchError::Withdrawn)).await;
        assert!(registry.states().is_empty());
        registry.revokes(4, &old, std::slice::from_ref(&one));
        fetch.take_up(release(4, &old, &[])).await;
        registry.lists(5, &old);
        fetch.take_up(release(5, &old, &[])).await;
        assert_eq!(registry.state_of(&one), None, "{kind}");
        assert_eq!(registry.states().len(), old.len() - 1, "{kind}");
    }
}

/// When the context still had the DID, the keys themselves were withdrawn. New ones
/// bring the registry back, and none of the old is taken again: not under another id,
/// and not after a restart.
#[tokio::test(start_paused = true)]
async fn keys_withdrawn_from_a_context_with_the_did_stay_away() {
    let old = one_of_each();
    for (kind, ..) in KINDS {
        let new = next_of_each();
        // One of the old ones among them, under another id.
        let mut mixed = new.clone();
        mixed.push(make(kind, "again", 1));
        let (vta, answer) = given(Err(FetchError::Withdrawn));
        let (registry, fetch) = Registry::new(&old, true, answer);
        *registry.vta.context_did.lock().unwrap() = Ok(Some(DID.to_string()));
        let running = fetch.spawn(CancellationToken::new());
        sleep(HOUR * 2).await;
        assert!(!registry.store.last().may_come_back());
        running.abort();

        let (registry, fetch) = restarted(&registry);
        registry.lists(3, &mixed);
        *vta.lock().unwrap() = Ok(release(3, &mixed, &[]));
        let running = fetch.spawn(CancellationToken::new());
        sleep(HOUR * 2).await;
        assert_eq!(registry.state_of(&make(kind, "again", 1)), None, "{kind}");
        for key in &new {
            assert_eq!(registry.state_of(key), Some(Active), "{kind}");
        }
        assert!(!registry.signer.withdrawn() && !registry.keys.withdrawn());
        // Not forgotten when there are new ones.
        let (registry, mut fetch) = restarted(&registry);
        fetch.take_up(release(5, &mixed, &[])).await;
        assert_eq!(registry.states().len(), new.len(), "{kind}");
        running.abort();
    }
}

/// A withdrawal is final only when the context had the DID both before a refusal and
/// after it: it can lose it at any time.
#[tokio::test]
async fn a_withdrawal_is_final_only_when_the_did_stayed() {
    let (registry, mut fetch) = Registry::new(&one_of_each(), true, || unreachable!());
    let context_has = |did: Option<&str>| {
        *registry.vta.context_did.lock().unwrap() = Ok(did.map(str::to_string));
    };
    context_has(Some(DID));
    fetch.answered(Err(FetchError::Withdrawn)).await;
    fetch.answered(Err(FetchError::Withdrawn)).await;
    assert!(registry.store.last().may_come_back());
    // It lost it while the VTA was out of reach.
    let down = FetchError::Failed("down".to_string());
    fetch.answered(Err(down)).await;
    context_has(None);
    fetch.answered(Err(FetchError::Withdrawn)).await;
    context_has(Some(DID));
    fetch.answered(Err(FetchError::Withdrawn)).await;
    assert!(registry.store.last().may_come_back());
    // Any release says that the refusal is over.
    fetch.answered(Ok(release(3, &[], &[]))).await;
    fetch.answered(Err(FetchError::Withdrawn)).await;
    assert!(registry.store.last().may_come_back());
    fetch.answered(Err(FetchError::Withdrawn)).await;
    assert!(!registry.store.last().may_come_back());
}
