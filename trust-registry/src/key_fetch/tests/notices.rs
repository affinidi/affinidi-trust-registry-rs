//! The VTA changes the registry's keys, and hears of it only what is true.

use super::*;
use crate::key_change::tests::{
    CHANGE, challenge, follow as followed, notice, now as seconds_now, verifier, written,
};
use affinidi_tdk::did_common::Document;

const SOON: Duration = Duration::from_secs(5);

impl Registry {
    /// A registry whose signer and connections take up each change of its keys, and
    /// that hears its VTA. The task to end it.
    async fn hearing(&self, fetch: KeyFetch) -> CancellationToken {
        let stop = CancellationToken::new();
        let mut user = self.keys.user();
        user.has_taken_up();
        let (registry, stopped) = (self.clone(), stop.clone());
        tokio::spawn(async move {
            while tokio::select! {
                _ = stopped.cancelled() => false,
                changed = user.changed() => changed,
            } {
                registry.sign_with_held();
                user.has_taken_up();
            }
        });
        *self.vta.heard.lock().unwrap() = None;
        fetch.hearing(verifier()).spawn(stop.clone());
        while self.vta.heard.lock().unwrap().is_none() {
            sleep(Duration::from_millis(1)).await;
        }
        stop
    }

    fn sign_with_held(&self) {
        let document = self.document.current().document.clone().unwrap();
        let document: Document = serde_json::from_value((*document).clone()).unwrap();
        self.signer
            .hold(&self.keys.active(), Some(&document))
            .unwrap();
    }

    fn publishes(&self, version: u32, keys: &[Secret]) {
        self.lists(version, keys);
        self.sign_with_held();
    }

    async fn is_told(&self, with: Value) {
        let notice = notice(DID, seconds_now(), with).await;
        self.is_sent(notice).await;
    }

    async fn is_sent(&self, notice: Value) {
        let heard = self.vta.heard.lock().unwrap().clone().unwrap();
        heard.send(notice).await.unwrap();
        sleep(SOON).await;
    }

    /// The phases answered since the last call.
    fn answers(&self) -> Vec<String> {
        let mut answers = self.vta.answers.lock().unwrap();
        let phase = |answer: Value| answer["phase"].as_str().unwrap().to_string();
        answers.drain(..).map(phase).collect()
    }
}

/// What the VTA hears once the new key is held. The SDK cannot prove an ML-KEM-1024 key.
fn loaded(kind: &str) -> &'static [&'static str] {
    match kind {
        "pq-agreement" => &[],
        _ => &["loaded"],
    }
}

fn deliver(new: &Secret) -> Value {
    json!({ "phase": "deliver", "add": [new.id], "challenges": [challenge(CHANGE, new)] })
}

fn switch(new: &Secret) -> Value {
    json!({ "phase": "switch", "switch": [new.id] })
}

fn retire(new: &Secret, old: &Secret, until: SystemTime) -> Value {
    let until = until
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({
        "phase": "retire",
        "switch": [new.id],
        "retire": [old.id],
        "holdUntil": written(until),
    })
}

/// A whole change, for each kind of key. The registry restarts before it hears each
/// step's notice again, and each answer names the release it holds.
#[tokio::test(start_paused = true)]
async fn a_change_is_followed_and_answered_step_by_step() {
    for (kind, decrypts, ..) in KINDS {
        let all = one_of_each();
        let (old, new) = (make(kind, kind, 1), make(kind, "new", 2));
        let now = replaced(&all, kind, &new);
        // The new one first, as an owner who wants it used lists it.
        let both: Vec<Secret> = [new.clone()].into_iter().chain(all.clone()).collect();
        let (vta, answer) = given(Ok(release(3, &all, &[(new.clone(), None)])));
        let (registry, fetch) = Registry::new(&all, true, answer);
        let stop = registry.hearing(fetch).await;

        registry.is_told(deliver(&new)).await;
        assert_eq!(registry.state_of(&new), Some(Staged), "{kind}");
        if let Some(loaded) = registry.vta.answers.lock().unwrap().first() {
            let digest = vta
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .bundle_digest()
                .to_string();
            assert_eq!(loaded["changeId"], CHANGE);
            assert_eq!(loaded["bundleDigest"], json!(digest));
            assert_eq!(loaded["proofs"].as_array().unwrap().len(), 1);
        }
        assert_eq!(registry.answers(), loaded(kind), "{kind}");

        let hold = in_an_hour();
        registry.publishes(2, &both);
        // From here on, no release carries the old key if it signs.
        let retiring: &[_] = match decrypts {
            true => &[(old.clone(), Some(hold))],
            false => &[],
        };
        *vta.lock().unwrap() = Ok(release(4, &now, retiring));
        registry.is_told(switch(&new)).await;
        assert_eq!(registry.state_of(&new), Some(Active), "{kind}");
        assert_eq!(registry.answers(), ["switched"], "{kind}");

        registry.publishes(3, &now);
        *vta.lock().unwrap() = Ok(release(5, &now, &[(old.clone(), Some(hold))]));
        registry.is_told(retire(&new, &old, hold)).await;
        assert_eq!(registry.answers(), ["retired"], "{kind}");
        let left = decrypts.then_some(Retiring);
        assert_eq!(
            registry.state_of(&old),
            left,
            "{kind}: a signing key goes at once"
        );

        // Nothing is owed any more, also after a restart.
        stop.cancel();
        let (registry, fetch) = restarted(&registry);
        let stop = registry.hearing(fetch).await;
        sleep(HOUR).await;
        for late in [deliver(&new), switch(&new)] {
            registry.is_told(late).await;
        }
        assert_eq!(registry.answers(), [""; 0], "{kind}");
        assert_eq!(registry.state_of(&new), Some(Active), "{kind}");
        assert_eq!(registry.state_of(&old), left, "{kind}");
        stop.cancel();
    }
}

/// `loaded` is said only when every key is held, saved, and taken up by everything
/// that uses the keys; and it is said once that is so.
#[tokio::test(start_paused = true)]
async fn nothing_is_answered_before_it_is_true() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let new = make(kind, "new", 2);
        let ahead = [(new.clone(), None)];
        for case in ["not released", "not saved", "not taken up", "vta down"] {
            let first = match case {
                "not released" => Ok(release(3, &all, &[])),
                "vta down" => Err(FetchError::Failed("down".to_string())),
                _ => Ok(release(3, &all, &ahead)),
            };
            let (vta, answer) = given(first);
            let (registry, fetch) = Registry::new(&all, true, answer);
            let stop = registry.hearing(fetch).await;
            // Heard and saved; then the store fills up.
            let slow = (case == "not taken up").then(|| registry.keys.user());
            if case == "not saved" {
                registry.store.full_after(1);
            }
            registry.is_told(deliver(&new)).await;
            sleep(Duration::from_secs(120)).await;
            assert_eq!(registry.answers(), [""; 0], "{kind} {case}");

            drop(slow);
            registry.store.full.store(false, Ordering::SeqCst);
            registry.store.room.store(usize::MAX, Ordering::SeqCst);
            *vta.lock().unwrap() = Ok(release(4, &all, &ahead));
            sleep(HOUR * 2).await;
            assert_eq!(registry.state_of(&new), Some(Staged), "{kind} {case}");
            assert_eq!(registry.answers(), loaded(kind), "{kind} {case}");
            stop.cancel();
        }
    }
}

/// A registry that restarts after it heard a notice, and before it fetched the keys,
/// goes on with it.
#[tokio::test(start_paused = true)]
async fn a_restart_goes_on_with_the_change() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let new = make(kind, "new", 2);
        let (vta, answer) = given(Err(FetchError::Failed("down".to_string())));
        let (registry, fetch) = Registry::new(&all, true, answer);
        let stop = registry.hearing(fetch).await;
        registry.is_told(deliver(&new)).await;
        stop.cancel();
        assert_eq!(registry.answers(), [""; 0]);

        *vta.lock().unwrap() = Ok(release(3, &all, &[(new.clone(), None)]));
        let (registry, fetch) = restarted(&registry);
        let stop = registry.hearing(fetch).await;
        sleep(SOON).await;
        assert_eq!(registry.answers(), loaded(kind), "{kind}");
        assert_eq!(registry.state_of(&new), Some(Staged), "{kind}");
        stop.cancel();
    }
}

/// Keys the VTA revokes are gone before anything is fetched, and for good; the answer
/// waits for the replacement, which can have the same id.
#[tokio::test(start_paused = true)]
async fn revoked_keys_go_at_once() {
    for (kind, ..) in KINDS {
        for same_id in [false, true] {
            let all = one_of_each();
            let old = make(kind, kind, 1);
            let new = make(kind, if same_id { kind } else { "new" }, 2);
            let now = replaced(&all, kind, &new);
            let (vta, answer) = given(Err(FetchError::Failed("down".to_string())));
            let (registry, fetch) = Registry::new(&all, true, answer);
            let stop = registry.hearing(fetch).await;
            registry.publishes(2, &now);
            let revoke = json!({
                "changeId": "urn:uuid:a1d2c3b4-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
                "phase": "revoke",
                "revoke": [old.id],
                "add": [new.id],
            });
            // The file cannot be written: that is no reason to go on with the key.
            registry.store.full.store(true, Ordering::SeqCst);
            registry.is_told(revoke.clone()).await;
            assert_eq!(registry.state_of(&old), None, "{kind} {same_id}");
            assert_eq!(registry.states().len(), all.len() - 1);
            assert_eq!(registry.answers(), [""; 0]);

            registry.store.full.store(false, Ordering::SeqCst);
            *vta.lock().unwrap() = Ok(release(4, &now, &[]));
            sleep(HOUR).await;
            assert_eq!(registry.state_of(&new), Some(Active), "{kind} {same_id}");
            assert_eq!(registry.answers(), ["revoked"], "{kind} {same_id}");
            let file = registry.store.saved.lock().unwrap().last().unwrap().clone();
            assert!(!file.contains(&old.get_private_keymultibase().unwrap()));

            // Repeated, it leaves the replacement alone, which the VTA need not give
            // again; and a VTA that gave the old one again would not bring it back.
            *vta.lock().unwrap() = Err(FetchError::Failed("down".to_string()));
            registry.is_told(revoke).await;
            assert_eq!(registry.state_of(&new), Some(Active), "{kind} {same_id}");
            stop.cancel();
            let (registry, mut fetch) = restarted(&registry);
            if !same_id {
                // Nor once another change is followed.
                let other = notice(DID, seconds_now(), switch(&new)).await;
                fetch.kept = fetch.kept.following(followed(other).await);
                registry.lists(3, &now);
                fetch
                    .take_up(release(5, &now, &[(old.clone(), None)]))
                    .await;
                assert_eq!(registry.state_of(&old), None, "{kind}");
            }
        }
    }
}

/// Notices that are not the VTA's fetch nothing and destroy nothing.
#[tokio::test(start_paused = true)]
async fn a_forged_notice_does_nothing() {
    let all = one_of_each();
    let ids: Vec<&String> = all.iter().map(|key| &key.id).collect();
    let (registry, fetch) = Registry::new(&all, true, || unreachable!());
    let stop = registry.hearing(fetch).await;
    let mut notice = notice(
        DID,
        seconds_now(),
        json!({ "phase": "revoke", "revoke": ids }),
    )
    .await;
    notice["payload"]["changeId"] = json!("urn:uuid:0");
    registry.is_sent(notice).await;
    assert_eq!(registry.states().len(), all.len());
    assert_eq!(registry.asked(), 0);
    assert!(registry.store.saved.lock().unwrap().is_empty());
    stop.cancel();
}

/// A signing key the VTA replaces may be missing in its release while the document
/// still lists it. A key-agreement key may not: messages are still sealed to it.
#[tokio::test(start_paused = true)]
async fn only_a_replaced_signing_key_may_be_missing() {
    for (kind, decrypts, ..) in KINDS {
        for told in [false, true] {
            let all = one_of_each();
            let (old, new) = (make(kind, kind, 1), make(kind, "new", 2));
            let now = replaced(&all, kind, &new);
            let both: Vec<Secret> = [new.clone()].into_iter().chain(all.clone()).collect();
            let ahead = [(new.clone(), None)];
            let (vta, answer) = given(Ok(release(3, &all, &ahead)));
            let (registry, mut fetch) = Registry::new(&all, true, answer);
            fetch
                .take_up(release(3, &all, &[(new.clone(), None)]))
                .await;
            let stop = registry.hearing(fetch).await;
            registry.publishes(2, &both);
            sleep(SOON).await;
            *vta.lock().unwrap() = Ok(release(4, &now, &[]));
            if told {
                registry.is_told(switch(&new)).await;
            } else {
                sleep(HOUR).await;
            }
            let goes = told && !decrypts;
            assert_eq!(registry.state_of(&old).is_none(), goes, "{kind} {told}");
            assert_eq!(registry.state_of(&new), Some(Active), "{kind} {told}");
            stop.cancel();
        }
    }
}

/// A `switch` heard by a registry that uses `before`, while the document lists these and
/// `new`, and the VTA releases `released`. The registry restarts after it has saved the
/// notice, before it has the keys.
async fn switched_over(
    before: &[Secret],
    new: &[Secret],
    released: &[Secret],
    posture: Option<&'static str>,
) -> (Given, Registry, CancellationToken) {
    let ahead: Vec<_> = new.iter().map(|key| (key.clone(), None)).collect();
    let (vta, answer) = given(Err(FetchError::Failed("down".to_string())));
    let (registry, mut fetch) = Registry::new(before, true, answer);
    fetch.take_up(release(3, before, &ahead)).await;
    let listed: Vec<Secret> = before.iter().chain(new).cloned().collect();
    *registry.declares.lock().unwrap() = posture;
    let stop = registry.hearing(fetch).await;
    registry.publishes(2, &listed);
    let ids: Vec<&String> = new.iter().map(|key| &key.id).collect();
    registry
        .is_told(json!({ "phase": "switch", "switch": ids }))
        .await;
    assert_eq!(registry.answers(), [""; 0]);
    stop.cancel();

    *vta.lock().unwrap() = Ok(release(4, released, &[]));
    let (registry, fetch) = restarted(&registry);
    registry.sign_with_held();
    let stop = registry.hearing(fetch).await;
    sleep(SOON).await;
    (vta, registry, stop)
}

/// `all` less the key `gone`, and with `new`.
fn with_instead(all: &[Secret], new: &[Secret], gone: &[&Secret]) -> Vec<Secret> {
    let stays = |key: &&Secret| !gone.iter().any(|gone| gone.id == key.id);
    all.iter().filter(stays).chain(new).cloned().collect()
}

/// As many signing keys may be missing as the VTA says are new, however many of the type
/// are in use. With one more, it is not known which were replaced, and every key stays.
#[tokio::test(start_paused = true)]
async fn as_many_signing_keys_may_be_missing_as_are_new() {
    for kind in ["signing", "pq-signing"] {
        let (a, b) = (make(kind, kind, 1), make(kind, "second", 3));
        let (n, m) = (make(kind, "new", 2), make(kind, "newer", 4));
        let all: Vec<Secret> = one_of_each().into_iter().chain([b.clone()]).collect();
        for (new, gone, answered) in [
            (vec![&n], vec![&a], true),
            (vec![&n], vec![&b], true),
            (vec![&n], vec![&a, &b], false),
            (vec![&n, &m], vec![&a, &b], true),
        ] {
            let new: Vec<Secret> = new.into_iter().cloned().collect();
            let released = with_instead(&all, &new, &gone);
            let (_vta, registry, stop) = switched_over(&all, &new, &released, None).await;
            let case = format!("{kind}: {} new, {} missing", new.len(), gone.len());
            let says: &[&str] = if answered { &["switched"] } else { &[] };
            assert_eq!(registry.answers(), says, "{case}");
            for old in &gone {
                assert_eq!(registry.state_of(old).is_none(), answered, "{case}");
            }
            assert_eq!(registry.state_of(&new[0]), Some(Active), "{case}");
            stop.cancel();
        }
    }
}

/// The count holds for the whole change, not for each release, and over a restart: with one
/// key replaced, a later release that lacks another is incomplete. The next change may
/// replace that one.
#[tokio::test(start_paused = true)]
async fn a_later_release_does_not_replace_one_more_signing_key() {
    for kind in ["signing", "pq-signing"] {
        for restart in [false, true] {
            let case = format!("{kind} {restart}");
            let (a, b) = (make(kind, kind, 1), make(kind, "second", 3));
            let new = [make(kind, "new", 2)];
            let all: Vec<Secret> = one_of_each().into_iter().chain([b.clone()]).collect();
            let without_a = with_instead(&all, &new, &[&a]);
            let (vta, mut registry, mut stop) = switched_over(&all, &new, &without_a, None).await;
            assert_eq!(registry.answers(), ["switched"], "{case}");
            assert_eq!(registry.state_of(&a), None, "{case}");
            if restart {
                stop.cancel();
                let (again, fetch) = restarted(&registry);
                registry = again;
                registry.sign_with_held();
                stop = registry.hearing(fetch).await;
            }

            let without_both = with_instead(&all, &new, &[&a, &b]);
            *vta.lock().unwrap() = Ok(release(5, &without_both, &[]));
            sleep(HOUR * 24).await;
            assert!(registry.state_of(&b).is_some(), "{case}");
            *vta.lock().unwrap() = Ok(release(6, &without_a, &[]));
            sleep(HOUR * 24).await;
            assert_eq!(registry.state_of(&b), Some(Active), "{case}");
            registry.answers();

            let next = [make(kind, "next", 4)];
            registry.publishes(3, &with_instead(&without_a, &next, &[]));
            let now = with_instead(&without_a, &next, &[&b]);
            *vta.lock().unwrap() = Ok(release(7, &now, &[]));
            let switch = json!({ "changeId": OTHER, "phase": "switch", "switch": [next[0].id] });
            registry.is_told(switch).await;
            sleep(HOUR * 2).await;
            assert_eq!(registry.answers(), ["switched"], "{case}");
            assert_eq!(registry.state_of(&b), None, "{case}");
            assert_eq!(registry.state_of(&new[0]), Some(Active), "{case}");
            stop.cancel();
        }
    }
}

/// The notice does not say which key is replaced, and the document lists them all until the
/// registry has switched. So the one the release lacks goes. When a later release of the
/// change has it again and lacks the other, that one counts as replaced, and no more go.
#[tokio::test(start_paused = true)]
async fn a_later_release_can_correct_which_key_is_replaced() {
    for kind in ["signing", "pq-signing"] {
        let (a, b) = (make(kind, kind, 1), make(kind, "second", 3));
        let new = [make(kind, "new", 2)];
        let all: Vec<Secret> = one_of_each().into_iter().chain([b.clone()]).collect();
        let first = with_instead(&all, &new, &[&a]);
        let (vta, registry, stop) = switched_over(&all, &new, &first, None).await;
        assert_eq!(registry.state_of(&a), None, "{kind}");
        assert_eq!(registry.state_of(&b), Some(Active), "{kind}");

        let second = with_instead(&all, &new, &[&b]);
        *vta.lock().unwrap() = Ok(release(5, &second, &[]));
        sleep(HOUR * 24).await;
        assert_eq!(registry.state_of(&a), Some(Active), "{kind}");
        assert_eq!(registry.state_of(&b), None, "{kind}");
        stop.cancel();
    }
}

/// While the VTA still gives all of them, the key to be replaced can go on signing: as the
/// first the document lists, or for the requests of its algorithm. The registry has not
/// switched then, also when it signs some replies with the new key.
#[tokio::test(start_paused = true)]
async fn nothing_has_switched_while_the_old_key_may_still_sign() {
    for posture in [None, Some("hybrid")] {
        for from in ["signing", "pq-signing"] {
            for to in ["signing", "pq-signing"] {
                let case = format!("{from} to {to}, {posture:?}");
                // One more of each, so that the registry can do without the old one.
                let more = [make("signing", "ed", 3), make("pq-signing", "ml", 4)];
                let all: Vec<Secret> = one_of_each().into_iter().chain(more).collect();
                let new = [make(to, "new", 2)];
                let (old, every) = (make(from, from, 1), with_instead(&all, &new, &[]));
                let (vta, registry, stop) = switched_over(&all, &new, &every, posture).await;
                assert!(registry.signer.signs_with(&public(&old)), "{case}");
                assert_eq!(registry.answers(), [""; 0], "{case}");

                let released = with_instead(&all, &new, &[&old]);
                *vta.lock().unwrap() = Ok(release(5, &released, &[]));
                sleep(HOUR * 2).await;
                assert_eq!(registry.answers(), ["switched"], "{case}");
                assert!(!registry.signer.signs_with(&public(&old)), "{case}");
                stop.cancel();
            }
        }
    }
}

/// The same with one key only, and a new one of another algorithm: it signs some replies,
/// and the old key the others.
#[tokio::test(start_paused = true)]
async fn nothing_has_switched_while_both_algorithms_sign() {
    let decrypts = |key: &Secret| HeldKey::new(key.clone(), Active).decrypts();
    let agreement: Vec<Secret> = one_of_each().into_iter().filter(decrypts).collect();
    for (from, to) in [("signing", "pq-signing"), ("pq-signing", "signing")] {
        let (old, new) = (make(from, "old", 1), [make(to, "new", 2)]);
        let all = with_instead(&agreement, std::slice::from_ref(&old), &[]);
        let every = with_instead(&all, &new, &[]);
        let (_vta, registry, stop) = switched_over(&all, &new, &every, None).await;
        sleep(HOUR).await;
        assert!(registry.signer.signs_with(&public(&old)), "{from}");
        assert!(registry.signer.signs_with(&public(&new[0])), "{from}");
        assert_eq!(registry.answers(), [""; 0], "{from}");
        stop.cancel();
    }
}

/// It has switched once the new key signs and no old one does, though one is still held: of
/// one type, the key the document lists first signs.
#[tokio::test(start_paused = true)]
async fn it_has_switched_once_only_the_new_key_signs() {
    let decrypts = |key: &Secret| HeldKey::new(key.clone(), Active).decrypts();
    let agreement: Vec<Secret> = one_of_each().into_iter().filter(decrypts).collect();
    for kind in ["signing", "pq-signing"] {
        let (old, new) = (make(kind, "old", 1), [make(kind, "new", 2)]);
        let all = with_instead(&agreement, std::slice::from_ref(&old), &[]);
        let every = with_instead(&all, &new, &[]);
        let (_vta, registry, stop) = switched_over(&all, &new, &every, None).await;
        assert_eq!(registry.answers(), [""; 0], "{kind}");
        registry.publishes(3, &with_instead(&new, &all, &[]));
        sleep(HOUR).await;
        assert!(!registry.signer.signs_with(&public(&old)), "{kind}");
        assert_eq!(registry.answers(), ["switched"], "{kind}");
        stop.cancel();
    }
}

/// The new key can be of another algorithm than the one it replaces.
#[tokio::test(start_paused = true)]
async fn a_signing_key_is_replaced_by_one_of_another_algorithm() {
    let decrypts = |key: &Secret| HeldKey::new(key.clone(), Active).decrypts();
    let agreement: Vec<Secret> = one_of_each().into_iter().filter(decrypts).collect();
    for (from, to) in [("signing", "pq-signing"), ("pq-signing", "signing")] {
        let (old, new) = (make(from, "old", 1), [make(to, "new", 2)]);
        let all = with_instead(&agreement, std::slice::from_ref(&old), &[]);
        let released = with_instead(&all, &new, &[&old]);
        let (_vta, registry, stop) = switched_over(&all, &new, &released, None).await;
        assert_eq!(registry.answers(), ["switched"], "{from}");
        assert_eq!(registry.state_of(&old), None, "{from}");
        assert!(registry.signer.signs_with(&public(&new[0])), "{from}");
        stop.cancel();
    }
}

/// A hybrid registry signs with both algorithms. When the VTA replaces its only classical
/// key by an ML-DSA one, it keeps the old key and does not say that it has switched. It
/// gives the key up once the document does.
#[tokio::test(start_paused = true)]
async fn a_key_the_registry_cannot_do_without_stays() {
    let all = one_of_each();
    let (old, new) = (
        make("signing", "signing", 1),
        [make("pq-signing", "new", 2)],
    );
    let released = with_instead(&all, &new, &[&old]);
    let (vta, registry, stop) = switched_over(&all, &new, &released, Some("hybrid")).await;
    sleep(HOUR).await;
    assert_eq!(registry.answers(), [""; 0]);
    assert_eq!(registry.state_of(&old), Some(Active));
    assert!(registry.signer.can_sign());

    registry.publishes(3, &released);
    *vta.lock().unwrap() = Ok(release(5, &released, &[]));
    sleep(HOUR * 2).await;
    assert_eq!(registry.state_of(&old), None);
    assert!(registry.signer.can_sign());
    stop.cancel();
}

/// The release that lacks the replaced key can come before the notice that explains it, as
/// when the registry restarts at the switch. The registry still goes over, and says so.
#[tokio::test(start_paused = true)]
async fn the_release_may_come_before_the_notice() {
    for kind in ["signing", "pq-signing"] {
        for restart in [false, true] {
            let all = one_of_each();
            let (old, new) = (make(kind, kind, 1), make(kind, "new", 2));
            let now = replaced(&all, kind, &new);
            let both: Vec<Secret> = [new.clone()].into_iter().chain(all.clone()).collect();
            let (_vta, answer) = given(Ok(release(4, &now, &[])));
            let (mut registry, fetch) = Registry::new(&all, true, answer);
            let mut stop = registry.hearing(fetch).await;
            registry.publishes(2, &both);
            sleep(HOUR).await;
            assert_eq!(registry.state_of(&old), Some(Retiring), "it is incomplete");
            if restart {
                stop.cancel();
                let (again, fetch) = restarted(&registry);
                registry = again;
                stop = registry.hearing(fetch).await;
                sleep(SOON).await;
            }

            registry.is_told(switch(&new)).await;
            assert_eq!(registry.answers(), ["switched"], "{kind} {restart}");
            assert_eq!(registry.state_of(&old), None, "{kind} {restart}");
            stop.cancel();
        }
    }
}

/// What the VTA says to an answer decides whether it is sent again.
#[tokio::test(start_paused = true)]
async fn an_answer_is_sent_until_it_is_settled() {
    let all = one_of_each();
    let new = make("signing", "new", 2);
    let refused = |code: &str| {
        let code = format!("vta/contexts/secrets/adopted:{code}");
        Ok(Answered::Refused(code))
    };
    for (says, again) in [
        (Ok(Answered::Recorded), false),
        (refused("unknownChange"), false),
        (refused("bundleMismatch"), true),
        (Err("down".to_string()), true),
    ] {
        let (_, answer) = given(Ok(release(3, &all, &[(new.clone(), None)])));
        let (registry, fetch) = Registry::new(&all, true, answer);
        *registry.vta.says.lock().unwrap() = says.clone();
        let stop = registry.hearing(fetch).await;
        registry.is_told(deliver(&new)).await;
        sleep(HOUR).await;
        assert_eq!(registry.answers().len() > 1, again, "{says:?}");
        *registry.vta.says.lock().unwrap() = Ok(Answered::Recorded);
        sleep(HOUR * 2).await;
        registry.answers();
        sleep(HOUR * 4).await;
        assert!(registry.answers().is_empty(), "{says:?}");
        stop.cancel();
    }
}

const OTHER: &str = "urn:uuid:a1d2c3b4-5e6f-4a7b-8c9d-0e1f2a3b4c5d";

/// A signing key that retired stays gone when the next change begins, though the VTA
/// still releases it as retiring.
#[tokio::test(start_paused = true)]
async fn a_retired_signing_key_stays_gone_in_the_next_change() {
    let all = one_of_each();
    let (old, new) = (make("signing", "signing", 1), make("signing", "new", 2));
    let now = replaced(&all, "signing", &new);
    let both: Vec<Secret> = [new.clone()].into_iter().chain(all.clone()).collect();
    let (vta, answer) = given(Ok(release(3, &all, &[(new.clone(), None)])));
    let (registry, fetch) = Registry::new(&all, true, answer);
    let stop = registry.hearing(fetch).await;
    registry.is_told(deliver(&new)).await;
    registry.publishes(2, &both);
    *vta.lock().unwrap() = Ok(release(4, &now, &[]));
    registry.is_told(switch(&new)).await;
    registry.publishes(3, &now);
    let hold = in_an_hour();
    let retiring = (old.clone(), Some(hold));
    *vta.lock().unwrap() = Ok(release(5, &now, std::slice::from_ref(&retiring)));
    registry.is_told(retire(&new, &old, hold)).await;
    assert_eq!(registry.answers(), ["loaded", "switched", "retired"]);

    let next = make("agreement", "next", 3);
    *vta.lock().unwrap() = Ok(release(6, &now, &[retiring, (next.clone(), None)]));
    let mut notice = deliver(&next);
    notice["changeId"] = json!(OTHER);
    notice["challenges"] = json!([challenge(OTHER, &next)]);
    registry.is_told(notice).await;
    assert_eq!(registry.state_of(&next), Some(Staged));
    assert_eq!(registry.state_of(&old), None);
    stop.cancel();
}

/// The document can be behind and still list the revoked key, whose id the new one has.
/// The key goes all the same, and the new one comes when the document lists it.
#[tokio::test(start_paused = true)]
async fn a_revoked_key_goes_though_the_document_is_behind() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let (old, new) = (make(kind, kind, 1), make(kind, kind, 2));
        let now = replaced(&all, kind, &new);
        let (_vta, answer) = given(Ok(release(4, &now, &[])));
        let (registry, fetch) = Registry::new(&all, true, answer);
        let stop = registry.hearing(fetch).await;
        let revoke = json!({
            "changeId": OTHER, "phase": "revoke", "revoke": [old.id], "add": [new.id],
        });
        registry.is_told(revoke).await;
        assert_eq!(registry.state_of(&old), None, "{kind}");
        assert_eq!(registry.answers(), [""; 0], "{kind}");

        registry.publishes(2, &now);
        sleep(HOUR).await;
        assert_eq!(registry.state_of(&new), Some(Active), "{kind}");
        assert_eq!(registry.answers(), ["revoked"], "{kind}");
        stop.cancel();
    }
}

/// A revocation that is older than the change followed, and names an id that this one
/// has given to a new key, leaves the new key alone.
#[tokio::test(start_paused = true)]
async fn a_late_revocation_leaves_a_newer_key_alone() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let new = make(kind, "new", 2);
        let ahead = [(new.clone(), None)];
        let (_vta, answer) = given(Ok(release(3, &all, &ahead)));
        let (registry, fetch) = Registry::new(&all, true, answer);
        let stop = registry.hearing(fetch).await;
        let issued_at = seconds_now();
        let added = notice(DID, issued_at, deliver(&new)).await;
        registry.is_sent(added).await;
        assert_eq!(registry.answers(), loaded(kind), "{kind}");
        let revoke = json!({ "changeId": OTHER, "phase": "revoke", "revoke": [new.id] });
        registry
            .is_sent(notice(DID, seconds_now() - 600, revoke).await)
            .await;
        sleep(HOUR).await;
        assert_eq!(registry.state_of(&new), Some(Staged), "{kind}");
        let kept = registry.store.last();
        assert_eq!(
            kept.change().unwrap().id(),
            CHANGE,
            "{kind}: still followed"
        );
        // Of the same second, it counts.
        let revoke = json!({ "changeId": OTHER, "phase": "revoke", "revoke": [new.id] });
        let revoke = notice(DID, issued_at, revoke).await;
        registry.is_sent(revoke).await;
        assert_eq!(registry.state_of(&new), None, "{kind}");
        stop.cancel();
    }
}

/// A release after the revocation that still has a revoked key is used without it.
#[tokio::test(start_paused = true)]
async fn a_revoked_key_is_not_taken_from_a_later_release() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let staged = make(kind, "new", 2);
        let (_vta, answer) = given(Ok(release(4, &all, &[(staged.clone(), None)])));
        let (registry, fetch) = Registry::new(&all, true, answer);
        let stop = registry.hearing(fetch).await;
        let revoke = json!({ "changeId": OTHER, "phase": "revoke", "revoke": [staged.id] });
        registry.is_told(revoke).await;
        assert_eq!(registry.state_of(&staged), None, "{kind}");
        assert_eq!(registry.answers(), ["revoked"], "{kind}");
        stop.cancel();
    }
}

/// No answer rests on a document read before: it could have changed.
#[tokio::test(start_paused = true)]
async fn no_answer_without_reading_the_document_again() {
    let all = one_of_each();
    let new = make("signing", "new", 2);
    let (_vta, answer) = given(Ok(release(3, &all, &[(new.clone(), None)])));
    let (registry, fetch) = Registry::new(&all, true, answer);
    let stop = registry.hearing(fetch).await;
    let slow = registry.keys.user();
    registry.is_told(deliver(&new)).await;
    sleep(HOUR).await;
    *registry.published.lock().unwrap() = Some(None);
    drop(slow);
    sleep(HOUR * 3).await;
    assert_eq!(registry.answers(), [""; 0]);
    *registry.published.lock().unwrap() = None;
    sleep(HOUR * 2).await;
    assert_eq!(registry.answers(), ["loaded"]);
    stop.cancel();
}

/// A mediator that closes good connections now and then does not make the registry
/// wait longer before it listens again.
#[tokio::test(start_paused = true)]
async fn listening_goes_on_soon_after_a_good_connection() {
    let (registry, fetch) = Registry::new(&one_of_each(), true, || {
        Err(FetchError::Failed("down".to_string()))
    });
    *registry.vta.ends_after.lock().unwrap() = Some(Duration::from_secs(600));
    let stop = registry.hearing(fetch).await;
    sleep(HOUR * 5).await;
    // 600 seconds and a pause of 30; with the longest pause it would be 20.
    let listened = registry.vta.listened.load(Ordering::SeqCst);
    assert!(listened > 25, "{listened}");
    stop.cancel();
}

/// A connection that fails is tried again within the minute, and every five minutes
/// however long the outage was; a VTA that cannot be listened to is asked once an hour.
#[tokio::test(start_paused = true)]
async fn only_a_failure_to_listen_is_tried_again_soon() {
    for (not_served, soon, in_an_hour) in [(false, 2, 12), (true, 1, 1)] {
        let (registry, fetch) = Registry::new(&one_of_each(), true, || {
            Err(FetchError::Failed("down".to_string()))
        });
        *registry.vta.ends_after.lock().unwrap() = Some(Duration::ZERO);
        registry.vta.not_served.store(not_served, Ordering::SeqCst);
        let stop = registry.hearing(fetch).await;
        sleep(Duration::from_secs(60)).await;
        let listened = || registry.vta.listened.load(Ordering::SeqCst);
        assert_eq!(listened(), soon, "{not_served}");
        for _ in 0..5 {
            sleep(HOUR).await;
            let before = listened();
            sleep(HOUR).await;
            assert_eq!(listened() - before, in_an_hour, "{not_served}");
        }
        stop.cancel();
    }
}

/// A revocation goes before what its change said earlier, also when the VTA had just
/// given the key, and when the next one has its id.
#[tokio::test(start_paused = true)]
async fn a_change_can_end_in_a_revocation_of_its_own_key() {
    for (kind, ..) in KINDS {
        for next in [None, Some(make(kind, "new", 3))] {
            let all = one_of_each();
            let new = make(kind, "new", 2);
            let (vta, answer) = given(Ok(release(3, &all, &[(new.clone(), None)])));
            let (registry, fetch) = Registry::new(&all, true, answer);
            let stop = registry.hearing(fetch).await;
            registry.is_told(deliver(&new)).await;
            assert_eq!(registry.state_of(&new), Some(Staged), "{kind}");
            registry.answers();
            *vta.lock().unwrap() = Err(FetchError::Failed("down".to_string()));
            let mut revoke = json!({ "phase": "revoke", "revoke": [new.id] });
            if let Some(next) = &next {
                revoke["add"] = json!([next.id]);
            }
            registry.is_told(revoke).await;
            assert_eq!(registry.state_of(&new), None, "{kind}");

            let ahead: Vec<_> = next.iter().map(|key| (key.clone(), None)).collect();
            *vta.lock().unwrap() = Ok(release(4, &all, &ahead));
            sleep(HOUR).await;
            assert_eq!(registry.answers(), ["revoked"], "{kind}");
            let held = next.map(|key| registry.state_of(&key));
            assert!(held.is_none_or(|state| state == Some(Staged)), "{kind}");
            stop.cancel();
        }
    }
}

/// `revoked` is not said while the file still has the key, or a connection may have it,
/// though the release that follows changes nothing any more.
#[tokio::test(start_paused = true)]
async fn revoked_is_not_said_while_a_copy_is_left() {
    for (id, full) in [("second", true), ("cannot-go", false)] {
        let mut all = one_of_each();
        let gone = make("agreement", id, 7);
        all.push(gone.clone());
        let left = one_of_each();
        let (_vta, answer) = given(Ok(release(2, &left, &[])));
        let (registry, fetch) = Registry::new(&all, true, answer);
        let _connection = registry.keys.resolver().await.unwrap();
        let stop = registry.hearing(fetch).await;
        registry.publishes(2, &left);
        registry.store.full.store(full, Ordering::SeqCst);
        let revoke = json!({ "changeId": OTHER, "phase": "revoke", "revoke": [gone.id] });
        registry.is_told(revoke).await;
        sleep(HOUR).await;
        assert_eq!(registry.state_of(&gone), None, "{id}");
        assert_eq!(registry.answers(), [""; 0], "{id}");
        registry.store.full.store(false, Ordering::SeqCst);
        sleep(HOUR * 3).await;
        // Only a restart is sure to end what a connection has.
        assert_eq!(registry.answers().is_empty(), !full, "{id}");
        stop.cancel();
    }
}

/// `switched` is said when the registry uses the new key, not when it may.
#[tokio::test(start_paused = true)]
async fn a_new_key_beside_the_one_in_use_is_not_switched_to() {
    for kind in ["signing", "agreement"] {
        let all = one_of_each();
        let new = make(kind, "new", 2);
        // The old one first.
        let both: Vec<Secret> = all.iter().cloned().chain([new.clone()]).collect();
        let (vta, answer) = given(Ok(release(3, &all, &[(new.clone(), None)])));
        let (registry, fetch) = Registry::new(&all, true, answer);
        let stop = registry.hearing(fetch).await;
        registry.is_told(deliver(&new)).await;
        registry.publishes(2, &both);
        *vta.lock().unwrap() = Ok(release(4, &both, &[]));
        registry.is_told(switch(&new)).await;
        assert_eq!(registry.state_of(&new), Some(Active), "{kind}");
        assert_eq!(registry.answers(), ["loaded"], "{kind}");
        stop.cancel();
    }
}

/// `retired` is not said while the VTA still gives the old key for use. A retiring key
/// is held until the later of the dates that the notice and the release give.
#[tokio::test(start_paused = true)]
async fn a_key_retires_as_the_vta_releases_it() {
    for (kind, decrypts, ..) in KINDS {
        let all = one_of_each();
        let (old, new) = (make(kind, kind, 1), make(kind, "new", 2));
        let now = replaced(&all, kind, &new);
        let both: Vec<Secret> = [new.clone()].into_iter().chain(all.clone()).collect();
        let (vta, answer) = given(Ok(release(3, &both, &[])));
        let (registry, fetch) = Registry::new(&all, true, answer);
        let stop = registry.hearing(fetch).await;
        registry.publishes(2, &both);
        let hold = in_an_hour() + HOUR * 5;
        registry.is_told(retire(&new, &old, hold)).await;
        sleep(HOUR).await;
        assert_eq!(registry.state_of(&old), Some(Active), "{kind}");
        assert_eq!(registry.answers(), [""; 0], "{kind}");

        registry.publishes(3, &now);
        let soon = Some(in_an_hour());
        *vta.lock().unwrap() = Ok(release(4, &now, &[(old.clone(), soon)]));
        sleep(HOUR * 3).await;
        assert_eq!(registry.answers(), ["retired"], "{kind}");
        let kept = registry.store.last();
        let mut held = kept.keys().iter();
        let held = held.find(|key| key.held().public() == public(&old));
        assert_eq!(held.is_some(), decrypts, "{kind}");
        if let Some(until) = held.and_then(KeptKey::hold_until) {
            assert!(until > in_an_hour(), "{kind}");
        }
        stop.cancel();
    }
}

/// The same document heard twice is one notice.
#[tokio::test(start_paused = true)]
async fn a_notice_heard_twice_is_answered_once() {
    let all = one_of_each();
    let new = make("signing", "new", 2);
    let (_vta, answer) = given(Ok(release(3, &all, &[(new.clone(), None)])));
    let (registry, fetch) = Registry::new(&all, true, answer);
    let stop = registry.hearing(fetch).await;
    let sent = notice(DID, seconds_now(), deliver(&new)).await;
    registry.is_sent(sent.clone()).await;
    registry.is_sent(sent).await;
    assert_eq!(registry.answers(), ["loaded"]);
    stop.cancel();
}

/// A release from before a notice, which could not be taken up yet, does not stand in
/// for the one that the notice is about.
#[tokio::test(start_paused = true)]
async fn an_earlier_release_does_not_hold_up_a_notice() {
    let all = one_of_each();
    let new = make("signing", "new", 2);
    let (vta, answer) = given(Ok(release(3, &all, &[])));
    let (registry, fetch) = Registry::new(&all, false, answer);
    *registry.published.lock().unwrap() = Some(None);
    let stop = registry.hearing(fetch).await;
    sleep(HOUR / 2).await;
    assert_eq!(registry.asked(), 1, "it waits for the document");
    *registry.published.lock().unwrap() = None;
    *vta.lock().unwrap() = Ok(release(4, &all, &[(new.clone(), None)]));
    registry.is_told(deliver(&new)).await;
    assert_eq!(registry.answers(), ["loaded"]);
    stop.cancel();
}

/// A notice that this release cannot follow still has the keys fetched at once.
#[tokio::test(start_paused = true)]
async fn a_notice_that_cannot_be_read_brings_the_keys() {
    let all = one_of_each();
    let new = make("signing", "new", 2);
    let (_vta, answer) = given(Ok(release(3, &all, &[(new.clone(), None)])));
    let (registry, fetch) = Registry::new(&all, true, answer);
    let stop = registry.hearing(fetch).await;
    let mut unknown = deliver(&new);
    unknown["somethingNew"] = json!(1);
    registry.is_told(unknown).await;
    assert_eq!(registry.state_of(&new), Some(Staged));
    assert_eq!(registry.answers(), [""; 0]);
    stop.cancel();
}

/// Keys come back after a withdrawal when the document lists them, but not one that the
/// VTA has revoked since, though it was not held any more when the notice came.
#[tokio::test(start_paused = true)]
async fn a_key_revoked_after_a_withdrawal_does_not_come_back() {
    for (kind, ..) in KINDS {
        let all = one_of_each();
        let revoked = make(kind, kind, 1);
        let (vta, answer) = given(Err(FetchError::Withdrawn));
        let (registry, mut fetch) = Registry::new(&all, true, answer);
        *registry.vta.context_did.lock().unwrap() = Ok(None);
        fetch.answered(Err(FetchError::Withdrawn)).await;
        assert!(registry.states().is_empty(), "{kind}");
        let stop = registry.hearing(fetch).await;
        *vta.lock().unwrap() = Ok(release(4, &all, &[]));
        let revoke = json!({ "changeId": OTHER, "phase": "revoke", "revoke": [revoked.id] });
        registry.is_told(revoke).await;
        sleep(HOUR).await;
        assert_eq!(registry.state_of(&revoked), None, "{kind}");
        assert_eq!(registry.states().len(), all.len() - 1, "{kind}");
        assert_eq!(registry.answers(), ["revoked"], "{kind}");
        stop.cancel();
    }
}

/// A new key takes the place of a signing key only when the document lists it for
/// signing. Until then the old one stays, also when the release lacks it.
#[tokio::test(start_paused = true)]
async fn a_new_key_not_listed_for_signing_replaces_none() {
    for kind in ["signing", "pq-signing"] {
        for old_signs in [true, false] {
            let all = one_of_each();
            let (old, new) = (make(kind, kind, 1), make(kind, "new", 2));
            let now = replaced(&all, kind, &new);
            let ahead = [(new.clone(), None)];
            let (vta, answer) = given(Ok(release(3, &all, &ahead)));
            let (registry, mut fetch) = Registry::new(&all, true, answer);
            fetch.take_up(release(3, &all, &ahead)).await;
            let stop = registry.hearing(fetch).await;
            let both: Vec<Secret> = [new.clone()].into_iter().chain(all.clone()).collect();
            let mut document = document(&both);
            let signs = document["authentication"].as_array_mut().unwrap();
            signs.retain(|id| *id != json!(new.id) && (old_signs || *id != json!(old.id)));
            document["assertionMethod"] = json!([old.id]);
            registry.document.follow(Followed {
                document: Some(Arc::new(document)),
                version: Some(DocumentVersion {
                    number: 2,
                    id: "2-Qm".to_string(),
                }),
                missing_keys: Vec::new(),
            });
            *vta.lock().unwrap() = Ok(release(4, &now, &[]));
            registry.is_told(switch(&new)).await;
            assert_eq!(registry.state_of(&old), Some(Active), "{kind} {old_signs}");
            assert_eq!(registry.answers(), [""; 0], "{kind} {old_signs}");
            stop.cancel();
        }
    }
}
