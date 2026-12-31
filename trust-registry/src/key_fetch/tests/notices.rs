//! The VTA changes the registry's keys, and hears of it only what is true.

use super::*;
use crate::key_change::tests::{CHANGE, challenge, notice, now as seconds_now, verifier, written};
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
        *vta.lock().unwrap() = Ok(match decrypts {
            true => release(4, &now, &[(old.clone(), Some(hold))]),
            false => release(4, &both, &[]),
        });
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

            // Repeated, it leaves the replacement alone; and a VTA that gave the old
            // one again would not bring it back.
            registry.is_told(revoke).await;
            assert_eq!(registry.state_of(&new), Some(Active), "{kind} {same_id}");
            stop.cancel();
            let (registry, mut fetch) = restarted(&registry);
            if !same_id {
                registry.lists(3, &now);
                let retiring = [(old.clone(), Some(in_an_hour()))];
                fetch.take_up(release(5, &now, &retiring)).await;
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
