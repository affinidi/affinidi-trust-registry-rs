use std::time::{Duration, SystemTime};

use affinidi_tdk::secrets_resolver::secrets::Secret;
use trust_tasks_proof::affinidi::Verifier;
use trust_tasks_proof::affinidi::{SignOptions, sign_trust_task};
use trust_tasks_rs::erase_verifier;
use vta_sdk::keys::KeyType as VtaKeyType;

use super::*;
use crate::held_keys::KeyState::{self, Active, Retiring, Staged};

const DID: &str = "did:webvh:QmA:registry.example";
pub(crate) const HOLDER: &str = "did:key:z6MkTheRegistrysCredential";
pub(crate) const CONTEXT: &str = "registry";

/// The key the VTA of the tests signs with; `seed` 1 is the registry's own VTA.
fn vta_key(seed: u8) -> Secret {
    let mut key = Secret::generate_ed25519(None, Some(&[seed; 32]));
    let public = key.get_public_multikey().unwrap();
    key.id = format!("did:key:{public}#{public}");
    key
}

pub(crate) fn vta_did() -> String {
    vta_key(1).id.split_once('#').unwrap().0.to_string()
}

pub(crate) fn verifier() -> Arc<dyn DynProofVerifier> {
    erase_verifier(Verifier::for_did_key())
}

pub(crate) fn now() -> u64 {
    let since = SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.unwrap().as_secs()
}

pub(crate) fn written(at: u64) -> String {
    let at = std::time::UNIX_EPOCH + Duration::from_secs(at);
    affinidi_time::format_rfc3339_secs(at).unwrap()
}

/// A notice of `did`'s keys issued at `issued_at`, whose payload has the members of
/// `with` too, not signed yet.
fn unsigned(did: &str, issued_at: u64, with: Value) -> Value {
    let mut payload = json!({
        "changeId": "urn:uuid:5f0e7d21-6c3b-4a9e-9d10-2b3c4d5e6f70",
        "did": did,
        "contextId": CONTEXT,
        "adoptBefore": written(issued_at + 3600),
    });
    let members = with.as_object().unwrap().clone();
    payload.as_object_mut().unwrap().extend(members);
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": CHANGED,
        "issuer": vta_did(),
        "recipient": HOLDER,
        "issuedAt": written(issued_at),
        "payload": payload,
    })
}

/// By `key`, under its own DID as the issuer.
async fn signed(document: &Value, key: &Secret) -> Value {
    sign_trust_task(document, key, SignOptions::new())
        .await
        .unwrap()
}

/// As the registry's VTA sends it.
pub(crate) async fn notice(did: &str, issued_at: u64, with: Value) -> Value {
    signed(&unsigned(did, issued_at, with), &vta_key(1)).await
}

/// The challenge a VTA makes for `key`.
pub(crate) fn challenge(change_id: &str, key: &Secret) -> Value {
    let public = key.get_public_multikey().unwrap();
    let kind = VtaKeyType::from_public_multibase(&public).unwrap();
    if possession::is_signing(&kind).unwrap() {
        return json!({ "keyId": key.id, "nonce": possession::fresh_nonce() });
    }
    let value = [7; possession::VALUE_LEN];
    let sealed = possession::seal_value(&kind, &public, change_id, &value).unwrap();
    json!({
        "keyId": key.id,
        "suite": sealed.suite,
        "enc": sealed.enc,
        "ciphertext": sealed.ciphertext,
    })
}

pub(crate) const CHANGE: &str = "urn:uuid:5f0e7d21-6c3b-4a9e-9d10-2b3c4d5e6f70";

fn expected() -> (String, String) {
    (vta_did(), DID.to_string())
}

async fn read_it(document: Value, followed: Option<&Change>) -> Result<Notice, Ignored> {
    let (vta, did) = expected();
    let expected = Expected {
        vta: &vta,
        holder: HOLDER,
        context: CONTEXT,
        did: &did,
    };
    read(document, expected, followed, &verifier(), now()).await
}

pub(crate) async fn follow(document: Value) -> Change {
    match read_it(document, None).await {
        Ok(Notice::Follow(change)) => *change,
        other => panic!("{other:?}"),
    }
}

fn retire() -> Value {
    json!({
        "phase": "retire",
        "switch": [format!("{DID}#new")],
        "retire": [format!("{DID}#old")],
        "holdUntil": written(now() + 7200),
    })
}

/// Only what the registry's own VTA signed, for its credential, about its DID and
/// context, is a notice.
#[tokio::test]
async fn only_the_vtas_word_about_these_keys_counts() {
    let good = unsigned(DID, now(), retire());
    assert!(
        read_it(signed(&good, &vta_key(1)).await, None)
            .await
            .is_ok()
    );

    // Another's word, under its own name or the VTA's.
    let mut others = good.clone();
    others["issuer"] = json!(vta_key(2).id.split_once('#').unwrap().0);
    let others = signed(&others, &vta_key(2)).await;
    let mut renamed = others.clone();
    renamed["issuer"] = json!(vta_did());
    let mut cases = vec![good.clone(), others, renamed];
    for (at, value) in [
        ("/recipient", json!("did:web:other.example")),
        ("/type", json!(ADOPTED)),
        ("/payload/did", json!("did:webvh:QmB:other.example")),
        ("/payload/contextId", json!("another")),
        ("/issuedAt", json!(written(now() + 3600))),
    ] {
        let mut other = good.clone();
        *other.pointer_mut(at).unwrap() = value;
        cases.push(signed(&other, &vta_key(1)).await);
    }
    // Changed on the way.
    let mut forged = signed(&good, &vta_key(1)).await;
    forged["payload"]["retire"] = json!([format!("{DID}#new")]);
    cases.push(forged);
    for (i, case) in cases.into_iter().enumerate() {
        let read = read_it(case, None).await;
        assert!(
            matches!(read, Err(Ignored::NotBelieved(_))),
            "{i}: {read:?}"
        );
    }
}

/// A late or repeated notice changes nothing; a revocation is never too late.
#[tokio::test]
async fn a_late_notice_changes_nothing() {
    let now = now();
    let old = notice(DID, now - MAX_AGE - 60, retire()).await;
    assert!(matches!(read_it(old, None).await, Err(Ignored::Late(_))));

    let mut done = follow(notice(DID, now - 60, retire()).await).await;
    done.settle();
    let switch = json!({ "phase": "switch", "switch": [format!("{DID}#new")] });
    for (issued_at, with, late) in [
        // The same change, though sent again just now.
        (now, switch.clone(), true),
        (now, retire(), false),
        // Another change.
        (
            now - 120,
            json!({ "changeId": "urn:uuid:another-one", "phase": "switch",
            "switch": [format!("{DID}#new")] }),
            true,
        ),
        (
            now - 120,
            json!({ "changeId": "urn:uuid:another-one", "phase": "revoke",
            "revoke": [format!("{DID}#new")] }),
            false,
        ),
    ] {
        let read = read_it(notice(DID, issued_at, with.clone()).await, Some(&done)).await;
        assert_eq!(
            matches!(read, Err(Ignored::Late(_))),
            late,
            "{with} {read:?}"
        );
        assert_eq!(matches!(read, Ok(Notice::Follow(_))), !late, "{with}");
    }
}

/// What this release cannot read completely is the VTA's all the same, so the keys are
/// fetched, but it is not followed.
#[tokio::test]
async fn a_notice_this_release_cannot_read_is_not_followed() {
    let add = [format!("{DID}#new")];
    let key = Secret::generate_ed25519(Some(&add[0]), Some(&[1; 32]));
    let mut unknown = retire();
    unknown["somethingNew"] = json!(1);
    let mut endless = retire();
    endless.as_object_mut().unwrap().remove("holdUntil");
    let mut foreign = retire();
    foreign["retire"] = json!(["did:webvh:QmB:other.example#old"]);
    for with in [
        unknown,
        endless,
        foreign,
        json!({ "phase": "abandon" }),
        json!({ "phase": "revoke" }),
        json!({ "phase": "deliver", "add": add }),
        json!({ "phase": "deliver", "add": add,
            "challenges": [challenge(CHANGE, &key), challenge(CHANGE, &key)] }),
    ] {
        let read = read_it(notice(DID, now(), with.clone()).await, None).await;
        assert!(matches!(read, Ok(Notice::Unreadable(_))), "{with} {read:?}");
    }
}

/// Every kind of key is proved as the VTA checks it, and only by its own private key.
#[tokio::test]
async fn a_challenge_is_answered_with_each_kind_of_key() {
    let id = |name: &str| format!("{DID}#{name}");
    let make = |seed: u8| {
        [
            Secret::generate_ed25519(Some(&id("a")), Some(&[seed; 32])),
            Secret::generate_ml_dsa_65(Some(&id("b")), Some(&[seed; 32])),
            Secret::generate_x25519(Some(&id("c")), Some(&[seed; 32])).unwrap(),
            Secret::generate_mlkem768_x25519(Some(&id("d")), Some(&[seed; 32])),
        ]
    };
    let keys = make(1);
    let ids: Vec<&str> = keys.iter().map(|key| key.id.as_str()).collect();
    let challenges: Vec<Value> = keys.iter().map(|key| challenge(CHANGE, key)).collect();
    let with = json!({ "phase": "deliver", "add": ids, "challenges": challenges });
    let change = follow(notice(DID, now(), with).await).await;
    let held = |keys: &[Secret]| -> Vec<HeldKey> {
        let keys = keys.iter().cloned();
        keys.map(|key| HeldKey::new(key, Staged)).collect()
    };
    let answer = change.answer(DID, "digest", &held(&keys)).await.unwrap();
    assert_eq!(answer["phase"], "loaded");
    assert_eq!(answer["bundleDigest"], "digest");
    let schema = vta_sdk::specs::schema_index::schema_for(ADOPTED).unwrap();
    let mut whole = answer.clone();
    whole["bundleDigest"] = json!("a".repeat(64));
    trust_tasks_rs::validate::against_schema(schema, &whole).unwrap();
    for (key, challenge) in keys.iter().zip(&challenges) {
        let mut proofs = answer["proofs"].as_array().unwrap().iter();
        let proof = proofs
            .find(|proof| proof["keyId"] == json!(key.id))
            .unwrap();
        match challenge["nonce"].as_str() {
            None => assert_eq!(proof["value"], URL_SAFE_NO_PAD.encode([7; 32])),
            Some(nonce) => {
                let public = key.get_public_multikey().unwrap();
                let kind = VtaKeyType::from_public_multibase(&public).unwrap();
                let message = possession::signing_input(CHANGE, DID, &key.id, nonce).unwrap();
                let signature = proof["signature"].as_str().unwrap();
                assert!(possession::signature_verifies(
                    &kind, &public, &message, signature
                ));
            }
        }
    }
    // Another key under the same ids opens nothing.
    assert!(
        change
            .answer(DID, "digest", &held(&make(2)[2..]))
            .await
            .is_err()
    );
    assert!(
        change
            .answer(DID, "digest", &held(&keys[..3]))
            .await
            .is_err()
    );

    // Not yet: the SDK opens a challenge only with the seed of such a key.
    let kem = Secret::generate_ml_kem_1024(Some(&id("e")), Some(&[1; 64]));
    let with = json!({
        "phase": "deliver", "add": [kem.id], "challenges": [challenge(CHANGE, &kem)],
    });
    let change = follow(notice(DID, now(), with).await).await;
    let why = change.answer(DID, "digest", &held(&[kem])).await;
    assert!(why.unwrap_err().contains("expanded form"));
}

/// The signing keys in use are noted once, when the first `switch` is heard. One given
/// later is not taken for an old one, also when there was none to note.
#[tokio::test]
async fn a_switch_is_about_the_keys_in_use_when_it_came() {
    let (old, later) = (ed25519("old", 1, Active), ed25519("later", 4, Active));
    let noted = |keys: &[&HeldKey]| keys.iter().map(|key| key.public().to_string()).collect();
    let with = json!({ "phase": "switch", "switch": [format!("{DID}#new")] });
    for first in [vec![&old], vec![]] {
        let mut change = follow(notice(DID, now(), with.clone()).await).await;
        assert!(!change.may_replace(&old));
        change.note_in_use(|_| noted(&first));
        assert_eq!(change.may_replace(&old), !first.is_empty());

        let again = notice(DID, now(), with.clone()).await;
        let Ok(Notice::Follow(mut again)) = read_it(again, Some(&change)).await else {
            panic!("not followed");
        };
        again.note_in_use(|_| noted(&[&old, &later]));
        assert_eq!(again.may_replace(&old), !first.is_empty());
        assert!(!again.may_replace(&later));
    }

    // A retire that was answered says nothing about a later key with the same id.
    let mut retire = follow(notice(DID, now(), retire()).await).await;
    let retiring = ed25519("old", 1, Retiring);
    assert!(retire.may_replace(&retiring));
    retire.settle();
    assert!(!retire.may_replace(&retiring));
}

/// A cache of 0.33.0 always has the list, and an empty one is not filled later. One
/// that this release writes can be read by 0.33.0, which knows no `null` there.
#[tokio::test]
async fn the_noted_keys_are_kept_as_0_33_0_keeps_them() {
    let with = json!({ "phase": "switch", "switch": [format!("{DID}#new")] });
    let change = follow(notice(DID, now(), with).await).await;
    let mut kept = serde_json::to_value(&change).unwrap();
    assert!(kept.get("replaces").is_none());
    kept["replaces"] = json!([]);
    let mut change: Change = serde_json::from_value(kept).unwrap();
    change.note_in_use(|_| unreachable!("noted already"));
    assert_eq!(
        serde_json::to_value(&change).unwrap()["replaces"],
        json!([])
    );
}

/// A raise adds keys beside those in use, and replaces none.
#[tokio::test]
async fn a_raise_replaces_nothing() {
    let old = ed25519("old", 1, Active);
    let with = json!({ "phase": "switch", "switch": [format!("{DID}#new")] });
    for raise in [false, true] {
        let mut change = follow(notice(DID, now(), with.clone()).await).await;
        // The schema of this release does not know the member yet.
        change.carried = raise.then(|| vec![format!("{DID}#carried")]);
        change.note_in_use(|_| BTreeSet::from([old.public().to_string()]));
        assert_eq!(change.may_replace(&old), !raise);
    }
}

/// Only a signing key is replaced: messages are still sealed to the other kind.
#[tokio::test]
async fn a_key_agreement_key_is_not_replaced() {
    let change = follow(notice(DID, now(), retire()).await).await;
    let x25519 = Secret::generate_x25519(Some(&format!("{DID}#old")), Some(&[1; 32])).unwrap();
    assert!(!change.may_replace(&HeldKey::new(x25519, Retiring)));
    assert!(change.may_replace(&ed25519("old", 1, Retiring)));
}

fn ed25519(name: &str, seed: u8, state: KeyState) -> HeldKey {
    let secret = Secret::generate_ed25519(Some(&format!("{DID}#{name}")), Some(&[seed; 32]));
    HeldKey::new(secret, state)
}

/// An answer is owed for a week after the date the VTA set, and not for ever.
#[tokio::test]
async fn an_answer_is_not_owed_for_ever() {
    let now = now();
    let mut change = follow(notice(DID, now, retire()).await).await;
    let adopt_before = now + 3600;
    assert!(change.owes_answer(adopt_before + LATE));
    assert!(!change.owes_answer(adopt_before + LATE + 1));
    change.settle();
    assert!(!change.owes_answer(now));
}

/// When the new key has the id of the one in use, it is the new one that is proved.
#[tokio::test]
async fn of_two_keys_with_one_id_the_new_one_is_proved() {
    let id = format!("{DID}#key");
    let key = |seed: u8| Secret::generate_ed25519(Some(&id), Some(&[seed; 32]));
    let (old, new) = (key(1), key(2));
    let asked = challenge(CHANGE, &new);
    let with = json!({ "phase": "deliver", "add": [id], "challenges": [asked] });
    let change = follow(notice(DID, now(), with).await).await;
    let held = [HeldKey::new(old, Active), HeldKey::new(new.clone(), Staged)];
    let answer = change.answer(DID, "digest", &held).await.unwrap();
    let public = new.get_public_multikey().unwrap();
    let kind = VtaKeyType::from_public_multibase(&public).unwrap();
    let nonce = asked["nonce"].as_str().unwrap();
    let message = possession::signing_input(CHANGE, DID, &id, nonce).unwrap();
    let signature = answer["proofs"][0]["signature"].as_str().unwrap();
    assert!(possession::signature_verifies(
        &kind, &public, &message, signature
    ));
}
