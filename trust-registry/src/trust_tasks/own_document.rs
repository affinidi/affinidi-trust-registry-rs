//! The registry's own DID document, which says which of its keys sign and
//! with how many algorithms.
//!
//! Position in a profile says nothing about a key's role: a profile may hold a
//! key that is staged for a rotation, one the document no longer lists, or one
//! that signs attestations only. So the registry reads its keys from the
//! document its peers verify against, by role (`authentication`, narrowed by
//! `keyRoles`), and keeps reading it ([`own_did`](crate::own_did)): a posture
//! raised or a key removed after startup is followed without a restart. Keys the
//! registry does not hold yet are not fetched here.

use affinidi_tdk::did_common::Document;
use affinidi_tdk::did_common::verification_method::{VerificationMethod, VerificationRelationship};
#[cfg(feature = "vta")]
use affinidi_tdk::secrets_resolver::secrets::KeyType;
use affinidi_tdk::secrets_resolver::secrets::Secret;

use affinidi_did_common::scid::strip_scid_src;

#[cfg(feature = "vta")]
use crate::held_keys::HeldKey;
pub use crate::own_did::REFRESH_INTERVAL;

/// One verification method the document lists.
pub(crate) struct ListedMethod {
    id: String,
    /// Multicodec and public key, when the method's key can be read.
    key: Option<(u64, Vec<u8>)>,
}

impl ListedMethod {
    /// `method`, unless it is revoked or expired.
    fn in_force(id: &str, method: &VerificationMethod) -> Option<Self> {
        in_force(method).then(|| Self {
            id: id.to_string(),
            key: method.decode_public_key().ok(),
        })
    }

    /// Its absolute DID URL.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// Whether `secret` is this method's private half: the same id and, where
    /// the document's key can be read, the same key.
    pub(crate) fn is(&self, secret: &Secret) -> bool {
        if strip_scid_src(&secret.id) != self.id {
            return false;
        }
        match (&self.key, public_key(secret)) {
            (Some(listed), Some(held)) => same_key(listed, &held),
            _ => true,
        }
    }

    /// Whether `secret` is this method's private half, with a key that can be
    /// compared: what [`is`](Self::is) takes on trust is no proof here.
    fn is_exactly(&self, secret: &Secret) -> bool {
        self.key.is_some() && public_key(secret).is_some() && self.is(secret)
    }

    /// Whether its key signs a classical suite the registry can sign with.
    pub(crate) fn is_classical(&self) -> bool {
        self.key.as_ref().is_some_and(|(codec, _)| {
            [
                affinidi_encoding::ED25519_PUB,
                affinidi_encoding::P256_PUB,
                affinidi_encoding::P384_PUB,
            ]
            .contains(codec)
        })
    }
}

/// The multicodec and public key of `secret`.
fn public_key(secret: &Secret) -> Option<(u64, Vec<u8>)> {
    let multikey = secret.get_public_multikey().ok()?;
    affinidi_encoding::decode_multikey_with_codec(&multikey).ok()
}

/// Whether two decoded keys are the same. A P-256 or P-384 point may be
/// written compressed or not, so only its x coordinate is compared.
fn same_key(a: &(u64, Vec<u8>), b: &(u64, Vec<u8>)) -> bool {
    let x = |key: &(u64, Vec<u8>)| -> Option<Vec<u8>> {
        let len = match key.0 {
            affinidi_encoding::P256_PUB => 32,
            affinidi_encoding::P384_PUB => 48,
            _ => return None,
        };
        key.1.get(1..=len).map(<[u8]>::to_vec)
    };
    a.0 == b.0 && (a.1 == b.1 || matches!((x(a), x(b)), (Some(a), Some(b)) if a == b))
}

/// The verification methods `document` lists for operational messages, which
/// Trust Task replies are, in the document's order (VTI-KEY-081, VTI-KEY-082):
///
/// - a document with key roles: those `keyRoles.operational` names, else the
///   `authentication` entries that are not `attestation` keys;
/// - any other document: its `authentication` entries.
///
/// Every one must be listed under `authentication`, where a requester looks
/// for the key of a reply's proof. A method marked `revoked`, or whose
/// `expires` has passed or cannot be read, is left out.
pub(crate) fn operational_methods(document: &Document) -> Vec<ListedMethod> {
    let absolute = |id: &str| absolute(document, id);
    let listed = listed(document, &document.authentication);
    let role = |name: &str| -> Vec<String> {
        document
            .parameters_set
            .get("keyRoles")
            .and_then(|roles| roles.get(name))
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| match entry {
                serde_json::Value::String(id) => Some(absolute(id)),
                entry => entry.get("id")?.as_str().map(absolute),
            })
            .collect()
    };
    let operational = role("operational");
    let attestation = role("attestation");
    let ids: Vec<String> = if operational.is_empty() {
        listed.iter().map(|(id, _)| id.clone()).collect()
    } else {
        operational
    };
    ids.into_iter()
        .filter(|id| !attestation.contains(id))
        .filter_map(|id| listed.iter().find(|(listed, _)| *listed == id))
        .filter_map(|(id, method)| Some((id, (*method)?)))
        .filter_map(|(id, method)| ListedMethod::in_force(id, method))
        .collect()
}

/// The verification methods `document` lists under `keyAgreement`, which open
/// messages sealed to the registry, less those revoked or expired.
pub(crate) fn key_agreement_methods(document: &Document) -> Vec<ListedMethod> {
    listed(document, &document.key_agreement)
        .into_iter()
        .filter_map(|(id, method)| ListedMethod::in_force(&id, method?))
        .collect()
}

/// What a document lists for each of the two uses the registry has for a key.
pub(crate) struct ListedKeys {
    signs: Vec<ListedMethod>,
    decrypts: Vec<ListedMethod>,
    /// Those of every relationship, less the revoked. An expired one is listed.
    any: Vec<ListedMethod>,
    /// Every method, and whether it is marked as revoked.
    every: Vec<(ListedMethod, bool)>,
}

impl ListedKeys {
    pub(crate) fn of(document: &Document) -> Self {
        Self {
            signs: operational_methods(document),
            decrypts: key_agreement_methods(document),
            any: relationships(document)
                .into_iter()
                .flat_map(|relationship| listed(document, relationship))
                .filter_map(|(id, method)| {
                    let method = method?;
                    let key = method.decode_public_key().ok();
                    (method.revoked.is_none()).then_some(ListedMethod { id, key })
                })
                .collect(),
            every: every_method(document),
        }
    }

    /// The same for a document whose version nothing proves: what it marks as revoked is
    /// no reason to give a key up for good.
    #[cfg(feature = "vta")]
    pub(crate) fn revoking_none(mut self) -> Self {
        for (_, revoked) in &mut self.every {
            *revoked = false;
        }
        self
    }

    /// The key among `held` that the registry sends with: the first X25519 key the
    /// document lists for key agreement.
    #[cfg(feature = "vta")]
    pub(crate) fn sends_with<'a>(&self, held: &'a [HeldKey]) -> Option<&'a HeldKey> {
        self.decrypts.iter().find_map(|method| {
            let mut held = held
                .iter()
                .filter(|key| key.secret().get_key_type() == KeyType::X25519);
            held.find(|key| method.is_exactly(key.secret()))
        })
    }

    /// Whether `key`, which the VTA released, is the one the document lists by its id;
    /// one the VTA calls `active` has to be there.
    ///
    /// # Errors
    /// Why not.
    #[cfg(feature = "vta")]
    pub(crate) fn fits(&self, key: &Secret, active: bool) -> Result<(), String> {
        let id = strip_scid_src(&key.id);
        match self.every.iter().find(|(method, _)| method.id == id) {
            Some((method, _)) if method.is_exactly(key) => Ok(()),
            Some(_) => Err(format!("{id} has another public key there")),
            None if active => Err(format!("{id} is active, and is not there")),
            None => Ok(()),
        }
    }

    /// No key has both uses, so the lists need not be told apart by one.
    fn all(&self) -> impl Iterator<Item = &ListedMethod> {
        self.signs.iter().chain(&self.decrypts)
    }
}

impl crate::held_keys::Listed for ListedKeys {
    fn lists(&self, key: &Secret) -> bool {
        self.all().any(|method| method.is_exactly(key))
    }

    fn may_list(&self, key: &Secret) -> bool {
        self.all().any(|method| method.is(key))
    }

    fn lists_for_any_use(&self, key: &Secret) -> bool {
        self.any.iter().any(|method| method.is(key))
    }

    fn revokes(&self, key: &Secret) -> bool {
        let Some(held) = public_key(key) else {
            return false;
        };
        let of = |method: &ListedMethod| method.key.as_ref().is_some_and(|k| same_key(k, &held));
        self.every
            .iter()
            .any(|(method, revoked)| *revoked && of(method))
    }
}

/// `id`, which may be relative to `document`, as an absolute DID URL.
fn absolute(document: &Document, id: &str) -> String {
    match id.strip_prefix('#') {
        Some(fragment) => format!("{}#{fragment}", strip_scid_src(document.id.as_str())),
        None => strip_scid_src(id).into_owned(),
    }
}

/// The methods a verification relationship of `document` names, by absolute id.
fn listed<'a>(
    document: &'a Document,
    relationship: &'a [VerificationRelationship],
) -> Vec<(String, Option<&'a VerificationMethod>)> {
    relationship
        .iter()
        .filter_map(|entry| match entry {
            VerificationRelationship::Reference(id) => {
                let id = absolute(document, id);
                let method = document
                    .verification_method
                    .iter()
                    .find(|m| absolute(document, m.id.as_str()) == id);
                Some((id, method))
            }
            VerificationRelationship::VerificationMethod(m) => {
                Some((absolute(document, m.id.as_str()), Some(m.as_ref())))
            }
            _ => None,
        })
        .collect()
}

/// Every method of `document`, also one that only a relationship has, or that none
/// names, as a revoked one often is; and whether it is marked as revoked.
fn every_method(document: &Document) -> Vec<(ListedMethod, bool)> {
    let embedded = relationships(document)
        .into_iter()
        .flatten()
        .filter_map(|entry| match entry {
            VerificationRelationship::VerificationMethod(method) => Some(method.as_ref()),
            _ => None,
        });
    let every = document.verification_method.iter().chain(embedded);
    every
        .map(|method| {
            let listed = ListedMethod {
                id: absolute(document, method.id.as_str()),
                key: method.decode_public_key().ok(),
            };
            (listed, method.revoked.is_some())
        })
        .collect()
}

/// The verification relationships of `document`.
fn relationships(document: &Document) -> [&Vec<VerificationRelationship>; 5] {
    [
        &document.authentication,
        &document.assertion_method,
        &document.key_agreement,
        &document.capability_invocation,
        &document.capability_delegation,
    ]
}

/// Whether `method` is neither revoked nor expired.
fn in_force(method: &VerificationMethod) -> bool {
    method.revoked.is_none()
        && method.expires.as_deref().is_none_or(|expires| {
            affinidi_time::parse_rfc3339(expires).is_ok_and(|at| at > affinidi_time::now())
        })
}

/// DID documents for tests of what a posture and key roles change.
#[cfg(test)]
pub(crate) mod fixtures {
    use affinidi_tdk::did_common::Document;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use serde_json::{Value, json};

    pub(crate) fn ed25519(did: &str, name: &str, seed: u8) -> Secret {
        Secret::generate_ed25519(Some(&format!("{did}#{name}")), Some(&[seed; 32]))
    }

    pub(crate) fn ml_dsa_65(did: &str, name: &str, seed: u8) -> Secret {
        Secret::generate_ml_dsa_65(Some(&format!("{did}#{name}")), Some(&[seed; 32]))
    }

    /// `did`'s document listing `operational` under `authentication`, in that
    /// order, as a key-role identity that declares `posture`; with `None`, one
    /// without key roles or a posture.
    pub(crate) fn document_json(
        did: &str,
        operational: &[&Secret],
        posture: Option<&str>,
    ) -> Value {
        let ids: Vec<&str> = operational.iter().map(|s| s.id.as_str()).collect();
        let methods: Vec<Value> = operational
            .iter()
            .map(|s| {
                json!({
                    "id": s.id,
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": s.get_public_multikey().expect("multikey"),
                })
            })
            .collect();
        let mut document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": methods,
            "authentication": ids,
        });
        if let Some(posture) = posture {
            document["keyRoles"] = json!({ "operational": ids });
            document["cryptoPosture"] = json!(posture);
        }
        document
    }

    pub(crate) fn document(did: &str, operational: &[&Secret], posture: Option<&str>) -> Document {
        parse(document_json(did, operational, posture))
    }

    pub(crate) fn parse(document: Value) -> Document {
        serde_json::from_value(document).expect("a DID document")
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{document, document_json, ed25519, parse};
    use super::*;
    use serde_json::json;

    const DID: &str = "did:web:registry.example";

    fn ids(document: &Document) -> Vec<String> {
        operational_methods(document)
            .iter()
            .map(|m| m.id().to_string())
            .collect()
    }

    #[test]
    fn without_key_roles_the_authentication_keys_are_operational() {
        let (a, b) = (ed25519(DID, "a", 1), ed25519(DID, "b", 2));
        assert_eq!(
            ids(&document(DID, &[&b, &a], None)),
            [b.id.clone(), a.id.clone()]
        );
    }

    /// Relative references, as a did:peer document writes them.
    #[test]
    fn relative_references_are_read_as_the_documents_own() {
        let a = ed25519(DID, "key-1", 1);
        let mut json = document_json(DID, &[&a], None);
        json["authentication"] = json!(["#key-1"]);
        let methods = operational_methods(&parse(json));
        assert_eq!(methods.len(), 1);
        assert!(methods[0].is(&a));
    }

    /// `keyRoles` narrows `authentication`, never widens it.
    #[test]
    fn key_roles_choose_among_the_authentication_keys() {
        let (a, b, c) = (
            ed25519(DID, "a", 1),
            ed25519(DID, "b", 2),
            ed25519(DID, "c", 3),
        );
        let mut json = document_json(DID, &[&a, &b, &c], Some("classical"));
        json["keyRoles"] = json!({ "operational": ["#b", "#elsewhere"] });
        assert_eq!(ids(&parse(json.clone())), std::slice::from_ref(&b.id));

        json["keyRoles"] = json!({ "attestation": ["#a"] });
        assert_eq!(ids(&parse(json.clone())), [b.id.clone(), c.id.clone()]);

        json["authentication"] = json!(["#a", "#c"]);
        json["keyRoles"] = json!({ "operational": ["#b"] });
        assert!(ids(&parse(json)).is_empty(), "not under authentication");
    }

    #[test]
    fn revoked_and_expired_methods_are_left_out() {
        let (a, b, c, d) = (
            ed25519(DID, "a", 1),
            ed25519(DID, "b", 2),
            ed25519(DID, "c", 3),
            ed25519(DID, "d", 4),
        );
        let mut json = document_json(DID, &[&a, &b, &c, &d], None);
        json["verificationMethod"][0]["revoked"] = json!("2026-01-01T00:00:00Z");
        json["verificationMethod"][1]["expires"] = json!("2026-01-01T00:00:00Z");
        json["verificationMethod"][2]["expires"] = json!("2999-01-01T00:00:00Z");
        json["verificationMethod"][3]["expires"] = json!("soon");
        assert_eq!(ids(&parse(json)), std::slice::from_ref(&c.id));
    }

    /// A key is revoked under every id and wherever the method is, but only when the
    /// document says so of the key itself.
    #[cfg(feature = "vta")]
    #[test]
    fn a_revoked_key_is_known_by_its_public_key() {
        use crate::held_keys::Listed;
        let (a, b) = (ed25519(DID, "a", 1), ed25519(DID, "b", 2));
        let revokes = |json: &serde_json::Value, key: &Secret| {
            ListedKeys::of(&parse(json.clone())).revokes(key)
        };
        let mut json = document_json(DID, &[&a, &b], None);
        assert!(!revokes(&json, &a));
        json["verificationMethod"][0]["revoked"] = json!("2026-01-01T00:00:00Z");
        assert!(revokes(&json, &a) && !revokes(&json, &b));
        let unproven = ListedKeys::of(&parse(json.clone())).revoking_none();
        assert!(!unproven.revokes(&a) && !unproven.lists(&a));
        assert!(revokes(&json, &ed25519(DID, "other", 1)));
        assert!(!revokes(&json, &ed25519(DID, "a", 3)), "the id alone");

        let method = json["verificationMethod"][0].clone();
        let mut embedded = document_json(DID, &[&b], None);
        for relationship in ["authentication", "keyAgreement", "capabilityDelegation"] {
            let mut json = embedded.clone();
            json[relationship] = json!([method]);
            assert!(revokes(&json, &a) && !revokes(&json, &b), "{relationship}");
        }
        let mut unreadable = method;
        unreadable["publicKeyMultibase"] = json!("zz");
        embedded["authentication"] = json!([unreadable]);
        assert!(!revokes(&embedded, &a));
    }

    /// A released key is compared with the method of its id. The VTA can name it with
    /// the place the log of a `did:scid` is read from.
    #[cfg(feature = "vta")]
    #[test]
    fn a_released_key_is_the_one_the_document_has() {
        let did = "did:scid:vh:1:QmA";
        let (a, b) = (ed25519(did, "a", 1), ed25519(did, "b", 2));
        let listed = ListedKeys::of(&document(did, &[&a], None));
        let with_src = |key: &str, seed| ed25519(&format!("{did}?src=registry.example"), key, seed);
        for key in [&a, &with_src("a", 1)] {
            assert!(listed.fits(key, true).is_ok());
        }
        for active in [true, false] {
            assert!(
                listed.fits(&with_src("a", 2), active).is_err(),
                "another key"
            );
            assert_eq!(listed.fits(&b, active).is_ok(), !active, "not there");
        }
    }

    /// The same id with another key is not the held key: a reply signed with
    /// it would not verify.
    #[test]
    fn a_method_is_matched_by_key_as_well_as_id() {
        let listed = ed25519(DID, "a", 1);
        let methods = operational_methods(&document(DID, &[&listed], None));
        assert!(methods[0].is(&listed));
        assert!(!methods[0].is(&ed25519(DID, "a", 2)), "another key");
        assert!(!methods[0].is(&ed25519(DID, "b", 1)), "another id");
    }

    /// A P-256 key is written compressed in a Multikey and as two coordinates
    /// in a JWK.
    #[test]
    fn a_p256_key_matches_in_either_encoding() {
        let held = Secret::generate_p256(Some(&format!("{DID}#a")), None).expect("p256");
        let mut json = document_json(DID, &[&held], None);
        assert!(operational_methods(&parse(json.clone()))[0].is(&held));

        let secret = serde_json::to_value(&held).expect("serialises");
        let mut jwk = secret["privateKeyJwk"].clone();
        assert!(jwk.is_object(), "{:?}", secret.as_object().map(|o| o.len()));
        jwk.as_object_mut().expect("an object").remove("d");
        let method = &mut json["verificationMethod"][0];
        method
            .as_object_mut()
            .expect("an object")
            .remove("publicKeyMultibase");
        method["type"] = json!("JsonWebKey2020");
        method["publicKeyJwk"] = jwk;
        assert!(operational_methods(&parse(json))[0].is(&held));
    }
}
