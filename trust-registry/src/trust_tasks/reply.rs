//! Signing the registry's replies.
//!
//! Every document the registry sends back — a `#response` or a
//! `trust-task-error` — is an operational message from the registry
//! (VTI-OPS-021, VTI-KEY-106): it names the registry as its `issuer` and
//! carries a Data Integrity proof by the registry's operational key, with the
//! proof purpose `authentication`.
//!
//! A transport that authenticates its sender does not relieve the registry of
//! this. A requester correlates a reply by its `threadId`, which is a value it
//! put on the wire itself, so without a proof anyone who saw a request could
//! answer it. Rejections are signed for the same reason as successes: a forged
//! `permissionDenied` would make a requester give up on a write that would have
//! succeeded, and a requester that accepted unsigned errors would have no way
//! to tell it from the real one.
//!
//! # Which keys sign
//!
//! The registry's own DID document decides, by role: a held key signs only when
//! the document lists it as an operational key
//! ([`own_document`](crate::trust_tasks::own_document)). The document's
//! cryptographic posture decides how many: a registry whose effective posture
//! is `hybrid` or `pq` signs every reply with a proof set, one proof by its
//! classical key and one by its ML-DSA-65 key. The operator can set a minimum
//! posture (`TR_MIN_CRYPTO_POSTURE`) that no document lowers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use affinidi_did_common::posture::{CryptoPosture, crypto_posture};
use affinidi_did_common::scid::strip_scid_src;
use affinidi_tdk::did_common::Document;
use affinidi_tdk::secrets_resolver::secrets::{KeyType, Secret};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tracing::{debug, error, info, warn};
use trust_tasks_proof::affinidi::{
    AffinidiSigner, CryptoSuite, SignOptions, sign_trust_task, sign_trust_task_set,
};
use trust_tasks_rs::TrustTask;

use crate::trust_tasks::own_document::operational_methods;
use crate::trust_tasks::proof::WRITE_PROOF_PURPOSE;

/// The registry's operational signing keys, which sign every reply.
///
/// # A classical registry
///
/// Its document declares no cryptographic posture, or `classical`. A reply
/// carries one proof, in the family of the suite the request's proof names
/// ([`sign_answering`](Self::sign_answering)), read before that proof is
/// checked (a read's proof is not checked at all):
///
/// - an ML-DSA suite is answered with the registry's ML-DSA key of the same
///   parameter set, else its first ML-DSA key (ML-DSA-87 for a
///   `setup-trust-registry --post-quantum` profile, so an ML-DSA-44 or
///   ML-DSA-65 request gets an `mldsa87-jcs-2024` reply);
/// - every other request (signed with Ed25519 or P-256, unsigned, or under a
///   suite the registry does not know) is answered with the default key.
///
/// The suite only chooses how the requester's own reply is signed: it travels
/// inside the authcrypt envelope (or TLS), so no one else can change it. A
/// requester whose trust-tasks-proof cannot verify ML-DSA cannot sign with it
/// either, so it gets an ML-DSA reply only from a registry with no Ed25519 or
/// P-256 key, whose default key is ML-DSA. A registry with classical keys only
/// answers every request with its classical key.
///
/// # A hybrid or post-quantum registry
///
/// Its document's effective posture is `hybrid` or `pq`. Every reply carries a
/// proof set, whatever the request was signed with: one proof by the classical
/// key and one by the ML-DSA-65 key the document lists. Such a registry never
/// answers with less than its document promises: when it does not hold a key
/// the set needs, it signs nothing and says so in its log.
///
/// Clones share their state: a document [adopted](Self::adopt) through one is
/// used by all.
#[derive(Clone)]
pub struct ReplySigner {
    /// The registry's DID, which every key belongs to.
    did: Arc<str>,
    /// Replaced whole, never changed in place, so each reply is signed from
    /// one consistent reading of the document.
    state: Arc<RwLock<Arc<State>>>,
    /// The lowest posture the operator accepts, whatever the document says
    /// ([`with_minimum_posture`](Self::with_minimum_posture)).
    /// `classical` when none is set: every document asks for that at least.
    minimum: CryptoPosture,
    /// Read while a reply is being signed.
    signing: Arc<tokio::sync::RwLock<()>>,
    /// The keys were withdrawn. Beside the state, so that one who still has the
    /// keys there were before cannot bring them back.
    withdrawn: Arc<AtomicBool>,
}

/// The posture the registry acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnPosture {
    /// The effective posture of its DID document, or the operator's minimum
    /// where that is stricter.
    Known(CryptoPosture),
    /// The published document has not been read yet and may turn out to be
    /// hybrid: the registry holds the ML-DSA-65 key such an identity has, or no
    /// signing key at all, which says nothing either way.
    Unread,
}

/// The keys held, and which of them sign.
struct State {
    held: Arc<[SigningKey]>,
    /// What the document alone asks for, for noticing that it asks for less.
    document: OwnPosture,
    /// That, or the operator's minimum where it is stricter.
    posture: OwnPosture,
    choice: Choice,
}

/// Which keys sign a reply.
#[derive(Clone)]
enum Choice {
    /// One proof, by the key that answers the request.
    One {
        /// Answers every request that is not ML-DSA-signed: the first Ed25519
        /// or P-256 key, or the first signing key when there is neither.
        default: SigningKey,
        /// The ML-DSA keys, which answer ML-DSA-signed requests. Empty for a
        /// registry with classical keys only.
        post_quantum: Vec<SigningKey>,
    },
    /// One proof by each of these keys, on every reply.
    All(Vec<SigningKey>),
    /// No reply can be signed as the document asks; the reason.
    Nothing(String),
}

impl Choice {
    /// One proof per reply, by one of `keys`; `None` when there are none.
    fn one_of(keys: Vec<SigningKey>) -> Option<Self> {
        let default = keys
            .iter()
            .find(|k| !k.is_ml_dsa())
            .or_else(|| keys.first())?
            .clone();
        Some(Self::One {
            default,
            post_quantum: keys.into_iter().filter(SigningKey::is_ml_dsa).collect(),
        })
    }

    /// The verification methods with their public keys and suites, for comparing
    /// and logging. The id alone would not tell a key from its replacement.
    fn describe(&self) -> Vec<String> {
        let name = |k: &SigningKey| {
            let public = k.secret.get_public_multikey().unwrap_or_default();
            format!("{} ({}, {public})", k.secret.id, k.suite)
        };
        match self {
            Self::One {
                default,
                post_quantum,
            } => std::iter::once(default)
                .chain(
                    post_quantum
                        .iter()
                        .filter(|k| k.secret.id != default.secret.id),
                )
                .map(name)
                .collect(),
            Self::All(keys) => keys.iter().map(name).collect(),
            Self::Nothing(_) => Vec::new(),
        }
    }
}

/// The suite of `doc`'s proof, which picks the key that signs the reply.
///
/// Of a proof set, an ML-DSA member's when it has one: the requester signs
/// with ML-DSA, so it can verify it.
pub(crate) fn requested_suite<P>(doc: &TrustTask<P>) -> Option<&str> {
    let suites = || doc.proof.iter().flatten().map(|p| p.cryptosuite.as_str());
    suites()
        .find(|suite| suite.starts_with(ML_DSA_SUITE_PREFIX))
        .or_else(|| suites().next())
}

/// What the name of every ML-DSA cryptosuite starts with.
const ML_DSA_SUITE_PREFIX: &str = "mldsa";

/// One key a reply can be signed with, and the suite it signs.
#[derive(Clone)]
struct SigningKey {
    secret: Arc<Secret>,
    suite: CryptoSuite,
}

impl SigningKey {
    fn new(mut secret: Secret) -> Option<Self> {
        let suite = suite_for(secret.get_key_type())?;
        if let Some(id) = did_key_vm_id(&secret) {
            secret.id = id;
        }
        Some(Self {
            secret: Arc::new(secret),
            suite,
        })
    }

    fn is_ml_dsa(&self) -> bool {
        matches!(
            self.suite,
            CryptoSuite::MlDsa44Jcs2024 | CryptoSuite::MlDsa65Jcs2024 | CryptoSuite::MlDsa87Jcs2024
        )
    }

    async fn sign<P: Serialize + DeserializeOwned>(
        &self,
        doc: &TrustTask<P>,
    ) -> Result<TrustTask<P>, String> {
        let value = serde_json::to_value(doc).map_err(|e| e.to_string())?;
        let signed = sign_trust_task(
            &value,
            self.secret.as_ref(),
            SignOptions::new()
                .with_proof_purpose(WRITE_PROOF_PURPOSE)
                .with_cryptosuite(self.suite),
        )
        .await
        .map_err(|e| format!("with {}: {e}", self.secret.id))?;
        serde_json::from_value(signed).map_err(|e| e.to_string())
    }
}

/// `doc` with a proof set: one proof by each of `keys`, over the same document.
async fn sign_with_all<P: Serialize + DeserializeOwned>(
    keys: &[SigningKey],
    doc: &TrustTask<P>,
) -> Result<TrustTask<P>, String> {
    // A set of one is a single proof, which every verifier reads.
    if let [only] = keys {
        return only.sign(doc).await;
    }
    let value = serde_json::to_value(doc).map_err(|e| e.to_string())?;
    let signers: Vec<&dyn AffinidiSigner> = keys
        .iter()
        .map(|k| k.secret.as_ref() as &dyn AffinidiSigner)
        .collect();
    let signed = sign_trust_task_set(
        &value,
        &signers,
        SignOptions::new().with_proof_purpose(WRITE_PROOF_PURPOSE),
    )
    .await
    .map_err(|e| format!("with a proof set: {e}"))?;
    serde_json::from_value(signed).map_err(|e| e.to_string())
}

/// The id an ML-DSA did:key's verification method has, `did:key:u…#vm`
/// (w3c-ccg/did-key-spec#78), for a key a profile still names by the earlier
/// `did:key:u…#u…`. A did:key has one key, so both name the same one, but no
/// resolved document lists the earlier id. `None` for any other key.
fn did_key_vm_id(secret: &Secret) -> Option<String> {
    let (did, fragment) = secret.id.split_once('#')?;
    let ml_dsa = matches!(
        secret.get_key_type(),
        KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87
    );
    (ml_dsa
        && did.strip_prefix("did:key:") == Some(fragment)
        && secret
            .get_public_multikey()
            .is_ok_and(|key| key == fragment))
    .then(|| format!("{did}#vm"))
}

impl std::fmt::Debug for ReplySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state();
        f.debug_struct("ReplySigner")
            .field("did", &self.did)
            .field("posture", &state.posture)
            .field("keys", &state.choice.describe())
            .finish_non_exhaustive()
    }
}

/// The cryptosuite a key of `key_type` signs with, or `None` for a key that
/// cannot sign a Trust Task (an X25519 key-agreement key, say).
///
/// The suite follows from the key; nothing else chooses it. ML-DSA, one
/// suite per parameter set:
///
/// - ML-DSA-44 signs `mldsa44-jcs-2024` and ML-DSA-65 `mldsa65-jcs-2024`
///   (W3C Quantum-Resistant Cryptosuites);
/// - ML-DSA-87 signs `mldsa87-jcs-2024`, which the W3C suites do not define:
///   affinidi-data-integrity defines it after them (JCS, SHA-512, base58btc)
///   and makes it the suite of an ML-DSA-87 key.
///
/// The `proofValue` is base64url (`u`) for `mldsa44-jcs-2024` and
/// `mldsa65-jcs-2024`, as W3C Quantum-Resistant Cryptosuites v1.0 requires,
/// and base58btc (`z`) for `mldsa87-jcs-2024`, as affinidi-data-integrity
/// 0.10.2 and later sign them. A requester verifying with trust-tasks-proof
/// 0.46.1 or later admits all three; one on an earlier trust-tasks-proof
/// refuses an ML-DSA-44 or ML-DSA-65 reply.
///
/// A key with no suite is passed over: [`ReplySigner::from_profile`] goes on
/// to the profile's next signing key.
fn suite_for(key_type: KeyType) -> Option<CryptoSuite> {
    match key_type {
        KeyType::Ed25519 => Some(CryptoSuite::EddsaJcs2022),
        KeyType::P256 | KeyType::P384 => Some(CryptoSuite::EcdsaJcs2019),
        KeyType::MlDsa44 => Some(CryptoSuite::MlDsa44Jcs2024),
        KeyType::MlDsa65 => Some(CryptoSuite::MlDsa65Jcs2024),
        KeyType::MlDsa87 => Some(CryptoSuite::MlDsa87Jcs2024),
        _ => None,
    }
}

impl ReplySigner {
    /// Sign every reply with `secret`. Its `id` must be a verification method
    /// of the registry's DID, listed there under `authentication`; `None` if
    /// it is not a key type that can sign.
    pub fn new(secret: Secret) -> Option<Self> {
        let did: Arc<str> = secret.id.split('#').next().unwrap_or_default().into();
        Self::holding(did, vec![SigningKey::new(secret)?])
    }

    /// The operational keys among a DIDComm profile's `secrets`: the signing
    /// keys that are verification methods of `did`. The profile's other keys
    /// are key-agreement keys, which cannot sign. `None` when it holds no
    /// signing key.
    ///
    /// Until a DID document is [adopted](Self::adopt), the registry is taken
    /// for classical and every signing key of the profile for operational.
    pub fn from_profile(did: &str, secrets: &[Secret]) -> Option<Self> {
        Self::holding(did.into(), signing_keys(did, secrets))
    }

    /// Choose among the signing keys of `secrets` from now on, as `document`
    /// says, instead of those held until now. Without a document, as before one
    /// was read. Replies being signed are finished with the keys they began
    /// with. Returns whether another key signs.
    ///
    /// # Errors
    /// The document is another DID's. Nothing changes.
    pub(crate) fn hold(
        &self,
        secrets: &[Secret],
        document: Option<&Document>,
    ) -> Result<bool, String> {
        let held: Arc<[SigningKey]> = signing_keys(&self.did, secrets).into();
        if let Some(document) = document {
            return self.choose_among(document, Some(held));
        }
        let before = self.state();
        let classical = OwnPosture::Known(CryptoPosture::Classical);
        let choice = match both_algorithms(&held) {
            Some(both) if before.posture != classical => Choice::All(both),
            None if matches!(before.posture, OwnPosture::Known(p) if p != CryptoPosture::Classical) => {
                Choice::Nothing(self.below_minimum("the registry holds no ML-DSA-65 key"))
            }
            _ => Choice::one_of(held.to_vec()).unwrap_or_else(|| {
                Choice::Nothing("the registry holds no signing key".to_string())
            }),
        };
        let changed = choice.describe() != before.choice.describe();
        self.replace(State {
            held,
            document: before.document,
            posture: before.posture,
            choice,
        });
        Ok(changed)
    }

    fn holding(did: Arc<str>, keys: Vec<SigningKey>) -> Option<Self> {
        let choice = Choice::one_of(keys.clone())?;
        Some(Self {
            did,
            state: Arc::new(RwLock::new(Arc::new(State {
                held: keys.into(),
                document: OwnPosture::Known(CryptoPosture::Classical),
                posture: OwnPosture::Known(CryptoPosture::Classical),
                choice,
            }))),
            minimum: CryptoPosture::Classical,
            signing: Arc::default(),
            withdrawn: Arc::default(),
        })
    }

    /// The registry `did` holding no signing key. It signs nothing, but its DID
    /// document still says what it asks of callers, so until one is
    /// [adopted](Self::adopt) its posture is [`OwnPosture::Unread`].
    pub(crate) fn without_keys(did: &str) -> Self {
        Self {
            did: did.into(),
            state: Arc::new(RwLock::new(Arc::new(State {
                held: Vec::new().into(),
                document: OwnPosture::Unread,
                posture: OwnPosture::Unread,
                choice: Choice::Nothing("the registry holds no signing key".to_string()),
            }))),
            minimum: CryptoPosture::Classical,
            signing: Arc::default(),
            withdrawn: Arc::default(),
        }
    }

    /// Act on `minimum` at least: from now on the posture is the stricter of
    /// `minimum` and the DID document's, for the registry's own replies as for
    /// its callers, so whoever changes the document cannot lower it. Set it
    /// before a document is [adopted](Self::adopt) or the signer is cloned.
    pub(crate) fn with_minimum_posture(mut self, minimum: CryptoPosture) -> Self {
        self.minimum = minimum;
        let before = self.state();
        let posture = self.at_least_minimum(before.document);
        if posture != before.posture && !before.held.is_empty() {
            // No document has been read, so the keys held stand for the listed.
            let choice = both_algorithms(&before.held).map_or_else(
                || Choice::Nothing(self.below_minimum("the registry holds no ML-DSA-65 key")),
                Choice::All,
            );
            self.replace(State {
                held: before.held.clone(),
                document: before.document,
                posture,
                choice,
            });
        }
        self
    }

    fn at_least_minimum(&self, document: OwnPosture) -> OwnPosture {
        match document {
            OwnPosture::Known(posture) => OwnPosture::Known(posture.max(self.minimum)),
            OwnPosture::Unread => OwnPosture::Unread,
        }
    }

    /// `reason`, for a reply only the operator's minimum rules out.
    fn below_minimum(&self, reason: &str) -> String {
        format!(
            "{reason}. The configured minimum posture (`TR_MIN_CRYPTO_POSTURE`) is {}, stricter \
             than the DID document's: publish an ML-DSA-65 key the registry holds, or lower the \
             minimum",
            self.minimum
        )
    }

    /// The operational keys of the registry `config` describes: its DIDComm
    /// profile's signing keys, chosen by the DID document the configuration
    /// carries, if any. `None` for a registry without a DID. One with a DID and
    /// no signing key signs nothing ([`can_sign`](Self::can_sign) is `false`)
    /// and is still held to its document's posture.
    ///
    /// `server_config.min_crypto_posture` is the least it acts on, for its
    /// callers' proofs and for its own replies, whatever a document says.
    ///
    /// A VTA-managed identity's authoritative document is the one the VTA
    /// published, which the configuration does not hold. When the profile has
    /// an ML-DSA-65 key, that document may declare a posture, so until it is
    /// [adopted](Self::adopt) the posture is [`OwnPosture::Unread`] and
    /// replies are signed with a proof set.
    pub fn for_config(config: &crate::configs::TrustRegistryConfig) -> Option<Self> {
        let didcomm = &config.didcomm_config;
        let profile = &didcomm.profile_config;
        if profile.did.is_empty() {
            return None;
        }
        let signer = Self::from_profile(&profile.did, &didcomm.keys_in_use())
            .unwrap_or_else(|| Self::without_keys(&profile.did))
            .with_minimum_posture(
                config
                    .server_config
                    .min_crypto_posture
                    .unwrap_or(CryptoPosture::Classical),
            );
        if let Some(document) = &didcomm.did_document {
            match serde_json::from_value::<Document>(document.clone()) {
                Ok(document) => {
                    if let Err(e) = signer.adopt(&document) {
                        warn!("the configured DID document does not choose the signing keys: {e}");
                    }
                }
                Err(e) => warn!(
                    "the configured DID document cannot be read, so it does not choose the \
                     signing keys: {e}"
                ),
            }
        }
        #[cfg(feature = "vta")]
        if didcomm.vta.is_some() {
            signer.expect_published_document();
        }
        Some(signer)
    }

    /// Wait for the published document before deciding the posture, when the
    /// keys held are those a hybrid identity has: replies are signed with both
    /// algorithms meanwhile.
    #[cfg(any(feature = "vta", test))]
    pub(crate) fn expect_published_document(&self) {
        let held = self.state().held.clone();
        if held.is_empty() {
            let choice = self.state().choice.clone();
            self.replace(State {
                held,
                document: OwnPosture::Unread,
                posture: OwnPosture::Unread,
                choice,
            });
            return;
        }
        let Some(keys) = both_algorithms(&held) else {
            return;
        };
        self.replace(State {
            held: held.clone(),
            document: OwnPosture::Unread,
            posture: OwnPosture::Unread,
            choice: Choice::All(keys),
        });
    }

    /// Take the registry's own DID `document` as the one that says which held
    /// keys sign, and with how many algorithms. Returns whether that changed
    /// anything.
    ///
    /// A key signs only when the document lists it for operational messages
    /// (under `authentication`, and `keyRoles.operational` when it has key
    /// roles) with the public half held here: a key that is
    /// staged and not yet published, or revoked, or removed from the document,
    /// never does. Of two keys of one algorithm (a rotated pair during its
    /// overlap) the first the document lists signs, of those held.
    ///
    /// # Errors
    /// The document is another DID's. Nothing changes.
    pub fn adopt(&self, document: &Document) -> Result<bool, String> {
        self.choose_among(document, None)
    }

    /// [`adopt`](Self::adopt), with other keys `held` than before, if given.
    fn choose_among(
        &self,
        document: &Document,
        held: Option<Arc<[SigningKey]>>,
    ) -> Result<bool, String> {
        if strip_scid_src(document.id.as_str()) != strip_scid_src(&self.did) {
            return Err(format!(
                "it is the document of {}, not of {}",
                document.id, self.did
            ));
        }
        let before = self.state();
        let report = crypto_posture(document);
        let asks = OwnPosture::Known(report.effective);
        let acts_on = report.effective.max(self.minimum);
        let same_keys = held.is_none();
        let held = held.unwrap_or_else(|| before.held.clone());
        let mut choice = choose(document, &held, acts_on);
        if let Choice::Nothing(reason) = &mut choice
            && acts_on != report.effective
        {
            *reason = self.below_minimum(reason);
        }
        let changed = before.document != asks || before.choice.describe() != choice.describe();
        if !changed && same_keys {
            return Ok(false);
        }
        if let Some(declared) = report.declared
            && declared != report.effective
        {
            warn!(
                declared = %declared,
                effective = %report.effective,
                gaps = ?report.gaps,
                "the registry's DID document declares a cryptographic posture it does not \
                 meet, so the registry takes it for the lower one"
            );
        }
        if let Some((old, new)) = lowered(before.document, asks) {
            warn!(
                did = %self.did,
                old = %old,
                new = %new,
                effective = %acts_on,
                "the registry's DID document lowers its cryptographic posture from {old} to \
                 {new}; the registry acts on {acts_on}. If nobody meant to change it, find out \
                 who published the document"
            );
        } else if acts_on != report.effective {
            warn!(
                did = %self.did,
                document = %report.effective,
                effective = %acts_on,
                "the registry's DID document asks for less than the configured minimum posture; \
                 the registry acts on the minimum"
            );
        }
        self.replace(State {
            held,
            document: asks,
            posture: OwnPosture::Known(acts_on),
            choice,
        });
        Ok(changed)
    }

    /// Whether replies could be signed with the keys of `secrets` as `document`, or the
    /// operator's minimum, asks. Changes nothing.
    ///
    /// # Errors
    /// Why not.
    #[cfg(feature = "vta")]
    pub(crate) fn could_sign_with(
        &self,
        secrets: &[Secret],
        document: &serde_json::Value,
    ) -> Result<(), String> {
        let document: Document =
            serde_json::from_value(document.clone()).map_err(|e| e.to_string())?;
        let posture = crypto_posture(&document).effective.max(self.minimum);
        match choose(&document, &signing_keys(&self.did, secrets), posture) {
            Choice::Nothing(why) => Err(why),
            _ => Ok(()),
        }
    }

    fn state(&self) -> Arc<State> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn replace(&self, state: State) {
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(state);
    }

    /// The registry's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The posture the registry acts on: its own document's, or the operator's
    /// minimum where that is stricter. It also decides what the registry asks
    /// of the proofs it verifies ([`build_verifier_for`](crate::trust_tasks::build_verifier_for)).
    pub fn posture(&self) -> OwnPosture {
        self.state().posture
    }

    /// Whether the registry holds any signing key.
    pub(crate) fn holds_keys(&self) -> bool {
        !self.state().held.is_empty()
    }

    /// Sign nothing from now on, until [`given_keys`](Self::given_keys): the owner of
    /// the registry's DID withdrew its keys.
    #[cfg(any(feature = "vta", test))]
    pub(crate) fn withdraw(&self) {
        self.withdrawn.store(true, Ordering::SeqCst);
        let before = self.state();
        self.replace(State {
            held: Vec::new().into(),
            document: before.document,
            posture: before.posture,
            choice: Choice::Nothing("the registry has no keys it may use".to_string()),
        });
    }

    /// Sign again. Only once the keys there were before are no longer held.
    #[cfg(any(feature = "vta", test))]
    pub(crate) fn given_keys(&self) {
        self.withdrawn.store(false, Ordering::SeqCst);
    }

    /// Whether the registry may not act as its DID, since its keys are withdrawn.
    pub fn withdrawn(&self) -> bool {
        self.withdrawn.load(Ordering::SeqCst)
    }

    /// Whether some reply is signed with the key `public`, a multikey. Not every key held is
    /// used: of the ML-DSA keys of one suite, the first answers.
    #[cfg(feature = "vta")]
    pub(crate) fn signs_with(&self, public: &str) -> bool {
        let is = |key: &SigningKey| {
            let own = key.secret.get_public_multikey();
            own.is_ok_and(|own| own == public)
        };
        !self.withdrawn()
            && match &self.state().choice {
                Choice::One {
                    default,
                    post_quantum,
                } => {
                    let of_suite = |suite| post_quantum.iter().find(|key| key.suite == suite);
                    let mut first = post_quantum.iter().filter_map(|key| of_suite(key.suite));
                    is(default) || first.any(is)
                }
                Choice::All(keys) => keys.iter().any(is),
                Choice::Nothing(_) => false,
            }
    }

    /// Whether replies can be signed as the registry's posture asks. `false`
    /// while they go out unsigned.
    pub fn can_sign(&self) -> bool {
        !self.withdrawn() && !matches!(self.state().choice, Choice::Nothing(_))
    }

    /// The verification method that answers requests not signed with ML-DSA;
    /// of a proof set, its first member's. `None` when no key signs.
    pub fn verification_method(&self) -> Option<String> {
        match &self.state().choice {
            Choice::One { default, .. } => Some(default.secret.id.clone()),
            Choice::All(keys) => keys.first().map(|k| k.secret.id.clone()),
            Choice::Nothing(_) => None,
        }
    }

    /// `doc` signed as a reply to a request that carried no proof.
    /// `doc.issuer` must already be the DID the keys belong to.
    pub async fn sign<P: Serialize + DeserializeOwned>(
        &self,
        doc: &TrustTask<P>,
    ) -> Result<TrustTask<P>, String> {
        self.sign_answering(doc, None).await
    }

    /// `doc`, a reply to a request whose proof is under `request_cryptosuite`
    /// (`None`: the request carried none), signed as the registry's document
    /// asks (see [`ReplySigner`]). `doc.issuer` must already be the DID the
    /// keys belong to.
    pub async fn sign_answering<P: Serialize + DeserializeOwned>(
        &self,
        doc: &TrustTask<P>,
        request_cryptosuite: Option<&str>,
    ) -> Result<TrustTask<P>, String> {
        let _signing = self.signing.read().await;
        let keys = self.keys_answering(request_cryptosuite)?;
        let signed = sign_with_all(&keys, doc).await?;
        debug!(
            reply = %doc.id,
            keys = ?keys.iter().map(|k| k.secret.id.as_str()).collect::<Vec<_>>(),
            request_cryptosuite = request_cryptosuite.unwrap_or("none"),
            "Trust Task reply signed"
        );
        Ok(signed)
    }

    /// As long as it is kept, a reply is being signed.
    #[cfg(test)]
    pub(crate) async fn signing(&self) -> tokio::sync::OwnedRwLockReadGuard<()> {
        self.signing.clone().read_owned().await
    }

    /// Wait for the replies being signed with the keys there were before.
    pub(crate) async fn settled(&self) {
        drop(self.signing.write().await);
    }

    /// The keys that sign the reply to a request whose proof is under
    /// `request_cryptosuite`. Under a posture above classical, always the same
    /// ones. Otherwise one: an ML-DSA key of the same parameter set when there
    /// is one, else the first ML-DSA key, for an ML-DSA suite; the default key
    /// for anything else, or when there is no ML-DSA key.
    ///
    /// The suite is the requester's claim, read whether or not its proof
    /// verifies (a refusal is signed too). Following it is safe: it only
    /// chooses which of the registry's own keys signs, and a requester that
    /// claims an ML-DSA suite it cannot verify refuses only its own reply.
    fn keys_answering(&self, request_cryptosuite: Option<&str>) -> Result<Vec<SigningKey>, String> {
        if self.withdrawn() {
            return Err("the registry has no keys it may use".to_string());
        }
        match &self.state().choice {
            Choice::All(keys) => Ok(keys.clone()),
            Choice::Nothing(reason) => Err(reason.clone()),
            Choice::One {
                default,
                post_quantum,
            } => Ok(vec![
                match request_cryptosuite {
                    Some(suite) if suite.starts_with(ML_DSA_SUITE_PREFIX) => post_quantum
                        .iter()
                        .find(|k| k.suite.to_string() == suite)
                        .or_else(|| post_quantum.first())
                        .unwrap_or(default),
                    _ => default,
                }
                .clone(),
            ]),
        }
    }

    /// Log which keys sign replies: at startup, and when a document read later
    /// changes them.
    pub(crate) fn log_keys(&self) {
        let state = self.state();
        match &state.choice {
            Choice::One {
                default,
                post_quantum,
            } => match post_quantum.first() {
                Some(post_quantum) if !default.is_ml_dsa() => info!(
                    key = %default.secret.id,
                    suite = %default.suite,
                    post_quantum_key = %post_quantum.secret.id,
                    post_quantum_suite = %post_quantum.suite,
                    "Trust Task replies follow the request's proof: a request whose proof names \
                     an ML-DSA suite is answered with the post-quantum key, any other with the \
                     classical key"
                ),
                _ => info!(
                    key = %default.secret.id,
                    suite = %default.suite,
                    "Trust Task replies are signed with this key"
                ),
            },
            Choice::All(_) => info!(
                keys = ?state.choice.describe(),
                posture = ?state.posture,
                "Trust Task replies are signed with every one of these keys, and a caller whose \
                 DID document publishes an ML-DSA key must sign with it"
            ),
            Choice::Nothing(reason) => error!(
                "Trust Task replies go out unsigned, and a requester that checks proofs will \
                 not accept them: {reason}"
            ),
        }
    }
}

/// The keys among `secrets` that are verification methods of `did` and sign.
fn signing_keys(did: &str, secrets: &[Secret]) -> Vec<SigningKey> {
    secrets
        .iter()
        .filter(|s| s.id.split('#').next() == Some(did) && s.id.contains('#'))
        .filter_map(|s| SigningKey::new(s.clone()))
        .collect()
}

/// The two postures, when `after` asks for less than `before`. A document not
/// read before lowers nothing.
fn lowered(before: OwnPosture, after: OwnPosture) -> Option<(CryptoPosture, CryptoPosture)> {
    match (before, after) {
        (OwnPosture::Known(old), OwnPosture::Known(new)) if new < old => Some((old, new)),
        _ => None,
    }
}

/// Which of the `held` keys sign, for a registry with this DID `document` and
/// effective `posture`.
fn choose(document: &Document, held: &[SigningKey], posture: CryptoPosture) -> Choice {
    let methods = operational_methods(document);
    // In the document's order, so of a rotated pair the key listed first (the
    // one its peers have known longest) signs while both are held.
    let usable: Vec<SigningKey> = methods
        .iter()
        .filter_map(|m| held.iter().find(|k| m.is(&k.secret)))
        .cloned()
        .collect();
    let nothing = |what: &str| {
        Choice::Nothing(format!(
            "the registry holds no {what} that its DID document {} lists for operational \
             messages; it lists {:?}, and the registry holds {:?}",
            document.id,
            methods.iter().map(|m| m.id()).collect::<Vec<_>>(),
            held.iter()
                .map(|k| k.secret.id.as_str())
                .collect::<Vec<_>>(),
        ))
    };
    if posture == CryptoPosture::Classical {
        return Choice::one_of(usable).unwrap_or_else(|| nothing("signing key"));
    }
    // Never fewer algorithms than the document promises: a reply signed with
    // the classical key alone is what the posture rules out.
    let mut keys = Vec::with_capacity(2);
    match usable.iter().find(|k| !k.is_ml_dsa()) {
        Some(classical) => keys.push(classical.clone()),
        None if methods.iter().any(|m| m.is_classical()) => {
            return nothing("classical signing key");
        }
        None => {}
    }
    match usable.iter().find(|k| is_ml_dsa_65(k)) {
        Some(ml_dsa) => keys.push(ml_dsa.clone()),
        None => return nothing("ML-DSA-65 key"),
    }
    Choice::All(keys)
}

/// The keys of a proof set, of those `held`: the classical one, if there is one,
/// and the ML-DSA-65 one. `None` without an ML-DSA-65 key.
fn both_algorithms(held: &[SigningKey]) -> Option<Vec<SigningKey>> {
    let ml_dsa = held.iter().find(|k| is_ml_dsa_65(k))?;
    let classical = held.iter().find(|k| !k.is_ml_dsa());
    Some(classical.into_iter().chain([ml_dsa]).cloned().collect())
}

/// Whether `key` is of the parameter set the 2026 suite signs operational
/// messages with (`vta/dids/_shared/0.7` §21.2).
fn is_ml_dsa_65(key: &SigningKey) -> bool {
    key.suite == CryptoSuite::MlDsa65Jcs2024
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one key of a classical registry that answers `request`.
    fn the_key_answering(signer: &ReplySigner, request: Option<&str>) -> SigningKey {
        let mut keys = signer.keys_answering(request).expect("a key signs");
        assert_eq!(keys.len(), 1, "a classical registry signs with one key");
        keys.remove(0)
    }

    #[test]
    fn the_operational_key_is_picked_over_the_key_agreement_key() {
        let did = "did:peer:2.Vz6Mk.Ez6LS";
        let mut agreement = Secret::generate_x25519(None, Some(&[2; 32])).expect("x25519");
        agreement.id = format!("{did}#key-2");
        let mut signing = Secret::generate_ed25519(None, Some(&[1; 32]));
        signing.id = format!("{did}#key-1");

        let signer = ReplySigner::from_profile(did, &[agreement, signing]).expect("a signer");
        assert_eq!(signer.verification_method(), Some(format!("{did}#key-1")));
    }

    #[test]
    fn only_a_lower_posture_than_one_read_before_is_lowered() {
        use CryptoPosture::{Classical, Hybrid, Pq};
        use OwnPosture::{Known, Unread};
        assert_eq!(lowered(Known(Pq), Known(Hybrid)), Some((Pq, Hybrid)));
        assert_eq!(
            lowered(Known(Hybrid), Known(Classical)),
            Some((Hybrid, Classical))
        );
        for (before, after) in [
            (Known(Hybrid), Known(Hybrid)),
            (Known(Classical), Known(Pq)),
            (Unread, Known(Classical)),
            (Known(Pq), Unread),
        ] {
            assert_eq!(lowered(before, after), None, "{before:?} to {after:?}");
        }
    }

    /// A registry with a DID and no signing key follows its document's posture
    /// and signs nothing; one without a DID has no signer.
    #[tokio::test]
    async fn a_registry_without_a_signing_key_follows_its_document() {
        use crate::trust_tasks::own_document::fixtures::{
            document, document_json, ed25519, ml_dsa_65,
        };
        let did = "did:web:registry.example";
        let (a, b) = (ed25519(did, "a", 1), ml_dsa_65(did, "b", 2));
        let mut config = crate::configs::TrustRegistryConfig::embedded("/tmp/tr-reply-test");
        assert!(ReplySigner::for_config(&config).is_none(), "no DID");

        config.didcomm_config.profile_config.did = did.to_string();
        let signer = ReplySigner::for_config(&config).expect("a DID");
        assert_eq!(signer.posture(), OwnPosture::Unread);
        assert!(!signer.can_sign() && !signer.holds_keys());

        config.didcomm_config.did_document = Some(document_json(did, &[&a, &b], Some("hybrid")));
        let signer = ReplySigner::for_config(&config).expect("a DID");
        assert_eq!(signer.posture(), OwnPosture::Known(CryptoPosture::Hybrid));
        assert!(!signer.can_sign());
        signer
            .adopt(&document(did, &[&a], None))
            .expect("its own document");
        assert_eq!(
            signer.posture(),
            OwnPosture::Known(CryptoPosture::Classical)
        );
        assert!(!signer.can_sign());
        signer.expect_published_document();
        assert_eq!(signer.posture(), OwnPosture::Unread);
    }

    /// A profile that names an ML-DSA did:key's method by the fragment did:key
    /// used before `#vm` still signs once the resolved document is adopted.
    #[tokio::test]
    async fn an_ml_dsa_did_keys_earlier_fragment_is_read_as_vm() {
        use affinidi_tdk::did_resolver::{DIDCacheClient, config::DIDCacheConfigBuilder};

        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("a resolver");
        for mut key in [
            Secret::generate_ml_dsa_44(None, Some(&[4; 32])),
            Secret::generate_ml_dsa_65(None, Some(&[5; 32])),
            Secret::generate_ml_dsa_87(None, Some(&[6; 32])),
        ] {
            let public = key.get_public_multikey().expect("multikey");
            let did = format!("did:key:{public}");
            key.id = format!("{did}#{public}");
            let signer = ReplySigner::from_profile(&did, &[key.clone()]).expect("a signer");
            let resolved = client.resolve(&did).await.expect("resolves offline");
            signer.adopt(&resolved.doc).expect("its own document");
            assert!(signer.can_sign());
            assert_eq!(signer.verification_method(), Some(format!("{did}#vm")));

            // Another fragment, or another DID's key, is not guessed at.
            key.id = format!("{did}#key-1");
            assert_eq!(did_key_vm_id(&key), None);
            key.id = format!("did:key:uAnother#{public}");
            assert_eq!(did_key_vm_id(&key), None);
        }
    }

    /// Each ML-DSA parameter set signs with its own suite, in that suite's
    /// encoding, and the reply verifies against the key both through
    /// affinidi-data-integrity directly and through trust-tasks-proof's
    /// verifier, as a requester verifies it.
    #[tokio::test]
    #[allow(deprecated)] // the 0.1 record type names the document
    async fn an_ml_dsa_key_signs_replies_with_its_parameter_sets_suite() {
        use affinidi_data_integrity::{DataIntegrityProof, VerifyOptions, did_vm::DidKeyResolver};
        use trust_tasks_proof::affinidi::Verifier;
        use trust_tasks_rs::{Payload as _, ProofVerifier as _};

        for (throwaway, suite, base) in [
            (
                Secret::generate_ml_dsa_44(None, Some(&[4; 32])),
                "mldsa44-jcs-2024",
                'u',
            ),
            (
                Secret::generate_ml_dsa_65(None, Some(&[5; 32])),
                "mldsa65-jcs-2024",
                'u',
            ),
            (
                Secret::generate_ml_dsa_87(None, Some(&[6; 32])),
                "mldsa87-jcs-2024",
                'z',
            ),
        ] {
            // did:key:u…#vm, the did:key form for ML-DSA
            // (w3c-ccg/did-key-spec#78).
            let public = throwaway.get_public_multikey().expect("multikey");
            let did = format!("did:key:{public}");
            let mut key = throwaway;
            key.id = format!("{did}#vm");

            let signer = ReplySigner::new(key).expect("ML-DSA signs");
            let mut doc = TrustTask::new(
                "reply-1",
                crate::trust_tasks::payloads::RecordPutRequest::type_uri(),
                serde_json::json!({}),
            );
            doc.issuer = Some(did);
            let signed = signer.sign(&doc).await.expect("signed");

            let proof = signed.proof.as_ref().expect("a proof");
            let proof = proof.as_single().expect("one proof");
            assert_eq!(proof.cryptosuite, suite);
            assert!(proof.proof_value.starts_with(base), "{suite}");

            let mut unsigned = serde_json::to_value(&signed).unwrap();
            let proof: DataIntegrityProof =
                serde_json::from_value(unsigned.as_object_mut().unwrap().remove("proof").unwrap())
                    .unwrap();
            proof
                .verify(&unsigned, &DidKeyResolver, VerifyOptions::new())
                .await
                .unwrap_or_else(|e| panic!("{suite}: {e}"));

            Verifier::for_did_key()
                .verify(&signed)
                .await
                .unwrap_or_else(|e| panic!("{suite}: {e:?}"));
        }
    }

    /// The suite is the key's parameter set's, never another's.
    #[test]
    fn each_ml_dsa_parameter_set_has_its_own_suite() {
        assert_eq!(
            suite_for(KeyType::MlDsa44),
            Some(CryptoSuite::MlDsa44Jcs2024)
        );
        assert_eq!(
            suite_for(KeyType::MlDsa65),
            Some(CryptoSuite::MlDsa65Jcs2024)
        );
        assert_eq!(
            suite_for(KeyType::MlDsa87),
            Some(CryptoSuite::MlDsa87Jcs2024)
        );
    }

    /// An ML-DSA key read from an RFC 9964 AKP `privateKeyJwk`, as a profile
    /// bundle may deliver it, signs replies like a generated one.
    #[test]
    fn an_ml_dsa_secret_from_an_akp_jwk_signs_replies() {
        let did = "did:web:registry.example";
        for generated in [
            Secret::generate_ml_dsa_44(Some(&format!("{did}#key-1")), Some(&[7; 32])),
            Secret::generate_ml_dsa_65(Some(&format!("{did}#key-1")), Some(&[8; 32])),
            Secret::generate_ml_dsa_87(Some(&format!("{did}#key-1")), Some(&[9; 32])),
        ] {
            let jwk = generated.to_ml_dsa_jwk().expect("an AKP JWK");
            let read: Secret = serde_json::from_value(serde_json::json!({
                "id": format!("{did}#key-1"),
                "type": "JsonWebKey2020",
                "privateKeyJwk": jwk,
            }))
            .expect("an AKP privateKeyJwk secret");
            assert_eq!(read.get_key_type(), generated.get_key_type());

            let signer = ReplySigner::from_profile(did, &[read]).expect("a signer");
            assert_eq!(signer.verification_method(), Some(format!("{did}#key-1")));
            assert_eq!(
                Some(the_key_answering(&signer, None).suite),
                suite_for(generated.get_key_type())
            );
        }
    }

    /// A profile as `setup-trust-registry --post-quantum` generates it.
    fn post_quantum_profile(did: &str) -> Vec<Secret> {
        vec![
            Secret::generate_ed25519(Some(&format!("{did}#key-1")), Some(&[1; 32])),
            Secret::generate_x25519(Some(&format!("{did}#key-2")), Some(&[2; 32])).unwrap(),
            Secret::generate_ml_dsa_87(Some(&format!("{did}#key-3")), Some(&[3; 32])),
            Secret::generate_ml_kem_768(Some(&format!("{did}#key-4")), None),
        ]
    }

    /// An ML-DSA-signed request, of any parameter set, is answered with the
    /// ML-DSA-87 key; a classical, unknown or missing suite with the Ed25519
    /// key, whichever order the profile lists them in.
    #[test]
    fn a_reply_follows_the_family_of_the_requests_proof() {
        let did = "did:web:registry.example";
        let mut reversed = post_quantum_profile(did);
        reversed.reverse();
        for secrets in [post_quantum_profile(did), reversed] {
            let signer = ReplySigner::from_profile(did, &secrets).expect("a signer");
            assert_eq!(signer.verification_method(), Some(format!("{did}#key-1")));
            for (request, key, suite) in [
                (
                    Some("mldsa87-jcs-2024"),
                    "key-3",
                    CryptoSuite::MlDsa87Jcs2024,
                ),
                (
                    Some("mldsa44-jcs-2024"),
                    "key-3",
                    CryptoSuite::MlDsa87Jcs2024,
                ),
                (
                    Some("mldsa65-rdfc-2024"),
                    "key-3",
                    CryptoSuite::MlDsa87Jcs2024,
                ),
                (Some("eddsa-jcs-2022"), "key-1", CryptoSuite::EddsaJcs2022),
                (Some("ecdsa-jcs-2019"), "key-1", CryptoSuite::EddsaJcs2022),
                (
                    Some("some-future-suite"),
                    "key-1",
                    CryptoSuite::EddsaJcs2022,
                ),
                (None, "key-1", CryptoSuite::EddsaJcs2022),
            ] {
                let chosen = the_key_answering(&signer, request);
                assert_eq!(chosen.secret.id, format!("{did}#{key}"), "{request:?}");
                assert_eq!(chosen.suite, suite, "{request:?}");
            }
        }
    }

    /// With more than one ML-DSA key, the request's own parameter set answers
    /// it when the profile holds that set.
    #[test]
    fn the_requests_ml_dsa_parameter_set_answers_when_the_profile_has_it() {
        let did = "did:web:registry.example";
        let mut secrets = post_quantum_profile(did);
        secrets.push(Secret::generate_ml_dsa_44(
            Some(&format!("{did}#key-5")),
            Some(&[5; 32]),
        ));
        let signer = ReplySigner::from_profile(did, &secrets).expect("a signer");
        for (request, key) in [
            ("mldsa44-jcs-2024", "key-5"),
            ("mldsa87-jcs-2024", "key-3"),
            ("mldsa65-jcs-2024", "key-3"),
        ] {
            let chosen = the_key_answering(&signer, Some(request));
            assert_eq!(chosen.secret.id, format!("{did}#{key}"), "{request}");
        }
    }

    /// A classical profile answers an ML-DSA-signed request with its classical
    /// key; a profile with only an ML-DSA key answers every request with it.
    #[test]
    fn a_profile_answers_with_the_only_family_it_has() {
        let did = "did:web:registry.example";
        let classical: Vec<Secret> = post_quantum_profile(did).into_iter().take(2).collect();
        let signer = ReplySigner::from_profile(did, &classical).expect("a signer");
        let chosen = the_key_answering(&signer, Some("mldsa87-jcs-2024"));
        assert_eq!(chosen.suite, CryptoSuite::EddsaJcs2022);

        let ml_dsa_only = vec![Secret::generate_ml_dsa_87(
            Some(&format!("{did}#key-1")),
            Some(&[3; 32]),
        )];
        let signer = ReplySigner::from_profile(did, &ml_dsa_only).expect("a signer");
        for request in [None, Some("eddsa-jcs-2022"), Some("mldsa87-jcs-2024")] {
            let chosen = the_key_answering(&signer, request);
            assert_eq!(chosen.suite, CryptoSuite::MlDsa87Jcs2024, "{request:?}");
        }
    }

    /// The proof on the reply is the chosen key's: its suite, its
    /// verification method, the `authentication` purpose.
    #[tokio::test]
    #[allow(deprecated)] // the 0.1 record type names the document
    async fn sign_answering_puts_the_chosen_keys_proof_on_the_reply() {
        use trust_tasks_rs::Payload as _;

        let did = "did:web:registry.example";
        let signer = ReplySigner::from_profile(did, &post_quantum_profile(did)).expect("a signer");
        let mut doc = TrustTask::new(
            "reply-1",
            crate::trust_tasks::payloads::RecordPutRequest::type_uri(),
            serde_json::json!({}),
        );
        doc.issuer = Some(did.to_string());
        for (request, key, suite) in [
            (Some("mldsa87-jcs-2024"), "key-3", "mldsa87-jcs-2024"),
            (None, "key-1", "eddsa-jcs-2022"),
        ] {
            let signed = signer
                .sign_answering(&doc, request)
                .await
                .unwrap_or_else(|e| panic!("{request:?}: {e}"));
            let proof = signed.proof.as_ref().expect("a proof");
            let proof = proof.as_single().expect("one proof");
            assert_eq!(proof.cryptosuite, suite);
            assert_eq!(proof.verification_method, format!("{did}#{key}"));
            assert_eq!(proof.proof_purpose, WRITE_PROOF_PURPOSE);
            assert!(proof.proof_value.starts_with('z'), "{}", proof.proof_value);
        }
    }

    #[test]
    fn a_key_of_another_did_is_never_picked() {
        let mut other = Secret::generate_ed25519(None, Some(&[1; 32]));
        other.id = "did:example:someone-else#key-1".to_string();
        assert!(ReplySigner::from_profile("did:example:registry", &[other]).is_none());
    }

    use crate::trust_tasks::own_document::fixtures::{
        document, document_json, ed25519, ml_dsa_65, parse,
    };

    const DID: &str = "did:web:registry.example";

    fn signer_for(held: &[&Secret], document: &Document) -> ReplySigner {
        let held: Vec<Secret> = held.iter().map(|s| (*s).clone()).collect();
        let signer = ReplySigner::from_profile(DID, &held).expect("a signer");
        signer.adopt(document).expect("its own document");
        signer
    }

    /// The fragments of the keys that answer `request`, in order.
    fn signs_with(signer: &ReplySigner, request: Option<&str>) -> Vec<String> {
        signer
            .keys_answering(request)
            .expect("keys sign")
            .iter()
            .map(|k| k.secret.id.rsplit('#').next().unwrap().to_string())
            .collect()
    }

    #[allow(deprecated)] // the 0.1 record type names the document
    fn reply() -> TrustTask<serde_json::Value> {
        use trust_tasks_rs::Payload as _;
        let mut doc = TrustTask::new(
            "reply-1",
            crate::trust_tasks::payloads::RecordPutRequest::type_uri(),
            serde_json::json!({}),
        );
        doc.issuer = Some(DID.to_string());
        doc
    }

    /// Whatever the request was signed with, both algorithms answer it, and
    /// each member verifies over the reply.
    #[tokio::test]
    async fn a_hybrid_registry_answers_every_request_with_both_algorithms() {
        use affinidi_tdk::did_resolver::{DIDCacheClient, config::DIDCacheConfigBuilder};
        use trust_tasks_proof::affinidi::{CachedDidResolver, Verifier};
        use trust_tasks_rs::ProofVerifier as _;

        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        for posture in ["hybrid", "pq"] {
            let document = document(DID, &[&classical, &ml_dsa], Some(posture));
            // Profile order does not matter.
            let signer = signer_for(&[&ml_dsa, &classical], &document);
            let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .expect("a resolver cache");
            client.add_did_document(DID, document).await;
            // As a requester that requires the ML-DSA proof verifies it.
            let requester =
                Verifier::with_resolver(Arc::new(CachedDidResolver::new(Arc::new(client))))
                    .with_published_algorithm_rule(true);

            for request in [
                None,
                Some("eddsa-jcs-2022"),
                Some("mldsa44-jcs-2024"),
                Some("some-future-suite"),
            ] {
                let signed = signer
                    .sign_answering(&reply(), request)
                    .await
                    .expect("signed");
                let members: Vec<_> = signed.proof.iter().flatten().collect();
                assert_eq!(
                    members
                        .iter()
                        .map(|p| (p.cryptosuite.as_str(), p.verification_method.as_str()))
                        .collect::<Vec<_>>(),
                    [
                        ("eddsa-jcs-2022", classical.id.as_str()),
                        ("mldsa65-jcs-2024", ml_dsa.id.as_str()),
                    ],
                    "{posture} {request:?}"
                );
                assert!(
                    members
                        .iter()
                        .all(|p| p.proof_purpose == WRITE_PROOF_PURPOSE)
                );
                requester.verify(&signed).await.expect("the set verifies");
            }
        }
    }

    /// The set costs a reply less than 6 KiB, so it fits wherever the reply
    /// did with room to spare (`TR_HTTP_MAX_BODY_BYTES` and the TRQL client's
    /// response limit are 64 KiB by default, a mediator's message limit 1 MiB).
    #[tokio::test]
    async fn a_proof_set_adds_less_than_6_kib() {
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        let signer = signer_for(
            &[&classical, &ml_dsa],
            &document(DID, &[&classical, &ml_dsa], Some("hybrid")),
        );
        let size = |doc: &TrustTask<serde_json::Value>| serde_json::to_vec(doc).unwrap().len();
        let signed = signer.sign(&reply()).await.expect("signed");
        let added = size(&signed) - size(&reply());
        assert!((4_000..6 * 1024).contains(&added), "{added} bytes");
    }

    /// Old and new keys side by side, as in a rotation's overlap: of the keys
    /// held, the ones the document lists sign, one per algorithm.
    #[test]
    fn of_a_rotated_pair_the_held_and_listed_key_signs() {
        let old = (ed25519(DID, "old", 1), ml_dsa_65(DID, "old-pq", 2));
        let new = (ed25519(DID, "new", 3), ml_dsa_65(DID, "new-pq", 4));
        let both = document(DID, &[&old.0, &old.1, &new.0, &new.1], Some("hybrid"));

        // Staged: both are published, the old ones are listed first.
        let signer = signer_for(&[&new.1, &new.0, &old.1, &old.0], &both);
        assert_eq!(signs_with(&signer, None), ["old", "old-pq"]);
        // Switched: the VTA hands out the new ones only.
        let signer = signer_for(&[&new.0, &new.1], &both);
        assert_eq!(signs_with(&signer, None), ["new", "new-pq"]);

        // Not published yet: held, but never used.
        let before = document(DID, &[&old.0, &old.1], Some("hybrid"));
        let signer = signer_for(&[&new.0, &new.1, &old.0, &old.1], &before);
        assert_eq!(signs_with(&signer, None), ["old", "old-pq"]);
        // Retired: the document changes while the registry runs.
        let after = document(DID, &[&new.0, &new.1], Some("hybrid"));
        assert_eq!(signer.adopt(&after), Ok(true));
        assert_eq!(signs_with(&signer, None), ["new", "new-pq"]);
        assert_eq!(signer.adopt(&after), Ok(false), "nothing changed");
    }

    /// The same for a classical registry, whose one key follows the document.
    #[test]
    fn a_classical_registry_signs_with_a_listed_key_only() {
        let (old, new) = (ed25519(DID, "old", 1), ed25519(DID, "new", 2));
        let signer = signer_for(&[&new, &old], &document(DID, &[&old], None));
        assert_eq!(signs_with(&signer, None), ["old"]);

        let mut revoked = document_json(DID, &[&old, &new], None);
        revoked["verificationMethod"][0]["revoked"] = serde_json::json!("2026-01-01T00:00:00Z");
        signer.adopt(&parse(revoked)).unwrap();
        assert_eq!(signs_with(&signer, None), ["new"]);
    }

    /// An ML-DSA key published without a posture changes nothing: a request is
    /// answered in its own family with one proof.
    #[test]
    fn without_a_posture_one_key_answers() {
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        for posture in [None, Some("classical"), Some("unheard-of")] {
            let signer = signer_for(
                &[&classical, &ml_dsa],
                &document(DID, &[&classical, &ml_dsa], posture),
            );
            assert_eq!(
                signer.posture(),
                OwnPosture::Known(CryptoPosture::Classical)
            );
            assert_eq!(signs_with(&signer, None), ["a"], "{posture:?}");
            assert_eq!(signs_with(&signer, Some("mldsa65-jcs-2024")), ["b"]);
        }
    }

    /// A key that is held and listed, and never chosen, does not count as one that signs.
    #[cfg(feature = "vta")]
    #[test]
    fn only_a_key_that_is_chosen_signs() {
        let keys = [
            ed25519(DID, "a", 1),
            ed25519(DID, "b", 2),
            ml_dsa_65(DID, "c", 3),
            ml_dsa_65(DID, "d", 4),
        ];
        let all: Vec<&Secret> = keys.iter().collect();
        for posture in [None, Some("hybrid")] {
            let signer = signer_for(&all, &document(DID, &all, posture));
            let signs = |key: &Secret| signer.signs_with(&key.get_public_multikey().unwrap());
            assert_eq!(keys.each_ref().map(signs), [true, false, true, false]);
        }
    }

    /// A hybrid registry that lacks one of the two keys signs nothing: a reply
    /// with the other alone would be weaker than its document says.
    #[tokio::test]
    async fn a_hybrid_registry_never_signs_with_one_algorithm_alone() {
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        let document = document(DID, &[&classical, &ml_dsa], Some("hybrid"));
        for (held, missing) in [(&classical, "ML-DSA-65"), (&ml_dsa, "classical")] {
            let signer = signer_for(&[held], &document);
            let err = signer.sign(&reply()).await.expect_err("refused");
            assert!(err.contains(missing), "{err}");
            assert_eq!(signer.verification_method(), None);
        }
    }

    /// Until a VTA-managed identity's published document is read, replies
    /// carry both algorithms; with no ML-DSA-65 key it cannot be hybrid and
    /// nothing waits.
    #[test]
    fn an_unread_document_never_lowers_the_replies() {
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        let signer = ReplySigner::from_profile(DID, &[ml_dsa.clone(), classical.clone()]).unwrap();
        signer.expect_published_document();
        assert_eq!(signer.posture(), OwnPosture::Unread);
        assert_eq!(signs_with(&signer, None), ["a", "b"]);
        // It turns out classical.
        signer
            .adopt(&document(DID, &[&classical, &ml_dsa], None))
            .unwrap();
        assert_eq!(signs_with(&signer, None), ["a"]);

        let signer = ReplySigner::from_profile(DID, &post_quantum_profile(DID)).unwrap();
        signer.expect_published_document();
        assert_eq!(
            signer.posture(),
            OwnPosture::Known(CryptoPosture::Classical)
        );
    }

    /// Clones share what a document chose, and another DID's document chooses
    /// nothing.
    #[test]
    fn a_document_is_adopted_by_every_clone_and_only_for_its_own_did() {
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        let signer = ReplySigner::from_profile(DID, &[classical.clone(), ml_dsa.clone()]).unwrap();
        let clone = signer.clone();
        signer
            .adopt(&document(
                "did:web:other.example",
                &[&classical],
                Some("hybrid"),
            ))
            .expect_err("another DID's");
        assert_eq!(clone.posture(), OwnPosture::Known(CryptoPosture::Classical));
        signer
            .adopt(&document(DID, &[&classical, &ml_dsa], Some("hybrid")))
            .unwrap();
        assert_eq!(clone.posture(), OwnPosture::Known(CryptoPosture::Hybrid));
    }

    /// The posture is the stricter of the configured minimum and the
    /// document's, for every pair of the two and for a document read later.
    #[test]
    fn the_posture_is_the_stricter_of_the_minimum_and_the_document() {
        use CryptoPosture::{Classical, Hybrid, Pq};
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        let mut config = crate::configs::TrustRegistryConfig::embedded("/nonexistent");
        config.didcomm_config.profile_config.did = DID.to_string();
        config.didcomm_config.profile_config.secrets = vec![classical.clone(), ml_dsa.clone()];
        for minimum in [None, Some(Classical), Some(Hybrid), Some(Pq)] {
            config.server_config.min_crypto_posture = minimum;
            for written in [Classical, Hybrid, Pq] {
                let expected = minimum.map_or(written, |minimum| minimum.max(written));
                let json = document_json(DID, &[&classical, &ml_dsa], Some(written.as_str()));
                config.didcomm_config.did_document = Some(json);
                let signer = ReplySigner::for_config(&config).expect("a signer");
                let case = format!("minimum {minimum:?}, document {written}");
                assert_eq!(signer.posture(), OwnPosture::Known(expected), "{case}");
                let signs: &[&str] = if expected == Classical {
                    &["a"]
                } else {
                    &["a", "b"]
                };
                assert_eq!(signs_with(&signer, None), signs, "{case}");

                // The document is replaced while the registry runs.
                let lowered = document(DID, &[&classical, &ml_dsa], None);
                signer.adopt(&lowered).expect("its own document");
                let floor = minimum.unwrap_or(Classical);
                assert_eq!(
                    signer.posture(),
                    OwnPosture::Known(floor),
                    "{case}, lowered"
                );
            }
        }
    }

    /// A minimum the keys or the document cannot meet leaves replies unsigned
    /// and says which setting asks for it: never a weaker reply.
    #[tokio::test]
    async fn a_minimum_that_cannot_be_met_signs_nothing() {
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        let held = |keys: &[&Secret]| {
            let keys: Vec<Secret> = keys.iter().map(|k| (*k).clone()).collect();
            ReplySigner::from_profile(DID, &keys)
                .expect("a signer")
                .with_minimum_posture(CryptoPosture::Hybrid)
        };
        let refused = async |signer: &ReplySigner| {
            let err = signer.sign(&reply()).await.expect_err("refused");
            assert!(err.contains("TR_MIN_CRYPTO_POSTURE"), "{err}");
            assert_eq!(signer.posture(), OwnPosture::Known(CryptoPosture::Hybrid));
        };
        refused(&held(&[&classical])).await;

        let signer = held(&[&classical, &ml_dsa]);
        assert_eq!(signs_with(&signer, None), ["a", "b"], "no document yet");
        // The ML-DSA key was taken out of the document.
        signer.adopt(&document(DID, &[&classical], None)).unwrap();
        refused(&signer).await;
    }

    /// A document that lowers the posture is logged as a warning with the old
    /// and the new value, under a minimum too; raising it is not.
    #[test]
    fn a_lowered_document_is_warned_about() {
        #[derive(Clone, Default)]
        struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // With one subscriber, tracing asks the thread that first reaches a log
        // line whether to keep it, and another test's thread says no for all.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        for (minimum, acts_on) in [
            (CryptoPosture::Classical, "classical"),
            (CryptoPosture::Hybrid, "hybrid"),
        ] {
            let log = Log::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .with_writer(move || writer.clone())
                .finish();
            let _guard = tracing::subscriber::set_default(subscriber);
            let lines = || String::from_utf8(log.0.lock().unwrap().clone()).unwrap();

            let signer = ReplySigner::from_profile(DID, &[classical.clone(), ml_dsa.clone()])
                .expect("a signer")
                .with_minimum_posture(minimum);
            let keys = [&classical, &ml_dsa];
            signer.adopt(&document(DID, &keys, Some("pq"))).unwrap();
            assert!(!lines().contains("lowers"), "{}", lines());
            signer.adopt(&document(DID, &keys, None)).unwrap();
            let expected = format!("from pq to classical; the registry acts on {acts_on}");
            assert!(lines().contains(&expected), "{}", lines());
        }
    }

    /// Keys taken up later replace all those held: by the document, or, before
    /// one was read, the first of them signs.
    #[test]
    fn keys_taken_up_later_replace_those_held() {
        let (a, b, c) = (
            ed25519(DID, "a", 1),
            ed25519(DID, "b", 2),
            ed25519(DID, "c", 3),
        );
        let signer = ReplySigner::from_profile(DID, std::slice::from_ref(&a)).expect("a signer");
        let signs = || signer.verification_method();
        assert!(signer.hold(std::slice::from_ref(&b), None).unwrap());
        assert_eq!(signs(), Some(b.id.clone()));

        let lists_a_and_b = document(DID, &[&a, &b], None);
        let both = [c.clone(), b.clone(), a.clone()];
        signer.hold(&both, Some(&lists_a_and_b)).unwrap();
        assert_ne!(signs(), Some(c.id.clone()), "not listed");
        signer
            .hold(std::slice::from_ref(&a), Some(&lists_a_and_b))
            .unwrap();
        assert_eq!(signs(), Some(a.id.clone()));

        let other = document("did:web:other.example", &[&b], None);
        signer
            .hold(std::slice::from_ref(&b), Some(&other))
            .unwrap_err();
        assert_eq!(signs(), Some(a.id.clone()), "nothing changes");

        signer.hold(&[c], Some(&lists_a_and_b)).unwrap();
        assert_eq!(signs(), None, "unsigned rather than with an unlisted key");
        signer
            .hold(std::slice::from_ref(&a), Some(&lists_a_and_b))
            .unwrap();
        assert_eq!(signs(), Some(a.id.clone()));
    }

    /// A document that gives an id to another key moves the signer to that one.
    #[test]
    fn a_replacement_with_the_same_id_is_another_key() {
        let (old, new) = (ed25519(DID, "a", 1), ed25519(DID, "a", 2));
        let signer = ReplySigner::from_profile(DID, &[old.clone(), new.clone()]).unwrap();
        signer.adopt(&document(DID, &[&old], None)).unwrap();
        assert!(signer.adopt(&document(DID, &[&new], None)).unwrap());
        let keys = signer.keys_answering(None).unwrap();
        assert_eq!(
            keys[0].secret.get_public_multikey().unwrap(),
            new.get_public_multikey().unwrap()
        );
        let only = std::slice::from_ref(&old);
        let changed = signer.hold(only, Some(&document(DID, &[&old], None)));
        assert!(changed.unwrap(), "logged");
    }

    /// The signer has settled when no reply is being signed any more.
    #[tokio::test]
    async fn settled_waits_for_the_replies_being_signed() {
        use futures::FutureExt;
        let signer = ReplySigner::from_profile(DID, &[ed25519(DID, "a", 1)]).unwrap();
        let signing = signer.signing().await;
        assert!(signer.settled().now_or_never().is_none());
        drop(signing);
        assert!(signer.settled().now_or_never().is_some());
    }

    /// The document a configuration carries chooses the keys.
    #[test]
    fn the_configured_document_chooses_the_keys() {
        let (classical, ml_dsa) = (ed25519(DID, "a", 1), ml_dsa_65(DID, "b", 2));
        let mut config = crate::configs::TrustRegistryConfig::embedded("/nonexistent");
        config.didcomm_config.profile_config.did = DID.to_string();
        config.didcomm_config.profile_config.secrets = vec![classical.clone(), ml_dsa.clone()];
        let posture = |config: &crate::configs::TrustRegistryConfig| {
            ReplySigner::for_config(config).expect("a signer").posture()
        };
        assert_eq!(
            posture(&config),
            OwnPosture::Known(CryptoPosture::Classical)
        );
        config.didcomm_config.did_document =
            Some(document_json(DID, &[&classical, &ml_dsa], Some("hybrid")));
        assert_eq!(posture(&config), OwnPosture::Known(CryptoPosture::Hybrid));
    }
}
