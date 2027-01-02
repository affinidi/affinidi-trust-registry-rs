//! Verifiable Trust Agent (VTA) as the Trust Registry's identity source.
//!
//! Feature-gated behind `vta`. When configured, the Trust Registry fetches its
//! DID and private keys from a VTA at startup, instead of loading them from an
//! inline `PROFILE_CONFIG` or a secret-store bundle. The VTA performs remote key
//! custody (BIP-32 derivation); [`startup_profile`] authenticates, asks for the
//! keys, and caches them so the Trust Registry survives the VTA being briefly
//! offline. While it runs it asks again for a key it misses
//! (`crate::key_fetch`).
//!
//! The offline cache ([`VtaSecretCache`]) uses the same pluggable secret-store backends as the rest of the Trust Registry (see
//! [`crate::configs::secret_store`]): AWS/GCP/Azure/Vault/K8s/keyring/plaintext.
//!
//! ## Mediator connection keys
//!
//! When the VTA path is enabled, the bundle it returns *is* the Trust Registry's
//! `ProfileConfig` (`{did, alias, secrets}`), and those same `secrets` are the
//! keys the DIDComm/TSP mediator connection authenticates with: the config
//! layer feeds this profile into
//! [`Listener::build_listener`](crate::didcomm::listener::Listener::build_listener),
//! which builds a `TDKProfile::new(alias, did, Some(mediator_did), secrets)` and
//! authenticates to the mediator with it. There is therefore no separate
//! "mediator key" provisioning step — sourcing the profile from the VTA sources
//! the mediator connection keys from the VTA in the same act.
//!
//! ## Configuration
//!
//! Read once by [`VtaConfig::from_env`] while the configuration loads, and
//! held in [`DidcommConfig::vta`](crate::configs::DidcommConfig::vta):
//! - `TR_VTA_CREDENTIAL` — the VTA `CredentialBundle` JSON, or a loader URI
//!   (`file://`, `aws_secrets://`, …) resolving to it. Presence enables the VTA path.
//! - `TR_VTA_CONTEXT_ID` — the VTA context holding this service's DID + keys.
//! - `TR_DID` — optional: the registry's DID, the only one whose keys it takes.
//! - `TR_VTA_URL` — optional VTA URL override (else taken from the credential).
//!   Only REST uses a URL.
//! - `TR_VTA_TRANSPORTS` — the transports the VTA may be reached over, for the
//!   startup fetch and for `registry/did/rotate`: a comma-separated list of
//!   `tsp`, `didcomm` and `rest`. All three when unset. They are always tried
//!   in that order, TSP and DIDComm when the VTA's DID document names a
//!   mediator for them. With `rest` left out the VTA's REST API is never
//!   called.
//! - `TR_ALIAS` — profile alias (default `Trust Registry`).
//!
//! ## Offline cache
//!
//! The cache lives in its own slot of the configured secret store, never in the
//! slot that holds a provisioned profile bundle: the backend's secret name (or
//! Vault path, Kubernetes `Secret` name, keyring service) with
//! [`VTA_CACHE_SUFFIX`] appended, and for the plaintext file backend the
//! [`VTA_CACHE_DIR`] subdirectory of `TR_SECRETS_DATA_DIR`. With no backend
//! configured the cache needs `TR_SECRETS_ALLOW_PLAINTEXT=true` (dev/test), as
//! a `--features vta` build has no keyring; without either, startup warns that
//! there is no offline cache.

use std::path::{Path, PathBuf};

use tracing::{error, info, warn};
use vta_sdk::client::{ContextSecretsRelease, SurfaceTransport, VtaClient};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::integration::{AllowedTransports, KeyRelease, TransportPreference, VtaServiceConfig};
use vta_sdk::protocol::matching::Protocol;
use vti_secrets::{SecretBackend, SecretsConfig, create_seed_store};

mod kept;
mod listen;
mod release;
mod rotation;

pub(crate) use kept::{After, KeptKey, KeptKeys, ReleasedBy};
pub use release::VtaKeys;
pub use rotation::{RotateError, rotate_did};

use affinidi_did_common::scid::same_reference;

use super::ProfileConfig;
use super::loaders::{environment::non_empty_env, load_setting};
use super::secret_store;

use crate::held_keys::Listed;
use crate::key_fetch::{FetchError, KeySource as _, Withdrawal};
use crate::own_did::{listed_now, proves_versions};
use crate::trust_tasks::own_document::ListedKeys;

/// Appended to the configured secret name (Vault path, `Secret` name, keyring
/// service) to make the VTA cache's own slot.
pub const VTA_CACHE_SUFFIX: &str = "-vta-cache";

/// Subdirectory of the data directory the plaintext-file cache is kept in.
pub const VTA_CACHE_DIR: &str = "vta-cache";

/// Where the older cache keeps keys that are not used and have no recorded source.
const LOCKED_AWAY: &str = "lockedAway";

const DEFAULT_ALIAS: &str = "Trust Registry";

/// The VTA settings, resolved once while the configuration loads.
#[derive(Clone, Debug)]
pub struct VtaConfig {
    /// The credential the registry authenticates to the VTA with. Its `Debug`
    /// leaves the private key out.
    pub credential: CredentialBundle,
    /// The VTA context holding this service's DID and keys.
    pub context_id: String,
    /// The registry's DID, when the operator names it: the only one whose keys it
    /// takes. Unset, that is the DID of the keys it kept.
    pub did: Option<String>,
    /// Overrides the VTA URL inside the credential.
    pub url_override: Option<String>,
    /// The transports the VTA may be reached over.
    pub transports: AllowedTransports,
    /// The profile alias.
    pub alias: String,
}

impl VtaConfig {
    /// Read `TR_VTA_*` and `TR_ALIAS`, resolving the credential through the
    /// loaders. `None` when `TR_VTA_CREDENTIAL` is unset.
    pub async fn from_env() -> Result<Option<Self>, String> {
        let Some(credential_uri) = non_empty_env("TR_VTA_CREDENTIAL") else {
            return Ok(None);
        };
        let context_id = non_empty_env("TR_VTA_CONTEXT_ID").ok_or_else(|| {
            "TR_VTA_CREDENTIAL is set but TR_VTA_CONTEXT_ID is missing".to_string()
        })?;

        // Resolve the credential via the standard loaders so it can live in a
        // file, AWS Secrets Manager, etc.
        let credential_json = load_setting("TR_VTA_CREDENTIAL", &credential_uri).await?;
        let credential: CredentialBundle = serde_json::from_str(&credential_json)
            .map_err(|e| format!("TR_VTA_CREDENTIAL is not a VTA credential bundle: {e}"))?;

        let did = non_empty_env("TR_DID");
        if let Some(did) = &did
            && !did.starts_with("did:")
        {
            return Err(format!("TR_DID is not a DID: {did}"));
        }

        let url_override = non_empty_env("TR_VTA_URL");
        let transports = transports_from_env()?.unwrap_or(AllowedTransports::ALL);
        if transports == AllowedTransports::only(Protocol::Rest)
            && url_override.is_none()
            && credential.vta_url.is_none()
        {
            return Err(
                "TR_VTA_TRANSPORTS allows only rest, but neither TR_VTA_URL nor the credential \
                 has a VTA URL"
                    .to_string(),
            );
        }

        Ok(Some(Self {
            credential,
            context_id,
            did,
            url_override,
            transports,
            alias: non_empty_env("TR_ALIAS").unwrap_or_else(|| DEFAULT_ALIAS.to_string()),
        }))
    }

    fn service_config(&self) -> VtaServiceConfig {
        // Read only by the SDK's own start, which the registry does not use.
        let mut config = VtaServiceConfig::new(
            self.credential.clone(),
            self.context_id.clone(),
            KeyRelease::Sealed,
        );
        config.auth.url_override = self.url_override.clone();
        config.context.transport_preference = TransportPreference::Allow(self.transports);
        config
    }
}

/// Target of the log lines that say how the VTA was reached. The standalone
/// registry shows them whatever `RUST_LOG` is: an operator who allows REST must
/// be able to see that it was used.
pub const VTA_TRANSPORT_TARGET: &str = "vta_transport";

/// Log the transport `client` reached the VTA over, and whether one that is tried
/// before it was passed over.
fn log_transport(purpose: &str, client: &VtaClient, allowed: AllowedTransports) {
    let used = match client.trust_task_transport() {
        #[cfg(feature = "tsp")]
        SurfaceTransport::Tsp => Protocol::Tsp,
        SurfaceTransport::Rest => Protocol::Rest,
        _ => Protocol::Didcomm,
    };
    let passed_over = passed_over(used, allowed);
    if passed_over.is_empty() {
        info!(
            target: VTA_TRANSPORT_TARGET,
            transport = %used,
            "reached the VTA over {used} for {purpose}"
        );
    } else if used == Protocol::Rest {
        warn!(
            target: VTA_TRANSPORT_TARGET,
            transport = %used,
            passed_over,
            "reached the VTA over its REST API for {purpose}, not over {passed_over}: the VTA's \
             DID document names no mediator for it, could not be read, or the VTA did not answer \
             there. Leave rest out of TR_VTA_TRANSPORTS to rule this out"
        );
    } else {
        info!(
            target: VTA_TRANSPORT_TARGET,
            transport = %used,
            passed_over,
            "reached the VTA over {used} for {purpose}, not over {passed_over}: the VTA's DID \
             document names no mediator for it, or the VTA did not answer there"
        );
    }
}

/// Whether the VTA was reached over REST because nothing tried before it did.
fn fell_back_to_rest(client: &VtaClient, allowed: AllowedTransports) -> bool {
    matches!(client.trust_task_transport(), SurfaceTransport::Rest)
        && !passed_over(Protocol::Rest, allowed).is_empty()
}

/// The allowed transports that are tried before `used`.
fn passed_over(used: Protocol, allowed: AllowedTransports) -> String {
    let before: Vec<_> = allowed
        .iter()
        .take_while(|p| *p != used)
        .filter(|p| *p != Protocol::Tsp || cfg!(feature = "tsp"))
        .map(|p| p.as_str())
        .collect();
    before.join(" or ")
}

/// `TR_VTA_TRANSPORTS`, or `None` when it is unset.
///
/// Set but blank is refused, not read as unset: a template that lost its value
/// would otherwise allow REST where the operator ruled it out.
pub(crate) fn transports_from_env() -> Result<Option<AllowedTransports>, String> {
    match std::env::var("TR_VTA_TRANSPORTS") {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(format!("TR_VTA_TRANSPORTS: {e}")),
        Ok(list) if list.trim().is_empty() => Err(
            "TR_VTA_TRANSPORTS is set but blank: list one or more of tsp, didcomm and rest, or \
             unset it to allow all three"
                .to_string(),
        ),
        Ok(list) => list
            .parse()
            .map(Some)
            .map_err(|e| format!("TR_VTA_TRANSPORTS: {e}")),
    }
}

/// The cache's own slot in the store `cfg` selects: each backend's secret name
/// with [`VTA_CACHE_SUFFIX`] appended, and `data_dir`/[`VTA_CACHE_DIR`] for
/// the file backends.
pub fn vta_cache_slot(cfg: &SecretsConfig, data_dir: &Path) -> (SecretsConfig, PathBuf) {
    let mut cache = cfg.clone();
    for name in [
        &mut cache.aws_secret_name,
        &mut cache.gcp_secret_name,
        &mut cache.azure_secret_name,
        &mut cache.vault_secret_path,
        &mut cache.k8s_secret_name,
    ]
    .into_iter()
    .flatten()
    {
        name.push_str(VTA_CACHE_SUFFIX);
    }
    cache.keyring_service.push_str(VTA_CACHE_SUFFIX);
    (cache, data_dir.join(VTA_CACHE_DIR))
}

/// Offline cache for the VTA secrets bundle, persisted through the Trust
/// Registry's configured secret-store backend in a slot of its own (see
/// [`vta_cache_slot`]), so the service can boot while the VTA is unreachable.
pub struct VtaSecretCache {
    /// The configured store: where a provisioned profile bundle lives, and
    /// where releases before the cache had its own slot wrote the cache.
    store: SecretsConfig,
    data_dir: PathBuf,
}

impl VtaSecretCache {
    pub fn new(store: SecretsConfig, data_dir: PathBuf) -> Self {
        Self { store, data_dir }
    }

    /// `TR_SECRETS_SEED` is read-only and holds the profile itself, so it has
    /// no slot for a cache.
    fn read_only(&self) -> bool {
        secret_store::selected_backend(&self.store) == Some(SecretBackend::ConfigSeed)
    }

    fn slot(&self) -> (SecretsConfig, PathBuf) {
        vta_cache_slot(&self.store, &self.data_dir)
    }

    /// Whether the cache store can be built; `Err` says what to set.
    pub fn check(&self) -> Result<(), String> {
        if self.read_only() {
            return Err(
                "the selected secret store (TR_SECRETS_SEED) is read-only and cannot hold \
                 the VTA offline cache"
                    .to_string(),
            );
        }
        let (cfg, dir) = self.slot();
        create_seed_store(&cfg, &dir).map(|_| ()).map_err(|e| {
            format!(
                "{e}. Configure a secret-store backend (TR_SECRETS_BACKEND and its \
                 TR_SECRETS_* settings) or, for development only, set \
                 TR_SECRETS_ALLOW_PLAINTEXT=true to cache under TR_SECRETS_DATA_DIR"
            )
        })
    }
}

impl VtaSecretCache {
    /// Whether the keys kept can be replaced; `None` for a store that does not tell
    /// without being written. The plaintext file is opened as for writing, and left as
    /// it is.
    fn writable(&self) -> Option<Result<(), String>> {
        let (cfg, dir) = self.slot();
        let plaintext = secret_store::selected_backend(&cfg) == Some(SecretBackend::Plaintext);
        plaintext.then(|| Self::can_replace(&dir))
    }

    fn can_replace(dir: &Path) -> Result<(), String> {
        let file = dir.join("seed.plaintext");
        match std::fs::OpenOptions::new().append(true).open(&file) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{}: {e}", file.display())),
        }
    }

    /// The keys kept, if there are any that can be used.
    async fn load(&self) -> Option<KeptKeys> {
        if self.read_only() {
            return None;
        }
        let (cfg, dir) = self.slot();
        let own = match secret_store::read_profile(&cfg, &dir).await {
            Ok(Some(json)) => KeptKeys::from_json(&json).map(Some),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        match own {
            Ok(Some(kept)) => return Some(kept),
            Ok(None) => {}
            // With the VTA unreachable the older place may be the only way to
            // start.
            Err(e) => warn!(
                "the VTA offline cache cannot be used ({e}); trying the profile bundle's slot, \
                 where releases before it kept the cache"
            ),
        }
        let (_, kept) = self.in_older_place().await?;
        warn!(
            "using the VTA offline cache found in the profile bundle's slot; the next keys the \
             VTA gives are written to its own slot, and it is emptied"
        );
        Some(kept)
    }

    /// The cache that releases before it had its own slot wrote where the profile
    /// bundle lives, as it is there and read. Anything else there, such as a
    /// provisioned profile, is not one.
    async fn in_older_place(&self) -> Option<(serde_json::Value, KeptKeys)> {
        let json = secret_store::read_profile(&self.store, &self.data_dir).await;
        let json = json.ok()??;
        let kept = KeptKeys::from_json(&json).ok()?;
        let json = serde_json::from_str(&json).ok()?;
        (!kept.keys().is_empty()).then_some((json, kept))
    }

    /// Keep `keys`, and only these: a cache in the older place would bring back a
    /// key that went.
    ///
    /// # Errors
    /// They could not be written, or withdrawn ones are still in the older place.
    async fn save(&self, keys: &KeptKeys) -> Result<(), String> {
        if self.read_only() {
            return Err("the TR_SECRETS_SEED store is read-only; no VTA cache written".into());
        }
        let (cfg, dir) = self.slot();
        secret_store::write_profile(&cfg, &dir, &keys.to_json()?).await?;
        if keys.is_stopped()
            && let Err(e) = secret_store::read_profile(&self.store, &self.data_dir).await
        {
            error!(
                security_alert = true,
                did = keys.did(),
                "the keys were withdrawn, and whether the profile bundle's slot of the secret \
                 store has some of them, from a release before 0.32, could not be read: {e}"
            );
        }
        // The keys are kept all the same, and the next time tries it again.
        if let Err(e) = self.empty_older_place(keys).await {
            error!(
                security_alert = keys.is_stopped(),
                "an older VTA cache in the profile bundle's slot could not be emptied, so keys \
                 that are no longer in use can still be there: {e}"
            );
            // Not only until the next time: those are the withdrawn keys.
            if keys.is_stopped() {
                return Err(format!("the older cache could not be locked away: {e}"));
            }
        }
        Ok(())
    }

    /// Have no release find a key in the older place, now that `keys` are in the
    /// cache's own.
    ///
    /// The older place does not say who gave its keys. So one that is not among
    /// `keys` is not destroyed, which nobody could undo, but locked away: it stays
    /// there, under a name no release reads. Only what the DID's own log marks as
    /// revoked goes for good.
    async fn empty_older_place(&self, keys: &KeptKeys) -> Result<(), String> {
        let Some((json, older)) = self.in_older_place().await else {
            return Ok(());
        };
        let extra: Vec<&KeptKey> = older
            .keys()
            .iter()
            .filter(|key| !keys.has(key.held().public()))
            .filter(|key| !keys.is_revoked(key.held().public()))
            .collect();
        let mut locked = json[LOCKED_AWAY].as_array().cloned().unwrap_or_default();
        for key in &extra {
            locked.push(key.to_value()?);
        }
        let mut emptied = serde_json::json!({ "did": older.did(), "secrets": [] });
        if !locked.is_empty() {
            emptied[LOCKED_AWAY] = locked.into();
        }
        secret_store::write_profile(&self.store, &self.data_dir, &emptied.to_string()).await?;
        if !extra.is_empty() {
            let ids: Vec<&str> = extra.iter().map(|key| key.held().id()).collect();
            warn!(
                did = older.did(),
                keys = ?ids,
                "an older VTA cache in the profile bundle's slot has keys the registry no longer \
                 uses, without a record of who gave them. They are not destroyed but locked away \
                 there, under `{LOCKED_AWAY}`, where no release reads them. Erase them once you \
                 know that they are not needed"
            );
        }
        Ok(())
    }
}

/// What to check when the VTA refuses the keys of the context asked for: a wrong
/// context gets the same answer as a missing right, and the VTA does not say which.
/// `kept`: the keys held.
pub(crate) fn refused_keys(by: &ReleasedBy, kept: Option<&KeptKeys>, e: &str) -> String {
    let context = &by.context;
    let given = kept.and_then(KeptKeys::context);
    let given = given.filter(|given| given != context).map(|given| {
        format!(" The registry's keys came from the context '{given}', so that is likely wrong.")
    });
    format!(
        "the VTA gives the registry no keys for TR_VTA_CONTEXT_ID='{context}'.{} Check first that \
         this is the context of the registry's DID, and then that the credential in \
         TR_VTA_CREDENTIAL has the right to its keys at the VTA (`context-secrets-release`). That \
         right does not reach the keys over REST: if the registry has just used it, set \
         TR_VTA_TRANSPORTS=tsp,didcomm. The VTA says: {e}",
        given.unwrap_or_default()
    )
}

/// The same when the registry had to ask over REST. `e` is the VTA's answer, whose advice
/// to widen the credential's rights is not for this case.
pub(crate) fn refused_over_rest(e: &str) -> String {
    format!(
        "the VTA was not reached over TSP or DIDComm, and over REST it gives no keys to a \
         credential with `context-secrets-release` alone. Do not widen the credential for that; \
         TR_VTA_TRANSPORTS=tsp,didcomm rules out REST. If the VTA has no mediator, the \
         registry cannot fetch its keys with that right. The VTA says: {e}"
    )
}

/// Why the VTA gave no keys to `by`.
fn no_new_keys(why: &FetchError, by: &ReleasedBy, kept: Option<&KeptKeys>) -> String {
    match why {
        FetchError::Withdrawn => "the VTA says that the registry's keys are withdrawn: its \
             context has no DID whose keys may be used"
            .to_string(),
        FetchError::Refused(e) | FetchError::Denied(e) => refused_keys(by, kept, e),
        FetchError::RefusedOverRest(e) => refused_over_rest(e),
        FetchError::OtherDid(e) => e.clone(),
        FetchError::Failed(e) => {
            format!("the VTA was not reached, or gave no keys that can be used ({e})")
        }
    }
}

/// The VTA refuses the keys at the start, with its proof: destroy the `kept` ones
/// when they are withdrawn, and hold them without using them when that is not known.
/// `sealed`: in answer to a request with `vta/contexts/secrets/2.0`.
async fn refused_at_start(
    kept: &mut KeptKeys,
    vta: &VtaConfig,
    cache: &VtaSecretCache,
    sealed: bool,
) {
    if Withdrawal::of(kept, vta).await.is_of_these_keys(kept) {
        let ids: Vec<&str> = kept.keys().iter().map(|key| key.held().id()).collect();
        error!(
            security_alert = true,
            did = kept.did(),
            keys = ?ids,
            "the VTA has withdrawn the registry's keys. They are destroyed, except in an older \
             cache that does not say who gave them"
        );
        *kept = kept.withdraw();
    } else {
        *kept = kept.halted();
    }
    if sealed {
        *kept = kept.clone().refused_by(&vta.released_by());
    }
    if let Err(e) = cache.save(kept).await {
        error!(
            security_alert = true,
            "that the VTA refuses the registry's keys could not be written to the VTA offline \
             cache: {e}"
        );
    }
}

/// `given`, when it is of the DID the registry has: `ours`, if that is known.
fn of_our_did(
    given: release::Given,
    ours: Option<&str>,
    context: &str,
) -> Result<release::Given, FetchError> {
    let theirs = match &given {
        release::Given::Release(release) => release.did(),
        release::Given::Bundle(bundle) => &bundle.did,
    };
    match ours {
        Some(ours) if !same_reference(theirs, ours) => {
            Err(FetchError::other_did(theirs, ours, context))
        }
        _ => Ok(given),
    }
}

/// What the DID document lists, at the start, when `release` lacks a key held
/// `before`, or has perhaps one that was withdrawn. Only for a DID the registry will not follow: any other's is compared
/// once it does, with a proven version of its document.
async fn document_at_start(
    release: &ContextSecretsRelease,
    before: &KeptKeys,
    by: &ReleasedBy,
) -> Option<ListedKeys> {
    let did = release.did();
    let lacks = |after: kept::After| !after.missing.is_empty();
    if proves_versions(did)
        || before.did() != did
        || !(before.may_come_back() || before.after(release, by, None).is_ok_and(lacks))
    {
        return None;
    }
    listed_now(did)
        .await
        .inspect_err(|e| warn!(did, "the registry's DID document could not be read: {e}"))
        .ok()
        .map(ListedKeys::revoking_none)
}

/// What a release makes of the kept keys, at the start.
fn at_the_start(after: kept::After) -> Result<KeptKeys, String> {
    // Whether it can sign without them is only known once it runs.
    if let [old, ..] = after.last_of_their_type()[..] {
        return Err(format!(
            "it replaces {} by a key of another algorithm, which is taken up only while the \
             registry runs",
            old.held().id()
        ));
    }
    let ids = |keys: &[KeptKey]| -> Vec<String> {
        keys.iter().map(|k| k.held().id().to_string()).collect()
    };
    let did = after.kept.did();
    // The document says which of the two it is. It is not followed yet.
    let mut used = std::collections::HashSet::new();
    let active = after.kept.active();
    if let Some(key) = active.iter().find(|key| !used.insert(&key.id)) {
        return Err(format!(
            "it gave another key the id {}, which is checked against the DID document first",
            key.id
        ));
    }
    if !after.missing.is_empty() {
        warn!(
            did,
            keys = ?ids(&after.missing),
            "the VTA did not release keys the registry holds, and it is not known that the DID \
             document lists them no more: every key is kept, and the VTA is asked again"
        );
    }
    if !after.destroyed.is_empty() {
        warn!(
            did,
            keys = ?ids(&after.destroyed),
            "the VTA no longer releases these keys, and the DID document does not list them: they \
             are destroyed"
        );
    }
    Ok(after.kept)
}

/// The keys to start with, out of what the VTA gave and those kept `before`.
fn starting_with(
    given: release::Given,
    before: Option<&KeptKeys>,
    by: &ReleasedBy,
    document: Option<&dyn Listed>,
) -> Result<KeptKeys, FetchError> {
    let start = match given {
        release::Given::Bundle(bundle) => {
            KeptKeys::of_bundle(&bundle, Some(by.clone())).map(|start| match before {
                Some(before) => start.knowing(before, document),
                None => start,
            })
        }
        release::Given::Release(release) => {
            let held = match before {
                Some(before) if before.did() == release.did() => before.clone(),
                other => {
                    let none = KeptKeys::none(release.did(), by.clone());
                    other.map_or(none.clone(), |before| none.knowing(before, None))
                }
            };
            held.after(&release, by, document).and_then(at_the_start)
        }
    }
    .map_err(FetchError::Failed)?;
    // A release that lacks all keys of one use is incomplete, not a decision.
    let incomplete = before
        .filter(|before| before.did() == start.did())
        .is_some_and(|before| {
            let uses = |kept: &KeptKeys, decrypts| {
                let mut keys = kept.keys().iter();
                keys.any(|key| key.is_active() && key.held().decrypts() == decrypts)
            };
            [true, false]
                .iter()
                .any(|decrypts| uses(before, *decrypts) && !uses(&start, *decrypts))
        });
    if incomplete {
        return Err(FetchError::Failed(
            "it released no key to sign with, or none to decrypt with, which the registry had \
             before"
                .to_string(),
        ));
    }
    if start.active().is_empty() {
        return Err(FetchError::Failed(format!(
            "the VTA context '{}' gave no key in use; give its DID keys at the VTA",
            by.context
        )));
    }
    Ok(start)
}

/// Authenticate to the configured VTA and pull the Trust Registry's identity.
///
/// The keys are handed over as loaded, never through JSON: a hybrid TSP key
/// (MLKEM768-X25519) has no private-key encoding, so a serialised profile
/// would carry it empty and not load back.
///
/// `cache` is the offline cache, built from the secret-store settings loaded
/// with the rest of the configuration. Propagates an error when neither the
/// live fetch nor the offline cache yields keys — the caller must not
/// silently fall back to a different identity.
///
/// The profile has no secrets: they are in the [`VtaKeys`]
/// ([`VtaKeys::secrets`]). When the keys were withdrawn, there are none, and the
/// registry starts without. The [`VtaKeys`] go into
/// [`DidcommConfig::vta_keys`](super::didcomm::DidcommConfig::vta_keys), so that
/// the registry takes up new keys while it runs.
pub async fn startup_profile(
    vta: &VtaConfig,
    cache: VtaSecretCache,
) -> Result<(ProfileConfig, VtaKeys), String> {
    if let Err(e) = cache.check() {
        warn!(
            "VTA offline cache unavailable, so the registry cannot start while the VTA is \
             unreachable: {e}"
        );
    }
    let by = vta.released_by();
    let before = cache.load().await;
    let sealed_before = before.as_ref().is_some_and(|b| b.sealed_by(&by));
    let given = release::at_start(vta, sealed_before).await;
    settle_start(vta, cache, before, given).await
}

/// The rest of [`startup_profile`]: what to start with, out of what the VTA said and
/// the keys kept `before`.
async fn settle_start(
    vta: &VtaConfig,
    cache: VtaSecretCache,
    before: Option<KeptKeys>,
    given: Result<release::Given, release::NotGiven>,
) -> Result<(ProfileConfig, VtaKeys), String> {
    let cached = cache.check();
    let by = vta.released_by();
    let sealed = given.as_ref().is_err_and(|e| e.sealed);
    // Before anything is stored: the keys of another service are not the registry's.
    let ours = vta.did.clone();
    let ours = ours.or_else(|| before.as_ref().map(|kept| kept.did().to_string()));
    let given = given
        .map_err(|e| e.why)
        .and_then(|given| of_our_did(given, ours.as_deref(), &vta.context_id));
    let document = match (&given, &before) {
        (Ok(release::Given::Release(release)), Some(before)) => {
            document_at_start(release, before, &by).await
        }
        _ => None,
    };
    let document = document.as_ref().map(|listed| listed as &dyn Listed);
    let start = given.and_then(|given| starting_with(given, before.as_ref(), &by, document));
    let mut written = cached.and_then(|()| cache.writable().unwrap_or(Ok(())));
    let (start, fresh) = match start {
        Ok(start) => {
            if let Some(before) = &before
                && !same_reference(before.did(), start.did())
            {
                warn!(
                    before = before.did(),
                    did = start.did(),
                    "the registry changes its DID to the one that TR_DID names, and its cache now \
                     has the keys of that one"
                );
            }
            if cache.check().is_ok() {
                written = cache.save(&start).await;
            }
            (start, true)
        }
        Err(e) => {
            // Those of a DID that TR_DID does not name are left as they are.
            let is_ours = |kept: &KeptKeys| {
                ours.as_deref()
                    .is_some_and(|ours| same_reference(kept.did(), ours))
            };
            let mut before = match (before, &vta.did) {
                (Some(kept), Some(ours)) if !is_ours(&kept) => {
                    error!(
                        security_alert = true,
                        did = ours,
                        cached = kept.did(),
                        "the keys in the VTA offline cache are not those of the DID that TR_DID \
                         names, and are not used. The registry starts without keys and asks the \
                         VTA for its own"
                    );
                    Some(KeptKeys::awaited(ours, by.clone()))
                }
                (before, _) => before,
            };
            if let Some(kept) = &mut before {
                match e {
                    FetchError::Withdrawn if !kept.keys().is_empty() => {
                        refused_at_start(kept, vta, &cache, sealed).await;
                    }
                    FetchError::OtherDid(_) if !kept.keys().is_empty() => {
                        *kept = kept.halted();
                        if let Err(e) = cache.save(kept).await {
                            error!(
                                security_alert = true,
                                "that the registry's keys are not to be used until the VTA \
                                 releases them could not be written to the VTA offline cache: {e}"
                            );
                        }
                    }
                    FetchError::Withdrawn
                    | FetchError::Denied(_)
                    | FetchError::Refused(_)
                    | FetchError::RefusedOverRest(_)
                        if sealed && !kept.sealed_by(&by) =>
                    {
                        *kept = kept.clone().refused_by(&by);
                        if let Err(e) = cache.save(kept).await {
                            warn!("that the VTA refused the keys could not be saved: {e}");
                        }
                    }
                    _ => {}
                }
            }
            let e = no_new_keys(&e, &by, before.as_ref());
            let usable = |kept: &KeptKeys| !kept.active().is_empty() || kept.is_stopped();
            let Some(before) = before.filter(usable) else {
                return Err(format!(
                    "VTA startup failed (transports allowed by TR_VTA_TRANSPORTS: {}): {e}",
                    vta.transports
                ));
            };
            if before.is_awaited() {
                warn!(
                    did = before.did(),
                    "{e}: the registry has no keys of its DID yet"
                );
            } else if before.is_stopped() {
                error!(
                    security_alert = true,
                    did = before.did(),
                    held = before.keys().len(),
                    "{e}: the registry's keys were withdrawn or revoked, or the VTA refuses \
                     them, so it starts with none in use and does not act as its DID until the \
                     VTA releases keys that the DID document lists; the registry asks for them"
                );
            } else {
                warn!(
                    target: VTA_TRANSPORT_TARGET,
                    allowed = %vta.transports,
                    "the registry starts on the keys kept from an earlier start: {e}"
                );
            }
            (before, false)
        }
    };
    let profile = ProfileConfig {
        // In the `VtaKeys`, from where they can go again.
        secrets: Vec::new(),
        alias: vta.alias.clone(),
        did: start.did().to_string(),
    };
    // Without any cache there are no old keys for a start to find.
    let unwritable = cache.check().is_ok() && written.is_err();
    if let Err(e) = written
        && unwritable
    {
        error!(
            "the VTA offline cache cannot be written, so a withdrawal of the registry's keys \
             cannot be recorded, and a restart without the VTA would use them again. Make it \
             writable before the next restart: {e}"
        );
    }
    Ok((profile, VtaKeys::new(cache, start, fresh, unwritable)))
}

#[cfg(test)]
// `std::env::{set_var, remove_var}` are unsafe since edition 2024.
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use crate::trust_tasks::reply::ReplySigner;
    use affinidi_tdk::secrets_resolver::secrets::{KeyType, Secret};
    use serial_test::serial;
    use vta_sdk::did_secrets::DidSecretsBundle;

    fn clear_vta_env() {
        for k in [
            "TR_VTA_CREDENTIAL",
            "TR_VTA_CONTEXT_ID",
            "TR_DID",
            "TR_VTA_URL",
            "TR_VTA_TRANSPORTS",
            "TR_ALIAS",
        ] {
            unsafe { std::env::remove_var(k) };
        }
    }

    const OURS: &str = "did:webvh:QmTr:example.com";
    const THEIRS: &str = "did:webvh:QmHost:example.com";

    fn configured(did: Option<&str>) -> VtaConfig {
        let (credential_did, key) = did_key(1);
        VtaConfig {
            credential: CredentialBundle::new(credential_did, key, did_key(2).0),
            context_id: "ctx-1".to_string(),
            did: did.map(str::to_string),
            url_override: None,
            transports: "didcomm".parse().expect("transports"),
            alias: DEFAULT_ALIAS.to_string(),
        }
    }

    /// The answer of a VTA whose context has `did`, with 2.0 or 1.0.
    fn gives(did: &str, seed: u8, sealed: bool) -> Result<release::Given, release::NotGiven> {
        let private = exported(&Secret::generate_ed25519(None, Some(&[seed; 32])));
        if !sealed {
            let bundle = serde_json::json!({
                "did": did,
                "secrets": [{
                    "key_id": format!("{did}#key-0"), "key_type": "ed25519",
                    "private_key_multibase": private,
                }],
            });
            let bundle = serde_json::from_value(bundle).expect("a bundle");
            return Ok(release::Given::Bundle(bundle));
        }
        let bundle = serde_json::json!({
            "did": did, "bundleVersion": 1,
            "secrets": [{
                "keyId": format!("{did}#key-0"), "keyType": "ed25519",
                "privateKeyMultibase": private, "state": "active",
            }],
        });
        let bundle = serde_json::from_value(bundle).expect("a bundle");
        let release = ContextSecretsRelease::from_cleartext_for_tests(bundle);
        Ok(release::Given::Release(release.expect("a release")))
    }

    fn away() -> Result<release::Given, release::NotGiven> {
        Err(release::NotGiven {
            why: FetchError::Failed("no answer".to_string()),
            sealed: false,
        })
    }

    /// A context of another service, whose keys the credential may read: at a restart
    /// they are neither used nor stored, the registry holds its own without using
    /// them, also while the VTA is away, and uses them again when the setting is right.
    #[tokio::test]
    async fn another_services_context_does_not_replace_the_registrys_keys() {
        for sealed in [true, false] {
            let dir = tempfile::tempdir().expect("tempdir");
            let cache = || VtaSecretCache::new(plaintext_store(), dir.path().to_path_buf());
            let start = async |did, given| {
                let before = cache().load().await;
                settle_start(&configured(did), cache(), before, given).await
            };
            let (first, _) = start(None, gives(OURS, 1, sealed)).await.expect("starts");
            assert_eq!(first.did, OURS);
            let own = cache().load().await.expect("kept");

            // TR_DID says the same as the kept keys.
            for named in [None, Some(OURS)] {
                let wrong = start(named, gives(THEIRS, 2, sealed)).await;
                let (profile, keys) = wrong.expect("starts without a key in use");
                assert_eq!(profile.did, OURS);
                assert!(keys.secrets().is_empty() && keys.now().is_halted());
                let (profile, keys) = start(named, away()).await.expect("starts");
                assert_eq!(profile.did, OURS);
                assert!(keys.secrets().is_empty(), "nor from the cache");
                assert!(same_keys(&cache().load().await.expect("kept"), &own));
            }

            let (profile, keys) = start(None, gives(OURS, 1, sealed)).await.expect("starts");
            assert_eq!(profile.did, OURS);
            assert_eq!(keys.secrets().len(), 1);
            assert!(!cache().load().await.expect("kept").is_stopped());
        }
    }

    /// At the first start only TR_DID can tell that the context is a wrong one.
    #[tokio::test]
    async fn at_the_first_start_the_named_did_is_compared() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = || VtaSecretCache::new(plaintext_store(), dir.path().to_path_buf());
        let vta = configured(Some(OURS));
        let refused = settle_start(&vta, cache(), None, gives(THEIRS, 2, true)).await;
        let refused = refused.expect_err("refused");
        for named in ["TR_VTA_CONTEXT_ID", "ctx-1", "TR_DID", OURS, THEIRS] {
            assert!(refused.contains(named), "{named}: {refused}");
        }
        assert!(cache().load().await.is_none(), "nothing is stored");
        let right = settle_start(&vta, cache(), None, gives(OURS, 1, true)).await;
        assert_eq!(right.expect("starts").0.did, OURS);
    }

    /// TR_DID is how the registry gets another DID, or its own back when its cache has
    /// another's. Until the VTA gives the keys of that one, the registry has none in
    /// use, and those of the other stay in the cache.
    #[tokio::test]
    async fn the_did_changes_only_when_it_is_named() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = || VtaSecretCache::new(plaintext_store(), dir.path().to_path_buf());
        let start = async |did, given| {
            let before = cache().load().await;
            settle_start(&configured(did), cache(), before, given).await
        };
        start(None, gives(OURS, 1, true)).await.expect("starts");
        for given in [away(), gives(OURS, 1, true)] {
            let (profile, keys) = start(Some(THEIRS), given).await.expect("starts");
            assert_eq!(profile.did, THEIRS);
            assert!(keys.secrets().is_empty());
            // What the running registry saves before it has keys changes nothing.
            let now = keys.now();
            assert!(now.is_awaited() && now.is_stopped());
            crate::key_fetch::KeyStore::save(&keys, &now)
                .await
                .expect("saved");
            let kept = cache().load().await.expect("kept");
            assert_eq!((kept.did(), kept.is_stopped()), (OURS, false));
        }
        let given = gives(THEIRS, 2, true);
        let (profile, keys) = start(Some(THEIRS), given).await.expect("starts");
        assert_eq!(profile.did, THEIRS);
        assert_eq!(keys.secrets().len(), 1);
        assert_eq!(cache().load().await.expect("kept").did(), THEIRS);
    }

    /// The cache of a release before 0.32, or of 0.32, which names no context: without
    /// TR_DID the registry goes on as it was, with the VTA there or not.
    #[tokio::test]
    async fn an_upgrade_needs_no_did_setting() {
        for older_place in [true, false] {
            for reachable in [true, false] {
                let dir = tempfile::tempdir().expect("tempdir");
                let cache = VtaSecretCache::new(plaintext_store(), dir.path().to_path_buf());
                let json = serde_json::to_string(&bundle(1)).expect("json");
                let (cfg, slot) = match older_place {
                    true => (cache.store.clone(), cache.data_dir.clone()),
                    false => cache.slot(),
                };
                secret_store::write_profile(&cfg, &slot, &json)
                    .await
                    .expect("written");
                let before = cache.load().await;
                assert!(before.is_some());
                let given = match reachable {
                    true => gives(OURS, 1, true),
                    false => away(),
                };
                let started = settle_start(&configured(None), cache, before, given).await;
                let (profile, keys) = started.expect("starts");
                assert_eq!(profile.did, OURS);
                assert_eq!(keys.secrets().len(), 1);
            }
        }
    }

    #[test]
    fn a_refusal_is_not_logged_as_an_unreachable_vta() {
        let says = |why: &FetchError| no_new_keys(why, &ReleasedBy::of("registry"), None);
        let refused = says(&FetchError::Refused("no".to_string()));
        assert!(refused.contains("gives the registry no keys") && !refused.contains("reached"));
        assert!(says(&FetchError::Failed("no".to_string())).contains("not reached"));
        let over_rest = says(&FetchError::RefusedOverRest("no".to_string()));
        assert!(over_rest.contains("not reached over TSP or DIDComm"));
        assert!(!over_rest.contains("TR_VTA_CREDENTIAL"), "{over_rest}");
        assert!(says(&FetchError::Withdrawn).contains("withdrawn"));
    }

    /// A refusal names the setting and its value before the credential, and the context
    /// the keys came from when that is another.
    #[test]
    fn a_refusal_names_the_context_first() {
        let kept = |context: Option<&str>| {
            let bundle = serde_json::json!({ "did": "did:web:registry.example", "secrets": [] });
            let bundle = serde_json::from_value(bundle).expect("a bundle");
            KeptKeys::of_bundle(&bundle, context.map(ReleasedBy::of)).expect("keys")
        };
        let asked = ReleasedBy::of("regsitry");
        for (given, named) in [
            (Some("registry"), true),
            (Some("regsitry"), false),
            (None, false),
        ] {
            let kept = kept(given);
            for why in [FetchError::Refused, FetchError::Denied] {
                let told = no_new_keys(&why("no key-export".to_string()), &asked, Some(&kept));
                let at = |what: &str| told.find(what).unwrap_or_else(|| panic!("{what}: {told}"));
                assert!(at("TR_VTA_CONTEXT_ID='regsitry'") < at("TR_VTA_CREDENTIAL"));
                assert!(at("TR_VTA_CREDENTIAL") < at("no key-export"));
                assert_eq!(
                    told.contains("came from the context 'registry'"),
                    named,
                    "{told}"
                );
            }
        }
    }

    #[test]
    fn a_transport_passed_over_is_named() {
        let all = AllowedTransports::ALL;
        let before_didcomm = if cfg!(feature = "tsp") { "tsp" } else { "" };
        assert_eq!(passed_over(Protocol::Tsp, all), "");
        assert_eq!(passed_over(Protocol::Didcomm, all), before_didcomm);
        assert!(passed_over(Protocol::Rest, all).ends_with("didcomm"));
        let rest = AllowedTransports::only(Protocol::Rest);
        assert_eq!(passed_over(Protocol::Rest, rest), "");

        let client = VtaClient::new("https://vta.example");
        assert!(fell_back_to_rest(&client, all));
        assert!(
            !fell_back_to_rest(&client, rest),
            "nothing else was allowed"
        );
    }

    #[tokio::test]
    #[serial]
    async fn no_vta_configured_returns_none() {
        clear_vta_env();
        assert!(VtaConfig::from_env().await.expect("ok").is_none());
    }

    #[tokio::test]
    #[serial]
    async fn credential_without_context_errors() {
        clear_vta_env();
        unsafe {
            std::env::set_var(
                "TR_VTA_CREDENTIAL",
                r#"string://{"did":"did:web:svc","privateKeyMultibase":"z0","vtaDid":"did:web:vta"}"#,
            );
        }
        let err = VtaConfig::from_env().await.expect_err("no context");
        assert!(err.contains("TR_VTA_CONTEXT_ID"), "{err}");
        clear_vta_env();
    }

    #[tokio::test]
    #[serial]
    async fn a_mistyped_credential_scheme_names_the_variable() {
        clear_vta_env();
        unsafe {
            std::env::set_var("TR_VTA_CREDENTIAL", "flie:///etc/tr/vta.json");
            std::env::set_var("TR_VTA_CONTEXT_ID", "ctx-1");
        }
        let err = VtaConfig::from_env().await.expect_err("bad scheme");
        assert!(err.starts_with("TR_VTA_CREDENTIAL: "), "{err}");
        clear_vta_env();
    }

    #[tokio::test]
    #[serial]
    async fn valid_credential_builds_config() {
        clear_vta_env();
        unsafe {
            std::env::set_var(
                "TR_VTA_CREDENTIAL",
                r#"string://{"did":"did:web:svc","privateKeyMultibase":"z6Mkexample","vtaDid":"did:web:vta","vtaUrl":"https://vta.example"}"#,
            );
            std::env::set_var("TR_VTA_CONTEXT_ID", "ctx-1");
            std::env::set_var("TR_VTA_URL", "https://override.example");
        }
        let vta = VtaConfig::from_env().await.expect("ok").expect("some");
        assert_eq!(vta.alias, DEFAULT_ALIAS);
        let cfg = vta.service_config();
        assert_eq!(cfg.context.id, "ctx-1");
        assert_eq!(cfg.auth.credential.did, "did:web:svc");
        assert_eq!(
            cfg.auth.url_override.as_deref(),
            Some("https://override.example")
        );
        // The private key stays out of a config dump.
        assert!(!format!("{vta:?}").contains("z6Mkexample"));
        clear_vta_env();
    }

    /// Rotation takes its credential from the configuration, not from the
    /// environment at request time.
    #[tokio::test]
    #[serial]
    async fn rotation_without_a_configured_vta_is_refused() {
        clear_vta_env();
        unsafe {
            std::env::set_var(
                "TR_VTA_CREDENTIAL",
                r#"string://{"did":"did:web:svc","privateKeyMultibase":"z0","vtaDid":"did:web:vta"}"#,
            );
        }
        let err = rotate_did(None, "request-1", "did:webvh:Qm:example.com", None, None)
            .await
            .expect_err("no VTA");
        assert!(err.reason.contains("not configured"), "{err}");
        assert!(!err.transient, "a missing VTA is not fixed by retrying");
        clear_vta_env();
    }

    fn set_credential(json: &str) {
        unsafe {
            std::env::set_var("TR_VTA_CREDENTIAL", format!("string://{json}"));
            std::env::set_var("TR_VTA_CONTEXT_ID", "ctx-1");
        }
    }

    /// A credential without a URL loads, and with REST left out nothing asks
    /// for one.
    #[tokio::test]
    #[serial]
    async fn the_allowed_transports_are_read_and_the_url_is_optional() {
        clear_vta_env();
        set_credential(
            r#"{"did":"did:web:svc","privateKeyMultibase":"z0","vtaDid":"did:web:vta"}"#,
        );
        let vta = VtaConfig::from_env().await.expect("ok").expect("some");
        assert_eq!(vta.transports, AllowedTransports::ALL, "the default");

        unsafe { std::env::set_var("TR_VTA_TRANSPORTS", "didcomm, tsp") };
        let vta = VtaConfig::from_env().await.expect("ok").expect("some");
        assert_eq!(vta.transports.to_string(), "tsp,didcomm");
        assert_eq!(
            vta.service_config().context.transport_preference,
            TransportPreference::Allow(vta.transports)
        );
        clear_vta_env();
    }

    #[tokio::test]
    #[serial]
    async fn transports_that_cannot_be_used_refuse_the_configuration() {
        clear_vta_env();
        set_credential(
            r#"{"did":"did:web:svc","privateKeyMultibase":"z0","vtaDid":"did:web:vta"}"#,
        );
        // `rest` alone is refused here for want of a URL.
        for list in ["", " ", "didcom", "auto", "tsp;didcomm", "tsp,", "rest"] {
            unsafe { std::env::set_var("TR_VTA_TRANSPORTS", list) };
            let err = VtaConfig::from_env().await.expect_err(list);
            assert!(err.contains("TR_VTA_TRANSPORTS"), "{err}");
        }
        clear_vta_env();
    }

    /// A did:key and its private key, as a VTA issues a credential for.
    fn did_key(seed: u8) -> (String, String) {
        let key = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let public = key.get_public_keymultibase().expect("public key");
        (format!("did:key:{public}"), exported(&key))
    }

    /// With REST left out, neither startup nor a rotation connects to the
    /// VTA's URL, though both the credential and the override name one. With
    /// it allowed they do, which shows the listener would have noticed.
    #[tokio::test]
    async fn the_vtas_url_is_contacted_only_when_rest_is_allowed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        // Count the connections and close each at once.
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = seen.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let (did, key) = did_key(1);
        // A did:key names no mediator, so REST is all there is to fall back to.
        let (vta_did, _) = did_key(2);
        let mut credential = CredentialBundle::new(did, key, vta_did);
        credential.vta_url = Some(url.clone());
        let mut vta = VtaConfig {
            credential,
            context_id: "ctx-1".to_string(),
            did: None,
            url_override: Some(url),
            transports: "tsp,didcomm".parse().expect("transports"),
            alias: DEFAULT_ALIAS.to_string(),
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = VtaSecretCache::new(plaintext_store(), dir.path().to_path_buf());
        let rotate = |vta: VtaConfig| async move {
            rotate_did(
                Some(&vta),
                "request-1",
                "did:webvh:Qm:example.com",
                None,
                None,
            )
            .await
            .expect_err("no VTA answers")
        };

        startup_profile(&vta, cache).await.expect_err("no VTA");
        let err = rotate(vta.clone()).await;
        assert!(!err.transient, "it offers only REST: {err}");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);

        vta.transports = AllowedTransports::ALL;
        let err = rotate(vta.clone()).await;
        assert!(err.transient, "{err}");
        assert!(seen.load(std::sync::atomic::Ordering::SeqCst) > 0);
    }

    /// Keys in the profile bundle's slot have no recorded source. A withdrawal locks
    /// them away: they are still there, and no start finds them. Those the registry
    /// kept itself are gone.
    #[tokio::test]
    async fn keys_without_a_source_are_locked_away() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = VtaSecretCache::new(plaintext_store(), dir.path().to_path_buf());
        let private = |seed| exported(&Secret::generate_ed25519(None, Some(&[seed; 32])));
        let older = bundle_of(vec![entry("key-0", "ed25519", private(1))]);
        let own = bundle_of(vec![entry("key-1", "ed25519", private(2))]);
        let write = |bundle: &DidSecretsBundle| serde_json::to_string(bundle).expect("json");
        secret_store::write_profile(&cache.store, &cache.data_dir, &write(&older))
            .await
            .expect("written");
        let kept = KeptKeys::of_bundle(&own, None).expect("keys");
        cache.save(&kept.withdraw()).await.expect("saved");
        // Again, as after a failure, and with new keys: still there.
        cache.save(&kept.withdraw()).await.expect("saved");
        cache.save(&kept).await.expect("saved");
        cache.save(&kept.withdraw()).await.expect("saved");

        let (cfg, slot) = cache.slot();
        let read = async |cfg, dir| {
            let read = secret_store::read_profile(cfg, dir).await;
            read.expect("read").expect("something")
        };
        assert!(!read(&cfg, &slot).await.contains(&private(2)));
        let place = read(&cache.store, &cache.data_dir).await;
        let place: serde_json::Value = serde_json::from_str(&place).expect("json");
        assert_eq!(place[LOCKED_AWAY][0]["private_key_multibase"], private(1));
        assert!(cache.in_older_place().await.is_none());
        // One that the DID's log marks as revoked goes from there too.
        let revoked = KeptKeys::of_bundle(&older, None).expect("keys");
        secret_store::write_profile(&cache.store, &cache.data_dir, &write(&older))
            .await
            .expect("written");
        cache
            .save(&revoked.without_revoked(&Lists(true)))
            .await
            .expect("saved");
        let place = read(&cache.store, &cache.data_dir).await;
        assert!(!place.contains(&private(1)));
        // Also when the own slot is lost.
        secret_store::write_profile(&cfg, &slot, "not json")
            .await
            .expect("written");
        assert!(cache.load().await.is_none());
    }

    /// With the VTA out of reach a registry whose keys were withdrawn starts without
    /// keys, and takes one of the old ones only when the document lists it.
    #[tokio::test]
    async fn a_withdrawal_outlives_a_restart() {
        let (did, key) = did_key(1);
        let (vta_did, _) = did_key(2);
        let vta = VtaConfig {
            credential: CredentialBundle::new(did, key, vta_did),
            context_id: "ctx-1".to_string(),
            did: None,
            url_override: None,
            transports: "didcomm".parse().expect("transports"),
            alias: DEFAULT_ALIAS.to_string(),
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = || VtaSecretCache::new(plaintext_store(), dir.path().to_path_buf());
        let old = Secret::generate_ed25519(None, Some(&[1; 32]));
        let bundle = bundle_of(vec![entry("key-0", "ed25519", exported(&old))]);
        let kept = KeptKeys::of_bundle(&bundle, Some(vta.released_by())).expect("keys");
        cache().save(&kept).await.expect("saved");
        let (_, keys) = startup_profile(&vta, cache()).await.expect("kept keys");
        assert_eq!(keys.secrets().len(), 1);

        crate::key_fetch::KeyStore::save(&keys, &kept.withdraw())
            .await
            .expect("saved");
        assert!(keys.secrets().is_empty(), "not in the configuration either");
        let (profile, keys) = startup_profile(&vta, cache()).await.expect("it starts");
        assert_eq!(profile.did, bundle.did);
        assert!(profile.secrets.is_empty() && keys.secrets().is_empty());
        let now = keys.now();
        assert!(now.is_stopped());

        let given = release::Given::Bundle(bundle.clone());
        let again = starting_with(given, Some(&now), &vta.released_by(), None);
        assert!(matches!(again, Err(FetchError::Failed(e)) if e.contains("no key in use")));
        // Not a key the document revokes, but one it lists.
        for revokes in [true, false] {
            let given = release::Given::Bundle(bundle.clone());
            let lists = Lists(revokes);
            let again = starting_with(given, Some(&now), &vta.released_by(), Some(&lists));
            assert_eq!(again.is_ok(), !revokes);
        }
        let new = Secret::generate_ed25519(None, Some(&[2; 32]));
        let given = bundle_of(vec![entry("key-1", "ed25519", exported(&new))]);
        let given = release::Given::Bundle(given);
        let back = starting_with(given, Some(&now), &vta.released_by(), None).expect("new keys");
        assert!(!back.is_stopped());
    }

    /// A document that lists every key, or revokes every one.
    struct Lists(bool);

    impl Listed for Lists {
        fn lists(&self, _: &Secret) -> bool {
            !self.0
        }
        fn may_list(&self, _: &Secret) -> bool {
            !self.0
        }
        fn revokes(&self, _: &Secret) -> bool {
            self.0
        }
    }

    fn plaintext_store() -> SecretsConfig {
        let mut cfg = SecretsConfig::default();
        cfg.backend = Some(SecretBackend::Plaintext);
        cfg.allow_plaintext = true;
        cfg
    }

    /// One entry of a bundle, as the VTA writes it.
    fn entry(id: &str, key_type: &str, key: String) -> serde_json::Value {
        serde_json::json!({
            "key_id": format!("did:webvh:QmTr:example.com#{id}"),
            "key_type": key_type,
            "private_key_multibase": key,
        })
    }

    fn exported(secret: &Secret) -> String {
        secret.get_private_keymultibase().expect("exportable")
    }

    fn bundle_of(entries: Vec<serde_json::Value>) -> DidSecretsBundle {
        serde_json::from_value(serde_json::json!({
            "did": "did:webvh:QmTr:example.com",
            "secrets": entries,
        }))
        .expect("a bundle")
    }

    /// An `mlkem768x25519` seed: 32 bytes, base64url, no multicodec
    /// (`keys/_shared/0.5` §10.4).
    fn hybrid_tsp_seed(seed: [u8; 32]) -> String {
        multibase::encode(multibase::Base::Base64Url, seed)
    }

    /// A post-quantum identity loads whole: the hybrid TSP and DIDComm keys
    /// that open what peers seal, and the ML-DSA key that signs replies.
    #[test]
    fn every_key_of_a_post_quantum_bundle_loads() {
        let ed25519 = Secret::generate_ed25519(None, Some(&[1; 32]));
        let x25519 = Secret::generate_x25519(None, Some(&[2; 32])).expect("x25519");
        let ml_dsa = Secret::generate_ml_dsa_65(None, Some(&[3; 32]));
        let ml_kem = Secret::generate_ml_kem_1024(None, None);
        let bundle = bundle_of(vec![
            entry("key-0", "ed25519", exported(&ed25519)),
            entry("key-1", "x25519", exported(&x25519)),
            entry("mldsa65-0", "mldsa65", exported(&ml_dsa)),
            entry("mlkem1024-0", "mlkem1024", exported(&ml_kem)),
            entry("tsp-kem-0", "mlkem768x25519", hybrid_tsp_seed([4; 32])),
        ]);

        let secrets = bundle_secrets(&bundle).expect("every key decodes");
        let expected = [
            (KeyType::Ed25519, ed25519.get_public_bytes()),
            (KeyType::X25519, x25519.get_public_bytes()),
            (KeyType::MlDsa65, ml_dsa.get_public_bytes()),
            (KeyType::MlKem1024, ml_kem.get_public_bytes()),
        ];
        assert_eq!(secrets.len(), expected.len() + 1);
        for (secret, (key_type, public)) in secrets.iter().zip(expected) {
            assert_eq!(secret.get_key_type(), key_type);
            assert_eq!(secret.get_public_bytes(), public, "{key_type:?}");
        }
        let tsp = secrets.last().expect("the hybrid TSP key");
        assert_eq!(tsp.id, "did:webvh:QmTr:example.com#tsp-kem-0");
        assert_eq!(tsp.get_key_type(), KeyType::MlKem768X25519);
        assert_eq!(tsp.get_private_bytes(), &[4; 32]);

        // The registry's own uses of the profile accept all of them.
        assert!(ReplySigner::from_profile(&bundle.did, &secrets).is_some());
        crate::didcomm::did_document::build_did_document_value(
            &bundle.did,
            &secrets,
            "did:web:mediator.example",
            None,
            crate::didcomm::did_document::TransportFlags::default(),
        )
        .expect("a DID document");
    }

    /// Why the profile is not passed on as JSON: the hybrid TSP key would be
    /// written empty. If this starts passing, that reason is gone.
    #[test]
    fn a_hybrid_tsp_key_does_not_survive_json() {
        let bundle = bundle_of(vec![entry(
            "tsp-kem-0",
            "mlkem768x25519",
            hybrid_tsp_seed([4; 32]),
        )]);
        let secrets = bundle_secrets(&bundle).expect("decodes");
        let json = serde_json::to_string(&secrets).expect("serialises");
        assert!(serde_json::from_str::<Vec<Secret>>(&json).is_err());
    }

    /// A key that does not decode refuses the bundle and is named, without
    /// its private half in the message.
    #[test]
    fn an_undecodable_key_is_named_but_not_shown() {
        let short = multibase::encode(multibase::Base::Base64Url, [9u8; 31]);
        let bundle = bundle_of(vec![entry("tsp-kem-0", "mlkem768x25519", short.clone())]);
        let err = bundle_secrets(&bundle).expect_err("a short seed");
        assert!(err.contains("#tsp-kem-0"), "{err}");
        assert!(!err.contains(&short), "{err}");
    }

    fn bundle_secrets(bundle: &DidSecretsBundle) -> Result<Vec<Secret>, String> {
        KeptKeys::of_bundle(bundle, None).map(|kept| kept.active())
    }

    fn bundle(seed: u8) -> DidSecretsBundle {
        let key = Secret::generate_ed25519(None, Some(&[seed; 32]));
        bundle_of(vec![entry("key-0", "ed25519", exported(&key))])
    }

    fn kept(seed: u8) -> KeptKeys {
        KeptKeys::of_bundle(&bundle(seed), None).expect("it decodes")
    }

    fn same_keys(a: &KeptKeys, b: &KeptKeys) -> bool {
        let publics = |kept: &KeptKeys| -> Vec<String> {
            kept.held().iter().map(|k| k.public().to_string()).collect()
        };
        a.did() == b.did() && publics(a) == publics(b)
    }

    /// With the documented development cache (plaintext under the data dir)
    /// a stored bundle loads back, and it is written to its own slot rather
    /// than over the profile bundle.
    #[tokio::test]
    async fn the_cache_round_trips_in_its_own_slot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = plaintext_store();
        let profile = r#"{"alias":"TR","did":"did:example:tr","secrets":[]}"#;
        secret_store::write_profile(&store, dir.path(), profile)
            .await
            .expect("profile written");

        let cache = VtaSecretCache::new(store.clone(), dir.path().to_path_buf());
        cache.check().expect("cache store available");
        cache.save(&kept(1)).await.expect("stored");
        let loaded = cache.load().await.expect("cached");
        assert!(same_keys(&loaded, &kept(1)));

        assert_eq!(
            secret_store::read_profile(&store, dir.path())
                .await
                .expect("read")
                .as_deref(),
            Some(profile),
            "the profile bundle's slot is untouched"
        );
    }

    /// A cache written by an earlier release into the profile's slot is still
    /// found; a profile bundle there is not mistaken for a cache.
    #[tokio::test]
    async fn the_cache_reads_a_legacy_cache_but_not_a_profile() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = plaintext_store();
        let cache = VtaSecretCache::new(store.clone(), dir.path().to_path_buf());
        assert!(cache.load().await.is_none());

        let key = Secret::generate_ed25519(Some("did:example:tr#k"), Some(&[1; 32]));
        let profile = ProfileConfig {
            alias: "TR".to_string(),
            did: "did:example:tr".to_string(),
            secrets: vec![key],
        };
        for profile in [
            serde_json::to_string(&profile).expect("json"),
            r#"{"alias":"TR","did":"did:example:tr","secrets":[]}"#.to_string(),
        ] {
            secret_store::write_profile(&store, dir.path(), &profile)
                .await
                .expect("written");
            assert!(cache.load().await.is_none(), "not a cache");
            cache.save(&kept(1)).await.expect("stored");
            let after = secret_store::read_profile(&store, dir.path()).await;
            assert_eq!(after.expect("read"), Some(profile), "left alone");
            std::fs::remove_dir_all(dir.path().join(VTA_CACHE_DIR)).expect("removed");
        }

        let legacy = serde_json::to_string(&bundle(2)).expect("json");
        secret_store::write_profile(&store, dir.path(), &legacy)
            .await
            .expect("written");
        let loaded = cache.load().await.expect("legacy cache");
        assert!(same_keys(&loaded, &kept(2)));

        // Once the cache has its own slot, no key comes back from the older one,
        // even when that slot is lost. A key that is not kept is locked away there;
        // one that is kept leaves nothing.
        let in_place = async || {
            let read = secret_store::read_profile(&store, dir.path()).await;
            read.expect("read").expect("something")
        };
        let private = &bundle(2).secrets[0].private_key_multibase;
        cache.save(&kept(2)).await.expect("stored");
        assert!(!in_place().await.contains(private.as_str()));
        secret_store::write_profile(&store, dir.path(), &legacy)
            .await
            .expect("written");
        for _ in 0..2 {
            cache.save(&kept(1)).await.expect("stored");
            let place: serde_json::Value = serde_json::from_str(&in_place().await).expect("json");
            assert_eq!(place["secrets"], serde_json::json!([]));
            let locked = &place[LOCKED_AWAY][0]["private_key_multibase"];
            assert_eq!(locked, &serde_json::json!(private));
        }
        std::fs::remove_dir_all(dir.path().join(VTA_CACHE_DIR)).expect("removed");
        assert!(cache.load().await.is_none());
    }

    /// The file keeps the state of each key. An older release reads only the keys
    /// in use from it, and what that one writes is read here.
    #[test]
    fn the_cache_keeps_states_and_an_older_release_reads_it() {
        let ml_kem = Secret::generate_ml_kem_1024(None, Some(&[7; 64]));
        let private = exported(&ml_kem);
        let release = serde_json::json!({
            "did": "did:webvh:QmTr:example.com",
            "bundleVersion": 7,
            "secrets": [
                { "keyId": "did:webvh:QmTr:example.com#a", "keyType": "ed25519",
                  "privateKeyMultibase": exported(&Secret::generate_ed25519(None, Some(&[1; 32]))),
                  "state": "active" },
                { "keyId": "did:webvh:QmTr:example.com#b", "keyType": "ed25519",
                  "privateKeyMultibase": exported(&Secret::generate_ed25519(None, Some(&[2; 32]))),
                  "state": "staged" },
                { "keyId": "did:webvh:QmTr:example.com#c", "keyType": "mlkem1024",
                  "privateKeyMultibase": private, "state": "retiring",
                  "holdUntil": "2099-01-01T00:00:00Z" },
            ],
        });
        let release = vta_sdk::client::ContextSecretsRelease::from_cleartext_for_tests(
            serde_json::from_value(release).expect("a bundle"),
        )
        .expect("a release");
        let by = ReleasedBy {
            vta: "did:web:vta".to_string(),
            context: "ctx-1".to_string(),
        };
        let start =
            starting_with(release::Given::Release(release), None, &by, None).expect("starts");
        assert_eq!(start.active().len(), 1);
        assert!(!format!("{start:?}").contains(&private));

        let json = start.to_json().expect("json");
        let read = KeptKeys::from_json(&json).expect("read");
        assert!(read.same(&start));
        assert_eq!(read.version_by(&by), Some(7));
        let other = ReleasedBy {
            context: "ctx-2".to_string(),
            ..by
        };
        assert_eq!(read.version_by(&other), None);

        let older: DidSecretsBundle = serde_json::from_str(&json).expect("an older release");
        assert_eq!(older.secrets.len(), 1);
        assert_eq!(older.secrets[0].key_id, "did:webvh:QmTr:example.com#a");
        let theirs = serde_json::to_string(&older).expect("json");
        let read = KeptKeys::from_json(&theirs).expect("read");
        assert_eq!(read.held().len(), 1);
    }

    /// At the start no document says whether a key a release leaves out is still
    /// used: it is kept, and compared again. One whose id went to another key keeps
    /// the registry on the kept keys. For a DID whose document never is of a proven
    /// version it is read at the start.
    #[test]
    fn a_start_keeps_a_key_the_release_leaves_out() {
        let by = ReleasedBy {
            vta: "did:web:vta".to_string(),
            context: "ctx-1".to_string(),
        };
        let key = |did: &str, name: &str, seed: u8| {
            Secret::generate_ed25519(Some(&format!("{did}#{name}")), Some(&[seed; 32]))
        };
        let listing = |did: &str, name: &str, seed: u8| {
            let key = key(did, name, seed);
            ListedKeys::of(&crate::trust_tasks::own_document::fixtures::document(
                did,
                &[&key],
                None,
            ))
        };
        let start = |did: &str,
                     before: Option<&KeptKeys>,
                     version: u32,
                     name: &str,
                     seed: u8,
                     document: Option<&dyn Listed>| {
            let key = key(did, name, seed);
            let bundle = serde_json::json!({
                "did": did, "bundleVersion": version,
                "secrets": [{
                    "keyId": format!("{did}#{name}"), "keyType": "ed25519",
                    "privateKeyMultibase": exported(&key), "state": "active",
                }],
            });
            let bundle = serde_json::from_value(bundle).expect("a bundle");
            let release = vta_sdk::client::ContextSecretsRelease::from_cleartext_for_tests(bundle);
            let given = release::Given::Release(release.expect("a release"));
            starting_with(given, before, &by, document)
        };
        let ids = |kept: &KeptKeys| {
            kept.active()
                .iter()
                .map(|k| k.id.clone())
                .collect::<Vec<_>>()
        };

        let did = "did:webvh:QmTr:example.com";
        let before = start(did, None, 1, "a", 1, None).expect("starts");
        let after = start(did, Some(&before), 2, "b", 2, None).expect("starts");
        assert_eq!(ids(&after), [format!("{did}#a"), format!("{did}#b")]);
        assert_eq!(
            after.version_by(&by),
            Some(1),
            "it does not count as loaded"
        );
        assert!(after.incomplete());
        let kept = KeptKeys::from_json(&after.to_json().expect("json")).expect("read");
        assert!(kept.incomplete(), "also after a restart");
        assert!(start(did, Some(&before), 2, "a", 2, None).is_err());
        let later = start(did, None, 3, "a", 1, None).expect("starts");
        assert!(start(did, Some(&later), 2, "a", 1, None).is_err(), "older");

        let did = "did:web:example.com";
        let before = start(did, None, 1, "a", 1, None).expect("starts");
        let unread = start(did, Some(&before), 2, "b", 2, None).expect("starts");
        assert_eq!(ids(&unread), [format!("{did}#a"), format!("{did}#b")]);
        let new = listing(did, "b", 2);
        let after = start(did, Some(&before), 2, "b", 2, Some(&new)).expect("starts");
        assert_eq!(ids(&after), [format!("{did}#b")]);
        // Also the one kept while the document could not be read.
        let after = start(did, Some(&unread), 2, "b", 2, Some(&new)).expect("starts");
        assert_eq!(ids(&after), [format!("{did}#b")]);
        // It still lists the old one, and the new one not yet.
        let old = listing(did, "a", 1);
        let after = start(did, Some(&before), 2, "b", 2, Some(&old)).expect("starts");
        assert_eq!(ids(&after), [format!("{did}#a"), format!("{did}#b")]);
    }

    /// A bundle without any key that signs, or none that decrypts, is no reason to
    /// start without what the registry had.
    #[test]
    fn an_incomplete_bundle_does_not_replace_the_kept_keys() {
        let by = ReleasedBy {
            vta: "did:web:vta".to_string(),
            context: "ctx-1".to_string(),
        };
        let x25519 = Secret::generate_x25519(None, Some(&[2; 32])).expect("x25519");
        let mut both = bundle(1);
        both.secrets
            .extend(bundle_of(vec![entry("key-1", "x25519", exported(&x25519))]).secrets);
        let before = KeptKeys::of_bundle(&both, None).expect("decodes");
        let start = |bundle: DidSecretsBundle, before: Option<&KeptKeys>| {
            starting_with(release::Given::Bundle(bundle), before, &by, None)
        };
        assert!(start(bundle(3), Some(&before)).is_err());
        assert!(start(bundle_of(Vec::new()), None).is_err());
        assert!(start(bundle(3), None).is_ok(), "a first start");
        assert!(start(both, Some(&before)).is_ok());
    }

    /// A cache that cannot be written is found out at a start that has nothing to write,
    /// and until it can be.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unwritable_cache_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let vta = configured(None);
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = || VtaSecretCache::new(plaintext_store(), dir.path().to_path_buf());
        cache().save(&kept(1)).await.expect("stored");
        let file = cache().slot().1.join("seed.plaintext");
        let before = std::fs::read(&file).expect("the store's file");
        let allow = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&file, mode).expect("set");
        };
        allow(0o400);
        if std::fs::OpenOptions::new().append(true).open(&file).is_ok() {
            // Root may write it all the same.
            return;
        }
        // No VTA answers.
        let (_, keys) = startup_profile(&vta, cache()).await.expect("kept keys");
        let health = crate::health::RegistryHealth::new(false);
        health.attach_vta_keys(std::sync::Arc::new(keys));
        let body = health.to_json();
        assert_eq!(body["status"], "OK");
        let warning = body["warning"].as_str().expect("a warning");
        assert!(warning.contains("cannot record a withdrawal"), "{warning}");

        allow(0o600);
        assert!(health.to_json().get("warning").is_none());
        assert_eq!(std::fs::read(&file).expect("read"), before);
        let (_, keys) = startup_profile(&vta, cache()).await.expect("kept keys");
        assert!(!keys.unwritable());
    }

    /// A cache slot that cannot be read is no reason to skip the legacy slot:
    /// with the VTA down, the legacy cache may be the only way to boot.
    #[tokio::test]
    async fn an_unreadable_cache_slot_falls_back_to_the_legacy_slot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = plaintext_store();
        let cache = VtaSecretCache::new(store.clone(), dir.path().to_path_buf());
        cache.save(&kept(1)).await.expect("stored");
        // Corrupt every file in the cache's own slot.
        let slot_dir = dir.path().join(VTA_CACHE_DIR);
        for entry in std::fs::read_dir(&slot_dir).expect("cache slot exists") {
            let path = entry.expect("entry").path();
            if path.is_file() {
                std::fs::write(&path, [0xff, 0xfe, 0xfd]).expect("corrupted");
            }
        }
        assert!(
            secret_store::read_profile(&vta_cache_slot(&store, dir.path()).0, &slot_dir)
                .await
                .is_err(),
            "the cache slot is unreadable"
        );

        let legacy = serde_json::to_string(&bundle(2)).expect("json");
        secret_store::write_profile(&store, dir.path(), &legacy)
            .await
            .expect("written");
        let loaded = cache.load().await.expect("legacy cache");
        assert!(same_keys(&loaded, &kept(2)));
    }

    /// Without a backend or the plaintext opt-in, the cache cannot be kept,
    /// and the check says which variables to set.
    #[cfg(not(feature = "secrets-keyring"))]
    #[test]
    fn an_unavailable_cache_names_what_to_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = VtaSecretCache::new(SecretsConfig::default(), dir.path().to_path_buf());
        let err = cache.check().expect_err("no store");
        assert!(err.contains("TR_SECRETS_ALLOW_PLAINTEXT"), "{err}");
    }

    #[test]
    fn the_cache_slot_differs_from_the_profile_slot() {
        let mut cfg = SecretsConfig::default();
        cfg.aws_secret_name = Some("tr/profile".to_string());
        cfg.vault_secret_path = Some("tr/seed".to_string());
        let (cache, dir) = vta_cache_slot(&cfg, Path::new("/srv/tr"));
        assert_eq!(
            cache.aws_secret_name.as_deref(),
            Some("tr/profile-vta-cache")
        );
        assert_eq!(
            cache.vault_secret_path.as_deref(),
            Some("tr/seed-vta-cache")
        );
        assert_eq!(cache.gcp_secret_name, None);
        assert_ne!(cache.keyring_service, cfg.keyring_service);
        assert_eq!(dir, Path::new("/srv/tr").join(VTA_CACHE_DIR));
    }
}
