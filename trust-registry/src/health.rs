//! Liveness and capability reporting for `/health`.
//!
//! The registry has two independent surfaces: a read path (REST/TRQP over
//! HTTP) and a write path (Trust Tasks over DIDComm, via a mediator). They
//! fail independently, and an unreachable mediator must not take the read
//! path down with it — a registry that can still answer recognition and
//! authorization queries is useful even when no new records can arrive.
//!
//! What it must *not* do is claim to be fully healthy while writes are
//! impossible. A green health check masking a dead write path is how a
//! deployment ends up silently serving records that stopped updating hours
//! ago. So each dependency's state is reported explicitly, and every state is
//! driven by something that can go false again (R6.2):
//!
//! - **writes** — `starting` until the pickup listener has completed a round
//!   trip with the mediator, then `ok` while those round trips keep
//!   succeeding (the offline sync makes one every 30 seconds), `unavailable`
//!   after consecutive failures, when none has succeeded for
//!   [`MEDIATOR_STALE_AFTER`], or when the listener stops. On the TSP
//!   delivery-layer path it follows the transport's connection state instead
//!   (`ok` while connected, `unavailable` while it reconnects). A path this
//!   process cannot observe (a host-driven socket) is `unknown` rather than a
//!   guessed `ok`.
//! - **storage** — a cheap lookup against the record store, made when
//!   `/health` is asked and cached for [`STORAGE_PROBE_TTL`].
//! - **verifier** — whether write proofs can be checked for every DID method,
//!   or only `did:key` while the DID resolver is being rebuilt.
//! - **transports** — whether the DID document peers resolve advertises a
//!   transport this process does not serve.
//! - **DID document** — whether the registry's own published document can be
//!   read and is the one it acts on, and whether it holds the keys listed.
//! - **reply signing** — whether the registry holds the keys its DID document
//!   signs replies with, read from the signer itself on every report.
//!
//! `/health` keeps returning **200** while degraded: the process is alive and
//! serving reads, so an orchestrator should not evict or restart it — the
//! mediator being unreachable is rarely something a restart fixes. The
//! degradation is carried in the body, where a monitor can alert on it.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use tokio::time::Instant;

use crate::own_did::mediators::{MediatorInUse, MediatorRole};
use crate::storage::repository::{TrustRecordQuery, TrustRecordRepository};
use crate::trust_tasks::ReplySigner;

/// How long a successful mediator round trip vouches for the write path. Well
/// beyond one offline-sync cycle (a 30 second wait plus the time to dispatch a
/// batch), so a busy registry is not reported down.
pub const MEDIATOR_STALE_AFTER: Duration = Duration::from_secs(5 * 60);

/// Consecutive failed mediator round trips after which writes are reported
/// unavailable. One failure is often a blip the next sync recovers from.
pub const MEDIATOR_FAILURES_BEFORE_UNAVAILABLE: u32 = 2;

/// How long one storage probe answers `/health` for, so a burst of health
/// requests costs the record store one lookup.
pub const STORAGE_PROBE_TTL: Duration = Duration::from_secs(5);

/// How long a storage probe may take before the store is reported unavailable.
pub const STORAGE_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// State of the DIDComm write path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteStatus {
    /// The listener is connected and its mediator round trips succeed; record
    /// mutations can arrive.
    Ok,
    /// DIDComm is switched off by configuration (`ENABLE_DIDCOMM != "true"`).
    /// This is a deployment choice, not a fault — a read-only registry is a
    /// legitimate configuration, so it does not degrade health.
    Disabled,
    /// DIDComm was enabled but the listener stopped or cannot reach the
    /// mediator. Reads continue; no new record mutations can be received until
    /// it recovers.
    Unavailable,
    /// DIDComm is enabled and the listener has not yet completed a round trip
    /// with the mediator.
    Starting,
    /// The write path is not one this process can observe: the host owns the
    /// socket ([`DidCommSource::HostDriven`](crate::didcomm::listener::DidCommSource::HostDriven)).
    /// A host can report its own state with
    /// [`RegistryHealth::mark_writes_ok`] and
    /// [`RegistryHealth::mark_writes_unavailable`].
    Unknown,
}

impl WriteStatus {
    /// Lowercase wire value for the `writes` field.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Disabled => "disabled",
            Self::Unavailable => "unavailable",
            Self::Starting => "starting",
            Self::Unknown => "unknown",
        }
    }

    /// Whether this state should be reported as degraded overall.
    #[must_use]
    pub fn is_degraded(self) -> bool {
        matches!(self, Self::Unavailable)
    }
}

/// Shared, mutable health state, updated by the listener, the supervisor and
/// the background tasks, and read by the `/health` handler.
pub struct RegistryHealth {
    writes: RwLock<WriteState>,
    /// The registry's own mediator connections. Once there are any, `writes` is
    /// the state of those the DID document names.
    links: RwLock<Vec<MediatorLink>>,
    /// Whether the TSP relationship store is at its limit: `None` until a TSP
    /// listener reports it, then updated on every change, so it reads `false`
    /// again once room is made.
    tsp_relationships_full: Arc<RwLock<Option<bool>>>,
    /// Messages the pickup listener deleted from the mediator after they kept
    /// failing to be handled.
    given_up: Arc<AtomicU64>,
    /// Whether a pickup listener reports given-up messages here, which is
    /// when `givenUpMessages` is part of the body.
    pickup_attached: Arc<AtomicBool>,
    /// `Some(true)` while the proof verifier can only check `did:key` issuers.
    /// `None` when the host supplied its own verifier.
    verifier_did_key_only: RwLock<Option<bool>>,
    /// The advertised-vs-served transport check: `None` until it has run.
    transports: RwLock<Option<TransportState>>,
    /// How following the registry's own DID document goes.
    did_document: RwLock<DidDocument>,
    /// What signs the registry's replies. Unset for a registry without a DID,
    /// which has no replies to sign.
    reply_signer: OnceLock<ReplySigner>,
    /// The keys the VTA gave, whose cache may not be writable.
    #[cfg(feature = "vta")]
    vta_keys: OnceLock<Arc<crate::configs::vta::VtaKeys>>,
    storage: StorageProbe,
}

impl std::fmt::Debug for RegistryHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryHealth")
            .field("body", &self.to_json())
            .finish()
    }
}

/// One of the registry's own mediator connections.
#[derive(Clone)]
pub(crate) struct MediatorLink {
    pub(crate) mediator: MediatorInUse,
    /// Where its listener reports, made by [`RegistryHealth::link`].
    pub(crate) health: Arc<RegistryHealth>,
}

#[derive(Debug, Clone)]
struct WriteState {
    status: WriteStatus,
    /// Why writes are unavailable, when they are — surfaced so an operator
    /// does not have to correlate against server logs to find out.
    detail: Option<String>,
    /// When the mediator last answered a round trip.
    last_link_ok: Option<Instant>,
    /// Consecutive failed round trips since the last success.
    link_failures: u32,
    /// Set once a listener reports round trips: past this age without one, the
    /// link is reported unavailable rather than its last good value.
    link_window: Option<Duration>,
    /// When this state was created: a listener still `starting`
    /// [`MEDIATOR_STALE_AFTER`] later is reported unavailable.
    created: Instant,
}

/// Outcome of the advertised-vs-served transport check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportState {
    /// The published document advertises only transports this process serves.
    Ok,
    /// The published document advertises a transport this process does not
    /// serve; peers choosing it are dropped.
    Mismatch,
    /// The published document could not be resolved, so nothing is known.
    Unknown,
}

impl TransportState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Mismatch => "mismatch",
            Self::Unknown => "unknown",
        }
    }
}

/// What the last read of the registry's published DID document gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DidDocumentState {
    /// It was read, and is the one the registry acts on.
    Ok,
    /// It was read, but its DID method proves no version, so the registry
    /// follows it only for its posture and the choice of its signing key, and
    /// compares the transports it advertises.
    Unverified,
    /// It could not be read. The registry goes on with the last good one.
    Unreadable,
    /// It is older than one read before, or of another history. The registry
    /// goes on with the last good one.
    Refused,
    /// The DID is deactivated.
    Deactivated,
}

impl DidDocumentState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unverified => "unverified",
            Self::Unreadable => "unreadable",
            Self::Refused => "refused",
            Self::Deactivated => "deactivated",
        }
    }
}

/// How long the published DID document may stay unreadable, after it was read,
/// before that is reported as degraded.
pub const DID_DOCUMENT_STALE_AFTER: Duration = Duration::from_secs(60 * 60);

/// The `warning` while the VTA refuses the keys and the registry goes on with those it
/// holds. The context is in the log: `/health` is open to anyone.
const VTA_REFUSES_KEYS: &str = "the VTA gives the registry no keys. It goes on with those it \
     holds, but does not hear of a change or a withdrawal of them. Check that TR_VTA_CONTEXT_ID \
     names the context of the registry's DID, and then the rights of TR_VTA_CREDENTIAL at the VTA; \
     see the registry's log";

/// The `warning` while the VTA offline cache cannot be written.
const CANNOT_RECORD_KEYS: &str = "the VTA offline cache cannot be written, so the registry cannot \
     record a withdrawal of its keys, and a restart without the VTA would use them again. Make it \
     writable before the next restart; see the registry's log";

/// What the VTA's refusal of the registry's keys means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(feature = "vta"), allow(dead_code))]
pub(crate) enum KeysRefused {
    /// They are withdrawn, and the registry has given them up.
    Withdrawn,
    /// The context it asks is not the one of its DID, and did not give the keys.
    OfAnotherContext,
    /// It is not known yet which of the two it is.
    Undecided,
    /// They are awaited: those in the cache are of another DID than the configured one.
    NotGivenYet,
}

#[derive(Debug, Clone, Copy, Default)]
struct DidDocument {
    state: Option<DidDocumentState>,
    /// When it was last read.
    read_at: Option<Instant>,
    /// Whether the registry holds every key it lists; `None` until one was read.
    holds_keys: Option<bool>,
    cannot_decrypt: bool,
    unsaved: bool,
    keys_refused: Option<KeysRefused>,
    /// Whether the VTA, when it last answered, refused the keys; `None` before its
    /// first answer.
    vta_refuses_keys: Option<bool>,
}

#[derive(Default)]
struct StorageProbe {
    repository: OnceLock<Arc<dyn TrustRecordRepository>>,
    /// The last probe: when it ran and whether the store answered. The async
    /// lock also makes concurrent `/health` requests share one probe.
    last: tokio::sync::Mutex<Option<(Instant, bool)>>,
    /// The last result, readable without awaiting, for [`RegistryHealth::to_json`].
    available: RwLock<Option<bool>>,
}

impl RegistryHealth {
    /// Create health state for a server whose DIDComm path is enabled or not.
    ///
    /// An enabled path starts as [`WriteStatus::Starting`]: nothing has
    /// connected yet.
    #[must_use]
    pub fn new(didcomm_enabled: bool) -> Self {
        Self::with_write_status(if didcomm_enabled {
            WriteStatus::Starting
        } else {
            WriteStatus::Disabled
        })
    }

    /// Create health state with the write path in `status`.
    #[must_use]
    pub fn with_write_status(status: WriteStatus) -> Self {
        Self {
            writes: RwLock::new(WriteState {
                status,
                detail: None,
                last_link_ok: None,
                link_failures: 0,
                link_window: None,
                created: Instant::now(),
            }),
            links: RwLock::default(),
            tsp_relationships_full: Arc::default(),
            given_up: Arc::default(),
            pickup_attached: Arc::default(),
            verifier_did_key_only: RwLock::new(None),
            transports: RwLock::new(None),
            did_document: RwLock::default(),
            reply_signer: OnceLock::new(),
            #[cfg(feature = "vta")]
            vta_keys: OnceLock::new(),
            storage: StorageProbe::default(),
        }
    }

    /// Where the listener of one mediator connection reports: its own write
    /// state, and the counts that are the registry's.
    pub(crate) fn link(&self) -> Self {
        Self {
            tsp_relationships_full: self.tsp_relationships_full.clone(),
            given_up: self.given_up.clone(),
            pickup_attached: self.pickup_attached.clone(),
            ..Self::new(true)
        }
    }

    /// The mediator connections there are now.
    pub(crate) fn set_links(&self, links: Vec<MediatorLink>) {
        *write(&self.links) = links;
    }

    /// Whether the registry is connected at a mediator its DID document names.
    pub(crate) fn receives_at_current(&self) -> bool {
        read(&self.links).iter().any(|link| {
            link.mediator.role == MediatorRole::Current
                && link.health.write_status() == WriteStatus::Ok
        })
    }

    /// The mediators the registry is connected at now, and those it has been
    /// since its start.
    pub(crate) fn connections(&self) -> (Vec<String>, Vec<String>) {
        let links = read(&self.links);
        let those = |which: &dyn Fn(&RegistryHealth) -> bool| {
            let links = links.iter().filter(|link| which(&link.health));
            links.map(|link| link.mediator.mediator.clone()).collect()
        };
        (
            those(&|health| health.write_status() == WriteStatus::Ok),
            those(&|health| read(&health.writes).last_link_ok.is_some()),
        )
    }

    /// Whether the mediator has answered since `at`.
    pub(crate) fn worked_since(&self, at: Instant) -> bool {
        read(&self.writes).last_link_ok.is_some_and(|ok| ok >= at)
    }

    /// The mediators received at, for the body: only while there is more than
    /// one, which is during a move.
    fn mediators(&self) -> Option<serde_json::Value> {
        let links = read(&self.links);
        if links.len() < 2 {
            return None;
        }
        let mediators = links.iter().map(|link| {
            let (role, until) = match link.mediator.role {
                MediatorRole::Current => ("current", None),
                MediatorRole::Next => ("next", None),
                MediatorRole::Leaving { until } => ("leaving", Some(until)),
            };
            let mut mediator = serde_json::json!({
                "did": link.mediator.mediator,
                "role": role,
                "writes": link.health.write_status().as_str(),
            });
            if let Some(until) = until
                .and_then(|until| affinidi_time::from_unix_seconds(until.try_into().ok()?))
                .and_then(|until| affinidi_time::format_rfc3339_secs(until).ok())
            {
                mediator["until"] = until.into();
            }
            mediator
        });
        Some(mediators.collect())
    }

    /// Report whether `signer` can sign replies as the registry's DID document
    /// asks. It is asked on every report, so the field follows the document in
    /// both directions. Only the first signer attached is used.
    pub(crate) fn attach_reply_signer(&self, signer: ReplySigner) {
        let _ = self.reply_signer.set(signer);
    }

    /// Report whether the cache of `keys` can be written, whenever `/health` asks.
    #[cfg(feature = "vta")]
    pub(crate) fn attach_vta_keys(&self, keys: Arc<crate::configs::vta::VtaKeys>) {
        let _ = self.vta_keys.set(keys);
    }

    #[cfg(feature = "vta")]
    fn cannot_record_keys(&self) -> bool {
        self.vta_keys.get().is_some_and(|keys| keys.unwritable())
    }

    #[cfg(not(feature = "vta"))]
    fn cannot_record_keys(&self) -> bool {
        false
    }

    /// Whether replies are signed; `None` when nothing is attached.
    fn replies_signed(&self) -> Option<bool> {
        self.reply_signer.get().map(ReplySigner::can_sign)
    }

    /// Probe `repository` when `/health` is asked (see [`report`](Self::report)).
    /// Only the first repository attached is used.
    pub fn attach_storage(&self, repository: Arc<dyn TrustRecordRepository>) {
        let _ = self.storage.repository.set(repository);
    }

    /// Record whether the TSP relationship store is at its limit. While it is,
    /// each new peer displaces the least recently active one, so health is
    /// degraded and says why.
    pub fn set_tsp_relationships_full(&self, full: bool) {
        *write(&self.tsp_relationships_full) = Some(full);
    }

    /// Record that the write path works: the listener (or, for a host-driven
    /// registry, the host) has a working connection.
    ///
    /// Called by a host, this holds until the host reports otherwise: there is
    /// no heartbeat behind it, so a host that calls it must also call
    /// [`mark_writes_unavailable`](Self::mark_writes_unavailable) when its
    /// connection fails (R6.2).
    pub fn mark_writes_ok(&self) {
        let mut guard = write(&self.writes);
        guard.status = WriteStatus::Ok;
        guard.detail = None;
        guard.link_failures = 0;
        guard.last_link_ok = Some(Instant::now());
    }

    /// Record that the write path has stopped, with the reason.
    pub fn mark_writes_unavailable(&self, detail: impl Into<String>) {
        let mut guard = write(&self.writes);
        guard.status = WriteStatus::Unavailable;
        guard.detail = Some(detail.into());
    }

    /// A round trip with the mediator succeeded. From now on the link is
    /// reported unavailable if none succeeds for [`MEDIATOR_STALE_AFTER`].
    pub(crate) fn record_mediator_ok(&self) {
        self.mark_writes_ok();
        write(&self.writes).link_window = Some(MEDIATOR_STALE_AFTER);
    }

    /// A round trip with the mediator failed. After
    /// [`MEDIATOR_FAILURES_BEFORE_UNAVAILABLE`] in a row, writes are
    /// reported unavailable until one succeeds.
    pub(crate) fn record_mediator_failure(&self) {
        let mut guard = write(&self.writes);
        guard.link_failures = guard.link_failures.saturating_add(1);
        if guard.link_failures >= MEDIATOR_FAILURES_BEFORE_UNAVAILABLE
            && matches!(guard.status, WriteStatus::Ok | WriteStatus::Starting)
        {
            guard.status = WriteStatus::Unavailable;
            guard.detail = Some(
                "the mediator is not answering the listener's round trips; see the \
                 registry's log"
                    .to_string(),
            );
        }
    }

    /// A pickup listener reports to this health state: include
    /// `givenUpMessages` in the body.
    pub(crate) fn attach_pickup_listener(&self) {
        self.pickup_attached.store(true, Ordering::Relaxed);
    }

    /// The pickup listener deleted a message from the mediator after it kept
    /// failing.
    pub(crate) fn record_given_up(&self) {
        self.given_up.fetch_add(1, Ordering::Relaxed);
    }

    /// Messages the pickup listener has given up on since start.
    #[must_use]
    pub fn given_up_messages(&self) -> u64 {
        self.given_up.load(Ordering::Relaxed)
    }

    /// Record whether the proof verifier is limited to `did:key` issuers
    /// because the DID resolver could not be built.
    pub fn set_verifier_did_key_only(&self, did_key_only: bool) {
        *write(&self.verifier_did_key_only) = Some(did_key_only);
    }

    /// Record the outcome of the advertised-vs-served transport check.
    pub fn set_transports(&self, state: TransportState) {
        *write(&self.transports) = Some(state);
    }

    /// Record what the last read of the registry's DID document gave.
    pub(crate) fn set_did_document(&self, state: DidDocumentState) {
        let mut guard = write(&self.did_document);
        guard.state = Some(state);
        if matches!(state, DidDocumentState::Ok | DidDocumentState::Unverified) {
            guard.read_at = Some(Instant::now());
        }
    }

    /// The registry starts on the document last read: an hour to read it again.
    pub(crate) fn expect_did_document(&self) {
        write(&self.did_document).read_at = Some(Instant::now());
    }

    /// Record whether the registry holds every key its DID document lists, and
    /// whether one it lacks is for opening messages.
    pub(crate) fn set_did_document_keys(&self, holds_all: bool, cannot_decrypt: bool) {
        let mut guard = write(&self.did_document);
        guard.holds_keys = Some(holds_all);
        guard.cannot_decrypt = cannot_decrypt;
    }

    /// Record whether the newest document, or a move to another mediator, is
    /// missing from the file that keeps it across a restart.
    pub(crate) fn set_did_document_unsaved(&self, unsaved: bool) {
        write(&self.did_document).unsaved = unsaved;
    }

    /// Record whether the VTA says that the registry's keys may no longer be used.
    #[cfg(feature = "vta")]
    pub(crate) fn set_keys_refused(&self, refused: Option<KeysRefused>) {
        write(&self.did_document).keys_refused = refused;
    }

    /// Record whether the VTA refuses the registry the keys of its context, which is
    /// no fault while the registry goes on with those it holds.
    #[cfg(feature = "vta")]
    pub(crate) fn set_vta_refuses_keys(&self, refuses: bool) {
        write(&self.did_document).vta_refuses_keys = Some(refuses);
    }

    /// Current write-path status, as `/health` reports it.
    #[must_use]
    pub fn write_status(&self) -> WriteStatus {
        self.effective_writes().0
    }

    /// The write status and detail, with a link that has gone quiet for too
    /// long — or a listener that never connected — reported unavailable
    /// rather than at its last good value.
    fn effective_writes(&self) -> (WriteStatus, Option<String>) {
        // The worst of the current mediators. One the registry leaves, or is
        // to move to, being down costs no message sent as the document says.
        let current = read(&self.links)
            .iter()
            .filter(|link| link.mediator.role == MediatorRole::Current)
            .map(|link| link.health.effective_writes())
            .max_by_key(|(status, _)| match status {
                WriteStatus::Unavailable => 2,
                WriteStatus::Ok => 0,
                _ => 1,
            });
        if let Some(current) = current {
            return current;
        }
        let state = read(&self.writes).clone();
        if state.status == WriteStatus::Starting && state.created.elapsed() > MEDIATOR_STALE_AFTER {
            return (
                WriteStatus::Unavailable,
                Some(format!(
                    "the listener has not completed a round trip with the mediator in the {}s \
                     since start; see the registry's log",
                    MEDIATOR_STALE_AFTER.as_secs()
                )),
            );
        }
        if state.status == WriteStatus::Ok
            && let (Some(window), Some(last)) = (state.link_window, state.last_link_ok)
            && last.elapsed() > window
        {
            return (
                WriteStatus::Unavailable,
                Some(format!(
                    "no successful round trip with the mediator in the last {}s; see the \
                     registry's log",
                    window.as_secs()
                )),
            );
        }
        (state.status, state.detail)
    }

    /// Probe the record store if the last probe is older than
    /// [`STORAGE_PROBE_TTL`], then return the `/health` body.
    pub async fn report(&self) -> serde_json::Value {
        self.probe_storage().await;
        self.to_json()
    }

    /// Readiness for `GET /readyz`: can this registry serve reads right now?
    /// Returns whether it is ready and the body to answer with.
    ///
    /// Only the record store counts, refreshed as for [`report`](Self::report)
    /// (at most every [`STORAGE_PROBE_TTL`], bounded by
    /// [`STORAGE_PROBE_TIMEOUT`]). The write path, the verifier and the
    /// advertised transports do not: reads are served without any of them,
    /// so draining the registry for one would turn a degraded write path into
    /// an outage of the read path, which is the reasoning behind `/health`'s
    /// `200` as well. A registry with no record store attached (a host that
    /// has not called [`attach_storage`](Self::attach_storage)) has nothing to
    /// check and is ready.
    ///
    /// The body carries `status` (`ready` or `notReady`) and, once a store is
    /// attached, `storage` (`ok` or `unavailable`). Never the cause, which is
    /// in the log.
    pub async fn readiness(&self) -> (bool, serde_json::Value) {
        self.probe_storage().await;
        let storage = *read(&self.storage.available);
        let ready = storage != Some(false);
        let mut body = serde_json::json!({
            "status": if ready { "ready" } else { "notReady" },
        });
        if let Some(available) = storage {
            body["storage"] = (if available { "ok" } else { "unavailable" }).into();
        }
        (ready, body)
    }

    async fn probe_storage(&self) {
        let Some(repository) = self.storage.repository.get() else {
            return;
        };
        let mut last = self.storage.last.lock().await;
        if let Some((at, _)) = *last
            && at.elapsed() < STORAGE_PROBE_TTL
        {
            return;
        }
        let available = probe(repository.as_ref()).await;
        *last = Some((Instant::now(), available));
        *write(&self.storage.available) = Some(available);
    }

    /// The `/health` response body, from the state last recorded. Use
    /// [`report`](Self::report) to refresh the storage probe first.
    ///
    /// `status` stays exactly `"OK"` in the healthy case — it is a documented
    /// wire value that existing probes match on — and becomes `"degraded"`
    /// when a dependency fails. Every other field is additive.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        let (writes, write_detail) = self.effective_writes();
        let tsp_full = *read(&self.tsp_relationships_full);
        let storage = *read(&self.storage.available);
        let did_key_only = *read(&self.verifier_did_key_only);
        let transports = *read(&self.transports);
        let replies_signed = self.replies_signed();

        let mut details = Vec::new();
        details.extend(write_detail);
        if storage == Some(false) {
            details.push("the record store is not answering; see the registry's log".to_string());
        }
        if did_key_only == Some(true) {
            details.push(
                "the DID resolver is unavailable, so only did:key write proofs can be \
                 verified; retrying"
                    .to_string(),
            );
        }
        if transports == Some(TransportState::Mismatch) {
            details.push(
                "the published DID document advertises a transport this registry does not \
                 serve; see the registry's log"
                    .to_string(),
            );
        }

        let did_document = *read(&self.did_document);
        // Without keys it may use, why that is says more.
        if replies_signed == Some(false) && did_document.keys_refused.is_none() {
            details.push(
                "the registry does not hold the signing keys its DID document asks for, so \
                 its replies go out unsigned; see the registry's log"
                    .to_string(),
            );
        }

        let did_document_fault = did_document_fault(&did_document);
        details.extend(did_document_fault.map(str::to_string));

        let degraded = writes.is_degraded()
            || did_document_fault.is_some()
            || tsp_full == Some(true)
            || storage == Some(false)
            || did_key_only == Some(true)
            || transports == Some(TransportState::Mismatch)
            || replies_signed == Some(false);
        let mut body = serde_json::json!({
            "status": if degraded { "degraded" } else { "OK" },
            "writes": writes.as_str(),
        });
        if let Some(available) = storage {
            body["storage"] = (if available { "ok" } else { "unavailable" }).into();
        }
        if let Some(did_key_only) = did_key_only {
            body["verifier"] = (if did_key_only { "didKeyOnly" } else { "ok" }).into();
        }
        if let Some(transports) = transports {
            body["transports"] = transports.as_str().into();
        }
        if let Some(mediators) = self.mediators() {
            body["mediators"] = mediators;
        }
        if let Some(state) = did_document.state {
            body["didDocument"] = state.as_str().into();
        }
        if let Some(holds_keys) = did_document.holds_keys {
            body["didDocumentKeys"] = (if holds_keys { "ok" } else { "missing" }).into();
        }
        if let Some(signed) = replies_signed {
            body["replySigning"] = (if signed { "ok" } else { "unavailable" }).into();
        }
        if let Some(refuses) = did_document.vta_refuses_keys {
            body["vtaKeys"] = (if refuses { "refused" } else { "ok" }).into();
        }
        let mut warnings = Vec::new();
        // What a withdrawal means is in `detail`.
        if did_document.vta_refuses_keys == Some(true) && did_document.keys_refused.is_none() {
            warnings.push(VTA_REFUSES_KEYS);
        }
        if self.cannot_record_keys() {
            warnings.push(CANNOT_RECORD_KEYS);
        }
        if !warnings.is_empty() {
            body["warning"] = warnings.join("; ").into();
        }
        if let Some(full) = tsp_full {
            body["tspRelationships"] = (if full { "full" } else { "ok" }).into();
        }
        if self.pickup_attached.load(Ordering::Relaxed) {
            body["givenUpMessages"] = self.given_up_messages().into();
        }
        if !details.is_empty() {
            body["detail"] = details.join("; ").into();
        }
        body
    }
}

/// What is wrong about following the registry's DID document, the worst first.
/// Never the versions or keys, which are in the log.
fn did_document_fault(document: &DidDocument) -> Option<&'static str> {
    let stale = document
        .read_at
        .is_some_and(|at| at.elapsed() > DID_DOCUMENT_STALE_AFTER);
    match document.keys_refused {
        Some(KeysRefused::Withdrawn) => {
            return Some(
                "the registry's keys are withdrawn or revoked: it does not act as its DID until \
                 the VTA releases keys that the DID document lists; see the registry's log",
            );
        }
        Some(KeysRefused::OfAnotherContext) => {
            return Some(
                "TR_VTA_CONTEXT_ID names a context that is not the one of the registry's DID. The \
                 registry keeps its own keys, and does not use them until the VTA releases them. \
                 Correct TR_VTA_CONTEXT_ID or TR_VTA_CREDENTIAL and restart, or record the DID on \
                 the context at the VTA",
            );
        }
        Some(KeysRefused::NotGivenYet) => {
            return Some(
                "the registry has no keys of the DID that TR_DID names: those in its cache are \
                 another DID's, and are not used. It asks the VTA for its own; if TR_DID is \
                 wrong, correct it and restart",
            );
        }
        Some(KeysRefused::Undecided) => {
            return Some(
                "the VTA refuses the registry's keys, and it is not known yet whether they are \
                 withdrawn: the registry does not use them until the VTA releases them. Check at \
                 the VTA that TR_VTA_CONTEXT_ID names the context of the registry's DID",
            );
        }
        None => {}
    }
    match document.state? {
        DidDocumentState::Refused => Some(
            "the published DID document is older than one read before, or of another history; \
             the registry goes on with the last good one, see the registry's log",
        ),
        DidDocumentState::Deactivated => {
            Some("the registry's DID is deactivated; see the registry's log")
        }
        DidDocumentState::Unreadable if stale => Some(
            "the published DID document could not be read for over an hour; the registry goes \
             on with the last good one, see the registry's log",
        ),
        _ if document.cannot_decrypt => Some(
            "the published DID document lists a key-agreement key the registry does not hold, \
             so it cannot open messages sealed to it; see the registry's log",
        ),
        _ if document.unsaved => Some(
            "what the registry follows of its DID document could not be saved, so a restart would \
             accept an older one or no longer receive at a mediator used before; see the \
             registry's log",
        ),
        _ => None,
    }
}

/// Look up a record that does not exist. Any answer, found or not, shows the
/// store is reachable; an error or no answer within
/// [`STORAGE_PROBE_TIMEOUT`] shows it is not.
async fn probe(repository: &dyn TrustRecordRepository) -> bool {
    use crate::domain::{Action, AuthorityId, EntityId, Resource};

    let query = TrustRecordQuery::new(
        EntityId::new("urn:trust-registry:health-probe"),
        AuthorityId::new("urn:trust-registry:health-probe"),
        Action::new("health-probe"),
        Resource::new("health-probe"),
    );
    match tokio::time::timeout(STORAGE_PROBE_TIMEOUT, repository.find_by_query(query)).await {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            tracing::warn!("/health: the record store refused a probe lookup: {e}");
            false
        }
        Err(_) => {
            tracing::warn!(
                "/health: the record store did not answer a probe lookup within {:?}",
                STORAGE_PROBE_TIMEOUT
            );
            false
        }
    }
}

/// Read a lock, tolerating poison.
///
/// A panic while holding one of these locks must not turn every subsequent
/// health probe into a panic — the reported state is still readable and is
/// more useful than an unresponsive endpoint.
fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::TrustRecord;
    use crate::storage::repository::RepositoryError;
    use serde_json::json;

    /// The healthy body keeps `status: "OK"`: probes in the wild match on it.
    #[test]
    fn healthy_reports_ok() {
        let health = RegistryHealth::new(true);
        health.mark_writes_ok();
        assert_eq!(health.to_json(), json!({ "status": "OK", "writes": "ok" }));
        assert!(!health.write_status().is_degraded());
    }

    /// Before the listener has connected, writes are not claimed to work —
    /// but nothing has failed, so the registry is not degraded either.
    #[test]
    fn enabled_writes_start_as_starting_not_ok() {
        let health = RegistryHealth::new(true);
        assert_eq!(
            health.to_json(),
            json!({ "status": "OK", "writes": "starting" })
        );
    }

    /// DIDComm switched off is a configuration choice, not a fault. A
    /// read-only registry must not alarm every monitor that watches it.
    #[test]
    fn disabled_didcomm_is_not_degraded() {
        let health = RegistryHealth::new(false);
        assert_eq!(
            health.to_json(),
            json!({ "status": "OK", "writes": "disabled" })
        );
        assert!(!health.write_status().is_degraded());
    }

    #[test]
    fn failed_listener_degrades_and_explains_why() {
        let health = RegistryHealth::new(true);
        health.mark_writes_unavailable("mediator unreachable: NXDOMAIN");

        assert_eq!(
            health.to_json(),
            json!({
                "status": "degraded",
                "writes": "unavailable",
                "detail": "mediator unreachable: NXDOMAIN",
            })
        );
        assert!(health.write_status().is_degraded());
    }

    /// A registry configured without DIDComm can still be marked unavailable
    /// if something else stops the path; the transition must not be silently
    /// ignored because the initial state was `Disabled`.
    #[test]
    fn disabled_can_still_transition_to_unavailable() {
        let health = RegistryHealth::new(false);
        health.mark_writes_unavailable("stopped");
        assert_eq!(health.write_status(), WriteStatus::Unavailable);
    }

    #[test]
    fn detail_is_absent_until_something_fails() {
        let health = RegistryHealth::new(true);
        assert!(health.to_json().get("detail").is_none());
    }

    #[test]
    fn wire_values_are_stable() {
        assert_eq!(WriteStatus::Ok.as_str(), "ok");
        assert_eq!(WriteStatus::Disabled.as_str(), "disabled");
        assert_eq!(WriteStatus::Unavailable.as_str(), "unavailable");
        assert_eq!(WriteStatus::Starting.as_str(), "starting");
        assert_eq!(WriteStatus::Unknown.as_str(), "unknown");
    }

    /// Failing round trips flip writes to unavailable, and a success flips
    /// them back: the state is never latched (R6.2).
    #[test]
    fn mediator_failures_degrade_and_recovery_restores() {
        let health = RegistryHealth::new(true);
        health.record_mediator_ok();
        assert_eq!(health.write_status(), WriteStatus::Ok);

        health.record_mediator_failure();
        assert_eq!(
            health.write_status(),
            WriteStatus::Ok,
            "one failure is a blip"
        );
        health.record_mediator_failure();
        assert_eq!(health.write_status(), WriteStatus::Unavailable);
        assert_eq!(health.to_json()["status"], "degraded");

        health.record_mediator_ok();
        assert_eq!(health.write_status(), WriteStatus::Ok);
        assert_eq!(health.to_json()["status"], "OK");
    }

    /// A listener that stops reporting is not still `ok` forever.
    #[tokio::test(start_paused = true)]
    async fn a_quiet_mediator_link_goes_stale() {
        let health = RegistryHealth::new(true);
        health.record_mediator_ok();
        tokio::time::advance(MEDIATOR_STALE_AFTER - Duration::from_secs(1)).await;
        assert_eq!(health.write_status(), WriteStatus::Ok);

        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(health.write_status(), WriteStatus::Unavailable);
        assert!(
            health.to_json()["detail"]
                .as_str()
                .is_some_and(|d| d.contains("mediator")),
            "{}",
            health.to_json()
        );
    }

    /// A host-reported `ok` has no heartbeat behind it, so it does not expire.
    #[tokio::test(start_paused = true)]
    async fn a_host_reported_ok_does_not_expire() {
        let health = RegistryHealth::with_write_status(WriteStatus::Unknown);
        health.mark_writes_ok();
        tokio::time::advance(MEDIATOR_STALE_AFTER * 2).await;
        assert_eq!(health.write_status(), WriteStatus::Ok);
    }

    #[test]
    fn given_up_messages_are_counted_once_a_listener_reports() {
        let health = RegistryHealth::new(true);
        assert!(health.to_json().get("givenUpMessages").is_none());
        health.attach_pickup_listener();
        assert_eq!(health.to_json()["givenUpMessages"], 0);
        health.record_given_up();
        health.record_given_up();
        assert_eq!(health.to_json()["givenUpMessages"], 2);
    }

    #[test]
    fn a_did_key_only_verifier_degrades() {
        let health = RegistryHealth::new(false);
        health.set_verifier_did_key_only(true);
        let body = health.to_json();
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["verifier"], "didKeyOnly");

        health.set_verifier_did_key_only(false);
        let body = health.to_json();
        assert_eq!(body["status"], "OK");
        assert_eq!(body["verifier"], "ok");
    }

    #[test]
    fn a_transport_mismatch_degrades() {
        let health = RegistryHealth::new(false);
        health.set_transports(TransportState::Unknown);
        assert_eq!(health.to_json()["status"], "OK");
        health.set_transports(TransportState::Mismatch);
        let body = health.to_json();
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["transports"], "mismatch");
    }

    /// The field follows the registry's document both ways, and names no key.
    #[test]
    fn replies_that_cannot_be_signed_degrade_until_they_can() {
        use crate::trust_tasks::own_document::fixtures::{document, ed25519, ml_dsa_65};
        let did = "did:web:registry.example";
        let (classical, ml_dsa) = (ed25519(did, "a", 1), ml_dsa_65(did, "b", 2));
        let health = RegistryHealth::new(false);
        assert!(health.to_json().get("replySigning").is_none());
        let signer = ReplySigner::from_profile(did, std::slice::from_ref(&classical));
        let signer = signer.expect("a signer");
        health.attach_reply_signer(signer.clone());
        let healthy = json!({ "status": "OK", "writes": "disabled", "replySigning": "ok" });
        assert_eq!(health.to_json(), healthy);

        // The published document turns hybrid; the registry lacks the new key.
        let hybrid = document(did, &[&classical, &ml_dsa], Some("hybrid"));
        signer.adopt(&hybrid).expect("its own document");
        let body = health.to_json();
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["replySigning"], "unavailable");
        let detail = body["detail"].as_str().expect("a detail");
        assert!(!detail.contains(did) && !detail.contains('#'), "{detail}");

        signer
            .adopt(&document(did, &[&classical], None))
            .expect("its own document");
        assert_eq!(health.to_json(), healthy);
    }

    /// Under a minimum posture, a document that no longer lists the ML-DSA-65
    /// key leaves replies unsigned, which `/health` says.
    #[test]
    fn a_minimum_posture_the_document_cannot_meet_is_degraded() {
        use crate::trust_tasks::own_document::fixtures::{document, ed25519, ml_dsa_65};
        use affinidi_did_common::posture::CryptoPosture;
        let did = "did:web:registry.example";
        let (classical, ml_dsa) = (ed25519(did, "a", 1), ml_dsa_65(did, "b", 2));
        let signer = ReplySigner::from_profile(did, &[classical.clone(), ml_dsa.clone()])
            .expect("a signer")
            .with_minimum_posture(CryptoPosture::Hybrid);
        let health = RegistryHealth::new(false);
        health.attach_reply_signer(signer.clone());
        for (listed, status, signing) in [
            (vec![&classical, &ml_dsa], "OK", "ok"),
            (vec![&classical], "degraded", "unavailable"),
            (vec![&classical, &ml_dsa], "OK", "ok"),
        ] {
            signer
                .adopt(&document(did, &listed, None))
                .expect("its own document");
            let body = health.to_json();
            assert_eq!(body["status"], status);
            assert_eq!(body["replySigning"], signing);
        }
    }

    #[test]
    fn a_registry_without_a_signing_key_is_degraded() {
        let health = RegistryHealth::new(false);
        health.attach_reply_signer(ReplySigner::without_keys("did:web:registry.example"));
        let body = health.to_json();
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["replySigning"], "unavailable");
    }

    /// A store that fails every lookup.
    struct DownStore;

    #[async_trait::async_trait]
    impl TrustRecordRepository for DownStore {
        async fn find_by_query(
            &self,
            _query: TrustRecordQuery,
        ) -> Result<Option<TrustRecord>, RepositoryError> {
            Err(RepositoryError::ConnectionFailed("refused".into()))
        }
    }

    #[tokio::test]
    async fn a_failing_store_degrades_health() {
        let health = RegistryHealth::new(false);
        health.attach_storage(Arc::new(DownStore));
        let body = health.report().await;
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["storage"], "unavailable");
        // The error itself is logged, not published.
        assert!(
            !body["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("refused")
        );
    }

    #[tokio::test]
    async fn a_working_store_is_ok() {
        let health = RegistryHealth::new(false);
        health.attach_storage(Arc::new(
            crate::storage::adapters::local_storage::LocalStorage::new(),
        ));
        let body = health.report().await;
        assert_eq!(
            body,
            json!({ "status": "OK", "writes": "disabled", "storage": "ok" })
        );
    }

    /// A store that counts lookups.
    #[derive(Default)]
    struct CountingStore(AtomicU64);

    #[async_trait::async_trait]
    impl TrustRecordRepository for CountingStore {
        async fn find_by_query(
            &self,
            _query: TrustRecordQuery,
        ) -> Result<Option<TrustRecord>, RepositoryError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(None)
        }
    }

    /// Health requests are unauthenticated; they must not each reach the store.
    #[tokio::test(start_paused = true)]
    async fn storage_probes_are_cached() {
        let store = Arc::new(CountingStore::default());
        let health = RegistryHealth::new(false);
        health.attach_storage(store.clone());
        for _ in 0..10 {
            health.report().await;
        }
        assert_eq!(store.0.load(Ordering::Relaxed), 1);
        tokio::time::advance(STORAGE_PROBE_TTL + Duration::from_millis(1)).await;
        health.report().await;
        assert_eq!(store.0.load(Ordering::Relaxed), 2);
    }

    /// A listener that never connects does not stay `starting` forever.
    #[tokio::test(start_paused = true)]
    async fn starting_for_too_long_is_unavailable() {
        let health = RegistryHealth::new(true);
        tokio::time::advance(MEDIATOR_STALE_AFTER - Duration::from_secs(1)).await;
        assert_eq!(health.write_status(), WriteStatus::Starting);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(health.write_status(), WriteStatus::Unavailable);
        assert_eq!(health.to_json()["status"], "degraded");
    }
}
