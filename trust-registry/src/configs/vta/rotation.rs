//! `registry/did/rotate`: asking the VTA to rotate the registry's keys, once.
//!
//! A rotation can take longer than a request may be answered in, and asking
//! twice rotates twice. So it runs on a task of its own, apart from the request
//! that asked for it:
//!
//! - Until the VTA has been asked, the request owns it. If the caller stops
//!   waiting, or [`ANSWER_WITHIN`] passes, nothing is sent and the request may
//!   be repeated.
//! - Once the VTA has been asked, the rotation runs to its end. A failure then
//!   is a refusal only when the VTA is certain to have given it before it changed
//!   anything ([`refused_before_rotating`]); any other leaves the outcome
//!   unknown. Only its rate limit is retryable.
//! - One rotation of a DID runs at a time in this process; another is refused,
//!   not queued.
//!
//! The recent rotations are kept by the reference of the request that started
//! them, so the same request delivered again gets the first one's outcome, also
//! while the VTA is still being reached. That lasts as long as the process. The replay record ([`crate::dedup`]) covers a
//! restart, except one in the seconds between asking the VTA and recording an
//! answer. The VTA does honour an idempotency key on this task, but the SDK makes
//! up a random one per call, so none can be carried across a restart.

use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use affinidi_did_common::scid::strip_scid_src;
use futures::FutureExt;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, error, warn};
use vta_sdk::error::VtaError;
use vta_sdk::integration::authenticate;
use vta_sdk::protocols::did_management::update::RotateDidWebvhKeysBody;

use super::listen::Turn;
use super::{VtaConfig, log_transport};

/// How long a request waits for its rotation. Inside the DIDComm and TSP
/// handlers' limit (30 s), so that the answer is given, and recorded, by us.
const ANSWER_WITHIN: Duration = Duration::from_secs(20);

/// How long reaching the VTA may take, over all transports together.
const CONNECT_WITHIN: Duration = Duration::from_secs(15);

/// How long to wait for the connection to close. What is left then goes on in the
/// background.
const CLOSE_WITHIN: Duration = Duration::from_secs(5);

/// How many finished rotations are remembered.
const REMEMBERED: usize = 32;

/// Why a rotation did not happen, or is not known to have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateError {
    pub reason: String,
    /// Whether the same request may be repeated: nothing was rotated, and what
    /// was in the way may pass.
    pub transient: bool,
    /// The keys may have been rotated, or may yet be: the VTA was asked and its
    /// answer is not known, or it may still be asked for another request that
    /// waits for the same rotation.
    pub outcome_unknown: bool,
}

impl RotateError {
    fn permanent(reason: String) -> Self {
        Self {
            reason,
            transient: false,
            outcome_unknown: false,
        }
    }

    fn transient(reason: String) -> Self {
        Self {
            reason,
            transient: true,
            outcome_unknown: false,
        }
    }

    fn unknown(reason: impl std::fmt::Display) -> Self {
        Self {
            reason: format!(
                "the VTA was asked to rotate the keys, but {reason}. They may have been rotated, \
                 or may yet be: check the DID's log before asking again"
            ),
            transient: false,
            outcome_unknown: true,
        }
    }
}

impl std::fmt::Display for RotateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// The DID, its new SCID and its new version id.
type Outcome = Result<(String, String, String), RotateError>;

/// Who decides what becomes of a rotation. It leaves [`Self::REACHING`] once:
/// to [`Self::ASKED`] by its task, or to [`Self::ABANDONED`] by its request.
struct Phase(AtomicU8);

impl Phase {
    /// The VTA has not been asked yet.
    const REACHING: u8 = 0;
    /// The request to the VTA is being sent, or has been.
    const ASKED: u8 = 1;
    /// The request that asked for it is gone: the VTA is not to be asked.
    const ABANDONED: u8 = 2;

    fn leave_for(&self, next: u8) -> bool {
        self.0
            .compare_exchange(Self::REACHING, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn asked(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::ASKED
    }
}

/// One rotation, running or finished.
struct Rotation {
    /// The request that started it.
    reference: String,
    did: String,
    phase: Phase,
    /// The requests waiting for it. Changed only with the lock on [`ROTATIONS`]
    /// held.
    waiting: AtomicUsize,
    /// Stops reaching for the VTA once abandoned.
    cancel: CancellationToken,
    outcome: watch::Sender<Option<Outcome>>,
}

/// The rotations running, and the last [`REMEMBERED`] finished ones the VTA was
/// asked for.
static ROTATIONS: Mutex<VecDeque<Arc<Rotation>>> = Mutex::new(VecDeque::new());

fn rotations() -> std::sync::MutexGuard<'static, VecDeque<Arc<Rotation>>> {
    ROTATIONS.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Rotation {
    /// Wait for the rotation `reference` asked for before, or for a new one to
    /// start, with `true`. An error when another rotation of `did` is running.
    fn claim(reference: &str, did: &str) -> Result<(Waiting, bool), RotateError> {
        let mut rotations = rotations();
        if let Some(known) = rotations
            .iter()
            .find(|r| r.reference == reference && r.did == did)
        {
            known.waiting.fetch_add(1, Ordering::Relaxed);
            return Ok((Waiting(known.clone()), false));
        }
        if rotations
            .iter()
            .any(|r| r.did == did && r.outcome.borrow().is_none())
        {
            // Not retryable, though it will pass: repeated by itself, it would
            // rotate again right after the rotation it met.
            return Err(RotateError::permanent(format!(
                "a rotation of {did}'s keys is already running; nothing was started. Check its \
                 outcome in the DID's log before asking for another"
            )));
        }
        let rotation = Arc::new(Self {
            reference: reference.to_string(),
            did: did.to_string(),
            phase: Phase(AtomicU8::new(Phase::REACHING)),
            waiting: AtomicUsize::new(1),
            cancel: CancellationToken::new(),
            outcome: watch::Sender::new(None),
        });
        while rotations.len() >= REMEMBERED {
            let Some(oldest) = rotations.iter().position(|r| r.outcome.borrow().is_some()) else {
                break;
            };
            rotations.remove(oldest);
        }
        rotations.push_back(rotation.clone());
        Ok((Waiting(rotation), true))
    }

    /// Leave no trace, so that the same request may start afresh.
    fn forget(self: &Arc<Self>) {
        rotations().retain(|r| !Arc::ptr_eq(r, self));
    }

    /// A request stops waiting. With the last one the rotation is given up, if
    /// the VTA has not been asked.
    fn leave(self: &Arc<Self>) {
        let mut rotations = rotations();
        if self.waiting.fetch_sub(1, Ordering::Relaxed) == 1
            && self.phase.leave_for(Phase::ABANDONED)
        {
            self.cancel.cancel();
            rotations.retain(|r| !Arc::ptr_eq(r, self));
        }
    }

    /// Report the outcome. The first one stands: what goes wrong afterwards does
    /// not change it.
    fn finish(self: &Arc<Self>, outcome: Outcome) {
        if self.outcome.borrow().is_some() {
            return;
        }
        match &outcome {
            Ok(_) => warn!(
                "the keys of {} were rotated at the VTA; the registry takes them up when it has \
                 read the new DID document",
                self.did
            ),
            Err(e) if e.outcome_unknown => error!(
                reference = self.reference,
                "rotating the keys of {}: {e}", self.did
            ),
            Err(e) => warn!(
                reference = self.reference,
                "the keys of {} were not rotated: {e}", self.did
            ),
        }
        // Only what the VTA was asked for is remembered; a request that may be
        // repeated must not find its old failure.
        if !self.phase.asked() || outcome.as_ref().is_err_and(|e| e.transient) {
            self.forget();
        }
        self.outcome.send_replace(Some(outcome));
    }

    /// Reach the VTA, ask it, and report. Its own task, so that a connection is
    /// always closed and an asked rotation always seen through.
    async fn run(self: Arc<Self>, vta: VtaConfig, body: RotateDidWebvhKeysBody) {
        let work = AssertUnwindSafe(self.ask(&vta, body)).catch_unwind();
        if work.await.is_err() {
            self.finish(Err(if self.phase.asked() {
                RotateError::unknown("the registry failed while waiting for the answer")
            } else {
                RotateError::permanent("the registry failed before asking the VTA".to_string())
            }));
        }
    }

    async fn ask(self: &Arc<Self>, vta: &VtaConfig, body: RotateDidWebvhKeysBody) {
        let mut config = vta.service_config();
        config.auth.timeout = Some(CONNECT_WITHIN);
        let reach = async {
            let webvh_did = webvh_log_did(&self.did).await?;
            let turn = Turn::of(&vta.credential.did).await;
            let client = authenticate(&config).await.map_err(|e| not_reached(&e))?;
            Ok((webvh_did, client, turn))
        };
        // Dropped part way, a connect closes what it opened.
        let (webvh_did, client, _turn) = tokio::select! {
            () = self.cancel.cancelled() => return,
            reached = reach => match reached {
                Ok(reached) => reached,
                Err(e) => return self.finish(Err(e)),
            },
        };
        log_transport("the key rotation", &client, vta.transports);
        if self.phase.leave_for(Phase::ASKED) {
            let result = client.rotate_did_webvh_keys_by_did(&webvh_did, body).await;
            // Before the connection is closed, which can take a while when its
            // mediator is gone.
            self.finish(match result {
                Ok(done) => {
                    let did = if self.did.starts_with("did:scid:") {
                        strip_scid_src(&self.did).into_owned()
                    } else {
                        done.did
                    };
                    Ok((did, done.new_scid, done.new_version_id))
                }
                Err(e) => Err(not_rotated(e)),
            });
        }
        let closing = tokio::spawn(async move { client.shutdown().await });
        if !matches!(
            tokio::time::timeout(CLOSE_WITHIN, closing).await,
            Ok(Ok(()))
        ) {
            warn!("the connection to the VTA was not closed within {CLOSE_WITHIN:?}");
        }
    }
}

/// A request waiting for a rotation, until it is dropped.
struct Waiting(Arc<Rotation>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.leave();
    }
}

/// Why the VTA was not reached. Nothing was sent, so it may be repeated, unless
/// repeating cannot help: a refused credential, or a setting to correct.
fn not_reached(e: &VtaError) -> RotateError {
    let reason = format!("cannot connect to the VTA, nothing was rotated: {e}");
    let settled = e.is_auth()
        || matches!(
            e,
            VtaError::NoMatchingProtocol { .. } | VtaError::Validation(_)
        );
    if settled {
        RotateError::permanent(reason)
    } else {
        RotateError::transient(reason)
    }
}

/// The codes a VTA refuses a rotation with before it changes anything: checks of
/// the request itself, and of who holds the DID's keys.
///
/// `internalError`, `taskFailed` and `unavailable` are not among them. A VTA also
/// answers so when it has published the new keys and something after that failed.
const REFUSED_BEFORE_ROTATING: [&str; 9] = [
    "malformedRequest",
    "unsupportedExtension",
    "expired",
    "proofRequired",
    "proofInvalid",
    "wrongRecipient",
    "identityMismatch",
    "vta/webvh:heldElsewhere",
    "vta/webvh:wouldStrandTransport",
];

/// Whether `e` is certain to come from before the VTA changed anything. New
/// kinds of error are not, until they are listed here.
fn refused_before_rotating(e: &VtaError) -> bool {
    match e {
        // Who may ask, for which DID, and what: checked first. A VTA answers
        // `Conflict` for keys held outside it, or when the DID changed before
        // the new version was written.
        VtaError::Auth(_)
        | VtaError::Forbidden(_)
        | VtaError::NotFound(_)
        | VtaError::Validation(_)
        | VtaError::Conflict(_)
        | VtaError::UnsupportedTaskType { .. }
        // It runs only when it is asked again with the consent.
        | VtaError::ConsentRequired { .. } => true,
        VtaError::Rejected { code, .. } => REFUSED_BEFORE_ROTATING.contains(&code.as_str()),
        _ => false,
    }
}

/// Why the VTA, once asked, did not say that it rotated.
fn not_rotated(e: VtaError) -> RotateError {
    match &e {
        // Refused before anything ran.
        VtaError::RateLimited { .. } => {
            RotateError::transient(format!("the VTA did not rotate the keys: {e}"))
        }
        // The usual one: the keys are held by a service outside the VTA
        // (`heldElsewhere`), this registry, which could not decrypt until it
        // loaded the new ones.
        e if refused_before_rotating(e) => RotateError::permanent(format!(
            "the VTA refused the did:webvh key rotation: {e}. Rotate at the VTA, then restart \
             the registry so it loads the new keys"
        )),
        _ => RotateError::unknown(format!("it did not say that it has: {e}")),
    }
}

/// Rotate the Trust Registry's VTA-managed `did:webvh` keys.
///
/// The running registry keeps the keys it loaded at startup, so it must be
/// restarted after a rotation.
///
/// Connects with the credential loaded with the configuration (`vta`, `None`
/// when no VTA is configured), over the transports `TR_VTA_TRANSPORTS` allows,
/// and calls the VTA's canonical `webvh/dids/rotate-keys/1.0` task, which keys
/// on the DID itself: no context id or SCID needed. Returns
/// `(did, new_scid, new_version_id)` on success.
///
/// `reference` identifies the request: the same one again gets the outcome of
/// the rotation it started, and does not start a second while this process lives.
/// Answers within 20
/// seconds. A rotation still running then is
/// [`outcome_unknown`](RotateError::outcome_unknown), and goes on.
///
/// `did` must be a `did:webvh`, or a `did:scid:vh:1` (VTI-KEY-160), whose log
/// is a did:webvh log and is rotated as one; rejecting anything else here
/// keeps the failure local instead of surfacing as a VTA-side protocol error.
/// The returned DID is `did` as the registry presents it: for a did:scid, its
/// bare DID, which a rotation does not change.
pub async fn rotate_did(
    vta: Option<&VtaConfig>,
    reference: &str,
    did: &str,
    pre_rotation_count: Option<u32>,
    label: Option<String>,
) -> Result<(String, String, String), RotateError> {
    let vta = vta.ok_or_else(|| {
        RotateError::permanent("VTA is not configured (TR_VTA_CREDENTIAL unset)".to_string())
    })?;
    let (waiting, new) = Rotation::claim(reference, did)?;
    let rotation = waiting.0.clone();
    let mut outcome = rotation.outcome.subscribe();
    if new {
        let body = RotateDidWebvhKeysBody {
            pre_rotation_count,
            label,
            // A VTA that refuses to rotate keys a service outside it holds is
            // protecting this registry; the operator overrides that at the VTA.
            acknowledge_holder_break: None,
        };
        let run = rotation.clone().run(vta.clone(), body);
        tokio::spawn(run.in_current_span());
    }

    let answered = tokio::time::timeout(ANSWER_WITHIN, outcome.wait_for(Option::is_some)).await;
    if let Ok(Ok(outcome)) = answered
        && let Some(outcome) = outcome.clone()
    {
        return outcome;
    }
    Err(unanswered(waiting))
}

/// Stop waiting for a rotation that has no outcome yet, and say what is known.
fn unanswered(waiting: Waiting) -> RotateError {
    let rotation = waiting.0.clone();
    drop(waiting);
    let within = ANSWER_WITHIN.as_secs();
    match rotation.phase.0.load(Ordering::Acquire) {
        // Given up for good: the VTA is not asked any more.
        Phase::ABANDONED => RotateError::transient(format!(
            "the VTA was not reached within {within} seconds, nothing was rotated"
        )),
        Phase::ASKED => {
            RotateError::unknown(format!("it has not answered within {within} seconds"))
        }
        _ => RotateError {
            reason: format!(
                "the VTA was not reached within {within} seconds. The same request was sent \
                 more than once and another one still waits, so the keys may yet be rotated: \
                 check the DID's log before asking again"
            ),
            transient: false,
            outcome_unknown: true,
        },
    }
}

/// The did:webvh DID of `did`'s log: `did` itself for a did:webvh, and for a
/// `did:scid:vh:1` the did:webvh its own resolved document lists in
/// `alsoKnownAs` (VTI-KEY-161), which is the log the VTA rotates.
///
/// A bare did:scid resolves only through a source the resolver already holds,
/// which a fresh one does not; configure the registry's DID as its DID URL
/// (`did:scid:vh:1:<scid>?src=…`) for this to find the log.
async fn webvh_log_did(did: &str) -> Result<String, RotateError> {
    if did
        .strip_prefix("did:webvh:")
        .and_then(|rest| rest.split(':').next())
        .is_some_and(|scid| !scid.is_empty())
    {
        return Ok(did.to_string());
    }
    let Some(scid) = did
        .strip_prefix("did:scid:vh:1:")
        .map(|rest| rest.split(['?', '#']).next().unwrap_or(rest))
        .filter(|s| !s.is_empty())
    else {
        return Err(RotateError::permanent(format!(
            "DID {did} is not a did:webvh or did:scid:vh:1; cannot rotate its keys"
        )));
    };

    use affinidi_tdk::did_resolver::{DIDCacheClient, config::DIDCacheConfigBuilder};
    let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .map_err(|e| {
            RotateError::transient(format!(
                "cannot build a DID resolver to find {did}'s log: {e}"
            ))
        })?;
    let resolved = resolver.resolve(did).await.map_err(|e| {
        RotateError::transient(format!(
            "cannot resolve {did} to find its did:webvh log: {e}"
        ))
    })?;
    let prefix = format!("did:webvh:{scid}:");
    resolved
        .doc
        .also_known_as
        .iter()
        .find(|alias| alias.starts_with(&prefix))
        .cloned()
        .ok_or_else(|| {
            RotateError::permanent(format!("{did}'s document names no did:webvh log to rotate"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(code: &str) -> VtaError {
        VtaError::Rejected {
            code: code.to_string(),
            message: "vta/webvh:heldElsewhere".to_string(),
            details: None,
        }
    }

    /// Only what certainly rotated nothing, and may pass, is retryable, and only
    /// what certainly rotated nothing is a refusal.
    #[test]
    fn once_asked_only_a_rate_limit_is_retryable() {
        let held = "vta/webvh:heldElsewhere: its keys were exported";
        for refusal in [
            VtaError::Conflict(held.to_string()),
            rejected("vta/webvh:heldElsewhere"),
        ] {
            let refused = not_rotated(refusal);
            assert!(!refused.transient && !refused.outcome_unknown, "{refused}");
            assert!(refused.reason.contains("heldElsewhere"), "{refused}");
            assert!(refused.reason.contains("restart"), "{refused}");
        }
        assert!(!not_rotated(rejected("malformedRequest")).outcome_unknown);
        for lost in [
            // A VTA says these also when it failed after publishing the keys.
            rejected("internalError"),
            rejected("taskFailed"),
            rejected("vta/webvh:notYetKnown"),
            VtaError::Unavailable { retry_after: None },
            VtaError::Gone("gone".to_string()),
            VtaError::NoMatchingProtocol {
                counterparty_did: "did:example:host".to_string(),
                ours: Vec::new(),
                theirs: Vec::new(),
            },
            VtaError::TspTransport("timed out".to_string()),
            VtaError::DidcommTransport("timed out".to_string()),
            VtaError::Server {
                status: 502,
                body: String::new(),
            },
            VtaError::Protocol("cannot decode the reply".to_string()),
        ] {
            let unknown = not_rotated(lost);
            assert!(!unknown.transient && unknown.outcome_unknown, "{unknown}");
        }
    }

    #[test]
    fn a_refused_credential_or_a_wrong_setting_is_not_retryable() {
        for settled in [
            VtaError::Auth("unknown".to_string()),
            VtaError::Forbidden("no role".to_string()),
            VtaError::NoMatchingProtocol {
                counterparty_did: "did:example:vta".to_string(),
                ours: Vec::new(),
                theirs: Vec::new(),
            },
        ] {
            let e = not_reached(&settled);
            assert!(!e.transient, "{e}");
        }
        let e = not_reached(&VtaError::TspTransport("down".to_string()));
        assert!(e.transient, "{e}");
    }

    /// Of two requests waiting, the first to give up must not hear that nothing
    /// was rotated: the rotation goes on for the other.
    #[test]
    fn nothing_was_rotated_is_said_only_once_the_rotation_is_given_up() {
        let did = "did:webvh:QmTwoWaiting:example.com";
        let (first, _) = Rotation::claim("a", did).expect("free");
        let (second, _) = Rotation::claim("a", did).expect("known");
        let rotation = second.0.clone();
        let e = unanswered(first);
        assert!(!e.transient && e.outcome_unknown, "{e}");
        assert!(!e.reason.contains("was asked"), "{e}");
        assert!(!rotation.cancel.is_cancelled());

        let e = unanswered(second);
        assert!(e.transient && !e.outcome_unknown, "{e}");
        assert!(
            !rotation.phase.leave_for(Phase::ASKED),
            "it must not be sent"
        );

        // Asked for the other one: neither hears it.
        let (first, _) = Rotation::claim("a", did).expect("free again");
        let (second, _) = Rotation::claim("a", did).expect("known");
        let rotation = second.0.clone();
        let e = unanswered(first);
        assert!(!e.transient && e.outcome_unknown, "{e}");
        assert!(rotation.phase.leave_for(Phase::ASKED));
        let e = unanswered(second);
        assert!(!e.transient && e.outcome_unknown, "{e}");
        assert!(e.reason.contains("was asked"), "{e}");
        rotation.forget();
    }

    #[test]
    fn a_rotation_is_claimed_once_and_known_by_its_reference() {
        let did = "did:webvh:QmClaims:example.com";
        let (first, new) = Rotation::claim("a", did).expect("free");
        assert!(new);
        let busy = Rotation::claim("b", did).err().expect("one at a time");
        assert!(!busy.transient, "{busy}");

        // The same request again while the VTA is being reached waits for the
        // same rotation, which goes on until neither waits.
        let (again, new) = Rotation::claim("a", did).expect("known");
        assert!(!new && Arc::ptr_eq(&again.0, &first.0));
        drop(first);
        assert!(!again.0.cancel.is_cancelled());

        // Given up before the VTA was asked: the same request starts afresh.
        let given_up = again.0.clone();
        drop(again);
        assert!(given_up.cancel.is_cancelled());
        assert!(
            !given_up.phase.leave_for(Phase::ASKED),
            "it must not be sent"
        );
        let (second, new) = Rotation::claim("a", did).expect("free again");
        assert!(new);

        // Asked: it can no longer be given up, and its request finds it.
        assert!(second.0.phase.leave_for(Phase::ASKED));
        let asked = second.0.clone();
        drop(second);
        assert!(!asked.cancel.is_cancelled());
        asked.finish(Err(RotateError::unknown("lost")));
        // The first outcome stands.
        asked.finish(Err(RotateError::transient("closing failed".to_string())));
        let (known, new) = Rotation::claim("a", did).expect("known");
        assert!(!new && Arc::ptr_eq(&known.0, &asked));
        let outcome = known.0.outcome.borrow().clone();
        assert!(outcome.unwrap().unwrap_err().outcome_unknown);

        // Another request may rotate again.
        let (third, new) = Rotation::claim("b", did).expect("finished");
        assert!(new);
        third.0.forget();
        asked.forget();
    }
}
