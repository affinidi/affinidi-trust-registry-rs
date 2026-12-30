//! `registry/did/rotate`: asking the VTA to rotate the registry's keys, once.
//!
//! A rotation can take longer than a request may be answered in, and asking
//! twice rotates twice. So it runs on a task of its own, apart from the request
//! that asked for it:
//!
//! - Until the VTA has been asked, the request owns it. If the caller stops
//!   waiting, or [`ANSWER_WITHIN`] passes, nothing is sent and the request may
//!   be repeated.
//! - Once the VTA has been asked, the rotation runs to its end. Whatever then
//!   happens, only the VTA's rate limit says it did nothing; any other failure,
//!   a lost reply included, is not retryable.
//! - One rotation of a DID runs at a time; another is refused, not queued.
//!
//! The recent rotations are kept by the reference of the request that started
//! them, so the same request delivered again gets the first one's outcome. That
//! lasts as long as the process. The replay record ([`crate::dedup`]) covers a
//! restart, except one in the seconds between asking the VTA and recording an
//! answer.

use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use affinidi_did_common::scid::strip_scid_src;
use futures::FutureExt;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, error, warn};
use vta_sdk::error::VtaError;
use vta_sdk::integration::{VtaServiceConfig, authenticate};
use vta_sdk::protocols::did_management::update::RotateDidWebvhKeysBody;

use super::VtaConfig;

/// How long a request waits for its rotation. Inside the DIDComm and TSP
/// handlers' limit (30 s), so that the answer is given, and recorded, by us.
const ANSWER_WITHIN: Duration = Duration::from_secs(20);

/// How long reaching the VTA may take, over all transports together.
const CONNECT_WITHIN: Duration = Duration::from_secs(15);

/// How many finished rotations are remembered.
const REMEMBERED: usize = 32;

/// Why a rotation did not happen, or is not known to have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateError {
    pub reason: String,
    /// Whether the same request may be repeated: nothing was rotated, and what
    /// was in the way may pass.
    pub transient: bool,
    /// The VTA was asked and its answer is not known: the keys may have been
    /// rotated, or may yet be.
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
    /// The rotation `reference` asked for before, or a new one to start, with
    /// `true`. An error when another rotation of `did` is running.
    fn claim(reference: &str, did: &str) -> Result<(Arc<Self>, bool), RotateError> {
        let mut rotations = rotations();
        if let Some(known) = rotations
            .iter()
            .find(|r| r.reference == reference && r.did == did && r.phase.asked())
        {
            return Ok((known.clone(), false));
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
        Ok((rotation, true))
    }

    /// Leave no trace, so that the same request may start afresh.
    fn forget(self: &Arc<Self>) {
        rotations().retain(|r| !Arc::ptr_eq(r, self));
    }

    /// Give up, if the VTA has not been asked. Whether it was given up.
    fn abandon(self: &Arc<Self>) -> bool {
        let abandoned = self.phase.leave_for(Phase::ABANDONED);
        if abandoned {
            self.cancel.cancel();
            self.forget();
        }
        abandoned
    }

    fn finish(self: &Arc<Self>, outcome: Outcome) {
        match &outcome {
            Ok(_) => warn!(
                "the keys of {} were rotated at the VTA; restart the registry, which still \
                 decrypts and signs with the old ones",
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
    async fn run(self: Arc<Self>, config: VtaServiceConfig, body: RotateDidWebvhKeysBody) {
        let work = AssertUnwindSafe(self.ask(config, body)).catch_unwind();
        if work.await.is_err() {
            self.finish(Err(if self.phase.asked() {
                RotateError::unknown("the registry failed while waiting for the answer")
            } else {
                RotateError::permanent("the registry failed before asking the VTA".to_string())
            }));
        }
    }

    async fn ask(self: &Arc<Self>, mut config: VtaServiceConfig, body: RotateDidWebvhKeysBody) {
        config.auth.timeout = Some(CONNECT_WITHIN);
        let reach = async {
            let webvh_did = webvh_log_did(&self.did).await?;
            let client = authenticate(&config).await.map_err(|e| not_reached(&e))?;
            Ok((webvh_did, client))
        };
        // Dropped part way, a connect closes what it opened.
        let (webvh_did, client) = tokio::select! {
            () = self.cancel.cancelled() => return,
            reached = reach => match reached {
                Ok(reached) => reached,
                Err(e) => return self.finish(Err(e)),
            },
        };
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
        client.shutdown().await;
    }
}

/// Gives a rotation up when its request is dropped.
struct Waiting(Arc<Rotation>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.abandon();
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

/// Why the VTA, once asked, did not say that it rotated.
fn not_rotated(e: VtaError) -> RotateError {
    match &e {
        // Refused before anything ran.
        VtaError::RateLimited { .. } => {
            RotateError::transient(format!("the VTA did not rotate the keys: {e}"))
        }
        // A decision of the VTA's. The usual one: the keys are held by a service
        // outside it (`heldElsewhere`), this registry, which could not decrypt
        // until it loaded the new ones.
        VtaError::Conflict(_)
        | VtaError::Auth(_)
        | VtaError::Forbidden(_)
        | VtaError::NotFound(_)
        | VtaError::Validation(_)
        | VtaError::Gone(_)
        | VtaError::ConsentRequired { .. }
        | VtaError::Rejected { .. } => RotateError::permanent(format!(
            "the VTA refused the did:webvh key rotation: {e}. Rotate at the VTA, then restart \
             the registry so it loads the new keys"
        )),
        _ => RotateError::unknown(format!("its answer was not received: {e}")),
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
/// the rotation it started, and never starts a second. Answers within 20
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
    let (rotation, new) = Rotation::claim(reference, did)?;
    let waiting = Waiting(rotation.clone());
    let mut outcome = rotation.outcome.subscribe();
    if new {
        let body = RotateDidWebvhKeysBody {
            pre_rotation_count,
            label,
            // A VTA that refuses to rotate keys a service outside it holds is
            // protecting this registry; the operator overrides that at the VTA.
            acknowledge_holder_break: None,
        };
        let run = rotation.clone().run(vta.service_config(), body);
        tokio::spawn(run.in_current_span());
    }

    let answered = tokio::time::timeout(ANSWER_WITHIN, outcome.wait_for(Option::is_some)).await;
    if let Ok(Ok(outcome)) = answered
        && let Some(outcome) = outcome.clone()
    {
        return outcome;
    }
    if waiting.0.abandon() {
        return Err(RotateError::transient(format!(
            "the VTA was not reached within {} seconds, nothing was rotated",
            ANSWER_WITHIN.as_secs()
        )));
    }
    Err(RotateError::unknown(format!(
        "it has not answered within {} seconds",
        ANSWER_WITHIN.as_secs()
    )))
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

    /// Only what certainly rotated nothing, and may pass, is retryable.
    #[test]
    fn once_asked_only_a_rate_limit_is_retryable() {
        let held = "vta/webvh:heldElsewhere: its keys were exported";
        for refusal in [
            VtaError::Conflict(held.to_string()),
            VtaError::Rejected {
                code: "vta/webvh:heldElsewhere".to_string(),
                message: "its keys were exported".to_string(),
                details: None,
            },
        ] {
            let refused = not_rotated(refusal);
            assert!(!refused.transient && !refused.outcome_unknown, "{refused}");
            assert!(refused.reason.contains("heldElsewhere"), "{refused}");
            assert!(refused.reason.contains("restart"), "{refused}");
        }
        for lost in [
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

    #[test]
    fn a_rotation_is_claimed_once_and_known_by_its_reference() {
        let did = "did:webvh:QmClaims:example.com";
        let (first, new) = Rotation::claim("a", did).expect("free");
        assert!(new);
        let busy = Rotation::claim("b", did).err().expect("one at a time");
        assert!(!busy.transient, "{busy}");

        // Given up before the VTA was asked: the same request starts afresh.
        assert!(first.abandon());
        assert!(!first.phase.leave_for(Phase::ASKED), "it must not be sent");
        let (second, new) = Rotation::claim("a", did).expect("free again");
        assert!(new);

        // Asked: it can no longer be given up, and its request finds it.
        assert!(second.phase.leave_for(Phase::ASKED));
        assert!(!second.abandon());
        second.finish(Err(RotateError::unknown("lost")));
        let (known, new) = Rotation::claim("a", did).expect("known");
        assert!(!new && Arc::ptr_eq(&known, &second));

        // Another request may rotate again.
        let (third, new) = Rotation::claim("b", did).expect("finished");
        assert!(new);
        third.forget();
        second.forget();
    }
}
