//! Which mediators the registry receives at, and until when.
//!
//! A sender finds the registry's mediator in its DID document and may keep that
//! for as long as it caches documents; what it sent then waits at the mediator
//! until it expires. So when the document names another mediator, the registry
//! goes on receiving at the one before for [`HOLD`], and at both meanwhile.
//!
//! There is no main one: each mediator in use has its own connection, and a
//! reply leaves by the one the request came in on.

use std::time::Duration;

use affinidi_did_common::scid::same_reference;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{error, info, warn};

use crate::didcomm::did_document::{DIDCOMM_SERVICE_TYPE, TSP_SERVICE_TYPE};
use crate::didcomm::transport_capability::Transports;

/// How long the registry goes on receiving at a mediator it has left: the 24
/// hours a sender may keep the old document, and the 7 days a mediator keeps a
/// message.
pub const HOLD: Duration = Duration::from_secs(8 * 24 * 60 * 60);

/// The most mediators being left at a time.
pub const MAX_LEAVING: usize = 4;

/// The most mediators taken from one document.
const MAX_NAMED: usize = 4;

/// Why the registry receives at a mediator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MediatorRole {
    /// The DID document names it, or, with no document of a proven version,
    /// the configuration.
    Current,
    /// The configuration names it and the DID document does not yet.
    Next,
    /// The registry has left it. It is closed at `until`, in seconds since 1970.
    Leaving { until: u64 },
}

/// A mediator the registry receives at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediatorInUse {
    pub mediator: String,
    pub role: MediatorRole,
}

/// The state behind it, kept in the record beside the document it came from.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Mediators {
    /// `MEDIATOR_DID` at the last start.
    configured: String,
    /// The document has named the configured mediator and moved away from it, so
    /// it is not one to move to.
    superseded: bool,
    /// Those the newest document of a proven version names.
    named: Vec<String>,
    leaving: Vec<Leaving>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Leaving {
    mediator: String,
    /// Seconds since 1970.
    until: u64,
}

impl Mediators {
    /// Take up the mediator the registry is configured with at this start.
    pub(super) fn configure(&mut self, configured: &str, now: u64) {
        if same_reference(&self.configured, configured) {
            if self.superseded {
                warn!(
                    configured,
                    named = ?self.named,
                    "the registry's DID document has moved to another mediator, which the \
                     registry uses; set MEDIATOR_DID to it"
                );
            }
            return;
        }
        let before = std::mem::replace(&mut self.configured, configured.to_string());
        self.superseded = false;
        self.leaving
            .retain(|l| !same_reference(&l.mediator, configured));
        if !before.is_empty() && !contains(&self.named, &before) {
            self.leave(before, now);
        }
    }

    /// Take up the mediators a new document of a proven version names. A
    /// document that names none changes nothing: a sender that kept the one
    /// before still reaches the registry, and it has no other place to receive.
    pub(super) fn name(&mut self, named: Vec<String>, now: u64) {
        if named.is_empty() {
            if !self.named.is_empty() {
                warn!(
                    mediators = ?self.named,
                    "the registry's DID document names no mediator any more; the registry goes \
                     on receiving at those it named before"
                );
            }
            return;
        }
        let before = std::mem::replace(&mut self.named, named);
        self.leaving.retain(|l| !contains(&self.named, &l.mediator));
        if contains(&self.named, &self.configured) {
            self.superseded = false;
        }
        for mediator in before {
            if contains(&self.named, &mediator) {
                continue;
            }
            if same_reference(&mediator, &self.configured) {
                self.superseded = true;
            }
            self.leave(mediator, now);
        }
    }

    /// A document without a proven version names these. It moves nothing, but a
    /// mediator it still names is not left yet, since senders may read the same.
    /// Whether that changed anything worth keeping.
    pub(super) fn still_named(&mut self, named: &[String], now: u64) -> bool {
        let mut changed = false;
        for leaving in &mut self.leaving {
            let until = now + HOLD.as_secs();
            // An hour's change at least, not a write at each read.
            if contains(named, &leaving.mediator) && until > leaving.until + 60 * 60 {
                leaving.until = until;
                changed = true;
            }
        }
        changed
    }

    /// Let go of the mediators whose time is over. `receiving`: the registry is
    /// connected at one it does not leave; while it is not, it keeps what it
    /// has. Whether that changed anything.
    pub(super) fn expire(&mut self, now: u64, receiving: bool) -> bool {
        if !receiving {
            return false;
        }
        let before = self.leaving.len();
        self.leaving.retain(|l| {
            if l.until <= now {
                info!(
                    mediator = l.mediator,
                    "the registry stops receiving at a mediator it left {} days ago",
                    HOLD.as_secs() / 86_400
                );
            }
            l.until > now
        });
        self.leaving.len() != before
    }

    /// Every mediator to receive at.
    pub(super) fn in_use(&self) -> Vec<MediatorInUse> {
        let with = |role| {
            move |mediator: &String| MediatorInUse {
                mediator: mediator.clone(),
                role,
            }
        };
        let mut all: Vec<_> = self
            .named
            .iter()
            .map(with(MediatorRole::Current))
            .collect();
        if self.named.is_empty() {
            all.push(with(MediatorRole::Current)(&self.configured));
        } else if !self.superseded && !contains(&self.named, &self.configured) {
            all.push(with(MediatorRole::Next)(&self.configured));
        }
        all.extend(self.leaving.iter().map(|l| MediatorInUse {
            mediator: l.mediator.clone(),
            role: MediatorRole::Leaving { until: l.until },
        }));
        all
    }

    fn leave(&mut self, mediator: String, now: u64) {
        if self
            .leaving
            .iter()
            .any(|l| same_reference(&l.mediator, &mediator))
        {
            return;
        }
        warn!(
            mediator,
            days = HOLD.as_secs() / 86_400,
            "the registry moves away from a mediator and goes on receiving there meanwhile"
        );
        self.leaving.push(Leaving {
            mediator,
            until: now + HOLD.as_secs(),
        });
        while self.leaving.len() > MAX_LEAVING {
            // The one left first has the fewest messages still to come.
            let first = (0..self.leaving.len())
                .min_by_key(|i| self.leaving[*i].until)
                .unwrap_or(0);
            let closed = self.leaving.remove(first);
            error!(
                mediator = closed.mediator,
                "the registry leaves more than {MAX_LEAVING} mediators at once and closes the \
                 one left first before its time: messages still waiting there are not received"
            );
        }
    }
}

fn contains(mediators: &[String], mediator: &str) -> bool {
    mediators.iter().any(|m| same_reference(m, mediator))
}

/// The mediators `document` names for the transports `served`.
///
/// Only DIDs, never the registry's own: a service endpoint may also be a URL,
/// which is no mediator to connect to.
pub(super) fn named_in(document: &Value, served: &Transports) -> Vec<String> {
    let own = document["id"].as_str().unwrap_or_default();
    let mut named: Vec<String> = Vec::new();
    for service in document["service"].as_array().into_iter().flatten() {
        let is = |kind: &str| match &service["type"] {
            Value::Array(types) => types.iter().any(|t| t == kind),
            one => one == kind,
        };
        if !(served.didcomm && is(DIDCOMM_SERVICE_TYPE) || served.tsp && is(TSP_SERVICE_TYPE)) {
            continue;
        }
        let endpoints = match &service["serviceEndpoint"] {
            Value::Array(all) => all.iter().collect(),
            one => vec![one],
        };
        for endpoint in endpoints {
            let Some(mediator) = endpoint.as_str().or_else(|| endpoint["uri"].as_str()) else {
                continue;
            };
            if !mediator.starts_with("did:")
                || same_reference(mediator, own)
                || contains(&named, mediator)
            {
                continue;
            }
            if named.len() == MAX_NAMED {
                warn!(
                    mediator,
                    "the registry's DID document names more than {MAX_NAMED} mediators; the \
                     registry does not receive at the rest"
                );
                return named;
            }
            named.push(mediator.to_string());
        }
    }
    named
}

#[cfg(test)]
mod tests {
    use super::MediatorRole::{Current, Leaving as Left, Next};
    use super::*;
    use serde_json::json;

    const A: &str = "did:web:a.example";
    const B: &str = "did:web:b.example";
    const C: &str = "did:web:c.example";
    const T: u64 = 1_800_000_000;

    fn days(n: u64) -> u64 {
        n * 86_400
    }

    fn roles(mediators: &Mediators) -> Vec<(String, MediatorRole)> {
        let all = mediators.in_use().into_iter();
        all.map(|m| (m.mediator, m.role)).collect()
    }

    fn at(mediator: &str, role: MediatorRole) -> (String, MediatorRole) {
        (mediator.to_string(), role)
    }

    fn on(mediator: &str) -> Mediators {
        let mut mediators = Mediators::default();
        mediators.configure(mediator, T);
        mediators.name(vec![mediator.to_string()], T);
        mediators
    }

    /// The planned move: configured first, then published, then the old closes.
    #[test]
    fn a_planned_move_receives_at_both_until_the_old_ones_time_is_over() {
        let mut m = on(A);
        assert_eq!(roles(&m), [at(A, Current)]);

        m.configure(B, T);
        assert_eq!(roles(&m), [at(A, Current), at(B, Next)]);
        assert!(!m.expire(T + days(100), true), "A is not being left");

        m.name(vec![B.to_string()], T);
        let until = T + days(8);
        assert_eq!(roles(&m), [at(B, Current), at(A, Left { until })]);
        // The same document again, and a restart, do not start the time again.
        m.name(vec![B.to_string()], T + days(1));
        m.configure(B, T + days(1));
        assert_eq!(roles(&m), [at(B, Current), at(A, Left { until })]);

        assert!(!m.expire(until - 1, true));
        assert!(!m.expire(until + 1, false), "B is not connected");
        assert!(m.expire(until, true));
        assert_eq!(roles(&m), [at(B, Current)]);
    }

    /// The document moves and nobody told the registry first.
    #[test]
    fn a_document_that_moves_by_itself_is_followed() {
        let mut m = on(A);
        m.name(vec![B.to_string()], T);
        let until = T + days(8);
        assert_eq!(roles(&m), [at(B, Current), at(A, Left { until })]);
        // Restarted with the old setting: not one to move to.
        m.configure(A, T);
        assert_eq!(roles(&m), [at(B, Current), at(A, Left { until })]);
        assert!(m.expire(until, true));
        assert_eq!(roles(&m), [at(B, Current)]);

        // And back again.
        m.name(vec![A.to_string()], until);
        assert_eq!(roles(&m)[0], at(A, Current));
        assert_eq!(roles(&m).len(), 2);
    }

    /// A DID that proves no version moves by the configuration, and its old
    /// mediator is kept while the document still names it.
    #[test]
    fn without_a_proven_document_the_configuration_moves_the_registry() {
        let mut m = Mediators::default();
        m.configure(A, T);
        m.configure(B, T);
        let until = T + days(8);
        assert_eq!(roles(&m), [at(B, Current), at(A, Left { until })]);
        assert!(!m.still_named(&[A.to_string()], T + 60), "too little");
        assert!(m.still_named(&[A.to_string()], T + days(5)));
        assert!(!m.still_named(&[B.to_string()], T + days(6)));
        assert!(!m.expire(T + days(12), true));
        assert!(m.expire(T + days(13), true));
    }

    #[test]
    fn a_document_that_names_no_mediator_moves_nothing() {
        let mut m = on(A);
        m.name(Vec::new(), T);
        assert_eq!(roles(&m), [at(A, Current)]);
    }

    #[test]
    fn at_most_four_are_being_left() {
        let mut m = on(A);
        for i in 0..6 {
            m.name(vec![format!("did:web:{i}.example")], T + i);
        }
        let all = roles(&m);
        assert_eq!(all.len(), 1 + MAX_LEAVING);
        assert_eq!(all[0].0, "did:web:5.example");
        assert!(all.iter().all(|(m, _)| m != A), "the first left goes first");
    }

    #[test]
    fn mediators_are_read_from_the_services_that_are_served() {
        let both = Transports {
            tsp: true,
            didcomm: true,
            rest: true,
        };
        let document = json!({ "id": "did:web:me.example", "service": [
            { "type": "DIDCommMessaging", "serviceEndpoint": { "uri": A } },
            { "type": ["DIDCommMessaging"], "serviceEndpoint": [{ "uri": A }, { "uri": "https://x.example" }] },
            { "type": "TSPTransport", "serviceEndpoint": B },
            { "type": "DIDCommMessaging", "serviceEndpoint": { "uri": "did:web:me.example" } },
            { "type": "TRQPRest", "serviceEndpoint": C },
        ]});
        assert_eq!(named_in(&document, &both), [A, B]);
        let didcomm = Transports { tsp: false, ..both };
        assert_eq!(named_in(&document, &didcomm), [A]);
        assert!(named_in(&json!({}), &both).is_empty());
    }
}
