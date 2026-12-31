//! What it means when the VTA says that its context has no DID whose keys may be
//! used.
//!
//! It is a withdrawal of the registry's keys when they are the ones meant: when
//! that VTA and context gave them, or the context's DID is the registry's. A
//! context that never had to do with them says nothing of them: the registry is
//! configured with the wrong one.

use affinidi_did_common::scid::same_reference;
use tracing::{error, warn};

use super::KeySource;
use crate::configs::vta::KeptKeys;

/// What such an answer means for the registry's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Withdrawal {
    OfTheseKeys,
    /// The context has another DID, or none.
    OfAnother(Option<String>),
    /// It could not be found out.
    Unknown(String),
}

impl Withdrawal {
    /// Of `kept`, in the answer of `source`. Which DID the context has is asked for
    /// over the same connection as the keys, whose answers count only with the
    /// VTA's proof.
    pub(crate) async fn of(kept: &KeptKeys, source: &dyn KeySource) -> Self {
        if kept.given_by(&source.released_by()) {
            return Self::OfTheseKeys;
        }
        match source.context_did().await {
            Ok(Some(did)) if same_reference(&did, kept.did()) => Self::OfTheseKeys,
            Ok(other) => Self::OfAnother(other),
            Err(e) => Self::Unknown(format!("{e:?}")),
        }
    }

    /// Whether the keys may not be used any more; logs why they still are when not.
    pub(crate) fn is_of_these_keys(&self, kept: &KeptKeys) -> bool {
        match self {
            Self::OfTheseKeys => return true,
            Self::OfAnother(other) => error!(
                security_alert = true,
                did = kept.did(),
                context_did = other.as_deref().unwrap_or("none"),
                "the VTA says that the context the registry asks has no DID whose keys may be \
                 used. That context did not give the registry its keys, and is not the one of \
                 its DID, so it says nothing of them and the registry keeps them. Correct \
                 TR_VTA_CONTEXT_ID or TR_VTA_CREDENTIAL"
            ),
            Self::Unknown(e) => warn!(
                did = kept.did(),
                "the VTA says that the context the registry asks has no DID whose keys may be \
                 used. Whether that context is the one of the registry's DID is not known yet \
                 ({e}); the registry keeps its keys and asks again"
            ),
        }
        false
    }
}
