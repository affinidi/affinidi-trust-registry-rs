//! What it means when the VTA says that its context has no DID whose keys may be
//! used.
//!
//! It is a withdrawal of the registry's keys when they are the ones meant: when
//! that VTA and context gave them, or the context's DID is the registry's. A
//! context that never had to do with them says nothing of them: the registry is
//! perhaps configured with the wrong one. It does not know that at once, or cannot
//! find out, so it stops using the keys before it asks, and keeps them.

use affinidi_did_common::scid::same_reference;
use tracing::error;

use super::KeySource;
use crate::configs::vta::KeptKeys;
use crate::health::KeysRefused;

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

    /// What `/health` says of it.
    pub(crate) fn refused(&self) -> KeysRefused {
        match self {
            Self::OfTheseKeys => KeysRefused::Withdrawn,
            Self::OfAnother(_) => KeysRefused::OfAnotherContext,
            Self::Unknown(_) => KeysRefused::Undecided,
        }
    }

    /// Whether the keys are withdrawn; logs what the registry waits for when not.
    pub(crate) fn is_of_these_keys(&self, kept: &KeptKeys) -> bool {
        match self {
            Self::OfTheseKeys => return true,
            Self::OfAnother(other) => error!(
                security_alert = true,
                did = kept.did(),
                context_did = other.as_deref().unwrap_or("none"),
                "the VTA says that the context the registry asks has no DID whose keys may be \
                 used. That context is not known to have given the registry its keys, and is not \
                 the one of its DID. The registry holds its keys and does not use them, until the \
                 VTA releases them. Correct TR_VTA_CONTEXT_ID or TR_VTA_CREDENTIAL and restart, \
                 or record the DID on the context at the VTA"
            ),
            Self::Unknown(e) => error!(
                security_alert = true,
                did = kept.did(),
                "the VTA says that the context the registry asks has no DID whose keys may be \
                 used. Whether that context is the one of the registry's DID is not known yet \
                 ({e}). The registry holds its keys and does not use them, and asks again. Check at the VTA \
                 that TR_VTA_CONTEXT_ID names the context of the registry's DID"
            ),
        }
        false
    }
}
