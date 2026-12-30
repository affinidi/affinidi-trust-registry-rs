//! What the registry remembers of its own DID document, in a file.
//!
//! Without it a restart would accept any version again, an old one included,
//! and would start on the configured document rather than on the one last read.

use std::io::Read;
use std::path::Path;

use affinidi_did_common::scid::same_reference;
use affinidi_tdk::did_common::Document;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::warn;

use super::mediators::Mediators;
use super::read::DocumentVersion;
use crate::trust_tasks::scid_floors::write_atomically;

/// The largest file read. Larger is refused like a corrupt one.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The file's content.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Record {
    /// The registry's DID, whose document this is.
    pub(super) did: String,
    /// The newest document whose version is proven.
    pub(super) newest: Option<Proven>,
    /// The mediators in use, written with the document that moved them.
    #[serde(default)]
    pub(super) mediators: Mediators,
}

/// A document of a proven version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Proven {
    pub(super) version: DocumentVersion,
    pub(super) document: Value,
}

impl Record {
    /// The record of `did` in the file at `path`; an empty one when there is
    /// none, or when the file is another DID's.
    ///
    /// # Errors
    /// The file cannot be read or is not valid. The registry must not start as
    /// if it had read no document: it would accept an old one.
    pub(super) fn load(path: &Path, did: &str) -> Result<Self, String> {
        let empty = Self {
            did: did.to_string(),
            newest: None,
            mediators: Mediators::default(),
        };
        let failed = |e: &dyn std::fmt::Display| {
            format!(
                "the record of this registry's DID document ({}) cannot be read: {e}. It keeps \
                 an old document from being accepted after a restart, so the registry does not \
                 start without it. Restore the file; delete it only if you know that the \
                 document published now is the current one",
                path.display()
            )
        };
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(empty),
            Err(e) => return Err(failed(&e)),
        };
        let mut text = String::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| failed(&e))?;
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err(failed(&format!("larger than {MAX_FILE_BYTES} bytes")));
        }
        let record: Self = serde_json::from_str(&text).map_err(|e| failed(&e))?;
        if !same_reference(&record.did, did) {
            warn!(
                recorded = %record.did,
                did,
                "the record of the DID document in {} is another DID's; it is replaced",
                path.display()
            );
            return Ok(empty);
        }
        if let Some(newest) = &record.newest {
            serde_json::from_value::<Document>(newest.document.clone()).map_err(|e| failed(&e))?;
        }
        Ok(Self {
            did: did.to_string(),
            ..record
        })
    }

    /// Write it to `path`, whole or not at all.
    pub(super) fn save(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        write_atomically(path, &json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:QmA:registry.example";

    #[test]
    fn a_record_is_read_back_and_a_damaged_one_stops_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("own.json");
        assert_eq!(Record::load(&path, DID).unwrap().newest, None);

        let record = Record {
            did: DID.to_string(),
            newest: Some(Proven {
                version: DocumentVersion {
                    number: 3,
                    id: "3-Qm".to_string(),
                },
                document: json!({ "id": DID }),
            }),
            mediators: Mediators::default(),
        };
        record.save(&path).unwrap();
        assert_eq!(Record::load(&path, DID).unwrap(), record);
        let other = Record::load(&path, "did:webvh:QmB:registry.example").unwrap();
        assert_eq!(other.newest, None, "another DID's says nothing");

        for damaged in ["", "{", r#"{"did":"x","newest":{"version":1}}"#] {
            std::fs::write(&path, damaged).unwrap();
            let err = Record::load(&path, DID).unwrap_err();
            assert!(err.contains("own.json"), "{err}");
        }
    }
}
