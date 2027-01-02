//! did:scid version floors for the registry's admins that survive a restart.
//!
//! A did:scid identity is the bare DID; the `?src=` it is presented with is
//! only a locator. The resolver refuses a log older than one it has verified
//! for that identity, and checks an unknown source against the sources it
//! knows, but it keeps that record in memory. A log that has moved still names
//! its former host in its early entries, so after a restart that host could
//! serve the pre-move log, signed with a key the controller has since rotated
//! away, to an empty resolver. The rotated-out key of an admin would then sign
//! registry writes again.
//!
//! So the registry keeps the resolver's record of each admin's did:scid in a
//! file and seeds it back at boot:
//!
//! - [`ScidFloors::load`] reads the file before the verifier is built. A file
//!   that is there and cannot be read, or is not what this module writes, stops
//!   the registry: starting without the floors would accept the very logs they
//!   refuse. A missing one is the first start.
//! - [`ScidFloors::seed`] merges the stored records into the verifier's
//!   resolver before it verifies anything, with the sources of admin DIDs that
//!   are configured with `?src=`. A seeded version raises the floor and never
//!   lowers it.
//! - [`ScidFloors::persist`] hooks the resolver, so a newer version or a new
//!   source for an admin's did:scid is written as it is verified, and sweeps
//!   the resolver's records every [`SWEEP_INTERVAL`] for a change the hook
//!   missed.
//!
//! Only admins' identities are kept: their keys authorise the registry's
//! writes, and theirs are the only proofs the verifier resolves.
//! [`TaskHandler::authorize_write`](crate::trust_tasks::TaskHandler::authorize_write)
//! refuses an issuer that is not an admin before its proof is verified, on
//! every task that carries a proof. A capability's authority signs nothing:
//! an admin acts for it. A signer of any other kind whose proof reaches the
//! verifier needs its floor kept here as well. The file holds at most one
//! record per admin, each at most [`MAX_RECORD_BYTES`]. It is written whole,
//! through a new temporary file (mode 0600) and a rename.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use affinidi_tdk::did_resolver::DIDCacheClient;
use affinidi_tdk::did_resolver::network_resolvers::{ScidSourceRecord, ScidVersion};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// How often the writer re-reads the resolver's records and writes any admin
/// record that changed since it last wrote the file.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(300);

/// The largest serialised record stored or seeded. A record holds a DID, at
/// most a few sources and one version, so a genuine one is far smaller.
pub const MAX_RECORD_BYTES: usize = 4096;

/// The largest floor file read. Larger is refused like a corrupt file.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Records waiting to be written. The resolver's listener runs on the
/// resolving task and must not block, so it hands records over here and leaves
/// one to the next sweep when the writer is this far behind.
const PENDING_WRITES: usize = 256;

/// The file's content.
#[derive(Debug, Default, Serialize, Deserialize)]
struct FloorFile {
    records: Vec<ScidSourceRecord>,
}

/// The registry admins' did:scid version floors, kept in a file.
#[derive(Debug, Clone)]
pub struct ScidFloors {
    path: PathBuf,
    /// The admins' did:scid identities, as bare DIDs.
    admins: Arc<BTreeSet<String>>,
    /// The record stored for each admin, by bare DID, as read at load.
    stored: Arc<BTreeMap<String, ScidSourceRecord>>,
    /// The sources admin DIDs are configured with (`?src=`).
    configured: Arc<Vec<ScidSourceRecord>>,
}

impl ScidFloors {
    /// Reads the floors of the did:scid identities among `admin_dids` from the
    /// file at `path`.
    ///
    /// A file that does not exist reads as empty. A file that cannot be read,
    /// is larger than 1 MiB, is not valid or holds a record larger than
    /// [`MAX_RECORD_BYTES`] is an error: the registry must not start without
    /// the floors it kept. A stored record for an identity that is not an admin
    /// is skipped.
    pub fn load(path: impl Into<PathBuf>, admin_dids: &[String]) -> Result<Self, String> {
        let path = path.into();
        let admins: BTreeSet<String> = admin_dids
            .iter()
            .filter(|did| is_scid(did))
            .map(|did| bare(did).to_string())
            .collect();
        let configured = admin_dids
            .iter()
            .filter(|did| is_scid(did))
            .filter_map(|did| {
                configured_src(did).map(|src| ScidSourceRecord {
                    did: bare(did).to_string(),
                    sources: vec![src.to_string()],
                    version: None,
                })
            })
            .collect();
        let mut stored = BTreeMap::new();
        if !admins.is_empty() {
            for mut record in read_file(&path)? {
                if !is_scid(&record.did) || !admins.contains(bare(&record.did)) {
                    continue;
                }
                record.did = bare(&record.did).to_string();
                stored.insert(record.did.clone(), record);
            }
        }
        Ok(Self {
            path,
            admins: Arc::new(admins),
            stored: Arc::new(stored),
            configured: Arc::new(configured),
        })
    }

    /// The floor file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether any admin is a did:scid identity. With none, there is nothing
    /// to keep.
    pub fn is_empty(&self) -> bool {
        self.admins.is_empty()
    }

    /// Seeds the stored records, then the configured admin sources, into the
    /// resolver behind `client`. Returns how many stored records were seeded.
    pub fn seed(&self, client: &DIDCacheClient) -> usize {
        let book = client.scid_sources();
        let seeded = self
            .stored
            .values()
            .filter(|record| book.seed(record))
            .count();
        for record in self.configured.iter() {
            book.seed(record);
        }
        seeded
    }

    /// Hooks `client` so every change to the record of an admin's did:scid is
    /// written to the file, and sweeps the resolver's records every
    /// [`SWEEP_INTERVAL`] for a change not yet written: one the hook left to
    /// the sweep because the writer was behind, or one whose write failed. On
    /// `shutdown` the writer sweeps once more, writes what changed, and stops. Returns `None`, and hooks nothing, when no
    /// admin is a did:scid identity.
    pub fn persist(
        &self,
        client: &DIDCacheClient,
        shutdown: CancellationToken,
    ) -> Option<tokio::task::JoinHandle<()>> {
        self.persist_every(client, shutdown, SWEEP_INTERVAL)
    }

    fn persist_every(
        &self,
        client: &DIDCacheClient,
        shutdown: CancellationToken,
        sweep_interval: Duration,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if self.admins.is_empty() {
            return None;
        }
        let (tx, mut rx) = mpsc::channel::<ScidSourceRecord>(PENDING_WRITES);
        let admins = self.admins.clone();
        client
            .scid_sources()
            .set_listener(Arc::new(move |record: &ScidSourceRecord| {
                if admins.contains(bare(&record.did)) && tx.try_send(record.clone()).is_err() {
                    tracing::warn!(
                        "did:scid admin floor left to the next sweep: the writer is behind"
                    );
                }
            }));
        let client = client.clone();
        let admins = self.admins.clone();
        let path = self.path.clone();
        let mut kept: BTreeMap<String, ScidSourceRecord> = (*self.stored).clone();
        Some(tokio::spawn(async move {
            let mut unsaved = false;
            let mut sweep = tokio::time::interval(sweep_interval);
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            sweep.tick().await;
            loop {
                // On shutdown, take every record the resolver holds, so a
                // change still queued (or whose write failed) is written
                // before the process exits rather than lost with it.
                let (records, last) = tokio::select! {
                    _ = shutdown.cancelled() => (client.scid_sources().records(), true),
                    record = rx.recv() => match record {
                        Some(record) => (vec![record], false),
                        None => (client.scid_sources().records(), true),
                    },
                    _ = sweep.tick() => (client.scid_sources().records(), false),
                };
                for record in records {
                    let did = bare(&record.did).to_string();
                    if !admins.contains(&did) || kept.get(&did) == Some(&record) {
                        continue;
                    }
                    if record_size(&record) > MAX_RECORD_BYTES {
                        tracing::warn!("did:scid admin floor is too large to keep; not written");
                        continue;
                    }
                    kept.insert(did, record);
                    unsaved = true;
                }
                if unsaved {
                    let records: Vec<ScidSourceRecord> = kept.values().cloned().collect();
                    match write_file(&path, &records) {
                        Ok(()) => unsaved = false,
                        Err(e) if last => {
                            tracing::error!("did:scid admin floors not saved at shutdown: {e}")
                        }
                        Err(e) => tracing::warn!(
                            "did:scid admin floors not saved; retried at the next sweep: {e}"
                        ),
                    }
                }
                if last {
                    break;
                }
            }
        }))
    }
}

fn is_scid(did: &str) -> bool {
    did.starts_with("did:scid:")
}

/// The identity of a did:scid DID URL: the DID without its query or fragment.
fn bare(did: &str) -> &str {
    did.split(['?', '#']).next().unwrap_or(did)
}

/// The `src` a did:scid admin DID is configured with, if any.
fn configured_src(did: &str) -> Option<&str> {
    let (_, query) = did.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("src="))
        .filter(|src| !src.is_empty())
}

fn record_size(record: &ScidSourceRecord) -> usize {
    serde_json::to_vec(record).map_or(usize::MAX, |json| json.len())
}

/// The records in the file at `path`; none when there is no file, as on the first
/// start.
///
/// # Errors
/// The file cannot be read, or is not one that [`write_file`] wrote.
fn read_file(path: &Path) -> Result<Vec<ScidSourceRecord>, String> {
    let failed = |e: &dyn std::fmt::Display| {
        format!(
            "the did:scid admin floors ({}) cannot be used: {e}. They keep an old log of an \
             admin's DID from being accepted after a restart, so the registry does not start \
             without them. Restore the file from a backup; delete it only if you have checked \
             that each did:scid admin's DID resolves to its current version",
            path.display()
        )
    };
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(failed(&e)),
    };
    let mut text = String::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| failed(&e))?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(failed(&format!("larger than {MAX_FILE_BYTES} bytes")));
    }
    let file: FloorFile = serde_json::from_str(&text).map_err(|e| failed(&e))?;
    for record in &file.records {
        check(record).map_err(|e| failed(&e))?;
    }
    Ok(file.records)
}

/// Whether `record` is one the registry writes. One without a version is: its
/// sources are known, and no log of it was verified yet.
fn check(record: &ScidSourceRecord) -> Result<(), String> {
    if !is_scid(&record.did) {
        return Err("a record is not of a did:scid".to_string());
    }
    if record_size(record) > MAX_RECORD_BYTES {
        return Err(format!("a record is larger than {MAX_RECORD_BYTES} bytes"));
    }
    let fits = |version: &ScidVersion| {
        let number = version.id.split_once('-').map(|(number, _)| number);
        number == Some(version.number.to_string().as_str())
    };
    if !record.version.as_ref().is_none_or(fits) {
        return Err(format!(
            "the version of {} is not a number and its versionId",
            bare(&record.did)
        ));
    }
    Ok(())
}

fn write_file(path: &Path, records: &[ScidSourceRecord]) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(&FloorFile {
        records: records.to_vec(),
    })
    .map_err(|e| e.to_string())?;
    write_atomically(path, &json)
}

/// Write `content` to `path` through a new temporary file beside it (mode 0600)
/// and a rename, so a crash leaves the old file or the new one.
pub(crate) fn write_atomically(path: &Path, content: &[u8]) -> Result<(), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| format!("{} names no file", path.display()))?
        .to_string_lossy();
    let tmp = dir.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&tmp).and_then(|mut file| {
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;

    const ADMIN: &str = "did:scid:vh:1:QmAdminScid";
    const OTHER: &str = "did:scid:vh:1:QmOtherScid";

    fn record(did: &str, number: u32) -> ScidSourceRecord {
        ScidSourceRecord {
            did: did.to_string(),
            sources: vec!["admin.example.com".to_string()],
            version: Some(ScidVersion {
                number,
                id: format!("{number}-QmHash{number}"),
            }),
        }
    }

    async fn resolver() -> DIDCacheClient {
        DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("a resolver cache")
    }

    fn admins(dids: &[&str]) -> Vec<String> {
        dids.iter().map(|d| d.to_string()).collect()
    }

    async fn until_written(path: &Path, want: impl Fn(&[ScidSourceRecord]) -> bool) -> bool {
        for _ in 0..100 {
            if let Ok(records) = read_file(path)
                && want(&records)
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[test]
    fn a_missing_file_reads_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let floors = ScidFloors::load(dir.path().join("floors.json"), &admins(&[ADMIN])).unwrap();
        assert!(floors.stored.is_empty());
        assert!(!floors.is_empty());
    }

    #[test]
    fn a_file_the_registry_did_not_write_stops_the_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floors.json");
        let of = |record: String| format!(r#"{{"records":[{record}]}}"#);
        let version = |version: &str| {
            of(format!(
                r#"{{"did":"{ADMIN}","sources":[],"version":{version}}}"#
            ))
        };
        let long = "x".repeat(MAX_RECORD_BYTES);
        for (what, text) in [
            ("no JSON", "{ not json".to_string()),
            ("emptied", String::new()),
            ("no records", "{}".to_string()),
            ("null", "null".to_string()),
            ("records null", r#"{"records":null}"#.to_string()),
            ("another shape", r#"{"records":{}}"#.to_string()),
            ("an empty record", of("{}".to_string())),
            (
                "another method",
                of(r#"{"did":"did:key:z6Mk","sources":[]}"#.to_string()),
            ),
            ("no sources", of(format!(r#"{{"did":"{ADMIN}"}}"#))),
            ("a version of another shape", version("5")),
            ("half a version", version(r#"{"number":5}"#)),
            (
                "a negative version",
                version(r#"{"number":-1,"id":"-1-Qm"}"#),
            ),
            (
                "the id of another version",
                version(r#"{"number":5,"id":"6-Qm"}"#),
            ),
            (
                "an oversized record",
                of(format!(r#"{{"did":"{ADMIN}","sources":["{long}"]}}"#)),
            ),
            ("an oversized file", " ".repeat(MAX_FILE_BYTES as usize + 1)),
        ] {
            std::fs::write(&path, text).unwrap();
            let err = ScidFloors::load(&path, &admins(&[ADMIN])).expect_err(what);
            assert!(err.contains("Restore the file"), "{what}: {err}");
            assert!(err.contains("floors.json"), "{what}: {err}");
        }
    }

    /// As the registry writes it for an admin whose log it has not verified yet.
    #[test]
    fn a_record_without_a_version_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floors.json");
        let mut unverified = record(ADMIN, 1);
        unverified.version = None;
        write_file(&path, &[unverified.clone()]).unwrap();
        let floors = ScidFloors::load(&path, &admins(&[ADMIN])).unwrap();
        assert_eq!(floors.stored.get(ADMIN), Some(&unverified));
    }

    #[test]
    fn only_admins_records_are_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floors.json");
        write_file(&path, &[record(ADMIN, 7), record(OTHER, 9)]).unwrap();
        let floors = ScidFloors::load(&path, &admins(&[ADMIN])).unwrap();
        assert_eq!(floors.stored.keys().collect::<Vec<_>>(), vec![ADMIN]);
    }

    #[test]
    fn no_did_scid_admin_reads_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floors.json");
        std::fs::write(&path, "{ not json").unwrap();
        let floors = ScidFloors::load(&path, &admins(&["did:key:z6MkAdmin"])).unwrap();
        assert!(floors.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_written_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("floors.json");
        write_file(&path, &[record(ADMIN, 1)]).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[tokio::test]
    async fn the_configured_source_of_an_admin_is_seeded() {
        let dir = tempfile::tempdir().unwrap();
        let configured = format!("{ADMIN}?src=admin.example.com");
        let floors =
            ScidFloors::load(dir.path().join("floors.json"), &admins(&[&configured])).unwrap();
        let client = resolver().await;
        floors.seed(&client);
        assert_eq!(
            client.scid_sources().sources(ADMIN),
            vec!["admin.example.com".to_string()]
        );
    }

    #[tokio::test]
    async fn a_verified_admin_version_is_written_and_others_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floors.json");
        let floors = ScidFloors::load(&path, &admins(&[ADMIN])).unwrap();
        let client = resolver().await;
        let shutdown = CancellationToken::new();
        let writer = floors
            .persist_every(&client, shutdown.clone(), Duration::from_millis(20))
            .expect("a writer");
        // What the resolver records once it has verified version 7 of each log.
        client.scid_sources().seed(&record(ADMIN, 7));
        client.scid_sources().seed(&record(OTHER, 9));
        assert!(
            until_written(&path, |records| records.iter().any(
                |r| r.did == ADMIN && r.version.as_ref().map(|v| v.number) == Some(7)
            ))
            .await,
            "the admin's floor was not written"
        );
        assert!(read_file(&path).unwrap().iter().all(|r| r.did != OTHER));
        shutdown.cancel();
        writer.await.unwrap();
    }

    /// A change still unwritten when the registry shuts down is written
    /// before the writer stops: here the hook is replaced, so only the final
    /// sweep at shutdown can see it.
    #[tokio::test]
    async fn an_unwritten_change_is_written_at_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floors.json");
        let floors = ScidFloors::load(&path, &admins(&[ADMIN])).unwrap();
        let client = resolver().await;
        let shutdown = CancellationToken::new();
        let writer = floors
            .persist_every(&client, shutdown.clone(), Duration::from_secs(3600))
            .expect("a writer");
        client
            .scid_sources()
            .set_listener(Arc::new(|_: &ScidSourceRecord| {}));
        client.scid_sources().seed(&record(ADMIN, 8));
        assert!(read_file(&path).unwrap().is_empty());
        shutdown.cancel();
        writer.await.unwrap();
        assert!(
            read_file(&path)
                .unwrap()
                .iter()
                .any(|r| r.did == ADMIN && r.version.as_ref().map(|v| v.number) == Some(8))
        );
    }

    #[tokio::test]
    async fn a_new_source_reported_by_the_resolver_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floors.json");
        let floors = ScidFloors::load(&path, &admins(&[ADMIN])).unwrap();
        let client = resolver().await;
        let shutdown = CancellationToken::new();
        // A sweep far in the future: only the resolver's hook can write this.
        let writer = floors
            .persist_every(&client, shutdown.clone(), Duration::from_secs(3600))
            .expect("a writer");
        assert!(
            client
                .scid_sources()
                .add_source(&format!("{ADMIN}?src=moved.example.com"))
        );
        assert!(
            until_written(&path, |records| records.iter().any(
                |r| r.did == ADMIN && r.sources.iter().any(|s| s == "moved.example.com")
            ))
            .await,
            "the hook did not write the new source"
        );
        shutdown.cancel();
        writer.await.unwrap();
    }
}
