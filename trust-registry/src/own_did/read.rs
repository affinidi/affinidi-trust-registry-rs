//! Reading the registry's published DID document together with proof of which
//! version it is.
//!
//! A document says nothing of its age. Whoever controls the web host a DID is
//! published on, or a cache in front of it, can serve an earlier one whose
//! every signature is good, and which names what its controller has since moved
//! away from. So a version counts only when the DID method verifies it:
//!
//! - `did:webvh`: the entry's number in the verified log;
//! - `did:scid:vh:1`: the same log, found through the DID URL's `src`;
//! - any other method proves none.

use std::fmt;

use affinidi_tdk::did_resolver::DIDCacheClient;
use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;
use affinidi_tdk::did_resolver::network_resolvers::{ScidSourceRecord, ScidVersion};
use async_trait::async_trait;
use didwebvh_rs::DIDWebVHState;
use didwebvh_rs::log_entry::LogEntryMethods;
use didwebvh_rs::resolve::{HostPolicy, ResolveOptions};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::OnceCell;

/// A version of a DID document, as its verified log gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentVersion {
    /// Its number, one more with each version.
    pub number: u32,
    /// Its full `versionId`, which names the content and every version before.
    pub id: String,
}

/// The document read, and its version when the DID method proves one. Both come
/// from one read: two could give an older document the newer number.
#[derive(Debug, Clone, PartialEq)]
pub struct PublishedDocument {
    pub document: Value,
    pub version: Option<DocumentVersion>,
}

/// Why no document was read, or the one read is not to be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// It could not be read, or its history does not verify.
    Unavailable(String),
    /// It is a version before one already read.
    /// `read` is `None` when the resolver does not say which.
    Older { read: Option<u32>, newest: u32 },
    /// Its history does not contain the version already read.
    Forked { newest: String },
    /// The DID is deactivated. Known for a did:webvh only; a deactivated did:scid
    /// is [`Unavailable`](Self::Unavailable).
    Deactivated,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(reason) => f.write_str(reason),
            Self::Older {
                read: Some(read),
                newest,
            } => write!(
                f,
                "it is version {read}, and version {newest} was read before"
            ),
            Self::Older { read: None, newest } => {
                write!(
                    f,
                    "it is older than version {newest}, which was read before"
                )
            }
            Self::Forked { newest } => write!(
                f,
                "its history does not contain version {newest}, which was read before"
            ),
            Self::Deactivated => f.write_str("the DID is deactivated"),
        }
    }
}

/// Where the registry reads its own published DID document.
///
/// The default resolves the DID over the network. A host that publishes the DID
/// itself can pass its own
/// ([`own_document_source`](crate::TrustRegistryBuilder::own_document_source)).
#[async_trait]
pub trait DocumentSource: Send + Sync + 'static {
    /// The current document of `did`, not from a cache.
    ///
    /// `newest` is the newest version read before. A document that is older, or
    /// whose history does not contain `newest`, must be refused with
    /// [`ReadError::Older`] or [`ReadError::Forked`]. Give a `version` only when
    /// the document's history was verified.
    async fn read(
        &self,
        did: &str,
        newest: Option<&DocumentVersion>,
    ) -> Result<PublishedDocument, ReadError>;
}

/// The default [`DocumentSource`]: the network, public hosts only.
#[derive(Default)]
pub(super) struct Network {
    resolver: OnceCell<DIDCacheClient>,
}

#[async_trait]
impl DocumentSource for Network {
    async fn read(
        &self,
        did: &str,
        newest: Option<&DocumentVersion>,
    ) -> Result<PublishedDocument, ReadError> {
        if did.starts_with("did:webvh:") {
            return read_webvh(did, newest, HostPolicy::PublicOnly).await;
        }
        let unavailable = |e: &dyn fmt::Display| ReadError::Unavailable(e.to_string());
        let resolver = self
            .resolver
            .get_or_try_init(|| DIDCacheClient::new(DIDCacheConfigBuilder::default().build()))
            .await
            .map_err(|e| unavailable(&e))?;
        let scid = did.starts_with("did:scid:");
        if let Some(newest) = newest.filter(|_| scid) {
            // The resolver itself refuses a log before this version, or one
            // that does not contain it.
            resolver.scid_sources().seed(&ScidSourceRecord {
                did: did.to_string(),
                sources: Vec::new(),
                version: Some(ScidVersion {
                    number: newest.number,
                    id: newest.id.clone(),
                }),
            });
        }
        // Past the cache, which would answer with the document read last time.
        resolver.remove(did).await;
        let resolved = resolver.resolve(did).await.map_err(|e| {
            newest
                .filter(|_| scid)
                .and_then(|newest| scid_refusal(&e.to_string(), newest))
                .unwrap_or_else(|| unavailable(&e))
        })?;
        // This resolver reads nothing else, so the version is this document's.
        let version = scid
            .then(|| resolver.scid_sources().record(did)?.version)
            .flatten()
            .map(|v| DocumentVersion {
                number: v.number,
                id: v.id,
            });
        Ok(PublishedDocument {
            document: serde_json::to_value(&resolved.doc).map_err(|e| unavailable(&e))?,
            version,
        })
    }
}

/// What the resolver's error `e` for a did:scid means, when it is a refusal and
/// not a failure. The resolver has one kind of error for both, so its words tell
/// them apart; the tests hold them to the resolver in use. Words it does not know
/// are a failed read, whatever they are about.
///
/// A deactivated did:scid is not among them: the resolver says no more of it than
/// of a log that does not verify.
fn scid_refusal(e: &str, newest: &DocumentVersion) -> Option<ReadError> {
    if e.contains("the log is behind the version already verified for this SCID") {
        Some(ReadError::Older {
            read: None,
            newest: newest.number,
        })
    } else if e.contains("the log forks from the version already verified for this SCID") {
        Some(ReadError::Forked {
            newest: newest.id.clone(),
        })
    } else {
        None
    }
}

async fn read_webvh(
    did: &str,
    newest: Option<&DocumentVersion>,
    hosts: HostPolicy,
) -> Result<PublishedDocument, ReadError> {
    let unavailable = |e: &dyn fmt::Display| ReadError::Unavailable(e.to_string());
    let mut log = DIDWebVHState::default();
    let options = ResolveOptions::default().with_host_policy(hosts);
    let (document, metadata) = {
        let (entry, metadata) = log
            .resolve(did, options)
            .await
            .map_err(|e| unavailable(&e))?;
        (entry.get_did_document(), metadata)
    };
    let version = DocumentVersion {
        number: metadata.version_number,
        id: metadata.version_id,
    };
    if let Some(newest) = newest {
        if version.number < newest.number {
            return Err(ReadError::Older {
                read: Some(version.number),
                newest: newest.number,
            });
        }
        // Not only a higher number: a key that was once allowed to update the
        // DID can sign another continuation of an early version.
        let known = log
            .log_entries()
            .iter()
            .any(|entry| entry.log_entry.get_version_id() == newest.id);
        if !known {
            return Err(ReadError::Forked {
                newest: newest.id.clone(),
            });
        }
    }
    if metadata.deactivated {
        return Err(ReadError::Deactivated);
    }
    Ok(PublishedDocument {
        document: document.map_err(|e| unavailable(&e))?,
        version: Some(version),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use didwebvh_rs::parameters::Parameters;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    /// Append a version of `document` whose service is `service`.
    async fn publish(
        log: &mut DIDWebVHState,
        document: &Value,
        service: &str,
        key: &Secret,
    ) -> Value {
        let mut document = document.clone();
        document["service"] = json!([{
            "id": format!("{}#tsp", document["id"].as_str().unwrap()),
            "type": "TSPTransport",
            "serviceEndpoint": service,
        }]);
        let first = log.log_entries().is_empty();
        let params = Parameters {
            update_keys: first
                .then(|| Arc::new(vec![key.get_public_keymultibase().unwrap().into()])),
            ..Default::default()
        };
        let age = 60 - log.log_entries().len() as u64;
        let at = affinidi_time::now() - std::time::Duration::from_secs(age);
        log.create_log_entry(Some(at), &document, &params, key)
            .await
            .unwrap();
        let entry = &log.log_entries().last().unwrap().log_entry;
        entry.get_state().clone()
    }

    fn jsonl(log: &DIDWebVHState) -> String {
        log.log_entries()
            .iter()
            .map(|e| serde_json::to_string(&e.log_entry).unwrap() + "\n")
            .collect()
    }

    /// A log served over HTTP, and other states of it.
    struct Hosted {
        did: String,
        served: Arc<Mutex<String>>,
        one: String,
        two: String,
        forked: String,
        deactivated: String,
    }

    async fn host() -> Hosted {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut key = Secret::generate_ed25519(None, Some(&[7; 32]));
        let public = key.get_public_keymultibase().unwrap();
        key.id = format!("did:key:{public}#{public}");

        let start = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": format!("did:webvh:{{SCID}}:localhost%3A{port}:registry"),
        });
        let mut log = DIDWebVHState::default();
        let first = publish(&mut log, &start, "did:web:a.example", &key).await;
        let one = jsonl(&log);
        publish(&mut log, &first, "did:web:b.example", &key).await;
        let two = jsonl(&log);
        let one_entry = log.log_entries()[0].clone();
        log.deactivate(&key).await.unwrap();
        let deactivated = jsonl(&log);
        // Another continuation of version 1 by the same key, and longer.
        let mut fork = DIDWebVHState::default();
        fork.log_entries_mut().push(one_entry);
        let other = publish(&mut fork, &first, "did:web:x.example", &key).await;
        publish(&mut fork, &other, "did:web:y.example", &key).await;
        let forked = jsonl(&fork);

        let did = first["id"].as_str().unwrap().to_string();
        let served = Arc::new(Mutex::new(two.clone()));
        let answer = served.clone();
        let app = axum::Router::new().route(
            "/registry/did.jsonl",
            axum::routing::get(move || std::future::ready(answer.lock().unwrap().clone())),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Hosted {
            did,
            served,
            one,
            two,
            forked,
            deactivated,
        }
    }

    /// Read with the version it proves; cut back, forked or altered, refused.
    #[tokio::test]
    async fn a_webvh_document_is_read_only_as_a_continuation_of_the_newest_version() {
        let Hosted {
            did,
            served,
            one,
            two,
            forked,
            deactivated,
        } = host().await;
        let read = |newest: Option<DocumentVersion>| {
            let did = did.clone();
            async move { read_webvh(&did, newest.as_ref(), HostPolicy::AllowPrivate).await }
        };

        let current = read(None).await.unwrap();
        let newest = current.version.clone().unwrap();
        assert_eq!(newest.number, 2);
        assert!(current.document.to_string().contains("b.example"));
        assert_eq!(read(Some(newest.clone())).await.unwrap(), current);

        *served.lock().unwrap() = one;
        assert!(read(None).await.is_ok(), "it verifies by itself");
        assert_eq!(
            read(Some(newest.clone())).await,
            Err(ReadError::Older {
                read: Some(1),
                newest: 2
            })
        );

        *served.lock().unwrap() = forked;
        assert_eq!(read(None).await.unwrap().version.unwrap().number, 3);
        assert_eq!(
            read(Some(newest.clone())).await,
            Err(ReadError::Forked {
                newest: newest.id.clone()
            })
        );

        *served.lock().unwrap() = deactivated;
        assert_eq!(
            read(Some(newest.clone())).await,
            Err(ReadError::Deactivated)
        );

        *served.lock().unwrap() = two.replace("b.example", "z.example");
        assert!(matches!(
            read(Some(newest.clone())).await,
            Err(ReadError::Unavailable(_))
        ));

        *served.lock().unwrap() = two;
        assert!(
            read_webvh(&did, None, HostPolicy::PublicOnly)
                .await
                .is_err(),
            "a private host is refused"
        );
    }

    /// The same of the did:scid of such a log, which the resolver reads: its
    /// refusals are told from a host that does not answer.
    #[tokio::test]
    async fn a_refused_scid_document_is_not_reported_as_unavailable() {
        let hosted = host().await;
        let did = DIDWebVHState::convert_webvh_id_to_scid_id(&hosted.did);
        assert!(did.starts_with("did:scid:vh:1:"), "{did}");
        // A resolver for each read, as after a restart: only what the registry
        // remembers says what is newest.
        let read = |newest: Option<DocumentVersion>| {
            let did = did.clone();
            async move {
                use affinidi_tdk::did_resolver::network_resolvers::HostPolicy;
                let config =
                    DIDCacheConfigBuilder::default().with_host_policy(HostPolicy::AllowPrivate);
                let resolver = DIDCacheClient::new(config.build()).await.unwrap();
                let network = Network {
                    resolver: OnceCell::new_with(Some(resolver)),
                };
                network.read(&did, newest.as_ref()).await
            }
        };
        let newest = read(None).await.unwrap().version.expect("a version");
        assert_eq!(newest.number, 2);
        assert!(read(Some(newest.clone())).await.is_ok());

        *hosted.served.lock().unwrap() = hosted.one;
        assert_eq!(
            read(Some(newest.clone())).await,
            Err(ReadError::Older {
                read: None,
                newest: 2
            })
        );
        *hosted.served.lock().unwrap() = hosted.forked;
        assert_eq!(
            read(Some(newest.clone())).await,
            Err(ReadError::Forked {
                newest: newest.id.clone()
            })
        );
        *hosted.served.lock().unwrap() = hosted.deactivated;
        assert!(matches!(
            read(Some(newest.clone())).await,
            Err(ReadError::Unavailable(_))
        ));
        *hosted.served.lock().unwrap() = String::new();
        assert!(matches!(
            read(Some(newest)).await,
            Err(ReadError::Unavailable(_))
        ));
    }

    #[test]
    fn words_of_the_resolver_that_are_not_known_are_a_failed_read() {
        let newest = DocumentVersion {
            number: 2,
            id: "2-b".to_string(),
        };
        for unknown in [
            "",
            "refused",
            "the log was revoked",
            "did:scid:vh:1:QmA is deactivated",
            "it forks",
            "the log is behind",
        ] {
            assert_eq!(scid_refusal(unknown, &newest), None, "{unknown}");
        }
    }

    #[tokio::test]
    async fn a_method_without_a_history_proves_no_version() {
        let key = Secret::generate_ed25519(None, Some(&[1; 32]));
        let did = format!("did:key:{}", key.get_public_keymultibase().unwrap());
        let read = Network::default().read(&did, None).await.unwrap();
        assert_eq!(read.version, None);
        assert_eq!(read.document["id"], json!(did));
    }
}
