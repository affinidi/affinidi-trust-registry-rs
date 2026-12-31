//! Embedding the Trust Registry in a host application.
//!
//! The registry runs two ways from the same code:
//!
//! - **Standalone** — it owns the process. `server::start()` reads the
//!   environment, binds a socket and never returns.
//! - **Embedded** — a host application owns the process, and the registry is a
//!   component inside it: routes mounted on the host's existing axum server,
//!   records in a repository the host chose, and Trust Tasks fed in from a
//!   transport the host already speaks.
//!
//! [`TrustRegistry`] is the embedded form. Build one with
//! [`TrustRegistry::builder`], injecting whatever the host already has; leave
//! the rest and it defaults to what the standalone service uses.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use trust_registry::{TrustRegistry, configs::TrustRegistryConfig};
//! # use trust_registry::storage::adapters::local_storage::LocalStorage;
//! # use trust_registry::storage::repository::TrustRecordAdminRepository;
//! # async fn example(host_app: axum::Router) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
//!
//! let registry = TrustRegistry::builder(TrustRegistryConfig::embedded("/srv/app/registry"))
//!     .repository(repository)
//!     .build()
//!     .await?;
//!
//! // Mount into the host's own router — no CORS layer, no `/health`, both of
//! // which belong to the host.
//! let app = host_app.nest("/registry", registry.router());
//! # Ok(())
//! # }
//! ```
//!
//! A host that owns its own transport skips the router entirely and calls
//! [`TrustRegistry::task_handler`], feeding decoded documents straight in:
//!
//! ```no_run
//! # use trust_registry::TrustRegistry;
//! # use trust_tasks_rs::TrustTask;
//! # async fn example(registry: &TrustRegistry, doc: TrustTask<serde_json::Value>, sender: &str) {
//! let outcome = registry.task_handler().handle(doc, Some(sender)).await;
//! # }
//! ```
//!
//! ## What the registry never does to its host
//!
//! Nothing here touches process-global state. It does not read the environment
//! (see [`crate::configs`]), install a tracing subscriber, load a `.env` file,
//! or call `std::process::exit`. Only [`TrustRegistry::serve`] binds a socket,
//! and only when the host asks for it.

use std::sync::Arc;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::audit::audit_logger::{AUDIT_TARGET, BaseAuditLogger};
use crate::audit::bounded::BoundedAuditLogger;
use crate::audit::model::AuditLogger;
use crate::capabilities::{
    CapabilityDefinition, CapabilitySet, CapabilityStateStore, DispatcherHandle,
    FileCapabilityStore, import_state_file,
};
use crate::configs::QueryAccess;
use crate::configs::TrustRegistryConfig;
use crate::dedup::{MemoryMessageIdStore, MessageIdStore};
use crate::didcomm::listener::DidCommSource;
use crate::health::{RegistryHealth, WriteStatus};
use crate::held_keys::HeldKeys;
use crate::http::application_routes;
use crate::http::query_auth::QueryGate;
use crate::own_did::mediators::MediatorInUse;
use crate::own_did::read::DocumentSource;
use crate::own_did::{Follower, OwnDocument};
use crate::storage::repository::{TrustRecordAdminRepository, TrustRecordRepository};
use crate::trust_tasks::{ReplySigner, TaskHandler};
use crate::{BoxError, SharedData, server::ServerHandle};
use affinidi_did_common::posture::CryptoPosture;
use affinidi_tdk::messaging::protocols::mediator::acls::AccessListModeType;

/// A Trust Registry assembled but not yet serving.
///
/// Cheap to hold and cheap to clone the pieces out of. Everything a host needs
/// is reachable: [`router`](Self::router) for HTTP, [`task_handler`](Self::task_handler)
/// for its own transport, [`health`](Self::health) to fold into its own
/// health surface, and [`repository`](Self::repository) to read records
/// directly.
pub struct TrustRegistry {
    pub(crate) config: Arc<TrustRegistryConfig>,
    pub(crate) repository: Arc<dyn TrustRecordAdminRepository>,
    pub(crate) capabilities: Arc<CapabilitySet>,
    pub(crate) audit: Arc<BoundedAuditLogger>,
    pub(crate) health: Arc<RegistryHealth>,
    pub(crate) didcomm_source: DidCommSource,
    pub(crate) shutdown: CancellationToken,
    /// The one write-carrying Trust Task handler. Every binding and every
    /// [`task_handler`](Self::task_handler) call gets a clone, so they share
    /// its replay records and reply signer.
    pub(crate) tasks: TaskHandler,
    /// The one read-only Trust Task handler, shared the same way by the HTTP
    /// surface and [`query_task_handler`](Self::query_task_handler).
    pub(crate) query_tasks: TaskHandler,
    /// Who may ask the HTTP query routes; shared by every
    /// [`router`](Self::router), with its bearer-token key cache.
    pub(crate) query_gate: Arc<QueryGate>,
    /// The registry's private keys, which every connection of its own uses.
    pub(crate) held_keys: HeldKeys,
    /// The registry's DID document as published. `None` without a DID.
    pub(crate) own_document: Option<OwnDocument>,
    /// The mediators to receive at, for a registry that connects itself.
    pub(crate) mediators: Option<watch::Receiver<Vec<MediatorInUse>>>,
}

impl TrustRegistry {
    /// Start building a registry over `config`.
    pub fn builder(config: impl Into<Arc<TrustRegistryConfig>>) -> TrustRegistryBuilder {
        TrustRegistryBuilder {
            config: config.into(),
            repository: None,
            capabilities: None,
            capability_store: None,
            dedup: None,
            verifier: None,
            didcomm_source: None,
            shutdown: None,
            audit_logger: None,
            require_audit_sink: false,
            own_document_source: None,
        }
    }

    /// The registry's HTTP surface, ready to mount.
    ///
    /// Carries the TRQP endpoints (`POST /recognition`, `POST /authorization`),
    /// the Trust Tasks HTTPS binding (`POST /trust-tasks`) and
    /// `/.well-known/did.json`, relative to wherever the host nests it.
    ///
    /// Deliberately **not** included, because both belong to the host and
    /// applying our own would silently override or conflict with theirs:
    ///
    /// - a CORS layer — see [`crate::server`]'s standalone wiring for what the
    ///   service applies to itself;
    /// - `/health` — available separately as [`health_router`](Self::health_router),
    ///   or fold [`health`](Self::health) into the host's own endpoint;
    /// - `/livez` and `/readyz` — available separately as
    ///   [`probe_router`](Self::probe_router);
    /// - request time, concurrency and connection limits — a host exposing
    ///   these routes must bound requests itself, as [`crate::http::limits`]
    ///   does for the standalone service.
    ///
    /// The request body limit (`server_config.http_limits.max_body_bytes`) is
    /// applied to these routes, and the query routes are behind the gate
    /// `server_config.query_access` configures: open, closed, or a bearer JWT
    /// from a configured issuer. `/.well-known/did.json` is always open.
    ///
    /// Note `/.well-known/did.json` is only meaningful at the server root; a
    /// host nesting the registry under a prefix should serve the registry's DID
    /// document itself, or mount at the root.
    pub fn router(&self) -> axum::Router {
        application_routes(self.shared_data())
    }

    /// A standalone `GET /health` router, for a host that wants to expose the
    /// registry's health as its own endpoint rather than merging the state.
    /// The standalone service serves this same router. Each request refreshes
    /// the storage probe when the cached one has expired
    /// ([`RegistryHealth::report`]).
    pub fn health_router(&self) -> axum::Router {
        use axum::{Json, routing::get};

        let health = self.health.clone();
        axum::Router::new().route(
            "/health",
            get(move || {
                let health = health.clone();
                async move { Json(health.report().await) }
            }),
        )
    }

    /// Kubernetes-style probes, for a host or orchestrator that routes on
    /// them: `GET /livez` and `GET /readyz`. The standalone service serves
    /// this router beside [`health_router`](Self::health_router); it is a
    /// separate router so a host that already serves its own probes can
    /// leave it out rather than collide with it.
    ///
    /// - `/livez` answers `200 {"status":"ok"}` while the server answers and
    ///   checks nothing else, so no dependency failure gets a working process
    ///   restarted.
    /// - `/readyz` answers `200` while reads can be served and `503` while the
    ///   record store is unavailable ([`RegistryHealth::readiness`]).
    pub fn probe_router(&self) -> axum::Router {
        use axum::{Json, http::StatusCode, routing::get};

        let health = self.health.clone();
        axum::Router::new()
            .route(
                "/livez",
                get(|| async { Json(serde_json::json!({ "status": "ok" })) }),
            )
            .route(
                "/readyz",
                get(move || {
                    let health = health.clone();
                    async move {
                        let (ready, body) = health.readiness().await;
                        let code = if ready {
                            StatusCode::OK
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE
                        };
                        (code, Json(body))
                    }
                }),
            )
    }

    /// The full Trust Task handler: admin dispatcher, write ACL, proof
    /// verification and message-id dedup.
    ///
    /// This is the entrypoint for a host that owns its own transport. The host
    /// is responsible for authenticating the sender — only it knows how its
    /// transport does that — and passes it to
    /// [`handle`](crate::trust_tasks::TaskHandler::handle), which resolves the
    /// framework's parties against it exactly as the built-in bindings do. Pass
    /// `None` for `sender_did` on an unauthenticated caller; writes are then
    /// denied. An authenticated sender alone never authorises a write: the
    /// document must also carry a valid proof by the same DID.
    ///
    /// Every call returns a clone of the same handler, so documents fed in
    /// through any of them share one record of accepted identifiers.
    pub fn task_handler(&self) -> TaskHandler {
        self.tasks.clone()
    }

    /// Route a Trust Task that arrived over DIDComm on a socket the **host**
    /// owns ([`DidCommSource::HostDriven`]).
    ///
    /// `body` is the inbound message's body — the
    /// `trusttasks.org/binding/didcomm/0.1` envelope — and `sender_did` is the
    /// authcrypt-verified sender. Handles party resolution and the full apply
    /// path, and returns the document to pack and send back.
    ///
    /// `None` means the body was not a usable Trust Task document: there is no
    /// thread or issuer to address an error to, so drop it rather than reply.
    ///
    /// Whether to delete the message at the mediator once the answer is sent
    /// is [`leave_queued`](crate::trust_tasks::leave_queued), the rule the
    /// built-in listeners follow (R1.6): ack a final answer, and ack a
    /// retryable refusal (such as a proof whose issuer's DID did not resolve
    /// now) that was handed to the mediator for the sender, which then owns the
    /// retry; keep the
    /// message queued only when a retryable refusal could not be sent.
    pub async fn route_didcomm_envelope(
        &self,
        body: serde_json::Value,
        sender_did: &str,
    ) -> Option<Result<trust_tasks_rs::TrustTask<serde_json::Value>, trust_tasks_rs::ErrorResponse>>
    {
        crate::didcomm::handlers::trust_tasks::route_envelope_body(
            &self.tasks,
            body,
            Some(sender_did),
        )
        .await
    }

    /// A read-only Trust Task handler over the query dispatcher, with no dedup
    /// store — the shape the HTTP surface uses. For a host exposing queries to
    /// callers it does not authenticate. Writes offered to it are refused and
    /// audited. A clone of the handler the HTTP surface uses.
    pub fn query_task_handler(&self) -> TaskHandler {
        self.query_tasks.clone()
    }

    /// The live admin dispatcher handle.
    pub fn dispatcher(&self) -> DispatcherHandle {
        self.capabilities.dispatcher()
    }

    /// The live read-only dispatcher handle.
    pub fn query_dispatcher(&self) -> DispatcherHandle {
        self.capabilities.query_dispatcher()
    }

    /// The capability set, so a host can enable or disable capabilities.
    pub fn capabilities(&self) -> &Arc<CapabilitySet> {
        &self.capabilities
    }

    /// The record repository, for direct reads and writes that bypass the Trust
    /// Task layer.
    pub fn repository(&self) -> &Arc<dyn TrustRecordAdminRepository> {
        &self.repository
    }

    /// The configuration the registry was built with.
    pub fn config(&self) -> &Arc<TrustRegistryConfig> {
        &self.config
    }

    /// Shared health state, for folding into a host's own health endpoint.
    pub fn health(&self) -> &Arc<RegistryHealth> {
        &self.health
    }

    /// The registry's own DID document as it follows it, to look at, wait on or
    /// have read again. `None` for a registry without a DID.
    pub fn own_document(&self) -> Option<&OwnDocument> {
        self.own_document.as_ref()
    }

    /// The registry's private keys. The reply signer and the mediator connections
    /// the registry opened take up a change of them ([`HeldKeys::change`]) a
    /// moment later; [`HeldKeys::taken_up`] waits for that. The keys of a connection the host lends are the host's to
    /// change.
    pub fn held_keys(&self) -> &HeldKeys {
        &self.held_keys
    }

    /// The shutdown token every background task observes.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// State for the axum handlers.
    fn shared_data(&self) -> SharedData<dyn TrustRecordRepository> {
        SharedData {
            config: self.config.clone(),
            repository: self.repository.clone() as Arc<dyn TrustRecordRepository>,
            query_tasks: self.query_tasks.clone(),
            query_gate: self.query_gate.clone(),
            own_document: self.own_document.clone(),
        }
    }

    /// Run as a service: when REST is enabled, bind
    /// `config.server_config.listen_address`, apply the CORS layer and serve
    /// `/health`; start the DIDComm listener when
    /// `config.didcomm_config.is_enabled`. With REST disabled nothing is bound.
    ///
    /// This is what the standalone binary does. A host mounting
    /// [`router`](Self::router) into its own server must not call this — it
    /// would bind a second socket.
    pub async fn serve(self) -> Result<ServerHandle, BoxError> {
        crate::server::serve_registry(self).await
    }
}

/// The Trust Task handler every write-carrying binding shares: the admin
/// dispatcher, the admin ACL and authority map, proof verification, the one
/// record of accepted document identifiers, the capability set and the audit
/// logger.
fn write_task_handler(
    config: &TrustRegistryConfig,
    capabilities: &Arc<CapabilitySet>,
    verifier: &Arc<dyn trust_tasks_rs::DynProofVerifier>,
    dedup: &Arc<dyn MessageIdStore>,
    audit: &Arc<BoundedAuditLogger>,
    signer: Option<&ReplySigner>,
) -> TaskHandler {
    let admin_config = &config.didcomm_config.admin_config;
    let handler = TaskHandler::new(
        capabilities.dispatcher(),
        config.didcomm_config.profile_config.did.clone(),
        admin_config.admin_dids.clone(),
        verifier.clone(),
    )
    .with_admin_authorities(admin_config.admin_authorities.clone())
    .with_dedup(dedup.clone())
    .with_capabilities(capabilities.clone())
    .with_audit(audit.clone() as Arc<dyn AuditLogger>);
    #[cfg(feature = "vta")]
    let handler = handler.with_vta(config.didcomm_config.vta.clone());
    with_reply_signer(handler, signer)
}

/// The read-only Trust Task handler: the query dispatcher, no admins and no
/// dedup store.
fn query_task_handler(
    config: &TrustRegistryConfig,
    capabilities: &Arc<CapabilitySet>,
    verifier: &Arc<dyn trust_tasks_rs::DynProofVerifier>,
    audit: &Arc<BoundedAuditLogger>,
    signer: Option<&ReplySigner>,
) -> TaskHandler {
    let handler = TaskHandler::new(
        capabilities.query_dispatcher(),
        config.didcomm_config.profile_config.did.clone(),
        Vec::new(),
        verifier.clone(),
    )
    .with_capability_refresh(capabilities.clone())
    .with_audit(audit.clone() as Arc<dyn AuditLogger>);
    with_reply_signer(handler, signer)
}

/// `handler`, signing its replies with the registry's operational keys when it
/// has any.
fn with_reply_signer(handler: TaskHandler, signer: Option<&ReplySigner>) -> TaskHandler {
    match signer.filter(|signer| signer.holds_keys()) {
        Some(signer) => handler.with_reply_signer(signer.clone()),
        None => handler,
    }
}

/// Builder for [`TrustRegistry`].
///
/// Only [`repository`](Self::repository) is required — and only because there
/// is no safe default for where records live. Everything else falls back to
/// what the standalone service uses.
pub struct TrustRegistryBuilder {
    config: Arc<TrustRegistryConfig>,
    repository: Option<Arc<dyn TrustRecordAdminRepository>>,
    capabilities: Option<Vec<CapabilityDefinition>>,
    capability_store: Option<Box<dyn CapabilityStateStore>>,
    dedup: Option<Arc<dyn MessageIdStore>>,
    verifier: Option<Arc<dyn trust_tasks_rs::DynProofVerifier>>,
    didcomm_source: Option<DidCommSource>,
    shutdown: Option<CancellationToken>,
    audit_logger: Option<Arc<dyn AuditLogger>>,
    require_audit_sink: bool,
    own_document_source: Option<Arc<dyn DocumentSource>>,
}

impl TrustRegistryBuilder {
    /// Where trust records live. Required.
    ///
    /// Any [`TrustRecordAdminRepository`] works, including a host's own
    /// implementation over storage it already runs. To build one from
    /// `config.storage_config` instead, use
    /// [`crate::storage::factory::TrustStorageRepoFactory`].
    pub fn repository(mut self, repository: Arc<dyn TrustRecordAdminRepository>) -> Self {
        self.repository = Some(repository);
        self
    }

    /// The capabilities this registry can serve.
    ///
    /// Defaults to the same set the standalone service compiles in. Pass an
    /// empty vector to serve none, or add a host's own definitions. Capabilities
    /// are off until enabled regardless — this only decides what *can* be
    /// enabled.
    pub fn capabilities(mut self, capabilities: Vec<CapabilityDefinition>) -> Self {
        self.capabilities = Some(capabilities);
        self
    }

    /// Where capability enablement state is persisted.
    ///
    /// Defaults to the repository's shared store
    /// ([`TrustRecordAdminRepository::capability_store`]): with the Redis and
    /// DynamoDB backends the state lives beside the records, so every replica
    /// on them agrees on it. On the first start with an empty shared store, a
    /// state file at `config.server_config.capability_state_path()` is
    /// imported into it once ([`import_state_file`]). With a repository that
    /// has no shared store (CSV, in-memory, fjall, a host's own) the default
    /// is a [`FileCapabilityStore`] at that path, which must not be shared by
    /// several processes. A host that already has durable storage should pass
    /// its own, or
    /// [`MemoryCapabilityStore`](crate::capabilities::MemoryCapabilityStore)
    /// for an ephemeral registry.
    pub fn capability_store(mut self, store: Box<dyn CapabilityStateStore>) -> Self {
        self.capability_store = Some(store);
        self
    }

    /// The write-path message-id dedup store (R1.4).
    ///
    /// Defaults to the repository's own durable store
    /// ([`TrustRecordAdminRepository::message_id_store`]): the Redis, DynamoDB
    /// and fjall backends keep the record of accepted documents beside the
    /// records, so it survives a restart and is shared by replicas. With a
    /// repository that has none (CSV, in-memory, a host's own) the default is
    /// [`MemoryMessageIdStore`], which suppresses duplicates only while the
    /// process lives — a restart forgets them, so a redelivered mutation can
    /// be applied twice. Both are configured by
    /// `config.storage_config.message_id_config`. A host with durable storage
    /// of its own should pass its own implementation; that is the one
    /// injection point here that changes a correctness property rather than a
    /// convenience.
    pub fn dedup_store(mut self, dedup: Arc<dyn MessageIdStore>) -> Self {
        self.dedup = Some(dedup);
        self
    }

    /// The Data-Integrity proof verifier for write proofs.
    ///
    /// Defaults to [`crate::trust_tasks::build_verifier_for`], which is
    /// backed by the Affinidi DID-resolver cache, keeps the did:scid version
    /// floors of the registry's admins across a restart, and, if that cache
    /// cannot be built, verifies `did:key` issuers only while it retries in the
    /// background (reported on [`TrustRegistry::health`]). Pass a host's own
    /// to share a resolver cache it already maintains. The registry then loads
    /// no floor file: a host with did:scid admins keeps their floors on its
    /// own resolver cache, with [`crate::trust_tasks::ScidFloors`]. When the
    /// registry's own DID document is hybrid or post-quantum, a proof the host's
    /// verifier accepts must also meet that posture
    /// ([`crate::trust_tasks::proof::PostureVerifier`]).
    pub fn verifier(mut self, verifier: Arc<dyn trust_tasks_rs::DynProofVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Where the DIDComm connection comes from.
    ///
    /// Defaults to [`DidCommSource::Managed`] — the registry opens its own
    /// mediator connection, as the standalone service does. A host that already
    /// holds a connection for the registry's DID **must** change this: the
    /// mediator permits one websocket per DID, so a second one cannot be
    /// opened. Lend the connection with [`DidCommSource::SharedAtm`], or keep
    /// the receive loop and use [`DidCommSource::HostDriven`].
    ///
    /// Only consulted when `config.didcomm_config.is_enabled`.
    pub fn didcomm_source(mut self, source: DidCommSource) -> Self {
        self.didcomm_source = Some(source);
        self
    }

    /// The cancellation token background tasks observe.
    ///
    /// Defaults to a fresh token. A host should pass its own so the registry
    /// stops when the host does.
    pub fn shutdown(mut self, shutdown: CancellationToken) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    /// Where audit entries are recorded.
    ///
    /// Defaults to [`BaseAuditLogger`], which writes each entry to the
    /// `tracing` target [`AUDIT_TARGET`] at `INFO`, so the host's subscriber
    /// decides whether entries are kept. A host with its own audit store passes
    /// a logger that writes there. Either way the registry applies its bound on
    /// unproven refusals in front of it.
    pub fn audit_logger(mut self, audit_logger: Arc<dyn AuditLogger>) -> Self {
        self.audit_logger = Some(audit_logger);
        self
    }

    /// Refuse to build when audit entries would be lost.
    ///
    /// With the default [`BaseAuditLogger`], [`build`](Self::build) checks
    /// that the current `tracing` subscriber records the [`AUDIT_TARGET`]
    /// target at `INFO`. By default a failed check is reported (to the log and
    /// to stderr) and the registry is built anyway; with this set, `build`
    /// returns an error instead, so no write is ever accepted without an
    /// audit trail. Has no effect with a logger passed to
    /// [`audit_logger`](Self::audit_logger).
    pub fn require_audit_sink(mut self, require: bool) -> Self {
        self.require_audit_sink = require;
        self
    }

    /// Where the registry reads its own published DID document.
    ///
    /// Defaults to resolving its DID over the network, from public hosts only.
    /// A host that publishes the DID itself passes its own, and calls
    /// [`OwnDocument::refresh`] after publishing.
    ///
    /// With a connection the host drives, the registry does not follow the
    /// document to another mediator; the host does, told by
    /// [`OwnDocument::subscribe`].
    pub fn own_document_source(mut self, source: Arc<dyn DocumentSource>) -> Self {
        self.own_document_source = Some(source);
        self
    }

    /// Assemble the registry.
    ///
    /// Loads persisted capability state and composes the dispatchers, so an
    /// already-enabled capability is live before the first request, and builds
    /// the Trust Task handlers every binding shares. Binds no socket and starts
    /// no listener. Starts background tasks that end with the shutdown token:
    /// the audit flusher, the re-read of the registry's own DID document
    /// ([`own_did`](crate::own_did), when it has a DID), the re-read
    /// of a shared capability state ([`CapabilitySet::spawn_refresher`];
    /// [`ServerHandle::join`](crate::server::ServerHandle::join) awaits it, a host that does not serve calls
    /// [`CapabilitySet::join_refresher`] after cancelling the token), and,
    /// if the DID resolver could not be built, its retry.
    pub async fn build(self) -> Result<TrustRegistry, BoxError> {
        // One signer for every surface and for the verifier, so a change to
        // the registry's DID document reaches them all at once.
        let signer = ReplySigner::for_config(&self.config);
        if let Some(minimum) = self.config.server_config.min_crypto_posture
            && minimum > CryptoPosture::Classical
            && signer.is_none()
        {
            // It would hold nobody to anything, unnoticed.
            return Err(format!(
                "the minimum cryptographic posture is {minimum} (TR_MIN_CRYPTO_POSTURE), but the \
                 registry has no DID, and so verifies each proof as it is: give it a DID, or \
                 leave the minimum unset"
            )
            .into());
        }
        // Without a DID there is no signer, and no reply to sign.
        if let Some(signer) = &signer
            && signer.holds_keys()
        {
            signer.log_keys();
        } else if signer.is_some() {
            warn!(
                "the registry profile carries no key that signs a Data Integrity proof \
                 (Ed25519, P-256 or ML-DSA) for {}: replies will go out unsigned, and a \
                 requester that checks proofs will not accept them",
                self.config.didcomm_config.profile_config.did
            );
        }
        let repository = self.repository.ok_or_else(|| {
            BoxError::from(
                "TrustRegistryBuilder needs a repository: call `.repository(...)`, or build one \
                 from the config with `storage::factory::TrustStorageRepoFactory`",
            )
        })?;

        // Before anything is spawned, so a bad bearer-token setting stops the
        // build without leaving background tasks behind.
        let query_access = &self.config.server_config.query_access;
        if self.config.didcomm_config.is_enabled
            && self.config.didcomm_config.acl_mode == AccessListModeType::ExplicitAllow
            && self.config.didcomm_config.transport_flags.rest
            && *query_access == QueryAccess::Public
        {
            // Only a host building the config itself gets here: the
            // environment loader derives both from the same `ACL_MODE`. Not
            // an error: `ExplicitAllow` is the messaging SDK's default, so a
            // host that turns DIDComm on lands here without choosing it.
            warn!(
                "the registry is private over DIDComm (ACL_MODE ExplicitAllow) but answers \
                 REST queries for anyone: set `server_config.query_access` to \
                 `QueryAccess::Refused` or `QueryAccess::BearerJwt` to keep them private"
            );
        }
        let query_gate = if self.config.didcomm_config.transport_flags.rest
            || *query_access == QueryAccess::Public
        {
            QueryGate::new(query_access).await?
        } else {
            // REST is not served (`ENABLE_REST=false`): nothing to warn about
            // or fetch keys for. Should a host mount the routes anyway, a
            // private registry refuses them.
            QueryGate::Closed
        };
        let query_gate = Arc::new(query_gate);

        let available = self
            .capabilities
            .map(Ok)
            .unwrap_or_else(|| default_capabilities(repository.clone()))?;

        let local_state =
            FileCapabilityStore::new(self.config.server_config.capability_state_path());
        let store: Box<dyn CapabilityStateStore> = match self.capability_store {
            Some(store) => store,
            None => match repository.capability_store().await.map_err(|e| {
                BoxError::from(format!(
                    "the shared capability state could not be opened: {e}"
                ))
            })? {
                Some(shared) => {
                    // First start on a shared backend: carry over what this
                    // registry enabled in its own file, once.
                    import_state_file(shared.as_ref(), &local_state)
                        .await
                        .map_err(|e| {
                            BoxError::from(format!(
                                "the capability state file could not be imported into the \
                                 shared record backend: {e}"
                            ))
                        })?;
                    info!(
                        "Capability enablement is kept in the record backend, shared by every \
                         replica on it"
                    );
                    shared
                }
                None => Box::new(local_state),
            },
        };

        // One set owns the live dispatchers every transport reads through, so
        // enabling a capability takes effect everywhere without a restart.
        let base_repository = repository.clone();
        let query_repository = repository.clone();
        let capabilities = CapabilitySet::new(
            available,
            store,
            Box::new(move || crate::trust_tasks::build_dispatcher(base_repository.clone())),
            Box::new(move || crate::trust_tasks::build_query_dispatcher(query_repository.clone())),
        )
        .await
        .map_err(BoxError::from)?;

        let shutdown = self.shutdown.unwrap_or_default();
        // Over a shared store, the dispatcher handles converge on other
        // replicas' changes within the interval; tasks re-read it first.
        capabilities.spawn_refresher(
            self.config.server_config.capability_refresh_interval,
            shutdown.clone(),
        );
        let didcomm_source = self.didcomm_source.unwrap_or_default();
        let health = Arc::new(RegistryHealth::with_write_status(
            match (self.config.didcomm_config.is_enabled, &didcomm_source) {
                (false, _) => WriteStatus::Disabled,
                // The host owns the socket; only it can say whether it works.
                (true, DidCommSource::HostDriven) => WriteStatus::Unknown,
                (true, _) => WriteStatus::Starting,
            },
        ));
        health.attach_storage(repository.clone() as Arc<dyn TrustRecordRepository>);
        if let Some(signer) = &signer {
            health.attach_reply_signer(signer.clone());
        }
        let held_keys = held_keys(&self.config.didcomm_config);
        #[cfg(feature = "vta")]
        if held_keys.withdrawn()
            && let Some(signer) = &signer
        {
            signer.withdraw();
            use crate::health::KeysRefused;
            let keys = self.config.didcomm_config.vta_keys.as_ref();
            let halted = keys.is_some_and(|keys| keys.now().is_halted());
            health.set_keys_refused(Some(match halted {
                true => KeysRefused::Undecided,
                false => KeysRefused::Withdrawn,
            }));
        }
        // Before the verifier, which holds callers to the document's posture.
        let follower = signer
            .clone()
            .map(|signer| {
                Follower::open(
                    &self.config,
                    signer,
                    held_keys.clone(),
                    self.own_document_source,
                    health.clone(),
                    self.config.didcomm_config.is_enabled
                        && matches!(didcomm_source, DidCommSource::Managed),
                )
            })
            .transpose()
            .map_err(BoxError::from)?;

        let verifier = match self.verifier {
            Some(v) => match &signer {
                Some(signer) => {
                    crate::trust_tasks::proof::hold_to_posture(v, signer.clone(), &shutdown).await
                }
                None => v,
            },
            None => {
                // An admin's did:scid version floor must outlive a restart, or
                // its former host could serve the log from before a key
                // rotation. A floor file that cannot be read stops the start.
                let floors = crate::trust_tasks::ScidFloors::load(
                    self.config.server_config.scid_floor_state_path(),
                    &self.config.didcomm_config.admin_config.admin_dids,
                )
                .map_err(BoxError::from)?;
                crate::trust_tasks::build_verifier_for(
                    &health,
                    &shutdown,
                    Some(floors),
                    signer.clone(),
                )
                .await
            }
        };

        let message_id_config = self.config.storage_config.message_id_config;
        message_id_config.validate().map_err(BoxError::from)?;
        let dedup = match self.dedup {
            Some(dedup) => dedup,
            None => match repository
                .message_id_store(&message_id_config)
                .await
                .map_err(|e| {
                    BoxError::from(format!(
                        "the record of accepted document identifiers could not be opened: {e}"
                    ))
                })? {
                Some(durable) => {
                    info!("Message-id dedup uses the record backend's durable store");
                    durable
                }
                None => {
                    if self.config.didcomm_config.is_enabled {
                        warn!(
                            "Message-id dedup is in-memory (the record backend has no durable \
                             store): duplicate writes are suppressed while this process lives, \
                             but a restart forgets them and a redelivery could re-apply. Use \
                             the Redis, DynamoDB or fjall backend, or pass a durable store with \
                             `TrustRegistryBuilder::dedup_store`."
                        );
                    }
                    Arc::new(MemoryMessageIdStore::from_config(message_id_config))
                }
            },
        };

        let audit_sink = match self.audit_logger {
            Some(audit_logger) => audit_logger,
            None => {
                if !BaseAuditLogger::sink_enabled() {
                    let message = format!(
                        "audit entries are written to the tracing target `{AUDIT_TARGET}` at \
                         INFO, which the current subscriber does not record: writes would leave \
                         no audit trail. Enable that target, or pass a logger with \
                         `TrustRegistryBuilder::audit_logger`."
                    );
                    if self.require_audit_sink {
                        return Err(BoxError::from(message));
                    }
                    // The subscriber that drops audit entries may drop this
                    // too, or there may be none.
                    eprintln!("trust-registry: {message}");
                    error!("{message}");
                }
                Arc::new(BaseAuditLogger::new(
                    self.config.didcomm_config.admin_config.audit_config.clone(),
                ))
            }
        };
        // One logger for every surface. Its bound on unproven refusals keeps a
        // separate budget for unauthenticated callers and for each
        // transport-authenticated sender, so no one source can use up the
        // entries another's refusals need. Its count of suppressed entries is
        // flushed every window and at shutdown.
        let audit = Arc::new(BoundedAuditLogger::new(audit_sink));
        audit.spawn_flusher(shutdown.clone());

        // Follows the published document from now on, in the background. A
        // registry with no signing key too: its document sets its posture.
        let mediators = follower.as_ref().and_then(Follower::mediators);
        let own_document = follower.map(|follower| {
            let own_document = follower.own_document();
            follower.spawn(shutdown.clone());
            own_document
        });
        #[cfg(feature = "vta")]
        if let Some(own_document) = &own_document
            && self.config.didcomm_config.fetches_keys()
            && let (Some(signer), Some(vta), Some(vta_keys)) = (
                &signer,
                &self.config.didcomm_config.vta,
                &self.config.didcomm_config.vta_keys,
            )
        {
            crate::key_fetch::KeyFetch::new(
                held_keys.clone(),
                signer.clone(),
                own_document.clone(),
                vta.clone(),
                vta_keys.clone(),
                health.clone(),
                vta_keys.now(),
                vta_keys.fresh(),
            )
            .spawn(shutdown.clone());
        }

        let tasks = write_task_handler(
            &self.config,
            &capabilities,
            &verifier,
            &dedup,
            &audit,
            signer.as_ref(),
        );
        #[cfg(feature = "vta")]
        let tasks = tasks.with_own_document(own_document.clone());
        let query_tasks = query_task_handler(
            &self.config,
            &capabilities,
            &verifier,
            &audit,
            signer.as_ref(),
        );

        Ok(TrustRegistry {
            audit,
            shutdown,
            health,
            config: self.config,
            repository,
            capabilities,
            didcomm_source,
            tasks,
            query_tasks,
            query_gate,
            held_keys,
            own_document,
            mediators,
        })
    }
}

/// The keys to start with: those of the profile, or, when the VTA gave them, with
/// the state it gave each.
fn held_keys(config: &crate::configs::DidcommConfig) -> HeldKeys {
    #[cfg(feature = "vta")]
    if config.fetches_keys()
        && let Some(keys) = &config.vta_keys
    {
        if !config.profile_config.secrets.is_empty() {
            warn!("the profile has private keys besides those the VTA gave; they are not used");
        }
        let keys = keys.now();
        if keys.is_stopped() {
            return HeldKeys::after_withdrawal(keys.held());
        }
        return HeldKeys::with_states(keys.held());
    }
    HeldKeys::new(&config.profile_config.secrets)
}

/// The capabilities the standalone service compiles in.
fn default_capabilities(
    repository: Arc<dyn TrustRecordAdminRepository>,
) -> Result<Vec<CapabilityDefinition>, BoxError> {
    Ok(vec![
        crate::capabilities::git_trust::definition(repository).map_err(BoxError::from)?,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::MemoryCapabilityStore;
    use crate::storage::adapters::local_storage::LocalStorage;

    async fn registry() -> TrustRegistry {
        let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
        TrustRegistry::builder(TrustRegistryConfig::embedded("/tmp/tr-embed-test"))
            .repository(repository)
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .build()
            .await
            .expect("builds")
    }

    /// A repository is the one thing with no safe default, so the error must
    /// say what to do rather than panic or pick a store.
    #[tokio::test]
    async fn build_without_a_repository_explains_itself() {
        let result = TrustRegistry::builder(TrustRegistryConfig::embedded("/tmp/tr-embed-test"))
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .build()
            .await;
        let err = match result {
            Ok(_) => panic!("a repository is required"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("repository"),
            "unhelpful error: {err}"
        );
    }

    /// An embedded registry must not write capability state into whatever
    /// directory the host happens to run from.
    #[tokio::test]
    async fn capability_store_is_injectable() {
        let _registry = registry().await;
        // The injected memory store was used, so nothing touched the path the
        // config names.
        assert!(!std::path::Path::new("/tmp/tr-embed-test/capabilities.json").exists());
    }

    /// Default must stay `Managed`, or a standalone build would silently stop
    /// opening its own mediator connection.
    #[tokio::test]
    async fn didcomm_source_defaults_to_managed() {
        let registry = registry().await;
        assert!(matches!(registry.didcomm_source, DidCommSource::Managed));
    }

    /// `HostDriven` is the escape hatch for a host that already holds the one
    /// websocket the mediator allows for this DID; it must survive to the
    /// service layer, which is what decides not to start a listener.
    #[tokio::test]
    async fn host_driven_source_reaches_the_service_layer() {
        let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
        let registry = TrustRegistry::builder(TrustRegistryConfig::embedded("/tmp/tr-embed-test"))
            .repository(repository)
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .didcomm_source(DidCommSource::HostDriven)
            .build()
            .await
            .expect("builds");

        assert!(matches!(registry.didcomm_source, DidCommSource::HostDriven));
    }

    /// A host driving its own socket gets the same envelope contract the
    /// DIDComm binding uses — including dropping (not replying to) a body that
    /// is not a Trust Task document at all.
    #[tokio::test]
    async fn route_didcomm_envelope_drops_an_unusable_body() {
        let registry = registry().await;
        let outcome = registry
            .route_didcomm_envelope(
                // Raw JSON: a body that is not a Trust Task document at all.
                serde_json::json!({"not": "a trust task"}),
                "did:example:peer",
            )
            .await;
        assert!(
            outcome.is_none(),
            "an undecodable body has no thread or issuer to address an error to"
        );
    }

    #[tokio::test]
    async fn host_supplied_shutdown_token_is_used() {
        let token = CancellationToken::new();
        let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
        let registry = TrustRegistry::builder(TrustRegistryConfig::embedded("/tmp/tr-embed-test"))
            .repository(repository)
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .shutdown(token.clone())
            .build()
            .await
            .expect("builds");

        assert!(!registry.shutdown_token().is_cancelled());
        token.cancel();
        assert!(
            registry.shutdown_token().is_cancelled(),
            "the registry must observe the host's token, not one of its own"
        );
    }

    /// The mountable router applies the body limit, and answers an oversized
    /// body `413` in each route's own error shape rather than as a malformed
    /// request.
    #[tokio::test]
    async fn mountable_router_answers_an_oversized_body_413() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let registry = registry().await;
        let max = crate::http::limits::DEFAULT_MAX_BODY_BYTES;
        let oversized = format!("{{\"pad\":\"{}\"}}", "x".repeat(max));

        for (path, expect_code) in [
            ("/recognition", serde_json::json!(413)),
            ("/authorization", serde_json::json!(413)),
            ("/trust-tasks", serde_json::json!("malformedRequest")),
        ] {
            let response = registry
                .router()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .body(Body::from(oversized.clone()))
                        .expect("request"),
                )
                .await
                .expect("router responds");
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
            assert_eq!(body["code"], expect_code, "{path}");
        }
    }

    /// The mountable router must not carry `/health` — the host owns that path,
    /// and silently claiming it would collide with the host's own endpoint.
    #[tokio::test]
    async fn mountable_router_excludes_health() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let registry = registry().await;

        let response = registry
            .router()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // ...but the dedicated health router does serve it.
        let response = registry
            .health_router()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("health router responds");
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// The registry's routes must work under whatever prefix the host picks.
    ///
    /// Asserts a **200**, not merely "not 404": the TRQP recognition handler
    /// answers a missing record with 404 too, so an unmounted route and an
    /// empty store are indistinguishable. Seeding the record the query asks for
    /// is what makes the assertion about routing.
    #[tokio::test]
    async fn router_mounts_under_a_host_prefix() {
        use crate::domain::*;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
        repository
            .create(
                TrustRecordBuilder::new()
                    .entity_id(EntityId::new("did:example:entity"))
                    .authority_id(AuthorityId::new("did:example:authority"))
                    .action(Action::new("issue"))
                    .resource(Resource::new("vc"))
                    .recognized(true)
                    .authorized(true)
                    .record_type(RecordType::Recognition)
                    .build()
                    .expect("valid record"),
            )
            .await
            .expect("seeded");

        let registry = TrustRegistry::builder(TrustRegistryConfig::embedded("/tmp/tr-embed-test"))
            .repository(repository)
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .build()
            .await
            .expect("builds");

        let app = axum::Router::new().nest("/registry", registry.router());

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/registry/recognition")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "entity_id": "did:example:entity",
                            "authority_id": "did:example:authority",
                            "action": "issue",
                            "resource": "vc",
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("nested router responds");

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "recognition route should answer at the host's chosen prefix"
        );
    }

    #[tokio::test]
    async fn build_can_refuse_when_audit_entries_would_be_lost() {
        let _guard = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::default());
        let builder = || {
            let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
            TrustRegistry::builder(TrustRegistryConfig::embedded("/tmp/tr-embed-test"))
                .repository(repository)
                .capability_store(Box::new(MemoryCapabilityStore::default()))
        };

        let Err(error) = builder().require_audit_sink(true).build().await else {
            panic!("no subscriber records the audit target, so build must refuse");
        };
        assert!(error.to_string().contains(AUDIT_TARGET), "{error}");

        builder()
            .build()
            .await
            .expect("without the flag the gap is reported, not fatal");

        builder()
            .require_audit_sink(true)
            .audit_logger(Arc::new(BaseAuditLogger::new(Default::default())))
            .build()
            .await
            .expect("a host-provided logger is the host's responsibility");
    }

    /// Only a registry with a DID can lack the key that signs its replies. One
    /// without, such as a REST-only registry, signs none by design.
    #[tokio::test]
    async fn only_a_registry_with_a_did_warns_that_it_has_no_signing_key() {
        #[derive(Clone, Default)]
        struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // With one subscriber, tracing asks the thread that first reaches a log
        // line whether to keep it, and another test's thread says no for all.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        for (did, warns) in [("", false), ("did:example:registry", true)] {
            let log = Log::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .with_writer(move || writer.clone())
                .finish();
            let _guard = tracing::subscriber::set_default(subscriber);

            let mut config = TrustRegistryConfig::embedded("/tmp/tr-embed-test");
            if !did.is_empty() {
                config.didcomm_config.profile_config.did = did.to_string();
                // This DID does not resolve, so its document is given.
                config.didcomm_config.did_document = Some(serde_json::json!({ "id": did }));
            }
            let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
            TrustRegistry::builder(config)
                .repository(repository)
                .capability_store(Box::new(MemoryCapabilityStore::default()))
                .build()
                .await
                .expect("it builds");
            let lines = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            assert_eq!(
                lines.contains("carries no key that signs"),
                warns,
                "{lines}"
            );
        }
    }

    /// An Ed25519 `did:key` whose secret id is its own verification method.
    fn did_key(seed: u8) -> (affinidi_tdk::secrets_resolver::secrets::Secret, String) {
        use affinidi_tdk::secrets_resolver::secrets::Secret;
        let throwaway = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let public = throwaway.get_public_keymultibase().expect("multikey");
        let vm = format!("did:key:{public}#{public}");
        let mut secret = Secret::generate_ed25519(Some(&vm), Some(&[seed; 32]));
        secret.id = vm;
        (secret, format!("did:key:{public}"))
    }

    /// Every `task_handler()` is the same handler, so a signed
    /// `registry/record/query` delivered twice is answered from the replay
    /// record the second time, not executed again. Before, each call built a
    /// handler with an empty record of its own, so the redelivery re-ran.
    // `deprecated`: the superseded 0.1 query, as the test always sent.
    #[allow(deprecated)]
    #[tokio::test]
    async fn task_handlers_share_one_query_replay_record() {
        use crate::domain::*;
        use crate::storage::repository::TrustRecordQuery;
        use crate::trust_tasks::payloads::{RecordQueryRequest, RecordQueryResponse};
        use trust_tasks_proof::affinidi::{SignOptions, sign_trust_task};
        use trust_tasks_rs::Payload as _;

        const ME: &str = "did:example:registry";
        let (key, admin) = did_key(7);
        let mut config = TrustRegistryConfig::embedded("/tmp/tr-embed-test");
        config.didcomm_config.profile_config.did = ME.to_string();
        // This DID does not resolve, so its document is given.
        config.didcomm_config.did_document = Some(serde_json::json!({ "id": ME }));
        config.didcomm_config.admin_config.admin_dids = vec![admin.clone()];

        let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
        let record = TrustRecordBuilder::new()
            .entity_id(EntityId::new("did:example:member"))
            .authority_id(AuthorityId::new(&admin))
            .action(Action::new("issue"))
            .resource(Resource::new("vc"))
            .recognized(true)
            .authorized(true)
            .record_type(RecordType::Authorization)
            .build()
            .expect("valid record");
        repository.create(record).await.expect("seeded");

        let registry = TrustRegistry::builder(config)
            .repository(repository.clone())
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .verifier(trust_tasks_rs::erase_verifier(
                trust_tasks_proof::affinidi::Verifier::for_did_key(),
            ))
            .build()
            .await
            .expect("builds");

        let query: RecordQueryRequest = RecordQueryRequest::builder()
            .authority_id(Some(admin.clone()))
            .try_into()
            .expect("valid query");
        let mut unsigned = trust_tasks_rs::TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            RecordQueryRequest::type_uri(),
            query,
        );
        unsigned.issuer = Some(admin.clone());
        unsigned.recipient = Some(ME.to_string());
        unsigned.issued_at = Some(trust_tasks_rs::issued_at_now());
        let signed = sign_trust_task(
            &serde_json::to_value(&unsigned).expect("serialises"),
            &key,
            SignOptions::new().with_proof_purpose(crate::trust_tasks::proof::WRITE_PROOF_PURPOSE),
        )
        .await
        .expect("signs");
        let doc: trust_tasks_rs::TrustTask<serde_json::Value> =
            serde_json::from_value(signed).expect("parses");
        let records = |response: trust_tasks_rs::TrustTask<serde_json::Value>| {
            serde_json::from_value::<RecordQueryResponse>(response.payload)
                .ok()
                .map(|answer| answer.records.len())
        };

        let first = registry
            .task_handler()
            .handle(doc.clone(), Some(&admin))
            .await
            .expect("answered");
        assert_eq!(records(first), Some(1));

        // Change what a re-execution would find, then redeliver.
        repository
            .delete(TrustRecordQuery::new(
                EntityId::new("did:example:member"),
                AuthorityId::new(&admin),
                Action::new("issue"),
                Resource::new("vc"),
            ))
            .await
            .expect("deleted");

        let second = registry
            .task_handler()
            .handle(doc, Some(&admin))
            .await
            .expect("answered");
        assert_eq!(
            records(second),
            Some(1),
            "the redelivered query must be replayed from the shared record"
        );
    }

    /// A registry built with a hybrid DID document signs what its HTTP binding
    /// sends with both algorithms, errors included; one with the same keys and
    /// no posture signs with its Ed25519 key alone.
    #[tokio::test]
    async fn a_hybrid_document_reaches_every_surface() {
        use crate::trust_tasks::own_document::fixtures::{document_json, ed25519, ml_dsa_65};
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt as _;
        use trust_tasks_proof::affinidi::Verifier;

        // `.example` never resolves, so the configured document stays in use.
        let me = "did:web:registry.example";
        let (classical, ml_dsa) = (ed25519(me, "a", 1), ml_dsa_65(me, "b", 2));
        for (posture, expected) in [
            (Some("hybrid"), &["eddsa-jcs-2022", "mldsa65-jcs-2024"][..]),
            (None, &["eddsa-jcs-2022"][..]),
        ] {
            let mut config = TrustRegistryConfig::embedded("/tmp/tr-embed-test");
            let didcomm = &mut config.didcomm_config;
            didcomm.profile_config.did = me.to_string();
            didcomm.profile_config.secrets = vec![classical.clone(), ml_dsa.clone()];
            didcomm.did_document = Some(document_json(me, &[&classical, &ml_dsa], posture));
            let registry = TrustRegistry::builder(config)
                .repository(Arc::new(LocalStorage::new()))
                .capability_store(Box::new(MemoryCapabilityStore::default()))
                .verifier(trust_tasks_rs::erase_verifier(Verifier::for_did_key()))
                .build()
                .await
                .expect("builds");

            assert_eq!(registry.health().to_json()["replySigning"], "ok");

            // Answered as the wrong recipient by the binding, and as an unknown
            // type by the handler.
            for recipient in ["did:web:other.example", me] {
                let response = registry
                    .router()
                    .oneshot(
                        Request::post("/trust-tasks")
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::json!({
                                    "id": "req-1",
                                    "type": "https://trusttasks.org/spec/registry/nope/0.1",
                                    "recipient": recipient,
                                    "payload": {},
                                })
                                .to_string(),
                            ))
                            .expect("a request"),
                    )
                    .await
                    .expect("answered");
                assert!(response.status().is_client_error(), "{}", response.status());
                let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                    .await
                    .expect("a body within the default limit");
                let reply: trust_tasks_rs::TrustTask<serde_json::Value> =
                    serde_json::from_slice(&body).expect("a Trust Task document");
                let suites: Vec<&str> = reply
                    .proof
                    .iter()
                    .flatten()
                    .map(|p| p.cryptosuite.as_str())
                    .collect();
                assert_eq!(suites, expected, "{posture:?} {recipient}");
            }
        }
    }

    /// A registry with a DID and no signing key holds callers to its document's
    /// posture, with its own verifier and with a host's; one without a DID
    /// verifies a proof as it is.
    #[tokio::test]
    async fn a_registry_without_a_signing_key_holds_callers_to_its_posture() {
        use crate::trust_tasks::own_document::fixtures::{document_json, ed25519, ml_dsa_65};
        use trust_tasks_proof::affinidi::{SignOptions, Verifier, sign_trust_task};
        use trust_tasks_rs::RejectReason;

        let me = "did:web:registry.example";
        let (classical, ml_dsa) = (ed25519(me, "a", 1), ml_dsa_65(me, "b", 2));
        // A did:key caller publishes one classical key, which a `pq` registry
        // refuses and any other accepts.
        let mut key = ed25519("did:key:unnamed", "x", 9);
        let public = key.get_public_keymultibase().expect("multikey");
        let caller = format!("did:key:{public}");
        key.id = format!("{caller}#{public}");
        let document = serde_json::json!({
            "id": "doc-1",
            "type": "https://trusttasks.org/spec/registry/record/put/0.3",
            "issuer": caller,
            "payload": {},
        });
        let signed = sign_trust_task(
            &document,
            &key,
            SignOptions::new().with_proof_purpose("authentication"),
        )
        .await
        .expect("signed");
        let signed: trust_tasks_rs::TrustTask<serde_json::Value> =
            serde_json::from_value(signed).expect("a document");

        let own = |posture| Some(document_json(me, &[&classical, &ml_dsa], Some(posture)));
        for (did, document, expected) in [
            ("", own("pq"), "accepted"),
            (me, own("classical"), "accepted"),
            (me, own("hybrid"), "accepted"),
            (me, own("pq"), "refused"),
            (me, None, "unavailable"),
        ] {
            for hosts in [false, true] {
                let mut config = TrustRegistryConfig::embedded("/tmp/tr-embed-test");
                config.didcomm_config.profile_config.did = did.to_string();
                config.didcomm_config.did_document = document.clone();
                let mut builder = TrustRegistry::builder(config)
                    .repository(Arc::new(LocalStorage::new()))
                    .capability_store(Box::new(MemoryCapabilityStore::default()));
                if hosts {
                    builder =
                        builder.verifier(trust_tasks_rs::erase_verifier(Verifier::for_did_key()));
                }
                let registry = builder.build().await.expect("builds");
                let answer =
                    crate::trust_tasks::proof::verify_proof(registry.tasks.verifier(), &signed)
                        .await;
                let outcome = match answer {
                    Ok(()) => "accepted",
                    Err(RejectReason::ProofInvalid { .. }) => "refused",
                    Err(RejectReason::Unavailable { .. }) => "unavailable",
                    Err(other) => panic!("{other:?}"),
                };
                assert_eq!(outcome, expected, "{did:?}, {document:?}, host's: {hosts}");
            }
        }

        // A configured minimum holds callers to it whatever the document says,
        // and is refused where there is no posture to hold it.
        for (did, document, minimum, expected) in [
            (me, own("classical"), CryptoPosture::Classical, "accepted"),
            (me, own("classical"), CryptoPosture::Pq, "refused"),
            (me, None, CryptoPosture::Pq, "unavailable"),
            ("", None, CryptoPosture::Classical, "accepted"),
            ("", None, CryptoPosture::Hybrid, "no start"),
        ] {
            let mut config = TrustRegistryConfig::embedded("/tmp/tr-embed-test");
            config.didcomm_config.profile_config.did = did.to_string();
            config.didcomm_config.did_document = document;
            config.server_config.min_crypto_posture = Some(minimum);
            let built = TrustRegistry::builder(config)
                .repository(Arc::new(LocalStorage::new()))
                .capability_store(Box::new(MemoryCapabilityStore::default()))
                .build()
                .await;
            let outcome = match built {
                Err(e) => {
                    assert!(e.to_string().contains("TR_MIN_CRYPTO_POSTURE"), "{e}");
                    "no start"
                }
                Ok(registry) => {
                    match crate::trust_tasks::proof::verify_proof(
                        registry.tasks.verifier(),
                        &signed,
                    )
                    .await
                    {
                        Ok(()) => "accepted",
                        Err(RejectReason::ProofInvalid { .. }) => "refused",
                        Err(RejectReason::Unavailable { .. }) => "unavailable",
                        Err(other) => panic!("{other:?}"),
                    }
                }
            };
            assert_eq!(outcome, expected, "{did:?}, minimum {minimum}");
        }
    }

    /// A store that fails every lookup.
    struct DownStore;

    #[async_trait::async_trait]
    impl crate::storage::repository::TrustRecordRepository for DownStore {
        async fn find_by_query(
            &self,
            _query: crate::storage::repository::TrustRecordQuery,
        ) -> Result<Option<crate::domain::TrustRecord>, crate::storage::repository::RepositoryError>
        {
            Err(crate::storage::repository::RepositoryError::ConnectionFailed("down".into()))
        }
    }

    #[async_trait::async_trait]
    impl TrustRecordAdminRepository for DownStore {
        async fn create(
            &self,
            _record: crate::domain::TrustRecord,
        ) -> Result<(), crate::storage::repository::RepositoryError> {
            Err(crate::storage::repository::RepositoryError::ConnectionFailed("down".into()))
        }
        async fn update(
            &self,
            _record: crate::domain::TrustRecord,
        ) -> Result<(), crate::storage::repository::RepositoryError> {
            Err(crate::storage::repository::RepositoryError::ConnectionFailed("down".into()))
        }
        async fn delete(
            &self,
            _query: crate::storage::repository::TrustRecordQuery,
        ) -> Result<(), crate::storage::repository::RepositoryError> {
            Err(crate::storage::repository::RepositoryError::ConnectionFailed("down".into()))
        }
        async fn list(
            &self,
        ) -> Result<
            crate::storage::repository::TrustRecordList,
            crate::storage::repository::RepositoryError,
        > {
            Err(crate::storage::repository::RepositoryError::ConnectionFailed("down".into()))
        }
        async fn read(
            &self,
            _query: crate::storage::repository::TrustRecordQuery,
        ) -> Result<crate::domain::TrustRecord, crate::storage::repository::RepositoryError>
        {
            Err(crate::storage::repository::RepositoryError::ConnectionFailed("down".into()))
        }
    }

    /// `/health` asks the record store, so a dead backend degrades it.
    #[tokio::test]
    async fn health_router_reports_a_dead_record_store() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let registry = TrustRegistry::builder(TrustRegistryConfig::embedded("/tmp/tr-embed-test"))
            .repository(Arc::new(DownStore))
            .capabilities(Vec::new())
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .build()
            .await
            .expect("builds");

        let response = registry
            .health_router()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("health router responds");
        // Still 200: the process is alive; the body says what is wrong.
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["storage"], "unavailable");
    }

    /// GET `path` on `router`, returning the status and the JSON body.
    async fn get_json(
        router: axum::Router,
        path: &str,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = router
            .oneshot(
                Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("router responds");
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).expect("JSON body"))
    }

    /// The probes over a working store: alive and ready. Neither is part of
    /// the mountable router, which a host owns the probes of.
    #[tokio::test]
    async fn probe_router_is_live_and_ready_over_a_working_store() {
        let registry = registry().await;

        let (status, body) = get_json(registry.probe_router(), "/livez").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body, serde_json::json!({ "status": "ok" }));

        let (status, body) = get_json(registry.probe_router(), "/readyz").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body["status"], "ready");
        assert_eq!(body["storage"], "ok");

        for path in ["/livez", "/readyz"] {
            let (status, _) = {
                use axum::body::Body;
                use axum::http::Request;
                use tower::ServiceExt;
                let r = registry
                    .router()
                    .oneshot(
                        Request::builder()
                            .uri(path)
                            .body(Body::empty())
                            .expect("request"),
                    )
                    .await
                    .expect("router responds");
                (r.status(), ())
            };
            assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{path}");
        }
    }

    /// A dead record store: still alive (a restart would not fix it), but not
    /// ready, so an orchestrator stops routing reads to it. The body names the
    /// failed check, never the error.
    #[tokio::test]
    async fn probe_router_is_live_but_not_ready_over_a_dead_record_store() {
        let registry = TrustRegistry::builder(TrustRegistryConfig::embedded("/tmp/tr-embed-test"))
            .repository(Arc::new(DownStore))
            .capabilities(Vec::new())
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .build()
            .await
            .expect("builds");

        let (status, body) = get_json(registry.probe_router(), "/livez").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body, serde_json::json!({ "status": "ok" }));

        let (status, body) = get_json(registry.probe_router(), "/readyz").await;
        assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({ "status": "notReady", "storage": "unavailable" })
        );
    }

    /// `/.well-known/did.json` serves the configured document until a published
    /// one of a proven version has been read, then that.
    #[tokio::test]
    async fn the_served_document_follows_the_published_one() {
        use crate::own_did::read::{DocumentVersion, PublishedDocument, ReadError};
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        const DID: &str = "did:webvh:QmA:registry.example";
        struct Published(std::sync::Mutex<Option<PublishedDocument>>);
        #[async_trait::async_trait]
        impl DocumentSource for Published {
            async fn read(
                &self,
                _did: &str,
                _newest: Option<&DocumentVersion>,
            ) -> Result<PublishedDocument, ReadError> {
                let published = self.0.lock().unwrap().clone();
                published.ok_or_else(|| ReadError::Unavailable("not yet".to_string()))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut config = TrustRegistryConfig::embedded(dir.path());
        config.didcomm_config.profile_config.did = DID.to_string();
        config.didcomm_config.did_document = Some(serde_json::json!({ "id": DID }));
        let source = Arc::new(Published(std::sync::Mutex::new(None)));
        let registry = TrustRegistry::builder(config)
            .repository(Arc::new(LocalStorage::new()) as Arc<dyn TrustRecordAdminRepository>)
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .own_document_source(source.clone())
            .build()
            .await
            .expect("builds");
        let served = || async {
            let request = Request::get("/.well-known/did.json")
                .body(Body::empty())
                .unwrap();
            let response = registry.router().oneshot(request).await.unwrap();
            let body = axum::body::to_bytes(response.into_body(), 65_536).await;
            serde_json::from_slice::<serde_json::Value>(&body.unwrap()).unwrap()
        };
        assert_eq!(served().await, serde_json::json!({ "id": DID }));

        let new = serde_json::json!({ "id": DID, "service": [] });
        *source.0.lock().unwrap() = Some(PublishedDocument {
            document: new.clone(),
            version: Some(DocumentVersion {
                number: 2,
                id: "2-x".to_string(),
            }),
        });
        let own = registry.own_document().expect("it has a DID");
        let mut changes = own.subscribe();
        own.refresh();
        tokio::time::timeout(std::time::Duration::from_secs(10), changes.changed())
            .await
            .expect("read")
            .unwrap();
        assert_eq!(served().await, new);
        registry.shutdown_token().cancel();
    }
}
