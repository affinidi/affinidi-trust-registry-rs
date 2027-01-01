use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::storage::repository::TrustRecordAdminRepository;
use axum::Router;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower_http::cors::CorsLayer;
use tracing::{debug, error, info, warn};

use crate::{
    BoxError,
    configs::TrustRegistryConfig,
    didcomm::error::DIDCommError,
    didcomm::listener::{
        DidCommSource, ListenerContext, delivery::Backoff, start_didcomm_listener,
    },
    health::{MediatorLink, RegistryHealth},
    http::limits::{BoundedListener, bound_requests},
    own_did::mediators::MediatorInUse,
};

/// How long [`ServerHandle::join`] waits, once shutdown is under way, for the
/// DIDComm/TSP listener to stop: draining its in-flight handlers (each bounded
/// by its own handler and ack time limits, 40 seconds in all), sending their
/// deletions to the mediator directly (at most 20 seconds), and closing its
/// own mediator connection (at most 10 seconds), with margin. The same bounds
/// hold on the pickup and the TSP delivery-layer receive paths.
pub const LISTENER_SHUTDOWN_GRACE: Duration = Duration::from_secs(80);

/// The first and the longest wait before a stopped listener is started again.
const LISTENER_RESTART_INITIAL: Duration = Duration::from_secs(1);
const LISTENER_RESTART_MAX: Duration = Duration::from_secs(60);

/// The wait before a listener that ended, and that nothing else restarts, is
/// started again while others still run.
const LISTENER_RESTART_AMONG_OTHERS: Duration = Duration::from_secs(10);

/// A listener that ran this long before it stopped was working, so its restart
/// waits [`LISTENER_RESTART_INITIAL`] again rather than the last long delay.
const LISTENER_SETTLED_AFTER: Duration = Duration::from_secs(5 * 60);

/// Margin [`ServerHandle::join`] adds to the HTTP request time limit while
/// waiting for in-flight HTTP requests to drain.
const HTTP_SHUTDOWN_MARGIN: Duration = Duration::from_secs(5);

type TaskResult = Result<Result<(), BoxError>, tokio::task::JoinError>;

/// Diagnostics follow `RUST_LOG`; audit entries have a layer of their own,
/// always on at `INFO`, so lowering the log level never drops them.
#[cfg(feature = "standalone")]
fn setup_logging() {
    use crate::audit::audit_logger::AUDIT_TARGET;
    use tracing_subscriber::{
        EnvFilter, Layer, filter::filter_fn, layer::SubscriberExt, util::SubscriberInitExt,
    };

    let diagnostics = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_level(true)
        .with_thread_ids(true)
        .with_filter(diagnostics_filter(EnvFilter::from_default_env())) // reads RUST_LOG
        .with_filter(filter_fn(|metadata| metadata.target() != AUDIT_TARGET));
    let audit = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_level(true)
        .with_thread_ids(true)
        .with_filter(filter_fn(|metadata| {
            metadata.target() == AUDIT_TARGET && *metadata.level() <= tracing::Level::INFO
        }));
    let _ = tracing_subscriber::registry()
        .with(diagnostics)
        .with(audit)
        .try_init();
}

/// `filter`, with how the VTA was reached always shown
/// ([`VTA_TRANSPORT_TARGET`](crate::configs::vta::VTA_TRANSPORT_TARGET)).
#[cfg(feature = "standalone")]
fn diagnostics_filter(filter: tracing_subscriber::EnvFilter) -> tracing_subscriber::EnvFilter {
    #[cfg(feature = "vta")]
    let filter = match format!("{}=info", crate::configs::vta::VTA_TRANSPORT_TARGET).parse() {
        Ok(always) => filter.add_directive(always),
        Err(_) => filter,
    };
    filter
}

/// A running Trust Registry server.
///
/// Returned by [`serve`]. Holds the bound HTTP address, the shutdown token, and
/// the background task handles so a caller (production `main` or an integration
/// test) can learn where the server is listening, wait for it, or stop it
/// cleanly — without the process-global side effects (`dotenv`, signal
/// handlers) that [`start`] performs.
///
/// With `ENABLE_REST=false` no HTTP listener is bound at all (no TRQP routes,
/// no `/health`), so the HTTP fields are `None`.
pub struct ServerHandle {
    http_addr: Option<SocketAddr>,
    shutdown: CancellationToken,
    http_task: Option<JoinHandle<Result<(), BoxError>>>,
    didcomm_task: Option<JoinHandle<Result<(), BoxError>>>,
    /// How long, once shutdown is under way, the HTTP server may take to
    /// drain its in-flight requests.
    http_grace: Duration,
    health: Arc<RegistryHealth>,
    audit: Arc<crate::audit::bounded::BoundedAuditLogger>,
    /// Whose background re-read of the shared capability state is awaited
    /// once the tasks have stopped.
    capabilities: Option<Arc<crate::capabilities::CapabilitySet>>,
}

impl ServerHandle {
    /// The address the HTTP server bound to. When the config requested an
    /// ephemeral port (`…:0`), this is the concrete port the OS assigned.
    /// `None` when REST is disabled and nothing was bound.
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    /// Convenience `http://<addr>` base URL for the REST/TRQP surface.
    /// `None` when REST is disabled.
    pub fn base_url(&self) -> Option<String> {
        self.http_addr.map(|addr| format!("http://{addr}"))
    }

    /// A clone of the shutdown token, so callers can trigger (or observe)
    /// shutdown without consuming the handle.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Signal shutdown and wait for every task to stop: the HTTP server drains
    /// its in-flight requests, and the DIDComm/TSP listener stops receiving and
    /// drains its in-flight handlers, each within a bounded time (see
    /// [`join`](Self::join)). A failure is logged; use `shutdown_token` and
    /// [`join`](Self::join) to receive it instead.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        if let Err(e) = self.join().await {
            error!("the Trust Registry did not stop cleanly: {e}");
        }
    }

    /// The shared health state, so callers (and tests) can observe whether the
    /// write path is still up.
    pub fn health(&self) -> &Arc<RegistryHealth> {
        &self.health
    }

    /// Wait until the service stops, then wait for every task to finish and
    /// flush the audit log; the capability state refresher, when one runs, is
    /// awaited too.
    ///
    /// The service stops when the shutdown token is cancelled, when the HTTP
    /// server ends, or — with REST disabled — when the DIDComm listener ends.
    /// With REST enabled a DIDComm listener failure does not stop it: health
    /// is degraded, reads keep being served, and a listener on the registry's
    /// own mediator connection is started again with backoff. Once stopping, the shutdown
    /// token is cancelled (if it was not already) and each remaining task is
    /// awaited for a bounded time — the HTTP request time limit plus a margin,
    /// and [`LISTENER_SHUTDOWN_GRACE`] for the listener — then aborted.
    ///
    /// Returns `Ok` when the stop was requested through the shutdown token and
    /// every task stopped cleanly in time; `Err` when a task ended on its own,
    /// failed, panicked, or had to be aborted.
    pub async fn join(self) -> Result<(), BoxError> {
        let audit = self.audit.clone();
        let capabilities = self.capabilities.clone();
        let result = self.join_tasks().await;
        // The shutdown token is cancelled by now, so the refresher returns.
        if let Some(capabilities) = capabilities {
            capabilities.join_refresher().await;
        }
        // Whatever ended the tasks, record the refusals still only counted.
        audit.flush().await;
        result
    }

    async fn join_tasks(self) -> Result<(), BoxError> {
        let Self {
            mut http_task,
            mut didcomm_task,
            shutdown,
            http_grace,
            ..
        } = self;

        let rest = http_task.is_some();
        let mut http_result: Option<TaskResult> = None;
        let mut didcomm_result: Option<TaskResult> = None;

        // Run until a stop is requested or the task the service depends on
        // ends by itself.
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                result = poll_task(&mut http_task), if http_result.is_none() => {
                    log_task_exit("http", &result);
                    http_result = Some(result);
                    break;
                }
                result = poll_task(&mut didcomm_task), if didcomm_result.is_none() => {
                    log_task_exit("didcomm", &result);
                    didcomm_result = Some(result);
                    if http_task.is_none() {
                        // No read path to fall back to: the listener ending is
                        // the service ending.
                        break;
                    }
                    // The DIDComm listener stopping must NOT bring the process
                    // down: the read path (REST/TRQP) is independent and still
                    // useful. Its task has already degraded /health.
                    error!(
                        "DIDComm listener stopped and will not be started again; \
                         continuing to serve reads. Record mutations cannot be received \
                         until the registry is restarted (/health reports \
                         status=degraded)."
                    );
                }
            }
        }

        // Read before cancelling below: was the stop asked for, or did a task
        // end by itself?
        let requested = shutdown.is_cancelled();
        let listener_failed_while_serving = task_failed(&didcomm_result);
        let mut failures = Vec::new();
        if !requested {
            failures.push("a server task ended without a shutdown request".to_string());
        }
        // Whatever ended the service, stop what is still running.
        shutdown.cancel();

        // Both drain at once, each within its own bound.
        let http_pending = http_task.take().filter(|_| http_result.is_none());
        let didcomm_pending = didcomm_task.take().filter(|_| didcomm_result.is_none());
        let (http_finished, didcomm_finished) = tokio::join!(
            async {
                match http_pending {
                    Some(task) => Some(finish("http", task, http_grace).await),
                    None => None,
                }
            },
            async {
                match didcomm_pending {
                    Some(task) => Some(finish("didcomm", task, LISTENER_SHUTDOWN_GRACE).await),
                    None => None,
                }
            },
        );
        if let Some(finished) = http_finished {
            if finished.is_none() {
                failures.push(format!(
                    "the HTTP server did not stop within {http_grace:?}"
                ));
            }
            http_result = finished;
        }
        if let Some(finished) = didcomm_finished {
            match &finished {
                None => failures.push(format!(
                    "the DIDComm listener did not stop within {LISTENER_SHUTDOWN_GRACE:?}"
                )),
                Some(result) => log_task_exit("didcomm", result),
            }
            didcomm_result = finished;
        }

        if let Some(Ok(Err(e))) = &http_result {
            failures.push(format!("the HTTP server failed: {e}"));
        }
        if let Some(Err(_)) = &http_result {
            failures.push("the HTTP server panicked".to_string());
        }
        // A listener that failed while reads went on was reported on /health
        // and does not fail the stop; one that was the whole service, or that
        // failed while stopping, does.
        if task_failed(&didcomm_result) && (!rest || !listener_failed_while_serving) {
            failures.push("the DIDComm listener failed".to_string());
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; ").into())
        }
    }
}

fn task_failed(result: &Option<TaskResult>) -> bool {
    matches!(result, Some(Ok(Err(_))) | Some(Err(_)))
}

/// Await `task` if there is one; never resolves when there is none.
async fn poll_task(task: &mut Option<JoinHandle<Result<(), BoxError>>>) -> TaskResult {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

/// Await `task` for at most `grace`, aborting it if it has not finished.
async fn finish(
    name: &str,
    mut task: JoinHandle<Result<(), BoxError>>,
    grace: Duration,
) -> Option<TaskResult> {
    match tokio::time::timeout(grace, &mut task).await {
        Ok(result) => Some(result),
        Err(_) => {
            error!("{name} task did not stop within {grace:?} of shutdown; aborting it");
            task.abort();
            None
        }
    }
}

/// How the listener ended, for the `/health` `detail` field. `/health` is
/// public, so it carries the class of the failure only; the error itself is
/// logged ([`log_task_exit`]).
fn describe_task_exit(result: &Result<(), BoxError>) -> &'static str {
    match result {
        Ok(()) => "didcomm listener exited; see the registry's log",
        Err(_) => "didcomm listener failed; see the registry's log",
    }
}

fn log_task_exit(name: &str, result: &TaskResult) {
    match result {
        Ok(Ok(())) => info!("{name} task exited"),
        Ok(Err(e)) => error!("{name} task failed: {e}"),
        Err(e) => error!("{name} task panicked: {e:?}"),
    }
}

/// The standalone service's CORS layer, from a list already checked by
/// [`crate::configs::server::validate_cors_origins`] (checked again here, since
/// a host may build `ServerConfig` itself):
///
/// - empty: no layer. Browsers then allow same-origin requests only.
/// - `["*"]`: any origin, method and header. Refused on a registry whose
///   REST queries need a bearer token: list the origins instead.
/// - origins: those origins, `GET`/`POST`/`OPTIONS` and the `content-type`
///   and `authorization` headers (the bearer token of a private registry),
///   which is all the registry's routes take.
fn build_cors_layer(allowed_origins: &[String]) -> Result<Option<CorsLayer>, BoxError> {
    crate::configs::server::validate_cors_origins(allowed_origins)
        .map_err(|e| format!("CORS_ALLOWED_ORIGINS: {e}"))?;

    if allowed_origins.is_empty() {
        info!(
            "CORS: no allowed origins configured; cross-origin browser requests are not \
             allowed (set CORS_ALLOWED_ORIGINS, or '*' for any origin)"
        );
        return Ok(None);
    }

    if allowed_origins.len() == 1 && allowed_origins[0] == "*" {
        info!("CORS: wildcard configured, allowing all origins");
        return Ok(Some(CorsLayer::permissive()));
    }

    let origins = allowed_origins
        .iter()
        .map(|origin| origin.parse())
        .collect::<Result<Vec<axum::http::HeaderValue>, _>>()
        .map_err(|e| format!("CORS_ALLOWED_ORIGINS: {e}"))?;
    info!("CORS: allowed origins: {:?}", allowed_origins);

    Ok(Some(
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([
                axum::http::Method::GET,
                axum::http::Method::POST,
                axum::http::Method::OPTIONS,
            ])
            .allow_headers([
                axum::http::header::CONTENT_TYPE,
                axum::http::header::AUTHORIZATION,
            ]),
    ))
}

/// Build the top-level HTTP router (health check + `/livez` / `/readyz` +
/// TRQP application routes + request limits + CORS).
///
/// The service form of the router: the registry's own
/// [`router`](crate::TrustRegistry::router) and
/// [`health_router`](crate::TrustRegistry::health_router) and
/// [`probe_router`](crate::TrustRegistry::probe_router), which a host can
/// mount itself, plus the request time and concurrency limits
/// ([`crate::http::limits`]) and the CORS layer, all of which a host owns for
/// itself.
fn build_router(registry: &crate::TrustRegistry) -> Result<Router, BoxError> {
    let server_config = &registry.config.server_config;
    let cors = build_cors_layer(&server_config.cors_allowed_origins)?;
    if server_config.cors_allowed_origins == ["*"]
        && matches!(
            server_config.query_access,
            crate::configs::QueryAccess::BearerJwt(_)
        )
    {
        // A wildcard on authenticated routes is refused rather than warned
        // about: it would never work for a page (browsers do not send
        // `Authorization` under it) and only widens what the routes expose.
        return Err(BoxError::from(
            "CORS_ALLOWED_ORIGINS=* on a registry whose REST queries need a bearer token: \
             list the origins that may query it instead",
        ));
    }
    let routes = registry
        .health_router()
        .merge(registry.probe_router())
        .merge(registry.router());
    let router = bound_requests(routes, &registry.config.server_config.http_limits);
    Ok(match cors {
        Some(cors) => router.layer(cors),
        None => router,
    })
}

/// Run the DIDComm listeners: on a host's connection one, and on the registry's
/// own one for each of `mediators`, as they change. Its own are closed while its
/// keys are withdrawn, and opened again when it is given new ones.
async fn start_didcomm_server(
    context: ListenerContext,
    mediators: Option<watch::Receiver<Vec<MediatorInUse>>>,
    health: Arc<RegistryHealth>,
    shutdown: CancellationToken,
    restart: bool,
) -> Result<(), BoxError> {
    let listen = |mediator, health: Arc<RegistryHealth>, stop: CancellationToken, restart| {
        listen_at(context.clone(), mediator, health, stop, restart)
    };
    let run = async |stop: CancellationToken| match &mediators {
        Some(mediators) => {
            let listen =
                |mediator, health, stop, restart| listen(Some(mediator), health, stop, restart);
            keep_mediators(mediators.clone(), listen, &health, &stop, restart).await
        }
        None => listen(None, health.clone(), stop, restart).await,
    };
    let own = matches!(context.source, DidCommSource::Managed);
    let keys = context.keys.clone();
    let result = loop {
        if own && keys.withdrawn() {
            health.set_links(Vec::new());
            health.mark_writes_unavailable(
                "the registry has no keys it may use, so it receives no messages",
            );
            tokio::select! {
                _ = shutdown.cancelled() => break Ok(()),
                _ = keys.until_withdrawn_is(false) => info!(
                    "the registry has keys again and connects to its mediators"
                ),
            }
        }
        let stop = shutdown.child_token();
        let mut running = std::pin::pin!(run(stop.clone()));
        tokio::select! {
            ended = &mut running => break ended,
            _ = keys.until_withdrawn_is(true), if own => stop.cancel(),
        }
        if let Err(e) = running.await {
            warn!("closing the connections of a registry whose keys were withdrawn: {e}");
        }
    };
    // Last, after every connection that uses it.
    #[cfg(feature = "tsp")]
    match Arc::into_inner(context.relationships) {
        Some(relationships) => relationships.close().await,
        None => warn!("the TSP relationship store is still in use and stays open"),
    }
    result
}

/// Run one DIDComm listener, reporting on `health` when it stops: a listener
/// that ends while the service is running means writes are unavailable,
/// whether or not anyone is awaiting the [`ServerHandle`].
///
/// With `restart`, a listener that ends is started again
/// ([`keep_listening`]).
async fn listen_at(
    context: ListenerContext,
    mediator: Option<String>,
    health: Arc<RegistryHealth>,
    shutdown: CancellationToken,
    restart: bool,
) -> Result<(), BoxError> {
    let listen = || {
        supervise_listener(
            start_didcomm_listener(
                context.clone(),
                mediator.clone(),
                Some(health.clone()),
                shutdown.clone(),
            ),
            &health,
            &shutdown,
        )
    };
    if restart {
        keep_listening(listen, &shutdown).await
    } else {
        listen().await
    }
}

/// Keep one listener at each of `mediators`, until `shutdown`.
///
/// A mediator that is added gets a listener beside the others; one that is
/// taken away has its listener drained and closed, which leaves the others
/// alone. Nothing waits for a mediator to connect, so one that is down, or a
/// document that names a wrong one, never stops the rest.
///
/// A listener that ends for good (without `restart`, any end) is started again
/// while another mediator works. The service ends when the listeners at all of
/// them have ended since one last worked: then there is nothing left to wait
/// for, and with REST off nothing else would say so.
async fn keep_mediators<F, Fut>(
    mut mediators: watch::Receiver<Vec<MediatorInUse>>,
    listen: F,
    health: &RegistryHealth,
    shutdown: &CancellationToken,
    restart: bool,
) -> Result<(), BoxError>
where
    F: Fn(String, Arc<RegistryHealth>, CancellationToken, bool) -> Fut,
    Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
{
    struct Running {
        health: Arc<RegistryHealth>,
        stop: CancellationToken,
        /// It ended and cannot work.
        failed: bool,
        started: tokio::time::Instant,
    }
    let mut running: HashMap<String, Running> = HashMap::new();
    // One for each mediator, kept while its listener is started again: a new
    // one would say `starting` each time.
    let mut healths: HashMap<String, Arc<RegistryHealth>> = HashMap::new();
    // The mediators whose listener has ended since any last worked.
    let mut ended_at: HashSet<String> = HashSet::new();
    let mut last_end = Ok(());
    // How long to wait before starting one that ended again.
    let mut again: HashMap<String, Duration> = HashMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    // The sender goes away with the follower, which ends only at shutdown.
    let mut changing = true;
    let result = loop {
        // Since it was started, not at this moment: one that is reconnecting has
        // not failed. Before any is taken out: what ended while that one worked
        // may still come back.
        let works = running
            .values()
            .any(|l| !l.failed && l.health.worked_since(l.started));
        if works {
            // One that cannot work has ended for good.
            ended_at.retain(|did| running.get(did).is_some_and(|l| l.failed));
        }
        let in_use = mediators.borrow_and_update().clone();
        running.retain(|mediator, listener| {
            if in_use.iter().any(|m| m.mediator == *mediator) {
                return true;
            }
            listener.stop.cancel();
            // One that failed has ended already.
            !listener.failed
        });
        let wanted = |did: &String| in_use.iter().any(|m| m.mediator == *did);
        healths.retain(|did, _| wanted(did));
        ended_at.retain(|did| wanted(did));
        if !in_use.is_empty() && in_use.iter().all(|m| ended_at.contains(&m.mediator)) {
            break last_end;
        }
        let mut links = Vec::new();
        for mediator in in_use {
            let did = mediator.mediator.clone();
            // One that is still closing is started again once it has: the
            // mediator allows one connection for each DID.
            if !running.contains_key(&did) {
                let listener = Running {
                    health: healths
                        .entry(did.clone())
                        .or_insert_with(|| Arc::new(health.link()))
                        .clone(),
                    stop: shutdown.child_token(),
                    failed: false,
                    started: tokio::time::Instant::now(),
                };
                let task = listen(
                    did.clone(),
                    listener.health.clone(),
                    listener.stop.clone(),
                    restart,
                );
                let (name, stop) = (did.clone(), listener.stop.clone());
                let delay = again.remove(&did).unwrap_or_default();
                tasks.spawn(async move {
                    tokio::select! {
                        _ = stop.cancelled() => (name, Ok(())),
                        _ = tokio::time::sleep(delay) => (name, task.await),
                    }
                });
                running.insert(did.clone(), listener);
            }
            links.push(MediatorLink {
                mediator,
                health: running[&did].health.clone(),
            });
        }
        health.set_links(links);

        let ended = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            changed = mediators.changed(), if changing => {
                changing = changed.is_ok();
                continue;
            }
            Some(ended) = tasks.join_next() => ended,
        };
        let (mediator, result) = match ended {
            Ok(ended) => ended,
            Err(e) => break Err(e.into()),
        };
        let asked = running
            .get(&mediator)
            .is_some_and(|listener| listener.stop.is_cancelled());
        if asked {
            running.remove(&mediator);
            continue;
        }
        let permanent = matches!(&result, Err(e) if is_permanent(e));
        if let Err(e) = &result {
            error!(
                mediator,
                "the listener at one of the registry's mediators ended: {e}"
            );
        }
        last_end = result;
        let worked = running
            .get(&mediator)
            .is_some_and(|l| l.health.worked_since(l.started));
        if worked {
            ended_at.retain(|did| running.get(did).is_some_and(|l| l.failed));
        }
        ended_at.insert(mediator.clone());
        if permanent {
            if let Some(listener) = running.get_mut(&mediator) {
                listener.failed = true;
            }
        } else {
            running.remove(&mediator);
            again.insert(mediator, LISTENER_RESTART_AMONG_OTHERS);
        }
    };

    for listener in running.values() {
        listener.stop.cancel();
    }
    let mut result = result;
    while let Some(ended) = tasks.join_next().await {
        let ended = ended.map_err(BoxError::from).and_then(|(_, ended)| ended);
        result = result.and(ended);
    }
    result
}

fn is_permanent(e: &BoxError) -> bool {
    e.downcast_ref::<DIDCommError>()
        .is_some_and(DIDCommError::is_permanent)
}

/// Whether a stopped listener is started again by the registry.
///
/// Only one on a connection the registry opened: a connection the host lent is
/// the host's to restore. And only with REST on: without it the listener is
/// the whole service, whose end stops the process with a failure for its
/// supervisor to act on.
fn restarts_listener(source: &DidCommSource, rest: bool) -> bool {
    rest && matches!(source, DidCommSource::Managed)
}

/// Run `listen` until `shutdown`, starting it again with backoff each time it
/// ends by itself, so a mediator that is down when the registry starts, or a
/// connection lost for good, costs writes only until the mediator is back.
///
/// Each attempt starts from nothing: `listen` has drained its handlers and
/// closed its connection and store before it returns, and nothing it left
/// unhandled was acked, so the mediator offers it again. A failure no restart
/// can fix ([`DIDCommError::is_permanent`]) is returned.
async fn keep_listening<F, Fut>(mut listen: F, shutdown: &CancellationToken) -> Result<(), BoxError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), BoxError>>,
{
    let mut backoff = Backoff::new(LISTENER_RESTART_INITIAL, LISTENER_RESTART_MAX);
    loop {
        let started = tokio::time::Instant::now();
        let result = listen().await;
        if shutdown.is_cancelled() {
            return result;
        }
        let reason = match result {
            Err(e) if is_permanent(&e) => return Err(e),
            Err(e) => e.to_string(),
            Ok(()) => "it ended without an error".to_string(),
        };
        if started.elapsed() >= LISTENER_SETTLED_AFTER {
            backoff.reset();
        }
        let delay = backoff.next_delay();
        error!(
            "DIDComm listener stopped: {reason}. Reads are still served; record mutations \
             wait at the mediator. Starting it again in {delay:?}"
        );
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

/// Await the listener and, unless it stopped because shutdown was requested,
/// mark writes unavailable. Both the listener's own result and its task's join
/// result are propagated, so `/health` says why it stopped instead of
/// reporting a failure as a clean exit.
async fn supervise_listener<E1, E2>(
    listener: impl Future<Output = Result<Result<(), E1>, E2>>,
    health: &RegistryHealth,
    shutdown: &CancellationToken,
) -> Result<(), BoxError>
where
    E1: Into<BoxError>,
    E2: Into<BoxError>,
{
    let result = match listener.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.into()),
        Err(e) => Err(e.into()),
    };
    if result.is_err() || !shutdown.is_cancelled() {
        health.mark_writes_unavailable(describe_task_exit(&result));
    }
    result
}

/// Start the Trust Registry servers over `repository` and return a
/// [`ServerHandle`] once the HTTP listener (if any) is bound.
///
/// This is the reusable core of [`start`]: it performs **no** process-global
/// setup (no `dotenv`, no logging init, no signal handlers). When REST is
/// enabled (`config.didcomm_config.transport_flags.rest`) it binds whatever
/// `config.server_config.listen_address` requests — including an ephemeral
/// `…:0` port, which the returned handle reports via
/// [`ServerHandle::http_addr`]; when REST is disabled nothing is bound. The
/// HTTP server is wired for graceful shutdown on `shutdown`; the DIDComm
/// listener (and, with the `tsp` feature, the TSP receive loop) is started
/// only when `config.didcomm_config.is_enabled`.
pub async fn serve(
    config: Arc<TrustRegistryConfig>,
    repository: Arc<dyn TrustRecordAdminRepository>,
    shutdown: CancellationToken,
) -> Result<ServerHandle, BoxError> {
    let registry = crate::TrustRegistry::builder(config)
        .repository(repository)
        .shutdown(shutdown)
        .build()
        .await?;
    serve_registry(registry).await
}

/// Run an assembled [`TrustRegistry`](crate::TrustRegistry) as a service.
///
/// The service half of the split: the registry itself binds nothing, and this
/// adds the socket, the CORS layer, `/health` and the DIDComm listener on top.
/// Reached via [`serve`] or [`crate::TrustRegistry::serve`].
pub(crate) async fn serve_registry(
    registry: crate::TrustRegistry,
) -> Result<ServerHandle, BoxError> {
    let config = &registry.config;
    debug!(
        listen_address = %config.server_config.listen_address,
        storage_backend = ?config.storage_config.storage_backend,
        didcomm_enabled = config.didcomm_config.is_enabled,
        transport_flags = ?config.didcomm_config.transport_flags,
        registry_did = %config.didcomm_config.profile_config.did,
        mediator_did = %config.didcomm_config.mediator_did,
        admin_dids = config.didcomm_config.admin_config.admin_dids.len(),
        "configuration loaded"
    );

    let http_grace = config.server_config.http_limits.request_timeout + HTTP_SHUTDOWN_MARGIN;
    let (http_addr, http_task) = if config.didcomm_config.transport_flags.rest {
        // Bind first so the caller (and the returned handle) learns the
        // concrete address before any request can race against it.
        let listener = tokio::net::TcpListener::bind(&config.server_config.listen_address)
            .await
            .map_err(|e| {
                format!(
                    "failed to bind REST listener on {} (LISTEN_ADDRESS): {e}",
                    config.server_config.listen_address
                )
            })?;
        let http_addr = listener.local_addr()?;

        let router = build_router(&registry)?;

        info!("HTTP server is starting on {http_addr}...");

        let http_shutdown = registry.shutdown.clone();
        let limits = config.server_config.http_limits;
        let http_task = tokio::spawn(async move {
            axum::serve(BoundedListener::new(listener, &limits), router)
                .with_graceful_shutdown(async move { http_shutdown.cancelled().await })
                .await
                .map_err(BoxError::from)
        });
        (Some(http_addr), Some(http_task))
    } else {
        warn!(
            "REST is disabled (ENABLE_REST=false): no HTTP listener, no TRQP routes, no /health."
        );
        (None, None)
    };

    let didcomm_task = match (config.didcomm_config.is_enabled, &registry.didcomm_source) {
        (false, _) => {
            warn!("DIDComm server is disabled.");
            None
        }
        // The host drives the receive loop and calls into the registry itself,
        // so there is no listener to start. Health reports the write path as
        // `unknown` until the host says otherwise.
        (true, DidCommSource::HostDriven) => {
            info!(
                "DIDComm is host-driven: the host owns the mediator socket and routes \
                 inbound documents through the registry itself."
            );
            None
        }
        (true, source) => Some(tokio::spawn(start_didcomm_server(
            ListenerContext {
                config: Arc::new(config.didcomm_config.clone()),
                repository: registry.repository.clone(),
                tasks: registry.task_handler(),
                source: source.clone(),
                keys: registry.held_keys.clone(),
                own_document: registry.own_document.clone(),
                #[cfg(feature = "tsp")]
                relationships: Arc::new(crate::messaging::service::SharedRelationships::new(
                    Arc::new(config.didcomm_config.clone()),
                    Some(registry.health.clone()),
                )),
            },
            registry.mediators.clone(),
            registry.health.clone(),
            registry.shutdown.clone(),
            restarts_listener(source, http_task.is_some()),
        ))),
    };

    Ok(ServerHandle {
        http_addr,
        shutdown: registry.shutdown.clone(),
        http_task,
        didcomm_task,
        http_grace,
        audit: registry.audit.clone(),
        health: registry.health.clone(),
        capabilities: Some(registry.capabilities.clone()),
    })
}

/// Forward every SIGTERM and Ctrl-C (SIGINT) to a channel, by name.
///
/// The handlers are installed when this is called, not when its task first
/// runs, so a signal that arrives during startup is not missed. As PID 1 in a
/// container the process has no default signal dispositions, so without them
/// SIGTERM would be ignored.
#[cfg(feature = "standalone")]
fn shutdown_signals() -> std::io::Result<tokio::sync::mpsc::Receiver<&'static str>> {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        tokio::spawn(async move {
            loop {
                let name = tokio::select! {
                    Some(()) = terminate.recv() => "SIGTERM",
                    Some(()) = interrupt.recv() => "SIGINT",
                    else => return,
                };
                if tx.send(name).await.is_err() {
                    return;
                }
            }
        });
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            if tx.send("Ctrl-C").await.is_err() {
                return;
            }
        }
    });
    Ok(rx)
}

/// Cancel `shutdown` on the first signal; on a second, call `force` — the
/// operator asked again, so stop waiting for the drain.
#[cfg(feature = "standalone")]
fn cancel_on_signal(
    mut signals: tokio::sync::mpsc::Receiver<&'static str>,
    shutdown: CancellationToken,
    force: impl FnOnce(&'static str) + Send + 'static,
) {
    tokio::spawn(async move {
        tokio::select! {
            Some(name) = signals.recv() => {
                info!("{name} received; shutting down (send it again to stop at once)");
                shutdown.cancel();
            }
            _ = shutdown.cancelled() => {}
        }
        if let Some(name) = signals.recv().await {
            force(name);
        }
    });
}

/// A second signal during shutdown: exit at once. In-flight handlers are cut
/// short, so their messages stay queued at the mediator and are redelivered.
#[cfg(feature = "standalone")]
fn force_exit(name: &'static str) {
    error!("{name} received again; exiting without waiting for the drain to finish");
    std::process::exit(130);
}

/// Standalone entrypoint: own the process.
///
/// Loads `.env`, installs a global tracing subscriber and SIGTERM/Ctrl-C
/// handlers, reads the whole config from the environment, and runs until a
/// signal or a server task ends. Every one of those is a process-global side
/// effect a host must not inherit, which is why this sits behind the
/// `standalone` feature — an embedded registry uses [`serve`] (or the builder)
/// instead.
///
/// Returns success when a signal stopped the registry and every task stopped
/// cleanly, and failure when startup failed or a task ended on its own, so a
/// supervisor can tell a requested stop from a crash. It returns rather than
/// calling `std::process::exit`, so destructors run after the audit log has
/// been flushed.
#[cfg(feature = "standalone")]
pub async fn start() -> std::process::ExitCode {
    use crate::configs::Configs;
    use crate::storage::factory::TrustStorageRepoFactory;
    use std::process::ExitCode;

    // resources section
    dotenvy::dotenv().ok();

    setup_logging();

    // Installed first, so a stop requested during startup is honoured.
    let shutdown = CancellationToken::new();
    match shutdown_signals() {
        Ok(signals) => cancel_on_signal(signals, shutdown.clone(), force_exit),
        Err(e) => {
            error!("could not install the SIGTERM/SIGINT handlers: {e}");
            return ExitCode::FAILURE;
        }
    }

    let config = match TrustRegistryConfig::load().await {
        Ok(c) => Arc::new(c),
        Err(e) => {
            error!("Failed to load configs. End of work. Original error is: {e}");
            return ExitCode::FAILURE;
        }
    };

    let repository = match TrustStorageRepoFactory::new(Arc::clone(&config))
        .create()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            error!("Failed to initialize trust record repository: {e}");
            return ExitCode::FAILURE;
        }
    };

    let handle = match serve(config, repository, shutdown).await {
        Ok(handle) => handle,
        Err(e) => {
            error!("Failed to start Trust Registry server: {e}");
            return ExitCode::FAILURE;
        }
    };

    match handle.join().await {
        Ok(()) => {
            info!("Trust Registry stopped");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("Trust Registry stopped: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::MemoryCapabilityStore;
    use crate::didcomm::listener::DidCommSource;
    use crate::own_did::mediators::MediatorRole;
    use crate::storage::adapters::local_storage::LocalStorage;

    async fn registry(
        listen_address: String,
        rest: bool,
        shutdown: CancellationToken,
    ) -> crate::TrustRegistry {
        let mut config = TrustRegistryConfig::embedded("/tmp/tr-server-test");
        config.server_config.listen_address = listen_address;
        // Host-driven DIDComm keeps the transport set valid with REST off
        // without needing a mediator.
        config.didcomm_config.is_enabled = true;
        config.didcomm_config.transport_flags.didcomm = true;
        config.didcomm_config.transport_flags.rest = rest;
        let repository: Arc<dyn TrustRecordAdminRepository> = Arc::new(LocalStorage::new());
        crate::TrustRegistry::builder(Arc::new(config))
            .repository(repository)
            .capability_store(Box::new(MemoryCapabilityStore::default()))
            .didcomm_source(DidCommSource::HostDriven)
            .shutdown(shutdown)
            .build()
            .await
            .expect("builds")
    }

    /// `ENABLE_REST=false` must not bind `LISTEN_ADDRESS` at all: a port held
    /// by another process is no reason for a DIDComm-only registry to fail.
    #[tokio::test]
    async fn rest_disabled_binds_nothing() {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = occupied.local_addr().unwrap().to_string();
        let shutdown = CancellationToken::new();

        let handle = serve_registry(registry(addr, false, shutdown.clone()).await)
            .await
            .expect("REST-off registry starts even though LISTEN_ADDRESS is taken");
        assert!(handle.http_addr().is_none());
        assert!(handle.base_url().is_none());

        // Nothing runs locally, so `join` waits for shutdown and then returns.
        shutdown.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(5), handle.join())
            .await
            .expect("join returns once shutdown is signalled")
            .expect("a requested stop is clean");
    }

    /// With REST on, a taken port is still a startup error, and it names the
    /// env var so the operator knows what to change.
    #[tokio::test]
    async fn rest_enabled_bind_failure_names_listen_address() {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = occupied.local_addr().unwrap().to_string();

        let err = match serve_registry(registry(addr, true, CancellationToken::new()).await).await {
            Ok(_) => panic!("binding an occupied port must fail"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("LISTEN_ADDRESS"), "{err}");
    }

    fn origins(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// Send a CORS preflight for `POST` from `origin` through `layer` and
    /// return the `Access-Control-Allow-Origin` it answered, if any.
    async fn preflight(layer: Option<CorsLayer>, origin: &str) -> Option<String> {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        let router = Router::new().route("/x", axum::routing::post(|| async { "ok" }));
        let router = match layer {
            Some(layer) => router.layer(layer),
            None => router,
        };
        let response = router
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/x")
                    .header("origin", origin)
                    .header("access-control-request-method", "POST")
                    .header("access-control-request-headers", "content-type")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        response
            .headers()
            .get("access-control-allow-origin")
            .map(|v| v.to_str().unwrap().to_string())
    }

    /// Unset means no cross-origin access, not every origin.
    #[tokio::test]
    async fn cors_unset_allows_no_cross_origin_requests() {
        let layer = build_cors_layer(&[]).unwrap();
        assert!(layer.is_none());
        assert_eq!(preflight(layer, "https://any.example").await, None);
    }

    #[tokio::test]
    async fn cors_wildcard_allows_any_origin() {
        let layer = build_cors_layer(&origins(&["*"])).unwrap();
        assert_eq!(
            preflight(layer, "https://any.example").await.as_deref(),
            Some("*")
        );
    }

    #[tokio::test]
    async fn cors_list_allows_only_the_listed_origins() {
        let list = origins(&["https://app.example.com", "http://localhost:3000"]);
        assert_eq!(
            preflight(build_cors_layer(&list).unwrap(), "http://localhost:3000")
                .await
                .as_deref(),
            Some("http://localhost:3000")
        );
        assert_eq!(
            preflight(build_cors_layer(&list).unwrap(), "https://other.example").await,
            None
        );
    }

    /// A page on a listed origin can send the bearer token a private
    /// registry asks for.
    #[tokio::test]
    async fn cors_list_allows_the_authorization_header() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        let layer = build_cors_layer(&origins(&["https://app.example.com"]))
            .unwrap()
            .expect("a layer");
        let router = Router::new()
            .route("/x", axum::routing::post(|| async { "ok" }))
            .layer(layer);
        let response = router
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/x")
                    .header("origin", "https://app.example.com")
                    .header("access-control-request-method", "POST")
                    .header(
                        "access-control-request-headers",
                        "authorization,content-type",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let allowed = response
            .headers()
            .get("access-control-allow-headers")
            .map(|v| v.to_str().unwrap().to_ascii_lowercase())
            .unwrap_or_default();
        assert!(allowed.contains("authorization"), "{allowed}");
        assert!(allowed.contains("content-type"), "{allowed}");
    }

    /// An entry that could never match is refused at startup, not dropped
    /// while the log reports it as configured.
    #[test]
    fn cors_invalid_entry_is_an_error_naming_it() {
        let err = build_cors_layer(&origins(&["https://app.example.com", "app.example.com"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("CORS_ALLOWED_ORIGINS"), "{err}");
        assert!(err.contains("'app.example.com'"), "{err}");
    }

    // --- lifecycle --------------------------------------------------------

    fn audit() -> Arc<crate::audit::bounded::BoundedAuditLogger> {
        Arc::new(crate::audit::bounded::BoundedAuditLogger::new(Arc::new(
            crate::audit::audit_logger::BaseAuditLogger::new(Default::default()),
        )))
    }

    /// A handle over hand-made tasks, so the supervision logic can be tested
    /// without a mediator.
    fn handle(
        shutdown: &CancellationToken,
        http_task: Option<JoinHandle<Result<(), BoxError>>>,
        didcomm_task: Option<JoinHandle<Result<(), BoxError>>>,
    ) -> ServerHandle {
        ServerHandle {
            http_addr: None,
            shutdown: shutdown.clone(),
            http_task,
            didcomm_task,
            http_grace: Duration::from_secs(5),
            health: Arc::new(RegistryHealth::new(true)),
            audit: audit(),
            capabilities: None,
        }
    }

    /// Stops when shutdown is signalled, as axum's graceful shutdown does.
    fn http_like(shutdown: &CancellationToken) -> JoinHandle<Result<(), BoxError>> {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            shutdown.cancelled().await;
            Ok(())
        })
    }

    /// Stops a while after shutdown is signalled, as the listener does while
    /// draining its handlers, and records that it finished.
    fn listener_like(
        shutdown: &CancellationToken,
        finished: Arc<std::sync::atomic::AtomicBool>,
    ) -> JoinHandle<Result<(), BoxError>> {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            shutdown.cancelled().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            finished.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
    }

    /// `shutdown()` returns only once the listener has finished, with REST on
    /// — where the HTTP task used to end the wait and the listener's handle
    /// was dropped — and with REST off.
    #[tokio::test]
    async fn shutdown_awaits_the_listener() {
        for rest in [true, false] {
            let shutdown = CancellationToken::new();
            let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let handle = handle(
                &shutdown,
                rest.then(|| http_like(&shutdown)),
                Some(listener_like(&shutdown, finished.clone())),
            );
            tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
                .await
                .expect("shutdown returns");
            assert!(
                finished.load(std::sync::atomic::Ordering::SeqCst),
                "rest={rest}: shutdown returned before the listener finished"
            );
        }
    }

    /// A requested stop with every task stopping cleanly is a success, so the
    /// standalone binary exits 0.
    #[tokio::test]
    async fn a_requested_stop_joins_ok() {
        let shutdown = CancellationToken::new();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handle = handle(
            &shutdown,
            Some(http_like(&shutdown)),
            Some(listener_like(&shutdown, finished)),
        );
        shutdown.cancel();
        handle.join().await.expect("a requested stop is clean");
    }

    /// The HTTP server ending by itself is a failure, and it stops the
    /// listener rather than leaving it running.
    #[tokio::test]
    async fn the_http_server_ending_by_itself_fails_and_stops_the_rest() {
        let shutdown = CancellationToken::new();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let http = tokio::spawn(async { Err::<(), BoxError>("accept failed".into()) });
        let handle = handle(
            &shutdown,
            Some(http),
            Some(listener_like(&shutdown, finished.clone())),
        );
        let err = handle.join().await.expect_err("an unrequested stop fails");
        assert!(err.to_string().contains("accept failed"), "{err}");
        assert!(shutdown.is_cancelled());
        assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// With REST on, a listener failure degrades health but the service goes
    /// on, and a later requested stop is still clean.
    #[tokio::test]
    async fn a_listener_failure_with_rest_on_does_not_fail_the_stop() {
        let shutdown = CancellationToken::new();
        let listener = tokio::spawn(async { Err::<(), BoxError>("mediator gone".into()) });
        let handle = handle(&shutdown, Some(http_like(&shutdown)), Some(listener));
        let stopper = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            stopper.cancel();
        });
        handle
            .join()
            .await
            .expect("reads kept going; the stop was asked for");
    }

    /// With REST off, the listener is the service: its failure is the
    /// service's failure.
    #[tokio::test]
    async fn a_listener_failure_with_rest_off_fails() {
        let shutdown = CancellationToken::new();
        let listener = tokio::spawn(async { Err::<(), BoxError>("mediator gone".into()) });
        let handle = handle(&shutdown, None, Some(listener));
        handle.join().await.expect_err("the only task failed");
    }

    /// The wait is bounded: a listener that ignores shutdown is aborted after
    /// the grace period, and the stop is reported as unclean.
    #[tokio::test(start_paused = true)]
    async fn a_listener_that_will_not_stop_is_aborted() {
        let shutdown = CancellationToken::new();
        let stuck = tokio::spawn(std::future::pending::<Result<(), BoxError>>());
        let handle = handle(&shutdown, Some(http_like(&shutdown)), Some(stuck));
        shutdown.cancel();
        let err = handle
            .join()
            .await
            .expect_err("an aborted task is not clean");
        assert!(err.to_string().contains("did not stop"), "{err}");
    }

    /// A listener that keeps failing is started again after a growing, capped
    /// delay, and after the first one once it has run for a while.
    #[tokio::test(start_paused = true)]
    async fn a_stopped_listener_is_started_again_with_backoff() {
        let shutdown = CancellationToken::new();
        let starts = std::cell::RefCell::new(Vec::new());
        let result = keep_listening(
            || {
                let attempt = {
                    let mut starts = starts.borrow_mut();
                    starts.push(tokio::time::Instant::now());
                    starts.len()
                };
                let shutdown = shutdown.clone();
                async move {
                    match attempt {
                        1..=8 => Err(DIDCommError::Messaging("mediator down".into()).into()),
                        // Connected, then lost for good.
                        9 => {
                            tokio::time::sleep(LISTENER_SETTLED_AFTER).await;
                            Err(DIDCommError::Messaging("stream ended".into()).into())
                        }
                        _ => {
                            shutdown.cancel();
                            Ok(())
                        }
                    }
                }
            },
            &shutdown,
        )
        .await;
        result.expect("stopped by the shutdown");

        let starts = starts.into_inner();
        let mut waits: Vec<_> = starts
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).as_secs())
            .collect();
        let after_settled = waits.pop().expect("the restart after the long run");
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(after_settled, LISTENER_SETTLED_AFTER.as_secs() + 1);
    }

    /// A shutdown during the wait ends it at once and is a clean stop.
    #[tokio::test(start_paused = true)]
    async fn a_shutdown_ends_the_wait_for_a_restart() {
        let shutdown = CancellationToken::new();
        let started = tokio::time::Instant::now();
        let stopper = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            stopper.cancel();
        });
        keep_listening(|| async { Err("mediator down".into()) }, &shutdown)
            .await
            .expect("a requested stop");
        assert!(started.elapsed() < LISTENER_RESTART_INITIAL);
    }

    /// A wrong configuration is not retried.
    #[tokio::test(start_paused = true)]
    async fn a_permanent_listener_failure_is_not_retried() {
        let starts = std::cell::Cell::new(0);
        keep_listening(
            || {
                starts.set(starts.get() + 1);
                async { Err(DIDCommError::MissingMediator.into()) }
            },
            &CancellationToken::new(),
        )
        .await
        .expect_err("returned");
        assert_eq!(starts.get(), 1);
    }

    /// What the listeners of [`keep_mediators`] are told in these tests.
    #[derive(Default)]
    struct Listeners {
        /// `+did` when one starts, `-did` when one has closed.
        log: std::sync::Mutex<Vec<String>>,
        fail: std::sync::Mutex<Vec<String>>,
    }

    impl Listeners {
        fn log(&self) -> Vec<String> {
            std::mem::take(&mut self.log.lock().unwrap())
        }

        async fn listen(
            self: Arc<Self>,
            did: String,
            health: Arc<RegistryHealth>,
            stop: CancellationToken,
        ) -> Result<(), BoxError> {
            self.log.lock().unwrap().push(format!("+{did}"));
            health.record_mediator_ok();
            loop {
                tokio::select! {
                    _ = stop.cancelled() => {
                        // Draining.
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        self.log.lock().unwrap().push(format!("-{did}"));
                        return Ok(());
                    }
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
                let mut fail = self.fail.lock().unwrap();
                if let Some(i) = fail.iter().position(|f| *f == did) {
                    fail.remove(i);
                    return Err("connection lost".into());
                }
            }
        }
    }

    fn at(dids: &[(&str, MediatorRole)]) -> Vec<MediatorInUse> {
        let one = |(mediator, role): &(&str, MediatorRole)| MediatorInUse {
            mediator: mediator.to_string(),
            role: *role,
        };
        dids.iter().map(one).collect()
    }

    /// Both mediators are received at during a move, the one left is drained and
    /// closed without the other noticing, and one that is wanted again while it
    /// closes starts only when it has.
    #[tokio::test(start_paused = true)]
    async fn each_mediator_has_a_listener_of_its_own() {
        use MediatorRole::{Current, Leaving};
        let listeners = Arc::new(Listeners::default());
        let (mediators, wanted) = watch::channel(at(&[("a", Current)]));
        let (health, shutdown) = (
            Arc::new(RegistryHealth::new(true)),
            CancellationToken::new(),
        );
        let task = tokio::spawn({
            let (listeners, health, shutdown) =
                (listeners.clone(), health.clone(), shutdown.clone());
            async move {
                let listen = |did, health, stop, _| listeners.clone().listen(did, health, stop);
                keep_mediators(wanted, listen, &health, &shutdown, true).await
            }
        });
        let settle = |secs| tokio::time::sleep(Duration::from_secs(secs));
        settle(1).await;
        assert_eq!(listeners.log(), ["+a"]);
        assert!(
            health.to_json().get("mediators").is_none(),
            "one is no news"
        );

        let leaving = Leaving {
            until: 1_800_000_000,
        };
        mediators.send_replace(at(&[("b", Current), ("a", leaving)]));
        settle(1).await;
        assert_eq!(listeners.log(), ["+b"], "a goes on");
        assert_eq!(
            health.to_json()["mediators"],
            serde_json::json!([
                { "did": "b", "role": "current", "writes": "ok" },
                { "did": "a", "role": "leaving", "writes": "ok", "until": "2027-01-15T08:00:00Z" },
            ])
        );
        assert!(health.receives_at_current());

        mediators.send_replace(at(&[("b", Current)]));
        settle(5).await;
        mediators.send_replace(at(&[("b", Current), ("a", leaving)]));
        settle(1).await;
        assert!(listeners.log().is_empty(), "a is still closing");
        settle(10).await;
        assert_eq!(listeners.log(), ["-a", "+a"]);

        shutdown.cancel();
        task.await.unwrap().expect("a requested stop");
        assert_eq!(listeners.log().len(), 2, "both were drained");
    }

    /// Without REST the end of the only listener is the end of the service, but
    /// not that of one among others.
    #[tokio::test(start_paused = true)]
    async fn only_the_last_listener_ends_the_service() {
        use MediatorRole::{Current, Leaving};
        let listeners = Arc::new(Listeners::default());
        let leaving = Leaving { until: 0 };
        let (mediators, wanted) = watch::channel(at(&[("b", Current), ("a", leaving)]));
        let (health, shutdown) = (
            Arc::new(RegistryHealth::new(true)),
            CancellationToken::new(),
        );
        let task = tokio::spawn({
            let (listeners, health, shutdown) =
                (listeners.clone(), health.clone(), shutdown.clone());
            async move {
                let listen = |did, health, stop, _| listeners.clone().listen(did, health, stop);
                keep_mediators(wanted, listen, &health, &shutdown, false).await
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        listeners.fail.lock().unwrap().push("b".to_string());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(listeners.log(), ["+b", "+a"], "not at once");
        tokio::time::sleep(LISTENER_RESTART_AMONG_OTHERS).await;
        assert_eq!(listeners.log(), ["+b"]);

        mediators.send_replace(at(&[("b", Current)]));
        tokio::time::sleep(Duration::from_secs(11)).await;
        listeners.fail.lock().unwrap().push("b".to_string());
        let ended = tokio::time::timeout(Duration::from_secs(5), task).await;
        ended.expect("ended").unwrap().expect_err("connection lost");
        assert!(!shutdown.is_cancelled());
    }

    /// Without REST, two mediators that both fail end the service, however their
    /// restarts overlap, and `/health` does not go back to `starting` meanwhile.
    /// While one of them works the other is tried again.
    #[tokio::test(start_paused = true)]
    async fn the_service_ends_when_no_mediator_works_any_more() {
        use MediatorRole::{Current, Next};
        let works = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (_mediators, wanted) = watch::channel(at(&[("a", Current), ("b", Next)]));
        let (health, shutdown) = (
            Arc::new(RegistryHealth::new(true)),
            CancellationToken::new(),
        );
        let task = tokio::spawn({
            let (works, health) = (works.clone(), health.clone());
            async move {
                let listen = |did: String, health: Arc<RegistryHealth>, _, _| {
                    let works = works.clone();
                    async move {
                        // b never connects, and takes longer to say so.
                        if did == "b" {
                            tokio::time::sleep(Duration::from_secs(7)).await;
                        } else if works.load(std::sync::atomic::Ordering::SeqCst) {
                            for _ in 0..20 {
                                health.record_mediator_ok();
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                        }
                        health.mark_writes_unavailable("it ended");
                        Err::<(), BoxError>("down".into())
                    }
                };
                keep_mediators(wanted, listen, &health, &shutdown, false).await
            }
        });
        tokio::time::sleep(Duration::from_secs(500)).await;
        assert!(!task.is_finished(), "a works");
        assert_eq!(health.to_json()["writes"], "ok");
        works.store(false, std::sync::atomic::Ordering::SeqCst);
        let ended = tokio::time::timeout(Duration::from_secs(150), task).await;
        ended.expect("ended").unwrap().expect_err("nothing works");
        assert_eq!(health.to_json()["writes"], "unavailable");
    }

    /// One that worked since it was started and is reconnecting when another ends
    /// has not failed, whatever became of its earlier starts.
    #[tokio::test(start_paused = true)]
    async fn a_mediator_that_is_reconnecting_keeps_the_service() {
        use MediatorRole::{Current, Next};
        let (_mediators, wanted) = watch::channel(at(&[("a", Current), ("b", Next)]));
        let (health, shutdown) = (
            Arc::new(RegistryHealth::new(true)),
            CancellationToken::new(),
        );
        let task = tokio::spawn(async move {
            let starts = std::sync::atomic::AtomicUsize::new(0);
            let listen = |did: String, health: Arc<RegistryHealth>, stop: CancellationToken, _| {
                let first =
                    did == "a" && starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                async move {
                    if did == "b" {
                        tokio::time::sleep(Duration::from_secs(40)).await;
                    } else if !first {
                        health.record_mediator_ok();
                        health.mark_writes_unavailable("reconnecting");
                        stop.cancelled().await;
                    }
                    Err::<(), BoxError>("down".into())
                }
            };
            keep_mediators(wanted, listen, &health, &shutdown, false).await
        });
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert!(!task.is_finished(), "a has not ended");
        task.abort();
    }

    /// A listener that failed once and works since is not one that has ended, when
    /// the mediator the registry leaves is taken out days later.
    #[tokio::test(start_paused = true)]
    async fn an_old_failure_does_not_end_the_service_when_a_mediator_is_taken_out() {
        use MediatorRole::{Current, Leaving};
        let (mediators, wanted) =
            watch::channel(at(&[("a", Leaving { until: 1 }), ("b", Current)]));
        let (health, shutdown) = (
            Arc::new(RegistryHealth::new(true)),
            CancellationToken::new(),
        );
        let task = tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                let starts = std::sync::atomic::AtomicUsize::new(0);
                let listen =
                    |did: String, health: Arc<RegistryHealth>, stop: CancellationToken, _| {
                        let fails = did == "b"
                            && starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                        async move {
                            if fails {
                                return Err::<(), BoxError>("down".into());
                            }
                            health.record_mediator_ok();
                            stop.cancelled().await;
                            Ok(())
                        }
                    };
                keep_mediators(wanted, listen, &health, &shutdown, false).await
            }
        });
        tokio::time::sleep(Duration::from_secs(8 * 86_400)).await;
        mediators.send_replace(at(&[("b", Current)]));
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert!(!task.is_finished(), "b works");
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    /// Without REST the listener is the service, and its end the process's.
    #[test]
    fn only_a_listener_beside_rest_is_started_again() {
        assert!(restarts_listener(&DidCommSource::Managed, true));
        assert!(!restarts_listener(&DidCommSource::Managed, false));
        assert!(!restarts_listener(&DidCommSource::HostDriven, true));
    }

    /// The listener's own task reports to health when it stops, so health
    /// degrades even when nobody awaits the `ServerHandle`.
    #[tokio::test]
    async fn a_stopped_listener_degrades_health_without_join() {
        let health = RegistryHealth::new(true);
        let shutdown = CancellationToken::new();

        let result = supervise_listener(
            async { Ok::<Result<(), BoxError>, BoxError>(Err("auth failed".into())) },
            &health,
            &shutdown,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(health.to_json()["writes"], "unavailable");
        assert!(
            !health.to_json()["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("auth failed"),
            "the error is logged, not published"
        );

        // Stopping because shutdown was asked for is not a fault.
        let health = RegistryHealth::new(true);
        shutdown.cancel();
        supervise_listener(
            async { Ok::<Result<(), BoxError>, BoxError>(Ok(())) },
            &health,
            &shutdown,
        )
        .await
        .expect("clean");
        assert_eq!(health.to_json()["writes"], "starting");
    }

    /// The service's `/health` is the registry's own health router, reporting
    /// the record store and, for a host-driven registry, `writes: unknown`.
    #[tokio::test]
    async fn service_health_route_reports_storage_and_write_path() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let registry = registry("127.0.0.1:0".to_string(), true, CancellationToken::new()).await;
        let response = build_router(&registry)
            .expect("router")
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["status"], "OK");
        assert_eq!(body["writes"], "unknown");
        assert_eq!(body["storage"], "ok");
    }

    /// The service serves the orchestrator probes beside `/health`: alive, and
    /// ready over a working store even while the write path is unknown.
    #[tokio::test]
    async fn service_serves_livez_and_readyz() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let registry = registry("127.0.0.1:0".to_string(), true, CancellationToken::new()).await;
        let router = build_router(&registry).expect("router");
        for (path, want) in [
            ("/livez", serde_json::json!({ "status": "ok" })),
            (
                "/readyz",
                serde_json::json!({ "status": "ready", "storage": "ok" }),
            ),
        ] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body, want, "{path}");
        }
    }

    #[cfg(feature = "standalone")]
    #[tokio::test]
    async fn a_signal_cancels_the_shutdown_token() {
        let shutdown = CancellationToken::new();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let (forced_tx, forced_rx) = tokio::sync::oneshot::channel();
        cancel_on_signal(rx, shutdown.clone(), move |name| {
            let _ = forced_tx.send(name);
        });
        assert!(!shutdown.is_cancelled());
        tx.send("SIGTERM").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), shutdown.cancelled())
            .await
            .expect("the signal cancels the token");

        // A second signal forces the exit rather than waiting for the drain.
        tx.send("SIGINT").await.unwrap();
        let forced = tokio::time::timeout(Duration::from_secs(5), forced_rx)
            .await
            .expect("a second signal forces")
            .unwrap();
        assert_eq!(forced, "SIGINT");
    }

    /// How the VTA was reached is shown with `RUST_LOG` unset, or set for other
    /// modules; nothing else changes.
    #[cfg(all(feature = "standalone", feature = "vta"))]
    #[test]
    fn the_vta_transport_is_logged_whatever_the_filter() {
        use crate::configs::vta::VTA_TRANSPORT_TARGET;
        use tracing_subscriber::{EnvFilter, layer::SubscriberExt};

        // As `from_default_env` reads an unset variable.
        for rust_log in ["error", "trust_registry=info", "off"] {
            let filter = diagnostics_filter(EnvFilter::new(rust_log));
            let subscriber = tracing_subscriber::registry().with(filter);
            tracing::subscriber::with_default(subscriber, || {
                assert!(tracing::enabled!(target: VTA_TRANSPORT_TARGET, tracing::Level::INFO));
                assert!(!tracing::enabled!(target: "elsewhere", tracing::Level::INFO));
            });
        }
    }
}
