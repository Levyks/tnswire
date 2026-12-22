use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use futures_util::future::Fuse;
use futures_util::stream::{FuturesUnordered, StreamExt};
use tracing::{Instrument, debug, info, info_span, warn};

use crate::auth::{AuthState, hex_upper};
use crate::backend::{
    ColumnMeta, DescribeCaps, LoginContext, OracleBackendFactory, OracleCursor, RowBatch,
};
use crate::credentials::{AuthSecret, CredentialSource};
use crate::error::{Error, Result};
use crate::runtime::{AsyncJoinHandle, AsyncRuntime, AsyncTcpListener, TaskJoinError};
use crate::tns::{Packet, PacketType, SduMode, TnsStream, build_accept_response};
use crate::wire::{self, build_dml_response, build_error_response, build_error_response_at};

/// Owned storage for a PL/SQL refcursor output awaiting wire encoding: bind
/// slot, assigned cursor id, column metadata and the cursor itself. Factored
/// out of the encode path's tuple type (clippy::type_complexity).
type PendingCursorOut = (
    usize,
    u16,
    Vec<crate::backend::ColumnMeta>,
    Box<dyn crate::backend::OracleCursor>,
);

/// Co-operative cancellation token handed to one wire session. Signalling
/// it asks the session's async work to stop at the next yield point; the
/// supervisor falls back to aborting the task after the shutdown grace
/// period expires.
struct SessionCancel {
    flag: AtomicBool,
    wake: event_listener::Event,
}

impl SessionCancel {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            flag: AtomicBool::new(false),
            wake: event_listener::Event::new(),
        })
    }

    fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.wake.notify(usize::MAX);
    }

    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    async fn cancelled(&self) {
        // Registered before polling so a cancel between the check and the
        // await is never lost.
        loop {
            if self.is_cancelled() {
                return;
            }
            let listener = self.wake.listen();
            if self.is_cancelled() {
                return;
            }
            listener.await;
        }
    }
}

/// Control messages for the listener supervisor. Sent over an unbounded
/// channel so control can never be lost the way a bare notify could.
enum Control {
    StopAccepting,
    Shutdown(Duration),
}

/// Per-listener-instance state. Nothing here is process-global: two
/// listeners in one process never share permits, identifiers or registries.
struct ServerState {
    local_addr: std::net::SocketAddr,
    control: async_channel::Sender<Control>,
    sessions: std::sync::Mutex<HashMap<u64, Arc<SessionCancel>>>,
    next_id: AtomicU64,
    accepted_total: AtomicU64,
}

/// Outcome of an orderly server shutdown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Connections accepted since the listener started.
    pub accepted: u64,
    /// Sessions that finished on their own before the grace deadline.
    pub drained: u64,
    /// Sessions still running at the deadline whose tasks were aborted.
    pub cancelled: u64,
    /// Sessions whose aborted tasks did not join before the abort wait
    /// elapsed (a running blocking job cannot be interrupted by dropping
    /// its future).
    pub timed_out: u64,
    /// Session tasks that finished with a protocol or IO error.
    pub task_errors: u64,
}

impl std::fmt::Display for ShutdownReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "accepted={} drained={} cancelled={} timed_out={} task_errors={}",
            self.accepted, self.drained, self.cancelled, self.timed_out, self.task_errors
        )
    }
}

trait SupervisorTask:
    Future<Output = std::result::Result<ShutdownReport, TaskJoinError>> + Unpin + Send
{
    fn abort_task(&mut self);
}

impl<H> SupervisorTask for H
where
    H: AsyncJoinHandle<ShutdownReport>,
{
    fn abort_task(&mut self) {
        self.abort();
    }
}

/// Owning handle for a running listener. Dropping the handle requests
/// cancellation without blocking; use [`ServerHandle::shutdown`] for an
/// orderly, reported stop.
pub struct ServerHandle {
    state: Arc<ServerState>,
    supervisor: std::sync::Mutex<Option<Box<dyn SupervisorTask>>>,
}

impl ServerHandle {
    /// Address the listener is bound to.
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.state.local_addr
    }

    /// Close admission: the listening socket stops accepting new
    /// connections. Established sessions keep running.
    pub async fn stop_accepting(&self) -> Result<()> {
        self.state
            .control
            .try_send(Control::StopAccepting)
            .map_err(|_| Error::Protocol("server supervisor is gone".into()))?;
        Ok(())
    }

    /// Cancel one live wire session. Targeting an id that is not live —
    /// including the id of an already-closed session — never affects any
    /// other connection.
    pub async fn cancel_session(&self, id: u64) -> Result<()> {
        let cancel = {
            self.state
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .cloned()
        };
        match cancel {
            Some(cancel) => {
                cancel.cancel();
                Ok(())
            }
            None => Err(Error::Protocol(format!("no live session {id}"))),
        }
    }

    /// Orderly shutdown: close admission, signal live sessions, wait up to
    /// `grace` for them to finish, then abort the remainder and join them.
    /// The report counts what happened to every accepted session.
    pub async fn shutdown(self, grace: Duration) -> Result<ShutdownReport> {
        self.state
            .control
            .try_send(Control::Shutdown(grace))
            .map_err(|_| Error::Protocol("server supervisor is gone".into()))?;
        let supervisor = self
            .supervisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(supervisor) = supervisor else {
            return Err(Error::Protocol("server already shut down".into()));
        };
        supervisor
            .await
            .map_err(|e| Error::Protocol(format!("supervisor join failed: {e}")))
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        // Drop requests cancellation without blocking: zero grace, and the
        // supervisor task itself is aborted if it does not finish promptly.
        let _ = self
            .state
            .control
            .try_send(Control::Shutdown(Duration::ZERO));
        if let Some(supervisor) = self
            .supervisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            supervisor.abort_task();
        }
    }
}

#[derive(Clone)]
pub struct ServerConfig {
    pub listen_addr: String,
    /// Per-user passwords for the login challenge. The Oracle login is
    /// challenge/response, so the server must already hold each user's
    /// password to verify the client's proof (and pass it to the backend
    /// factory). Unknown users are rejected with ORA-01017 when the source
    /// has no fallback.
    pub credentials: Arc<dyn CredentialSource>,
    /// Maximum time a connected client may remain silent while the server is
    /// reading a TNS frame. `None` disables application-level idle reaping.
    pub idle_timeout: Option<Duration>,
    /// Maximum time one socket write may make no progress before the session
    /// ends. `None` disables the bound.
    pub write_timeout: Option<Duration>,
    /// Observes the duration of every socket write of a session, for
    /// profiling. `None`: writes are not timed.
    pub write_observer: Option<crate::tns::WriteObserver>,
    /// How long the convenience [`Server::run`] wrapper waits for in-flight
    /// sessions after a shutdown signal before aborting them. Embedded hosts
    /// pass their own grace to [`ServerHandle::shutdown`].
    pub shutdown_grace: Duration,
    /// Which Oracle release the server presents itself as (banner,
    /// `AUTH_VERSION_*`, and the auth verifier family).
    pub oracle_version: OracleVersion,
    /// `AUTH_SC_DBUNIQUE_NAME` reported to thin clients at the end of
    /// authentication. Purely presentational.
    pub db_unique_name: String,
    /// `AUTH_SC_SERVICE_NAME` reported to thin clients at the end of
    /// authentication. Purely presentational — clients do not check it
    /// against the service they asked for.
    pub service_name: String,
    /// PEM certificate for TCPS on the TNS listener.
    pub tls_cert: Option<std::path::PathBuf>,
    /// PEM private key for TCPS on the TNS listener.
    pub tls_key: Option<std::path::PathBuf>,
    /// Refuse new clients beyond this many concurrent sessions (each holds a
    /// backend connection). `None`: no limit.
    pub max_sessions: Option<usize>,
    /// Maximum simultaneously open server cursors per session. Beyond this a
    /// new query is rejected with ORA-01000 before any backend work, matching
    /// Oracle's OPEN_CURSORS enforcement. W1.1 resource budget.
    pub max_cursors_per_session: usize,
    /// Maximum entries in each per-session statement cache (OCI cursor-id,
    /// sequence-to-SQL and id-to-SQL maps). Overflow evicts the oldest
    /// insertion; a re-execute naming an evicted statement fails with
    /// ORA-01001 rather than corrupting the client-side cache. W1.1 budget.
    pub max_cached_statements: usize,
    /// Maximum wall-clock time from connect to completed login. Idle timeout
    /// alone is defeated by a slow-drip client sending a byte at a time;
    /// this bounds the pre-auth phase absolutely. W1.1 budget.
    pub handshake_timeout: Duration,
    /// Maximum bytes encoded into a single query/fetch response (W1.1).
    /// Row pulling stops at the row boundary where the cumulative encoded
    /// value bytes cross this budget — a row larger than the budget is still
    /// delivered whole, since row boundaries are the only valid segmentation
    /// points. Rows not pulled stay in the cursor for the next fetch.
    pub max_pending_output_bytes: usize,
    /// Optional lifecycle event sink. Hooks are invoked inline on the
    /// connection task and must be non-blocking — see
    /// [`EventSink`](crate::events::EventSink). `None`: no events.
    pub event_sink: Option<std::sync::Arc<dyn crate::events::EventSink>>,
}

/// The Oracle release the server impersonates on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OracleVersion {
    /// 11.2.0.4 — 11g O5LOGON verifier. For older JDBC / OCI clients.
    V11g,
    /// 19.0.0.0 — 12c PBKDF2 verifier. The default; required by
    /// python-oracledb thin and modern JDBC thin.
    #[default]
    V19c,
}

impl OracleVersion {
    /// The `Oracle Database …` banner string.
    pub fn banner(self) -> &'static str {
        match self {
            OracleVersion::V11g => {
                "Oracle Database 11g Enterprise Edition Release 11.2.0.4.0 - 64bit Production"
            }
            OracleVersion::V19c => {
                "Oracle Database 19c Enterprise Edition Release 19.0.0.0.0 - Production"
            }
        }
    }

    /// `x.y.z.p.b` release string used for `AUTH_VERSION_STRING` and `v$version`.
    pub fn release(self) -> &'static str {
        match self {
            OracleVersion::V11g => "11.2.0.4.0",
            OracleVersion::V19c => "19.0.0.0.0",
        }
    }

    /// Packed `AUTH_VERSION_NO`. python-oracledb thin decodes it as
    /// `major=(v>>24)&0xff, minor=(v>>16)&0xff, rel=(v>>12)&0xf,
    /// update=(v>>4)&0xff, port=v&0xf` regardless of release, so both entries
    /// use that layout (verified: `conn.version` == "11.2.0.4.0" / "19.0.0.0.0").
    pub fn version_no(self) -> u32 {
        match self {
            OracleVersion::V11g => ((11 << 24) | (2 << 16)) | (4 << 4),
            OracleVersion::V19c => 19 << 24,
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:1521".to_string(),
            // No passwords at all: every login is rejected with ORA-01017
            // until a real credential source is configured.
            credentials: Arc::new(crate::credentials::Credentials::default()),
            idle_timeout: Some(Duration::from_secs(15 * 60)),
            write_timeout: Some(Duration::from_secs(30)),
            write_observer: None,
            shutdown_grace: Duration::from_secs(30),
            oracle_version: OracleVersion::default(),
            db_unique_name: "TNSWIRE".to_string(),
            service_name: "TNSWIRE".to_string(),
            tls_cert: None,
            tls_key: None,
            max_sessions: None,
            max_cursors_per_session: 64,
            max_cached_statements: 128,
            handshake_timeout: Duration::from_secs(30),
            max_pending_output_bytes: 4 * 1024 * 1024,
            event_sink: None,
        }
    }
}

/// TCPS acceptor type: real with the `tcps` feature, uninhabited unit
/// without — TLS configuration is rejected before one could ever exist.
#[cfg(feature = "tcps")]
type TlsAcceptor = futures_rustls::TlsAcceptor;
#[cfg(not(feature = "tcps"))]
type TlsAcceptor = NoTlsAcceptor;
#[cfg(not(feature = "tcps"))]
#[derive(Clone)]
struct NoTlsAcceptor;

/// Per-connection event emission state: the configured sink, the server
/// session id, and the statement sequence of the in-flight dispatch (error
/// events read it for statement correlation). Emission is synchronous and
/// must stay non-blocking — see [`crate::events::EventSink`].
struct HookState {
    sink: Option<std::sync::Arc<dyn crate::events::EventSink>>,
    connection_id: u64,
    /// Statement sequence of the in-flight dispatch; 0 when outside one.
    /// An atomic rather than a Cell so connection futures stay Send.
    current_statement: AtomicU64,
}

impl HookState {
    fn emit(&self, event: crate::events::ServerEvent) {
        if let Some(sink) = &self.sink {
            sink.on_event(&event);
        }
    }
}

/// Emits [`ServerEvent::Close`](crate::events::ServerEvent::Close) when the
/// connection task leaves `handle_connection` on ANY path — clean logoff,
/// error return, cancellation — so consumers can pair Accept/Close exactly.
struct CloseEmitter<'a> {
    hooks: &'a HookState,
    start: std::time::Instant,
    statements: &'a AtomicU64,
}

impl Drop for CloseEmitter<'_> {
    fn drop(&mut self) {
        self.hooks.emit(crate::events::ServerEvent::Close {
            connection_id: self.hooks.connection_id,
            elapsed: self.start.elapsed(),
            statements: self.statements.load(Ordering::Relaxed),
        });
    }
}

/// Cursor registry entry: the streamed result plus the statement sequence
/// whose execute opened it (fetch events correlate back to the statement).
struct CursorEntry {
    cursor: BufferedCursor,
    statement_seq: u64,
    /// A SYS_REFCURSOR produced as a PL/SQL OUT bind: it has no SQL, so a
    /// no-SQL `0x5E` naming its id is the driver's refcursor *fetch* —
    /// serve rows from the live cursor instead of resolving a statement.
    refcursor: bool,
    /// How each LOB column travels, as the client last defined it.
    lob_cells: Vec<crate::lob::LobCell>,
}

/// The TNS/TTI wire server. Accepts Oracle client connections, runs the TNS
/// handshake and TTC authentication against the configured credential source,
/// then serves the session loop on top of whatever typed
/// [`BackendSession`](crate::contract::BackendSession) the factory produces.
/// It knows nothing about the database behind the factory.
pub struct Server {
    config: ServerConfig,
    factory: Arc<dyn OracleBackendFactory>,
}

impl Server {
    pub fn new(config: ServerConfig, factory: Arc<dyn OracleBackendFactory>) -> Self {
        Self { config, factory }
    }

    /// Bind `config.listen_addr` using `runtime` and start serving. Signal
    /// handling belongs to the host: await whatever triggers shutdown, then
    /// call [`ServerHandle::shutdown`].
    pub async fn start_with_runtime<R: AsyncRuntime>(self, runtime: R) -> Result<ServerHandle> {
        let listener = runtime.bind(&self.config.listen_addr).await?;
        self.start_with_listener_and_runtime(listener, runtime)
            .await
    }

    /// Start serving on a pre-bound runtime listener. Validates configuration
    /// and builds the TLS acceptor before reporting ready.
    pub async fn start_with_listener_and_runtime<R: AsyncRuntime>(
        self,
        listener: R::Listener,
        runtime: R,
    ) -> Result<ServerHandle> {
        let local_addr = listener.local_addr()?;
        // W1.3: a development fallback credential — one shared password for
        // every user — is convenient exactly as long as it cannot be reached
        // from the network. Refuse to serve it on a wildcard or non-loopback
        // bind rather than trusting deployments to notice.
        if self.config.credentials.is_development_fallback()
            && !crate::credentials::is_literal_loopback(local_addr.ip())
        {
            return Err(Error::Protocol(format!(
                "development fallback credentials are refused on non-loopback bind {local_addr}; configure per-user credentials or bind to loopback"
            )));
        }
        info!("tnswire server listening on {}", local_addr);
        match self.config.idle_timeout {
            Some(d) => info!("idle client reaping after {}s", d.as_secs()),
            None => info!("idle client reaping disabled"),
        }

        let tls_acceptor: Option<TlsAcceptor> = match (&self.config.tls_cert, &self.config.tls_key)
        {
            (None, None) => None,
            #[cfg(feature = "tcps")]
            (Some(cert), Some(key)) => match crate::tls::load_tls_acceptor(cert, key) {
                Ok(a) => {
                    info!("TCPS enabled (cert {})", cert.display());
                    Some(a)
                }
                Err(e) => return Err(e),
            },
            #[cfg(not(feature = "tcps"))]
            (Some(_), Some(_)) => {
                return Err(Error::Protocol(
                    "TLS configured but tnswire was built without the `tcps` feature".into(),
                ));
            }
            _ => {
                return Err(Error::Protocol(
                    "TLS requires both --tls-cert and --tls-key".into(),
                ));
            }
        };

        let (control_tx, control_rx) = async_channel::unbounded();
        let state = Arc::new(ServerState {
            local_addr,
            control: control_tx,
            sessions: std::sync::Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            accepted_total: AtomicU64::new(0),
        });
        let permits = self
            .config
            .max_sessions
            .map(|max| Arc::new(async_lock::Semaphore::new(max)));
        let supervisor = runtime.spawn(supervise(SuperviseArgs {
            runtime: runtime.clone(),
            listener,
            config: self.config.clone(),
            factory: self.factory.clone(),
            tls_acceptor,
            state: state.clone(),
            permits,
            control_rx,
        }));
        Ok(ServerHandle {
            state,
            supervisor: std::sync::Mutex::new(Some(Box::new(supervisor))),
        })
    }

    /// Run the server on `runtime` until `shutdown` resolves, then perform an
    /// orderly shutdown with [`ServerConfig::shutdown_grace`].
    pub async fn serve_until<R, F>(self, runtime: R, shutdown: F) -> Result<ShutdownReport>
    where
        R: AsyncRuntime,
        F: Future<Output = ()> + Send,
    {
        let grace = self.config.shutdown_grace;
        let handle = self.start_with_runtime(runtime).await?;
        shutdown.await;
        handle.shutdown(grace).await
    }

    /// Bind `config.listen_addr` on the default Tokio runtime and start
    /// serving. Signal handling belongs to the host: await whatever triggers
    /// shutdown, then call [`ServerHandle::shutdown`].
    #[cfg(feature = "runtime-tokio")]
    pub async fn start(self) -> Result<ServerHandle> {
        self.start_with_runtime(crate::runtime::TokioRuntime).await
    }

    /// Start serving on a pre-bound Tokio listener. Validates configuration and
    /// builds the TLS acceptor before reporting ready.
    #[cfg(feature = "runtime-tokio")]
    pub async fn start_with_listener(
        self,
        listener: tokio::net::TcpListener,
    ) -> Result<ServerHandle> {
        self.start_with_listener_and_runtime(
            crate::runtime::TokioTcpListener::new(listener),
            crate::runtime::TokioRuntime,
        )
        .await
    }

    /// Convenience wrapper matching the historical behaviour: serve until
    /// Ctrl-C/SIGTERM, then shut down with the configured grace. Hosts that
    /// embed the server should use [`Server::start`] and drive shutdown
    /// themselves.
    #[cfg(feature = "runtime-tokio")]
    pub async fn run(self) -> Result<()> {
        let handle = self.start().await?;
        shutdown_signal().await;
        let report = handle.shutdown(Duration::from_secs(5)).await?;
        info!(%report, "server stopped");
        Ok(())
    }
}

/// Start serving `config` + `factory` using any [`AsyncRuntime`] implementation.
pub async fn serve_with_runtime<R: AsyncRuntime>(
    runtime: R,
    config: ServerConfig,
    factory: Arc<dyn OracleBackendFactory>,
) -> Result<ServerHandle> {
    Server::new(config, factory)
        .start_with_runtime(runtime)
        .await
}

/// Convenience Tokio entrypoint equivalent to `Server::new(config, factory).start().await`.
#[cfg(feature = "runtime-tokio")]
pub async fn serve(
    config: ServerConfig,
    factory: Arc<dyn OracleBackendFactory>,
) -> Result<ServerHandle> {
    Server::new(config, factory).start().await
}

struct SuperviseArgs<R: AsyncRuntime> {
    runtime: R,
    listener: R::Listener,
    config: ServerConfig,
    factory: Arc<dyn OracleBackendFactory>,
    tls_acceptor: Option<TlsAcceptor>,
    state: Arc<ServerState>,
    permits: Option<Arc<async_lock::Semaphore>>,
    control_rx: async_channel::Receiver<Control>,
}

/// The supervisor owns the listening socket, the session task set and the
/// shutdown state machine. Nothing per-connection detaches: every session
/// task is spawned into the set and reaped here.
async fn supervise<R: AsyncRuntime>(args: SuperviseArgs<R>) -> ShutdownReport {
    let SuperviseArgs {
        runtime,
        listener,
        config,
        factory,
        tls_acceptor,
        state,
        permits,
        control_rx,
    } = args;
    let mut listener = Some(listener);
    let mut tasks: FuturesUnordered<R::JoinHandle<Result<()>>> = FuturesUnordered::new();
    let mut accepting = true;
    let mut control_closed = false;
    let mut shutdown_deadline: Option<Instant> = None;
    let mut report = ShutdownReport::default();
    let mut accept_backoff = Duration::ZERO;

    loop {
        let draining = shutdown_deadline.is_some();
        // Terminal condition of the graceful phase: nothing left to reap.
        if draining && tasks.is_empty() {
            break;
        }
        enum SuperviseEvent<S> {
            Control(std::result::Result<Control, async_channel::RecvError>),
            Joined(Option<std::result::Result<Result<()>, TaskJoinError>>),
            Deadline,
            Accepted(std::io::Result<(S, std::net::SocketAddr)>),
        }
        let event = {
            let ctrl_fut = if !control_closed {
                control_rx.recv().fuse()
            } else {
                Fuse::terminated()
            };
            let join_fut = if !tasks.is_empty() {
                tasks.next().fuse()
            } else {
                Fuse::terminated()
            };
            let deadline_fut = match shutdown_deadline {
                Some(deadline) => runtime
                    .sleep(deadline.saturating_duration_since(Instant::now()))
                    .fuse(),
                None => Fuse::terminated(),
            };
            let accept_fut = match &listener {
                Some(l) if accepting => l.accept().fuse(),
                _ => Fuse::terminated(),
            };
            futures_util::pin_mut!(ctrl_fut, join_fut, deadline_fut, accept_fut);
            futures_util::select_biased! {
                c = ctrl_fut => SuperviseEvent::Control(c),
                j = join_fut => SuperviseEvent::Joined(j),
                _ = deadline_fut => SuperviseEvent::Deadline,
                a = accept_fut => SuperviseEvent::Accepted(a),
            }
        };

        match event {
            SuperviseEvent::Control(control) => {
                let grace = match control {
                    Ok(Control::StopAccepting) => {
                        accepting = false;
                        // Dropping the socket makes the OS refuse new
                        // connections outright instead of leaving them in
                        // the backlog to hang.
                        drop(listener.take());
                        info!("admission closed; existing sessions continue");
                        continue;
                    }
                    Ok(Control::Shutdown(grace)) => grace,
                    // Control channel closed: every handle is gone.
                    Err(_) => {
                        control_closed = true;
                        Duration::ZERO
                    }
                };
                accepting = false;
                drop(listener.take());
                if shutdown_deadline.is_none() {
                    shutdown_deadline = Some(Instant::now() + grace);
                    info!(
                        grace_ms = grace.as_millis() as u64,
                        sessions = tasks.len(),
                        "shutdown requested"
                    );
                    // Co-operative phase: signal every live session.
                    let sessions: Vec<Arc<SessionCancel>> = state
                        .sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .values()
                        .cloned()
                        .collect();
                    for cancel in sessions {
                        cancel.cancel();
                    }
                }
            }
            SuperviseEvent::Joined(joined) => {
                if let Some(outcome) = joined {
                    count_outcome(&mut report, outcome);
                }
            }
            SuperviseEvent::Deadline => {
                // Grace expired: abort what remains, then reap with one
                // bounded wait; anything still running after that is counted
                // as timed out and never claimed as released.
                info!(
                    remaining = tasks.len(),
                    "shutdown grace elapsed; aborting live sessions"
                );
                for handle in tasks.iter_mut() {
                    handle.abort();
                }
                let abort_deadline = Instant::now() + Duration::from_secs(5);
                while !tasks.is_empty() {
                    let now = Instant::now();
                    if now >= abort_deadline {
                        break;
                    }
                    let next_fut = tasks.next();
                    let timeout_fut = runtime.sleep(abort_deadline - now);
                    futures_util::pin_mut!(next_fut, timeout_fut);
                    match futures_util::future::select(next_fut, timeout_fut).await {
                        futures_util::future::Either::Left((Some(outcome), _)) => {
                            count_outcome(&mut report, outcome);
                        }
                        futures_util::future::Either::Left((None, _)) => break,
                        futures_util::future::Either::Right(((), _)) => break,
                    }
                }
                report.timed_out = tasks.len() as u64;
                if report.timed_out > 0 {
                    warn!(
                        timed_out = report.timed_out,
                        "session tasks outlived the abort wait"
                    );
                }
                break;
            }
            SuperviseEvent::Accepted(accepted) => {
                let (stream, addr) = match accepted {
                    Ok(pair) => {
                        accept_backoff = Duration::ZERO;
                        pair
                    }
                    Err(e) => {
                        warn!(%e, "accept failed; backing off");
                        accept_backoff = if accept_backoff.is_zero() {
                            Duration::from_millis(10)
                        } else {
                            (accept_backoff * 2).min(Duration::from_millis(500))
                        };
                        runtime.sleep(accept_backoff).await;
                        continue;
                    }
                };
                // Admission control happens BEFORE spawning: at capacity the
                // connection is refused (dropped) exactly as the historical
                // wire contract required, and no detached task ever exists.
                let permit = match &permits {
                    Some(sem) => match sem.try_acquire_arc() {
                        Some(permit) => Some(permit),
                        None => {
                            warn!(%addr, "session limit reached; refusing connection");
                            drop(stream);
                            continue;
                        }
                    },
                    None => None,
                };
                let session_id = state.next_id.fetch_add(1, Ordering::Relaxed);
                state.accepted_total.fetch_add(1, Ordering::Relaxed);
                if let Err(error) = runtime.set_keepalive(&stream, true) {
                    warn!(session_id, %addr, %error, "could not enable TCP keepalive");
                }
                info!(session_id, %addr, "new connection");
                if let Some(sink) = &config.event_sink {
                    sink.on_event(&crate::events::ServerEvent::Accept {
                        connection_id: session_id,
                        peer: addr,
                    });
                }
                let cancel = SessionCancel::new();
                state
                    .sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(session_id, cancel.clone());
                let conn_config = config.clone();
                let acceptor = tls_acceptor.clone();
                let conn_factory = factory.clone();
                let registry = state.clone();
                let conn_runtime = runtime.clone();
                tasks.push(
                    runtime.spawn(
                        async move {
                            // The permit is held through handshake, login, cursor
                            // cleanup and final session release.
                            let _permit = permit;
                            let handler = run_connection(
                                conn_runtime,
                                stream,
                                acceptor,
                                session_id,
                                addr,
                                conn_config,
                                conn_factory,
                            )
                            .fuse();
                            let cancel_fut = cancel.cancelled().fuse();
                            futures_util::pin_mut!(handler, cancel_fut);
                            let outcome = futures_util::select_biased! {
                                outcome = handler => outcome,
                                _ = cancel_fut => {
                                    info!(session_id, "session cancelled by shutdown");
                                    Ok(())
                                }
                            };
                            registry
                                .sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&session_id);
                            match &outcome {
                                Err(Error::Io(e))
                                    if e.kind() == std::io::ErrorKind::UnexpectedEof =>
                                {
                                    debug!("connection closed before any TNS packet: {}", e)
                                }
                                Err(e) => warn!("connection handler error: {}", e),
                                Ok(()) => {}
                            }
                            outcome
                        }
                        .instrument(info_span!("oracle_session", session_id, %addr)),
                    ),
                );
            }
        }
    }
    report.accepted = state.accepted_total.load(Ordering::Relaxed);
    report
}

fn count_outcome(
    report: &mut ShutdownReport,
    outcome: std::result::Result<Result<()>, TaskJoinError>,
) {
    match outcome {
        Ok(Ok(())) => report.drained += 1,
        Ok(Err(_)) => {
            report.drained += 1;
            report.task_errors += 1;
        }
        Err(e) if e.is_cancelled() => report.cancelled += 1,
        Err(_) => report.task_errors += 1,
    }
}

/// A recovered plaintext password, overwritten when dropped on any path.
struct Zeroing(Vec<u8>);

impl Drop for Zeroing {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

async fn run_connection<R: AsyncRuntime>(
    runtime: R,
    stream: R::Stream,
    acceptor: Option<TlsAcceptor>,
    session_id: u64,
    addr: std::net::SocketAddr,
    config: ServerConfig,
    factory: Arc<dyn OracleBackendFactory>,
) -> Result<()> {
    #[cfg(feature = "tcps")]
    if let Some(acceptor) = acceptor {
        return match acceptor.accept(stream).await {
            Ok(tls) => {
                handle_connection(
                    crate::tns::TnsStream::new_tls(tls, runtime),
                    session_id,
                    addr,
                    config,
                    factory,
                )
                .await
            }
            Err(e) => {
                warn!(session_id, %e, "TLS handshake failed");
                Ok(())
            }
        };
    }
    #[cfg(not(feature = "tcps"))]
    let _ = acceptor;
    let mut plain = crate::tns::TnsStream::new(stream, runtime);
    // A plaintext listener refuses TLS clients explicitly (see
    // `refuse_tls_client_hello`); the handshake budget bounds the wait.
    plain.set_deadline(Some(Instant::now() + config.handshake_timeout));
    plain.set_idle_timeout(config.idle_timeout);
    plain.set_write_timeout(config.write_timeout);
    if plain.refuse_tls_client_hello().await? {
        warn!(
            session_id,
            "refused a TLS (tcps) client: this listener is plaintext only; \
             use plain tcp over loopback or a tunnel"
        );
        return Ok(());
    }
    handle_connection(plain, session_id, addr, config, factory).await
}

/// Whether `TNSWIRE_OCI_DEBUG` asks for OCI tracing, read once (see the
/// packet dump flag in `tns`).
fn oci_debug() -> bool {
    static DEBUG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DEBUG.get_or_init(|| std::env::var_os("TNSWIRE_OCI_DEBUG").is_some())
}

/// Resolves when the process receives SIGINT (Ctrl-C) or, on Unix, SIGTERM.
#[cfg(feature = "runtime-tokio")]
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Insertion-order-bounded map for the per-session statement caches (W1.1).
/// Overflow evicts the OLDEST insertion; a re-execute naming an evicted
/// statement then resolves nothing and fails with ORA-01001, which is the
/// correct response for a statement the server no longer knows — corruption
/// of the OCI client-side cache is the failure mode this prevents.
struct FifoCache<K: std::hash::Hash + Eq + Clone, V> {
    map: std::collections::HashMap<K, V>,
    order: std::collections::VecDeque<K>,
    cap: usize,
}

impl<K: std::hash::Hash + Eq + Clone, V> FifoCache<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            map: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn insert(&mut self, key: K, value: V) {
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.map.len() >= self.cap {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.map.remove(&oldest);
                }
                None => break,
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    fn remove(&mut self, key: &K) {
        if self.map.remove(key).is_some() {
            self.order.retain(|entry| entry != key);
        }
    }

    fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.map.iter()
    }
}

/// Cursor wrapper carrying explicit EOF plus the rows already pulled from the
/// backend but not yet delivered (G wire ownership). Without it, byte-capped
/// fetches had to either overshoot the pending-output budget by up to a whole
/// chunk or drop pulled rows; now the first excess encoded row — and anything
/// pulled behind it — waits here for the next fetch, so delivery stops exactly
/// at row boundaries at or below the budget and no row is ever lost or sent
/// ahead of demand.
struct BufferedCursor {
    inner: Box<dyn OracleCursor>,
    /// The backend's last batch; rows before `delivered` have been sent.
    pending: RowBatch,
    delivered: usize,
}

impl BufferedCursor {
    fn new(inner: Box<dyn OracleCursor>) -> Self {
        Self {
            inner,
            pending: RowBatch::new(),
            delivered: 0,
        }
    }

    fn has_pending(&self) -> bool {
        self.delivered < self.pending.len()
    }

    fn columns(&self) -> &[ColumnMeta] {
        self.inner.columns()
    }

    /// EOF is explicit: the cursor is done only when the backend is drained
    /// AND every retained row has been delivered.
    fn is_exhausted(&self) -> bool {
        self.inner.is_exhausted() && !self.has_pending()
    }

    async fn finish(&mut self) {
        self.pending = RowBatch::new();
        self.delivered = 0;
        self.inner.finish().await;
    }

    /// Pull up to `max_rows` rows, stopping at the first row boundary where
    /// the cumulative encoded value bytes would exceed `max_bytes` (W1.1
    /// pending-output budget). A single row larger than the whole budget is
    /// still delivered whole and alone — row integrity beats the soft byte
    /// limit — but never with a second row beside it. Rows pulled past the
    /// boundary stay in `pending` for the next fetch instead of overshooting.
    async fn pull_capped(&mut self, max_rows: usize, max_bytes: usize) -> Result<RowBatch> {
        let mut rows = RowBatch::new();
        let mut bytes = 0usize;
        // A batch shorter than asked ends at the budget or the result's end:
        // a further pull for this fetch would only retain rows.
        let mut pulled_short = false;
        while rows.len() < max_rows {
            if !self.has_pending() {
                if pulled_short || self.inner.is_exhausted() {
                    break;
                }
                // The backend stops near the remaining budget itself, so one
                // pull fills the fetch and little is retained.
                let asked = max_rows - rows.len();
                let piece = self
                    .inner
                    .next_batch(asked, max_bytes.saturating_sub(bytes).max(1))
                    .await?;
                if piece.is_empty() {
                    break;
                }
                pulled_short = piece.len() < asked;
                // A first batch that fits whole is sent as it is.
                if rows.is_empty() && piece.len() <= max_rows && piece.cost() <= max_bytes {
                    bytes = piece.cost();
                    rows = piece;
                    continue;
                }
                self.pending = piece;
                self.delivered = 0;
            }
            let row = self.pending.row(self.delivered);
            let cost = row.cost();
            if !rows.is_empty() && bytes + cost > max_bytes {
                break;
            }
            bytes += cost;
            rows.push_row(row);
            self.delivered += 1;
        }
        Ok(rows)
    }
}

/// Rows delivered in the Execute reply before client-driven Fetch.
///
/// oracle-rs negotiates no response-completion capability and sends a prefetch
/// of 1 for statements its classifier does not treat as queries; it still
/// consumes the whole first Execute batch, so legacy compact clients get the
/// normal query prefetch, bounded like the strict path.
fn has_long_columns(columns: &[ColumnMeta]) -> bool {
    columns
        .iter()
        .any(|column| matches!(column.oracle_type, 8 | 24))
}

fn first_batch_rows(oci_dialect: bool, response_completion: bool, prefetch: u32) -> usize {
    const DEFAULT_BATCH: usize = 100;
    const MAX_BATCH: usize = 50_000;
    if oci_dialect {
        // OCI's row buffer is sized to its prefetch count (2 by default); it
        // reads exactly that many from the Execute reply and pulls the rest
        // with Fetch.
        2
    } else if !response_completion {
        (prefetch as usize).clamp(DEFAULT_BATCH, MAX_BATCH)
    } else {
        // A modern Execute with zero iterations requests metadata only. The
        // client issues Fetch with its own row count after the describe.
        (prefetch as usize).min(MAX_BATCH)
    }
}

async fn handle_connection<R: AsyncRuntime>(
    mut tns: TnsStream<R>,
    session_id: u64,
    peer_addr: std::net::SocketAddr,
    config: ServerConfig,
    factory: Arc<dyn OracleBackendFactory>,
) -> Result<()> {
    tns.set_idle_timeout(config.idle_timeout);
    tns.set_write_timeout(config.write_timeout);
    tns.set_write_observer(config.write_observer.clone());
    // Lifecycle hooks exist for the whole connection — Accept/Close pairing is
    // exact even when the client never completes login.
    let hooks = HookState {
        sink: config.event_sink.clone(),
        connection_id: session_id,
        current_statement: AtomicU64::new(0),
    };
    let statement_count = AtomicU64::new(0);
    let mut next_statement_seq: u64 = 0;
    let _close_guard = CloseEmitter {
        hooks: &hooks,
        start: std::time::Instant::now(),
        statements: &statement_count,
    };
    // W1.1: absolute pre-login budget. A slow-drip client resetting the idle
    // timeout with one byte at a time still cannot stretch authentication
    // past this deadline.
    tns.set_deadline(Some(Instant::now() + config.handshake_timeout));

    // 1. Read CONNECT. A real Oracle listener answers the first CONNECT with a
    // bare RESEND (packet type 11, header only) and reads the CONNECT again
    // before it ACCEPTs — every supported client re-sends on RESEND. Matching
    // this puts python-oracledb thick's NS layer into the state where it will
    // later honour a server-initiated attention/RESET (statement_timeout ->
    // ORA-01013) instead of re-driving the Execute.
    let mut connect = tns.read_packet().await?;
    if connect.packet_type != PacketType::Connect {
        return Err(Error::Protocol("expected CONNECT packet".to_string()));
    }
    // Distinguish the OCI thick client from the thin drivers by CONNECT
    // service options: thick sends `0x0c41`, ODP.NET managed `0x0c01`,
    // python-oracledb thin / ojdbc thin lower still — bit `0x0040` is set only
    // by thick. For a thick client only, answer the first CONNECT with a bare
    // RESEND and read the CONNECT again, as a real listener does; that primes
    // its NS layer to honour a later server-initiated attention
    // (statement_timeout -> ORA-01013) rather than re-driving the Execute.
    // ODP.NET aborts the connection on an unexpected RESEND, so it must not
    // fire for anything but thick.
    let svc_opts = connect
        .payload
        .get(4..6)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .unwrap_or(0);
    if svc_opts & 0x0040 != 0 {
        tns.write_packet(PacketType::Resend, &[]).await?;
        connect = tns.read_packet().await?;
        if connect.packet_type != PacketType::Connect {
            return Err(Error::Protocol(
                "expected CONNECT packet after RESEND".to_string(),
            ));
        }
    }
    debug!(payload_len = connect.payload.len(), "received CONNECT");
    let (desired, minimum, descriptor) = crate::tns::parse_connect_payload(&connect.payload)?;
    debug!(
        "connect desired={} minimum={} descriptor={}",
        desired, minimum, descriptor
    );

    // 2. Send ACCEPT. The version must not exceed what the client offered — OCI
    // (`nsaccept`) rejects `server_version > client_version` with ORA-12592,
    // where the thin drivers tolerate it. The ACCEPT packet itself uses the
    // small-SDU header (2-byte length); the client switches to large SDU after
    // parsing it.
    let version = desired.clamp(300, 319);
    let accept_bytes = build_accept_response(version);
    debug!(payload_len = accept_bytes.len(), "sending ACCEPT");
    tns.write_packet(PacketType::Accept, &accept_bytes).await?;
    tns.set_mode(SduMode::Large);

    // 3. OOB check (protocol >= 318): oracle-rs only sends this when the ACCEPT
    // service options indicate CAN_RECV_ATTENTION (0x0400). We set service options
    // to 0x0001, so no OOB check is performed by the client.

    // 4-6. Pre-auth negotiation, driven by the TTC message type rather than a
    // fixed packet order. `oracle-rs` inlines the connect descriptor in the
    // CONNECT packet and goes straight to Protocol; thin drivers
    // (python-oracledb, JDBC) send a short CONNECT then the `(DESCRIPTION=…)`
    // descriptor as its own Data packet after ACCEPT. Loop until the auth
    // phase-one Function message arrives.
    const TTC_MSG_PROTOCOL: u8 = 0x01;
    const TTC_MSG_DATA_TYPES: u8 = 0x02;
    const TTC_MSG_FUNCTION: u8 = 0x03;
    // Wire behaviour is chosen from the capabilities the client negotiates in
    // the TTC handshake — the `TNS_CCAP_*` / `TNS_RCAP_*` vectors in the
    // DataTypes request and the ANO ("Secure Network Services") exchange —
    // exactly as a real Oracle server chooses it. No driver name is consulted.
    use crate::profile::WireProfile;
    let mut did_na_negotiation = false;
    let mut proto_req = wire::ProtocolRequest::default();
    let mut compile_caps: Vec<u8> = Vec::new();
    let mut runtime_caps: Vec<u8> = Vec::new();
    // Set once the OCI thick client is identified (from its caps, or — before
    // those arrive — from the Protocol-phase heuristic). Selects the OCI TTC
    // dialect for the rest of the session.
    let mut oci_dialect = false;
    let auth1 = loop {
        let pkt = tns.read_packet().await?;
        if pkt.packet_type != PacketType::Data || pkt.payload.len() < 3 {
            return Err(Error::Protocol(
                "expected a DATA packet during negotiation".to_string(),
            ));
        }
        // The ANO / NA ("Secure Network Services", `DE AD BE EF` …) exchange —
        // run by OCI, ojdbc *and* ODP.NET (python-oracledb thin and oracle-rs
        // set `TNS_NSI_DISABLE_NA`). Reply with the null-adapter response a
        // wallet-less server sends. This alone does NOT identify OCI.
        if wire::is_ano_negotiation(&pkt.payload) {
            // This server provides no encryption and no checksumming. A
            // client that REQUIRES either cannot be served: refuse with
            // ORA-12660 (the code a listener raises on incompatible
            // protection parameters) when the offer positively parses as
            // REQUIRED. ACCEPTED / REQUESTED clients negotiate down to none.
            let ano = match wire::parse_ano_request(&pkt.payload) {
                Ok(ano) => ano,
                Err(error) => {
                    // An offer this parser cannot read keeps the null-adapter
                    // reply; a client that truly requires protection refuses
                    // that reply itself.
                    warn!(session_id, %error, "unreadable ANO offer; replying with null adapters");
                    wire::AnoRequest::default()
                }
            };
            if let Some(what) = ano.unsatisfiable_requirement() {
                warn!(
                    session_id,
                    what, "client requires a protection this listener cannot provide"
                );
                tns.write_refuse(12660).await?;
                return Err(Error::Protocol(format!(
                    "ORA-12660: client requires {what}; this listener is plaintext only"
                )));
            }
            debug!(?ano, "NA negotiation packet; replying with null adapters");
            did_na_negotiation = true;
            tns.write_packet(PacketType::Data, &wire::build_ano_negotiation_response())
                .await?;
            continue;
        }
        match pkt.payload[2] {
            b'(' => {
                debug!(
                    len = pkt.payload.len(),
                    "received connect descriptor packet"
                );
            }
            TTC_MSG_PROTOCOL => {
                proto_req = wire::parse_protocol_request(&pkt.payload)?;
                // Only signal available this early: NA + the accepted-versions
                // list. OCI offers `[5]`; ojdbc `[5,4,3,2,1]`; ODP.NET `[]`.
                let probe =
                    WireProfile::new(did_na_negotiation, &proto_req, Vec::new(), Vec::new());
                oci_dialect = probe.probably_oci_at_protocol();
                tns.set_oci_client(oci_dialect);
                debug!(
                    banner = %proto_req.banner,
                    version = proto_req.version,
                    accepted = ?proto_req.accepted_versions,
                    did_na = did_na_negotiation,
                    oci_dialect,
                    "protocol negotiation"
                );
                let resp = if oci_dialect {
                    wire::build_protocol_response_oci()
                } else {
                    wire::build_protocol_response()
                };
                tns.write_packet(PacketType::Data, &resp).await?;
            }
            TTC_MSG_DATA_TYPES => {
                if let Ok((cc, rc)) = wire::parse_data_types_caps(&pkt.payload) {
                    compile_caps = cc;
                    runtime_caps = rc;
                }
                let probe = WireProfile::new(
                    did_na_negotiation,
                    &proto_req,
                    compile_caps.clone(),
                    runtime_caps.clone(),
                );
                // Now authoritative — from `TNS_CCAP_OCI1`.
                if probe.oci_dialect() != oci_dialect {
                    warn!(
                        protocol_guess = oci_dialect,
                        caps_says = probe.oci_dialect(),
                        "OCI-dialect guess disagreed with negotiated caps"
                    );
                }
                oci_dialect = probe.oci_dialect();
                tns.set_oci_client(oci_dialect);
                debug!(
                    field_version = probe.field_version(),
                    oci_dialect,
                    newer_describe_framing = probe.newer_describe_framing(),
                    response_completion = probe.wants_response_completion(),
                    na_without_version_list = probe.na_without_version_list(),
                    "datatypes negotiation"
                );
                let resp = if oci_dialect {
                    wire::build_data_types_response_oci()
                } else if probe.na_without_version_list() {
                    wire::build_data_types_response_na_no_verlist()
                } else {
                    wire::build_data_types_response(&pkt.payload)
                };
                tns.write_packet(PacketType::Data, &resp).await?;
            }
            TTC_MSG_FUNCTION => break pkt,
            other => {
                warn!(
                    msg_type = other,
                    "unexpected TTC message during negotiation"
                );
                return Err(Error::Protocol(format!(
                    "unexpected TTC message 0x{other:02x} before authentication"
                )));
            }
        }
    };
    let profile = WireProfile::new(did_na_negotiation, &proto_req, compile_caps, runtime_caps);
    // Wire-behaviour predicates for the rest of the session, each read from the
    // capabilities the client negotiated (via `WireProfile`) and named for the
    // protocol feature it gates — never for a driver:
    //   `oci_dialect`             — the OCI thick-client TTC dialect (`TNS_CCAP_OCI1`)
    //   `newer_describe_framing`   — the newer row/describe/end-of-call wire shape
    //                               (every `FIELD_VERSION >= 20.1` client, and OCI)
    //   `response_completion`     — client wants explicit end-of-response signals
    //                               (every client except oracle-rs 0.1.7)
    //   `na_without_version_list` — ran NA negotiation but sent an empty
    //                               protocol-version list; needs the shorter
    //                               datatypes response + long-form phase-two auth
    // They still pass as `bool` into the wire/describe builders; threading
    // `&WireProfile` there instead is the remaining cleanup.
    let oci_dialect = profile.oci_dialect();
    let na_without_version_list = profile.na_without_version_list();
    let newer_describe_framing = profile.newer_describe_framing() || oci_dialect;
    // ojdbc thin takes LOB locators in its own framing; OCI and ODP.NET
    // (which negotiates without a version list) are not served LOBs.
    let jdbc_lobs = profile.newer_describe_framing() && !oci_dialect && !na_without_version_list;
    let response_completion = profile.wants_response_completion();
    let username = if oci_dialect {
        let (user, pairs) = wire::parse_oci_auth(&auth1.payload);
        debug!(
            "OCI auth phase one user={user:?} pairs={:?}",
            pairs.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>()
        );
        user.ok_or_else(|| Error::Protocol("OCI auth phase one has no username".to_string()))?
    } else {
        let (username, pairs) = wire::parse_auth_phase_one_request(&auth1.payload)?;
        debug!(
            "auth phase one user={} pairs={:?}",
            username,
            pairs.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>()
        );
        username
    };

    // Resolve the Oracle username to a pre-declared password or pre-derived
    // verifier. The login is a challenge/response, so the server must hold the
    // password or verifier locally to verify the client's proof. An unknown
    // user with no fallback configured is rejected up front.
    let (auth_secret, mut auth_proof, auth_verification) =
        match config.credentials.resolve(&username) {
            Some(resolved) => (resolved.secret, resolved.proof, resolved.verification),
            None => {
                debug!("no credential for user {username:?}");
                tns.write_packet(
                    PacketType::Data,
                    &build_error_response(
                        response_completion,
                        newer_describe_framing,
                        oci_dialect,
                        1017,
                        "invalid username/password",
                    ),
                )
                .await?;
                return Ok(());
            }
        };

    // Auth verifier family follows the impersonated release. The 12c PBKDF2
    // verifier is required by python-oracledb thin and modern JDBC thin; the
    // 11g O5LOGON verifier is for older clients.
    // The 11g O5LOGON (MD5) verifier is what python-oracledb thin negotiates for
    // an 11g server. ojdbc's O5Logon helper is hardwired to O7L multi-round
    // (PBKDF2) and can't do the MD5 path, so serve it the 12c PBKDF2 verifier
    // even under an 11g persona — only the banner / release number
    // stay 11g.
    // Both ojdbc thin and ODP.NET managed hardwire O7L multi-round (PBKDF2) and
    // cannot do the 11g O5LOGON (MD5) path, so serve them the 12c verifier even
    // under an 11g persona (only the banner / release stay 11g).
    let use_11g =
        config.oracle_version == OracleVersion::V11g && !newer_describe_framing && !oci_dialect;
    let (mut auth_state, db_password) = match auth_secret {
        AuthSecret::Password(password) => {
            let state = if use_11g {
                AuthState::new_11g(password.clone())
            } else {
                AuthState::new_12c(password.clone())
            };
            (state, password)
        }
        AuthSecret::Verifier(verifier) => {
            let state = if use_11g {
                AuthState::new_11g_from_verifier(verifier.salt_11g, verifier.hash_11g)
            } else {
                AuthState::new_12c_from_verifier(
                    verifier.salt_12c,
                    verifier.rounds_12c,
                    verifier.key_12c,
                )
            };
            (state, String::new())
        }
    };

    let sesskey = hex_upper(&auth_state.phase_one_sesskey());
    let vfr = hex_upper(&auth_state.vfr_data);
    let response = if use_11g {
        wire::build_auth_phase_one_response_11g(&sesskey, &vfr)
    } else {
        let csk_salt = hex_upper(&auth_state.csk_salt.expect("12c state has CSK salt"));
        if oci_dialect {
            wire::build_auth_phase_one_response_oci(
                &sesskey,
                &vfr,
                &csk_salt,
                auth_state.vgen_count,
                auth_state.sder_count,
            )
        } else if na_without_version_list {
            wire::build_auth_phase_one_response_na_no_verlist(
                &sesskey,
                &vfr,
                &csk_salt,
                auth_state.vgen_count,
                auth_state.sder_count,
            )
        } else {
            wire::build_auth_phase_one_response_12c(
                &sesskey,
                &vfr,
                &csk_salt,
                auth_state.vgen_count,
                auth_state.sder_count,
            )
        }
    };
    tns.write_packet(PacketType::Data, &response).await?;

    // 7. Authentication phase two
    let auth2 = tns.read_packet().await?;
    if auth2.packet_type != PacketType::Data {
        return Err(Error::Protocol(
            "expected auth phase two DATA packet".to_string(),
        ));
    }
    let pairs2 = if oci_dialect {
        wire::parse_oci_auth(&auth2.payload).1
    } else if na_without_version_list {
        wire::parse_auth_phase_two_request_na_no_verlist(&auth2.payload)?.1
    } else {
        wire::parse_auth_phase_two_request(&auth2.payload)?.1
    };

    let mut client_sesskey = None;
    let mut auth_password = None;
    let mut speedy_key = None;
    for (k, v) in pairs2 {
        let s = String::from_utf8_lossy(&v).to_string();
        match k.as_str() {
            "AUTH_SESSKEY" => client_sesskey = Some(s),
            "AUTH_PASSWORD" => auth_password = Some(s),
            "AUTH_PBKDF2_SPEEDY_KEY" => speedy_key = Some(s),
            _ => {}
        }
    }

    let client_sesskey = client_sesskey
        .ok_or_else(|| Error::AuthenticationFailed("missing AUTH_SESSKEY".to_string()))?;
    let auth_password = auth_password
        .ok_or_else(|| Error::AuthenticationFailed("missing AUTH_PASSWORD".to_string()))?;

    if let Err(error) = auth_state.set_client_sesskey(&client_sesskey) {
        tns.write_packet(
            PacketType::Data,
            &build_error_response(
                response_completion,
                newer_describe_framing,
                oci_dialect,
                1017,
                "invalid username/password",
            ),
        )
        .await?;
        return Err(Error::AuthenticationFailed(error));
    }
    // The plaintext password is recovered only for a source that verifies it
    // itself; it is overwritten right after that call and never logged.
    let mut recovered_password = None;
    let password_result = if auth_verification.is_some() {
        auth_state
            .verify_password_recovering(&auth_password)
            .map(|password| recovered_password = Some(Zeroing(password)))
    } else {
        auth_state.verify_password(&auth_password)
    };
    if let Err(error) = password_result {
        tns.write_packet(
            PacketType::Data,
            &build_error_response(
                response_completion,
                newer_describe_framing,
                oci_dialect,
                1017,
                "invalid username/password",
            ),
        )
        .await?;
        return Err(Error::AuthenticationFailed(error));
    }
    if let Some(sk) = speedy_key
        && let Err(error) = auth_state.verify_speedy_key(&sk)
    {
        tns.write_packet(
            PacketType::Data,
            &build_error_response(
                response_completion,
                newer_describe_framing,
                oci_dialect,
                1017,
                "invalid username/password",
            ),
        )
        .await?;
        return Err(Error::AuthenticationFailed(error));
    }

    if let Some(verification) = &auth_verification {
        // The verification can run a slow key derivation, so it runs on the
        // runtime's blocking pool. The password moves into a guard that
        // overwrites it however the task ends, including a task that fails or
        // never runs; a failed task rejects the login.
        let password = recovered_password
            .take()
            .unwrap_or_else(|| Zeroing(Vec::new()));
        let verification = std::sync::Arc::clone(verification);
        let proof = tns
            .runtime()
            .spawn_blocking(move || verification.verify(&password.0))
            .await
            .unwrap_or_default();
        match proof {
            Some(proof) => auth_proof = Some(proof),
            None => {
                tns.write_packet(
                    PacketType::Data,
                    &build_error_response(
                        response_completion,
                        newer_describe_framing,
                        oci_dialect,
                        1017,
                        "invalid username/password",
                    ),
                )
                .await?;
                return Err(Error::AuthenticationFailed(
                    "credential source rejected the password".to_string(),
                ));
            }
        }
    }

    // 8. Authentication succeeded: hand the verified login to the backend
    // factory before sending the phase-two ack so connect-phase backend
    // rejections (such as ORA-01045 missing CREATE SESSION) surface as the
    // phase-two response instead of arriving after client logon succeeds.
    let login_username = username.clone();
    let login = LoginContext {
        username,
        password: db_password,
        peer_addr,
        oracle_version: config.oracle_version,
        session_id,
        profile: profile.clone(),
        proof: auth_proof,
    };
    // The session loop drives the typed session contract: factories vend
    // native typed sessions directly.
    let session: std::sync::Arc<dyn crate::contract::BackendSession> =
        match factory.open_typed_session(login).await {
            Ok(session) => session,
            Err(e) => {
                return backend_connect_error(
                    &mut tns,
                    e,
                    response_completion,
                    newer_describe_framing,
                    oci_dialect,
                )
                .await;
            }
        };

    let svr_response = hex_upper(&auth_state.svr_response());
    let sid = (session_id as u32).max(1);
    let auth2_response = if oci_dialect {
        wire::build_auth_phase_two_response_oci(&svr_response)
    } else if na_without_version_list {
        wire::build_auth_phase_two_response_na_no_verlist(
            &svr_response,
            sid,
            config.oracle_version.version_no(),
            config.oracle_version.release(),
            &config.db_unique_name,
            &config.service_name,
        )
    } else {
        wire::build_auth_phase_two_response(
            &svr_response,
            sid,
            config.oracle_version.version_no(),
            config.oracle_version.release(),
            &config.db_unique_name,
            &config.service_name,
        )
    };
    tns.write_packet(PacketType::Data, &auth2_response).await?;
    // Login complete: the absolute pre-login budget no longer applies —
    // long-lived sessions are bounded by the idle timeout alone.
    tns.set_deadline(None);
    hooks.emit(crate::events::ServerEvent::Login {
        connection_id: session_id,
        username: login_username,
    });
    // Statement metadata is scanned once per distinct text and reused on
    // reexecute; the cache is bounded per W1.1.
    let mut statements: FifoCache<String, std::sync::Arc<crate::contract::Statement>> =
        FifoCache::new(config.max_cached_statements);
    // A cached JDBC query can reexecute with zero iterations after a bind
    // descriptor change. Keep its last requested batch size even after EOF,
    // since an empty first batch is interpreted as EOF by older ojdbc.
    let mut query_prefetch: FifoCache<u16, (String, u32)> = FifoCache::new(
        config
            .max_cached_statements
            .max(config.max_cursors_per_session),
    );

    // 9. Main command loop. Multiple server cursors may be live at once so a
    // JDBC/ODP.NET statement-cache re-execute can name a cursor that still
    // holds SQL (and, while fetching, a streamed result).
    let mut cursors: std::collections::HashMap<u16, CursorEntry> = std::collections::HashMap::new();
    // Values behind the LOB locators handed to this client. Sized so one
    // row batch never evicts its own values.
    let mut lobs = crate::lob::LobStore::new(
        config
            .max_pending_output_bytes
            .saturating_mul(2)
            .max(64 * 1024 * 1024),
    );
    // The Oracle SQL text + bind datatype list of the statement last prepared on
    // this session's cursor. `REEXECUTE` / `REEXECUTE_AND_FETCH` re-run it
    // without re-sending either, so the server has to remember them.
    // The statements a re-execute can name, shared between the maps below:
    // a client re-running one statement adds no copies of it.
    let mut last_execute: Option<Arc<(String, Vec<wire::BindType>)>> = None;
    // One cancellation token per connection, armed for each request.
    let request_cancel = crate::contract::CancelToken::new();
    // OCI keys its client-side statement cache off the cursor id the server
    // reports; reusing one id for two different statements corrupts that cache
    // (segfault in the OCI library). Hand out a fresh id per Execute, starting
    // at 2 the way a real Oracle session does. Thin / jdbc clients ignore it.
    let mut cursor_id: u16 = if oci_dialect { 2 } else { 1 };
    // OCI caches prepared statements by SQL text and expects the server to
    // report the SAME cursor id for a repeated statement; a fresh id on a
    // re-execute mismatches its cache and it breaks the call. Map SQL -> id.
    let mut oci_cursor_ids: FifoCache<String, u16> = FifoCache::new(config.max_cached_statements);
    let mut oci_next_cursor_id: u16 = if oci_dialect { 3 } else { 1 };
    // OCI `REEXECUTE` (0x04) / `REEXECUTE_AND_FETCH` (0x4e) carry no SQL: the
    // client re-runs a statement it prepared earlier, identified by the request
    // sequence byte it also used on that statement's original `0x5E` Execute.
    // Map that seq -> (SQL, bind datatypes) so a re-execute resolves to the
    // right statement even when another statement ran in between.
    let mut oci_seq_to_sql: FifoCache<u8, Arc<(String, Vec<wire::BindType>)>> =
        FifoCache::new(config.max_cached_statements);
    // Reverse of `oci_cursor_ids`: the SQL + bind datatypes for a server cursor
    // id, so a `0x04` / `0x4e` that names its cursor resolves exactly (the seq
    // byte is unreliable — a re-execute after other calls uses a fresh seq).
    let mut oci_id_to_sql: FifoCache<u16, Arc<(String, Vec<wire::BindType>)>> =
        FifoCache::new(config.max_cached_statements);
    // Running total of rows handed to an OCI client for the current cursor
    // (Execute reply + every Fetch since); its end-of-call echoes this.
    let mut oci_rows_sent: u64 = 0;
    // Sequence byte of the most recent TTC FUNCTION message. A client BREAK
    // arrives as a marker packet with no seq of its own; the OCI error frame
    // returned during break recovery still needs one.
    let mut last_req_seq: u8 = 0;
    // Cursor ids closed by a COMMIT/ROLLBACK on a backend whose cursors do not
    // survive it; a later Fetch on one gets ORA-01002 instead of a silent
    // "no more rows".
    let mut closed_by_commit: std::collections::HashSet<u16> = std::collections::HashSet::new();
    loop {
        hooks.current_statement.store(0, Ordering::Relaxed);
        if session.session_lost() {
            warn!("backend session lost with uncommitted work; closing the client connection");
            break;
        }
        let mut req = tns.read_message().await?;
        // An Execute whose declared SQL is longer than what arrived: ojdbc
        // sends a long statement as a short header packet followed by the SQL
        // in further packets. Read until the declared text can be present.
        // The structural parse that proves a frame complete is the statement's
        // parse too: it is kept for the execute below while the payload is
        // this packet's own.
        let mut preparsed_execute = None;
        if req.packet_type == PacketType::Data
            && !oci_dialect
            && let Some(sql_len) = wire::execute_declared_sql_len(&req.payload)
            && req.payload.len() >= sql_len
        {
            match wire::parse_execute_request(&req.payload) {
                Err(Error::BufferUnderflow { .. }) => {}
                parsed => preparsed_execute = Some(parsed),
            }
        }
        if preparsed_execute.is_none()
            && req.packet_type == PacketType::Data
            && !oci_dialect
            && let Some(sql_len) = wire::execute_declared_sql_len(&req.payload)
        {
            let mut whole = req.payload.to_vec();
            while whole.len() < sql_len
                && tns
                    .append_continuation(&mut whole, std::time::Duration::from_secs(5))
                    .await?
            {}
            // SQL length alone is not the whole frame: hundreds of bind
            // descriptors/values can continue after the text, and ojdbc's first
            // fragment is not reliably the negotiated SDU size. Parse the frame
            // structurally and pull continuation packets until it is complete.
            // A complete frame is never followed by a speculative wait: the
            // client is waiting for our answer, so any idle wait here is added
            // to the latency of every statement.
            while wire::execute_frame_incomplete(&whole)
                && tns
                    .append_continuation(&mut whole, std::time::Duration::from_secs(5))
                    .await?
            {}
            req.payload = bytes::Bytes::from(whole);
        }
        // JDBC may split a LOB write before the declared CLR chunk ends.
        // Only a structurally incomplete request can consume a continuation.
        if req.packet_type == PacketType::Data
            && req.payload.get(2..4) == Some(&[0x03, crate::lob::LOB_FUNCTION])
            && matches!(
                crate::lob::parse_lob_request(&req.payload),
                Err(Error::BufferUnderflow { .. })
            )
        {
            let mut whole = req.payload.to_vec();
            while whole.len() < 64 * 1024 * 1024
                && matches!(
                    crate::lob::parse_lob_request(&whole),
                    Err(Error::BufferUnderflow { .. })
                )
                && tns
                    .append_continuation(&mut whole, std::time::Duration::from_secs(5))
                    .await?
            {}
            req.payload = bytes::Bytes::from(whole);
        }
        match req.packet_type {
            PacketType::Data => {
                if req.payload.len() < 4 {
                    continue;
                }
                // ojdbc prefixes deferred operations (mainly CLOSE_CURSORS) as a
                // PIGGYBACK message (type 0x11) in the same DATA packet as the
                // real FUNCTION message. The server manages its single streamed
                // cursor itself, so skip the piggyback and act on the embedded
                // `0x03` message.
                let payload: std::borrow::Cow<[u8]> = if req.payload.get(2) == Some(&0x11) {
                    // Where the server hands out a cursor id per statement, honour
                    // the client's deferred CLOSE_CURSORS: a cursor abandoned
                    // mid-stream otherwise keeps its backend stream (on
                    // the backend connection) and the next query waits on
                    // it forever. Thin clients that share one id keep the
                    // replace-on-execute behaviour.
                    if oci_dialect || newer_describe_framing {
                        for id in wire::piggyback_closed_cursors(&req.payload) {
                            query_prefetch.remove(&id);
                            if let Some(mut closed) = cursors.remove(&id) {
                                closed.cursor.finish().await;
                            }
                        }
                    }
                    match wire::strip_piggyback(&req.payload) {
                        Some(inner) => {
                            let mut framed = Vec::with_capacity(inner.len() + 2);
                            framed.extend_from_slice(&[0, 0]);
                            framed.extend_from_slice(inner);
                            std::borrow::Cow::Owned(framed)
                        }
                        None => std::borrow::Cow::Borrowed(&req.payload[..]),
                    }
                } else {
                    std::borrow::Cow::Borrowed(&req.payload[..])
                };
                if payload.len() < 4 {
                    continue;
                }
                let msg_type = payload[2];
                let func_code = payload[3];
                // TTC sequence byte; ojdbc thin rejects an end-of-call whose
                // call-number field does not echo it.
                let req_seq = payload.get(4).copied().unwrap_or(0);
                if msg_type == 0x03 {
                    last_req_seq = req_seq;
                }
                // 0x5E Execute, 0x4E REEXECUTE_AND_FETCH, 0x04 REEXECUTE.
                // Autocommit: the client asked for a commit after a successful
                // Execute (it sends no separate COMMIT).
                let autocommit = msg_type == 0x03
                    && matches!(func_code, 0x5E | 0x4E | 0x04)
                    && wire::execute_commit_requested(&payload, func_code, oci_dialect);
                if msg_type == 0x03 && matches!(func_code, 0x5E | 0x4E | 0x04) {
                    // A no-SQL `0x5E` whose cursor id names a live SYS_REFCURSOR
                    // out-bind cursor is the driver's refcursor fetch (observed
                    // from both ojdbc thin and python-oracledb against real
                    // Oracle): pull the next batch from that cursor and answer
                    // with row-header + rows, exactly like a fetch continuation.
                    // A define re-execute of a cursor with LOB columns: the
                    // client now says how it wants them and takes rows.
                    if func_code == 0x5E
                        && !oci_dialect
                        && (!newer_describe_framing || jdbc_lobs)
                        && let Some(define) = crate::lob::parse_define_request(&payload)
                        && let Some(entry) = cursors.get_mut(&define.cursor_id)
                        && crate::lob::has_lob_columns(entry.cursor.columns())
                    {
                        entry.lob_cells = define.cells(jdbc_lobs);
                        let batch = match define.prefetch {
                            0 => 100,
                            rows => (rows as usize).min(50_000),
                        };
                        let more = serve_lob_batch(
                            &mut tns,
                            session.as_ref(),
                            &hooks,
                            entry,
                            &mut lobs,
                            batch,
                            config.max_pending_output_bytes,
                            response_completion,
                            lob_framing(
                                jdbc_lobs,
                                crate::lob::RowsReply::Define,
                                define.cursor_id,
                                req_seq,
                            ),
                            req_seq,
                        )
                        .await?;
                        if !more && let Some(mut done) = cursors.remove(&define.cursor_id) {
                            done.cursor.finish().await;
                        }
                        continue;
                    }
                    if func_code == 0x5E && wire::execute_frame_has_no_sql(&payload) {
                        let refetch = wire::parse_execute_cursor_id(&payload)
                            .filter(|id| cursors.get(id).is_some_and(|e| e.refcursor));
                        if let Some(refetch_id) = refetch {
                            let batch = wire::reexecute_prefetch(&payload)
                                .map(|p| (p as usize).clamp(1, 50_000))
                                .unwrap_or(100);
                            let entry = cursors.get_mut(&refetch_id).expect("checked above");
                            let fetch_statement = entry.statement_seq;
                            let cur = &mut entry.cursor;
                            match race_break(
                                &mut tns,
                                session.as_ref(),
                                &hooks,
                                cur.pull_capped(
                                    if jdbc_lobs && has_long_columns(cur.columns()) {
                                        1
                                    } else {
                                        batch
                                    },
                                    config.max_pending_output_bytes,
                                ),
                            )
                            .await?
                            {
                                Ok(rows) => {
                                    let more = !cur.is_exhausted();
                                    hooks
                                        .current_statement
                                        .store(fetch_statement, Ordering::Relaxed);
                                    let response = if oci_dialect {
                                        wire::build_fetch_response_oci(
                                            cur.columns(),
                                            &rows,
                                            batch as u32,
                                            refetch_id,
                                            more,
                                            rows.len() as u64,
                                        )
                                    } else if newer_describe_framing {
                                        wire::build_fetch_response_jdbc(
                                            cur.columns(),
                                            &rows,
                                            refetch_id,
                                            more,
                                            req_seq,
                                        )
                                    } else {
                                        wire::build_fetch_response(
                                            &rows,
                                            refetch_id,
                                            more,
                                            response_completion,
                                        )
                                    };
                                    tns.write_packet(PacketType::Data, &response).await?;
                                    hooks.emit(crate::events::ServerEvent::Fetch {
                                        connection_id: session_id,
                                        statement_id: fetch_statement,
                                        rows: rows.len(),
                                    });
                                    if !more && let Some(mut done) = cursors.remove(&refetch_id) {
                                        done.cursor.finish().await;
                                    }
                                }
                                Err(e) => {
                                    if let Some(mut done) = cursors.remove(&refetch_id) {
                                        done.cursor.finish().await;
                                    }
                                    let (code, message, error_pos) = oracle_error_for_pos(&e);
                                    write_error_response(
                                        &mut tns,
                                        &hooks,
                                        oci_dialect,
                                        response_completion,
                                        newer_describe_framing,
                                        code,
                                        &message,
                                        error_pos,
                                        req_seq,
                                    )
                                    .await?;
                                }
                            }
                            continue;
                        }
                    }
                    // Execute, or re-execute of the statement already prepared on
                    // the cursor (`REEXECUTE` / `REEXECUTE_AND_FETCH` carry new
                    // bind values but no SQL and no describe).
                    let parsed = if func_code == 0x5E && oci_dialect {
                        wire::parse_execute_request_oci(&payload).or_else(|e| {
                            // A `0x5E` that re-parses a cached statement (a
                            // bind's type changed) omits the SQL — resolve it by
                            // the cursor id the frame names, then decode the
                            // (fresh) bind descriptors it still carries.
                            let hint = wire::parse_reparse_cursor_id_oci(&payload)
                                .and_then(|id| oci_id_to_sql.get(&id))
                                .or(last_execute.as_ref())
                                .map(|entry| &**entry);
                            match hint {
                                Some((sql, types)) => {
                                    wire::parse_reexecute_request_oci_ex(&payload, sql, types, true)
                                }
                                None => Err(e),
                            }
                        })
                    } else if func_code == 0x5E {
                        let parsed = match (preparsed_execute.take(), &payload) {
                            (Some(parsed), std::borrow::Cow::Borrowed(_)) => parsed,
                            _ => wire::parse_execute_request(&payload),
                        };
                        match parsed {
                            Ok(req) if !req.sql.is_empty() => Ok(req),
                            Ok(_) | Err(_) if wire::execute_frame_has_no_sql(&payload) => {
                                let hint = wire::parse_execute_cursor_id(&payload)
                                    .and_then(|id| oci_id_to_sql.get(&id))
                                    .or(last_execute.as_ref())
                                    .map(|entry| &**entry);
                                match hint {
                                    Some((sql, types)) => {
                                        wire::parse_execute_values_scan(&payload, sql, types)
                                            .or_else(|_| {
                                                wire::parse_reexecute_request(&payload, sql, types)
                                            })
                                            .and_then(|mut request| {
                                                // The value scan cannot read the preamble.
                                                // A cached 0x5e still carries the client's
                                                // requested row count in the Execute header.
                                                request.prefetch =
                                                    wire::execute_prefetch(&payload)?;
                                                Ok(request)
                                            })
                                    }
                                    None => wire::parse_execute_request(&payload),
                                }
                            }
                            other => other,
                        }
                    } else {
                        // Resolve the statement a bare REEXECUTE re-runs.
                        //
                        // OCI: the cursor id the frame names is authoritative —
                        // `oci_id_to_sql` is keyed with the exact id the server
                        // assigned and echoed in that statement's original `0x5E`
                        // response, so the client names it verbatim. Fall back to
                        // the seq byte, then the most-recent statement, only when
                        // the frame carries no id (id 0 = "current cursor").
                        //
                        // Thin: `oci_id_to_sql` is never populated and
                        // `parse_reexecute_cursor_id_oci` decodes an OCI
                        // fixed-width id, so `by_id` is always None. The seq-byte
                        // map must NOT be consulted here: `req_seq` is a wrapping
                        // u8, and after a large multi-batch fetch a later
                        // REEXECUTE's seq can alias a slot last written by an
                        // unrelated bind-carrying statement — the server would then
                        // load that statement's datatype list and demand a bind
                        // RowData marker the query re-execute never sends
                        // (ORA-01008, seen by bench `big_fetch_25k_rows`). Thin
                        // drivers re-parse (a full `0x5E` with SQL) on every
                        // statement change and the server streams a single cursor, so
                        // `last_execute` alone is the correct resolution.
                        let named_id = wire::parse_reexecute_cursor_id_oci(&payload, func_code);
                        let resolved = if oci_dialect {
                            named_id
                                .and_then(|id| oci_id_to_sql.get(&id))
                                .or_else(|| oci_seq_to_sql.get(&req_seq))
                                .or(last_execute.as_ref())
                                .map(|entry| &**entry)
                        } else {
                            wire::parse_reexecute_cursor_id(&payload)
                                .and_then(|id| oci_id_to_sql.get(&id))
                                .or(last_execute.as_ref())
                                .map(|entry| &**entry)
                        };
                        if oci_debug() {
                            eprintln!(
                                "OCI-DEBUG reexec func=0x{:02x} seq=0x{:02x} named_id={:?} \
                                 id_map={:?} resolved={:?}",
                                func_code,
                                req_seq,
                                named_id,
                                oci_id_to_sql
                                    .iter()
                                    .map(|(k, v)| (*k, v.0.chars().take(30).collect::<String>()))
                                    .collect::<Vec<_>>(),
                                resolved.map(|(s, _)| s.chars().take(40).collect::<String>()),
                            );
                        }
                        match resolved {
                            Some((sql, types)) if oci_dialect => {
                                wire::parse_reexecute_request_oci(&payload, sql, types)
                            }
                            // Without binds the header parser is exact. With
                            // binds, the value scan decodes the rows (temporal
                            // binds included) but knows nothing of the header,
                            // so the client's prefetch comes from the header:
                            // a zero prefetch sends more rows than the client
                            // asked for (python-oracledb: IndexError in row data).
                            Some((sql, types)) if types.is_empty() => {
                                wire::parse_reexecute_request(&payload, sql, types)
                            }
                            Some((sql, types)) => {
                                wire::parse_execute_values_scan(&payload, sql, types)
                                    .map(|mut scan| {
                                        scan.prefetch = wire::reexecute_prefetch(&payload)
                                            .unwrap_or(scan.prefetch);
                                        scan
                                    })
                                    .or_else(|_| {
                                        wire::parse_reexecute_request(&payload, sql, types)
                                    })
                            }
                            None => Err(Error::Protocol(
                                "reexecute with no prepared statement".to_string(),
                            )),
                        }
                    };
                    let mut execute = match parsed {
                        Ok(execute) => execute,
                        Err(e) => {
                            // A `0x5E` that carries no SQL text is ojdbc thin
                            // re-executing a statement it expects the server to have
                            // cached on a server-side cursor (its implicit
                            // statement cache). The server does not keep that cache
                            // on the thin/jdbc path, so answer the Oracle-correct
                            // "cursor has no statement" — ojdbc then re-parses
                            // and re-sends the SQL, which succeeds. This is
                            // expected traffic, not a fault, so it stays at
                            // debug level. Any other parse failure is a real
                            // malformed frame and keeps the louder `warn!`.
                            let stmt_cache_reexec =
                                func_code == 0x5E && wire::execute_frame_has_no_sql(&payload);
                            if stmt_cache_reexec {
                                debug!(
                                    "0x5E statement-cache re-execute with no cached \
                                        statement; asking client to re-parse (ORA-01003)"
                                );
                            } else {
                                warn!("could not parse execute request: {}", e);
                            }
                            if std::env::var_os("TNSWIRE_LOG_SQL").is_some() {
                                let n = payload.len().min(400);
                                eprintln!(
                                    "TNSWIRE_SQL  BAD-EXEC func=0x{:02x} len={} payload[..{}]={:02x?}",
                                    func_code,
                                    payload.len(),
                                    n,
                                    &payload[..n]
                                );
                            }
                            let (code, msg): (u32, &str) = if stmt_cache_reexec {
                                (1003, "ORA-01003: no statement parsed")
                            } else {
                                (1008, "")
                            };
                            let text = if msg.is_empty() {
                                e.to_string()
                            } else {
                                msg.to_string()
                            };
                            write_error_response(
                                &mut tns,
                                &hooks,
                                oci_dialect,
                                response_completion,
                                newer_describe_framing,
                                code,
                                &text,
                                0,
                                req_seq,
                            )
                            .await?;
                            continue;
                        }
                    };
                    // Temporary locators belong to this connection. Resolve
                    // them before the backend sees any bind or batch row.
                    let resolve_row = |row: &mut Vec<wire::BindValue>| {
                        for (bind, ty) in row.iter_mut().zip(&execute.bind_types) {
                            if matches!(ty.oracle_type, 8 | 112 | 113) {
                                lobs.resolve_bind(bind)?;
                            }
                        }
                        Ok::<_, Error>(())
                    };
                    let resolved = resolve_row(&mut execute.binds)
                        .and_then(|()| execute.bind_rows.iter_mut().try_for_each(resolve_row));
                    if let Err(error) = resolved {
                        let (code, message, pos) = oracle_error_for_pos(&error);
                        write_error_response(
                            &mut tns,
                            &hooks,
                            oci_dialect,
                            response_completion,
                            newer_describe_framing,
                            code,
                            &message,
                            pos,
                            req_seq,
                        )
                        .await?;
                        continue;
                    }
                    if newer_describe_framing && !oci_dialect {
                        if func_code != 0x5E {
                            if let Some(id) = wire::parse_reexecute_cursor_id(&payload) {
                                cursor_id = id;
                            }
                        } else if !execute.sql.is_empty() {
                            let named = wire::parse_execute_cursor_id(&payload).filter(|id| {
                                oci_id_to_sql
                                    .get(id)
                                    .is_some_and(|entry| entry.0 == execute.sql)
                            });
                            cursor_id = if let Some(id) = named {
                                id
                            } else {
                                // A fresh SQL-bearing Execute is a distinct
                                // statement even if another statement has the
                                // same SQL and a different fetch size.
                                let mut allocated = None;
                                for _ in 0..u16::MAX {
                                    let id = oci_next_cursor_id;
                                    oci_next_cursor_id = oci_next_cursor_id.wrapping_add(1).max(3);
                                    if !cursors.contains_key(&id)
                                        && oci_id_to_sql.get(&id).is_none()
                                    {
                                        allocated = Some(id);
                                        break;
                                    }
                                }
                                let Some(id) = allocated else {
                                    write_error_response(
                                        &mut tns,
                                        &hooks,
                                        oci_dialect,
                                        response_completion,
                                        newer_describe_framing,
                                        1000,
                                        "ORA-01000: maximum open cursors exceeded",
                                        0,
                                        req_seq,
                                    )
                                    .await?;
                                    continue;
                                };
                                query_prefetch.insert(id, (execute.sql.clone(), 0));
                                id
                            };
                        }
                    } else if (oci_dialect || newer_describe_framing) && func_code != 0x5E {
                        if let Some(id) = oci_cursor_ids.get(&execute.sql) {
                            cursor_id = *id;
                        }
                    }
                    if func_code == 0x5E && !execute.sql.is_empty() {
                        let entry = match &last_execute {
                            Some(last) if last.0 == execute.sql && last.1 == execute.bind_types => {
                                Arc::clone(last)
                            }
                            _ => Arc::new((execute.sql.clone(), execute.bind_types.clone())),
                        };
                        last_execute = Some(Arc::clone(&entry));
                        oci_seq_to_sql.insert(req_seq, Arc::clone(&entry));
                        if oci_dialect {
                            cursor_id = match oci_cursor_ids.get(&execute.sql) {
                                Some(id) => *id,
                                None => {
                                    let id = oci_next_cursor_id;
                                    oci_next_cursor_id = oci_next_cursor_id.wrapping_add(1).max(3);
                                    oci_cursor_ids.insert(execute.sql.clone(), id);
                                    id
                                }
                            };
                        }
                        oci_id_to_sql.insert(cursor_id, entry);
                    }

                    // `RETURNING … INTO :out` DML: strip the `INTO` clause so
                    // the backend sees a plain `RETURNING`, run it, and (for
                    // python-oracledb thin) hand the returned values back as OUT
                    // bind data. Other drivers frame OUT binds differently, so
                    // they get an "unimplemented" error rather than a silent drop.
                    // W2 typed dispatch: the wire decodes Oracle frame
                    // metadata and input shapes; the backend decides
                    // execution kinds and reports them typed. No
                    // statement-text dispatch remains in this loop.
                    //
                    // `RETURNING … INTO :out` framing is decode-side: only
                    // python-oracledb thin frames OUT binds this way, so
                    // other drivers get the explicit error rather than a
                    // silent drop — exactly the legacy gate.
                    let returning = wire::split_returning_into(&execute.sql);
                    if returning.is_some() && (!response_completion || newer_describe_framing) {
                        write_error_response(
                            &mut tns,
                            &hooks,
                            oci_dialect,
                            response_completion,
                            newer_describe_framing,
                            3001,
                            "RETURNING ... INTO bind is not supported for this driver",
                            0,
                            req_seq,
                        )
                        .await?;
                        continue;
                    }
                    if let Some((ora, detail)) = crate::ttc::reject_unsupported_sql(&execute.sql) {
                        write_error_response(
                            &mut tns,
                            &hooks,
                            oci_dialect,
                            response_completion,
                            newer_describe_framing,
                            ora,
                            detail,
                            0,
                            req_seq,
                        )
                        .await?;
                        continue;
                    }
                    debug!(bind_count = execute.binds.len(), "executing statement");
                    if oci_debug() {
                        eprintln!(
                            "OCI-DEBUG exec func=0x{:02x} seq=0x{:02x} sql={:?} raw[0..24]={:02x?}",
                            func_code,
                            req_seq,
                            execute.sql.chars().take(50).collect::<String>(),
                            &payload[..payload.len().min(48)],
                        );
                    }

                    // Statement metadata is scanned once per distinct text
                    // and reused across reexecutes of the same text.
                    let statement = match statements.get(&execute.sql) {
                        Some(scanned) => scanned.clone(),
                        None => {
                            let scanned = std::sync::Arc::new(crate::contract::Statement::new(
                                execute.sql.clone(),
                            ));
                            statements.insert(execute.sql.clone(), scanned.clone());
                            scanned
                        }
                    };
                    // Array bind / batch DML (`executemany`, JDBC batch): one
                    // SQL, many value rows. Input values are client-order,
                    // which is slot order for every well-formed driver shape.
                    let is_batch = execute.num_iters > 1 && execute.bind_rows.len() > 1;
                    // Each arm starts a generation no earlier cancellation reaches.
                    request_cancel.arm();
                    let cancel = request_cancel.clone();
                    let request = crate::contract::Request {
                        statement: statement.as_ref(),
                        input: if is_batch {
                            crate::contract::Input::Batch(&execute.bind_rows)
                        } else {
                            crate::contract::Input::Single(&execute.binds)
                        },
                        describe: DescribeCaps::for_client(
                            response_completion,
                            newer_describe_framing,
                            oci_dialect,
                            na_without_version_list,
                        ),
                        cancel,
                        auto_commit: autocommit,
                    };
                    next_statement_seq += 1;
                    let statement_seq = next_statement_seq;
                    statement_count.store(next_statement_seq, Ordering::Relaxed);
                    hooks
                        .current_statement
                        .store(statement_seq, Ordering::Relaxed);
                    let execute_start = std::time::Instant::now();
                    let outcome =
                        race_break(&mut tns, session.as_ref(), &hooks, session.execute(request))
                            .await?;
                    let execute_elapsed = execute_start.elapsed();
                    match &outcome {
                        Ok(crate::contract::Reply::Affected(n)) => {
                            hooks.emit(crate::events::ServerEvent::Execute {
                                connection_id: session_id,
                                statement_id: statement_seq,
                                elapsed: execute_elapsed,
                                rows_affected: Some(*n),
                            });
                        }
                        Ok(crate::contract::Reply::Returning { affected, .. }) => {
                            hooks.emit(crate::events::ServerEvent::Execute {
                                connection_id: session_id,
                                statement_id: statement_seq,
                                elapsed: execute_elapsed,
                                rows_affected: Some(*affected),
                            });
                        }
                        Ok(
                            crate::contract::Reply::Rows(_) | crate::contract::Reply::Plsql { .. },
                        ) => {
                            hooks.emit(crate::events::ServerEvent::Execute {
                                connection_id: session_id,
                                statement_id: statement_seq,
                                elapsed: execute_elapsed,
                                rows_affected: None,
                            });
                        }
                        Err(_) => {}
                    }
                    match outcome {
                        Ok(crate::contract::Reply::Rows(cur)) => {
                            if execute.prefetch != 0 {
                                query_prefetch
                                    .insert(cursor_id, (execute.sql.clone(), execute.prefetch));
                            }
                            let mut cur = BufferedCursor::new(cur);
                            // Replace this cursor id only; other open cursors
                            // stay live. The cursor already exists — for lazy
                            // cursors raising ORA-01000 here is
                            // indistinguishable from raising it before open,
                            // since no row has been pulled yet.
                            if let Some(mut old) = cursors.remove(&cursor_id) {
                                old.cursor.finish().await;
                            }
                            if cursors.len() >= config.max_cursors_per_session {
                                cur.finish().await;
                                warn!(
                                    session_id,
                                    cursors = cursors.len(),
                                    "session cursor budget exhausted; rejecting query with ORA-01000"
                                );
                                write_error_response(
                                    &mut tns,
                                    &hooks,
                                    oci_dialect,
                                    response_completion,
                                    newer_describe_framing,
                                    1000,
                                    "ORA-01000: maximum open cursors exceeded",
                                    0,
                                    req_seq,
                                )
                                .await?;
                                continue;
                            }
                            // A LOB result answers with its describe alone:
                            // thin clients either redefine the columns (and
                            // would discard rows sent now) or fetch next.
                            if crate::lob::has_lob_columns(cur.columns()) {
                                if oci_dialect || (newer_describe_framing && !jdbc_lobs) {
                                    cur.finish().await;
                                    write_error_response(
                                        &mut tns,
                                        &hooks,
                                        oci_dialect,
                                        response_completion,
                                        newer_describe_framing,
                                        22275,
                                        "LOB locators are not supported for this driver",
                                        0,
                                        req_seq,
                                    )
                                    .await?;
                                    continue;
                                }
                                let response = wire::build_query_response_ex(
                                    cur.columns(),
                                    &RowBatch::new(),
                                    cursor_id,
                                    true,
                                    response_completion,
                                    newer_describe_framing,
                                    req_seq,
                                    na_without_version_list,
                                );
                                tns.write_packet(PacketType::Data, &response).await?;
                                cursors.insert(
                                    cursor_id,
                                    CursorEntry {
                                        cursor: cur,
                                        statement_seq,
                                        refcursor: false,
                                        lob_cells: Vec::new(),
                                    },
                                );
                                continue;
                            }
                            // Rows are pulled from the backend incrementally
                            // and delivered via Execute + client-driven Fetch.
                            // The first batch honors the client's
                            // prefetch/array size.
                            let prefetch = if !oci_dialect
                                && newer_describe_framing
                                && func_code == 0x5E
                                && execute.prefetch == 0
                                && wire::execute_frame_has_no_sql(&payload)
                            {
                                query_prefetch
                                    .get(&cursor_id)
                                    .filter(|(sql, _)| *sql == execute.sql)
                                    .map_or(0, |(_, count)| *count)
                            } else {
                                execute.prefetch
                            };
                            // ojdbc consumes LONG as a stream before it can
                            // advance to the next row. Keep each such reply to
                            // one row regardless of the requested array size.
                            let batch = if jdbc_lobs && has_long_columns(cur.columns()) {
                                1
                            } else {
                                first_batch_rows(oci_dialect, response_completion, prefetch)
                            };
                            match race_break(
                                &mut tns,
                                session.as_ref(),
                                &hooks,
                                cur.pull_capped(batch, config.max_pending_output_bytes),
                            )
                            .await?
                            {
                                Ok(rows) => {
                                    let more = !cur.is_exhausted();
                                    // W2: query autocommit stays wire-side
                                    // because only the wire can sequence it
                                    // with cursor state — exactly the legacy
                                    // condition. Mutation autocommit is the
                                    // backend's, inside the typed execute.
                                    if autocommit
                                        && (!more || session.cursors_survive_commit())
                                        && let Err(e) = session.commit().await
                                    {
                                        cur.finish().await;
                                        let (code, message, error_pos) = oracle_error_for_pos(&e);
                                        write_error_response(
                                            &mut tns,
                                            &hooks,
                                            oci_dialect,
                                            response_completion,
                                            newer_describe_framing,
                                            code,
                                            &message,
                                            error_pos,
                                            req_seq,
                                        )
                                        .await?;
                                        continue;
                                    }
                                    oci_rows_sent = rows.len() as u64;
                                    let response = if oci_dialect {
                                        // 0x4e REEXECUTE_AND_FETCH omits the
                                        // leading DESCRIBE_INFO.
                                        wire::build_query_response_oci_ex(
                                            cur.columns(),
                                            &rows,
                                            cursor_id,
                                            more,
                                            func_code == 0x5E,
                                        )
                                    } else {
                                        wire::build_query_response_ex(
                                            cur.columns(),
                                            &rows,
                                            cursor_id,
                                            more,
                                            response_completion,
                                            newer_describe_framing,
                                            req_seq,
                                            na_without_version_list,
                                        )
                                    };
                                    tns.write_packet(PacketType::Data, &response).await?;
                                    hooks.emit(crate::events::ServerEvent::FirstBatch {
                                        connection_id: session_id,
                                        statement_id: statement_seq,
                                        rows: rows.len(),
                                        elapsed: execute_start.elapsed(),
                                    });
                                    if more {
                                        cursors.insert(
                                            cursor_id,
                                            CursorEntry {
                                                cursor: cur,
                                                statement_seq,
                                                refcursor: false,
                                                lob_cells: Vec::new(),
                                            },
                                        );
                                    } else {
                                        cur.finish().await;
                                    }
                                }
                                Err(e) => {
                                    warn_backend_error(session_id, "query", &execute.sql, &e);
                                    let (code, message, error_pos) = oracle_error_for_pos(&e);
                                    write_error_response(
                                        &mut tns,
                                        &hooks,
                                        oci_dialect,
                                        response_completion,
                                        newer_describe_framing,
                                        code,
                                        &message,
                                        error_pos,
                                        req_seq,
                                    )
                                    .await?;
                                }
                            }
                        }
                        Ok(crate::contract::Reply::Affected(rows_affected)) => {
                            // DDL-ness and the DML subtype are wire-framing
                            // metadata for the OCI end-of-call shape, decoded
                            // from the original Oracle text — never execution
                            // dispatch.
                            let is_ddl = is_ddl_statement(&execute.sql);
                            let resp = if oci_dialect && func_code == 0x04 {
                                // REEXECUTE of a cached statement: the client
                                // expects the compact end-of-call ack, not a
                                // fresh row-header / describe frame.
                                wire::build_reexecute_response_oci(rows_affected, req_seq)
                            } else if oci_dialect && is_ddl {
                                wire::build_ddl_response_oci(cursor_id, req_seq)
                            } else if oci_dialect {
                                wire::build_dml_response_oci(
                                    rows_affected,
                                    cursor_id,
                                    req_seq,
                                    wire::DmlKind::of(&execute.sql),
                                )
                            } else if newer_describe_framing {
                                wire::build_dml_response_jdbc(
                                    rows_affected,
                                    req_seq,
                                    if is_ddl { 0 } else { cursor_id },
                                )
                            } else {
                                build_dml_response(rows_affected)
                            };
                            tns.write_packet(PacketType::Data, &resp).await?;
                        }
                        Ok(crate::contract::Reply::Plsql {
                            bind_count,
                            outputs,
                        }) => {
                            // PL/SQL anonymous block with OUT binds. Scalar
                            // values are already Oracle-encoded; cursor outputs
                            // are registered as live server cursors here — the
                            // response embeds their ids, and the driver's
                            // no-SQL re-execute fetches rows from them.
                            if oci_dialect {
                                write_error_response(
                                    &mut tns,
                                    &hooks,
                                    oci_dialect,
                                    response_completion,
                                    newer_describe_framing,
                                    3001,
                                    "PL/SQL OUT binds are not supported for this driver",
                                    0,
                                    req_seq,
                                )
                                .await?;
                                continue;
                            }
                            // Consume the outputs into owned storage first so
                            // the encode step can borrow it freely.
                            let mut scalars: Vec<(usize, Option<Vec<u8>>)> = Vec::new();
                            let mut cursor_outputs: Vec<PendingCursorOut> = Vec::new();
                            let mut overflow = false;
                            for (slot, value) in outputs {
                                match value {
                                    crate::contract::PlsqlOutValue::Scalar(encoded) => {
                                        scalars.push((slot, encoded));
                                    }
                                    crate::contract::PlsqlOutValue::Cursor(cur) => {
                                        if cursors.len() + cursor_outputs.len()
                                            >= config.max_cursors_per_session
                                        {
                                            overflow = true;
                                            break;
                                        }
                                        let id = oci_next_cursor_id;
                                        oci_next_cursor_id =
                                            oci_next_cursor_id.wrapping_add(1).max(3);
                                        cursor_outputs.push((
                                            slot,
                                            id,
                                            cur.columns().to_vec(),
                                            cur,
                                        ));
                                    }
                                }
                            }
                            if overflow {
                                for (_, _, _, mut cur) in cursor_outputs {
                                    cur.finish().await;
                                }
                                write_error_response(
                                    &mut tns,
                                    &hooks,
                                    oci_dialect,
                                    response_completion,
                                    newer_describe_framing,
                                    1000,
                                    "ORA-01000: maximum open cursors exceeded",
                                    0,
                                    req_seq,
                                )
                                .await?;
                                continue;
                            }
                            let mut wire_outputs: Vec<(usize, wire::PlsqlOutWire<'_>)> =
                                Vec::with_capacity(scalars.len() + cursor_outputs.len());
                            for (slot, encoded) in &scalars {
                                wire_outputs.push((*slot, wire::PlsqlOutWire::Scalar(encoded)));
                            }
                            for (slot, id, columns, _) in &cursor_outputs {
                                wire_outputs.push((
                                    *slot,
                                    wire::PlsqlOutWire::Cursor {
                                        columns,
                                        cursor_id: *id,
                                    },
                                ));
                            }
                            wire_outputs.sort_by_key(|(slot, _)| *slot);
                            let response = wire::build_plsql_response(
                                bind_count,
                                &wire_outputs,
                                newer_describe_framing,
                                req_seq,
                                cursor_id,
                            );
                            tns.write_packet(PacketType::Data, &response).await?;
                            drop(wire_outputs);
                            for (_, id, _, cur) in cursor_outputs {
                                cursors.insert(
                                    id,
                                    CursorEntry {
                                        cursor: BufferedCursor::new(cur),
                                        statement_seq,
                                        refcursor: true,
                                        lob_cells: Vec::new(),
                                    },
                                );
                            }
                        }
                        Ok(crate::contract::Reply::Returning { affected, by_row }) => {
                            let input_bind_count =
                                returning.as_ref().map_or(execute.binds.len(), |ri| {
                                    execute
                                        .bind_types
                                        .len()
                                        .checked_sub(ri.out_bind_count)
                                        .unwrap_or(execute.binds.len())
                                });
                            let resp =
                                wire::build_returning_response(input_bind_count, &by_row, affected);
                            tns.write_packet(PacketType::Data, &resp).await?;
                        }
                        Err(e) => {
                            warn_backend_error(session_id, "execute", &execute.sql, &e);
                            let (code, message, error_pos) = oracle_error_for_pos(&e);
                            write_error_response(
                                &mut tns,
                                &hooks,
                                oci_dialect,
                                response_completion,
                                newer_describe_framing,
                                code,
                                &message,
                                error_pos,
                                req_seq,
                            )
                            .await?;
                        }
                    }
                } else if msg_type == 0x03 && func_code == 0x05 {
                    // Fetch: next batch from the open cursor.
                    let (fetch_cid, req_rows) = if oci_dialect {
                        wire::parse_fetch_request_oci(&payload).unwrap_or((cursor_id, 100))
                    } else {
                        wire::parse_fetch_request(&payload).unwrap_or((cursor_id, 100))
                    };
                    let fetch_cid = if fetch_cid == 0 { cursor_id } else { fetch_cid };
                    if !oci_dialect
                        && newer_describe_framing
                        && req_rows > 0
                        && wire::parse_fetch_request(&payload).is_ok()
                        && let Some((sql, _)) = oci_id_to_sql.get(&fetch_cid).map(|entry| &**entry)
                        && query_prefetch
                            .get(&fetch_cid)
                            .is_some_and(|(cached, _)| cached == sql)
                    {
                        query_prefetch.insert(fetch_cid, (sql.clone(), req_rows));
                    }
                    let batch = if oci_dialect {
                        (req_rows.clamp(1, 500)) as usize
                    } else {
                        (req_rows.clamp(1, 50_000)) as usize
                    };
                    match cursors.get_mut(&fetch_cid) {
                        Some(entry) if crate::lob::has_lob_columns(entry.cursor.columns()) => {
                            let more = serve_lob_batch(
                                &mut tns,
                                session.as_ref(),
                                &hooks,
                                entry,
                                &mut lobs,
                                batch,
                                config.max_pending_output_bytes,
                                response_completion,
                                lob_framing(
                                    jdbc_lobs,
                                    crate::lob::RowsReply::Fetch,
                                    fetch_cid,
                                    req_seq,
                                ),
                                req_seq,
                            )
                            .await?;
                            if !more && let Some(mut done) = cursors.remove(&fetch_cid) {
                                done.cursor.finish().await;
                            }
                        }
                        Some(entry) => {
                            let fetch_statement = entry.statement_seq;
                            let cur = &mut entry.cursor;
                            match race_break(
                                &mut tns,
                                session.as_ref(),
                                &hooks,
                                cur.pull_capped(
                                    if jdbc_lobs && has_long_columns(cur.columns()) {
                                        1
                                    } else {
                                        batch
                                    },
                                    config.max_pending_output_bytes,
                                ),
                            )
                            .await?
                            {
                                Ok(rows) => {
                                    let more = !cur.is_exhausted();
                                    hooks
                                        .current_statement
                                        .store(fetch_statement, Ordering::Relaxed);
                                    oci_rows_sent = oci_rows_sent.saturating_add(rows.len() as u64);
                                    let response = if oci_dialect {
                                        wire::build_fetch_response_oci(
                                            cur.columns(),
                                            &rows,
                                            req_rows,
                                            fetch_cid,
                                            more,
                                            oci_rows_sent,
                                        )
                                    } else if newer_describe_framing {
                                        wire::build_fetch_response_jdbc(
                                            cur.columns(),
                                            &rows,
                                            fetch_cid,
                                            more,
                                            req_seq,
                                        )
                                    } else {
                                        wire::build_fetch_response(
                                            &rows,
                                            fetch_cid,
                                            more,
                                            response_completion,
                                        )
                                    };
                                    tns.write_packet(PacketType::Data, &response).await?;
                                    hooks.emit(crate::events::ServerEvent::Fetch {
                                        connection_id: session_id,
                                        statement_id: fetch_statement,
                                        rows: rows.len(),
                                    });
                                    if !more && let Some(mut done) = cursors.remove(&fetch_cid) {
                                        done.cursor.finish().await;
                                    }
                                }
                                Err(e) => {
                                    if let Some(mut done) = cursors.remove(&fetch_cid) {
                                        done.cursor.finish().await;
                                    }
                                    let (code, message, error_pos) = oracle_error_for_pos(&e);
                                    write_error_response(
                                        &mut tns,
                                        &hooks,
                                        oci_dialect,
                                        response_completion,
                                        newer_describe_framing,
                                        code,
                                        &message,
                                        error_pos,
                                        req_seq,
                                    )
                                    .await?;
                                }
                            }
                        }
                        None if closed_by_commit.remove(&fetch_cid) => {
                            write_error_response(
                                &mut tns,
                                &hooks,
                                oci_dialect,
                                response_completion,
                                newer_describe_framing,
                                1002,
                                "ORA-01002: fetch out of sequence",
                                0,
                                req_seq,
                            )
                            .await?;
                        }
                        None => {
                            // A fetch after the cursor is exhausted/closed. OCI
                            // clients will stall on `call_timeout` if handed the
                            // lenient frame, so give them the OCI empty-complete
                            // fetch shape.
                            let response = if oci_dialect {
                                wire::build_fetch_response_oci(
                                    &[],
                                    &RowBatch::new(),
                                    req_rows,
                                    cursor_id,
                                    false,
                                    oci_rows_sent,
                                )
                            } else {
                                wire::build_fetch_response(
                                    &RowBatch::new(),
                                    0,
                                    false,
                                    response_completion,
                                )
                            };
                            tns.write_packet(PacketType::Data, &response).await?;
                        }
                    }
                } else if msg_type == 0x03 && func_code == 0x09 {
                    // Logoff. ojdbc thin does a synchronous LOGOFF RPC and waits
                    // for the end-of-call reply before closing the socket;
                    // dropping it straight away surfaces as ORA-03113 client-side.
                    for (_, mut cur) in cursors.drain() {
                        cur.cursor.finish().await;
                    }
                    // A clean logoff commits in Oracle (an abrupt disconnect
                    // rolls back, which dropping the backend connection does).
                    // W1.3: the commit outcome is propagated whenever a reply
                    // is still possible — the client must not believe its work
                    // committed when it did not.
                    if let Err(e) = session.commit().await {
                        warn!("commit on logoff failed: {}", e);
                        let (code, message, error_pos) = oracle_error_for_pos(&e);
                        let _ = write_error_response(
                            &mut tns,
                            &hooks,
                            oci_dialect,
                            response_completion,
                            newer_describe_framing,
                            code,
                            &message,
                            error_pos,
                            req_seq,
                        )
                        .await;
                        break;
                    }
                    if oci_dialect {
                        let _ = tns
                            .write_packet(PacketType::Data, &wire::build_logoff_response_oci())
                            .await;
                    } else if newer_describe_framing {
                        let _ = tns
                            .write_packet(
                                PacketType::Data,
                                &wire::build_dml_response_jdbc(0, req_seq, 0),
                            )
                            .await;
                    }
                    break;
                } else if msg_type == 0x03 && matches!(func_code, 0x0e | 0x0f) {
                    // COMMIT (14) / ROLLBACK (15): thin drivers issue these as
                    // their own TTC function, not as an Execute.
                    if !session.cursors_survive_commit() {
                        for (id, mut cur) in cursors.drain() {
                            cur.cursor.finish().await;
                            closed_by_commit.insert(id);
                        }
                    }
                    let done = if func_code == 0x0e {
                        session.commit().await
                    } else {
                        session.rollback().await
                    };
                    match done {
                        Ok(()) => {
                            let resp = if oci_dialect {
                                wire::build_txn_response_oci()
                            } else if newer_describe_framing {
                                wire::build_dml_response_jdbc(0, req_seq, 0)
                            } else {
                                wire::build_dml_response(0)
                            };
                            tns.write_packet(PacketType::Data, &resp).await?;
                        }
                        Err(e) => {
                            let (code, message, error_pos) = oracle_error_for_pos(&e);
                            write_error_response(
                                &mut tns,
                                &hooks,
                                oci_dialect,
                                response_completion,
                                newer_describe_framing,
                                code,
                                &message,
                                error_pos,
                                req_seq,
                            )
                            .await?;
                        }
                    }
                } else if msg_type == 0x03
                    && func_code == crate::lob::LOB_FUNCTION
                    && !oci_dialect
                    && (!newer_describe_framing || jdbc_lobs)
                {
                    // ojdbc 11 also sends function 0x60 as a session-state call
                    // at close; it does not parse as a LOB operation and is
                    // answered with the error frame below, as before.
                    let answered = crate::lob::parse_lob_request(&payload).and_then(|request| {
                        crate::lob::answer_lob_request(
                            &request,
                            &mut lobs,
                            response_completion,
                            jdbc_lobs.then_some(req_seq),
                        )
                    });
                    match answered {
                        Ok(response) => tns.write_packet(PacketType::Data, &response).await?,
                        Err(e) => {
                            let (code, message, error_pos) = oracle_error_for_pos(&e);
                            write_error_response(
                                &mut tns,
                                &hooks,
                                oci_dialect,
                                response_completion,
                                newer_describe_framing,
                                code,
                                &message,
                                error_pos,
                                req_seq,
                            )
                            .await?;
                        }
                    }
                } else if msg_type == 0x03 && func_code == 0x3b {
                    // OVERSION (func 59): ojdbc thin asks for the server banner
                    // and packed release number during getMetaData(); OCI issues
                    // it right after auth.
                    let resp = if oci_dialect {
                        wire::build_oversion_response_oci(config.oracle_version.banner())
                    } else {
                        wire::build_oversion_response(
                            config.oracle_version.banner(),
                            config.oracle_version.version_no(),
                        )
                    };
                    tns.write_packet(PacketType::Data, &resp).await?;
                } else if msg_type == 0x03 {
                    match crate::ttc::FunctionCode::from_u8(func_code).dispatch() {
                        crate::ttc::Dispatch::NoOp => {
                            let resp = if newer_describe_framing {
                                wire::build_dml_response_jdbc(0, req_seq, 0)
                            } else {
                                wire::build_dml_response(0)
                            };
                            tns.write_packet(PacketType::Data, &resp).await?;
                        }
                        crate::ttc::Dispatch::Unimplemented { ora, detail } => {
                            warn!(
                                "TTC function 0x{:02x} is not implemented (ORA-{:05}); \
                                 message head {:02x?}",
                                func_code,
                                ora,
                                &payload[..payload.len().min(24)]
                            );
                            write_error_response(
                                &mut tns,
                                &hooks,
                                oci_dialect,
                                response_completion,
                                newer_describe_framing,
                                ora,
                                detail,
                                0,
                                req_seq,
                            )
                            .await?;
                        }
                        _ => {
                            write_error_response(
                                &mut tns,
                                &hooks,
                                oci_dialect,
                                response_completion,
                                newer_describe_framing,
                                3001,
                                "feature not implemented",
                                0,
                                req_seq,
                            )
                            .await?;
                        }
                    }
                }
            }
            PacketType::Marker => {
                // marker payload byte 3: 1 = BREAK, 2 = RESET.
                let marker_type = req.payload.get(2).copied().unwrap_or(0);
                tns.write_packet(PacketType::Marker, &[0x02, 0x00, 0x02])
                    .await?;
                if marker_type == 0x02 {
                    // After the client's RESET, a driver's break-recovery blocks
                    // waiting for an error Data packet that explains why the
                    // call was interrupted. Without it the OCI client re-sends
                    // RESET markers forever (and thin `_reset()` just hangs).
                    // Answer with ORA-01013.
                    if oci_dialect {
                        tns.write_packet(
                            PacketType::Data,
                            &wire::build_timeout_error_response_oci(last_req_seq),
                        )
                        .await?;
                    } else {
                        tns.write_packet(
                            PacketType::Data,
                            &build_error_response(
                                response_completion,
                                newer_describe_framing,
                                oci_dialect,
                                1013,
                                "user requested cancel of current operation",
                            ),
                        )
                        .await?;
                    }
                }
            }
            PacketType::Abort | PacketType::Null => {
                break;
            }
            _ => {
                warn!("unexpected packet type {:?}", req.packet_type);
            }
        }
    }

    Ok(())
}

/// Pull one batch from a LOB cursor and send it, locators in place of LOB
/// content. Returns whether the cursor stays open.
#[allow(clippy::too_many_arguments)]
/// The framing of a LOB batch for the connected client.
fn lob_framing(
    jdbc: bool,
    reply: crate::lob::RowsReply,
    cursor_id: u16,
    req_seq: u8,
) -> crate::lob::LobFraming {
    if jdbc {
        crate::lob::LobFraming::Jdbc { cursor_id, req_seq }
    } else {
        crate::lob::LobFraming::Thin(reply)
    }
}

// The LOB batch reply needs the connection, the session, the cursor entry,
// the framing choices and the store together.
#[allow(clippy::too_many_arguments)]
async fn serve_lob_batch<R: AsyncRuntime>(
    tns: &mut TnsStream<R>,
    session: &dyn crate::contract::BackendSession,
    hooks: &HookState,
    entry: &mut CursorEntry,
    lobs: &mut crate::lob::LobStore,
    batch: usize,
    budget: usize,
    response_completion: bool,
    framing: crate::lob::LobFraming,
    req_seq: u8,
) -> Result<bool> {
    // The store holds content until it is read, so it counts like pending
    // output: `budget` cuts the batch the same way.
    let pulled = race_break(tns, session, hooks, entry.cursor.pull_capped(batch, budget)).await?;
    match pulled {
        Ok(rows) => {
            let more = !entry.cursor.is_exhausted();
            hooks
                .current_statement
                .store(entry.statement_seq, Ordering::Relaxed);
            let sent = rows.len();
            let response = crate::lob::build_rows_response(
                entry.cursor.columns(),
                &rows,
                &entry.lob_cells,
                lobs,
                more,
                response_completion,
                framing,
            );
            tns.write_packet(PacketType::Data, &response).await?;
            hooks.emit(crate::events::ServerEvent::Fetch {
                connection_id: hooks.connection_id,
                statement_id: entry.statement_seq,
                rows: sent,
            });
            Ok(more)
        }
        Err(e) => {
            let (code, message, error_pos) = oracle_error_for_pos(&e);
            // Only compact thin and ojdbc reach a LOB cursor.
            let jdbc = matches!(framing, crate::lob::LobFraming::Jdbc { .. });
            write_error_response(
                tns,
                hooks,
                false,
                response_completion,
                jdbc,
                code,
                &message,
                error_pos,
                req_seq,
            )
            .await?;
            Ok(false)
        }
    }
}

fn warn_backend_error(session_id: u64, operation: &str, translated_sql: &str, error: &Error) {
    let sql = translated_sql.chars().take(512).collect::<String>();
    warn!(
        session_id,
        operation,
        translated_sql = %sql,
        error = %error,
        "backend query failed"
    );
}

async fn backend_connect_error<R: AsyncRuntime>(
    tns: &mut TnsStream<R>,
    error: Error,
    response_completion: bool,
    newer_describe_framing: bool,
    oci_dialect: bool,
) -> Result<()> {
    let (code, message, error_pos) = oracle_error_for_pos(&error);
    tns.write_packet(
        PacketType::Data,
        &build_error_response_at(
            response_completion,
            newer_describe_framing,
            oci_dialect,
            code,
            &message,
            error_pos,
            // Connect-phase error: no statement request sequence exists yet.
            0,
        ),
    )
    .await?;
    Err(error)
}

/// Await `fut`, but if the client sends a TNS Marker (OCIBreak / Ctrl-C) while
/// it is still running, cancel the in-flight backend statement and keep waiting
/// for `fut` to unwind (it will surface SQLSTATE `57014` → ORA-01013). The
/// marker is acknowledged per protocol. An `Err` return is a client I/O error
/// and should tear the session down.
async fn race_break<R: AsyncRuntime, T>(
    tns: &mut TnsStream<R>,
    session: &dyn crate::contract::BackendSession,
    hooks: &HookState,
    fut: impl std::future::Future<Output = T>,
) -> Result<T> {
    futures_util::pin_mut!(fut);
    // Pipelined non-marker packets read while racing the statement. They are
    // returned to the stream — in original order — on every exit path, so
    // the next statement dispatch observes them exactly as if they had
    // arrived after the response.
    let mut buffered: Vec<Packet> = Vec::new();
    let result = race_break_inner(tns, session, hooks, &mut buffered, &mut fut).await;
    for packet in buffered.into_iter().rev() {
        tns.unread_packet(packet);
    }
    result
}

async fn race_break_inner<R: AsyncRuntime, T>(
    tns: &mut TnsStream<R>,
    session: &dyn crate::contract::BackendSession,
    hooks: &HookState,
    buffered: &mut Vec<Packet>,
    fut: &mut std::pin::Pin<&mut impl std::future::Future<Output = T>>,
) -> Result<T> {
    loop {
        enum RaceEvent<T> {
            Done(T),
            Packet(Result<Packet>),
        }
        let event = {
            let fut_branch = (&mut *fut).fuse();
            let read_branch = tns.read_packet().fuse();
            futures_util::pin_mut!(fut_branch, read_branch);
            futures_util::select_biased! {
                out = fut_branch => RaceEvent::Done(out),
                pkt = read_branch => RaceEvent::Packet(pkt),
            }
        };
        match event {
            RaceEvent::Done(out) => return Ok(out),
            RaceEvent::Packet(pkt) => match pkt {
                Ok(p) if p.packet_type == PacketType::Marker => {
                    warn!("client break received; cancelling backend statement");
                    hooks.emit(crate::events::ServerEvent::Cancel {
                        connection_id: hooks.connection_id,
                    });
                    session.cancel().await;
                    tns.write_packet(PacketType::Marker, &[0x02, 0x00, 0x02])
                        .await?;
                }
                Ok(p) => {
                    // A pipelining client may already have sent its next
                    // request. It must be dispatched in order after this
                    // statement completes — never dropped.
                    warn!(
                        "buffering unexpected {:?} packet received mid-statement",
                        p.packet_type
                    );
                    buffered.push(p);
                }
                Err(e) => return Err(e),
            },
        }
    }
}

/// Send a TTC error to the client, choosing the wire form for the driver.
///
/// An OCI thick client raises an ordinary error (parse failure, constraint
/// violation, trigger RAISE) straight from an inline `0x04` end-of-call DATA
/// frame — no marker exchange. An earlier revision ran a BREAK/RESET marker
/// dance here and python-oracledb thick re-drove the same Execute, eventually
/// wedging the session, so those are delivered inline.
///
/// ORA-01013 from a server-side PG `statement_timeout` is the hard case: the
/// thick client special-cases a *received* ORA-01013 as a stale cancel and
/// re-drives the Execute regardless. `ALTER SYSTEM CANCEL SQL` on a live
/// server delivers it via a TCP urgent byte + a single in-band RESET marker +
/// the error frame; the server reproduces that shape, but the thick client still
/// re-drives (its thin path and oracle-rs accept it fine). Left as a known
/// gap — see `build_timeout_error_response_oci`.
#[allow(clippy::too_many_arguments)]
async fn write_error_response<R: AsyncRuntime>(
    tns: &mut TnsStream<R>,
    hooks: &HookState,
    oci_dialect: bool,
    response_completion: bool,
    newer_describe_framing: bool,
    code: u32,
    message: &str,
    error_pos: u16,
    req_seq: u8,
) -> Result<()> {
    hooks.emit(crate::events::ServerEvent::Error {
        connection_id: hooks.connection_id,
        statement_id: match hooks.current_statement.load(Ordering::Relaxed) {
            0 => None,
            seq => Some(seq),
        },
        oracle_code: code,
    });
    if oci_dialect {
        if code == 1013 {
            // Best-effort attention handshake for a server-initiated cancel,
            // matching a live `ALTER SYSTEM CANCEL SQL` capture: TCP urgent
            // byte, one in-band RESET marker, wait for the client's echo, then
            // the byte-exact ORA-01013 end-of-call frame. python-oracledb thick
            // still re-drives; the thin path accepts it.
            tns.send_urgent_byte(0x21).await;
            tns.write_oci_marker(0x02).await?; // RESET (flag 0x20)
            tns.drain_markers(1).await?; // client's RESET echo
            tns.write_packet(
                PacketType::Data,
                &wire::build_timeout_error_response_oci(req_seq),
            )
            .await
        } else {
            tns.write_packet(
                PacketType::Data,
                &wire::build_error_response_oci(code, message, error_pos, req_seq),
            )
            .await
        }
    } else {
        tns.write_packet(
            PacketType::Data,
            &build_error_response_at(
                response_completion,
                newer_describe_framing,
                false,
                code,
                message,
                error_pos,
                req_seq,
            ),
        )
        .await
    }
}

fn is_ddl_statement(sql: &str) -> bool {
    let first = sql.split_whitespace().next().unwrap_or_default();
    [
        "CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME", "COMMENT", "REFRESH",
    ]
    .iter()
    .any(|keyword| first.eq_ignore_ascii_case(keyword))
}

#[cfg(test)]
fn oracle_error_for(error: &Error) -> (u32, String) {
    let (code, message, _pos) = oracle_error_for_pos(error);
    (code, message)
}

/// Map a backend [`Error`] to an Oracle `(error_code, message, error_pos)`.
/// `error_pos` is the 1-based statement character position the backend
/// reported (0 = none), for the Oracle `error_pos` field.
///
/// [`Error::Ora`] already knows its Oracle identity and passes straight
/// through. [`Error::Backend`] is heuristic: when `detail` is shaped as
/// `"<SQLSTATE>: <message>"` the standard SQLSTATE is mapped to the closest
/// Oracle error code (the table covers both the PostgreSQL and the MariaDB
/// SQLSTATE families, plus message-text fallbacks); anything else becomes
/// ORA-00900 with the detail text.
fn oracle_error_for_pos(error: &Error) -> (u32, String, u16) {
    let (detail, position) = match error {
        Error::Backend { detail, position } => (
            detail.clone(),
            position.unwrap_or(0).min(u16::MAX as u32) as u16,
        ),
        Error::Ora {
            code,
            message,
            position,
        } => {
            return (
                *code,
                message.clone(),
                position.unwrap_or(0).min(u16::MAX as u32) as u16,
            );
        }
        Error::SessionLost(detail) => {
            return (
                3113,
                format!("end-of-file on communication channel ({detail})"),
                0,
            );
        }
        other => return (900, other.to_string(), 0),
    };
    let detail = &detail;

    // Backend errors formatted as "<sqlstate>: <message>" get the SQLSTATE
    // mapped; anything else falls through to the message-text heuristics.
    let (sqlstate, message) = detail
        .split_once(": ")
        .map(|(s, m)| (s.trim(), m.to_string()))
        .unwrap_or(("", detail.clone()));

    let lower = message.to_ascii_lowercase();
    let code = match sqlstate {
        "42P01" | "42704" => 942,  // table/view/object does not exist
        "42703" | "42883" => 904,  // invalid identifier / no such function
        "42P07" | "42710" => 955,  // name is already used by an existing object
        "42P06" | "3F000" => 1918, // schema does not exist  (approx: user/schema)
        "42702" => 918,            // column ambiguously defined
        "42803" => 979,            // not a GROUP BY expression
        "42P18" | "42809" => 902,  // invalid datatype / wrong object kind
        "0A000" => 3001,           // unimplemented feature
        "2201B" => 12726,          // invalid regular expression
        "23505" => 1,              // unique constraint violated
        "23503" => 2291,           // parent key not found
        "23502" => 1400,           // cannot insert NULL
        "23514" => 2290,           // check constraint violated
        "23000" if lower.contains("duplicate") => 1, // MariaDB unique key
        "23000" if lower.contains("foreign key") => 2291, // MariaDB parent key
        "23000" if lower.contains("cannot be null") => 1400, // MariaDB NOT NULL
        "23000" if lower.contains("check constraint") || lower.contains("constraint `ck") => 2290,
        "22000" if lower.contains("out of range") || lower.contains("data too long") => 12899,
        "22000" if lower.contains("incorrect datetime") => 1858,
        // MariaDB SQLSTATEs (distinct from PostgreSQL's).
        "42S02" => 942,                                 // unknown table / view
        "42S22" => 904,                                 // unknown column
        "42S01" => 955,                                 // table already exists
        "21S01" => 947,                                 // column count / value count mismatch
        "22007" if lower.contains("incorrect") => 1858, // MariaDB bad datetime literal
        "01000" if lower.contains("truncated") => 1438, // MariaDB out-of-range → precision
        "HY000" if lower.contains("out of range") => 1438,
        "HY000" if lower.contains("data too long") => 12899,
        "HY000" if lower.contains("division by 0") || lower.contains("divide by zero") => 1476,
        "HY000" if lower.contains("incorrect datetime") || lower.contains("incorrect date") => 1858,
        // MariaDB message-content fallbacks (SQLSTATE varies by version).
        _ if lower.contains("doesn't exist") || lower.contains("unknown table") => 942,
        _ if lower.contains("unknown column") => 904,
        _ if lower.ends_with("already exists") && lower.contains("table") => 955,
        // MariaDB: inserting a row that omits a NOT NULL column with no default.
        _ if lower.contains("doesn't have a default value") => 1400,
        _ if lower.contains("column count doesn't match") => 947,
        _ if lower.contains("in select is ambiguous") || lower.contains("ambiguous") => 918,
        _ if lower.contains("regex error") || lower.contains("regular expression") => 12726,
        _ if lower.contains("truncated incorrect")
            || lower.contains("incorrect decimal value")
            || lower.contains("incorrect double value")
            || lower.contains("incorrect integer value")
            || lower.contains("invalid number") =>
        {
            1722
        }
        _ if lower.contains("divisor is equal to zero") || lower.contains("division by zero") => {
            1476
        }
        _ if lower.contains("max_statement_time")
            || lower.contains("query execution was interrupted")
            || lower.contains("statement timeout") =>
        {
            1013
        }
        _ if lower.contains("out of range value") => 1438,
        _ if lower.contains("data too long") => 12899,
        _ if lower.contains("isn't in group by")
            || lower.contains("not in group by")
            || lower.contains("only_full_group_by") =>
        {
            979
        }
        "42000" if lower.contains("doesn't exist") || lower.contains("unknown table") => 942,
        "42000" if lower.contains("unknown column") => 904,
        "42000" if lower.contains("already exists") => 955,
        "42000" if lower.contains("column count doesn't match") => 947,
        "42000" if lower.contains("ambiguous") => 918,
        "42000" if lower.contains("regex error") => 12726,
        "22001" => 12899,                            // value too large for column
        "22003" => 1438,                             // value larger than specified precision
        "22012" => 1476,                             // divisor is equal to zero
        "22P02" | "22018" => 1722,                   // invalid number (PG / MariaDB SIGNAL)
        "22007" | "22008" | "22P03" => 1858,         // not a valid <datetime> / conversion
        "21000" => 1427,           // single-row subquery returns more than one row
        "40001" => 8177,           // can't serialize access for this transaction
        "40P01" => 60,             // deadlock detected
        "55P03" => 54,             // resource busy (NOWAIT)
        "57014" | "70100" => 1013, // cancel / max_statement_time exceeded
        "53300" | "53400" | "08004" | "08001" => 18, // maximum number of sessions
        "57P01" | "57P02" | "57P03" => 3113, // backend terminated/restarting
        "08006" => 3135,           // connection failure during operation
        "55000" => 8002,           // CURRVAL before NEXTVAL
        "42601" if lower.contains("target columns") => 947, // not enough values
        "42601" => 900,            // generic syntax error
        _ if lower.contains("currval of sequence") => 8002,
        _ if lower.contains("connection closed")
            || lower.contains("broken pipe")
            || lower.contains("connection reset") =>
        {
            3113
        }
        _ => 900,
    };
    // Client renders `ORA-nnnnn: <message>`; don't repeat the SQLSTATE in it.
    (code, message, position)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    struct NoFactory;

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[async_trait::async_trait]
    impl OracleBackendFactory for NoFactory {
        async fn open_typed_session(
            &self,
            _login: LoginContext,
        ) -> Result<Arc<dyn crate::contract::BackendSession>> {
            Err(Error::backend("no backend in tests"))
        }
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    fn block_on_test<F: std::future::Future<Output = ()>>(fut: F) {
        #[cfg(feature = "runtime-tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut);
        #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
        smol::block_on(fut);
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    async fn start_bound(
        config: ServerConfig,
        factory: Arc<dyn OracleBackendFactory>,
        addr: &str,
    ) -> Result<ServerHandle> {
        #[cfg(feature = "runtime-tokio")]
        {
            let rt = crate::runtime::TokioRuntime;
            let listener = rt.bind(addr).await?;
            Server::new(config, factory)
                .start_with_listener_and_runtime(listener, rt)
                .await
        }
        #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
        {
            let rt = crate::runtime::SmolRuntime;
            let listener = rt.bind(addr).await?;
            Server::new(config, factory)
                .start_with_listener_and_runtime(listener, rt)
                .await
        }
    }

    /// TLS configuration surface: with `tcps` a mismatched pair is rejected;
    /// without the feature any TLS configuration is rejected explicitly.
    #[cfg(all(
        not(feature = "tcps"),
        any(feature = "runtime-tokio", feature = "runtime-smol")
    ))]
    #[test]
    fn tls_configuration_is_rejected_without_the_tcps_feature() {
        block_on_test(async {
            let factory: Arc<dyn OracleBackendFactory> = Arc::new(NoFactory);
            let config = ServerConfig {
                tls_cert: Some(std::path::PathBuf::from("cert.pem")),
                tls_key: Some(std::path::PathBuf::from("key.pem")),
                ..Default::default()
            };
            let error = match start_bound(config, factory, "127.0.0.1:0").await {
                Err(e) => e,
                Ok(_) => panic!("TLS must be rejected without the tcps feature"),
            };
            assert!(
                error.to_string().contains("tcps"),
                "error names the missing feature: {error}"
            );
        });
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn mismatched_tls_pair_is_rejected_in_every_build() {
        block_on_test(async {
            let factory: Arc<dyn OracleBackendFactory> = Arc::new(NoFactory);
            let config = ServerConfig {
                tls_cert: Some(std::path::PathBuf::from("cert.pem")),
                tls_key: None,
                ..Default::default()
            };
            let error = match start_bound(config, factory, "127.0.0.1:0").await {
                Err(e) => e,
                Ok(_) => panic!("a cert without a key must be rejected"),
            };
            assert!(
                error.to_string().contains("tls-key"),
                "error explains the pairing: {error}"
            );
        });
    }

    #[test]
    fn first_batch_rows_honors_legacy_prefetch_with_a_bound() {
        // OCI always pulls its 2-row buffer; legacy no-response-completion
        // clients get at least the normal query prefetch and never an
        // unbounded declared count.
        assert_eq!(first_batch_rows(true, true, 0), 2);
        assert_eq!(first_batch_rows(false, false, 0), 100);
        assert_eq!(first_batch_rows(false, false, 1), 100);
        assert_eq!(first_batch_rows(false, false, 50), 100);
        assert_eq!(first_batch_rows(false, false, 200), 200);
        assert_eq!(first_batch_rows(false, false, 50_000), 50_000);
        assert_eq!(first_batch_rows(false, false, u32::MAX), 50_000);
        assert_eq!(first_batch_rows(false, true, 0), 0);
        assert_eq!(first_batch_rows(false, true, 1), 1);
        assert_eq!(first_batch_rows(false, true, 200_000), 50_000);
    }

    #[test]
    fn maps_backend_disconnects_to_oracle_session_errors() {
        assert_eq!(
            oracle_error_for(&Error::backend("57P01: terminating connection")).0,
            3113
        );
        assert_eq!(
            oracle_error_for(&Error::backend("connection closed")).0,
            3113
        );
        assert_eq!(
            oracle_error_for(&Error::backend("08006: connection failure")).0,
            3135
        );
    }

    #[test]
    fn maps_common_query_faults() {
        for (state, ora) in [
            ("42P01: no table", 942),
            ("42702: ambiguous", 918),
            ("42803: bad group by", 979),
            ("40P01: deadlock", 60),
            ("57014: canceled", 1013),
            ("53300: too many", 18),
            ("2201B: bad regex", 12726),
        ] {
            assert_eq!(
                oracle_error_for(&Error::backend(state)).0,
                ora,
                "sqlstate {state}"
            );
        }
    }

    #[test]
    fn ora_errors_pass_through_with_exact_identity() {
        let err = Error::Ora {
            code: 942,
            message: "table or view does not exist".into(),
            position: Some(15),
        };
        let (code, message, pos) = oracle_error_for_pos(&err);
        assert_eq!(code, 942);
        assert_eq!(message, "table or view does not exist");
        assert_eq!(pos, 15);
    }

    #[test]
    fn backend_error_position_is_carried() {
        let err = Error::Backend {
            detail: "42601: syntax error at or near".into(),
            position: Some(7),
        };
        let (code, _message, pos) = oracle_error_for_pos(&err);
        assert_eq!(code, 900);
        assert_eq!(pos, 7);
    }
}

#[cfg(test)]
mod budget_tests {
    use super::FifoCache;
    #[allow(unused_imports)]
    use crate::backend::OracleCursor as _;

    struct VecCursor {
        rows: std::collections::VecDeque<Vec<Option<Vec<u8>>>>,
    }

    #[async_trait::async_trait]
    impl crate::backend::OracleCursor for VecCursor {
        fn columns(&self) -> &[crate::backend::ColumnMeta] {
            &[]
        }
        async fn next_batch(
            &mut self,
            n: usize,
            _max_bytes: usize,
        ) -> crate::Result<crate::backend::RowBatch> {
            let mut out = Vec::new();
            while out.len() < n
                && let Some(row) = self.rows.pop_front()
            {
                out.push(row);
            }
            Ok(out.into())
        }
        fn is_exhausted(&self) -> bool {
            self.rows.is_empty()
        }
        async fn finish(&mut self) {}
    }

    fn row_of(len: usize) -> Vec<Option<Vec<u8>>> {
        vec![Some(vec![b'x'; len])]
    }

    /// A cursor recording each pull's limits and honouring the byte budget.
    struct BudgetCursor {
        rows: std::collections::VecDeque<Vec<Option<Vec<u8>>>>,
        pulls: std::sync::Arc<std::sync::Mutex<Vec<(usize, usize)>>>,
    }

    #[async_trait::async_trait]
    impl crate::backend::OracleCursor for BudgetCursor {
        fn columns(&self) -> &[crate::backend::ColumnMeta] {
            &[]
        }
        async fn next_batch(
            &mut self,
            n: usize,
            max_bytes: usize,
        ) -> crate::Result<crate::backend::RowBatch> {
            self.pulls.lock().unwrap().push((n, max_bytes));
            let mut out = crate::backend::RowBatch::new();
            let mut bytes = 0;
            while out.len() < n
                && let Some(row) = self.rows.front()
            {
                let cost: usize = row
                    .iter()
                    .map(|c| c.as_ref().map_or(1, |v| v.len() + 1))
                    .sum();
                if !out.is_empty() && bytes + cost > max_bytes {
                    break;
                }
                bytes += cost;
                let row = self.rows.pop_front().unwrap();
                out.push_row(crate::backend::RowBatch::from(vec![row]).row(0));
            }
            Ok(out)
        }
        fn is_exhausted(&self) -> bool {
            self.rows.is_empty()
        }
        async fn finish(&mut self) {}
    }

    /// One fetch is one backend pull carrying the fetch's limits, whether it
    /// ends at the row limit, the byte budget or the result's end.
    #[test]
    fn a_fetch_pulls_once_with_its_budget() {
        poll_ready(async {
            let pulls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut cur = super::BufferedCursor::new(Box::new(BudgetCursor {
                rows: (0..250).map(|_| row_of(9)).collect(),
                pulls: std::sync::Arc::clone(&pulls),
            }));
            let first = cur.pull_capped(100, usize::MAX).await.unwrap();
            assert_eq!(first.len(), 100);
            assert_eq!(*pulls.lock().unwrap(), [(100, usize::MAX)]);
            let second = cur.pull_capped(100, 10 * 50).await.unwrap();
            assert_eq!(second.len(), 50, "rows of 10 encoded bytes within 500");
            assert_eq!(pulls.lock().unwrap()[1], (100, 500));
            let rest = cur.pull_capped(1000, usize::MAX).await.unwrap();
            assert_eq!(rest.len(), 100);
            assert!(cur.is_exhausted());
            assert_eq!(pulls.lock().unwrap().len(), 3);
        });
    }

    fn buffered(rows: Vec<Vec<Option<Vec<u8>>>>) -> super::BufferedCursor {
        super::BufferedCursor::new(Box::new(VecCursor {
            rows: rows.into_iter().collect(),
        }))
    }

    fn poll_ready<F: std::future::Future>(fut: F) -> F::Output {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn no_op(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("VecCursor future unexpectedly returned Pending"),
        }
    }

    /// W1.1: byte-capped pulling stops at row boundaries — every pulled row
    /// is whole, rows never pulled stay in the cursor for the next batch.
    #[test]
    fn byte_capped_pull_segments_at_row_boundaries() {
        poll_ready(async {
            // 100 rows of 1KiB each; budget of 10KiB must admit roughly 10 rows,
            // never fractional rows, never the whole set.
            let mut cur = buffered((0..100).map(|_| row_of(1024)).collect());
            let first = cur.pull_capped(100, 10 * 1024).await.unwrap();
            assert!(
                first.len() <= 10,
                "10KiB budget never overshoots: at most 10 rows of 1025 bytes, got {}",
                first.len()
            );
            assert!(!first.is_empty(), "at least one row always delivered");
            assert!(
                first.rows().all(|r| r.get(0).unwrap().len() == 1024),
                "rows are never truncated"
            );
            // The rows not delivered are still in the cursor — exact conservation.
            let mut rest = Vec::new();
            while !cur.is_exhausted() {
                let piece = cur.pull_capped(100, usize::MAX).await.unwrap();
                assert!(!piece.is_empty(), "non-exhausted cursor always yields");
                rest.extend(piece.rows().map(|row| row.len()));
            }
            assert_eq!(first.len() + rest.len(), 100, "no row lost or duplicated");
        });
    }

    /// G EOF protocol: the byte budget is exact. Many narrow rows followed by
    /// large rows — the first large row crossing the budget is retained, not
    /// sent, and heads the next fetch.
    #[test]
    fn excess_row_is_retained_not_sent() {
        poll_ready(async {
            // 10 narrow rows of 100 bytes (101 with framing) then a 5KiB row.
            let mut source: Vec<Vec<Option<Vec<u8>>>> = (0..10).map(|_| row_of(100)).collect();
            source.push(row_of(5120));
            source.push(row_of(100));
            let mut cur = buffered(source);
            // Budget covering exactly the 10 narrow rows: 10 * 101 = 1010.
            let first = cur.pull_capped(100, 1010).await.unwrap();
            assert_eq!(first.len(), 10, "exactly the narrow rows fit");
            assert!(
                first.rows().all(|r| r.get(0).unwrap().len() == 100),
                "no large row sneaks into the capped batch"
            );
            assert!(!cur.is_exhausted(), "retained rows mean more data");
            // Next fetch: the big row heads it, followed by the trailing narrow
            // row under a fresh budget.
            let second = cur.pull_capped(100, usize::MAX).await.unwrap();
            assert_eq!(second.len(), 2);
            assert_eq!(second.row(0).get(0).unwrap().len(), 5120);
            assert_eq!(second.row(1).get(0).unwrap().len(), 100);
            assert!(cur.is_exhausted(), "everything delivered");
        });
    }

    /// Exact boundary: rows whose cumulative cost equals the budget are all
    /// delivered; the following row waits for the next fetch.
    #[test]
    fn exact_budget_boundary_is_inclusive() {
        poll_ready(async {
            let mut cur = buffered(vec![row_of(99), row_of(99), row_of(99)]);
            // Each row costs 100 (99 + 1 framing). Budget 200 admits exactly two.
            let first = cur.pull_capped(100, 200).await.unwrap();
            assert_eq!(first.len(), 2, "boundary-inclusive rows delivered");
            assert!(!cur.is_exhausted());
            let second = cur.pull_capped(100, 200).await.unwrap();
            assert_eq!(second.len(), 1);
            assert!(cur.is_exhausted());
        });
    }

    /// A single row larger than the budget is delivered whole: row
    /// boundaries are the only valid segmentation points.
    #[test]
    fn oversized_row_is_delivered_whole() {
        poll_ready(async {
            let mut cur = buffered(vec![row_of(5 * 1024 * 1024), row_of(10)]);
            let batch = cur.pull_capped(10, 1024).await.unwrap();
            assert_eq!(batch.len(), 1);
            assert_eq!(batch.row(0).get(0).unwrap().len(), 5 * 1024 * 1024);
            // The oversized row also never carries a second row along with it.
            assert!(!cur.is_exhausted());
            let rest = cur.pull_capped(10, 1024).await.unwrap();
            assert_eq!(rest.len(), 1);
            assert_eq!(rest.row(0).get(0).unwrap().len(), 10);
        });
    }

    /// An oversized row arriving mid-stream does not starve the fetch: the
    /// rows before it are delivered first, then it goes whole and alone.
    #[test]
    fn oversized_row_mid_stream_goes_alone() {
        poll_ready(async {
            let mut cur = buffered(vec![row_of(10), row_of(4096), row_of(10)]);
            let first = cur.pull_capped(10, 1024).await.unwrap();
            assert_eq!(first.len(), 1, "only the narrow row fits before the giant");
            assert_eq!(first.row(0).get(0).unwrap().len(), 10);
            let second = cur.pull_capped(10, 1024).await.unwrap();
            assert_eq!(second.len(), 1, "giant row delivered alone");
            assert_eq!(second.row(0).get(0).unwrap().len(), 4096);
            let third = cur.pull_capped(10, 1024).await.unwrap();
            assert_eq!(third.len(), 1);
            assert!(cur.is_exhausted());
        });
    }

    #[test]
    fn fifo_cache_evicts_oldest_insertion_at_cap() {
        let mut cache = FifoCache::new(3);
        cache.insert("a", 1);
        cache.insert("b", 2);
        cache.insert("c", 3);
        cache.insert("d", 4);
        assert_eq!(cache.get(&"a"), None, "oldest insertion evicted");
        assert_eq!(cache.get(&"b"), Some(&2));
        assert_eq!(cache.get(&"d"), Some(&4));
    }

    #[test]
    fn fifo_cache_reinsertion_does_not_grow_or_evil_evict() {
        let mut cache = FifoCache::new(2);
        cache.insert(1u16, "x");
        cache.insert(2u16, "y");
        // Re-inserting an existing key refreshes the value without
        // consuming budget — repeated re-execute preparation of the same
        // statement must never evict unrelated entries.
        cache.insert(1u16, "x2");
        cache.insert(1u16, "x3");
        assert_eq!(cache.get(&2), Some(&"y"), "unrelated entry survives");
        assert_eq!(cache.get(&1), Some(&"x3"));
        cache.insert(3u16, "z");
        assert_eq!(cache.get(&1), None, "oldest distinct insertion evicted");
        assert_eq!(cache.get(&3), Some(&"z"));
    }
}

#[cfg(all(test, any(feature = "runtime-tokio", feature = "runtime-smol")))]
mod write_observer_config {
    #[test]
    fn writes_are_not_timed_unless_an_observer_is_set() {
        assert!(super::ServerConfig::default().write_observer.is_none());
    }
}
