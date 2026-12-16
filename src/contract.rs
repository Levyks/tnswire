//! The typed backend contract (W2).
//!
//! One request/response shape for every consumer: the wire layer owns Oracle
//! frame discovery and bind layout; the backend owns execution semantics.
//! No first-word SQL dispatch, no WITH-substring heuristics — execution
//! kinds are typed outcomes, and a describe-only operation evaluates nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::backend::{DescribeCaps, OracleCursor};
use crate::bind::{BindLayout, discover_occurrences};
use crate::error::Result;
use crate::wire::BindValue;

/// Cooperative per-request cancellation (W2). Generation-based like the
/// engine's own tokens: cancelling affects the current generation only, and
/// `arm()` for the next request can never be reached by a stale break.
/// Cheap to clone; the wire signals, the backend polls.
#[derive(Clone)]
pub struct CancelToken {
    generation: Arc<AtomicU64>,
    cancelled: Arc<AtomicU64>,
    notify: Arc<event_listener::Event>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self {
            generation: Arc::new(AtomicU64::new(0)),
            cancelled: Arc::new(AtomicU64::new(0)),
            notify: Arc::new(event_listener::Event::new()),
        }
    }
}

impl CancelToken {
    /// A fresh token in the un-cancelled state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Begin a new request generation. Cancellation observed before this
    /// point must never reach the new request.
    pub fn arm(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Cancel the in-flight generation. A generation not yet armed is never
    /// affected; cancelling twice is a no-op.
    pub fn cancel(&self) {
        // Generation zero means nothing is armed, and marks nothing.
        let generation = self.generation.load(Ordering::SeqCst);
        self.cancelled.fetch_max(generation, Ordering::SeqCst);
        self.notify.notify(usize::MAX);
    }

    /// Is the current generation cancelled?
    pub fn is_cancelled(&self) -> bool {
        let cancelled = self.cancelled.load(Ordering::SeqCst);
        cancelled != 0 && cancelled >= self.generation.load(Ordering::SeqCst)
    }

    /// Wait until cancellation is signalled. Returns immediately if the
    /// current generation is already cancelled.
    pub async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            let listener = self.notify.listen();
            if self.is_cancelled() {
                return;
            }
            listener.await;
        }
    }
}

/// One prepared statement's original text plus its scanned bind metadata.
/// Occurrences are discovered once and re-resolved per input shape — the
/// text is never rescanned on reexecute.
#[derive(Clone)]
pub struct Statement {
    pub sql: Arc<str>,
    /// Occurrences in scan order with unresolved slots (slot 0 placeholders
    /// until [`Statement::layout`] resolves them for a value count).
    occurrences: Vec<crate::bind::Occurrence>,
}

impl Statement {
    /// Scan the original SQL once.
    pub fn new(sql: impl Into<Arc<str>>) -> Self {
        let sql: Arc<str> = sql.into();
        let occurrences = discover_occurrences(&sql);
        Self { sql, occurrences }
    }

    /// Resolve the bind layout for one input shape. Cheap: no scanning,
    /// only the slot resolution pass.
    pub fn layout(&self, value_count: usize) -> Result<BindLayout> {
        BindLayout::resolve_occurrences(self.occurrences.clone(), value_count)
    }
}

/// The input half of one execution: a single bind row, or an array of rows
/// under the batch contract.
pub enum Input<'a> {
    /// One row of values indexed by logical slot.
    Single(&'a [BindValue]),
    /// Array DML: many rows, each indexed by logical slot. Every row must
    /// have the same shape; validation happens per execute, and a changed
    /// shape on reexecute is an explicit error, never silent truncation.
    Batch(&'a [Vec<BindValue>]),
}

/// One typed execution request.
pub struct Request<'a> {
    pub statement: &'a Statement,
    pub input: Input<'a>,
    /// Describe fidelity negotiated with the connected client.
    pub describe: DescribeCaps,
    /// Cooperative cancellation for exactly this request generation.
    pub cancel: CancelToken,
    /// The client asked for a commit after this statement's success.
    pub auto_commit: bool,
}

/// A RETURNING output value for one row, already Oracle-encoded.
pub type OutValue = Option<Vec<u8>>;

/// The typed outcome of one execution. Exactly one result is encoded —
/// there is no "try as SELECT after DML" fallback anywhere in this path.
pub enum Reply {
    /// A row-producing statement. The cursor streams batches on demand.
    Rows(Box<dyn OracleCursor>),
    /// A mutation or DDL with an affected-row count.
    Affected(u64),
    /// DML with RETURNING output: total affected rows plus per-row values.
    Returning {
        affected: u64,
        by_row: Vec<Vec<OutValue>>,
    },
    /// A PL/SQL anonymous block with OUT binds. The wire encodes an
    /// io-vector + row-data response; cursor outputs are registered as
    /// live server cursors whose ids the client re-executes to fetch.
    Plsql {
        /// Total bind slots in client bind order — the io-vector directions
        /// array has exactly this many entries.
        bind_count: usize,
        /// (slot index, value) for each OUT bind, in slot order.
        outputs: Vec<(usize, PlsqlOutValue)>,
    },
}

/// One OUT-bind value produced by a PL/SQL execution.
pub enum PlsqlOutValue {
    /// A scalar value, already Oracle wire-encoded (`None` = NULL).
    Scalar(OutValue),
    /// A SYS_REFCURSOR opened by the block. The wire owns registration:
    /// it allocates the cursor id, embeds the id plus the cursor's column
    /// describe in the out-bind value, and serves the client's re-execute
    /// fetches from this cursor.
    Cursor(Box<dyn OracleCursor>),
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reply::Rows(_) => f.debug_tuple("Rows").field(&"<cursor>").finish(),
            Reply::Affected(n) => f.debug_tuple("Affected").field(n).finish(),
            Reply::Returning { affected, by_row } => f
                .debug_struct("Returning")
                .field("affected", affected)
                .field("rows", &by_row.len())
                .finish(),
            Reply::Plsql {
                bind_count,
                outputs,
            } => f
                .debug_struct("Plsql")
                .field("bind_count", bind_count)
                .field("outputs", &outputs.len())
                .finish(),
        }
    }
}

/// The typed backend session contract (W2). One instance per authenticated
/// connection, replacing the legacy `OracleBackend` dispatch surface.
///
/// Execution kind is decided by the backend and reported typed: the wire
/// never sniffs statement text. Implementations must honor:
///
/// - `describe_only` requests evaluate nothing — no DML, no defaults, no
///   sequence allocation;
/// - batch inputs are atomic under the implementation's documented batch
///   contract, with the zero-based failing row index in the error;
/// - cancellation is polled cooperatively and unwinds through the ordinary
///   statement-failure path.
#[async_trait::async_trait]
pub trait BackendSession: Send + Sync {
    /// Execute one statement with typed input, producing exactly one outcome.
    async fn execute(&self, request: Request<'_>) -> Result<Reply>;

    /// Describe-only preparation for clients needing metadata before
    /// execute. Must not evaluate DML, defaults or sequences. The default
    /// rejects the operation explicitly — backends that can describe without
    /// executing override it.
    async fn describe_only(&self, _statement: &Statement) -> Result<Vec<crate::wire::ColumnMeta>> {
        Err(crate::error::Error::ora(
            900,
            "describe-only is unsupported by this backend",
        ))
    }

    /// Commit the session's transaction.
    async fn commit(&self) -> Result<()>;

    /// Roll back the session's transaction.
    async fn rollback(&self) -> Result<()>;

    /// Signal cooperative cancellation of the in-flight request. Must not
    /// need any lock execute holds for the statement's duration.
    async fn cancel(&self);

    /// Whether open cursors stay fetchable across COMMIT/ROLLBACK.
    fn cursors_survive_commit(&self) -> bool {
        false
    }

    /// The backend connection is gone with uncommitted work.
    fn session_lost(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_targets_only_the_armed_generation() {
        let token = CancelToken::new();
        let first = token.arm();
        token.cancel();
        assert!(token.is_cancelled(), "armed generation is cancelled");
        // A new generation is unaffected by the old break.
        let second = token.arm();
        assert!(second > first);
        assert!(
            !token.is_cancelled(),
            "a stale break must never reach a future statement"
        );
    }

    #[test]
    fn cancel_before_any_arm_is_a_noop_for_future_requests() {
        let token = CancelToken::new();
        assert!(!token.is_cancelled(), "a fresh token is not cancelled");
        token.cancel(); // break between statements
        assert!(!token.is_cancelled());
        token.arm();
        assert!(
            !token.is_cancelled(),
            "break between statements must not affect the next statement"
        );
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn cancelled_waiters_wake() {
        use crate::runtime::AsyncRuntime;
        let fut = async {
            let token = CancelToken::new();
            token.arm();
            let waiter = token.clone();
            #[cfg(feature = "runtime-tokio")]
            let rt = crate::runtime::TokioRuntime;
            #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
            let rt = crate::runtime::SmolRuntime;

            let handle = rt.spawn(async move {
                waiter.cancelled().await;
            });
            rt.sleep(std::time::Duration::from_millis(10)).await;
            token.cancel();
            let timeout = rt.sleep(std::time::Duration::from_secs(1));
            futures_util::pin_mut!(handle, timeout);
            match futures_util::future::select(handle, timeout).await {
                futures_util::future::Either::Left((res, _)) => res.unwrap(),
                futures_util::future::Either::Right(((), _)) => {
                    panic!("waiter must wake on cancel");
                }
            }
        };
        #[cfg(feature = "runtime-tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut);
        #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
        smol::block_on(fut);
    }

    #[test]
    fn statement_scans_once_and_resolves_per_shape() {
        let stmt = Statement::new("INSERT INTO t VALUES (:1, :2, :1)");
        let layout = stmt.layout(2).unwrap();
        let slots: Vec<_> = layout.occurrences.iter().map(|o| o.slot).collect();
        assert_eq!(slots, vec![0, 1, 0]);
        // A second resolution of the same statement is independent and
        // cheap — occurrences are shared, not rescanned.
        let again = stmt.layout(2).unwrap();
        assert_eq!(again.occurrences.len(), 3);
    }
}
