//! Optional server lifecycle event hooks for observability.
//!
//! Hooks are synchronous and invoked inline on the connection task.
//! Implementors **must be non-blocking**: the metrics path must never stall
//! request progress. Buffer events into a channel or lock-free structure and
//! aggregate them on a separate task if real work is required — the same
//! contract `tracing` subscribers operate under. No HTTP, metrics backend,
//! translator or database dependency is required by this surface.

use std::net::SocketAddr;
use std::time::Duration;

/// One lifecycle event. `connection_id` is the server-unique session id;
/// `statement_id` is a per-connection monotonically increasing sequence
/// assigned at execute dispatch — fetch events reference the statement whose
/// execute opened the cursor.
#[derive(Debug, Clone)]
pub enum ServerEvent {
    /// A TCP connection was accepted and entered the session registry.
    Accept {
        connection_id: u64,
        peer: SocketAddr,
    },
    /// Authentication completed and the backend session was opened.
    Login {
        connection_id: u64,
        username: String,
    },
    /// One typed execute completed. `rows_affected` is `Some` for mutation
    /// outcomes, `None` for row-producing statements. `elapsed` measures the
    /// backend execute call only — never client think time.
    Execute {
        connection_id: u64,
        statement_id: u64,
        elapsed: Duration,
        rows_affected: Option<u64>,
    },
    /// The first batch of a row-producing execute was encoded for the client.
    /// `elapsed` measures from execute dispatch to first-batch encoding.
    FirstBatch {
        connection_id: u64,
        statement_id: u64,
        rows: usize,
        elapsed: Duration,
    },
    /// One client fetch was answered. `rows` is the batch size delivered.
    Fetch {
        connection_id: u64,
        statement_id: u64,
        rows: usize,
    },
    /// A backend error was encoded to the client. `oracle_code` is the ORA
    /// number on the wire; `statement_id` is present when the error belongs
    /// to a statement execution rather than the session machinery.
    Error {
        connection_id: u64,
        statement_id: Option<u64>,
        oracle_code: u32,
    },
    /// A wire break interrupted the in-flight statement.
    Cancel { connection_id: u64 },
    /// The connection ended. `statements` is the total executed; `elapsed`
    /// is the whole session duration.
    Close {
        connection_id: u64,
        elapsed: Duration,
        statements: u64,
    },
}

/// Sink for [`ServerEvent`]s. Register through
/// [`ServerConfig::event_sink`](crate::server::ServerConfig::event_sink).
pub trait EventSink: Send + Sync {
    /// Invoked inline on the connection task — must never block, panic, or
    /// wait on I/O. Cheap aggregation (atomics, lossy channels) only.
    fn on_event(&self, event: &ServerEvent);
}

impl EventSink for std::sync::Arc<dyn EventSink> {
    fn on_event(&self, event: &ServerEvent) {
        (**self).on_event(event);
    }
}
