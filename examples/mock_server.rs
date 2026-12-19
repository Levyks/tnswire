//! A runnable mock Oracle server: accepts real Oracle clients on port 1521
//! and answers `SELECT <n> FROM DUAL` from memory, no database anywhere.
//!
//! Try it with any Oracle client, e.g. python-oracledb:
//!
//! ```text
//! cargo run --example mock_server
//! python -c "import oracledb; c=oracledb.connect('scott/tiger@localhost:1521/XEPDB1'); print(c.cursor().execute('select 1 from dual').fetchall())"
//! ```
//!
//! Login is `scott` / `tiger`.
//!
//! This example is the reference implementation of the typed W2 backend
//! contract: one `BackendSession` per authenticated connection, execution
//! kinds reported as typed `Reply` values, no statement-text dispatch
//! anywhere in the wire layer. The tiny SQL grammar the mock understands:
//!
//! - `SELECT <n> FROM DUAL` — one row, value `n`;
//! - `SELECT LEVEL FROM DUAL CONNECT BY LEVEL <= <n>` — rows 1..=n, the
//!   many-row fixture (also valid Oracle syntax);
//! - anything else mutating — an empty success;
//! - anything else querying — ORA-00942.

#[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
mod mock {
    use std::collections::VecDeque;
    use std::sync::Arc;

    use tnswire::backend::{LoginContext, OracleBackendFactory, OracleCursor};
    use tnswire::contract::{BackendSession, Input, Reply, Request, Statement};
    use tnswire::error::{Error, Result};
    use tnswire::wire::{self, ColumnMeta};

    struct MockCursor {
        columns: Vec<ColumnMeta>,
        rows: VecDeque<Vec<Option<Vec<u8>>>>,
    }

    #[async_trait::async_trait]
    impl OracleCursor for MockCursor {
        fn columns(&self) -> &[ColumnMeta] {
            &self.columns
        }

        fn is_exhausted(&self) -> bool {
            self.rows.is_empty()
        }

        async fn next_batch(
            &mut self,
            n: usize,
            _max_bytes: usize,
        ) -> Result<tnswire::backend::RowBatch> {
            let mut out = Vec::new();
            while out.len() < n {
                let Some(row) = self.rows.pop_front() else {
                    break;
                };
                out.push(row);
            }
            Ok(out.into())
        }

        async fn finish(&mut self) {
            self.rows.clear();
        }
    }

    fn number_row(n: i64) -> Vec<Option<Vec<u8>>> {
        vec![Some(wire::encode_oracle_number_i64(n))]
    }

    /// The tiniest possible typed backend. Execution kind is the backend's own
    /// decision reported as a typed [`Reply`] — exactly the W2 contract.
    struct MockSession;

    impl MockSession {
        fn cursor_for(sql: &str) -> Result<MockCursor> {
            let upper = sql.to_ascii_uppercase();
            // `SELECT LEVEL FROM DUAL CONNECT BY LEVEL <= <n>` — the many-row
            // fixture, valid Oracle syntax the mock evaluates from memory.
            if upper.contains("CONNECT BY") {
                let n: i64 = upper
                    .rsplit_once("<=")
                    .and_then(|(_, tail)| tail.trim().trim_end_matches(';').parse().ok())
                    .unwrap_or(1);
                return Ok(MockCursor {
                    columns: vec![ColumnMeta::number("LEVEL", 38, 0)],
                    rows: (1..=n).map(number_row).collect(),
                });
            }
            if !upper.contains("DUAL") {
                // Error::Ora carries an exact Oracle identity to the client.
                return Err(Error::ora(942, "table or view does not exist"));
            }
            let n: i64 = upper
                .split_whitespace()
                .nth(1)
                .and_then(|tok| tok.parse().ok())
                .unwrap_or(1);
            Ok(MockCursor {
                columns: vec![ColumnMeta::number("N", 38, 0)],
                // Rows cross the boundary already encoded in Oracle's TTC form.
                rows: VecDeque::from(vec![number_row(n)]),
            })
        }
    }

    #[async_trait::async_trait]
    impl BackendSession for MockSession {
        async fn execute(&self, request: Request<'_>) -> Result<Reply> {
            let _shape_checked: &Statement = request.statement;
            let sql: String = request.statement.sql.trim_start().to_ascii_uppercase();
            let querying =
                sql.starts_with("SELECT") || sql.starts_with("WITH") || sql.starts_with("(SELECT");
            if querying {
                if matches!(request.input, Input::Batch(_)) {
                    return Err(Error::ora(900, "batch queries are meaningless"));
                }
                Ok(Reply::Rows(Box::new(Self::cursor_for(
                    &request.statement.sql,
                )?)))
            } else {
                // Mutations and DDL succeed vacuously: the mock keeps no state.
                Ok(Reply::Affected(0))
            }
        }

        async fn commit(&self) -> Result<()> {
            Ok(())
        }

        async fn rollback(&self) -> Result<()> {
            Ok(())
        }

        async fn cancel(&self) {}
    }

    pub struct MockFactory;

    #[async_trait::async_trait]
    impl OracleBackendFactory for MockFactory {
        /// The factory implements ONLY the typed boundary — the legacy
        /// `open_session` default errors and is never called.
        async fn open_typed_session(&self, login: LoginContext) -> Result<Arc<dyn BackendSession>> {
            // The login is already verified; `login.password` is the cleartext
            // password a real factory would use to open the backend connection.
            eprintln!(
                "session {}: {}@{:?} connected",
                login.session_id, login.username, login.peer_addr
            );
            Ok(Arc::new(MockSession))
        }
    }
}

#[cfg(feature = "runtime-tokio")]
#[tokio::main]
async fn main() -> tnswire::error::Result<()> {
    let mut creds = tnswire::credentials::Credentials::default();
    creds.insert("scott", "tiger");
    let config = tnswire::server::ServerConfig {
        credentials: std::sync::Arc::new(creds),
        ..Default::default()
    };
    eprintln!("mock Oracle server on 0.0.0.0:1521 — login scott/tiger");
    let _ = tracing_subscriber::fmt::try_init();
    tnswire::server::Server::new(config, std::sync::Arc::new(mock::MockFactory))
        .run()
        .await
}

#[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
fn main() -> tnswire::error::Result<()> {
    let mut creds = tnswire::credentials::Credentials::default();
    creds.insert("scott", "tiger");
    let config = tnswire::server::ServerConfig {
        credentials: std::sync::Arc::new(creds),
        ..Default::default()
    };
    eprintln!("mock Oracle server (smol) on 0.0.0.0:1521 — login scott/tiger");
    let _ = tracing_subscriber::fmt::try_init();
    smol::block_on(async {
        let _handle = tnswire::server::Server::new(config, std::sync::Arc::new(mock::MockFactory))
            .start_with_runtime(tnswire::runtime::SmolRuntime)
            .await?;
        std::future::pending::<()>().await;
        Ok(())
    })
}

#[cfg(not(any(feature = "runtime-tokio", feature = "runtime-smol")))]
fn main() -> tnswire::error::Result<()> {
    Err(tnswire::error::Error::Protocol(
        "enable `runtime-tokio` or `runtime-smol` to run mock_server".into(),
    ))
}
