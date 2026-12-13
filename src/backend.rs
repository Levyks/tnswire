//! Driver-neutral backend contract.
//!
//! The wire server knows nothing about the database behind it. After a client
//! authenticates, the configured [`OracleBackendFactory`] is asked for a
//! session backend; everything the session loop needs is expressed through
//! [`OracleBackend`] / [`OracleCursor`], with row values already encoded in
//! Oracle's TTC byte representation (see [`crate::encode`] and
//! [`crate::wire::encode_oracle_number_decimal`]).

use std::net::SocketAddr;
use std::sync::Arc;

use crate::error::Result;
use crate::profile::WireProfile;
use crate::server::OracleVersion;

// The value/metadata types crossing the backend boundary, re-exported here so
// implementors only need `tnswire::backend`.
pub use crate::wire::{BindStyle, BindValue, BoundSql, ColumnMeta};

/// Everything the wire server learned while authenticating a client, handed
/// to the factory so it can open the right backend session.
///
/// Oracle authentication is challenge/response: the password never crosses
/// the wire, but the server holds the cleartext-equivalent password locally
/// (see [`crate::credentials`]) and has verified the client's proof against
/// it, so `password` here is safe to use for opening the backend connection.
#[derive(Clone)]
pub struct LoginContext {
    /// The Oracle username the client logged in with.
    pub username: String,
    /// The locally held, verified password for `username`.
    pub password: String,
    /// The client's TCP peer address.
    pub peer_addr: SocketAddr,
    /// The Oracle release this server impersonates on the wire.
    pub oracle_version: OracleVersion,
    /// The server's session counter id for this connection.
    pub session_id: u64,
    /// What the client negotiated in the TTC handshake (OCI dialect, describe
    /// framing, response-completion expectations). Backends that encode
    /// `TIMESTAMP WITH TIME ZONE` values need `profile.oci_dialect()`; the
    /// describe-fidelity caps are already digested into [`DescribeCaps`] and
    /// passed to [`OracleBackend::open_cursor`].
    pub profile: WireProfile,
}

impl std::fmt::Debug for LoginContext {
    /// W1.3: never print the verified password or any user-supplied secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginContext")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("peer_addr", &self.peer_addr)
            .field("oracle_version", &self.oracle_version)
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

/// Factory boundary invoked once per connection, after successful
/// authentication. Implementations typically open a backend database
/// connection with the verified credentials and wrap it in their
/// [`OracleBackend`] implementation.
#[async_trait::async_trait]
pub trait OracleBackendFactory: Send + Sync {
    /// Legacy session boundary, required only until every consumer
    /// migrates. The default errors explicitly: a factory overriding
    /// [`OracleBackendFactory::open_typed_session`] alone is a complete
    /// implementation. Deleted together with [`OracleBackend`].
    async fn open_session(&self, _login: LoginContext) -> Result<Arc<dyn OracleBackend>> {
        Err(crate::error::Error::ora(
            900,
            "this factory provides only the typed session surface",
        ))
    }

    /// W2 typed session boundary. The session loop drives this surface;
    /// the default adapts the legacy [`OracleBackend`] through the
    /// crate-private transitional bridge while consumers migrate. Override
    /// it with a native typed session — when every consumer does,
    /// `open_session`, [`OracleBackend`] and the bridge are deleted.
    async fn open_typed_session(
        &self,
        login: LoginContext,
    ) -> Result<Arc<dyn crate::contract::BackendSession>> {
        Ok(Arc::new(LegacyBridge::new(self.open_session(login).await?)))
    }
}

/// Backend operations required by the Oracle session loop. Keeping this
/// contract separate from a driver prevents the wire protocol from acquiring
/// backend-specific assumptions.
///
/// All `sql` arguments arrive with client bind placeholders already rewritten
/// according to [`OracleBackend::bind_style`] and passed through
/// [`OracleBackend::translate`]. Values in `binds` are typed Oracle bind
/// values; how they are handed to the backend driver is the implementor's
/// business.
#[async_trait::async_trait]
pub trait OracleBackend: Send + Sync {
    async fn open_cursor(
        &self,
        sql: &str,
        binds: &[BindValue],
        caps: DescribeCaps,
    ) -> Result<Box<dyn OracleCursor>>;
    async fn execute_simple(&self, sql: &str, binds: &[BindValue]) -> Result<u64>;
    async fn execute_ddl(&self, sql: &str, binds: &[BindValue]) -> Result<u64>;
    async fn execute_returning(
        &self,
        sql: &str,
        binds: &[BindValue],
    ) -> Result<(u64, Vec<Vec<Option<Vec<u8>>>>)>;
    async fn cancel(&self);

    /// Run one DML statement for many bind rows (array DML / JDBC batch);
    /// returns the summed row count. Stops at the first failing row, whose
    /// error is returned; the rows before it stay applied (Oracle).
    async fn execute_batch(&self, sql: &str, rows: &[Vec<BindValue>]) -> Result<u64> {
        let mut total = 0;
        for row in rows {
            total += self.execute_simple(sql, row).await?;
        }
        Ok(total)
    }

    /// Commit the session's transaction.
    async fn commit(&self) -> Result<()> {
        self.execute_simple("COMMIT", &[]).await.map(|_| ())
    }

    /// Roll back the session's transaction.
    async fn rollback(&self) -> Result<()> {
        self.execute_simple("ROLLBACK", &[]).await.map(|_| ())
    }

    /// Whether open cursors stay fetchable across COMMIT/ROLLBACK (Oracle's
    /// behaviour for non-`FOR UPDATE` queries). When `false`, the session loop
    /// closes them on commit and a later fetch gets ORA-01002.
    fn cursors_survive_commit(&self) -> bool {
        false
    }

    /// The backend connection is gone with uncommitted work; the session
    /// loop closes the client connection (the client sees ORA-03113).
    fn session_lost(&self) -> bool {
        false
    }

    /// Statements the backend handles itself, before translation (session
    /// settings, transaction control). `None`: translate and execute as usual.
    async fn session_statement(&self, _oracle_sql: &str) -> Option<Result<u64>> {
        None
    }

    /// How the session loop rewrites Oracle `:name` / `:1` bind placeholders
    /// before handing SQL to this backend. The default,
    /// [`BindStyle::PassThrough`], leaves the placeholders untouched and
    /// collects the bind values in order of first appearance, leaving all
    /// placeholder handling to the implementor.
    fn bind_style(&self) -> BindStyle {
        BindStyle::PassThrough
    }

    /// Translate client SQL (binds already replaced by placeholders) into the
    /// backend's dialect. Fully the implementor's responsibility: the wire
    /// crate does no SQL translation itself. The default passes the statement
    /// through unchanged, which is correct for backends that already speak
    /// the Oracle dialect or that translate inside their execute methods.
    async fn translate(&self, oracle_sql: &str, _binds: &[BindValue]) -> Result<String> {
        Ok(oracle_sql.to_string())
    }
}

/// Cursor contract exposed to the wire layer. Values are already encoded in
/// Oracle's TTC representation, so the wire layer remains driver-neutral.
#[async_trait::async_trait]
pub trait OracleCursor: Send {
    fn columns(&self) -> &[ColumnMeta];
    fn is_exhausted(&self) -> bool;
    async fn next_batch(&mut self, n: usize) -> Result<Vec<Vec<Option<Vec<u8>>>>>;
    async fn finish(&mut self);
}

/// A fully-materialized query result in Oracle wire encoding. Useful for
/// backends that do not stream.
#[derive(Debug)]
pub struct QueryResult {
    pub columns: Vec<ColumnMeta>,
    pub rows: Vec<Vec<Option<Vec<u8>>>>,
}

/// How much column-describe fidelity the connected client's TTC describe parser
/// tolerates. The strict thin drivers accept more than the historical baseline.
#[derive(Debug, Clone, Copy)]
pub struct DescribeCaps {
    /// Report a declared `NUMBER(p, s)`'s real precision/scale instead of the
    /// `(38, 0)` fallback. Enabled for thin/jdbc/ODP.NET; ODP.NET receives
    /// scale as a compact `sb1` on the jdbc describe path.
    pub report_number_scale: bool,
    /// Promote a `BINARY_FLOAT` / `BINARY_DOUBLE` column to the native Oracle
    /// type (100 / 101). Only python-oracledb thin decodes those from the wire
    /// correctly today.
    pub native_binary_floats: bool,
    /// Emit `INTERVAL YEAR TO MONTH` / `DAY TO SECOND` columns as the native
    /// Oracle types (182 / 183). python-oracledb thin decodes them; the others
    /// get an Oracle-style text rendering instead.
    pub native_intervals: bool,
    /// Describe backend timestamp columns as the native Oracle `TIMESTAMP`
    /// (180) / `TIMESTAMP WITH TIME ZONE` (181) types.
    pub native_timestamps: bool,
    /// The connected client is the OCI thick driver. Its `TIMESTAMP WITH TIME
    /// ZONE` describe/value decoder differs from the thin drivers': it wants a
    /// `buffer_size` of 1 in the describe and the `0x40` "explicit UTC offset"
    /// bit in the value's tz byte. The thin path (oracle-rs / ojdbc thin /
    /// ODP.NET) wants the classic 13-byte form, so the two cannot share one
    /// encoding.
    pub oci: bool,
    /// When true, emit TIMESTAMP describe with scale 0. ODP.NET desyncs on a
    /// non-zero TIMESTAMP scale the same way it does on NUMBER scale.
    pub timestamp_scale_zero: bool,
    pub datetime_as_date: bool,
}

impl DescribeCaps {
    /// The historical baseline: everything as `NUMBER(38, 0)` / text.
    pub const LENIENT: Self = Self {
        report_number_scale: false,
        native_binary_floats: false,
        native_intervals: false,
        native_timestamps: false,
        oci: false,
        timestamp_scale_zero: false,
        datetime_as_date: false,
    };

    /// Pick the describe-fidelity level from negotiated wire capabilities.
    /// `oac_strict` marks the clients whose column-describe parser needs an
    /// exact column descriptor (the newer describe path); it is independent of
    /// the OCI dialect.
    ///
    /// ojdbc / ODP.NET receive real `NUMBER(p,s)` and native `TIMESTAMP`
    /// describe (type 180), not the historical `(38,0)` / `DATE` fallback.
    pub fn for_client(
        response_completion: bool,
        newer_describe_framing: bool,
        oci_dialect: bool,
        na_without_version_list: bool,
    ) -> Self {
        let thin_strict = response_completion && !newer_describe_framing;
        let _ = na_without_version_list; // scale compactness is a wire concern
        Self {
            // ojdbc and ODP.NET both need compact sb1 scale on the jdbc
            // describe path. Both get real NUMBER(p,s) / TIMESTAMP scale.
            report_number_scale: true,
            native_binary_floats: thin_strict,
            native_intervals: thin_strict,
            native_timestamps: true,
            oci: oci_dialect,
            timestamp_scale_zero: false,
            datetime_as_date: false,
        }
    }
}

#[cfg(test)]
mod describe_caps_tests {
    use super::DescribeCaps;

    #[test]
    fn jdbc_describe_number_scale_and_timestamp() {
        // ojdbc: newer describe, non-empty version list.
        let caps = DescribeCaps::for_client(true, true, false, false);
        assert!(caps.report_number_scale);
        assert!(caps.native_timestamps);
        assert!(!caps.datetime_as_date);
    }

    #[test]
    fn odpnet_reports_real_number_and_timestamp_scale() {
        // na_without_version_list=true → compact sb1 scale on the wire, but
        // ColumnMeta still carries the real (p,s) / TIMESTAMP scale.
        let caps = DescribeCaps::for_client(true, true, false, true);
        assert!(caps.report_number_scale);
        assert!(caps.native_timestamps);
        assert!(!caps.timestamp_scale_zero);
        assert!(!caps.datetime_as_date);
    }

    #[test]
    fn python_thin_describe_keeps_full_fidelity() {
        let caps = DescribeCaps::for_client(true, false, false, false);
        assert!(caps.report_number_scale);
        assert!(caps.native_timestamps);
        assert!(caps.native_binary_floats);
        assert!(!caps.datetime_as_date);
    }
}

/* ------------------------------------------------------------------------ */
/* Transitional migration bridge (W2/W3).                                    */
/*                                                                           */
/* This bridge lets the session loop speak the typed contract while legacy  */
/* `OracleBackend` implementations finish migrating. It exists ONLY as a    */
/* migration mechanism inside this crate: it is not exported for consumers, */
/* it sniffs statement kinds exactly the way the legacy loop did (which the */
/* typed contract forbids natively), and it is deleted together with        */
/* `OracleBackend` when every consumer is migrated.                          */
/* ------------------------------------------------------------------------ */

use crate::contract::{BackendSession, Input, Reply, Request};
use std::sync::Arc as BridgeArc;

/// crate-private transitional bridge; not part of the public API.
/// Constructed by the session-loop conversion (same migration arc); until
/// that lands it is exercised only by its routing tests.
#[allow(dead_code)]
pub(crate) struct LegacyBridge {
    inner: BridgeArc<dyn OracleBackend>,
}

#[allow(dead_code)]
impl LegacyBridge {
    pub(crate) fn new(inner: BridgeArc<dyn OracleBackend>) -> Self {
        Self { inner }
    }
}

#[async_trait::async_trait]
impl BackendSession for LegacyBridge {
    async fn execute(&self, request: Request<'_>) -> Result<Reply> {
        // Transitional: replicate the legacy loop's rewriting flow exactly —
        // placeholder rewrite per the backend's bind style, then translate —
        // because legacy backends expect the rewritten text, not the
        // original. Input values arrive slot-indexed; for every well-formed
        // driver shape slot order IS client order (positional values are
        // position-ordered, named values first-appearance-ordered), so the
        // slice passes through unchanged, matching what legacy
        // `bind_parameters` consumed. Deleted together with `OracleBackend`.
        let style = self.inner.bind_style();
        let rewrite = |sql: &str,
                       values: &[crate::wire::BindValue]|
         -> Result<(String, Vec<crate::wire::BindValue>)> {
            // Legacy fidelity: bind failures surfaced as ORA-01008.
            let bound = crate::wire::bind_parameters(sql, values, style)
                .map_err(|e| crate::error::Error::ora(1008, e.to_string()))?;
            Ok((bound.sql, bound.binds))
        };

        // Legacy ordering: the backend's own session statements (SET clauses,
        // transaction control) intercept BEFORE any rewriting, on the
        // original text. In the typed end state this handling lives inside
        // the backend's execute — which is exactly where the bridge puts it.
        if let Input::Single(_) = request.input
            && let Some(result) = self.inner.session_statement(&request.statement.sql).await
        {
            let n = result?;
            if request.auto_commit {
                self.inner.commit().await?;
            }
            return Ok(Reply::Affected(n));
        }

        // RETURNING … INTO: the backend owns clause removal in the typed end
        // state; here the bridge strips INTO exactly as the legacy loop did
        // and routes to execute_returning. Input values keep their client
        // order including the trailing OUT entries — legacy passed them all
        // and bind_parameters consumed only what the stripped text needed.
        if let Some(ri) = crate::wire::split_returning_into(&request.statement.sql) {
            let values: &[crate::wire::BindValue] = match request.input {
                Input::Single(values) => values,
                Input::Batch(_) => {
                    return Err(crate::error::Error::ora(
                        900,
                        "batch RETURNING is unsupported",
                    ));
                }
            };
            let (rewritten, values) = rewrite(&ri.sql_without_into, values)?;
            let sql = self.inner.translate(&rewritten, &values).await?;
            let (rows, per_col) = self.inner.execute_returning(&sql, &values).await?;
            if request.auto_commit {
                self.inner.commit().await?;
            }
            return Ok(Reply::Returning {
                affected: rows,
                by_row: per_col,
            });
        }

        match request.input {
            Input::Single(values) => {
                let (rewritten, values) = rewrite(&request.statement.sql, values)?;
                let sql = self.inner.translate(&rewritten, &values).await?;
                // Transitional kind sniffing — deleted with the bridge. The
                // typed contract's native implementations decide by typed
                // execution outcome instead.
                if crate::server::is_query_for_bridge(&sql) {
                    let cursor = self
                        .inner
                        .open_cursor(&sql, &values, request.describe)
                        .await?;
                    Ok(Reply::Rows(cursor))
                } else {
                    let n = if crate::server::is_ddl_for_bridge(&sql) {
                        self.inner.execute_ddl(&sql, &values).await?
                    } else {
                        self.inner.execute_simple(&sql, &values).await?
                    };
                    if request.auto_commit {
                        self.inner.commit().await?;
                    }
                    Ok(Reply::Affected(n))
                }
            }
            Input::Batch(rows) => {
                // Legacy translation template: each column's first non-NULL
                // value across the batch, so a leading NULL does not fix the
                // wrong placeholder type for later rows.
                let width = rows.first().map_or(0, Vec::len);
                let template: Vec<crate::wire::BindValue> = (0..width)
                    .map(|c| {
                        rows.iter()
                            .filter_map(|r| r.get(c))
                            .find(|v| !matches!(v, crate::wire::BindValue::Null))
                            .cloned()
                            .unwrap_or(crate::wire::BindValue::Null)
                    })
                    .collect();
                let (rewritten, _) = rewrite(&request.statement.sql, &template)?;
                let sql = self.inner.translate(&rewritten, &template).await?;
                // Legacy edge: a batch-shaped frame carrying a query fell
                // through to the query path with the template values.
                if crate::server::is_query_for_bridge(&sql) {
                    let cursor = self
                        .inner
                        .open_cursor(&sql, &template, request.describe)
                        .await?;
                    return Ok(Reply::Rows(cursor));
                }
                let total = if crate::server::is_ddl_for_bridge(&sql) {
                    // DDL batches ran per row in the legacy loop, stopping at
                    // the first failure with prior rows applied.
                    let mut total = 0u64;
                    for row in rows {
                        let (_, values) = rewrite(&request.statement.sql, row)?;
                        total += self.inner.execute_ddl(&sql, &values).await?;
                    }
                    total
                } else {
                    self.inner.execute_batch(&sql, rows).await?
                };
                if request.auto_commit {
                    self.inner.commit().await?;
                }
                Ok(Reply::Affected(total))
            }
        }
    }

    async fn commit(&self) -> Result<()> {
        self.inner.commit().await
    }

    async fn rollback(&self) -> Result<()> {
        self.inner.rollback().await
    }

    async fn cancel(&self) {
        self.inner.cancel().await;
    }

    fn cursors_survive_commit(&self) -> bool {
        self.inner.cursors_survive_commit()
    }

    fn session_lost(&self) -> bool {
        self.inner.session_lost()
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::*;
    use crate::contract::{BackendSession, Input, Request, Statement};
    use crate::error::Error;
    use crate::wire::ColumnMeta;

    struct MockLegacy;

    #[async_trait::async_trait]
    impl OracleBackend for MockLegacy {
        async fn open_cursor(
            &self,
            sql: &str,
            _binds: &[crate::wire::BindValue],
            _caps: DescribeCaps,
        ) -> Result<Box<dyn OracleCursor>> {
            assert!(sql.starts_with("SELECT"), "query routing preserved");
            Ok(Box::new(QueryResult {
                columns: vec![],
                rows: vec![vec![Some(b"1".to_vec())]],
            }))
        }

        async fn execute_simple(
            &self,
            sql: &str,
            _binds: &[crate::wire::BindValue],
        ) -> Result<u64> {
            assert!(!sql.starts_with("SELECT"));
            Ok(3)
        }

        async fn execute_ddl(&self, sql: &str, binds: &[crate::wire::BindValue]) -> Result<u64> {
            self.execute_simple(sql, binds).await
        }

        async fn execute_returning(
            &self,
            _sql: &str,
            _binds: &[crate::wire::BindValue],
        ) -> Result<(u64, Vec<Vec<Option<Vec<u8>>>>)> {
            Err(Error::ora(900, "unsupported"))
        }

        async fn cancel(&self) {}
    }

    #[async_trait::async_trait]
    impl OracleCursor for QueryResult {
        fn columns(&self) -> &[ColumnMeta] {
            &self.columns
        }
        fn is_exhausted(&self) -> bool {
            self.rows.is_empty()
        }
        async fn next_batch(&mut self, n: usize) -> Result<Vec<Vec<Option<Vec<u8>>>>> {
            Ok(self.rows.drain(..n.min(self.rows.len())).collect())
        }
        async fn finish(&mut self) {}
    }

    fn stmt(sql: &str) -> Statement {
        Statement::new(sql)
    }

    /// The transitional bridge routes typed requests onto the legacy surface:
    /// queries to open_cursor, mutations to execute_simple, exactly-once
    /// autocommit, and the rewrite pipeline preserved.
    #[tokio::test]
    async fn bridge_routes_typed_requests_to_legacy_surface() {
        use crate::contract::Reply;
        let backend = std::sync::Arc::new(MockLegacy);
        let typed = LegacyBridge::new(backend);
        let request = Request {
            statement: &stmt("SELECT 1 FROM DUAL"),
            input: Input::Single(&[]),
            describe: DescribeCaps::LENIENT,
            cancel: crate::contract::CancelToken::new(),
            auto_commit: false,
        };
        let reply = typed.execute(request).await.unwrap();
        assert!(matches!(reply, Reply::Rows(_)), "query routes to cursor");

        let request = Request {
            statement: &stmt("UPDATE t SET a = 1"),
            input: Input::Single(&[]),
            describe: DescribeCaps::LENIENT,
            cancel: crate::contract::CancelToken::new(),
            auto_commit: false,
        };
        let reply = typed.execute(request).await.unwrap();
        assert!(matches!(reply, Reply::Affected(3)));
    }

    /// A legacy mock recording the exact call sequence, for the routing
    /// tests of the extended bridge paths.
    #[derive(Default)]
    struct Recording {
        calls: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl OracleBackend for Recording {
        async fn open_cursor(
            &self,
            sql: &str,
            _binds: &[crate::wire::BindValue],
            _caps: DescribeCaps,
        ) -> Result<Box<dyn OracleCursor>> {
            self.calls.lock().unwrap().push(format!("cursor:{sql}"));
            Ok(Box::new(QueryResult {
                columns: vec![],
                rows: vec![],
            }))
        }

        async fn execute_simple(
            &self,
            sql: &str,
            _binds: &[crate::wire::BindValue],
        ) -> Result<u64> {
            self.calls.lock().unwrap().push(format!("simple:{sql}"));
            Ok(1)
        }

        async fn execute_ddl(&self, sql: &str, _binds: &[crate::wire::BindValue]) -> Result<u64> {
            self.calls.lock().unwrap().push(format!("ddl:{sql}"));
            Ok(0)
        }

        async fn execute_returning(
            &self,
            sql: &str,
            _binds: &[crate::wire::BindValue],
        ) -> Result<(u64, Vec<Vec<Option<Vec<u8>>>>)> {
            self.calls.lock().unwrap().push(format!("returning:{sql}"));
            Ok((1, vec![vec![Some(vec![7u8])]]))
        }

        async fn execute_batch(
            &self,
            sql: &str,
            rows: &[Vec<crate::wire::BindValue>],
        ) -> Result<u64> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("batch:{sql}x{}", rows.len()));
            Ok(rows.len() as u64)
        }

        async fn session_statement(&self, oracle_sql: &str) -> Option<Result<u64>> {
            if oracle_sql.to_ascii_uppercase().starts_with("ALTER SESSION") {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("session:{oracle_sql}"));
                Some(Ok(0))
            } else {
                None
            }
        }

        async fn commit(&self) -> Result<()> {
            self.calls.lock().unwrap().push("commit".to_string());
            Ok(())
        }

        async fn cancel(&self) {}
    }

    fn single<'a>(
        stmt: &'a Statement,
        values: &'a [crate::wire::BindValue],
        auto_commit: bool,
    ) -> Request<'a> {
        Request {
            statement: stmt,
            input: Input::Single(values),
            describe: DescribeCaps::LENIENT,
            cancel: crate::contract::CancelToken::new(),
            auto_commit,
        }
    }

    #[tokio::test]
    async fn bridge_intercepts_session_statements_before_rewrite() {
        let backend = std::sync::Arc::new(Recording::default());
        let typed = LegacyBridge::new(backend.clone());
        let stmt = Statement::new("ALTER SESSION SET NLS_DATE_FORMAT = 'YYYY'");
        typed.execute(single(&stmt, &[], false)).await.unwrap();
        let calls = backend.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec!["session:ALTER SESSION SET NLS_DATE_FORMAT = 'YYYY'"],
            "session hook intercepts with the ORIGINAL text, no rewrite"
        );
    }

    #[tokio::test]
    async fn bridge_routes_returning_into_after_stripping() {
        let backend = std::sync::Arc::new(Recording::default());
        let typed = LegacyBridge::new(backend.clone());
        let stmt = Statement::new("UPDATE t SET a = 1 RETURNING id INTO :out0");
        let reply = typed.execute(single(&stmt, &[], false)).await.unwrap();
        match reply {
            Reply::Returning { affected, by_row } => {
                assert_eq!(affected, 1);
                assert_eq!(by_row.len(), 1);
            }
            other => panic!("expected Returning, got {other:?}"),
        }
        let calls = backend.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert!(
            calls[0].starts_with("returning:") && !calls[0].contains("INTO"),
            "INTO stripped before the legacy backend sees it: {calls:?}"
        );
    }

    #[tokio::test]
    async fn bridge_routes_ddl_to_execute_ddl() {
        let backend = std::sync::Arc::new(Recording::default());
        let typed = LegacyBridge::new(backend.clone());
        let stmt = Statement::new("CREATE TABLE t (a NUMBER)");
        let reply = typed.execute(single(&stmt, &[], false)).await.unwrap();
        assert!(matches!(reply, Reply::Affected(0)));
        assert_eq!(
            backend.calls.lock().unwrap().clone(),
            vec!["ddl:CREATE TABLE t (a NUMBER)"]
        );
    }

    #[tokio::test]
    async fn bridge_batch_routes_to_execute_batch_once() {
        let backend = std::sync::Arc::new(Recording::default());
        let typed = LegacyBridge::new(backend.clone());
        let stmt = Statement::new("INSERT INTO t VALUES (:1)");
        let rows = vec![
            vec![crate::wire::BindValue::Number("1".to_string())],
            vec![crate::wire::BindValue::Number("2".to_string())],
        ];
        let request = Request {
            statement: &stmt,
            input: Input::Batch(&rows),
            describe: DescribeCaps::LENIENT,
            cancel: crate::contract::CancelToken::new(),
            auto_commit: true,
        };
        let reply = typed.execute(request).await.unwrap();
        assert!(matches!(reply, Reply::Affected(2)));
        let calls = backend.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec!["batch:INSERT INTO t VALUES (:1)x2", "commit"],
            "one batch call, then exactly one commit"
        );
    }

    #[tokio::test]
    async fn bridge_batch_ddl_runs_per_row() {
        let backend = std::sync::Arc::new(Recording::default());
        let typed = LegacyBridge::new(backend.clone());
        let stmt = Statement::new("CREATE TABLE t (a NUMBER)");
        let rows = vec![vec![], vec![]];
        let request = Request {
            statement: &stmt,
            input: Input::Batch(&rows),
            describe: DescribeCaps::LENIENT,
            cancel: crate::contract::CancelToken::new(),
            auto_commit: false,
        };
        typed.execute(request).await.unwrap();
        let calls = backend.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                "ddl:CREATE TABLE t (a NUMBER)",
                "ddl:CREATE TABLE t (a NUMBER)"
            ],
            "DDL batches replicate the legacy per-row execution"
        );
    }

    #[tokio::test]
    async fn bridge_autocommit_exactly_once_on_success_only() {
        let backend = std::sync::Arc::new(Recording::default());
        let typed = LegacyBridge::new(backend.clone());
        let stmt = Statement::new("UPDATE t SET a = 1");
        typed.execute(single(&stmt, &[], true)).await.unwrap();
        assert_eq!(
            backend.calls.lock().unwrap().clone(),
            vec!["simple:UPDATE t SET a = 1", "commit"]
        );
        // No autocommit requested: no commit.
        backend.calls.lock().unwrap().clear();
        typed.execute(single(&stmt, &[], false)).await.unwrap();
        assert_eq!(
            backend.calls.lock().unwrap().clone(),
            vec!["simple:UPDATE t SET a = 1"]
        );
    }
}
