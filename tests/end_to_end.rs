#![cfg(feature = "runtime-tokio")]

//! End-to-end test: a real Oracle client driver (`oracle-rs`, pure Rust — no
//! external Oracle or database server involved) against a `tnswire` server
//! backed by a mock in-memory backend.
//!
//! Exercises the full wire path: TNS handshake, O5LOGON challenge/response
//! authentication, Execute/Fetch for a query, DML row counts, bind values,
//! backend error mapping and login rejection.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use oracle_rs::{Config as OracleConfig, Connection as OracleConnection, Value};
use tnswire::backend::{LoginContext, OracleBackendFactory, OracleCursor};
use tnswire::credentials::Credentials;
use tnswire::error::{Error, Result};
use tnswire::server::{OracleVersion, Server, ServerConfig};
use tnswire::wire::{self, BindValue, ColumnMeta};

// ---------------------------------------------------------------------------
// Mock backend: understands a tiny fixed SQL vocabulary in Oracle dialect.
// ---------------------------------------------------------------------------

/// Every `(sql, binds)` the mock backend was asked to run, for assertions.
type SeenLog = Arc<Mutex<Vec<(String, Vec<BindValue>)>>>;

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

struct MockBackend {
    seen: SeenLog,
}

impl MockBackend {
    fn record(&self, sql: &str, binds: &[BindValue]) {
        self.seen
            .lock()
            .unwrap()
            .push((sql.to_string(), binds.to_vec()));
    }

    /// Rows for `SELECT <n> FROM DUAL` — one NUMBER column, one row.
    fn dual_cursor(sql: &str) -> Box<dyn OracleCursor> {
        let n: i64 = sql
            .split_whitespace()
            .nth(1)
            .and_then(|tok| tok.parse().ok())
            .unwrap_or(1);
        Box::new(MockCursor {
            columns: vec![ColumnMeta::number("N", 38, 0)],
            rows: VecDeque::from(vec![vec![Some(wire::encode_oracle_number_i64(n))]]),
        })
    }
}

#[async_trait::async_trait]
impl tnswire::contract::BackendSession for MockBackend {
    async fn execute(
        &self,
        request: tnswire::contract::Request<'_>,
    ) -> Result<tnswire::contract::Reply> {
        use tnswire::contract::{Input, Reply};
        let sql: &str = &request.statement.sql;
        let values: &[BindValue] = match request.input {
            Input::Single(values) => values,
            Input::Batch(rows) => rows.first().map_or(&[][..], |r| &r[..]),
        };
        self.record(sql, values);
        let upper = sql.to_ascii_uppercase();
        if upper.contains("MISSING") {
            return Err(Error::backend("42P01: table \"missing\" does not exist"));
        }
        if tnswire::wire::split_returning_into(sql).is_some() {
            return Ok(Reply::Returning {
                affected: 1,
                by_row: Vec::new(),
            });
        }
        // Mock kind decision — a test double emulating engine knowledge.
        let first = upper.split_whitespace().next().unwrap_or_default();
        if matches!(first, "SELECT" | "WITH") || upper.starts_with("(SELECT") {
            return Ok(Reply::Rows(MockBackend::dual_cursor(sql)));
        }
        if first == "INSERT" {
            return Ok(Reply::Affected(3));
        }
        Ok(Reply::Affected(0))
    }

    async fn commit(&self) -> Result<()> {
        Ok(())
    }

    async fn rollback(&self) -> Result<()> {
        Ok(())
    }

    async fn cancel(&self) {}
}

struct MockFactory {
    seen: SeenLog,
    logins: Arc<Mutex<Vec<LoginContext>>>,
}

#[async_trait::async_trait]
impl OracleBackendFactory for MockFactory {
    async fn open_typed_session(
        &self,
        login: LoginContext,
    ) -> Result<Arc<dyn tnswire::contract::BackendSession>> {
        // The factory receives the verified cleartext-equivalent password.
        assert_eq!(login.password, "tiger");
        assert_eq!(login.oracle_version, OracleVersion::V19c);
        self.logins.lock().unwrap().push(login);
        Ok(Arc::new(MockBackend {
            seen: self.seen.clone(),
        }))
    }
}

/// Start a server on an ephemeral port; return its port and the mock state.
async fn start_server() -> (u16, SeenLog, Arc<Mutex<Vec<LoginContext>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let logins = Arc::new(Mutex::new(Vec::new()));
    let mut creds = Credentials::default();
    creds.insert("scott", "tiger");
    let config = ServerConfig {
        credentials: Arc::new(creds),
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let factory = Arc::new(MockFactory {
        seen: seen.clone(),
        logins: logins.clone(),
    });
    tokio::spawn(async move {
        let handle = Server::new(config, factory)
            .start_with_listener(listener)
            .await
            .unwrap();
        // Tests never shut the server down explicitly; the handle lives for
        // the remainder of the test process.
        std::mem::forget(handle);
    });
    (port, seen, logins)
}

async fn connect(port: u16, user: &str, password: &str) -> oracle_rs::Result<OracleConnection> {
    let cfg = OracleConfig::new("127.0.0.1", port, "XEPDB1", user, password);
    OracleConnection::connect_with_config(cfg).await
}

/// Wait until the spawned server task is accepting TCP connections, so client
/// connects fail only for the reason under test.
async fn wait_for_server(port: u16) {
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("server did not start listening on port {port}");
}

#[tokio::test]
async fn oracle_rs_client_runs_queries_dml_and_binds() {
    let (port, seen, logins) = start_server().await;

    wait_for_server(port).await;
    let conn = connect(port, "scott", "tiger")
        .await
        .expect("oracle-rs connects through tnswire");

    // The factory saw the verified login.
    assert_eq!(logins.lock().unwrap().len(), 1);
    assert_eq!(logins.lock().unwrap()[0].username.to_uppercase(), "SCOTT");

    // Query: one row, NUMBER value 1.
    let result = conn.query("SELECT 1 FROM DUAL", &[]).await.unwrap();
    assert_eq!(result.rows.len(), 1);
    // oracle-rs surfaces a thin-describe NUMBER value as its Number/Integer
    // or plain String representation depending on the column metadata path;
    // what matters is the value crossing the wire correctly.
    match result.rows[0].get(0) {
        Some(Value::Number(n)) => assert_eq!(n.as_str(), "1"),
        Some(Value::Integer(v)) => assert_eq!(*v, 1),
        Some(Value::String(s)) => assert_eq!(s, "1"),
        other => panic!("unexpected value for SELECT 1 FROM DUAL: {other:?}"),
    }

    // DML row count.
    let affected = conn
        .execute_dml_sql("INSERT INTO t (a) VALUES (:1)", &[Value::Integer(5)])
        .await
        .unwrap();
    assert_eq!(affected, 3);

    // The bind value reached the backend, with the `:1` placeholder preserved
    // (the default PassThrough bind style).
    let seen = seen.lock().unwrap();
    let insert = seen
        .iter()
        .find(|(sql, _)| sql.starts_with("INSERT"))
        .expect("the INSERT reached the backend");
    assert!(
        insert.0.contains(":1"),
        "pass-through keeps the oracle placeholder: {}",
        insert.0
    );
    assert_eq!(insert.1.len(), 1, "one bind value was collected");
    assert!(
        !matches!(insert.1[0], BindValue::Null),
        "the bind carried the integer value, got {:?}",
        insert.1[0]
    );
}

#[tokio::test]
async fn backend_sqlstate_errors_surface_as_ora_codes() {
    let (port, _seen, _logins) = start_server().await;
    wait_for_server(port).await;
    let conn = connect(port, "scott", "tiger").await.expect("connect");
    let err = conn
        .query("SELECT * FROM missing", &[])
        .await
        .expect_err("querying a missing table must fail");
    let text = err.to_string();
    assert!(
        text.contains("ORA-00942") || text.contains("942"),
        "SQLSTATE 42P01 maps to ORA-00942, got: {text}"
    );
}

#[tokio::test]
async fn wrong_password_is_rejected_with_ora_01017() {
    let (port, _seen, logins) = start_server().await;
    wait_for_server(port).await;
    let err = match connect(port, "scott", "wrong").await {
        Err(e) => e,
        Ok(_) => panic!("login with a wrong password must fail"),
    };
    // oracle-rs renders ORA-01017 as "invalid username or password" (no code).
    let text = err.to_string();
    assert!(
        text.contains("1017") || text.contains("invalid username"),
        "expected ORA-01017, got: {text}"
    );
    // Authentication failed, so the factory was never invoked.
    assert!(logins.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unknown_user_is_rejected() {
    let (port, _seen, _logins) = start_server().await;
    wait_for_server(port).await;
    match connect(port, "nobody", "tiger").await {
        Err(_) => {}
        Ok(_) => panic!("login of an unknown user must fail"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn python_oracledb_thin_client_connects_and_fetches() {
    let (port, _seen, logins) = start_server().await;
    wait_for_server(port).await;

    let script = r#"
import sys
try:
    import oracledb
except Exception as exc:
    print('SKIP:' + str(exc))
    sys.exit(0)
conn = oracledb.connect(user='scott', password='tiger', dsn=f'127.0.0.1:{sys.argv[1]}/XEPDB1')
cur = conn.cursor()
cur.execute('SELECT 42 FROM DUAL')
print('RESULT', repr(cur.fetchall()), conn.version)
cur.close()
conn.close()
"#;
    let output = std::process::Command::new("python")
        .arg("-c")
        .arg(script)
        .arg(port.to_string())
        .output()
        .expect("python executable should start");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "python-oracledb probe failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    if stdout.starts_with("SKIP:") {
        eprintln!("python-oracledb not installed; skipping wire smoke test: {stdout}");
        return;
    }
    assert!(
        stdout.contains("RESULT [(42,)]"),
        "unexpected python-oracledb output: {stdout}"
    );
    assert!(
        stdout.contains("19.0.0.0.0"),
        "python-oracledb did not observe the 19c persona: {stdout}"
    );
    assert_eq!(logins.lock().unwrap().len(), 1);
}

/// W1.1: listener instances are fully independent. Two simultaneous
/// listeners each with capacity one: a second concurrent connection to the
/// same listener is refused while the other listener still admits, and
/// shutting listener A down never disturbs listener B's live session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_listeners_are_independent_with_capacity_one() {
    use std::time::Duration;
    async fn start_capped() -> (u16, tnswire::server::ServerHandle) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let logins = Arc::new(Mutex::new(Vec::new()));
        let mut creds = Credentials::default();
        creds.insert("scott", "tiger");
        let config = ServerConfig {
            credentials: Arc::new(creds),
            max_sessions: Some(1),
            ..Default::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let factory = Arc::new(MockFactory { seen, logins });
        let handle = Server::new(config, factory)
            .start_with_listener(listener)
            .await
            .unwrap();
        (handle.local_addr().port(), handle)
    }

    let (port_a, handle_a) = start_capped().await;
    let (port_b, handle_b) = start_capped().await;
    // No readiness probing: the listener socket is already bound, and a
    // probe connection would consume a unit of capacity (and be counted as
    // an accepted session), corrupting the accounting under test.

    // One live session on each listener.
    let conn_a = connect(port_a, "scott", "tiger").await.unwrap();
    let conn_b = connect(port_b, "scott", "tiger").await.unwrap();

    // Capacity is per-instance: A is full, so a concurrent handshake to A is
    // refused, while B (already holding one) also refuses its second — but
    // crucially each listener admitted its first.
    let extra_a = connect(port_a, "scott", "tiger").await;
    assert!(
        extra_a.is_err(),
        "second session on a full listener must fail"
    );

    // Shut A down while B keeps querying.
    let report = handle_a.shutdown(Duration::from_millis(500)).await.unwrap();
    assert_eq!(report.accepted, 1, "{report}");
    assert_eq!(report.drained + report.cancelled, 1, "{report}");
    assert_eq!(report.timed_out, 0, "{report}");

    // B is untouched: its pre-shutdown connection still queries, and A's
    // connection is dead.
    let rows = conn_b.query("SELECT 1 FROM DUAL", &[]).await.unwrap();
    assert_eq!(rows.rows.len(), 1);
    assert!(conn_a.query("SELECT 1 FROM DUAL", &[]).await.is_err());

    // B shuts down cleanly too.
    let report_b = handle_b.shutdown(Duration::from_millis(500)).await.unwrap();
    assert_eq!(report_b.timed_out, 0, "{report_b}");
}

/// W1.1: stop_accepting closes admission but established sessions continue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_accepting_keeps_established_sessions() {
    use std::time::Duration;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let logins = Arc::new(Mutex::new(Vec::new()));
    let mut creds = Credentials::default();
    creds.insert("scott", "tiger");
    let config = ServerConfig {
        credentials: Arc::new(creds),
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let factory = Arc::new(MockFactory { seen, logins });
    let handle = Server::new(config, factory)
        .start_with_listener(listener)
        .await
        .unwrap();
    let port = handle.local_addr().port();

    let conn = connect(port, "scott", "tiger").await.unwrap();
    handle.stop_accepting().await.unwrap();

    // The established session still works.
    let rows = conn.query("SELECT 1 FROM DUAL", &[]).await.unwrap();
    assert_eq!(rows.rows.len(), 1);

    // New connections are refused: the listener socket is closing admission.
    // Give the control message a moment to reach the accept loop.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let outcome = connect(port, "scott", "tiger").await;
    assert!(
        outcome.is_err(),
        "new connection after stop_accepting must fail"
    );

    let report = handle.shutdown(Duration::from_millis(500)).await.unwrap();
    assert_eq!(report.timed_out, 0, "{report}");
}

/// W1.1: the pre-login handshake budget is absolute — a slow-drip client
/// that never completes a CONNECT is reaped even though each byte resets
/// the idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_drip_handshake_is_reaped() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let logins = Arc::new(Mutex::new(Vec::new()));
    let mut creds = Credentials::default();
    creds.insert("scott", "tiger");
    let config = ServerConfig {
        credentials: Arc::new(creds),
        handshake_timeout: Duration::from_millis(400),
        // A generous idle timeout: if the reaping were idle-driven it would
        // never fire inside this test's runtime.
        idle_timeout: Some(Duration::from_secs(60)),
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let factory = Arc::new(MockFactory { seen, logins });
    let handle = Server::new(config, factory)
        .start_with_listener(listener)
        .await
        .unwrap();
    let port = handle.local_addr().port();

    // Drip one byte every 100ms — comfortably inside any idle window, but
    // past the 400ms handshake budget the server must give up on us.
    let mut raw = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let mut closed_at = None;
    for i in 0..20u8 {
        if raw.write_all(&[i]).await.is_err() {
            closed_at = Some(started.elapsed());
            break;
        }
        // Detect the server closing by probing the write side: a reset
        // surfaces within a write or two.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Regardless of exactly which write observes the reset, the connection
    // must be dead well before the drips would have ended (2s total).
    let probe = tokio::time::timeout(Duration::from_millis(1500), async {
        loop {
            match raw.write_all(&[0]).await {
                Ok(()) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(e) => break e,
            }
        }
    })
    .await;
    assert!(
        closed_at.is_some() || probe.is_ok(),
        "server must close a never-completing handshake"
    );
    if let Some(at) = closed_at {
        assert!(
            at < Duration::from_millis(1500),
            "closure at {at:?} should track the 400ms budget, not the drips"
        );
    }
    let report = handle.shutdown(Duration::from_millis(500)).await.unwrap();
    assert_eq!(report.timed_out, 0, "{report}");
}

/// W1.3: development fallback credentials are refused on non-loopback
/// (including wildcard) binds and accepted on loopback.
#[tokio::test]
async fn fallback_credentials_refused_off_loopback() {
    use std::time::Duration;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let logins = Arc::new(Mutex::new(Vec::new()));

    // Wildcard bind + fallback: must fail before serving anything.
    let config = ServerConfig {
        credentials: Arc::new(Credentials::with_fallback("dev")),
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let factory = Arc::new(MockFactory { seen, logins });
    let outcome = Server::new(config, factory)
        .start_with_listener(listener)
        .await;
    assert!(outcome.is_err(), "wildcard + fallback must be refused");

    // Loopback + fallback: the sanctioned development shape, must serve.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let logins = Arc::new(Mutex::new(Vec::new()));
    let config = ServerConfig {
        credentials: Arc::new(Credentials::with_fallback("tiger")),
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let factory = Arc::new(MockFactory { seen, logins });
    let handle = Server::new(config, factory)
        .start_with_listener(listener)
        .await
        .unwrap();
    let conn = connect(handle.local_addr().port(), "scott", "tiger")
        .await
        .unwrap();
    let rows = conn.query("SELECT 1 FROM DUAL", &[]).await.unwrap();
    assert_eq!(rows.rows.len(), 1);
    let report = handle.shutdown(Duration::from_millis(500)).await.unwrap();
    assert_eq!(report.timed_out, 0, "{report}");
}

/// W1.3: credential and login Debug output never prints secrets.
#[test]
fn debug_output_redacts_secrets() {
    let mut creds = Credentials::with_fallback("supersecret");
    creds.insert("scott", "tigerpw");
    let rendered = format!("{creds:?}");
    assert!(!rendered.contains("supersecret"), "{rendered}");
    assert!(!rendered.contains("tigerpw"), "{rendered}");
    assert!(rendered.contains("scott"), "{rendered}");
}

/// W2 event hooks: a recording sink observes the full lifecycle — accept,
/// login, typed execute with timings, first batch, fetch and close — in
/// order, correlated by connection and statement ids, and never blocking
/// request progress.
#[tokio::test]
async fn event_hooks_observe_the_session_lifecycle() {
    use tnswire::events::{EventSink, ServerEvent};

    struct RecordingSink(Mutex<Vec<ServerEvent>>);
    impl EventSink for RecordingSink {
        fn on_event(&self, event: &ServerEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    let events = Arc::new(RecordingSink(Mutex::new(Vec::new())));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let logins = Arc::new(Mutex::new(Vec::new()));
    let mut creds = Credentials::default();
    creds.insert("scott", "tiger");
    let config = ServerConfig {
        credentials: Arc::new(creds),
        event_sink: Some(events.clone()),
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let factory = Arc::new(MockFactory {
        seen: seen.clone(),
        logins: logins.clone(),
    });
    let server = tokio::spawn(async move {
        let handle = Server::new(config, factory)
            .start_with_listener(listener)
            .await
            .unwrap();
        std::mem::forget(handle);
    });

    wait_for_server(port).await;
    {
        let conn = connect(port, "scott", "tiger").await.expect("connect");
        // One row-producing statement and one mutation.
        let result = conn.query("SELECT 1 FROM DUAL", &[]).await.unwrap();
        assert_eq!(result.rows.len(), 1);
        let affected = conn
            .execute_dml_sql("INSERT INTO t (a) VALUES (:1)", &[Value::Integer(5)])
            .await
            .unwrap();
        assert_eq!(affected, 3);
        drop(conn);
    }
    // Give the connection task a moment to observe the EOF and emit Close.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    drop(server);

    let recorded = events.0.lock().unwrap();
    let kinds: Vec<&'static str> = recorded
        .iter()
        .map(|e| match e {
            ServerEvent::Accept { .. } => "accept",
            ServerEvent::Login { .. } => "login",
            ServerEvent::Execute { .. } => "execute",
            ServerEvent::FirstBatch { .. } => "first_batch",
            ServerEvent::Fetch { .. } => "fetch",
            ServerEvent::Error { .. } => "error",
            ServerEvent::Cancel { .. } => "cancel",
            ServerEvent::Close { .. } => "close",
        })
        .collect();
    // Ordering: accept first, login before the first execute, close last.
    // (The port-probe connection contributes an extra early accept/close.)
    assert_eq!(kinds.first(), Some(&"accept"), "events: {kinds:?}");
    let login_pos = kinds.iter().position(|k| *k == "login").expect("login");
    let first_exec = kinds.iter().position(|k| *k == "execute").expect("execute");
    assert!(login_pos < first_exec, "login precedes execute: {kinds:?}");
    assert_eq!(kinds.last(), Some(&"close"), "events: {kinds:?}");
    // Two executes — one row-producing (None), one mutation (Some(3)).
    let executes: Vec<_> = recorded
        .iter()
        .filter_map(|e| match e {
            ServerEvent::Execute {
                rows_affected,
                elapsed,
                ..
            } => Some((*rows_affected, *elapsed)),
            _ => None,
        })
        .collect();
    assert_eq!(executes.len(), 2, "events: {kinds:?}");
    assert_eq!(executes[0].0, None, "SELECT carries no affected count");
    assert_eq!(executes[1].0, Some(3), "INSERT affected rows");
    // A first batch was emitted for the row-producing statement.
    assert!(
        kinds.contains(&"first_batch"),
        "first batch observed: {kinds:?}"
    );
    // All events correlate to one connection id; the close reports 2 statements.
    let conn_ids: std::collections::HashSet<u64> = recorded
        .iter()
        .map(|e| match e {
            ServerEvent::Accept { connection_id, .. }
            | ServerEvent::Login { connection_id, .. }
            | ServerEvent::Execute { connection_id, .. }
            | ServerEvent::FirstBatch { connection_id, .. }
            | ServerEvent::Fetch { connection_id, .. }
            | ServerEvent::Error { connection_id, .. }
            | ServerEvent::Cancel { connection_id }
            | ServerEvent::Close { connection_id, .. } => *connection_id,
        })
        .collect();
    assert!(conn_ids.len() <= 2, "probe + client connections at most");
    let closes: Vec<u64> = recorded
        .iter()
        .filter_map(|e| match e {
            ServerEvent::Close { statements, .. } => Some(*statements),
            _ => None,
        })
        .collect();
    assert!(
        closes.contains(&2),
        "the client connection's close counts both statements: {closes:?}"
    );
}
