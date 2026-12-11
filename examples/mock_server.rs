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

use std::collections::VecDeque;
use std::sync::Arc;

use tnswire::backend::{
    DescribeCaps, LoginContext, OracleBackend, OracleBackendFactory, OracleCursor,
};
use tnswire::credentials::Credentials;
use tnswire::error::{Error, Result};
use tnswire::server::{Server, ServerConfig};
use tnswire::wire::{self, BindValue, ColumnMeta};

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

    async fn next_batch(&mut self, n: usize) -> Result<Vec<Vec<Option<Vec<u8>>>>> {
        let mut out = Vec::new();
        while out.len() < n {
            let Some(row) = self.rows.pop_front() else {
                break;
            };
            out.push(row);
        }
        Ok(out)
    }

    async fn finish(&mut self) {
        self.rows.clear();
    }
}

/// The tiniest possible backend: understands `SELECT <n> FROM DUAL` and
/// answers everything else with an empty success or an Oracle error.
struct MockBackend;

#[async_trait::async_trait]
impl OracleBackend for MockBackend {
    async fn open_cursor(
        &self,
        sql: &str,
        _binds: &[BindValue],
        _caps: DescribeCaps,
    ) -> Result<Box<dyn OracleCursor>> {
        let upper = sql.to_ascii_uppercase();
        if !upper.contains("DUAL") {
            // Error::Ora carries an exact Oracle identity to the client.
            return Err(Error::ora(942, "table or view does not exist"));
        }
        let n: i64 = sql
            .split_whitespace()
            .nth(1)
            .and_then(|tok| tok.parse().ok())
            .unwrap_or(1);
        Ok(Box::new(MockCursor {
            columns: vec![ColumnMeta::number("N", 38, 0)],
            // Rows cross the boundary already encoded in Oracle's TTC form.
            rows: VecDeque::from(vec![vec![Some(wire::encode_oracle_number_i64(n))]]),
        }))
    }

    async fn execute_simple(&self, _sql: &str, _binds: &[BindValue]) -> Result<u64> {
        Ok(0)
    }

    async fn execute_ddl(&self, _sql: &str, _binds: &[BindValue]) -> Result<u64> {
        Ok(0)
    }

    async fn execute_returning(
        &self,
        _sql: &str,
        _binds: &[BindValue],
    ) -> Result<(u64, Vec<Vec<Option<Vec<u8>>>>)> {
        Ok((0, Vec::new()))
    }

    async fn cancel(&self) {}
}

struct MockFactory;

#[async_trait::async_trait]
impl OracleBackendFactory for MockFactory {
    async fn open_session(&self, login: LoginContext) -> Result<Arc<dyn OracleBackend>> {
        // The login is already verified; `login.password` is the cleartext
        // password a real factory would use to open the backend connection.
        eprintln!(
            "session {}: {}@{:?} connected",
            login.session_id, login.username, login.peer_addr
        );
        Ok(Arc::new(MockBackend))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut creds = Credentials::default();
    creds.insert("scott", "tiger");
    let config = ServerConfig {
        credentials: Arc::new(creds),
        ..Default::default()
    };
    eprintln!("mock Oracle server on 0.0.0.0:1521 — login scott/tiger");
    Server::new(config, Arc::new(MockFactory)).run().await
}
