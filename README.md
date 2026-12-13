# tnswire

A clean-room implementation of the **Oracle database wire protocol** (TNS
transport + TTI/TTC conversation) as a reusable Rust server library. It
accepts connections from unmodified Oracle clients and serves them from *any*
backend through a small, driver-neutral trait boundary.

The crate contains **no database drivers and no SQL translation**. It is the
wire-protocol core extracted from
[DbSaci](https://github.com/Levyks/dbsaci), an Oracle-to-PostgreSQL/MariaDB
translation proxy, decoupled so that any project can put an Oracle-compatible
frontend on anything: a real database, a cache, a mock, a federation layer.

## What it implements

- **TNS framing** — CONNECT/RESEND/ACCEPT negotiation, small/large SDU
  switching, fragmented-message reassembly, marker (break/reset) handling,
  TCP keepalive, optional TCPS (TLS) listeners.
- **Authentication** — the O5LOGON challenge/response handshake in both
  verifier families: 11g (MD5) and 12c+ (PBKDF2-SHA512, including
  `AUTH_PBKDF2_SPEEDY_KEY`), for thin *and* OCI thick client framing.
- **The full TTC session loop** — Execute (`0x5E`), REEXECUTE (`0x04`) and
  REEXECUTE_AND_FETCH (`0x4e`) with server-side cursor caching semantics,
  client-driven Fetch with prefetch, array DML (executemany / JDBC batch),
  `RETURNING … INTO` for thin clients, COMMIT/ROLLBACK as both TTC functions
  and Execute autocommit, LOGOFF commit, OVERSION, break/reset cancellation
  (ORA-01013), LOB/REFCURSOR feature rejections with the correct ORA codes.
- **Per-client dialect selection** — the wire shape is chosen the way a real
  Oracle server chooses it: from the negotiated `TNS_CCAP_*`/`TNS_RCAP_*`
  capability vectors, never from a driver-name banner. OCI thick clients get
  the little-endian OCI dialect; ojdbc/ODP.NET/python-oracledb/oracle-rs each
  get the thin framing their negotiated field version implies.

Client dialects covered: OCI thick (python-oracledb thick), python-oracledb
thin, ojdbc thin (8/11), ODP.NET managed, and the Rust
[`oracle-rs`](https://github.com/stiang/oracle-rs) driver.

## What it does not implement

- LOB locator RPCs (rejected with ORA-22275), REF cursors / nested cursors
  (ORA-03001), `PIPELINED`, `BULK COLLECT`/`FORALL`.
- SQL translation of any kind. Statements reach your backend as Oracle SQL
  (with bind placeholders rewritten in the style your backend picks). If your
  backend does not speak Oracle SQL, translating it is **your** job — see
  `OracleBackend::translate`.
- Database connectivity. There is no PostgreSQL/MySQL/Oracle driver in here.

## Usage

Implement the typed session contract and serve:

```rust
use std::sync::Arc;
use tnswire::backend::{LoginContext, OracleBackendFactory};
use tnswire::contract::{BackendSession, Reply, Request};
use tnswire::credentials::Credentials;
use tnswire::error::Result;
use tnswire::server::{OracleVersion, Server, ServerConfig};

# struct MySession;
# #[async_trait::async_trait]
# impl BackendSession for MySession {
#     async fn execute(&self, _request: Request<'_>) -> Result<Reply> {
#         Ok(Reply::Affected(0))
#     }
#     async fn commit(&self) -> Result<()> { Ok(()) }
#     async fn rollback(&self) -> Result<()> { Ok(()) }
#     async fn cancel(&self) {}
# }
# struct MyFactory;
#[async_trait::async_trait]
impl OracleBackendFactory for MyFactory {
    async fn open_typed_session(
        &self,
        login: LoginContext,
    ) -> Result<Arc<dyn BackendSession>> {
        // `login` carries the verified username + cleartext password, the
        // peer address, the impersonated Oracle version and the negotiated
        // client capability profile. Open your backend connection here.
        Ok(Arc::new(MySession))
    }
}

let mut creds = Credentials::default();
creds.insert("scott", "tiger");
let config = ServerConfig {
    listen_addr: "0.0.0.0:1521".into(),
    credentials: Arc::new(creds),
    oracle_version: OracleVersion::V19c,
    ..Default::default()
};
Server::new(config, Arc::new(MyFactory)).run().await?;
```

See [`examples/mock_server.rs`](examples/mock_server.rs) for a complete
in-memory typed backend (`cargo run --example mock_server`, then connect
with any Oracle client as `scott/tiger`).

### The typed backend contract

- **`OracleBackendFactory::open_typed_session(LoginContext)`** is invoked
  once per connection, *after* the client's password proof has been
  verified.
- **`BackendSession`** is the session. One method — `execute(Request)` —
  receives the original Oracle SQL as a pre-scanned `Statement` (bind
  occurrences carry byte ranges, labels and logical slots) plus typed
  `Input` (one bind row or an array batch), and answers **exactly one**
  typed `Reply`: `Rows` (a cursor), `Affected(n)` or `Returning`. The
  execution kind is the backend's own decision — the wire layer never
  dispatches on statement text. `commit`/`rollback`/`cancel` plus the
  optional `describe_only` complete the surface.
- **Binds**: input values are indexed by logical slot; repeated named
  references share one slot, numeric labels are positions when in range
  and appearance-ordered labels otherwise — Oracle's exact contract,
  resolved once per input shape. Rendering placeholders for your backend
  is one `layout.render_with` pass over the original text; no rescanning,
  ever.
- **Autocommit**: the execute request carries the client's commit flag;
  the backend commits exactly once inside its critical path. (For cursors
  the wire sequences the commit with cursor state itself.)
- **`OracleCursor`** yields rows in batches. **Values cross the boundary
  already encoded in Oracle's TTC byte representation** — `Some(bytes)` per
  column, `None` for NULL. Use the encoders:
  - NUMBER: `wire::encode_oracle_number_i64`, `wire::encode_oracle_number_decimal`
  - DATE/TIMESTAMP/TSTZ: `encode::encode_oracle_date`,
    `encode::encode_oracle_timestamp`, `encode::encode_oracle_timestamp_tz`
  - INTERVAL: `encode::encode_interval_year_to_month`,
    `encode::encode_interval_day_to_second`
  - FLOAT/DOUBLE: `encode::encode_binary_float`, `encode::encode_binary_double`
  - VARCHAR/RAW: the plain UTF-8 / binary bytes.
- Column metadata is `wire::ColumnMeta`; how much fidelity the client
  tolerates is digested into `DescribeCaps` on each request.
- **Errors**: return `Error::Ora { code, message, position }` when you know
  the exact Oracle identity (`Error::ora(code, msg)`). Alternatively return
  `Error::backend("SQLSTATE: message")` and the session loop maps the
  SQLSTATE heuristically (the table covers the PostgreSQL and MariaDB
  families).
- **SQL translation is the backend's job.** The crate contains none: your
  `execute` receives Oracle SQL and decides what to do with it.

### Resource lifecycle

- One session per authenticated connection; sessions are independent in
  every regard (no process-global state).
- Cursors are pulled in client-driven batches sized by the wire's output
  budget; `finish` is idempotent and runs at EOF, cursor replacement,
  error, cancellation, commit (unless `cursors_survive_commit`) and
  session loss.
- A client break cancels the in-flight statement cooperatively through
  `cancel` — implement it so it never needs a lock `execute` holds.
- `Server::start` returns a handle: `shutdown(grace)` stops accepting,
  cancels or drains every session to completion and accounts for each
  one; no query can succeed after it returns.

### Credentials

Oracle login is challenge/response: the password never crosses the wire, so
the server **must hold the cleartext-equivalent password locally** to verify
the proof. `Credentials` is a static store (`user:password` pairs, optional
fallback); implement `CredentialSource` to look passwords up anywhere else.

### TLS (TCPS)

Set `ServerConfig::tls_cert` / `tls_key` (PEM) and every accepted connection
is TLS-wrapped before the TNS handshake.

### Server identity

`ServerConfig::oracle_version` picks the impersonated release (`V11g` /
`V19c`) — banner, packed version, and default auth verifier family.
`db_unique_name` / `service_name` control the `AUTH_SC_*` identity strings
reported at the end of authentication.

### Diagnostics

- `TNSWIRE_LOG_SQL` — print every statement handed to the backend.
- `TNSWIRE_OCI_DEBUG` — verbose OCI re-execute debugging on stderr.
- `TNSWIRE_WIRE_DUMP` / `TNSWIRE_WIRE_DUMP=full` — hex-dump TNS frames.

## Low-level codecs

The `tns`, `wire`, `ttc` and `buffer` modules are public because backend
implementors need the value encoders, `BindValue`/`ColumnMeta`, and the
execute-request parsers. Their exact item-level surface is **unstable** and
may change between minor versions; the `backend`/`server`/`credentials`/
`encode` API is the stable contract. The OCI auth/datatypes response blobs
(`src/oci_*.bin`) are byte-exact captures embedded with `include_bytes!`.

## Clean-room status

The Oracle wire protocol is proprietary and undocumented. This implementation
was derived the clean-room way, and carries no Oracle code:

- client-driver behavior as documented by the open-source
  [`oracle-rs`](https://github.com/stiang/oracle-rs) and
  [python-oracledb](https://github.com/oracle/python-oracledb) drivers
  (whose thin-client constants — `TNS_CCAP_*`, `TNS_FUNC_*` — name most of
  the negotiation space), and
- byte-level observations of client/server exchanges (the embedded
  `oci_*.bin` blobs are response templates reconstructed from such captures).

No Oracle proprietary source, documentation or binaries were used.

## Testing

`cargo test` needs **no** external Oracle or database server:

- unit tests for framing, codecs, auth crypto vectors, bind substitution and
  error mapping (inline in the modules);
- `tests/end_to_end.rs` — the real `oracle-rs` thin client over TCP against a
  `tnswire` server with a mock in-memory backend, covering the full
  handshake/auth/query/DML/binds/error paths.

## License

Apache-2.0
