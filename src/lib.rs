//! # tnswire
//!
//! A clean-room implementation of the Oracle database wire protocol (TNS
//! transport + TTC/TTC-auth conversation), packaged as a reusable server
//! library. It accepts connections from unmodified Oracle clients — the OCI
//! thick driver, python-oracledb thin, ojdbc (Java), ODP.NET (.NET) and the
//! Rust `oracle-rs` driver — and serves them from *any* backend through a
//! small driver-neutral trait boundary.
//!
//! The crate was extracted from the wire-protocol core of
//! [DbSaci](https://github.com/Levyks/dbsaci), an Oracle-to-PostgreSQL/MariaDB
//! translation proxy. It contains **no** database drivers and **no** SQL
//! translation: those are the backend implementor's business, plugged in
//! through [`backend::OracleBackendFactory`].
//!
//! ## Architecture
//!
//! - [`server`] — the accepting server: TNS handshake, ANO/NA negotiation,
//!   O5LOGON challenge/response authentication (11g MD5 and 12c PBKDF2
//!   verifier families), and the complete TTC session loop (Execute,
//!   REEXECUTE, Fetch, array DML, COMMIT/ROLLBACK, break/reset handling),
//!   per-client dialect chosen from negotiated capabilities
//!   ([`profile::WireProfile`]).
//! - [`backend`] — the driver-neutral contract: implement
//!   [`contract::BackendSession`] and plug it into the server through
//!   [`backend::OracleBackendFactory`]. Row values cross the boundary already encoded in
//!   Oracle's TTC byte representation.
//! - [`encode`] — Oracle wire value encoders a backend needs: DATE, TIMESTAMP,
//!   TIMESTAMP WITH TIME ZONE (thin and OCI forms), INTERVAL, BINARY_FLOAT /
//!   BINARY_DOUBLE (NUMBER lives in [`wire`]).
//! - [`credentials`] — the local credential store. Oracle login is
//!   challenge/response, so the server must hold the cleartext-equivalent
//!   password locally to verify the proof; [`credentials::CredentialSource`]
//!   is the lookup boundary.
//! - [`tns`], [`wire`], [`ttc`], [`buffer`] — the low-level byte codecs:
//!   TNS packet framing, TTC message builders/parsers, the TTC type
//!   reader/writer. These are exposed because backend implementors need the
//!   value encoders and column metadata types; their exact item-level surface
//!   should be treated as unstable and may change between minor versions.
//!
//! ## Minimal example
//!
//! ```no_run
//! use std::sync::Arc;
//! use tnswire::backend::{LoginContext, OracleBackendFactory};
//! use tnswire::contract::{BackendSession, Reply, Request};
//! use tnswire::credentials::Credentials;
//! use tnswire::error::Result;
//! use tnswire::server::{OracleVersion, Server, ServerConfig};
//!
//! // One typed session per authenticated connection. Execution kinds are
//! // the backend's own typed decision — the wire never dispatches on
//! // statement text.
//! struct MySession;
//!
//! #[async_trait::async_trait]
//! impl BackendSession for MySession {
//!     async fn execute(&self, _request: Request<'_>) -> Result<Reply> {
//!         Ok(Reply::Affected(0))
//!     }
//!     async fn commit(&self) -> Result<()> { Ok(()) }
//!     async fn rollback(&self) -> Result<()> { Ok(()) }
//!     async fn cancel(&self) {}
//! }
//!
//! # struct MyFactory;
//! #[async_trait::async_trait]
//! impl OracleBackendFactory for MyFactory {
//!     async fn open_typed_session(&self, login: LoginContext)
//!         -> Result<Arc<dyn BackendSession>>
//!     {
//!         # let _ = login;
//!         Ok(Arc::new(MySession))
//!     }
//! }
//! # async fn run() -> tnswire::error::Result<()> {
//! # #[cfg(feature = "runtime-tokio")]
//! # {
//! let mut creds = Credentials::default();
//! creds.insert("scott", "tiger");
//! let config = ServerConfig {
//!     listen_addr: "0.0.0.0:1521".into(),
//!     credentials: Arc::new(creds),
//!     oracle_version: OracleVersion::V19c,
//!     ..Default::default()
//! };
//! Server::new(config, Arc::new(MyFactory)).run().await
//! # }
//! # #[cfg(not(feature = "runtime-tokio"))]
//! # Ok(())
//! # }
//! ```

pub mod auth;
pub mod backend;
pub mod bind;
pub mod buffer;
pub mod contract;
pub mod credentials;
pub mod encode;
pub mod error;
pub mod events;
pub mod lob;
pub mod profile;
pub mod rows;
pub mod runtime;
pub mod server;
#[cfg(feature = "tcps")]
pub mod tls;
pub mod tns;
pub mod ttc;
pub mod wire;

pub use backend::{DescribeCaps, LoginContext, OracleBackendFactory, OracleCursor};
pub use credentials::{
    AuthProof, AuthSecret, CredentialSource, Credentials, PasswordVerification, PasswordVerifier,
    ResolvedAuth,
};
pub use error::{Error, Result};
pub use runtime::{AsyncJoinHandle, AsyncRuntime, AsyncTcpListener, TaskJoinError};
pub use server::{
    OracleVersion, Server, ServerConfig, ServerHandle, ShutdownReport, serve_with_runtime,
};
pub use wire::{BindValue, ColumnMeta};
