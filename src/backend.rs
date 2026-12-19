//! Driver-neutral backend contract.
//!
//! The wire server knows nothing about the database behind it. After a client
//! authenticates, the configured [`OracleBackendFactory`] is asked for a typed
//! session ([`crate::contract::BackendSession`]); row values cross the
//! boundary already encoded in Oracle's TTC byte representation (see
//! [`crate::encode`] and [`crate::wire::encode_oracle_number_decimal`]).

use std::net::SocketAddr;
use std::sync::Arc;

use crate::error::Result;
use crate::profile::WireProfile;
use crate::server::OracleVersion;

// The value/metadata types crossing the backend boundary, re-exported here so
// implementors only need `tnswire::backend`.
pub use crate::rows::{RowBatch, RowRef};
pub use crate::wire::{BindValue, ColumnMeta};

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
    /// describe-fidelity caps are already digested into [`DescribeCaps`].
    pub profile: WireProfile,
    /// Evidence the credential source attached to the secret this login was
    /// verified against (see [`crate::credentials::CredentialSource::resolve`]).
    /// `None` when the source attached none.
    pub proof: Option<crate::credentials::AuthProof>,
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
            .field("proof", &self.proof)
            .finish_non_exhaustive()
    }
}

/// Factory boundary invoked once per connection, after successful
/// authentication. Implementations typically open a backend database
/// connection with the verified credentials and wrap it in their typed
/// session implementation.
#[async_trait::async_trait]
pub trait OracleBackendFactory: Send + Sync {
    /// The typed session boundary the session loop drives.
    async fn open_typed_session(
        &self,
        login: LoginContext,
    ) -> Result<Arc<dyn crate::contract::BackendSession>>;
}

/// Cursor contract exposed to the wire layer. Values are already encoded in
/// Oracle's TTC representation, so the wire layer remains driver-neutral.
#[async_trait::async_trait]
pub trait OracleCursor: Send {
    fn columns(&self) -> &[ColumnMeta];
    fn is_exhausted(&self) -> bool;
    /// Up to `max_rows` further rows, stopping before a row that would take
    /// the batch's encoded size ([`RowRef::cost`]) past `max_bytes` unless it
    /// is the first; an empty batch once the result is exhausted. The server
    /// keeps rows it cannot send yet, so a backend that sizes rows only
    /// approximately costs retained memory, not correctness.
    async fn next_batch(&mut self, max_rows: usize, max_bytes: usize) -> Result<RowBatch>;
    async fn finish(&mut self);
}

/// How much column-describe fidelity the connected client's TTC describe parser
/// tolerates. The strict thin drivers accept more than the historical baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescribeCaps {
    /// Report a declared `NUMBER(p, s)`'s real precision/scale instead of the
    /// `(38, 0)` fallback. Enabled for thin/jdbc/ODP.NET; ODP.NET receives
    /// scale as a compact `sb1` on the jdbc describe path.
    pub report_number_scale: bool,
    /// Promote a `BINARY_FLOAT` / `BINARY_DOUBLE` column to the native Oracle
    /// type (100 / 101). Compact-describe thin clients (python-oracledb thin
    /// and oracle-rs) decode these; ojdbc/ODP.NET and OCI do not.
    pub native_binary_floats: bool,
    /// Emit `INTERVAL YEAR TO MONTH` / `DAY TO SECOND` columns as the native
    /// Oracle types (182 / 183). Compact-describe thin clients (python-oracledb
    /// thin and oracle-rs) decode them; the others get an Oracle-style text
    /// rendering instead.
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
    /// The client can be handed LOB locators ([`crate::lob`]): CLOB and BLOB
    /// columns may be described as such.
    pub lob_locators: bool,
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
        lob_locators: false,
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
        let _ = response_completion; // scale compactness is a wire concern
        Self {
            // ojdbc and ODP.NET both need compact sb1 scale on the jdbc
            // describe path. Both get real NUMBER(p,s) / TIMESTAMP scale.
            report_number_scale: true,
            // Compact-describe thin clients (python-oracledb thin and
            // oracle-rs) decode type 101 BINARY_DOUBLE; oracle-rs omits the
            // response-completion capability but still supports it.
            native_binary_floats: !newer_describe_framing && !oci_dialect,
            // Compact-describe thin clients (python-oracledb thin and
            // oracle-rs) decode the native interval types 182/183.
            native_intervals: !newer_describe_framing && !oci_dialect,
            native_timestamps: true,
            oci: oci_dialect,
            timestamp_scale_zero: false,
            datetime_as_date: false,
            // Compact thin clients and ojdbc take LOB locators; OCI and
            // ODP.NET (newer framing without a version list) do not.
            lob_locators: !oci_dialect && (!newer_describe_framing || !na_without_version_list),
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
        assert!(caps.native_intervals);
        assert!(!caps.datetime_as_date);
        assert!(caps.lob_locators);
    }

    #[test]
    fn ojdbc_takes_lob_locators_but_odpnet_and_oci_do_not() {
        assert!(DescribeCaps::for_client(true, true, false, false).lob_locators);
        assert!(!DescribeCaps::for_client(true, true, false, true).lob_locators);
        assert!(!DescribeCaps::for_client(true, false, true, false).lob_locators);
    }

    #[test]
    fn legacy_compact_thin_oracle_rs_gets_native_floats_and_intervals() {
        // oracle-rs omits the response-completion capability (false) and
        // negotiates compact describe (newer_describe_framing = false).
        let caps = DescribeCaps::for_client(false, false, false, false);
        assert!(caps.native_binary_floats, "oracle-rs decodes type 101");
        assert!(caps.native_intervals, "oracle-rs decodes types 182/183");
        assert!(caps.lob_locators);
        assert!(!caps.oci);
    }

    #[test]
    fn newer_and_oci_describes_keep_text_numbers_floats_and_intervals() {
        for caps in [
            DescribeCaps::for_client(true, true, false, false),
            DescribeCaps::for_client(true, true, false, true),
            DescribeCaps::for_client(true, false, true, false),
        ] {
            assert!(!caps.native_binary_floats);
            assert!(!caps.native_intervals);
        }
    }
}
