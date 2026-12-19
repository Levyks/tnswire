//! Typed TTC function codes and dispatch classification.
//!
//! The session loop must never ACK an unknown RPC as a successful empty DML.
//! Known no-ops (PING, CLOSE_CURSORS, SET_END_TO_END) still complete cleanly;
//! everything else that is not implemented returns [`Dispatch::Unimplemented`].

/// TTC `FUNCTION` message type (payload byte 2).
pub const MSG_FUNCTION: u8 = 0x03;
/// TTC `PIGGYBACK` message type (ojdbc deferred CLOSE_CURSORS, etc.).
pub const MSG_PIGGYBACK: u8 = 0x11;
/// TTC `PROTOCOL` negotiation.
pub const MSG_PROTOCOL: u8 = 0x01;
/// TTC `DATA_TYPES` negotiation.
pub const MSG_DATA_TYPES: u8 = 0x02;

/// TTC function code (payload byte 3 of a FUNCTION message).
///
/// Numbers match the Oracle thin-driver `TNS_FUNC_*` constants (python-oracledb
/// `impl/thin/constants.pxi`, ojdbc, ODP.NET).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FunctionCode {
    Reexecute = 0x04,
    Fetch = 0x05,
    Logoff = 0x09,
    Commit = 0x0e,
    Rollback = 0x0f,
    Oversion = 0x3b,
    ReexecuteAndFetch = 0x4e,
    Execute = 0x5e,
    CloseCursors = 0x69,
    AuthPhaseTwo = 0x73,
    AuthPhaseOne = 0x76,
    SetEndToEnd = 0x87,
    Ping = 0x93,
    SetSchema = 0x98,
    /// Not a known code we implement. Carries the raw byte for error text.
    Other(u8),
}

impl FunctionCode {
    pub fn from_u8(code: u8) -> Self {
        match code {
            0x04 => Self::Reexecute,
            0x05 => Self::Fetch,
            0x09 => Self::Logoff,
            0x0e => Self::Commit,
            0x0f => Self::Rollback,
            0x3b => Self::Oversion,
            0x4e => Self::ReexecuteAndFetch,
            0x5e => Self::Execute,
            0x69 => Self::CloseCursors,
            0x73 => Self::AuthPhaseTwo,
            0x76 => Self::AuthPhaseOne,
            0x87 => Self::SetEndToEnd,
            0x93 => Self::Ping,
            0x98 => Self::SetSchema,
            other => Self::Other(other),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Other(c) => c,
            Self::Reexecute => 0x04,
            Self::Fetch => 0x05,
            Self::Logoff => 0x09,
            Self::Commit => 0x0e,
            Self::Rollback => 0x0f,
            Self::Oversion => 0x3b,
            Self::ReexecuteAndFetch => 0x4e,
            Self::Execute => 0x5e,
            Self::CloseCursors => 0x69,
            Self::AuthPhaseTwo => 0x73,
            Self::AuthPhaseOne => 0x76,
            Self::SetEndToEnd => 0x87,
            Self::Ping => 0x93,
            Self::SetSchema => 0x98,
        }
    }

    /// How the session loop should treat this function after handshake.
    pub fn dispatch(self) -> Dispatch {
        match self {
            Self::Execute | Self::Reexecute | Self::ReexecuteAndFetch => Dispatch::Execute,
            Self::Fetch => Dispatch::Fetch,
            Self::Logoff => Dispatch::Logoff,
            Self::Commit | Self::Rollback => Dispatch::Transaction,
            Self::Oversion => Dispatch::Oversion,
            // Harmless session housekeeping. Clients (especially ojdbc) send
            // these constantly; they must stay successful no-ops.
            Self::Ping | Self::CloseCursors | Self::SetEndToEnd | Self::SetSchema => Dispatch::NoOp,
            Self::AuthPhaseOne | Self::AuthPhaseTwo => Dispatch::Unimplemented {
                ora: 1017,
                detail: "authentication function after session is established",
            },
            // LOB RPCs answer with a LOB-range error, not ORA-03001: ojdbc maps
            // ORA-030xx to SQLState 0A000, which HikariCP treats as a dead
            // connection and evicts (Hibernate's createTemporaryClob probe).
            Self::Other(code) if is_lob_function(code) => Dispatch::Unimplemented {
                ora: 22275,
                detail: "LOB locators are not supported",
            },
            Self::Other(code) => Dispatch::Unimplemented {
                ora: 3001,
                detail: unimplemented_detail(code),
            },
        }
    }
}

/// Session-loop classification for a TTC function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatch {
    Execute,
    Fetch,
    Logoff,
    Transaction,
    Oversion,
    /// Complete the call with an empty success end-of-call (no backend work).
    NoOp,
    /// Return this Oracle error to the client. Never a success ACK.
    Unimplemented {
        ora: u32,
        detail: &'static str,
    },
}

/// LOB locator RPCs (open/read/write/close/create-temporary family).
fn is_lob_function(code: u8) -> bool {
    matches!(
        code,
        0x60 | 0x61 | 0x62 | 0x63 | 0x64 | 0x65 | 0x66 | 0x67 | 0x68 | 0x6a | 0x6b | 0x6c
    )
}

fn unimplemented_detail(code: u8) -> &'static str {
    match code {
        // LOB locator RPCs (open/read/write/close family used by thick/thin).
        0x60 | 0x61 | 0x62 | 0x63 | 0x64 | 0x65 | 0x66 | 0x67 | 0x68 | 0x6a | 0x6b | 0x6c => {
            "LOB locators are not implemented"
        }
        // REF CURSOR / describe-any / piggybacked cursor ops commonly seen.
        0x2b | 0x2f | 0x47 => "SYS_REFCURSOR / nested cursor is not implemented",
        _ => "feature not implemented",
    }
}

/// Oracle SQL constructs that must fail with a clear ORA rather than a wrong
/// success. Conservative: only shapes the wire session loop itself cannot
/// service regardless of backend — nested/ref cursors (the protocol loop
/// tracks flat cursors only) and the LOB locator machinery (no LOB RPCs are
/// implemented). Backend-dependent rejections (e.g. PL/SQL packages on a
/// backend without them) are the backend implementor's business: reject them
/// inside `translate` / the execute methods with [`crate::error::Error::Ora`].
pub fn reject_unsupported_sql(sql: &str) -> Option<(u32, &'static str)> {
    let has = |needle: &str| compact_contains(sql, needle.as_bytes());
    if has("PIPELINED") {
        return Some((3001, "pipelined functions are not implemented"));
    }
    if has("BULK COLLECT") || has(" FORALL ") {
        return Some((3001, "BULK COLLECT / FORALL is not implemented"));
    }
    if has("DBMS_LOB.READ")
        || has("DBMS_LOB.WRITE")
        || has("DBMS_LOB.OPEN")
        || has("DBMS_LOB.CLOSE")
    {
        return Some((22275, "LOB locators are not supported"));
    }
    None
}

/// Whether `sql`, uppercased ASCII with each whitespace run made one space and
/// the ends trimmed, contains the uppercase ASCII `needle`. Runs on every
/// statement, so it walks the text in place instead of building that copy.
fn compact_contains(sql: &str, needle: &[u8]) -> bool {
    let compact = || {
        sql.split_whitespace()
            .enumerate()
            .flat_map(|(index, word)| {
                (index > 0)
                    .then_some(b' ')
                    .into_iter()
                    .chain(word.bytes().map(|byte| byte.to_ascii_uppercase()))
            })
    };
    let mut start = compact();
    loop {
        let mut candidate = start.clone();
        if needle
            .iter()
            .all(|expected| candidate.next() == Some(*expected))
        {
            return true;
        }
        if start.next().is_none() {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_function_is_unimplemented_ora_3001() {
        match FunctionCode::from_u8(0xff).dispatch() {
            Dispatch::Unimplemented { ora: 3001, .. } => {}
            other => panic!("expected Unimplemented, got {other:?}"),
        }
    }

    #[test]
    fn ping_and_close_cursors_are_success_noops() {
        assert_eq!(FunctionCode::Ping.dispatch(), Dispatch::NoOp);
        assert_eq!(FunctionCode::CloseCursors.dispatch(), Dispatch::NoOp);
        assert_eq!(FunctionCode::SetEndToEnd.dispatch(), Dispatch::NoOp);
        assert_eq!(FunctionCode::SetSchema.dispatch(), Dispatch::NoOp);
    }

    #[test]
    fn execute_family_is_classified() {
        assert_eq!(FunctionCode::Execute.dispatch(), Dispatch::Execute);
        assert_eq!(FunctionCode::Reexecute.dispatch(), Dispatch::Execute);
        assert_eq!(FunctionCode::Fetch.dispatch(), Dispatch::Fetch);
        assert_eq!(FunctionCode::Commit.dispatch(), Dispatch::Transaction);
        assert_eq!(FunctionCode::Oversion.dispatch(), Dispatch::Oversion);
    }

    #[test]
    // Not ORA-030xx: ojdbc maps those to SQLState 0A000, which HikariCP evicts on.
    fn lob_function_codes_are_explicit() {
        match FunctionCode::from_u8(0x60).dispatch() {
            Dispatch::Unimplemented { ora: 22275, detail } => {
                assert!(detail.contains("LOB"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rejection_ignores_case_and_whitespace_runs() {
        assert!(reject_unsupported_sql("select x bulk\n\t collect into y").is_some());
        assert!(reject_unsupported_sql("begin  forall\ti in 1..2 x; end;").is_some());
        // ` FORALL ` needs a word before it, as in the collapsed text.
        assert!(reject_unsupported_sql("FORALL i IN 1..2").is_none());
        assert!(reject_unsupported_sql("x FORALLY").is_none());
        assert!(reject_unsupported_sql("f() pipelined").is_some());
        assert!(reject_unsupported_sql("  dbms_lob.read(l)").is_some());
        assert!(reject_unsupported_sql("bulk").is_none());
        assert!(reject_unsupported_sql("").is_none());
    }

    #[test]
    fn reject_refcursor_sql() {
        // SYS_REFCURSOR is no longer wire-rejected: the anonymous-block
        // `OPEN <rc> FOR SELECT` idiom is implemented end-to-end (P7), and
        // shapes the engine cannot execute fail honestly backend-side rather
        // than behind a text sniff here.
        assert!(
            reject_unsupported_sql("CREATE PROCEDURE p (c OUT SYS_REFCURSOR) AS BEGIN NULL; END;")
                .is_none()
        );
        // Packages are a backend concern now — the wire layer does not reject them.
        assert!(reject_unsupported_sql("CREATE PACKAGE emp_pkg AS END;").is_none());
        assert!(reject_unsupported_sql("SELECT 1 FROM dual").is_none());
        assert!(reject_unsupported_sql("BEGIN NULL; END;").is_none());
        assert!(
            reject_unsupported_sql("DECLARE PRAGMA AUTONOMOUS_TRANSACTION; BEGIN NULL; END;")
                .is_none()
        );
    }
}
