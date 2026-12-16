use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

/// Error type shared by the wire server and backend implementations.
///
/// Backend implementors should prefer [`Error::Ora`] — it carries an exact
/// Oracle error identity straight to the client — or [`Error::Backend`], whose
/// `detail` the session loop heuristically maps to an ORA- code when it is
/// shaped as `"<SQLSTATE>: <message>"`.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Protocol(String),
    BufferUnderflow {
        needed: usize,
        available: usize,
    },
    BufferOverflow {
        needed: usize,
        available: usize,
    },
    /// A wire-declared count is malformed (over the protocol bound or larger
    /// than the available bytes/checked retained capacity can represent).
    /// Distinct from `BufferUnderflow`, which marks an incomplete frame that
    /// may still be completed by a continuation fragment.
    InvalidCount {
        what: &'static str,
        declared: u64,
        limit: u64,
    },
    InvalidLengthIndicator(u8),
    InvalidPacketType(u8),
    InvalidMessageType(u8),
    AuthenticationFailed(String),
    DataConversionError(String),
    /// An error raised by the backend while connecting or running a client
    /// statement. When `detail` is formatted as `"<SQLSTATE>: <message>"` the
    /// session loop maps the SQLSTATE to the closest Oracle error code and
    /// surfaces `position` (the backend's 1-based character position into the
    /// query text, when it gave one) in the Oracle `error_pos` field. Any other
    /// shape is reported to the client as ORA-00900 with the detail text.
    Backend {
        detail: String,
        position: Option<u32>,
    },
    /// An error that already has its Oracle identity: `ORA-<code>: <message>`
    /// is what the client sees. `position` is the 1-based offset into the
    /// statement, when known.
    Ora {
        code: u32,
        message: String,
        position: Option<u32>,
    },
    /// The backend connection was lost with uncommitted work: the session
    /// cannot continue (ORA-03113), and the client connection is closed.
    SessionLost(String),
}

impl Error {
    /// An `Error::Ora` with no position.
    pub fn ora(code: u32, message: impl Into<String>) -> Self {
        Error::Ora {
            code,
            message: message.into(),
            position: None,
        }
    }

    /// An `Error::Backend` with no position.
    pub fn backend(detail: impl Into<String>) -> Self {
        Error::Backend {
            detail: detail.into(),
            position: None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Protocol(s) => write!(f, "protocol error: {s}"),
            Error::BufferUnderflow { needed, available } => {
                write!(
                    f,
                    "buffer underflow: needed {needed}, available {available}"
                )
            }
            Error::BufferOverflow { needed, available } => {
                write!(f, "buffer overflow: needed {needed}, available {available}")
            }
            Error::InvalidCount {
                what,
                declared,
                limit,
            } => write!(
                f,
                "invalid count for {what}: declared {declared}, limit {limit}"
            ),
            Error::InvalidLengthIndicator(b) => write!(f, "invalid length indicator {b}"),
            Error::InvalidPacketType(b) => write!(f, "invalid packet type {b}"),
            Error::InvalidMessageType(b) => write!(f, "invalid message type {b}"),
            Error::AuthenticationFailed(s) => write!(f, "authentication failed: {s}"),
            Error::DataConversionError(s) => write!(f, "data conversion error: {s}"),
            Error::Backend { detail, .. } => write!(f, "backend error: {detail}"),
            Error::Ora { code, message, .. } => write!(f, "ORA-{code:05}: {message}"),
            Error::SessionLost(s) => {
                write!(f, "ORA-03113: end-of-file on communication channel ({s})")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<String> for Error {
    fn from(e: String) -> Self {
        Error::AuthenticationFailed(e)
    }
}
