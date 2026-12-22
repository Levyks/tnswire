//! LOB locators and chunked LOB reads for the compact thin dialect
//! (python-oracledb thin, oracle-rs) and for ojdbc thin.
//!
//! A column described as CLOB or BLOB travels as a locator: the content stays
//! on the server in a byte-bounded [`LobStore`] and the client reads it with
//! the LOB operation RPC (TTC function 0x60) in pieces of its choosing. ojdbc
//! first redefines the columns with LOB prefetch and takes each value's
//! leading data with its locator, as from Oracle; its cells, locators and
//! jdbc framing follow live Oracle captures. OCI and ODP.NET frame LOB values
//! differently; they are not served and a backend must not describe LOB
//! columns to them.

use std::collections::{HashMap, VecDeque};

use bytes::Bytes;

use crate::buffer::{ReadBuffer, WriteBuffer};
use crate::error::{Error, Result};
use crate::rows::RowBatch;
use crate::wire::{self, ColumnMeta};

/// TTC function code of the LOB operation RPC.
pub const LOB_FUNCTION: u8 = 0x60;
/// Execute option: the client is (re)defining its fetch columns.
const EXEC_OPTION_DEFINE: u32 = 0x10;

const OP_GET_LENGTH: u32 = 0x0001;
const OP_READ: u32 = 0x0002;
const OP_WRITE: u32 = 0x0040;
const OP_CREATE_TEMP: u32 = 0x0110;
const OP_FREE_TEMP: u32 = 0x0111;
const OP_GET_CHUNK_SIZE: u32 = 0x4000;
const OP_OPEN: u32 = 0x8000;
const OP_CLOSE: u32 = 0x1_0000;

const TTC_LOB_DATA: u8 = 0x0e;
const TTC_PARAMETER: u8 = 0x08;
const TTC_ROW_DATA: u8 = 0x07;

const LOCATOR_LEN: usize = 40;
const LOCATOR_MAGIC: &[u8; 4] = b"TXLB";
/// Preferred read size reported to clients.
const CHUNK_SIZE: u32 = 8132;

/// Data types a client may define a LOB column as to receive it inline.
const TYPE_LONG: u8 = 8;
const TYPE_LONG_RAW: u8 = 24;

/// Bit of a define's continuation flags asking for LOB prefetch: the value's
/// size, chunk size and leading data travel with the locator.
const LOB_PREFETCH_FLAG: u64 = 0x0200_0000;
/// AL16UTF16, the charset ojdbc reads CLOB prefetch data in.
const AL16UTF16: u16 = 2000;
/// Charset forms of a character column.
const FORM_IMPLICIT: u8 = 1;
const FORM_NCHAR: u8 = 2;

/// How a stored value counts and cuts its units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Binary,
    /// UTF-8 text; when ASCII, byte offsets equal character offsets.
    Utf8 {
        ascii: bool,
    },
    /// UTF-16BE text counted in code units, as ojdbc counts CLOB and NCLOB
    /// characters.
    Utf16,
}

struct LobEntry {
    data: Vec<u8>,
    encoding: Encoding,
}

impl LobEntry {
    /// Length in the unit the client counts: bytes, or characters for a CLOB.
    fn len(&self) -> u64 {
        match self.encoding {
            Encoding::Binary | Encoding::Utf8 { ascii: true } => self.data.len() as u64,
            Encoding::Utf8 { ascii: false } => self
                .data
                .iter()
                .filter(|byte| (**byte & 0xC0) != 0x80)
                .count() as u64,
            Encoding::Utf16 => (self.data.len() / 2) as u64,
        }
    }

    /// `amount` units from the 1-based `offset`, and how many were taken.
    fn slice(&self, offset: u64, amount: u64) -> (&[u8], u64) {
        let skip = usize::try_from(offset.saturating_sub(1)).unwrap_or(usize::MAX);
        let take = usize::try_from(amount).unwrap_or(usize::MAX);
        let width = match self.encoding {
            Encoding::Binary | Encoding::Utf8 { ascii: true } => 1,
            Encoding::Utf16 => 2,
            Encoding::Utf8 { ascii: false } => return self.slice_utf8(skip, take, amount),
        };
        let start = skip.saturating_mul(width).min(self.data.len());
        let end = start
            .saturating_add(take.saturating_mul(width))
            .min(self.data.len());
        (&self.data[start..end], ((end - start) / width) as u64)
    }

    /// UTF-8: a character starts at every non-continuation byte.
    fn slice_utf8(&self, skip: usize, take: usize, amount: u64) -> (&[u8], u64) {
        let mut starts = self
            .data
            .iter()
            .enumerate()
            .filter(|(_, byte)| (**byte & 0xC0) != 0x80)
            .map(|(index, _)| index)
            .skip(skip);
        let Some(start) = starts.next() else {
            return (&[], 0);
        };
        if take == 0 {
            return (&[], 0);
        }
        let mut taken = 1u64;
        for index in starts {
            if taken == amount {
                return (&self.data[start..index], taken);
            }
            taken += 1;
        }
        (&self.data[start..], taken)
    }
}

/// The LOB kind of a column handed to ojdbc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JdbcLob {
    Blob,
    Clob,
    Nclob,
}

impl JdbcLob {
    pub fn of(column: &ColumnMeta) -> Self {
        if column.is_blob() {
            Self::Blob
        } else if column.charset_form == FORM_NCHAR {
            Self::Nclob
        } else {
            Self::Clob
        }
    }

    /// Locator bytes 4..8 as Oracle sets them for each kind: the LOB type,
    /// and for a CLOB the varying-width bit that makes ojdbc read its data
    /// as UTF-16.
    fn flags(self) -> [u8; 4] {
        match self {
            Self::Blob => [0x01, 0x0c, 0x02, 0x80],
            Self::Clob => [0x02, 0x0c, 0x82, 0x80],
            Self::Nclob => [0x04, 0x4c, 0x02, 0x80],
        }
    }
}

/// Which client a locator is handed to, which fixes the stored encoding and
/// the flag bytes the client reads from the locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LobKind {
    /// Compact thin: UTF-8 content, flag bytes clear.
    Thin { binary: bool },
    /// ojdbc: Oracle's flag bytes, character data as UTF-16.
    Jdbc(JdbcLob),
}

/// The LOB values one connection has handed out locators for. Bounded by
/// bytes: the oldest values are dropped first, and reading one of them then
/// fails instead of growing the connection without limit.
pub struct LobStore {
    max_bytes: usize,
    bytes: usize,
    next_id: u64,
    session_nonce: u64,
    entries: HashMap<u64, LobEntry>,
    order: VecDeque<u64>,
    // Temporary locators are pinned until freed or the session ends. Their
    // independent budget prevents read-locator eviction from destroying binds.
    temps: HashMap<u64, (JdbcLob, LobEntry)>,
    temp_bytes: usize,
}

impl LobStore {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            bytes: 0,
            next_id: 0,
            session_nonce: rand::random(),
            entries: HashMap::new(),
            order: VecDeque::new(),
            temps: HashMap::new(),
            temp_bytes: 0,
        }
    }

    /// Retain `data` (UTF-8 for character LOBs) and return its locator.
    fn register(&mut self, data: Vec<u8>, kind: LobKind) -> [u8; LOCATOR_LEN] {
        let (data, encoding) = match kind {
            LobKind::Thin { binary: true } | LobKind::Jdbc(JdbcLob::Blob) => {
                (data, Encoding::Binary)
            }
            LobKind::Thin { binary: false } => {
                let ascii = data.is_ascii();
                (data, Encoding::Utf8 { ascii })
            }
            LobKind::Jdbc(_) => {
                let text = String::from_utf8_lossy(&data);
                let utf16 = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
                (utf16, Encoding::Utf16)
            }
        };
        while self.bytes.saturating_add(data.len()) > self.max_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(entry) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(entry.data.len());
            }
        }
        self.next_id += 1;
        let id = self.next_id;
        self.bytes += data.len();
        self.entries.insert(id, LobEntry { data, encoding });
        self.order.push_back(id);

        let mut locator = [0u8; LOCATOR_LEN];
        locator[1] = (LOCATOR_LEN - 2) as u8;
        match kind {
            // Flag bytes 6 and 7 stay clear: UTF-8 content, not temporary.
            LobKind::Thin { binary } => {
                locator[3] = 4;
                locator[4] = if binary { 0x01 } else { 0x02 };
            }
            LobKind::Jdbc(lob) => {
                locator[3] = 2;
                locator[4..8].copy_from_slice(&lob.flags());
            }
        }
        locator[16..24].copy_from_slice(&id.to_be_bytes());
        locator[24..28].copy_from_slice(LOCATOR_MAGIC);
        locator[28..36].copy_from_slice(&self.session_nonce.to_be_bytes());
        locator
    }

    fn get(&self, locator: &[u8]) -> Option<&LobEntry> {
        if locator.len() != LOCATOR_LEN
            || &locator[24..28] != LOCATOR_MAGIC
            || locator[28..36] != self.session_nonce.to_be_bytes()
        {
            return None;
        }
        let id = u64::from_be_bytes(locator[16..24].try_into().ok()?);
        self.entries
            .get(&id)
            .or_else(|| self.temps.get(&id).map(|(_, entry)| entry))
    }

    fn temp_id(&self, locator: &[u8]) -> Option<u64> {
        (locator.len() == LOCATOR_LEN
            && &locator[24..28] == LOCATOR_MAGIC
            && locator[28..36] == self.session_nonce.to_be_bytes())
        .then(|| u64::from_be_bytes(locator[16..24].try_into().unwrap()))
    }

    fn create_temp(&mut self, kind: JdbcLob) -> Result<Vec<u8>> {
        // Empty locators still consume a slot. Bound their count as well as
        // their contents so an idle connection cannot exhaust memory.
        if self.temps.len() >= 4096 {
            return Err(Error::ora(4030, "temporary LOB limit exceeded"));
        }
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| Error::ora(4030, "LOB locator limit exceeded"))?;
        let id = self.next_id;
        self.temps.insert(
            id,
            (
                kind,
                LobEntry {
                    data: Vec::new(),
                    encoding: if kind == JdbcLob::Blob {
                        Encoding::Binary
                    } else {
                        Encoding::Utf16
                    },
                },
            ),
        );
        let mut locator = vec![0; LOCATOR_LEN];
        locator[1] = (LOCATOR_LEN - 2) as u8;
        locator[3] = if kind == JdbcLob::Nclob { 3 } else { 1 };
        locator[4..8].copy_from_slice(match kind {
            JdbcLob::Clob => &[0x82, 0x08, 0x80, 0x03],
            JdbcLob::Nclob => &[0x84, 0x48, 0x00, 0x03],
            JdbcLob::Blob => &[0x81, 0x08, 0x00, 0x03],
        });
        locator[16..24].copy_from_slice(&id.to_be_bytes());
        locator[24..28].copy_from_slice(LOCATOR_MAGIC);
        locator[28..36].copy_from_slice(&self.session_nonce.to_be_bytes());
        Ok(locator)
    }

    fn write_temp(&mut self, locator: &[u8], offset: u64, data: &[u8]) -> Result<()> {
        let id = self
            .temp_id(locator)
            .ok_or_else(|| Error::ora(22275, "invalid temporary LOB"))?;
        let (_, entry) = self
            .temps
            .get_mut(&id)
            .ok_or_else(|| Error::ora(22275, "invalid temporary LOB"))?;
        let width = if entry.encoding == Encoding::Utf16 {
            2
        } else {
            1
        };
        if offset == 0 || !data.len().is_multiple_of(width) {
            return Err(Error::ora(22921, "invalid LOB write"));
        }
        let start = usize::try_from(offset - 1)
            .ok()
            .and_then(|n| n.checked_mul(width))
            .ok_or_else(|| Error::ora(22921, "invalid LOB offset"))?;
        if start > entry.data.len() {
            return Err(Error::ora(22921, "sparse LOB writes are not supported"));
        }
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| Error::ora(4030, "LOB too large"))?;
        let growth = end.saturating_sub(entry.data.len());
        if self.temp_bytes.saturating_add(growth) > self.max_bytes {
            return Err(Error::ora(4030, "temporary LOB byte limit exceeded"));
        }
        if growth > 0 {
            entry.data.resize(end, 0);
        }
        entry.data[start..end].copy_from_slice(data);
        self.temp_bytes += growth;
        Ok(())
    }

    fn free_temp(&mut self, locator: &[u8]) -> Result<()> {
        let id = self
            .temp_id(locator)
            .ok_or_else(|| Error::ora(22275, "invalid temporary LOB"))?;
        let (_, entry) = self
            .temps
            .remove(&id)
            .ok_or_else(|| Error::ora(22275, "invalid temporary LOB"))?;
        self.temp_bytes -= entry.data.len();
        Ok(())
    }

    pub fn resolve_bind(&self, bind: &mut wire::BindValue) -> Result<()> {
        let wire::BindValue::Bytes(locator) = bind else {
            return Ok(());
        };
        if locator.len() != LOCATOR_LEN || !locator.starts_with(&[0, 38]) {
            return Ok(());
        }
        let entry = self
            .get(locator)
            .ok_or_else(|| Error::ora(22922, "nonexistent LOB value"))?;
        *bind = match entry.encoding {
            Encoding::Binary => wire::BindValue::Bytes(entry.data.clone()),
            Encoding::Utf8 { .. } => wire::BindValue::String(
                String::from_utf8(entry.data.clone())
                    .map_err(|_| Error::ora(29275, "invalid LOB text"))?,
            ),
            Encoding::Utf16 => {
                let units = entry
                    .data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|v| u16::from_be_bytes([v[0], v[1]]));
                wire::BindValue::String(
                    char::decode_utf16(units)
                        .collect::<std::result::Result<String, _>>()
                        .map_err(|_| Error::ora(29275, "invalid LOB text"))?,
                )
            }
        };
        Ok(())
    }
}

/// Whether any column of a result is delivered through locators.
pub fn has_lob_columns(columns: &[ColumnMeta]) -> bool {
    columns.iter().any(ColumnMeta::is_lob)
}

/// A define re-execute: the client repeats the execute of an open cursor to
/// say how it wants each column delivered.
#[derive(Debug, PartialEq, Eq)]
pub struct DefineRequest {
    pub cursor_id: u16,
    pub prefetch: u32,
    /// Data type the client defined each column as.
    pub column_types: Vec<u8>,
    /// Per column, the LOB prefetch length when the define asks for LOB
    /// prefetch.
    pub lob_prefetch: Vec<Option<u32>>,
}

impl DefineRequest {
    /// How each column's LOB cells are framed for the client that defined
    /// them: `jdbc` for ojdbc, otherwise compact thin.
    pub fn cells(&self, jdbc: bool) -> Vec<LobCell> {
        self.column_types
            .iter()
            .zip(&self.lob_prefetch)
            .map(|(data_type, prefetch)| {
                if matches!(*data_type, TYPE_LONG | TYPE_LONG_RAW) {
                    LobCell::Inline
                } else if !jdbc {
                    LobCell::Locator
                } else if let Some(length) = prefetch {
                    LobCell::JdbcPrefetch(*length)
                } else {
                    LobCell::JdbcLocator
                }
            })
            .collect()
    }
}

/// How one LOB column of a result travels in each row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LobCell {
    /// Compact thin: `ub4` locator length, `ub8` size, `ub4` chunk size and
    /// the locator.
    Locator,
    /// A column the client defined as `LONG`/`LONG RAW`: the value inline.
    Inline,
    /// ojdbc without a define: `ub4` locator length and the locator.
    JdbcLocator,
    /// ojdbc with LOB prefetch: size, chunk size and up to this many leading
    /// units of the value, then the locator.
    JdbcPrefetch(u32),
}

impl LobCell {
    /// The framing a client gets before (or without) a define.
    pub fn default_for(jdbc: bool) -> Self {
        if jdbc {
            Self::JdbcLocator
        } else {
            Self::Locator
        }
    }
}

/// Parse a compact-thin `0x5E` frame that carries column defines and no SQL.
/// `None` for every other frame.
pub fn parse_define_request(payload: &[u8]) -> Option<DefineRequest> {
    let mut buf = ReadBuffer::from_slice(payload);
    let parsed = (|| -> Result<Option<DefineRequest>> {
        buf.read_u16_be()?; // data flags
        buf.read_u8()?; // message type
        buf.read_u8()?; // function
        buf.read_u8()?; // sequence
        let options = buf.read_ub4()?;
        let cursor_id = buf.read_ub4()? as u16;
        let sql_ptr = buf.read_u8()?;
        let sql_len = buf.read_ub4()?;
        if options & EXEC_OPTION_DEFINE == 0 || cursor_id == 0 || sql_ptr != 0 || sql_len != 0 {
            return Ok(None);
        }
        buf.read_u8()?; // al8i4 pointer
        buf.read_ub4()?; // al8i4 length
        buf.read_u8()?; // al8o4
        buf.read_u8()?; // al8o4l
        buf.read_ub4()?; // prefetch buffer size
        let prefetch = buf.read_ub4()?;
        buf.read_ub4()?; // max long size
        buf.read_u8()?; // binds pointer
        buf.read_ub4()?; // bind count
        for _ in 0..5 {
            buf.read_u8()?;
        }
        buf.read_u8()?; // defines pointer
        let columns = buf.read_ub4()? as usize;
        buf.read_ub4()?; // registration id
        for _ in 0..3 {
            buf.read_u8()?;
        }
        buf.read_ub4()?;
        buf.read_u8()?;
        buf.read_ub4()?;
        buf.read_ub4()?;
        buf.read_u8()?;
        buf.read_ub4()?;
        buf.read_u8()?;
        for _ in 0..2 {
            buf.read_ub4()?;
            buf.read_u8()?;
        }
        buf.read_ub4()?;
        buf.read_u8()?;
        buf.read_ub4()?;
        for _ in 0..13 {
            buf.read_ub4()?; // al8i4
        }
        const MIN_DEFINE_BYTES: usize = 13;
        let Some(capacity) = ReadBuffer::validated_capacity(
            columns,
            buf.remaining(),
            MIN_DEFINE_BYTES,
            crate::wire::MAX_BINDS,
            std::mem::size_of::<u8>(),
            "LOB define column count",
        )
        .ok() else {
            return Ok(None);
        };
        let mut column_types = Vec::with_capacity(capacity);
        let mut lob_prefetch = Vec::with_capacity(capacity);
        for _ in 0..columns {
            column_types.push(buf.read_u8()?);
            buf.read_u8()?; // flags
            buf.read_u8()?; // precision
            buf.read_u8()?; // scale
            buf.read_ub4()?; // buffer size
            buf.read_ub4()?; // max elements
            let cont_flags = buf.read_ub8()?;
            buf.read_ub4()?; // OID
            buf.read_ub4()?; // version (ub2 on the wire, same compact form)
            buf.read_ub4()?; // charset id (ub2)
            buf.read_u8()?; // charset form
            let prefetch_length = buf.read_ub4()?;
            buf.read_ub4()?; // oaccolid
            lob_prefetch.push((cont_flags & LOB_PREFETCH_FLAG != 0).then_some(prefetch_length));
        }
        Ok(Some(DefineRequest {
            cursor_id,
            prefetch,
            column_types,
            lob_prefetch,
        }))
    })();
    parsed.ok().flatten()
}

/// How a row batch ends, which depends on the call it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowsReply {
    /// The define re-execute.
    Define,
    /// A fetch continuation.
    Fetch,
}

/// The client a reply is framed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LobFraming {
    /// Compact thin, ending as the answered call requires.
    Thin(RowsReply),
    /// ojdbc: one RowHeader per batch and the jdbc end-of-call.
    Jdbc { cursor_id: u16, req_seq: u8 },
}

/// Frame a batch of a LOB cursor. LOB cells follow `cells` (missing entries
/// take the framing's default); their values become locators into `store`.
pub fn build_rows_response(
    columns: &[ColumnMeta],
    rows: &RowBatch,
    cells: &[LobCell],
    store: &mut LobStore,
    has_more: bool,
    response_completion: bool,
    framing: LobFraming,
) -> Bytes {
    let jdbc = matches!(framing, LobFraming::Jdbc { .. });
    let mut buf = WriteBuffer::new();
    buf.write_u16_be(if !jdbc && response_completion && !has_more {
        0x2000
    } else {
        0
    });
    if jdbc && !rows.is_empty() {
        wire::write_jdbc_row_header(&mut buf, rows.len());
    }
    let row_count = rows.len() as u64;
    for row in rows.rows() {
        if !jdbc {
            wire::write_row_header(&mut buf);
        }
        buf.write_u8(TTC_ROW_DATA);
        for (index, cell) in row.iter().enumerate() {
            match columns.get(index).filter(|column| column.is_lob()) {
                None => buf.write_bytes_with_length(cell),
                Some(column) => {
                    let framing = cells
                        .get(index)
                        .copied()
                        .unwrap_or(LobCell::default_for(jdbc));
                    write_lob_cell(&mut buf, cell, column, framing, store);
                }
            }
        }
    }
    let (code, message): (u32, Option<&str>) = if has_more {
        (0, None)
    } else {
        (1403, Some("ORA-01403: no data found"))
    };
    match framing {
        LobFraming::Jdbc { cursor_id, req_seq } => wire::write_end_of_call_jdbc(
            &mut buf,
            code,
            message,
            wire::row_count_field(has_more),
            has_more,
            req_seq,
            cursor_id,
            0,
        ),
        LobFraming::Thin(reply) => {
            let counted = if has_more { row_count } else { 0 };
            if response_completion {
                wire::write_end_of_call_ext(&mut buf, code, message, counted, has_more, true, 0);
                buf.write_u8(wire::TTC_MSG_END_OF_RESPONSE);
            } else {
                match reply {
                    // A define re-execute from oracle-rs (which negotiates no
                    // response completion) reads the lenient end-of-call
                    // layout with the 20c fields, like every other query
                    // response to it.
                    RowsReply::Define => {
                        wire::write_end_of_call(&mut buf, code, message, counted, has_more, 0)
                    }
                    RowsReply::Fetch => {
                        wire::write_fetch_end_of_call(&mut buf, code, message, counted, has_more)
                    }
                }
            }
        }
    }
    buf.freeze()
}

/// One LOB cell. NULL is a bare zero locator length in every framing but
/// `Inline`.
fn write_lob_cell(
    buf: &mut WriteBuffer,
    cell: Option<&[u8]>,
    column: &ColumnMeta,
    framing: LobCell,
    store: &mut LobStore,
) {
    if framing == LobCell::Inline {
        buf.write_bytes_with_length(cell);
        buf.write_ub4(0); // null indicator
        buf.write_ub4(0); // return code
        return;
    }
    let Some(data) = cell else {
        buf.write_ub4(0);
        return;
    };
    let kind = match framing {
        LobCell::Inline | LobCell::Locator => LobKind::Thin {
            binary: column.is_blob(),
        },
        LobCell::JdbcLocator | LobCell::JdbcPrefetch(_) => LobKind::Jdbc(JdbcLob::of(column)),
    };
    // The store keeps LOB values for later reads by locator.
    let locator = store.register(data.to_vec(), kind);
    let entry = store.get(&locator).expect("a value just registered");
    buf.write_ub4(LOCATOR_LEN as u32);
    match framing {
        LobCell::Inline | LobCell::JdbcLocator => {}
        LobCell::Locator | LobCell::JdbcPrefetch(0) => {
            buf.write_ub8(entry.len());
            buf.write_ub4(CHUNK_SIZE);
        }
        LobCell::JdbcPrefetch(limit) => {
            buf.write_ub8(entry.len());
            buf.write_ub4(CHUNK_SIZE);
            // Character data names its charset (a CLOB's is AL16UTF16; an
            // NCLOB's is the national one) and its form.
            match kind {
                LobKind::Jdbc(JdbcLob::Clob) => {
                    buf.write_ub2(2);
                    buf.write_u16_be(AL16UTF16);
                    buf.write_u8(FORM_IMPLICIT);
                }
                LobKind::Jdbc(JdbcLob::Nclob) => {
                    buf.write_ub2(0);
                    buf.write_u8(FORM_NCHAR);
                }
                _ => {}
            }
            let (leading, _) = entry.slice(1, u64::from(limit));
            buf.write_bytes_with_length(Some(leading));
        }
    }
    buf.write_bytes_with_length(Some(&locator));
}

/// One LOB operation the client asked for.
#[derive(Debug, PartialEq, Eq)]
pub struct LobRequest {
    pub operation: u32,
    pub locator: Vec<u8>,
    /// 1-based, in bytes (BLOB) or characters (CLOB).
    pub offset: u64,
    /// Present when the client expects an amount back.
    pub amount: Option<u64>,
    pub destination: u64,
    pub create_type: Option<u8>,
    pub write_data: Option<Vec<u8>>,
}

/// Parse a compact-thin LOB operation message.
pub fn parse_lob_request(payload: &[u8]) -> Result<LobRequest> {
    let mut buf = ReadBuffer::from_slice(payload);
    buf.read_u16_be()?; // data flags
    buf.read_u8()?; // message type
    if buf.read_u8()? != LOB_FUNCTION {
        return Err(Error::Protocol("not a LOB operation".to_string()));
    }
    buf.read_u8()?; // sequence
    buf.read_u8()?; // source pointer
    let locator_len = buf.read_ub4()? as usize;
    buf.read_u8()?; // destination pointer
    buf.read_ub4()?; // destination length
    buf.read_ub4()?; // short source offset
    buf.read_ub4()?; // short destination offset
    buf.read_u8()?; // charset pointer
    buf.read_u8()?; // short amount pointer
    buf.read_u8()?; // NULL LOB pointer
    let operation = buf.read_ub4()?;
    buf.read_u8()?; // SCN pointer
    buf.read_u8()?; // SCN array length
    let offset = buf.read_ub8()?;
    let destination = buf.read_ub8()?;
    let marker = buf.read_u8()?;
    let create_type = if operation == OP_CREATE_TEMP && marker > 1 {
        Some(marker)
    } else {
        None
    };
    let has_amount = if create_type.is_some() {
        buf.read_u8()? != 0
    } else {
        marker != 0
    };
    for _ in 0..3 {
        buf.read_u16_be()?; // array LOB
    }
    let locator = buf.read_bytes(locator_len)?.to_vec();
    if operation == OP_CREATE_TEMP {
        buf.read_ub4()?; // requested character set
    }
    let amount = if has_amount {
        Some(buf.read_ub8()?)
    } else {
        None
    };
    let write_data = if operation == OP_WRITE {
        if buf.read_u8()? != TTC_LOB_DATA {
            return Err(Error::Protocol("missing LOB write data".into()));
        }
        Some(buf.read_bytes_with_length()?.unwrap_or_default())
    } else {
        None
    };
    Ok(LobRequest {
        operation,
        locator,
        offset,
        amount,
        destination,
        create_type,
        write_data,
    })
}

/// Run one LOB operation against the connection's locator store.
pub fn answer_lob_request(
    request: &LobRequest,
    store: &mut LobStore,
    response_completion: bool,
    jdbc_req_seq: Option<u8>,
) -> Result<Bytes> {
    let mut data: &[u8] = &[];
    let mut created = None;
    let amount = match request.operation {
        OP_CREATE_TEMP => {
            let kind = match (
                request
                    .create_type
                    .map(u64::from)
                    .unwrap_or(request.destination),
                request.offset,
            ) {
                (112, 1) => JdbcLob::Clob,
                (112, 2) | (368, _) => JdbcLob::Nclob,
                (113, _) => JdbcLob::Blob,
                _ => {
                    return Err(Error::ora(
                        22275,
                        format!(
                            "invalid temporary LOB type {} form {}",
                            request.destination, request.offset
                        ),
                    ));
                }
            };
            created = Some(store.create_temp(kind)?);
            873 // database character set
        }
        OP_WRITE => {
            let bytes = request.write_data.as_deref().unwrap_or_default();
            store.write_temp(&request.locator, request.offset, bytes)?;
            let id = store
                .temp_id(&request.locator)
                .ok_or_else(|| Error::ora(22275, "invalid temporary LOB"))?;
            let (kind, _) = store
                .temps
                .get(&id)
                .ok_or_else(|| Error::ora(22275, "invalid temporary LOB"))?;
            (bytes.len() / if *kind == JdbcLob::Blob { 1 } else { 2 }) as u64
        }
        OP_FREE_TEMP => {
            store.free_temp(&request.locator)?;
            0
        }
        OP_READ => {
            let (slice, taken) = store
                .get(&request.locator)
                .ok_or_else(|| Error::ora(22922, "nonexistent LOB value"))?
                .slice(request.offset, request.amount.unwrap_or(u64::MAX));
            data = slice;
            taken
        }
        OP_GET_LENGTH => store
            .get(&request.locator)
            .ok_or_else(|| Error::ora(22922, "nonexistent LOB value"))?
            .len(),
        OP_GET_CHUNK_SIZE => u64::from(CHUNK_SIZE),
        // Read-only values need no open state.
        OP_OPEN | OP_CLOSE => {
            store
                .get(&request.locator)
                .ok_or_else(|| Error::ora(22922, "nonexistent LOB value"))?;
            request.amount.unwrap_or(0)
        }
        _ => {
            return Err(Error::ora(22275, "this LOB operation is not supported"));
        }
    };
    let mut buf = WriteBuffer::new();
    let jdbc = jdbc_req_seq.is_some();
    buf.write_u16_be(if response_completion && !jdbc {
        0x2000
    } else {
        0
    });
    if !data.is_empty() {
        buf.write_u8(TTC_LOB_DATA);
        buf.write_bytes_with_length(Some(data));
    }
    buf.write_u8(TTC_PARAMETER);
    if let Some(locator) = created {
        buf.write_bytes(&locator);
        // The create request reserves the client's locator buffer.
        for _ in locator.len()..request.locator.len() {
            buf.write_u8(0);
        }
    } else {
        buf.write_bytes(&request.locator);
    }
    if request.operation == OP_CREATE_TEMP {
        buf.write_ub2(873); // character set
    }
    if request.amount.is_some() {
        buf.write_ub8(if request.operation == OP_CREATE_TEMP {
            0
        } else {
            amount
        });
    }
    if request.operation == OP_CREATE_TEMP {
        buf.write_u8(0); // non-null locator
    }
    match jdbc_req_seq {
        // ojdbc: the jdbc end-of-call echoing the request sequence.
        Some(req_seq) => {
            wire::write_end_of_call_jdbc(&mut buf, 0, None, 0, false, req_seq, 0, 0);
        }
        None => {
            wire::write_end_of_call_ext(&mut buf, 0, None, 0, false, true, 0);
            if response_completion {
                buf.write_u8(wire::TTC_MSG_END_OF_RESPONSE);
            }
        }
    }
    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A LOB operation frame as oracle-rs writes it.
    fn request_frame(operation: u32, locator: &[u8], offset: u64, amount: u64) -> Vec<u8> {
        let mut buf = WriteBuffer::new();
        buf.write_u16_be(0);
        buf.write_u8(0x03);
        buf.write_u8(LOB_FUNCTION);
        buf.write_u8(7);
        buf.write_u8(1);
        buf.write_ub4(locator.len() as u32);
        buf.write_u8(0);
        buf.write_ub4(0);
        buf.write_ub4(0);
        buf.write_ub4(0);
        buf.write_u8(0);
        buf.write_u8(0);
        buf.write_u8(0);
        buf.write_ub4(operation);
        buf.write_u8(0);
        buf.write_u8(0);
        buf.write_ub8(offset);
        buf.write_ub8(0);
        buf.write_u8(1);
        buf.write_u16_be(0);
        buf.write_u16_be(0);
        buf.write_u16_be(0);
        buf.write_bytes(locator);
        buf.write_ub8(amount);
        buf.freeze().to_vec()
    }

    #[test]
    fn temporary_lobs_are_bounded_scoped_and_freed() {
        let mut first = LobStore::new(8);
        let mut second = LobStore::new(8);
        let locator = first.create_temp(JdbcLob::Clob).unwrap();
        let other = second.create_temp(JdbcLob::Clob).unwrap();
        assert!(second.write_temp(&locator, 1, &[0, 65]).is_err());
        first.write_temp(&locator, 1, &[0, 65, 0, 66]).unwrap();
        first.write_temp(&locator, 2, &[0, 67]).unwrap();
        assert!(first.write_temp(&locator, 3, &[0; 6]).is_err());
        assert!(first.write_temp(&locator, 4, &[0, 1]).is_err());
        let mut bind = wire::BindValue::Bytes(locator.clone());
        first.resolve_bind(&mut bind).unwrap();
        assert_eq!(bind, wire::BindValue::String("AC".into()));
        first.free_temp(&locator).unwrap();
        assert!(first.free_temp(&locator).is_err());
        assert!(first.get(&locator).is_none());
        assert!(second.get(&other).is_some());
        assert_eq!(first.temp_bytes, 0);
    }

    #[test]
    fn invalid_temporary_character_data_is_rejected_on_bind() {
        let mut store = LobStore::new(8);
        let locator = store.create_temp(JdbcLob::Nclob).unwrap();
        store.write_temp(&locator, 1, &[0xd8, 0x00]).unwrap();
        assert!(
            store
                .resolve_bind(&mut wire::BindValue::Bytes(locator))
                .is_err()
        );
    }

    #[test]
    fn character_reads_slice_on_character_boundaries() {
        let mut store = LobStore::new(1024);
        let locator = store.register("aé€z".as_bytes().to_vec(), LobKind::Thin { binary: false });
        let entry = store.get(&locator).unwrap();
        assert_eq!(entry.len(), 4);
        assert_eq!(entry.slice(2, 2), ("é€".as_bytes(), 2));
        assert_eq!(entry.slice(4, 10), (&b"z"[..], 1));
        assert_eq!(entry.slice(5, 1), (&b""[..], 0));
    }

    #[test]
    fn a_read_returns_the_requested_chunk_with_embedded_zeros() {
        let mut store = LobStore::new(1024);
        let locator = store.register(vec![0, 1, 0, 2, 0], LobKind::Thin { binary: true });
        let frame = request_frame(OP_READ, &locator, 2, 3);
        let request = parse_lob_request(&frame).unwrap();
        assert_eq!(request.operation, OP_READ);
        assert_eq!((request.offset, request.amount), (2, Some(3)));
        let reply = answer_lob_request(&request, &mut store, false, None).unwrap();
        // data flags, LOB data message, short length, bytes, parameter message.
        assert_eq!(&reply[..7], &[0, 0, TTC_LOB_DATA, 3, 1, 0, 2]);
        assert_eq!(reply[7], TTC_PARAMETER);
        assert_eq!(&reply[8..48], &locator);
        assert_eq!(&reply[48..50], &[1, 3]);
    }

    #[test]
    fn the_store_is_bounded_by_bytes() {
        let mut store = LobStore::new(8);
        let first = store.register(vec![1; 6], LobKind::Thin { binary: true });
        let second = store.register(vec![2; 6], LobKind::Thin { binary: true });
        assert!(store.get(&first).is_none());
        assert!(store.get(&second).is_some());
        let request = parse_lob_request(&request_frame(OP_READ, &first, 1, 6)).unwrap();
        assert!(answer_lob_request(&request, &mut store, false, None).is_err());
    }

    #[test]
    fn define_reply_uses_the_20c_end_of_call_layout_without_response_completion() {
        let columns = vec![ColumnMeta::varchar("C", 10)];
        let rows: RowBatch = vec![vec![Some(b"ab".to_vec())]].into();
        let mut store = LobStore::new(1024);
        let define = build_rows_response(
            &columns,
            &rows,
            &[],
            &mut store,
            false,
            false,
            LobFraming::Thin(RowsReply::Define),
        );

        let mut want = WriteBuffer::new();
        want.write_u16_be(0);
        wire::write_row_header(&mut want);
        want.write_u8(TTC_ROW_DATA);
        want.write_bytes_with_length(Some(b"ab"));
        wire::write_end_of_call(
            &mut want,
            1403,
            Some("ORA-01403: no data found"),
            0,
            false,
            0,
        );
        assert_eq!(define, want.freeze());

        let fetch = build_rows_response(
            &columns,
            &rows,
            &[],
            &mut store,
            false,
            false,
            LobFraming::Thin(RowsReply::Fetch),
        );
        assert_ne!(define, fetch, "Fetch keeps the short oracle-rs end-of-call");

        let completed = build_rows_response(
            &columns,
            &rows,
            &[],
            &mut store,
            false,
            true,
            LobFraming::Thin(RowsReply::Define),
        );
        assert_eq!(
            completed.last().copied(),
            Some(wire::TTC_MSG_END_OF_RESPONSE),
            "response-completion clients still get END_OF_RESPONSE"
        );
    }

    fn define_request_frame(columns: u32, column_bytes: &[u8]) -> Vec<u8> {
        let mut buf = WriteBuffer::new();
        buf.write_u16_be(0);
        buf.write_u8(0x03);
        buf.write_u8(0x5e);
        buf.write_u8(1);
        buf.write_ub4(EXEC_OPTION_DEFINE);
        buf.write_ub4(1); // cursor id
        buf.write_u8(0); // sql pointer
        buf.write_ub4(0); // sql length
        buf.write_u8(0); // al8i4 pointer
        buf.write_ub4(0); // al8i4 length
        buf.write_u8(0);
        buf.write_u8(0);
        buf.write_ub4(0); // prefetch buffer
        buf.write_ub4(10); // prefetch rows
        buf.write_ub4(0); // max long
        buf.write_u8(0); // binds pointer
        buf.write_ub4(0); // bind count
        for _ in 0..5 {
            buf.write_u8(0);
        }
        buf.write_u8(1); // defines pointer
        buf.write_ub4(columns);
        buf.write_ub4(0); // registration id
        for _ in 0..3 {
            buf.write_u8(0);
        }
        buf.write_ub4(0);
        buf.write_u8(0);
        buf.write_ub4(0);
        buf.write_ub4(0);
        buf.write_u8(0);
        buf.write_ub4(0);
        buf.write_u8(0);
        for _ in 0..2 {
            buf.write_ub4(0);
            buf.write_u8(0);
        }
        buf.write_ub4(0);
        buf.write_u8(0);
        buf.write_ub4(0);
        for _ in 0..13 {
            buf.write_ub4(0);
        }
        buf.write_bytes(column_bytes);
        buf.freeze().to_vec()
    }

    #[test]
    fn define_parse_checks_column_count_before_allocating() {
        assert_eq!(
            parse_define_request(&define_request_frame(0, &[])),
            Some(DefineRequest {
                cursor_id: 1,
                prefetch: 10,
                column_types: Vec::new(),
                lob_prefetch: Vec::new(),
            })
        );

        let mut two = Vec::new();
        for ty in [TYPE_LONG, 112u8] {
            two.extend_from_slice(&[ty, 0, 0, 0]);
            two.extend_from_slice(&[0; 9]);
        }
        let parsed = parse_define_request(&define_request_frame(2, &two)).unwrap();
        assert_eq!(parsed.column_types, vec![TYPE_LONG, 112]);
        assert_eq!(parsed.cells(false), vec![LobCell::Inline, LobCell::Locator]);
        assert_eq!(
            parsed.cells(true),
            vec![LobCell::Inline, LobCell::JdbcLocator]
        );

        assert_eq!(
            parse_define_request(&define_request_frame(u32::MAX, &[])),
            None,
            "hostile column count must not allocate"
        );
        // Count within the protocol limit but requiring more bytes than the
        // frame contains is rejected too.
        assert_eq!(
            parse_define_request(&define_request_frame(1000, &two)),
            None
        );
    }

    #[test]
    fn locator_cells_and_null_cells_have_the_thin_layout() {
        let mut store = LobStore::new(1024);
        let mut buf = WriteBuffer::new();
        let clob = ColumnMeta::clob("C");
        write_lob_cell(&mut buf, None, &clob, LobCell::Locator, &mut store);
        write_lob_cell(
            &mut buf,
            Some(&b"abc"[..]),
            &clob,
            LobCell::Locator,
            &mut store,
        );
        let bytes = buf.freeze();
        // NULL, then: locator length 40, size 3, chunk size, 40-byte locator.
        assert_eq!(&bytes[..8], &[0, 1, 40, 1, 3, 2, 0x1f, 0xc4]);
        assert_eq!(bytes[8], 40);
        assert_eq!(bytes.len(), 9 + LOCATOR_LEN);
    }

    fn nclob(name: &str) -> ColumnMeta {
        ColumnMeta {
            charset_id: 2000,
            charset_form: FORM_NCHAR,
            ..ColumnMeta::clob(name)
        }
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    /// ojdbc 23's define re-execute of `SELECT id, c, n, b` (NUMBER, CLOB,
    /// NCLOB, BLOB), captured against Oracle 23 and stripped of the field
    /// version 23 token: every LOB column asks for 32768 units of prefetch.
    #[test]
    fn ojdbc_define_asks_for_lob_prefetch() {
        let frame: Vec<u8> = (0..DEFINE_HEX.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&DEFINE_HEX[at..at + 2], 16).unwrap())
            .collect();
        let define = parse_define_request(&frame).expect("ojdbc define parses");
        assert_eq!(define.cursor_id, 4);
        assert_eq!(define.column_types, vec![2, 112, 112, 113]);
        assert_eq!(
            define.lob_prefetch,
            vec![None, Some(32768), Some(32768), Some(32768)]
        );
        assert_eq!(define.cells(true)[1..], [LobCell::JdbcPrefetch(32768); 3]);
    }
    const DEFINE_HEX: &str = "0800035e0c0280500104000001010d00000000047fffffff0000000000000001010400000100000000000000000000000000000000010a00000000000101000000000002030000047fffffff00000000020369010000700300000000040200000000000203690102800000700300000000040200000000000207d00202800000710300000000040200000000000203690102800000";

    /// The prefetch cells Oracle sends ojdbc: size, chunk size, the charset of
    /// character data (AL16UTF16 for a CLOB, implicit for an NCLOB), the
    /// leading data and the locator; a bare zero for NULL.
    #[test]
    fn jdbc_prefetch_cells_follow_the_oracle_layout() {
        let mut store = LobStore::new(1 << 20);
        let mut buf = WriteBuffer::new();
        let prefetch = LobCell::JdbcPrefetch(32768);
        write_lob_cell(
            &mut buf,
            Some(&b"hello clob"[..]),
            &ColumnMeta::clob("C"),
            prefetch,
            &mut store,
        );
        let clob = buf.freeze().to_vec();
        let mut want = vec![
            1,
            40,
            1,
            10,
            2,
            0x1f,
            0xc4,
            1,
            2,
            0x07,
            0xd0,
            FORM_IMPLICIT,
            20,
        ];
        want.extend(utf16("hello clob"));
        want.push(40);
        assert_eq!(&clob[..want.len()], &want[..]);
        assert_eq!(clob.len(), want.len() + LOCATOR_LEN);
        assert_eq!(
            &clob[want.len() + 4..want.len() + 8],
            &[0x02, 0x0c, 0x82, 0x80]
        );

        let text = "na\u{ef}ve \u{65e5}\u{672c} \u{20ac}";
        let mut buf = WriteBuffer::new();
        write_lob_cell(
            &mut buf,
            Some(text.as_bytes()),
            &nclob("N"),
            prefetch,
            &mut store,
        );
        let nclob_cell = buf.freeze().to_vec();
        let mut want = vec![1, 40, 1, 10, 2, 0x1f, 0xc4, 0, FORM_NCHAR, 20];
        want.extend(utf16(text));
        want.push(40);
        assert_eq!(&nclob_cell[..want.len()], &want[..]);
        assert_eq!(
            &nclob_cell[want.len() + 4..want.len() + 8],
            &[0x04, 0x4c, 0x02, 0x80]
        );

        let mut buf = WriteBuffer::new();
        write_lob_cell(
            &mut buf,
            Some(&[1, 2, 3, 0xff][..]),
            &ColumnMeta::blob("B"),
            prefetch,
            &mut store,
        );
        write_lob_cell(&mut buf, None, &ColumnMeta::blob("B"), prefetch, &mut store);
        let blob = buf.freeze().to_vec();
        let want = [1, 40, 1, 4, 2, 0x1f, 0xc4, 4, 1, 2, 3, 0xff, 40];
        assert_eq!(&blob[..want.len()], &want[..]);
        assert_eq!(
            &blob[want.len() + 4..want.len() + 8],
            &[0x01, 0x0c, 0x02, 0x80]
        );
        assert_eq!(blob[want.len() + LOCATOR_LEN..], [0], "NULL is a bare zero");
    }

    /// A prefetch shorter than the value carries only its leading units; the
    /// rest is read through the locator, counted in UTF-16 code units.
    #[test]
    fn jdbc_prefetch_is_cut_and_reads_continue_in_utf16_units() {
        let mut store = LobStore::new(1 << 20);
        let mut buf = WriteBuffer::new();
        let text = "a\u{e9}\u{1d11e}z";
        write_lob_cell(
            &mut buf,
            Some(text.as_bytes()),
            &ColumnMeta::clob("C"),
            LobCell::JdbcPrefetch(2),
            &mut store,
        );
        let cell = buf.freeze().to_vec();
        // size 5 units (the clef is a surrogate pair), then two units inline.
        assert_eq!(&cell[..4], &[1, 40, 1, 5]);
        let data_at = 4 + 3 + 2 + 2 + 1;
        assert_eq!(cell[data_at], 4);
        assert_eq!(&cell[data_at + 1..data_at + 5], &utf16("a\u{e9}")[..]);
        let locator = &cell[cell.len() - LOCATOR_LEN..];

        let request = parse_lob_request(&request_frame(OP_READ, locator, 3, 3)).unwrap();
        let reply = answer_lob_request(&request, &mut store, false, Some(9)).unwrap();
        assert_eq!(
            &reply[..2],
            &[0, 0],
            "jdbc replies carry no completion flag"
        );
        assert_eq!(reply[2], TTC_LOB_DATA);
        assert_eq!(&reply[3..10], &[6, 0xd8, 0x34, 0xdd, 0x1e, 0x00, 0x7a]);
        assert_eq!(reply[10], TTC_PARAMETER);
        assert_eq!(&reply[11..11 + LOCATOR_LEN], locator);
        assert_eq!(&reply[11 + LOCATOR_LEN..13 + LOCATOR_LEN], &[1, 3]);
        assert_eq!(
            reply[13 + LOCATOR_LEN],
            0x04,
            "the jdbc end-of-call follows"
        );

        let request = parse_lob_request(&request_frame(OP_GET_LENGTH, locator, 0, 0)).unwrap();
        let reply = answer_lob_request(&request, &mut store, false, Some(9)).unwrap();
        assert_eq!(&reply[3 + LOCATOR_LEN..5 + LOCATOR_LEN], &[1, 5]);
    }

    /// Without a define ojdbc gets the locator alone, and a batch is framed
    /// with one jdbc RowHeader and the jdbc end-of-call.
    #[test]
    fn jdbc_rows_without_a_define_carry_bare_locators() {
        let columns = vec![ColumnMeta::varchar("ID", 10), ColumnMeta::clob("C")];
        let rows: RowBatch = vec![vec![Some(b"1".to_vec()), Some(b"x".to_vec())]].into();
        let mut store = LobStore::new(1024);
        let reply = build_rows_response(
            &columns,
            &rows,
            &[],
            &mut store,
            false,
            true,
            LobFraming::Jdbc {
                cursor_id: 4,
                req_seq: 7,
            },
        );
        let mut want = WriteBuffer::new();
        want.write_u16_be(0);
        wire::write_jdbc_row_header(&mut want, 1);
        want.write_u8(TTC_ROW_DATA);
        want.write_bytes_with_length(Some(b"1"));
        want.write_ub4(LOCATOR_LEN as u32);
        let want = want.freeze();
        assert_eq!(&reply[..want.len()], &want[..]);
        assert_eq!(reply[want.len()], LOCATOR_LEN as u8);
        assert_eq!(reply[want.len() + 1 + LOCATOR_LEN], 0x04);
    }
}
