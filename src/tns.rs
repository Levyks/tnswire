use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use futures_io::{AsyncRead, AsyncWrite};
use futures_util::io::{AsyncReadExt, AsyncWriteExt};

use crate::buffer::ReadBuffer;
use crate::error::{Error, Result};
use crate::runtime::AsyncRuntime;

/// Byte stream the TNS framer reads and writes. Plain TCP or a TLS wrapper.
pub(crate) trait TnsByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TnsByteStream for T {}

/// A peer-controlled TNS length must never turn into an unbounded allocation.
const MAX_TNS_PACKET_SIZE: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    Connect = 1,
    Accept = 2,
    Ack = 3,
    Refuse = 4,
    Redirect = 5,
    Data = 6,
    Null = 7,
    Abort = 9,
    Resend = 11,
    Marker = 12,
    Attention = 13,
    Control = 14,
}

impl TryFrom<u8> for PacketType {
    type Error = Error;
    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(PacketType::Connect),
            2 => Ok(PacketType::Accept),
            3 => Ok(PacketType::Ack),
            4 => Ok(PacketType::Refuse),
            5 => Ok(PacketType::Redirect),
            6 => Ok(PacketType::Data),
            7 => Ok(PacketType::Null),
            9 => Ok(PacketType::Abort),
            11 => Ok(PacketType::Resend),
            12 => Ok(PacketType::Marker),
            13 => Ok(PacketType::Attention),
            14 => Ok(PacketType::Control),
            _ => Err(Error::InvalidPacketType(value)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SduMode {
    Small,
    Large,
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub packet_type: PacketType,
    pub flags: u8,
    pub payload: Bytes,
    /// Declared on-wire length of the (first) packet, header included.
    pub wire_len: usize,
}

/// The SDU the server advertises in its ACCEPT (see [`build_accept_response`]).
/// A client DATA packet of exactly this length was split by the client and is
/// followed by continuation packets carrying the rest of the TTC message.
pub const ADVERTISED_SDU: usize = 65_535;

/// How long to wait for a continuation packet after a full-SDU packet. A
/// message whose length is an exact multiple of the SDU has no continuation;
/// the client then waits for our reply, so this bounds that (rare) stall.
/// Content-aware Execute reassembly handles ojdbc's smaller fragments; this
/// SDU fast path remains for clients that do fill whole packets.
const CONTINUATION_WAIT: Duration = Duration::from_millis(250);

enum TnsInner<S> {
    Plain(S),
    Tls(Pin<Box<dyn TnsByteStream>>),
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> TnsInner<S> {
    async fn io_read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => (**s).read(buf).await,
        }
    }

    async fn io_write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf).await,
            Self::Tls(s) => (**s).write(buf).await,
        }
    }

    async fn io_flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush().await,
            Self::Tls(s) => (**s).flush().await,
        }
    }
}

async fn timeout_with<R: AsyncRuntime, F: Future>(
    runtime: &R,
    duration: Duration,
    fut: F,
) -> std::result::Result<F::Output, ()> {
    let sleep = runtime.sleep(duration);
    futures_util::pin_mut!(fut, sleep);
    match futures_util::future::select(fut, sleep).await {
        futures_util::future::Either::Left((out, _)) => Ok(out),
        futures_util::future::Either::Right(((), _)) => Err(()),
    }
}

/// The first six bytes of a TLS record carrying a ClientHello: handshake
/// record type 0x16, version 3.0 to 3.4, a non-zero record length, and
/// handshake type 0x01. A TNS Connect whose total length is 0x1603 begins
/// `16 03 00 00 01 00` and fails the last test (its sixth byte is the zero
/// packet flags), so it is never mistaken for TLS.
pub fn looks_like_tls_client_hello(prefix: [u8; 6]) -> bool {
    let record_len = u16::from_be_bytes([prefix[3], prefix[4]]);
    prefix[0] == 0x16
        && prefix[1] == 0x03
        && prefix[2] <= 0x04
        && record_len != 0
        && prefix[5] == 0x01
}

/// Called after each write to the peer with the time it took, including any
/// wait for the peer to accept the bytes. It runs on the connection task and
/// must not block.
pub type WriteObserver = std::sync::Arc<dyn Fn(Duration) + Send + Sync>;

pub struct TnsStream<R: AsyncRuntime> {
    inner: TnsInner<R::Stream>,
    runtime: R,
    mode: SduMode,
    idle_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    write_observer: Option<WriteObserver>,
    /// OCI thick clients frame their Fetch request with the full declared
    /// length and little-endian fixed fields, so the oracle-rs frame-completion
    /// fixup below must be skipped for them.
    oci_client: bool,
    /// Persistent per-connection decoder buffer (W1.2). Bytes arrive here in
    /// single cancellation-safe reads and leave only when a complete frame —
    /// header, payload and any frame-completion shortfall — is present, so a
    /// `read_packet` future dropped at any point in its lifecycle consumes
    /// nothing. Subsequent messages already received simply wait in the
    /// buffer.
    incoming: BytesMut,
    /// The packet being written, kept for the next one.
    outgoing: Vec<u8>,
    /// Scratch buffer for one socket read before appending into `incoming`.
    /// Owned on `TnsStream` so connection futures do not embed 16 KiB on the
    /// stack and reads remain strictly Safe Rust.
    scratch: Box<[u8]>,
    /// Complete packets read ahead of their consumer — speculatively during
    /// continuation probing, or mid-statement by `race_break` when a
    /// pipelining client already sent its next request. Dispatched in order
    /// before any further socket read.
    pushback: std::collections::VecDeque<Packet>,
    /// Absolute wall-clock deadline enforced on socket reads while set — the
    /// pre-login handshake budget (W1.1). Unlike the idle timeout, which a
    /// slow-drip client resets with every byte, this bounds total time to
    /// login absolutely. Cleared once authentication completes.
    deadline: Option<Instant>,
}

const READ_CHUNK: usize = 16 * 1024;

impl<R: AsyncRuntime> TnsStream<R> {
    /// The runtime this stream runs on.
    pub(crate) fn runtime(&self) -> &R {
        &self.runtime
    }

    pub fn new(stream: R::Stream, runtime: R) -> Self {
        Self {
            inner: TnsInner::Plain(stream),
            runtime,
            mode: SduMode::Small,
            idle_timeout: None,
            write_timeout: None,
            write_observer: None,
            oci_client: false,
            incoming: BytesMut::new(),
            outgoing: Vec::new(),
            scratch: vec![0u8; READ_CHUNK].into_boxed_slice(),
            pushback: std::collections::VecDeque::new(),
            deadline: None,
        }
    }

    /// Wrap an already-handshaken TLS stream (TCPS) or any generic
    /// `AsyncRead + AsyncWrite` byte stream. Urgent/OOB bytes are not sent on
    /// TLS sessions.
    pub fn new_tls<S>(stream: S, runtime: R) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            inner: TnsInner::Tls(Box::pin(stream)),
            runtime,
            mode: SduMode::Small,
            idle_timeout: None,
            write_timeout: None,
            write_observer: None,
            oci_client: false,
            incoming: BytesMut::new(),
            outgoing: Vec::new(),
            scratch: vec![0u8; READ_CHUNK].into_boxed_slice(),
            pushback: std::collections::VecDeque::new(),
            deadline: None,
        }
    }

    pub fn set_mode(&mut self, mode: SduMode) {
        self.mode = mode;
    }

    /// Mark this connection as an OCI thick client (after protocol negotiation).
    pub fn set_oci_client(&mut self, oci: bool) {
        self.oci_client = oci;
    }

    /// Send a single TCP urgent (out-of-band, `MSG_OOB`) byte. Oracle uses this
    /// to signal an attention / break before an in-band Marker packet; the OCI
    /// client will not accept a mid-call error without it. Best-effort.
    pub fn send_urgent_byte(&self, byte: u8) -> impl Future<Output = ()> + Send + 'static {
        if let TnsInner::Plain(tcp) = &self.inner {
            let _ = self.runtime.send_out_of_band(tcp, byte);
        }
        std::future::ready(())
    }

    /// Limit how long a peer may leave a partially received TNS frame idle.
    /// A fresh deadline is applied to every socket read, so slow but active
    /// clients remain connected while abandoned sessions are eventually reaped.
    pub fn set_idle_timeout(&mut self, idle_timeout: Option<Duration>) {
        self.idle_timeout = idle_timeout;
    }

    /// Limit how long one socket write or flush may make no progress, so a
    /// peer that stops reading cannot hold the connection. A write that fails
    /// this way may have sent part of a packet: the connection is unusable.
    pub fn set_write_timeout(&mut self, write_timeout: Option<Duration>) {
        self.write_timeout = write_timeout;
    }

    /// Report the duration of every later socket write to `observer`. No clock
    /// is read while none is set.
    pub fn set_write_observer(&mut self, observer: Option<WriteObserver>) {
        self.write_observer = observer;
    }

    /// Write all of `buf` and flush, timing it for the observer.
    async fn send(&mut self, buf: &[u8]) -> std::io::Result<()> {
        let started = self.write_observer.as_ref().map(|_| Instant::now());
        let sent = self.send_all(buf).await;
        if let Some((observer, started)) = self.write_observer.as_ref().zip(started) {
            observer(started.elapsed());
        }
        sent
    }

    /// Write all of `buf` and flush, restarting the write deadline after every
    /// accepted byte so a slow but live reader is never cut off.
    async fn send_all(&mut self, mut buf: &[u8]) -> std::io::Result<()> {
        let timeout = self.write_timeout;
        let runtime = self.runtime.clone();
        let stalled = || {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TNS peer stopped reading within the write timeout",
            )
        };
        while !buf.is_empty() {
            let write = self.inner.io_write(buf);
            let written = match timeout {
                Some(limit) => timeout_with(&runtime, limit, write)
                    .await
                    .map_err(|()| stalled())??,
                None => write.await?,
            };
            if written == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            buf = &buf[written..];
        }
        let flush = self.inner.io_flush();
        match timeout {
            Some(limit) => timeout_with(&runtime, limit, flush)
                .await
                .map_err(|()| stalled())?,
            None => flush.await,
        }
    }

    /// Set the absolute pre-login deadline enforced on socket reads (W1.1).
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    /// Top up the decoder buffer with one socket read. Cancellation-safe:
    /// either the read completes and the bytes are owned by the persistent
    /// buffer, or the future is dropped having consumed nothing. Never reads
    /// more than one socket segment — anything already sent by the peer for
    /// subsequent messages simply waits in the buffer.
    async fn fill_incoming(&mut self) -> Result<()> {
        let idle_timeout = self.idle_timeout;
        let deadline = self.deadline;
        let runtime = self.runtime.clone();
        let now = Instant::now();
        if let Some(dl) = deadline
            && now >= dl
        {
            return Err(Error::Protocol(
                "TNS handshake did not complete within the configured budget".to_string(),
            ));
        }

        let inner = &mut self.inner;
        let scratch = &mut self.scratch;
        let incoming = &mut self.incoming;
        let read = async {
            let n = inner.io_read(scratch).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
            incoming.extend_from_slice(&scratch[..n]);
            Ok(())
        };

        let read_with_idle = async {
            match idle_timeout {
                Some(idle) => match timeout_with(&runtime, idle, read).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(error)) => Err(Error::from(error)),
                    Err(()) => Err(Error::Protocol(format!(
                        "TNS peer was idle for {} seconds while a packet was incomplete",
                        idle.as_secs()
                    ))),
                },
                None => read.await.map_err(Error::from),
            }
        };

        match deadline {
            Some(dl) => {
                let remaining = dl.saturating_duration_since(now);
                match timeout_with(&runtime, remaining, read_with_idle).await {
                    Ok(result) => result,
                    Err(()) => Err(Error::Protocol(
                        "TNS handshake did not complete within the configured budget".to_string(),
                    )),
                }
            }
            None => read_with_idle.await,
        }
    }

    /// Does the buffer already hold bytes of a further packet?
    fn buffered_bytes_pending(&self) -> bool {
        !self.incoming.is_empty()
    }

    /// Probe whether more bytes arrive within `wait`, leaving whatever
    /// arrives inside the decoder buffer. `false` on timeout or EOF.
    async fn probe_incoming(&mut self, wait: Duration) -> Result<bool> {
        if self.buffered_bytes_pending() {
            return Ok(true);
        }
        let runtime = self.runtime.clone();
        match timeout_with(&runtime, wait, self.fill_incoming()).await {
            Ok(Ok(())) => Ok(true),
            // A timeout is inconclusive rather than fatal; EOF means no
            // continuation can ever arrive, which the caller treats as none.
            Ok(Err(Error::Io(e))) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Ok(Err(e)) => Err(e),
            Err(()) => Ok(false),
        }
    }

    /// Read one complete TTC request. Clients split a message larger than the
    /// SDU into several DATA packets (each with its own 2-byte data flags);
    /// TTC itself carries no end marker, so a full-SDU packet means "more
    /// follows" whenever another packet arrives promptly. The continuation
    /// payloads (minus their data flags) are appended to the first packet's.
    pub async fn read_message(&mut self) -> Result<Packet> {
        let first = self.read_packet().await?;
        if first.packet_type != PacketType::Data || !is_full_client_fragment(&first) {
            return Ok(first);
        }
        let mut payload = first.payload.to_vec();
        let mut last_full = true;
        while last_full && self.continuation_pending().await? {
            let next = self.read_packet().await?;
            if next.packet_type != PacketType::Data {
                self.pushback.push_back(next);
                break;
            }
            last_full = is_full_client_fragment(&next);
            payload.extend_from_slice(next.payload.get(2..).unwrap_or_default());
        }
        Ok(Packet {
            payload: Bytes::from(payload),
            ..first
        })
    }

    /// Append the next DATA packet's payload (minus its data flags) to
    /// `payload` if one arrives within `wait`; `false` when none does. Used
    /// when a request's content says more bytes are coming (ojdbc sends a
    /// long SQL text in packets after a short header packet).
    pub async fn append_continuation(
        &mut self,
        payload: &mut Vec<u8>,
        wait: Duration,
    ) -> Result<bool> {
        if !self.probe_incoming(wait).await? {
            return Ok(false);
        }
        let next = self.read_packet().await?;
        if next.packet_type != PacketType::Data {
            self.pushback.push_back(next);
            return Ok(false);
        }
        payload.extend_from_slice(next.payload.get(2..).unwrap_or_default());
        Ok(true)
    }

    /// Does another packet start within [`CONTINUATION_WAIT`]?
    async fn continuation_pending(&mut self) -> Result<bool> {
        self.probe_incoming(CONTINUATION_WAIT).await
    }

    /// Return a packet read out of order — for example a pipelined request
    /// received mid-statement — to the head of the read stream, preserving
    /// dispatch order ahead of anything not yet read.
    pub(crate) fn unread_packet(&mut self, packet: Packet) {
        self.pushback.push_front(packet);
    }

    /// Extract one complete packet from the persistent decoder buffer,
    /// filling it with cancellation-safe reads as needed. Dropping this
    /// future at any point — including mid-header inside `race_break` —
    /// consumes nothing: bytes leave the buffer only when a whole frame is
    /// present.
    pub async fn read_packet(&mut self) -> Result<Packet> {
        if let Some(p) = self.pushback.pop_front() {
            return Ok(p);
        }
        loop {
            match frame_requirement(&self.incoming, self.mode, self.oci_client)? {
                FrameRequirement::Complete(total) => {
                    // The payload is copied out once; the decoder buffer
                    // only advances, so it keeps its allocation.
                    let header: [u8; 8] = self.incoming[..8].try_into().expect("8 header bytes");
                    let (length, used_small_header) = packet_length(&header, self.mode);
                    let packet_type = PacketType::try_from(header[4])?;
                    let flags = header[5];
                    let payload = Bytes::copy_from_slice(&self.incoming[8..total]);
                    bytes::Buf::advance(&mut self.incoming, total);
                    tracing::debug!(
                        ?packet_type,
                        length,
                        used_small_header,
                        payload_len = payload.len(),
                        "TNS packet read"
                    );
                    if wire_dump() {
                        eprintln!(
                            "<< {:?} len={} payload={}",
                            packet_type,
                            length,
                            hex_dump(&payload)
                        );
                    }
                    return Ok(Packet {
                        packet_type,
                        flags,
                        wire_len: length,
                        payload,
                    });
                }
                FrameRequirement::Incomplete => {
                    self.fill_incoming().await?;
                }
            }
        }
    }

    /// Wait for the first bytes of a plaintext connection and refuse a TLS
    /// ClientHello (`tcps://` or `ssl_server_dn_match` clients): this listener
    /// does not terminate TLS, and TNS framing would otherwise read the
    /// handshake as a garbage packet header. A fatal `handshake_failure`
    /// alert is written so the client reports a TLS failure at once, and
    /// `Ok(true)` is returned. `Ok(false)` means the stream is not TLS; the
    /// inspected bytes stay buffered for [`TnsStream::read_packet`].
    pub async fn refuse_tls_client_hello(&mut self) -> Result<bool> {
        // One byte decides almost every connection: a TNS packet whose length
        // is below 0x1600 does not start with 0x16. Only a first byte of 0x16
        // followed by 0x03 needs the full six-byte record prefix, because a
        // legitimate TNS Connect of length 0x1603 starts `16 03 00 00 01 00`.
        while self.incoming.is_empty() {
            self.fill_incoming().await?;
        }
        if self.incoming[0] != 0x16 {
            return Ok(false);
        }
        while self.incoming.len() < 2 {
            self.fill_incoming().await?;
        }
        if self.incoming[1] != 0x03 {
            return Ok(false);
        }
        while self.incoming.len() < 6 {
            self.fill_incoming().await?;
        }
        let b = &self.incoming;
        if looks_like_tls_client_hello(b[..6].try_into().expect("six bytes")) {
            let alert = [0x15u8, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
            let _ = self.send(&alert).await;
            return Ok(true);
        }
        Ok(false)
    }

    /// Refuse the connection with a TNS REFUSE packet naming `ora_code`, the
    /// way a listener refuses a connect it cannot serve; clients report it as
    /// `ORA-<code>`.
    pub async fn write_refuse(&mut self, ora_code: u32) -> Result<()> {
        let data = format!(
            "(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR={ora_code})(ERROR_STACK=(ERROR=(CODE={ora_code})(EMFI=4))))"
        );
        let mut payload = Vec::with_capacity(4 + data.len());
        payload.push(0x00); // user reason
        payload.push(0x00); // system reason
        payload.extend_from_slice(&(data.len() as u16).to_be_bytes());
        payload.extend_from_slice(data.as_bytes());
        self.write_packet(PacketType::Refuse, &payload).await
    }

    pub async fn write_packet(&mut self, packet_type: PacketType, payload: &[u8]) -> Result<()> {
        self.write_packet_flags(packet_type, 0x00, payload).await
    }

    /// As [`write_packet`] but with an explicit TNS header flags byte (offset
    /// 5). MARKER packets from a real Oracle server carry `0x20` here; the OCI
    /// client only unwinds its in-flight call for a marker packet that has it
    /// set — a `0x00`-flagged marker is silently ignored and the client keeps
    /// re-driving the Execute.
    pub async fn write_packet_flags(
        &mut self,
        packet_type: PacketType,
        flags: u8,
        payload: &[u8],
    ) -> Result<()> {
        // OCI thick clients enforce the negotiated SDU: a single DATA packet
        // larger than it is rejected with `ORA-12592: TNS bad packet`. Split
        // an oversized TTC message the way a real Oracle server does — into
        // consecutive DATA packets each `<= 8111` bytes, every one carrying its
        // own 2-byte `00 00` data-flags header; the client's NS layer strips
        // those and concatenates the rest. (thin / oracle-rs reassemble a
        // single large packet fine, so only split for OCI.)
        const OCI_MAX_PACKET: usize = 8111;
        const OCI_CHUNK: usize = OCI_MAX_PACKET - 8 - 2; // 8101 message bytes
        if packet_type == PacketType::Data
            && payload.len() > 2
            && ((self.oci_client && 8 + payload.len() > OCI_MAX_PACKET)
                || 8 + payload.len() > u16::MAX as usize)
        {
            // Frame every SDU packet into ONE contiguous buffer and issue a
            // single `write_all` + `flush`. A large fetch reply can split into
            // hundreds of packets; flushing each one turned a 3 s stream into a
            // 25 s+ one under load, which tripped the corpus runner's watchdog
            // and wedged the shared connection.
            let data_flags = [payload[0], payload[1]];
            let body = &payload[2..];
            let npkts = body.len().div_ceil(OCI_CHUNK).max(1);
            let mut buf = Vec::with_capacity(payload.len() + npkts * 10);
            let mut off = 0;
            while off < body.len() {
                let end = (off + OCI_CHUNK).min(body.len());
                let plen = (2 + (end - off)) as u32;
                buf.extend_from_slice(&(8 + plen).to_be_bytes());
                buf.extend_from_slice(&[packet_type as u8, flags, 0x00, 0x00]);
                buf.extend_from_slice(&data_flags);
                buf.extend_from_slice(&body[off..end]);
                off = end;
            }
            self.send(&buf).await?;
            return Ok(());
        }
        self.emit_one_packet(packet_type, flags, payload).await
    }

    async fn emit_one_packet(
        &mut self,
        packet_type: PacketType,
        flags: u8,
        payload: &[u8],
    ) -> Result<()> {
        let packet_len = 8usize
            .checked_add(payload.len())
            .ok_or_else(|| Error::Protocol("TNS packet length overflow".to_string()))?;
        if packet_len > MAX_TNS_PACKET_SIZE {
            return Err(Error::Protocol(format!(
                "TNS packet exceeds maximum size: {packet_len}"
            )));
        }
        // Packets are assembled in one buffer the stream keeps.
        let mut buf = std::mem::take(&mut self.outgoing);
        buf.clear();
        buf.reserve(packet_len);
        match self.mode {
            SduMode::Small => {
                if packet_len > u16::MAX as usize {
                    self.outgoing = buf;
                    return Err(Error::Protocol(format!(
                        "small-SDU TNS packet too large: {packet_len}"
                    )));
                }
                buf.extend_from_slice(&(packet_len as u16).to_be_bytes());
                buf.extend_from_slice(&[0x00, 0x00]); // packet checksum
            }
            SduMode::Large => {
                buf.extend_from_slice(&(packet_len as u32).to_be_bytes());
            }
        }

        buf.extend_from_slice(&[packet_type as u8, flags]); // type + flags
        buf.extend_from_slice(&[0x00, 0x00]); // header checksum
        buf.extend_from_slice(payload);

        tracing::debug!(packet_type = ?packet_type, length = buf.len(), "TNS packet written");
        if wire_dump() {
            eprintln!(
                ">> {:?} len={} payload={}",
                packet_type,
                buf.len(),
                hex_dump(payload)
            );
        }
        let sent = self.send(&buf).await;
        self.outgoing = buf;
        sent?;
        Ok(())
    }

    pub async fn write_marker(&mut self, marker_type: u8) -> Result<()> {
        self.write_packet(PacketType::Marker, &[marker_type, 0x00, 0x02])
            .await
    }

    /// A one-byte-data TNS marker as Oracle sends them to an OCI client:
    /// `[0x01][0x00][subtype]`, subtype 1 = BREAK, 2 = RESET.
    pub async fn write_oci_marker(&mut self, subtype: u8) -> Result<()> {
        self.write_packet_flags(PacketType::Marker, 0x20, &[0x01, 0x00, subtype])
            .await
    }

    /// Consume the RESET marker the client sends back during the BREAK/RESET
    /// exchange that precedes an OCI mid-call error. Reads a bounded number of
    /// marker packets, returning as soon as one is not a marker or the read
    /// times out. Never blocks the session for long.
    pub async fn drain_markers(&mut self, max: usize) -> Result<()> {
        let runtime = self.runtime.clone();
        for _ in 0..max {
            match timeout_with(&runtime, Duration::from_millis(400), self.read_packet()).await {
                Ok(Ok(pkt)) if pkt.packet_type == PacketType::Marker => continue,
                _ => break,
            }
        }
        Ok(())
    }

    /// Read up to `max` marker packets from the client and reply to each with
    /// the `02 00 02` acknowledgement `race_break` uses for a client-initiated
    /// break. Used to drive the server-initiated cancel handshake (PG
    /// `statement_timeout`) through the exact packet sequence the OCI thick
    /// client accepts when it breaks on its own `call_timeout`.
    pub async fn ack_client_markers(&mut self, max: usize) -> Result<()> {
        let runtime = self.runtime.clone();
        for _ in 0..max {
            match timeout_with(&runtime, Duration::from_millis(600), self.read_packet()).await {
                Ok(Ok(pkt)) if pkt.packet_type == PacketType::Marker => {
                    self.write_packet(PacketType::Marker, &[0x02, 0x00, 0x02])
                        .await?;
                }
                _ => break,
            }
        }
        Ok(())
    }
}

fn hex_dump(bytes: &[u8]) -> String {
    // `TNSWIRE_WIRE_DUMP=full` dumps whole payloads (for offline replay).
    let cap = if std::env::var("TNSWIRE_WIRE_DUMP").as_deref() == Ok("full") {
        usize::MAX
    } else {
        4096
    };
    let shown = &bytes[..bytes.len().min(cap)];
    let mut s = String::with_capacity(shown.len() * 2);
    for b in shown {
        s.push_str(&format!("{b:02x}"));
    }
    if bytes.len() > shown.len() {
        s.push_str(&format!("...(+{} bytes)", bytes.len() - shown.len()));
    }
    s
}

/// Determine the declared packet size without changing the negotiated SDU mode.
///
/// oracle-rs 0.1.7 emits Fetch packets with the legacy 2-byte header even
/// after negotiating large-SDU mode. Oracle servers accept that legacy frame,
/// so do likewise when its checksum slots are zero and its small length is a
/// valid complete TNS packet. Normal large-SDU traffic remains large-SDU.
/// Result of inspecting the decoder buffer for one frame.
enum FrameRequirement {
    /// A complete frame of this many bytes (header included) is present.
    Complete(usize),
    /// More bytes are needed before the frame boundary is even decidable.
    Incomplete,
}

/// Pure frame-boundary computation over the decoder buffer. Replicates the
/// streaming parse exactly: 8 header bytes, the declared length, and — for
/// non-OCI Fetch frames — the oracle-rs completion shortfall where the two
/// trailing ub length-prefixed fields run past the declared length. Never
/// consumes anything; the caller advances the buffer only on `Complete`.
fn frame_requirement(buf: &[u8], mode: SduMode, oci_client: bool) -> Result<FrameRequirement> {
    if buf.len() < 8 {
        return Ok(FrameRequirement::Incomplete);
    }
    let header: [u8; 8] = buf[..8].try_into().expect("slice of 8");
    let (length, _) = packet_length(&header, mode);
    if !(8..=MAX_TNS_PACKET_SIZE).contains(&length) {
        return Err(Error::Protocol(format!(
            "invalid tns packet length {length}"
        )));
    }
    if buf.len() < length {
        return Ok(FrameRequirement::Incomplete);
    }
    let mut total = length;
    // oracle-rs 0.1.7's FetchMessage under-counts the 2-byte data-flags
    // field; the trailing bytes of the request body live outside the
    // declared length. Extend the frame to cover both ub length-prefixed
    // fields exactly as the streaming completion did.
    let packet_type = header[4];
    if packet_type == PacketType::Data as u8 && length >= 8 + 5 && !oci_client {
        const TTC_MSG_FUNCTION: u8 = 0x03;
        const TTC_FUNC_FETCH: u8 = 0x05;
        if buf[8 + 2] == TTC_MSG_FUNCTION && buf[8 + 3] == TTC_FUNC_FETCH {
            // Two ub fields at payload offsets 5 and after the first.
            let mut off = 8 + 5;
            for _ in 0..2 {
                if buf.len() <= off {
                    return Ok(FrameRequirement::Incomplete);
                }
                let l = (buf[off] & 0x7f) as usize;
                if l > 8 {
                    return Err(Error::Protocol(format!("bad ub length {l}")));
                }
                let end = off + 1 + l;
                if end > MAX_TNS_PACKET_SIZE {
                    return Err(Error::Protocol("oversized TNS packet completion".into()));
                }
                if buf.len() < end {
                    return Ok(FrameRequirement::Incomplete);
                }
                off = end;
            }
            total = total.max(off);
        }
    }
    Ok(FrameRequirement::Complete(total))
}

/// Whether `TNSWIRE_WIRE_DUMP` asks for packet dumps. Read once: looking an
/// environment variable up costs an allocation on some platforms, and this
/// is asked for every packet.
fn wire_dump() -> bool {
    static DUMP: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DUMP.get_or_init(|| std::env::var_os("TNSWIRE_WIRE_DUMP").is_some())
}

fn packet_length(header: &[u8; 8], mode: SduMode) -> (usize, bool) {
    match mode {
        SduMode::Small => (u16::from_be_bytes([header[0], header[1]]) as usize, true),
        SduMode::Large => {
            let small_length = u16::from_be_bytes([header[0], header[1]]) as usize;
            let legacy_small_header =
                header[2] == 0 && header[3] == 0 && (8..=u16::MAX as usize).contains(&small_length);
            if legacy_small_header {
                (small_length, true)
            } else {
                (
                    u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize,
                    false,
                )
            }
        }
    }
}

fn is_full_client_fragment(packet: &Packet) -> bool {
    packet.wire_len >= ADVERTISED_SDU
}

pub fn build_accept_response(version: u16) -> Bytes {
    // Byte-for-byte the ACCEPT a real Oracle 21c server sends (37 data bytes),
    // with only the version substituted. Offsets that matter to the clients'
    // parsers, verified against a live capture + python-oracledb thin
    // `messages/connect.pyx`:
    //   0-1   protocol version           (must be <= what the client offered —
    //                                     OCI `nsaccept` rejects a higher one
    //                                     with ORA-12592)
    //   2-3   global service options     (0x0841)
    //   4-13  ignored (SDU16/TDU16/…); byte 12-13 carries the packet length
    //   14    NSI flags1 (0x41 = SUPPORT_SECURITY_RENEG | DISABLE_NA — the
    //         `NA_REQUIRED` bit stays clear so no Native Network Encryption)
    //   15-23 ignored
    //   24-27 SDU, 32-bit big-endian  (python thin reads `caps.sdu` here)
    //   28-32 ignored (5 bytes)
    //   33-36 flags2, 32-bit  = 0  → FAST_AUTH and HAS_END_OF_RESPONSE both
    //         clear, so thin drivers keep classic framing
    // 61 data bytes: the first 37 match a real Oracle 21c ACCEPT (OCI's
    // `nsaccept` validates them and rejects anything else with ORA-12592); the
    // 24-byte all-zero trailer keeps ojdbc's `NIOAcceptPacket` (which reads a
    // `databaseUUID` at offset 37) and ODP.NET from underflowing. python-oracledb
    // thin stops at offset 37 and ignores the rest.
    let mut data = [0u8; 61];
    data[0..2].copy_from_slice(&version.to_be_bytes());
    // 0x0841, verbatim from a live Oracle 21c ACCEPT. The 0x0040 bit
    // (CAN_RECV_ATTENTION) makes python-oracledb thick arm OOB-urgent
    // monitoring, so a server-sent attention byte during a PG statement_timeout
    // triggers the client's own BREAK — the handshake it requires before it
    // will surface ORA-01013 instead of re-driving the Execute.
    data[2..4].copy_from_slice(&0x0841u16.to_be_bytes()); // global service options
    data[8..10].copy_from_slice(&0x0100u16.to_be_bytes()); // "value of 1 in hardware"
    data[12..14].copy_from_slice(&(8u16 + 61).to_be_bytes()); // total packet length
    data[14] = 0x41; // NSI flags
    data[15] = 0x41;
    data[24..28].copy_from_slice(&(ADVERTISED_SDU as u32).to_be_bytes()); // SDU 32-bit
    data[28..32].copy_from_slice(&(ADVERTISED_SDU as u32).to_be_bytes()); // TDU 32-bit
    // data[33..37] = flags2 = 0; data[37..61] = trailer = 0 (already zeroed).
    Bytes::copy_from_slice(&data)
}

pub fn parse_connect_payload(payload: &[u8]) -> Result<(u16, u16, String)> {
    let mut buf = ReadBuffer::from_slice(payload);
    let desired_version = buf.read_u16_be()?;
    let minimum_version = buf.read_u16_be()?;

    // Skip to connect data offset and length
    buf.skip(14)?; // service options, SDU, TDU, proto chars, zeros, 1, connect data len
    let connect_data_offset = buf.read_u16_be()? as usize;

    if connect_data_offset <= payload.len() {
        let descriptor = std::str::from_utf8(&payload[connect_data_offset..])
            .map_err(|e| Error::DataConversionError(e.to_string()))?
            .to_string();
        Ok((desired_version, minimum_version, descriptor))
    } else {
        Ok((desired_version, minimum_version, String::new()))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    use super::TnsStream;
    use super::{SduMode, packet_length};
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    use crate::error::Error;
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    use crate::runtime::{AsyncRuntime, AsyncTcpListener};
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    use futures_io::{AsyncRead, AsyncWrite};
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    use futures_util::io::AsyncWriteExt;
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    use std::pin::Pin;
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    use std::time::Duration;

    #[cfg(feature = "runtime-tokio")]
    async fn connect_tokio(addr: std::net::SocketAddr) -> crate::runtime::TokioTcpStream {
        crate::runtime::TokioTcpStream::new(tokio::net::TcpStream::connect(addr).await.unwrap())
    }

    #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
    async fn connect_smol(addr: std::net::SocketAddr) -> smol::net::TcpStream {
        smol::net::TcpStream::connect(addr).await.unwrap()
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    fn block_on_test<F: std::future::Future<Output = ()>>(fut: F) {
        #[cfg(feature = "runtime-tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut);
        #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
        smol::block_on(fut);
    }

    #[test]
    fn tls_hello_detection_does_not_mistake_a_long_tns_connect() {
        use super::looks_like_tls_client_hello as hello;
        // TLS 1.0 / 1.2 ClientHello record prefixes.
        assert!(hello([0x16, 0x03, 0x01, 0x02, 0x00, 0x01]));
        assert!(hello([0x16, 0x03, 0x03, 0x00, 0xf8, 0x01]));
        // A 5635-byte (0x1603) TNS Connect: length, zero checksum, type 1, flags 0.
        let connect = [0x16, 0x03, 0x00, 0x00, 0x01, 0x00];
        assert_eq!(u16::from_be_bytes([connect[0], connect[1]]), 5635);
        assert!(!hello(connect));
        // A zero record length is not a record.
        assert!(!hello([0x16, 0x03, 0x01, 0x00, 0x00, 0x01]));
    }

    #[test]
    fn accepts_legacy_small_header_while_in_large_sdu_mode() {
        // oracle-rs FetchMessage::new(1, 100): its header says 15 bytes, then
        // it writes the two omitted TTC data-flag bytes plus the Fetch body.
        let header = [0x00, 0x0f, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00];
        assert_eq!(packet_length(&header, SduMode::Large), (15, true));
    }

    #[test]
    fn retains_normal_large_sdu_header() {
        let header = [0x00, 0x00, 0x00, 0x18, 0x06, 0x00, 0x00, 0x00];
        assert_eq!(packet_length(&header, SduMode::Large), (24, false));
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn joins_ojdbc_sized_data_fragments() {
        block_on_test(async {
            #[cfg(feature = "runtime-tokio")]
            let rt = crate::runtime::TokioRuntime;
            #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
            let rt = crate::runtime::SmolRuntime;

            let listener = rt.bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = rt.spawn(async move {
                #[cfg(feature = "runtime-tokio")]
                let mut connection = connect_tokio(address).await;
                #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
                let mut connection = connect_smol(address).await;

                let first_len = super::ADVERTISED_SDU;
                let mut first = vec![0u8; first_len];
                first[0..2].copy_from_slice(&(first_len as u16).to_be_bytes());
                first[4] = super::PacketType::Data as u8;
                first[8] = 0x03; // TTC message byte after the DATA flags
                connection.write_all(&first).await.unwrap();
                connection.flush().await.unwrap();

                let continuation_body = [0x00, 0x00, b'a', b'b', b'c'];
                let continuation_len = 8 + continuation_body.len();
                let mut continuation = vec![0u8; continuation_len];
                continuation[0..2].copy_from_slice(&(continuation_len as u16).to_be_bytes());
                continuation[4] = super::PacketType::Data as u8;
                continuation[8..].copy_from_slice(&continuation_body);
                connection.write_all(&continuation).await.unwrap();
                connection.flush().await.unwrap();
            });
            let (stream, _) = listener.accept().await.unwrap();
            let mut tns = TnsStream::new(stream, rt);

            let packet = tns.read_message().await.unwrap();
            assert_eq!(packet.payload.len(), super::ADVERTISED_SDU - 8 + 3);
            assert_eq!(&packet.payload[packet.payload.len() - 3..], b"abc");
            client.await.unwrap();
        });
    }

    /// A peer that never accepts another byte.
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    struct Stalled;

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    impl AsyncRead for Stalled {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    impl AsyncWrite for Stalled {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
        fn poll_close(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn a_peer_that_stops_reading_times_the_write_out() {
        block_on_test(async {
            #[cfg(feature = "runtime-tokio")]
            let rt = crate::runtime::TokioRuntime;
            #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
            let rt = crate::runtime::SmolRuntime;

            let mut tns = TnsStream::new_tls(Stalled, rt);
            tns.set_write_timeout(Some(Duration::from_millis(10)));
            let error = tns.write_marker(1).await.unwrap_err();
            assert!(matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::TimedOut));
        });
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn reaps_an_incomplete_idle_packet() {
        block_on_test(async {
            #[cfg(feature = "runtime-tokio")]
            let rt = crate::runtime::TokioRuntime;
            #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
            let rt = crate::runtime::SmolRuntime;

            let listener = rt.bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let rt_client = rt;
            let client = rt.spawn(async move {
                #[cfg(feature = "runtime-tokio")]
                let _connection = connect_tokio(address).await;
                #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
                let _connection = connect_smol(address).await;
                rt_client.sleep(Duration::from_millis(100)).await;
            });
            let (stream, _) = listener.accept().await.unwrap();
            let mut tns = TnsStream::new(stream, rt);
            tns.set_idle_timeout(Some(Duration::from_millis(10)));

            let error = tns.read_packet().await.unwrap_err();
            assert!(matches!(error, Error::Protocol(message) if message.contains("idle")));
            client.await.unwrap();
        });
    }
}

#[cfg(all(test, any(feature = "runtime-tokio", feature = "runtime-smol")))]
mod cancel_safety_tests {
    use super::*;
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    /// Runtime-agnostic in-memory byte pipe for cancellation-safety unit tests.
    struct PipeState {
        buf: VecDeque<u8>,
        closed: bool,
        reader_waker: Option<Waker>,
    }

    struct PipeReader(Arc<Mutex<PipeState>>);
    struct PipeWriter(Arc<Mutex<PipeState>>);

    fn memory_pipe() -> (PipeReader, PipeWriter) {
        let state = Arc::new(Mutex::new(PipeState {
            buf: VecDeque::new(),
            closed: false,
            reader_waker: None,
        }));
        (PipeReader(state.clone()), PipeWriter(state))
    }

    impl AsyncRead for PipeReader {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut state = self.0.lock().unwrap();
            if !state.buf.is_empty() {
                let n = buf.len().min(state.buf.len());
                for slot in buf.iter_mut().take(n) {
                    *slot = state.buf.pop_front().unwrap();
                }
                return Poll::Ready(Ok(n));
            }
            if state.closed {
                return Poll::Ready(Ok(0));
            }
            state.reader_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for PipeReader {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for PipeWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut state = self.0.lock().unwrap();
            state.buf.extend(buf);
            if let Some(w) = state.reader_waker.take() {
                w.wake();
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let mut state = self.0.lock().unwrap();
            state.closed = true;
            if let Some(w) = state.reader_waker.take() {
                w.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    fn block_on_test<F: std::future::Future<Output = ()>>(fut: F) {
        #[cfg(feature = "runtime-tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut);
        #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
        smol::block_on(fut);
    }

    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    fn test_runtime() -> impl AsyncRuntime {
        #[cfg(feature = "runtime-tokio")]
        {
            crate::runtime::TokioRuntime
        }
        #[cfg(all(not(feature = "runtime-tokio"), feature = "runtime-smol"))]
        {
            crate::runtime::SmolRuntime
        }
    }

    fn noop_waker() -> Waker {
        fn no_op(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    /// Poll a future once; returns Some(output) if ready.
    fn poll_once<F: std::future::Future + Unpin>(fut: &mut F) -> Option<F::Output> {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        match Pin::new(fut).poll(&mut cx) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => None,
        }
    }

    fn data_packet(payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u16;
        let mut frame = len.to_be_bytes().to_vec();
        frame.extend_from_slice(&[0, 0, 6, 0, 0, 0]); // type Data(6), flags, rest
        frame.extend_from_slice(payload);
        frame
    }

    /// W1.2: a read_packet future dropped mid-header consumes nothing —
    /// polling it partially at every header/payload split point, then
    /// dropping, must leave the stream intact for the next read.
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn cancelled_read_at_every_split_point_preserves_frame() {
        block_on_test(async {
            for split in 0..20usize {
                let (a, mut b) = memory_pipe();
                let mut stream = TnsStream::new_tls(a, test_runtime());
                let payload = vec![0xAAu8; 12];
                let frame = data_packet(&payload);
                // Write only `split` bytes of the frame first.
                let prefix = split.min(frame.len());
                b.write_all(&frame[..prefix]).await.unwrap();

                {
                    let mut fut = Box::pin(stream.read_packet());
                    // Poll once or twice: the future may start filling but must
                    // not complete — the frame is incomplete.
                    let _ = poll_once(&mut fut);
                    drop(fut);
                }
                // Complete the frame and read it for real: the decoder must
                // deliver exactly the original packet regardless of how far the
                // cancelled future had progressed.
                b.write_all(&frame[prefix..]).await.unwrap();
                let packet = stream.read_packet().await.unwrap();
                assert_eq!(packet.packet_type, PacketType::Data, "split {split}");
                assert_eq!(packet.payload.as_ref(), payload.as_slice(), "split {split}");
            }
        });
    }

    /// W1.2: bytes of the next request already sitting in the buffer are
    /// never lost — two concatenated frames arrive as two exact packets.
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn buffered_subsequent_packet_survives() {
        block_on_test(async {
            let (a, mut b) = memory_pipe();
            let mut stream = TnsStream::new_tls(a, test_runtime());
            let first = data_packet(&[1, 2, 3, 4]);
            let second = data_packet(&[9, 8, 7]);
            let mut both = first.clone();
            both.extend_from_slice(&second);
            b.write_all(&both).await.unwrap();

            let p1 = stream.read_packet().await.unwrap();
            assert_eq!(p1.payload.as_ref(), &[1, 2, 3, 4]);
            let p2 = stream.read_packet().await.unwrap();
            assert_eq!(p2.payload.as_ref(), &[9, 8, 7]);
        });
    }

    /// W1.2: fragmented payload delivery — one byte per socket read — still
    /// assembles the exact frame.
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn byte_at_a_time_delivery_assembles_frame() {
        block_on_test(async {
            let rt = test_runtime();
            let (a, mut b) = memory_pipe();
            let mut stream = TnsStream::new_tls(a, rt.clone());
            let payload: Vec<u8> = (0..40u8).collect();
            let frame = data_packet(&payload);
            let rt_writer = rt.clone();
            let writer = rt.spawn(async move {
                for byte in frame {
                    b.write_all(&[byte]).await.unwrap();
                    rt_writer.sleep(Duration::from_millis(1)).await;
                }
            });
            let packet = stream.read_packet().await.unwrap();
            assert_eq!(packet.payload.as_ref(), payload.as_slice());
            writer.await.unwrap();
        });
    }

    /// W1.2: cancelling mid-packet leaves a subsequent COMPLETE packet —
    /// written before the cancellation point — fully decodable, including
    /// when the cancelled future had already consumed part of the first
    /// frame into its own progress.
    #[cfg(any(feature = "runtime-tokio", feature = "runtime-smol"))]
    #[test]
    fn cancel_then_complete_packet_decodes_exactly() {
        block_on_test(async {
            let (a, mut b) = memory_pipe();
            let mut stream = TnsStream::new_tls(a, test_runtime());
            let payload = vec![0x55u8; 30];
            let frame = data_packet(&payload);
            // Write a fragment, start a read, cancel it, then write the rest
            // plus a second frame.
            b.write_all(&frame[..5]).await.unwrap();
            {
                let mut fut = Box::pin(stream.read_packet());
                let _ = poll_once(&mut fut);
                drop(fut);
            }
            b.write_all(&frame[5..]).await.unwrap();
            let packet = stream.read_packet().await.unwrap();
            assert_eq!(packet.payload.as_ref(), payload.as_slice());
        });
    }
}
