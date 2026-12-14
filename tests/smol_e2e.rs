#![cfg(feature = "runtime-smol")]

//! End-to-end integration tests for `tnswire` running on [`SmolRuntime`]
//! with zero Tokio usage.

use std::sync::Arc;
use std::time::Duration;

use futures_util::io::{AsyncReadExt, AsyncWriteExt};
use tnswire::backend::{LoginContext, OracleBackendFactory};
use tnswire::contract::{BackendSession, CancelToken, Reply, Request};
use tnswire::credentials::Credentials;
use tnswire::error::Result;
use tnswire::runtime::{AsyncJoinHandle, AsyncRuntime, SmolRuntime};
use tnswire::server::{Server, ServerConfig, serve_with_runtime};
use tnswire::tns::PacketType;

struct NoopSession;

#[async_trait::async_trait]
impl BackendSession for NoopSession {
    async fn execute(&self, _request: Request<'_>) -> Result<Reply> {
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

struct NoopFactory;

#[async_trait::async_trait]
impl OracleBackendFactory for NoopFactory {
    async fn open_typed_session(&self, _login: LoginContext) -> Result<Arc<dyn BackendSession>> {
        Ok(Arc::new(NoopSession))
    }
}

fn build_connect_packet(descriptor: &str) -> Vec<u8> {
    let body_offset: u16 = 58;
    let total_len = body_offset as usize + descriptor.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0..2].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4] = PacketType::Connect as u8;
    // desired version = 319, min = 300
    pkt[8..10].copy_from_slice(&319u16.to_be_bytes());
    pkt[10..12].copy_from_slice(&300u16.to_be_bytes());
    // connect data len & offset (24..28 in packet)
    pkt[24..26].copy_from_slice(&(descriptor.len() as u16).to_be_bytes());
    pkt[26..28].copy_from_slice(&(body_offset - 8).to_be_bytes());
    pkt[body_offset as usize..].copy_from_slice(descriptor.as_bytes());
    pkt
}

fn test_config() -> ServerConfig {
    let mut creds = Credentials::default();
    creds.insert("scott", "tiger");
    ServerConfig {
        listen_addr: "127.0.0.1:0".into(),
        credentials: Arc::new(creds),
        ..Default::default()
    }
}

#[test]
fn smol_serve_with_runtime_accepts_tns_connect_and_shuts_down() {
    smol::block_on(async {
        let handle = serve_with_runtime(SmolRuntime, test_config(), Arc::new(NoopFactory))
            .await
            .expect("smol server starts");
        let addr = handle.local_addr();

        let mut client = smol::net::TcpStream::connect(addr)
            .await
            .expect("connect to smol listener");
        let connect = build_connect_packet("(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)))");
        client.write_all(&connect).await.unwrap();
        client.flush().await.unwrap();

        let mut header = [0u8; 8];
        client.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[0], header[1]]) as usize;
        assert_eq!(header[4], PacketType::Accept as u8, "expected TNS ACCEPT");
        let mut payload = vec![0u8; len - 8];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 319);

        handle.stop_accepting().await.unwrap();
        smol::Timer::after(Duration::from_millis(50)).await;
        assert!(
            smol::net::TcpStream::connect(addr).await.is_err(),
            "new connections refused after stop_accepting"
        );

        drop(client);
        let report = handle.shutdown(Duration::from_millis(500)).await.unwrap();
        assert_eq!(report.accepted, 1, "{report}");
        assert_eq!(report.timed_out, 0, "{report}");
    });
}

#[test]
fn smol_slow_drip_handshake_is_reaped() {
    smol::block_on(async {
        let mut config = test_config();
        config.handshake_timeout = Duration::from_millis(200);
        config.idle_timeout = Some(Duration::from_secs(60));
        let handle = serve_with_runtime(SmolRuntime, config, Arc::new(NoopFactory))
            .await
            .unwrap();
        let addr = handle.local_addr();

        let mut raw = smol::net::TcpStream::connect(addr).await.unwrap();
        let mut closed = false;
        for _ in 0..20 {
            if raw.write_all(&[0x00]).await.is_err() {
                closed = true;
                break;
            }
            smol::Timer::after(Duration::from_millis(60)).await;
        }
        assert!(closed, "smol server must close slow-drip handshake");
        let report = handle.shutdown(Duration::from_millis(500)).await.unwrap();
        assert_eq!(report.timed_out, 0, "{report}");
    });
}

#[test]
fn smol_capacity_limit_enforced() {
    smol::block_on(async {
        let mut config = test_config();
        config.max_sessions = Some(1);
        let handle = serve_with_runtime(SmolRuntime, config, Arc::new(NoopFactory))
            .await
            .unwrap();
        let addr = handle.local_addr();

        let mut first = smol::net::TcpStream::connect(addr).await.unwrap();
        let connect = build_connect_packet("(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)))");
        first.write_all(&connect).await.unwrap();
        let mut header = [0u8; 8];
        first.read_exact(&mut header).await.unwrap();
        assert_eq!(header[4], PacketType::Accept as u8);

        // Second connection should be immediately dropped by the supervisor.
        let mut second = smol::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1];
        let read_res = second.read(&mut buf).await;
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "second connection over capacity must see EOF or reset: {read_res:?}"
        );

        let report = handle.shutdown(Duration::from_millis(500)).await.unwrap();
        assert_eq!(report.accepted, 1, "{report}");
        assert_eq!(report.timed_out, 0, "{report}");
    });
}

#[test]
fn smol_serve_until_and_spawn_blocking_and_abort() {
    smol::block_on(async {
        let blocked = SmolRuntime.spawn_blocking(|| 21 * 2).await.unwrap();
        assert_eq!(blocked, 42);

        let mut pending = SmolRuntime.spawn(std::future::pending::<()>());
        pending.abort();
        let aborted = pending.await.unwrap_err();
        assert!(aborted.is_cancelled());

        let token = CancelToken::new();
        token.arm();
        let t2 = token.clone();
        let waiter = SmolRuntime.spawn(async move {
            t2.cancelled().await;
        });
        SmolRuntime.sleep(Duration::from_millis(20)).await;
        token.cancel();
        waiter.await.unwrap();

        let report = Server::new(test_config(), Arc::new(NoopFactory))
            .serve_until(SmolRuntime, async {
                SmolRuntime.sleep(Duration::from_millis(30)).await;
            })
            .await
            .unwrap();
        assert_eq!(report.accepted, 0);
        assert_eq!(report.timed_out, 0);
    });
}
