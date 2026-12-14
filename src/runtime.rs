//! Runtime-agnostic async abstraction and adapters (`tokio` and `smol`).
//!
//! `tnswire` isolates all runtime-specific I/O, task spawning, timers, and
//! blocking offload behind [`AsyncRuntime`] and [`AsyncTcpListener`]. The default
//! feature set enables [`TokioRuntime`] (`runtime-tokio`); enable `runtime-smol`
//! for [`SmolRuntime`].

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use futures_io::{AsyncRead, AsyncWrite};

/// Error returned when joining a spawned task fails (panic or cancellation).
#[derive(Debug, Clone)]
pub struct TaskJoinError {
    message: String,
    cancelled: bool,
}

impl TaskJoinError {
    /// Create a new join error.
    pub fn new(message: impl Into<String>, cancelled: bool) -> Self {
        Self {
            message: message.into(),
            cancelled,
        }
    }

    /// Returns `true` if the task failed because it was cancelled/aborted.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }
}

impl std::fmt::Display for TaskJoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TaskJoinError {}

/// Join handle for a task spawned via [`AsyncRuntime`].
pub trait AsyncJoinHandle<T>:
    Future<Output = std::result::Result<T, TaskJoinError>> + Unpin + Send + 'static
{
    /// Request cancellation/abortion of the underlying task.
    fn abort(&mut self);
}

/// Runtime-neutral TCP listener bound to a local socket address.
pub trait AsyncTcpListener: Send + Sync + 'static {
    /// Byte stream yielded by [`accept`](AsyncTcpListener::accept).
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Accept the next incoming TCP connection.
    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send + '_;

    /// Return the local socket address this listener is bound to.
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

/// Abstraction over an async runtime's TCP, task spawning, timer, and blocking
/// primitives.
pub trait AsyncRuntime: Clone + Send + Sync + 'static {
    /// Plain TCP byte stream produced by [`Listener`](AsyncRuntime::Listener).
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// TCP listener produced by [`bind`](AsyncRuntime::bind).
    type Listener: AsyncTcpListener<Stream = Self::Stream>;
    /// Join handle returned by [`spawn`](AsyncRuntime::spawn) and
    /// [`spawn_blocking`](AsyncRuntime::spawn_blocking).
    type JoinHandle<T: Send + 'static>: AsyncJoinHandle<T>;

    /// Bind a TCP listener to `addr`.
    fn bind<'a>(
        &'a self,
        addr: &'a str,
    ) -> impl Future<Output = io::Result<Self::Listener>> + Send + 'a;

    /// Spawn a future onto the runtime.
    fn spawn<F>(&self, future: F) -> Self::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static;

    /// Sleep for `duration`.
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static;

    /// Run a blocking closure on the runtime's blocking pool.
    fn spawn_blocking<F, R>(&self, f: F) -> Self::JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static;

    /// Configure TCP keepalive on an accepted plain stream.
    fn set_keepalive(&self, stream: &Self::Stream, keepalive: bool) -> io::Result<()> {
        let _ = (stream, keepalive);
        Ok(())
    }

    /// Best-effort TCP out-of-band (`MSG_OOB`) byte on an accepted plain stream.
    fn send_out_of_band(&self, stream: &Self::Stream, byte: u8) -> io::Result<usize> {
        let _ = (stream, byte);
        Ok(0)
    }
}

/// Tokio runtime adapter (`runtime-tokio` feature).
#[cfg(feature = "runtime-tokio")]
pub mod tokio_adapter {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pin_project_lite::pin_project! {
        /// `futures_io` compatibility wrapper around [`tokio::net::TcpStream`].
        pub struct TokioTcpStream {
            #[pin]
            inner: tokio::net::TcpStream,
        }
    }

    impl TokioTcpStream {
        /// Wrap a [`tokio::net::TcpStream`].
        pub fn new(inner: tokio::net::TcpStream) -> Self {
            Self { inner }
        }

        /// Borrow the underlying [`tokio::net::TcpStream`].
        pub fn get_ref(&self) -> &tokio::net::TcpStream {
            &self.inner
        }

        /// Unwrap the underlying [`tokio::net::TcpStream`].
        pub fn into_inner(self) -> tokio::net::TcpStream {
            self.inner
        }
    }

    impl From<tokio::net::TcpStream> for TokioTcpStream {
        fn from(inner: tokio::net::TcpStream) -> Self {
            Self::new(inner)
        }
    }

    impl AsyncRead for TokioTcpStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut read_buf = tokio::io::ReadBuf::new(buf);
            match tokio::io::AsyncRead::poll_read(self.project().inner, cx, &mut read_buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl AsyncWrite for TokioTcpStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            tokio::io::AsyncWrite::poll_write(self.project().inner, cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            tokio::io::AsyncWrite::poll_flush(self.project().inner, cx)
        }

        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            tokio::io::AsyncWrite::poll_shutdown(self.project().inner, cx)
        }
    }

    /// Wrapper around [`tokio::net::TcpListener`] implementing [`AsyncTcpListener`].
    pub struct TokioTcpListener {
        inner: tokio::net::TcpListener,
    }

    impl TokioTcpListener {
        /// Wrap a [`tokio::net::TcpListener`].
        pub fn new(inner: tokio::net::TcpListener) -> Self {
            Self { inner }
        }

        /// Borrow the underlying [`tokio::net::TcpListener`].
        pub fn get_ref(&self) -> &tokio::net::TcpListener {
            &self.inner
        }

        /// Unwrap the underlying [`tokio::net::TcpListener`].
        pub fn into_inner(self) -> tokio::net::TcpListener {
            self.inner
        }
    }

    impl From<tokio::net::TcpListener> for TokioTcpListener {
        fn from(inner: tokio::net::TcpListener) -> Self {
            Self::new(inner)
        }
    }

    impl AsyncTcpListener for TokioTcpListener {
        type Stream = TokioTcpStream;

        async fn accept(&self) -> io::Result<(Self::Stream, SocketAddr)> {
            let (stream, addr) = self.inner.accept().await?;
            Ok((TokioTcpStream::new(stream), addr))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.inner.local_addr()
        }
    }

    /// Join handle wrapping [`tokio::task::JoinHandle`].
    pub struct TokioJoinHandle<T> {
        inner: tokio::task::JoinHandle<T>,
    }

    impl<T: Send + 'static> Future for TokioJoinHandle<T> {
        type Output = std::result::Result<T, TaskJoinError>;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            match Pin::new(&mut self.inner).poll(cx) {
                Poll::Ready(Ok(val)) => Poll::Ready(Ok(val)),
                Poll::Ready(Err(err)) => {
                    let cancelled = err.is_cancelled();
                    Poll::Ready(Err(TaskJoinError::new(err.to_string(), cancelled)))
                }
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl<T: Send + 'static> AsyncJoinHandle<T> for TokioJoinHandle<T> {
        fn abort(&mut self) {
            self.inner.abort();
        }
    }

    /// [`AsyncRuntime`] backed by `tokio`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct TokioRuntime;

    impl AsyncRuntime for TokioRuntime {
        type Stream = TokioTcpStream;
        type Listener = TokioTcpListener;
        type JoinHandle<T: Send + 'static> = TokioJoinHandle<T>;

        #[allow(clippy::manual_async_fn)]
        fn bind<'a>(
            &'a self,
            addr: &'a str,
        ) -> impl Future<Output = io::Result<Self::Listener>> + Send + 'a {
            async move {
                let listener = tokio::net::TcpListener::bind(addr).await?;
                Ok(TokioTcpListener::new(listener))
            }
        }

        fn spawn<F>(&self, future: F) -> Self::JoinHandle<F::Output>
        where
            F: Future + Send + 'static,
            F::Output: Send + 'static,
        {
            TokioJoinHandle {
                inner: tokio::spawn(future),
            }
        }

        #[allow(clippy::manual_async_fn)]
        fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static {
            tokio::time::sleep(duration)
        }

        fn spawn_blocking<F, R>(&self, f: F) -> Self::JoinHandle<R>
        where
            F: FnOnce() -> R + Send + 'static,
            R: Send + 'static,
        {
            TokioJoinHandle {
                inner: tokio::task::spawn_blocking(f),
            }
        }

        fn set_keepalive(&self, stream: &Self::Stream, keepalive: bool) -> io::Result<()> {
            socket2::SockRef::from(stream.get_ref()).set_keepalive(keepalive)
        }

        fn send_out_of_band(&self, stream: &Self::Stream, byte: u8) -> io::Result<usize> {
            socket2::SockRef::from(stream.get_ref()).send_out_of_band(&[byte])
        }
    }
}

#[cfg(feature = "runtime-tokio")]
pub use tokio_adapter::{TokioJoinHandle, TokioRuntime, TokioTcpListener, TokioTcpStream};

/// Smol runtime adapter (`runtime-smol` feature).
#[cfg(feature = "runtime-smol")]
pub mod smol_adapter {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures_util::FutureExt;

    /// Wrapper around [`smol::net::TcpListener`] implementing [`AsyncTcpListener`].
    pub struct SmolTcpListener {
        inner: smol::net::TcpListener,
    }

    impl SmolTcpListener {
        /// Wrap a [`smol::net::TcpListener`].
        pub fn new(inner: smol::net::TcpListener) -> Self {
            Self { inner }
        }

        /// Borrow the underlying [`smol::net::TcpListener`].
        pub fn get_ref(&self) -> &smol::net::TcpListener {
            &self.inner
        }

        /// Unwrap the underlying [`smol::net::TcpListener`].
        pub fn into_inner(self) -> smol::net::TcpListener {
            self.inner
        }
    }

    impl From<smol::net::TcpListener> for SmolTcpListener {
        fn from(inner: smol::net::TcpListener) -> Self {
            Self::new(inner)
        }
    }

    impl AsyncTcpListener for SmolTcpListener {
        type Stream = smol::net::TcpStream;

        async fn accept(&self) -> io::Result<(Self::Stream, SocketAddr)> {
            self.inner.accept().await
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.inner.local_addr()
        }
    }

    /// Join handle wrapping [`smol::Task`].
    pub struct SmolJoinHandle<T> {
        task: Option<smol::Task<std::result::Result<T, Box<dyn std::any::Any + Send>>>>,
        cancelled: bool,
    }

    impl<T: Send + 'static> Future for SmolJoinHandle<T> {
        type Output = std::result::Result<T, TaskJoinError>;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            if self.cancelled {
                return Poll::Ready(Err(TaskJoinError::new("task was cancelled", true)));
            }
            let Some(task) = self.task.as_mut() else {
                return Poll::Ready(Err(TaskJoinError::new(
                    "task handle polled after completion",
                    false,
                )));
            };
            match Pin::new(task).poll(cx) {
                Poll::Ready(Ok(val)) => {
                    self.task = None;
                    Poll::Ready(Ok(val))
                }
                Poll::Ready(Err(_panic)) => {
                    self.task = None;
                    Poll::Ready(Err(TaskJoinError::new("spawned task panicked", false)))
                }
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl<T: Send + 'static> AsyncJoinHandle<T> for SmolJoinHandle<T> {
        fn abort(&mut self) {
            self.task = None;
            self.cancelled = true;
        }
    }

    /// [`AsyncRuntime`] backed by `smol`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct SmolRuntime;

    impl AsyncRuntime for SmolRuntime {
        type Stream = smol::net::TcpStream;
        type Listener = SmolTcpListener;
        type JoinHandle<T: Send + 'static> = SmolJoinHandle<T>;

        #[allow(clippy::manual_async_fn)]
        fn bind<'a>(
            &'a self,
            addr: &'a str,
        ) -> impl Future<Output = io::Result<Self::Listener>> + Send + 'a {
            async move {
                let listener = smol::net::TcpListener::bind(addr).await?;
                Ok(SmolTcpListener::new(listener))
            }
        }

        fn spawn<F>(&self, future: F) -> Self::JoinHandle<F::Output>
        where
            F: Future + Send + 'static,
            F::Output: Send + 'static,
        {
            let task = smol::spawn(std::panic::AssertUnwindSafe(future).catch_unwind());
            SmolJoinHandle {
                task: Some(task),
                cancelled: false,
            }
        }

        #[allow(clippy::manual_async_fn)]
        fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static {
            async move {
                smol::Timer::after(duration).await;
            }
        }

        fn spawn_blocking<F, R>(&self, f: F) -> Self::JoinHandle<R>
        where
            F: FnOnce() -> R + Send + 'static,
            R: Send + 'static,
        {
            let task =
                smol::unblock(move || std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
            SmolJoinHandle {
                task: Some(task),
                cancelled: false,
            }
        }

        fn set_keepalive(&self, stream: &Self::Stream, keepalive: bool) -> io::Result<()> {
            #[cfg(any(unix, windows))]
            {
                socket2::SockRef::from(stream).set_keepalive(keepalive)
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (stream, keepalive);
                Ok(())
            }
        }

        fn send_out_of_band(&self, stream: &Self::Stream, byte: u8) -> io::Result<usize> {
            #[cfg(any(unix, windows))]
            {
                socket2::SockRef::from(stream).send_out_of_band(&[byte])
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (stream, byte);
                Ok(0)
            }
        }
    }
}

#[cfg(feature = "runtime-smol")]
pub use smol_adapter::{SmolJoinHandle, SmolRuntime, SmolTcpListener};
