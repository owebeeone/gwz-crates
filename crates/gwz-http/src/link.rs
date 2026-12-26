//! One connection, which the thread that uses it drives.

use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use gwz_connect::{CallContext, Failure, Stall, within};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::body::Body;
use crate::dial::LATE;
use crate::session::Signed;

/// A socket, or the encryption on one.
pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// The most that is read before the thread looks at its context again: a server that
/// never pauses would else keep it reading.
const AT_ONCE: usize = 256 * 1024;
/// How long what has arrived between two requests may take to be taken in.
const SETTLE: Duration = Duration::from_millis(100);

/// Tells when bytes move, and counts those that arrive.
pub(crate) struct Watched {
    pub(crate) inner: Box<dyn Stream>,
    pub(crate) stall: Arc<Stall>,
    pub(crate) heard: Arc<AtomicU64>,
    /// What was read since the socket last had nothing.
    pub(crate) taken: usize,
    /// Set when a write has failed. The server may have answered before it closed, so
    /// the failure is left for the reading side to find. `None` passes a failure on, as
    /// the layer below the encryption does.
    pub(crate) deaf: Option<Arc<AtomicBool>>,
}

impl Watched {
    fn is_deaf(&self) -> bool {
        let deaf = self.deaf.as_ref();
        deaf.is_some_and(|deaf| deaf.load(Ordering::Relaxed))
    }

    /// Whether this layer keeps a failed write to itself, which it then notes.
    fn go_deaf(&self) -> bool {
        let deaf = self.deaf.as_ref();
        deaf.inspect(|deaf| deaf.store(true, Ordering::Relaxed))
            .is_some()
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.taken >= AT_ONCE {
            self.taken = 0;
            task.waker().wake_by_ref();
            return Poll::Pending;
        }
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(task, buffer);
        let came = buffer.filled().len() - before;
        self.taken = match polled.is_pending() {
            true => 0,
            false => self.taken + came,
        };
        if came > 0 {
            self.heard.fetch_add(came as u64, Ordering::Relaxed);
            self.stall.moved();
        }
        polled
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_deaf() {
            return Poll::Pending;
        }
        let polled = Pin::new(&mut self.inner).poll_write(task, data);
        match polled {
            Poll::Ready(Ok(1..)) => self.stall.moved(),
            Poll::Ready(Err(_)) if self.go_deaf() => return Poll::Pending,
            _ => {}
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_deaf() {
            return Poll::Pending;
        }
        let polled = Pin::new(&mut self.inner).poll_flush(task);
        if matches!(polled, Poll::Ready(Err(_))) && self.go_deaf() {
            return Poll::Pending;
        }
        polled
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(task)
    }
}

/// What reads from the socket and writes to it, for the requests of one sender.
pub(crate) type Link = Option<http1::Connection<TokioIo<Watched>, Body>>;

/// A connection that is ready for requests. Dropping it closes the socket.
pub(crate) struct Conn {
    pub(crate) sender: http1::SendRequest<Body>,
    /// `None` once the connection has ended.
    pub(crate) link: Link,
    /// A second handle of the socket, to look at it between two exchanges.
    pub(crate) look: std::net::TcpStream,
    pub(crate) stall: Arc<Stall>,
    /// How many bytes of answers have arrived.
    pub(crate) heard: Arc<AtomicU64>,
    /// Set when a write on it has failed.
    pub(crate) deaf: Arc<AtomicBool>,
    /// The server's certificate, if the connection is encrypted.
    pub(crate) certificate: Option<CertificateDer<'static>>,
    pub(crate) signed: Signed,
    /// How long connecting took.
    pub(crate) connecting: Duration,
}

impl Conn {
    /// Whether another request can be sent on it now: the last exchange is over, and
    /// nothing has arrived that ends the connection. What has arrived is taken in
    /// first, as the tickets that TLS 1.3 sends after the handshake.
    pub(crate) fn usable(&mut self, context: &CallContext) -> Result<bool, Failure> {
        let Self {
            sender, link, look, ..
        } = self;
        let settled = std::future::poll_fn(|task| match sender.poll_ready(task) {
            Poll::Ready(Ok(())) if quiet(look) => Poll::Ready(true),
            Poll::Ready(Err(_)) => Poll::Ready(false),
            _ => Poll::Pending,
        });
        let stall = Stall::new(Some(SETTLE), LATE);
        match drive(link, context, &stall, settled) {
            Ok(usable) => Ok(usable),
            Err(_) => context.check().map(|()| false),
        }
    }

    /// Whether the connection has not ended.
    pub(crate) fn open(&self) -> bool {
        let heard = !self.deaf.load(Ordering::Relaxed);
        heard && self.link.is_some() && !self.sender.is_closed()
    }
}

/// Whether nothing waits to be read on the socket, its end included.
fn quiet(socket: &std::net::TcpStream) -> bool {
    let looked = socket.peek(&mut [0]);
    matches!(looked, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
}

/// Runs `step` on this thread and the connection with it, which `step` waits for, for
/// as long as `context` and `stall` allow.
pub(crate) fn drive<T>(
    link: &mut Link,
    context: &CallContext,
    stall: &Stall,
    step: impl Future<Output = T>,
) -> Result<T, Failure> {
    let mut step = pin!(step);
    let both = std::future::poll_fn(|task| {
        if let Some(connection) = link
            && Pin::new(connection).poll(task).is_ready()
        {
            // Why it ended is for `step` to find out.
            *link = None;
        }
        step.as_mut().poll(task)
    });
    within(context, stall, both)
}
