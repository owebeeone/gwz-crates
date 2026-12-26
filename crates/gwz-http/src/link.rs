//! One connection, which the thread that uses it drives.

use std::convert::Infallible;
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use gwz_connect::{CallContext, Failure, Stall, within};
use hyper::body::{Body, Frame, SizeHint};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::dial::LATE;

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
        let polled = Pin::new(&mut self.inner).poll_write(task, data);
        if matches!(polled, Poll::Ready(Ok(1..))) {
            self.stall.moved();
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(task)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(task)
    }
}

/// The body of a request, which is held whole.
pub(crate) struct Whole(pub(crate) Bytes);

impl Body for Whole {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let data = std::mem::take(&mut self.0);
        Poll::Ready((!data.is_empty()).then(|| Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.len() as u64)
    }
}

/// What reads from the socket and writes to it, for the requests of one sender.
pub(crate) type Link = Option<http1::Connection<TokioIo<Watched>, Whole>>;

/// A connection that is ready for requests. Dropping it closes the socket.
pub(crate) struct Conn {
    pub(crate) sender: http1::SendRequest<Whole>,
    /// `None` once the connection has ended.
    pub(crate) link: Link,
    /// A second handle of the socket, to look at it between two exchanges.
    pub(crate) look: std::net::TcpStream,
    pub(crate) stall: Arc<Stall>,
    /// How many bytes of answers have arrived.
    pub(crate) heard: Arc<AtomicU64>,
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
        self.link.is_some() && !self.sender.is_closed()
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
