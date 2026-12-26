//! The body of a request: held whole, or fed part by part while the caller writes.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use hyper::body::{Body as HttpBody, Frame, SizeHint};

#[derive(Default)]
struct Fed {
    /// What the connection has not taken.
    part: Option<Bytes>,
    done: bool,
    /// The connection wants nothing more of this body.
    gone: bool,
    waker: Option<Waker>,
}

/// The caller's side of a fed body. A request is complete only when [`end`](Self::end)
/// is called: a connection that is dropped before never ends it.
#[derive(Clone, Default)]
pub(crate) struct Feed(Arc<Mutex<Fed>>);

impl Feed {
    fn fed(&self) -> MutexGuard<'_, Fed> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn change(&self, change: impl FnOnce(&mut Fed)) {
        let mut fed = self.fed();
        change(&mut fed);
        if let Some(waker) = fed.waker.take() {
            waker.wake();
        }
    }

    /// Gives the next part. The one before must have been taken.
    pub(crate) fn put(&self, part: Bytes) {
        self.change(|fed| fed.part = Some(part));
    }

    pub(crate) fn end(&self) {
        self.change(|fed| fed.done = true);
    }

    pub(crate) fn taken(&self) -> bool {
        self.fed().part.is_none()
    }

    pub(crate) fn gone(&self) -> bool {
        self.fed().gone
    }
}

/// The connection's side of a fed body.
pub(crate) struct Taking(pub(crate) Feed);

impl Drop for Taking {
    fn drop(&mut self) {
        self.0.fed().gone = true;
    }
}

pub(crate) enum Body {
    /// Sent with its length.
    Whole(Bytes),
    /// Sent in chunks.
    Fed(Taking),
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match &mut *self {
            Self::Whole(data) => {
                let data = std::mem::take(data);
                Poll::Ready((!data.is_empty()).then(|| Ok(Frame::data(data))))
            }
            Self::Fed(Taking(feed)) => {
                let mut fed = feed.fed();
                match fed.part.take() {
                    Some(part) => Poll::Ready(Some(Ok(Frame::data(part)))),
                    None if fed.done => Poll::Ready(None),
                    None => {
                        fed.waker = Some(task.waker().clone());
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Whole(data) => data.is_empty(),
            Self::Fed(Taking(feed)) => {
                let fed = feed.fed();
                fed.done && fed.part.is_none()
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Whole(data) => SizeHint::with_exact(data.len() as u64),
            Self::Fed(_) => SizeHint::new(),
        }
    }
}
