use std::convert::Infallible;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake};
use std::thread::{self, Thread};

use gwz_connect::{CallContext, Failure, FailureKind};
use tokio::runtime::{Builder, Handle};
use tokio::sync::oneshot;

use crate::places::Place;

/// The runtime of one connection, on a thread of its own. Dropping it ends both,
/// closes every socket that was opened in it and then frees the place.
pub(crate) struct Engine {
    runtime: Handle,
    _end: oneshot::Sender<Infallible>,
}

impl Engine {
    pub(crate) fn start(place: Place) -> Result<Self, Failure> {
        let failed = |error| {
            let text = "the system has no room for another connection";
            Failure::new(FailureKind::Busy, text).with_source(error)
        };
        let runtime = Builder::new_current_thread().enable_all().build();
        let runtime = runtime.map_err(failed)?;
        let (handle, (end, ended)) = (runtime.handle().clone(), oneshot::channel());
        let named = thread::Builder::new().name("gwz-ssh".into());
        let thread = named.spawn(move || {
            // Until `end` is dropped, for nothing is ever sent.
            let _ = runtime.block_on(ended);
            // Not a plain drop: that waits for a look-up of a name.
            runtime.shutdown_background();
            drop(place);
        });
        thread.map_err(failed)?;
        Ok(Self {
            runtime: handle,
            _end: end,
        })
    }

    /// Runs `work` in the runtime for as long as `context` allows.
    pub(crate) fn run<T>(
        &self,
        context: &CallContext,
        work: impl Future<Output = T>,
    ) -> Result<T, Failure> {
        let _inside = self.runtime.enter();
        within(context, work)
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `work` on this thread for as long as `context` allows, and then drops it.
/// It has no timer of its own, so that nothing but this thread can be late.
pub(crate) fn within<T>(
    context: &CallContext,
    work: impl Future<Output = T>,
) -> Result<T, Failure> {
    context.check()?;
    let unpark = Arc::new(Unpark(thread::current()));
    let cancelled = Arc::clone(&unpark);
    let _guard = context.cancel().on_cancel(move || cancelled.wake());
    let waker = unpark.into();
    let mut work = pin!(work);
    loop {
        if let Poll::Ready(result) = work.as_mut().poll(&mut Context::from_waker(&waker)) {
            return Ok(result);
        }
        context.check()?;
        match context.remaining() {
            Some(left) => thread::park_timeout(left),
            None => thread::park(),
        }
    }
}
