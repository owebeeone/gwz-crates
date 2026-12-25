use std::convert::Infallible;
use std::io;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError, Weak, mpsc};
use std::task::{Context, Poll, Wake};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Failure, FailureKind};
use gwz_pool::Place;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::oneshot;

/// Waits for all sockets of a pool, on one thread, and tells the engine of each. Such a
/// thing takes up to three open files, of which a system may allow no more than 256.
/// So there is one for all, for as long as there is a connection.
pub(crate) struct Reactor(Option<Runtime>);

impl Reactor {
    /// The one that `kept` is, or a new one.
    pub(crate) fn shared(kept: &Mutex<Weak<Self>>) -> Result<Arc<Self>, Failure> {
        let mut kept = kept.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(reactor) = kept.upgrade() {
            return Ok(reactor);
        }
        let mut builder = Builder::new_multi_thread();
        let builder = builder.worker_threads(1).thread_name("gwz-ssh");
        let runtime = builder.enable_all().build().map_err(no_room)?;
        let reactor = Arc::new(Self(Some(runtime)));
        *kept = Arc::downgrade(&reactor);
        Ok(reactor)
    }
}

impl Drop for Reactor {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            // Not a plain drop: that waits for a look-up of a name.
            runtime.shutdown_background();
        }
    }
}

fn no_room(error: io::Error) -> Failure {
    let text = "the system has no room for another connection";
    Failure::new(FailureKind::Busy, text).with_source(error)
}

/// The runtime of one connection, on a thread of its own. Dropping it ends both and
/// closes every socket that is used in it.
pub(crate) struct Engine {
    pub(crate) runtime: Handle,
    /// Where sockets are opened.
    sockets: Handle,
    end: oneshot::Sender<Place>,
}

/// Tells when an engine has ended.
pub(crate) struct Over(mpsc::Receiver<Infallible>);

impl Over {
    /// Waits for the end, which takes a moment after the engine was dropped. No longer
    /// than a call may take to return, in case the machine is that slow.
    pub(crate) fn wait(self) {
        let _ = self.0.recv_timeout(Duration::from_millis(100));
    }
}

impl Engine {
    pub(crate) fn start(reactor: Arc<Reactor>) -> Result<(Self, Over), Failure> {
        // Without input and output of its own it opens no file.
        let runtime = Builder::new_current_thread().enable_time().build();
        let runtime = runtime.map_err(no_room)?;
        let (handle, (end, ended)) = (runtime.handle().clone(), oneshot::channel());
        let sockets = reactor.0.as_ref().expect("until it is dropped");
        let sockets = sockets.handle().clone();
        let (last, over) = mpsc::channel();
        let named = thread::Builder::new().name("gwz-ssh".into());
        let thread = named.spawn(move || {
            // Until `end` is used or dropped.
            let place = runtime.block_on(ended);
            runtime.shutdown_background();
            drop((reactor, place, last));
        });
        thread.map_err(no_room)?;
        let engine = Self {
            runtime: handle,
            sockets,
            end,
        };
        Ok((engine, Over(over)))
    }

    /// Ends it, and then gives the place back. Nobody waits for that.
    pub(crate) fn end(self, place: Place) {
        // Without the thread the place comes back, and is free too.
        drop(self.end.send(place));
    }

    /// Runs `work`, which may open sockets, for as long as `context` and `stall` allow.
    pub(crate) fn run<T>(
        &self,
        context: &CallContext,
        stall: &Stall,
        work: impl Future<Output = T>,
    ) -> Result<T, Failure> {
        let _inside = self.sockets.enter();
        within(context, stall, work)
    }
}

/// How long whoever has to do something next may take, and what to say if he takes
/// longer. It runs only within a call. So the time that the caller spends between two
/// calls is nobody's fault here.
pub(crate) struct Stall(Mutex<Turn>);

struct Turn {
    limit: Option<Duration>,
    late: &'static str,
    /// `None` without a limit.
    end: Option<Instant>,
}

impl Stall {
    pub(crate) fn new(limit: Option<Duration>, late: &'static str) -> Self {
        let end = None;
        let stall = Self(Mutex::new(Turn { limit, late, end }));
        stall.moved();
        stall
    }

    fn change(&self, change: impl FnOnce(&mut Turn)) {
        let mut turn = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut turn);
        turn.end = turn
            .limit
            .and_then(|limit| Instant::now().checked_add(limit));
    }

    /// It is somebody else's turn.
    pub(crate) fn turn(&self, limit: Option<Duration>, late: &'static str) {
        self.change(|turn| (turn.limit, turn.late) = (limit, late));
    }

    /// Something was done: the time begins again.
    pub(crate) fn moved(&self) {
        self.change(|_| ());
    }

    /// The time that is left, or the failure.
    fn left(&self) -> Result<Option<Duration>, Failure> {
        let turn = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let left = turn
            .end
            .map(|end| end.saturating_duration_since(Instant::now()));
        match left {
            Some(Duration::ZERO) => Err(Failure::new(FailureKind::TimedOut, turn.late)),
            left => Ok(left),
        }
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `work` on this thread for as long as `context` and `stall` allow, and then drops it.
/// It has no timer of its own, so that nothing but this thread can be late.
pub(crate) fn within<T>(
    context: &CallContext,
    stall: &Stall,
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
        match [context.remaining(), stall.left()?]
            .into_iter()
            .flatten()
            .min()
        {
            Some(left) => thread::park_timeout(left),
            None => thread::park(),
        }
    }
}
