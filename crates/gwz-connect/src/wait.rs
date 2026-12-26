use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use crate::{CallContext, Failure, FailureKind};

/// How long whoever has to do something next may take, and what to say if he takes
/// longer. It runs only within a call. So the time that the caller spends between two
/// calls is nobody's fault here.
pub struct Stall(Mutex<Turn>);

struct Turn {
    limit: Option<Duration>,
    late: &'static str,
    /// `None` without a limit.
    end: Option<Instant>,
}

impl Stall {
    /// A limit of `limit` on silence, or none, and the text of the failure when it passes.
    /// The time begins now.
    pub fn new(limit: Option<Duration>, late: &'static str) -> Self {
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
    pub fn turn(&self, limit: Option<Duration>, late: &'static str) {
        self.change(|turn| (turn.limit, turn.late) = (limit, late));
    }

    /// Something was done: the time begins again.
    pub fn moved(&self) {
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
///
/// This needs no runtime: it polls the future and parks the thread until the future, a
/// cancel or the end of a limit wakes it. A future that needs a runtime, as for its
/// sockets, needs that runtime to be there and to be driven by a thread of its own.
/// What moves the [`Stall`] on another thread takes effect when the thread next wakes,
/// at the latest at the end that was in force before.
pub fn within<T>(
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
