use std::time::Instant;

use gwz_connect::{CallContext, Cancel};

/// Where a [`Pool`](crate::Pool) gets the time from.
pub trait Clock: Send + Sync + 'static {
    /// The time now.
    fn now(&self) -> Instant;

    /// Blocks until `wake` is cancelled or `now` reaches `until`. It may return
    /// earlier.
    fn sleep(&self, until: Instant, wake: &Cancel);
}

/// The time of this machine.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, until: Instant, wake: &Cancel) {
        // Which of the two ended the wait is for the caller to look at.
        drop(CallContext::new(wake.clone(), None).wait_until(until));
    }
}
