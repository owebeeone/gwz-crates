use std::time::{Duration, Instant};

use crate::{Cancel, Failure, FailureKind};

/// What every call carries: a cancel signal and, if it has one, a deadline.
#[derive(Clone, Debug)]
pub struct CallContext {
    cancel: Cancel,
    deadline: Option<Instant>,
}

impl CallContext {
    /// A context that ends on `cancel` or at `deadline`.
    pub fn new(cancel: Cancel, deadline: Option<Instant>) -> Self {
        Self { cancel, deadline }
    }

    /// The cancel signal, for registering a callback.
    pub fn cancel(&self) -> &Cancel {
        &self.cancel
    }

    /// Fails if the call was cancelled or its deadline has passed. A call that
    /// is both counts as cancelled.
    pub fn check(&self) -> Result<(), Failure> {
        if self.cancel.is_cancelled() {
            return Err(Failure::new(
                FailureKind::Cancelled,
                "the operation was cancelled",
            ));
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(Failure::new(
                FailureKind::TimedOut,
                "the operation ran out of time",
            ));
        }
        Ok(())
    }

    /// The time left before the deadline, zero once it has passed, or `None`
    /// if there is no deadline. It does not look at the cancel signal.
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// Blocks until `time`, returning early with the failure
    /// [`check`](Self::check) gives if the call is cancelled or its deadline
    /// comes first. A deadline equal to `time` is a failure.
    pub fn wait_until(&self, time: Instant) -> Result<(), Failure> {
        let end = self.deadline.map_or(time, |deadline| deadline.min(time));
        self.cancel.sleep_until(end);
        self.check()
    }

    /// A copy that shares the cancel signal and ends no later than `deadline`.
    /// An earlier deadline already set stays.
    pub fn with_deadline(&self, deadline: Instant) -> Self {
        let deadline = self.deadline.map_or(deadline, |own| own.min(deadline));
        Self {
            cancel: self.cancel.clone(),
            deadline: Some(deadline),
        }
    }
}
