use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Failure, FailureKind, Report};

use crate::book::{Book, Grant};
use crate::lease::Home;
use crate::{Clock, Key, Lease, Opener, Place, Rules};

/// How long a wait without an end sleeps at a time.
const LONG: Duration = Duration::from_secs(3600);

/// Connections that are lent, one borrower at a time, and kept in between.
///
/// Dropping the pool closes what is idle, and everything that is lent when it
/// comes back.
pub struct Pool<O: Opener> {
    shared: Arc<Shared<O>>,
}

pub(crate) struct Shared<O: Opener> {
    pub(crate) opener: O,
    clock: Box<dyn Clock>,
    /// Never held while anything is opened, closed or woken.
    book: Mutex<Book<O::Connection>>,
}

impl<O: Opener> Shared<O> {
    fn lock(&self) -> MutexGuard<'_, Book<O::Connection>> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes one change and carries out what follows from it.
    pub(crate) fn change<T>(
        self: &Arc<Self>,
        change: impl FnOnce(&mut Book<O::Connection>, Instant) -> T,
    ) -> T {
        let mut book = self.lock();
        let now = self.clock.now();
        let result = change(&mut book, now);
        let effects = book.settle(now);
        drop(book);
        // First of all, so that no panic in what follows loses a place.
        let close = effects.close.into_iter();
        let close: Vec<_> = close
            .map(|(place, connection)| (connection, Place::new(self, place)))
            .collect();
        for wake in effects.wake {
            wake.cancel();
        }
        for (connection, place) in close {
            self.opener.close(connection, place);
        }
        result
    }
}

impl<O: Opener> Home for Shared<O> {
    fn free(self: Arc<Self>, place: u64) {
        self.change(|book, _| book.free(place));
    }
}

/// A borrower in the queue. Dropping it gives back what it did not take.
struct Queued<'a, O: Opener> {
    shared: &'a Arc<Shared<O>>,
    borrower: u64,
}

impl<O: Opener> Queued<'_, O> {
    /// Waits for a grant. Getting one and being cancelled is decided here, once.
    fn wait(&self, context: &CallContext) -> Result<Grant<O::Connection>, Failure> {
        loop {
            let (wake, until) = match self.shared.lock().grant(self.borrower) {
                Ok(grant) => return Ok(grant),
                Err(wait) => wait,
            };
            let now = self.shared.clock.now();
            let end = now + context.remaining().map_or(LONG, |left| left.min(LONG));
            let ended = wake.clone();
            let guard = context.cancel().on_cancel(move || {
                ended.cancel();
            });
            self.shared
                .clock
                .sleep(until.map_or(end, |until| until.min(end)), &wake);
            drop(guard);
            context.check()?;
            self.shared.change(|_, _| ());
        }
    }
}

impl<O: Opener> Drop for Queued<'_, O> {
    fn drop(&mut self) {
        self.shared
            .change(|book, now| book.leave(self.borrower, now));
    }
}

impl<O: Opener> Pool<O> {
    /// An empty pool.
    pub fn new(opener: O, clock: impl Clock, rules: Rules) -> Self {
        Self {
            shared: Arc::new(Shared {
                opener,
                clock: Box::new(clock),
                book: Mutex::new(Book::new(rules.bounded())),
            }),
        }
    }

    /// Lends a connection for `key`: an idle one, or a new one. While the host
    /// has `limit` connections for this user, it waits, for as long as `context`
    /// allows. Borrowers with different limits may share a pool, but one with a
    /// small limit holds up the others while it waits its turn.
    ///
    /// `proof` is for the opener, and has to be what `key` says that it is.
    ///
    /// An idle connection may have been closed by the server meanwhile. Whoever
    /// notices drops the lease and borrows again.
    ///
    /// A failure carries a [`Report`] of the time spent waiting, how many
    /// connections were tried and what the opener reported of each.
    pub fn borrow(
        &self,
        key: &Key,
        proof: &O::Proof,
        limit: NonZeroUsize,
        context: &CallContext,
    ) -> Result<Lease<O>, Failure> {
        let mut spent = Report::default();
        self.obtain(key, proof, limit, context, &mut spent)
            .map_err(|failure| failure.with_report(spent))
    }

    fn obtain(
        &self,
        key: &Key,
        proof: &O::Proof,
        limit: NonZeroUsize,
        context: &CallContext,
        spent: &mut Report,
    ) -> Result<Lease<O>, Failure> {
        context.check()?;
        let (shared, key, limit) = (&self.shared, Arc::new(key.clone()), limit.get());
        let mut since = shared.clock.now();
        let borrower = shared.lock().number();
        let queued = Queued { shared, borrower };
        shared.change(|book, _| book.join(borrower, &key, limit));
        loop {
            let grant = queued.wait(context);
            spent.waiting += shared.clock.now().saturating_duration_since(since);
            let (place, idle) = match grant? {
                Grant::Idle(place, connection) => (place, Some(connection)),
                Grant::Open(place) => (place, None),
                Grant::Down(kind) => {
                    return Err(Failure::new(
                        kind,
                        "the host could not be reached, also when it was tried again",
                    ));
                }
            };
            spent.attempts += 1;
            let lease = |connection, reused| {
                let spent = spent.clone();
                Lease::new(shared, place, connection, Report { reused, ..spent })
            };
            if let Some(connection) = idle {
                return Ok(lease(connection, true));
            }
            // Freed here if opening fails in any way, a panic included.
            let place = Place::new(shared, place);
            let failure = match shared.opener.open(&key, proof, context) {
                Ok(connection) => {
                    shared.change(|book, now| book.opened(place.id, now));
                    let lease = lease(connection, false);
                    place.hand_over();
                    // Cancelled meanwhile: whatever that did to it, it is closed.
                    context.check()?;
                    return Ok(lease);
                }
                Err(failure) => failure,
            };
            let mut signing_in = false;
            if let Some(tried) = failure.report() {
                signing_in = !tried.signing_in.is_zero();
                spent.connecting += tried.connecting;
                spent.signing_in += tried.signing_in;
                spent.identity = tried.identity;
            }
            context.check()?;
            if signing_in && failure.kind() == FailureKind::TimedOut {
                // It says nothing about the host.
                return Err(failure);
            }
            let again = shared.change(|book, now| {
                let again = book.refused(place.id, failure.kind(), now);
                if again {
                    book.join(borrower, &key, limit);
                }
                again
            });
            if !again {
                return Err(failure);
            }
            since = shared.clock.now();
        }
    }

    /// Closes the idle connections whose time has come, and says when to call
    /// this again. The pool also does it whenever it is used, so only a program
    /// that stays while nothing uses the pool needs to call this.
    pub fn tend(&self) -> Instant {
        self.shared.change(|_, _| ());
        self.shared.lock().next_due(self.shared.clock.now())
    }
}

impl<O: Opener> Drop for Pool<O> {
    fn drop(&mut self) {
        self.shared.change(|book, _| book.ended = true);
    }
}

impl<O: Opener> fmt::Debug for Pool<O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool").finish_non_exhaustive()
    }
}
