use std::collections::BTreeMap;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::Instant;

type Callback = Box<dyn FnOnce() + Send>;

/// Runs a callback and swallows its panic, which the panic hook has already
/// reported. The payload is leaked: dropping it could panic again.
fn run(callback: impl FnOnce()) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(callback)) {
        std::mem::forget(payload);
    }
}

#[derive(Default)]
struct State {
    cancelled: bool,
    /// Whether there was a callback when it was cancelled.
    heard: bool,
    next: u64,
    waiting: BTreeMap<u64, Callback>,
    /// The callback `cancel` is running now, and on which thread.
    running: Option<(u64, ThreadId)>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// Signalled on cancel and each time a callback returns.
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A signal that asks a call to stop. Clones share the one signal, and once
/// cancelled it stays cancelled.
#[derive(Clone, Default)]
pub struct Cancel {
    shared: Arc<Shared>,
}

impl Cancel {
    /// A signal that has not been cancelled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels, then runs the registered callbacks on this thread, one at a
    /// time in the order they were registered. Only the first call runs them;
    /// a later or concurrent call returns at once, perhaps before they end.
    /// A callback that panics does not stop the others.
    ///
    /// Returns whether anything was waiting to be told when this was first
    /// called; every later call gives the same answer.
    pub fn cancel(&self) -> bool {
        let mut state = self.shared.lock();
        if state.cancelled {
            return state.heard;
        }
        let heard = !state.waiting.is_empty();
        (state.cancelled, state.heard) = (true, heard);
        self.shared.changed.notify_all();
        while let Some((id, callback)) = state.waiting.pop_first() {
            state.running = Some((id, thread::current().id()));
            drop(state);
            run(callback);
            state = self.shared.lock();
            state.running = None;
            self.shared.changed.notify_all();
        }
        heard
    }

    /// Whether [`cancel`](Self::cancel) has been called.
    pub fn is_cancelled(&self) -> bool {
        self.shared.lock().cancelled
    }

    /// Registers `callback` to run once when this signal is cancelled. If it
    /// already is, the callback runs here, before this returns. Either way a
    /// panic in it goes no further.
    ///
    /// The callback may run on any thread and no lock of this signal is held
    /// while it runs. Keep it short and do not let it block: it should only
    /// wake a task, shut a socket or end a child. Dropping the returned guard
    /// removes it; see [`CancelGuard`].
    pub fn on_cancel(&self, callback: impl FnOnce() + Send + 'static) -> CancelGuard {
        let mut state = self.shared.lock();
        let id = state.next;
        state.next += 1;
        if state.cancelled {
            drop(state);
            run(callback);
        } else {
            state.waiting.insert(id, Box::new(callback));
        }
        CancelGuard {
            shared: Arc::clone(&self.shared),
            id,
        }
    }

    /// Blocks until cancelled or until `end`, whichever is first.
    pub(crate) fn sleep_until(&self, end: Instant) {
        let mut state = self.shared.lock();
        while !state.cancelled {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            state = self
                .shared
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl fmt::Debug for Cancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cancel")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Keeps a callback registered with [`Cancel::on_cancel`].
///
/// Once the drop returns, the callback is not running and will never start, so
/// what it acts on (a socket, a child's process number) may then be released.
/// So a drop while `cancel` is running this callback on another thread waits
/// for it to return. A callback that drops its own guard does not wait.
///
/// Because of that wait, do not drop a guard while holding a lock its callback
/// takes, and do not let callbacks of two signals drop each other's guards.
#[must_use = "dropping the guard removes the callback"]
pub struct CancelGuard {
    shared: Arc<Shared>,
    id: u64,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        let removed = state.waiting.remove(&self.id);
        let here = thread::current().id();
        while matches!(state.running, Some((id, thread)) if id == self.id && thread != here) {
            state = self
                .shared
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(state);
        // Outside the lock: what the callback captured may hold another guard.
        drop(removed);
    }
}

impl fmt::Debug for CancelGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelGuard").finish_non_exhaustive()
    }
}
