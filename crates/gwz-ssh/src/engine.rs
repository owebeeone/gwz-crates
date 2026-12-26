use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex, PoisonError, Weak, mpsc};
use std::thread;
use std::time::Duration;

use gwz_connect::{CallContext, Failure, FailureKind, Stall, within};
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
