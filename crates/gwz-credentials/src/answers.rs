//! What the helpers answered, kept for one command.

use std::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Failure, FailureKind};
use gwz_process::Program;

use crate::secret::Wiped;
use crate::{Answer, HelperError, address, fill};

/// What the answer is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Reading from the remote.
    Fetch,
    /// Writing to it.
    Push,
}

/// What one answer is good for, and no other.
#[derive(PartialEq)]
struct Key {
    scheme: String,
    host: String,
    port: String,
    path: String,
    /// Often a token, so it is wiped like one.
    username: Option<Wiped>,
    purpose: Purpose,
}

impl Key {
    fn new(address: &str, username: Option<&str>, purpose: Purpose) -> Result<Self, &'static str> {
        let parts = address::parts(address, username)?;
        let scheme = parts.scheme.to_ascii_lowercase();
        let port = match parts.port {
            "" => match scheme.as_str() {
                "https" => "443",
                "http" => "80",
                "ssh" => "22",
                _ => "",
            },
            written => written.trim_start_matches('0'),
        };
        Ok(Self {
            host: parts.host.to_ascii_lowercase(),
            port: port.to_owned(),
            path: parts.path.to_owned(),
            username: username.map(|name| Wiped(name.as_bytes().to_vec())),
            purpose,
            scheme,
        })
    }
}

type Given = Result<Arc<Answer>, Arc<HelperError>>;

/// One entry for each key; `None` while a caller is asking.
type Kept = Vec<(Arc<Key>, Option<Given>)>;

#[derive(Default)]
struct Shared {
    kept: Mutex<Kept>,
    /// Signalled when a caller stops asking, and when a waiter is cancelled.
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The turn of the one caller that asks for a key. When it is dropped, after a
/// panic too, an entry without a result is removed and the waiters go on.
struct Asking<'a> {
    shared: &'a Shared,
    key: Arc<Key>,
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.shared
            .lock()
            .retain(|(key, given)| given.is_some() || !Arc::ptr_eq(key, &self.key));
        self.shared.changed.notify_all();
    }
}

/// The answers of Git's credential helpers during one command, so that each is
/// asked once and not once for every repository. Threads share it. It keeps
/// them in memory only; dropping it drops them, and an answer is wiped when the
/// last [`Arc`] to it goes.
pub struct Answers {
    limit: Duration,
    shared: Arc<Shared>,
}

impl Answers {
    /// Nothing answered yet. `limit` is the time a helper has to answer.
    pub fn new(limit: Duration) -> Self {
        Self {
            limit,
            shared: Arc::default(),
        }
    }

    /// [`fill`], once for each origin, path, user name and purpose. The first
    /// caller asks; others for the same wait for what it gets, a failure too.
    ///
    /// `call` is the caller's own context, without the helper's limit, which is
    /// added here. A caller that is cancelled or out of its own time gets
    /// [`HelperError::Cancelled`] or [`HelperError::TimedOut`]; if it was
    /// asking, nothing is kept and one of those waiting asks instead.
    pub fn ask(
        &self,
        call: &CallContext,
        git: Program,
        address: &str,
        username: Option<&str>,
        purpose: Purpose,
    ) -> Result<Arc<Answer>, Arc<HelperError>> {
        let key = Key::new(address, username, purpose)
            .map_err(|why| Arc::new(HelperError::BadAddress(why)))?;
        self.once(call, key, || {
            // Which of the two ends first: the helper's limit or the caller?
            let limit_first = call.remaining().is_none_or(|left| left > self.limit);
            let bounded = call.with_deadline(Instant::now() + self.limit);
            let given = fill(&bounded, git, address, username);
            let keep = match given {
                Err(HelperError::Cancelled) => false,
                Err(HelperError::TimedOut) => limit_first,
                _ => true,
            };
            (given.map(Arc::new).map_err(Arc::new), keep)
        })
    }

    /// Says that the server refused `answer`. Its key then gives
    /// [`HelperError::Refused`] and no helper is asked for it again. An answer
    /// that is not kept here changes nothing.
    pub fn refused(&self, answer: &Arc<Answer>) {
        for (_, given) in self.shared.lock().iter_mut() {
            if matches!(given, Some(Ok(kept)) if Arc::ptr_eq(kept, answer)) {
                *given = Some(Err(Arc::new(HelperError::Refused)));
            }
        }
    }

    /// The result kept for `key`, or that of `ask`, which is run by one caller
    /// at a time and says whether its result is to be kept.
    fn once(&self, call: &CallContext, key: Key, ask: impl FnOnce() -> (Given, bool)) -> Given {
        let shared = Arc::clone(&self.shared);
        // Registered before the lock is taken: it may run at once, and it
        // takes the lock so that no waiter can miss it.
        let _woken = call.cancel().on_cancel(move || {
            drop(shared.lock());
            shared.changed.notify_all();
        });
        let mut kept = self.shared.lock();
        loop {
            call.check().map_err(|failure| stopped(&failure))?;
            match kept.iter().find(|(held, _)| **held == key) {
                None => break,
                Some((_, Some(given))) => return given.clone(),
                Some((_, None)) => {}
            }
            let changed = &self.shared.changed;
            kept = match call.remaining() {
                None => changed.wait(kept).unwrap_or_else(PoisonError::into_inner),
                Some(left) => {
                    let woken = changed.wait_timeout(kept, left);
                    woken.unwrap_or_else(PoisonError::into_inner).0
                }
            };
        }
        let asking = Asking {
            shared: &self.shared,
            key: Arc::new(key),
        };
        kept.push((Arc::clone(&asking.key), None));
        drop(kept);
        let (given, keep) = ask();
        if keep {
            for (key, slot) in self.shared.lock().iter_mut() {
                if Arc::ptr_eq(key, &asking.key) {
                    *slot = Some(given.clone());
                }
            }
        }
        given
    }
}

impl fmt::Debug for Answers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answers").finish_non_exhaustive()
    }
}

/// Why a caller whose own context has ended gets nothing.
fn stopped(failure: &Failure) -> Arc<HelperError> {
    Arc::new(match failure.kind() {
        FailureKind::TimedOut => HelperError::TimedOut,
        _ => HelperError::Cancelled,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;
    use std::thread;

    use gwz_connect::Cancel;

    use super::*;

    #[test]
    fn a_caller_that_panics_while_asking_leaves_nobody_waiting() {
        let answers = Answers::new(Duration::from_secs(60));
        let key = || Key::new("https://example.com/a", None, Purpose::Fetch).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let call = CallContext::new(Cancel::new(), Some(deadline));
        let (asking, asked) = channel();
        thread::scope(|scope| {
            let first = scope.spawn(|| {
                answers.once(&call, key(), || {
                    asking.send(()).unwrap();
                    thread::sleep(Duration::from_millis(300));
                    panic!("on purpose");
                })
            });
            asked.recv().unwrap();
            let second = answers.once(&call, key(), || {
                (Err(Arc::new(HelperError::Declined)), true)
            });
            assert!(matches!(*second.unwrap_err(), HelperError::Declined));
            assert!(first.join().is_err());
        });
    }
}
