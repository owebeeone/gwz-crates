use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

/// Counts the connections of each host and user, whatever the port.
#[derive(Debug, Default)]
pub(crate) struct Places {
    taken: Mutex<HashMap<(String, String), usize>>,
    freed: Notify,
}

/// The right to one connection, until it is dropped.
pub(crate) struct Place {
    places: Arc<Places>,
    key: (String, String),
}

impl Places {
    /// Waits until fewer than `limit` connections are open to `host` as `user`.
    pub(crate) async fn take(
        self: &Arc<Self>,
        host: &str,
        user: &str,
        limit: Option<NonZeroUsize>,
    ) -> Place {
        let key = (host.to_owned(), user.to_owned());
        loop {
            let mut freed = pin!(self.freed.notified());
            // From here on, so that none is missed after the count is read.
            freed.as_mut().enable();
            {
                let mut taken = self.lock();
                let count = taken.entry(key.clone()).or_default();
                if limit.is_none_or(|limit| *count < limit.get()) {
                    *count += 1;
                    let places = Arc::clone(self);
                    return Place { places, key };
                }
            }
            freed.await;
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<(String, String), usize>> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(count) = self.places.lock().get_mut(&self.key) {
            *count -= 1;
        }
        self.places.freed.notify_waiters();
    }
}
