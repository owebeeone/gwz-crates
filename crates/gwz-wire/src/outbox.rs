//! What one side still has to send.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use crate::frame::Message;

/// How many messages with data may wait before whoever adds one waits too. Exchanges
/// never have to: they have one each. This holds up a core with many events.
const MOST_WAITING: usize = 1024;

#[derive(Default)]
struct Waiting {
    first: VecDeque<Vec<u8>>,
    bulk: VecDeque<Vec<u8>>,
    /// A message is being written now.
    writing: bool,
    /// Nobody reads any more, or nothing will be added.
    closed: bool,
}

#[derive(Default)]
pub(crate) struct Outbox {
    waiting: Mutex<Waiting>,
    changed: Condvar,
}

impl Outbox {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, waiting: MutexGuard<'a, Waiting>) -> MutexGuard<'a, Waiting> {
        let waited = self.changed.wait(waiting);
        waited.unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds `message`. It is lost if nobody reads any more: who waits for an answer to it
    /// learns that from the other direction.
    pub(crate) fn send(&self, message: &Message) {
        let bytes = message.encode();
        let mut waiting = self.lock();
        match message.is_bulk() {
            true => waiting.bulk.push_back(bytes),
            false => waiting.first.push_back(bytes),
        }
        drop(waiting);
        self.changed.notify_all();
    }

    /// Waits until not too many messages wait.
    pub(crate) fn wait_for_room(&self) {
        let mut waiting = self.lock();
        while !waiting.closed && waiting.bulk.len() >= MOST_WAITING {
            waiting = self.wait(waiting);
        }
    }

    /// Waits until everything is written, or cannot be.
    pub(crate) fn flush(&self) {
        let mut waiting = self.lock();
        while !waiting.closed
            && (waiting.writing || !waiting.first.is_empty() || !waiting.bulk.is_empty())
        {
            waiting = self.wait(waiting);
        }
    }

    pub(crate) fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    /// Writes what is added to `output`, until it is closed or `output` fails.
    pub(crate) fn write_to(&self, mut output: impl Write) {
        loop {
            let mut waiting = self.lock();
            waiting.writing = false;
            self.changed.notify_all();
            let next = loop {
                if waiting.closed {
                    return;
                }
                let first = waiting.first.pop_front();
                if let Some(next) = first.or_else(|| waiting.bulk.pop_front()) {
                    break next;
                }
                waiting = self.wait(waiting);
            };
            waiting.writing = true;
            drop(waiting);
            if output
                .write_all(&next)
                .and_then(|()| output.flush())
                .is_err()
            {
                self.close();
            }
        }
    }
}
