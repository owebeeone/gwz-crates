use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Instant;

use gwz_connect::Report;

use crate::Opener;
use crate::pool::Shared;

/// A borrowed connection. It is used through `Deref`.
///
/// Giving it back is one decision, made by whoever holds the lease:
/// [`clean`](Self::clean) returns the connection for others, and dropping the
/// lease has it closed. Both take the lease away, so a borrower that is
/// cancelled just drops it: a connection that was returned is out of its reach.
pub struct Lease<O: Opener> {
    shared: Arc<Shared<O>>,
    place: u64,
    connection: Option<O::Connection>,
    report: Report,
    lent: Instant,
}

impl<O: Opener> Lease<O> {
    pub(crate) fn new(
        shared: &Arc<Shared<O>>,
        place: u64,
        connection: O::Connection,
        report: Report,
        lent: Instant,
    ) -> Self {
        Self {
            shared: Arc::clone(shared),
            place,
            connection: Some(connection),
            report,
            lent,
        }
    }

    /// Whether the connection served someone before, how many were tried, the
    /// time spent waiting, and what the opener reported of those that failed. What
    /// opening this one took is for the caller to add.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// Says that the borrower has all it needs and that the lease lives on only
    /// until the server is done too. The connection keeps its place, and others
    /// with the same key wait a little for it.
    pub fn finishing(&self) {
        self.shared
            .change(|book, now| book.finishing(self.place, now));
    }

    /// Closes the connection, which has died without a word from the server, as when a
    /// router forgets it. Those to the same server that were idle when it was lent
    /// are closed too: each would cost its borrower the same wait.
    pub fn died(self) {
        self.shared
            .change(|book, _| book.died(self.place, self.lent));
    }

    /// Returns the connection, for others to use. Only for one with nothing
    /// left on it, neither to send nor to read.
    pub fn clean(mut self) {
        if let Some(connection) = self.connection.take() {
            self.shared
                .change(|book, now| book.returned(self.place, connection, now));
        }
    }
}

impl<O: Opener> Deref for Lease<O> {
    type Target = O::Connection;

    fn deref(&self) -> &O::Connection {
        self.connection.as_ref().expect("held until the lease ends")
    }
}

impl<O: Opener> DerefMut for Lease<O> {
    fn deref_mut(&mut self) -> &mut O::Connection {
        self.connection.as_mut().expect("held until the lease ends")
    }
}

impl<O: Opener> Drop for Lease<O> {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            let place = Place::new(&self.shared, self.place);
            self.shared.change(|book, _| book.closing(self.place));
            self.shared.opener.close(connection, place);
        }
    }
}

impl<O: Opener> fmt::Debug for Lease<O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

/// Where a place goes back to.
pub(crate) trait Home: Send + Sync {
    fn free(self: Arc<Self>, place: u64);
}

/// The place under the limit of a connection that is being opened or closed.
/// Dropping it gives it to the next borrower.
pub struct Place {
    /// `None` once a lease has the place.
    home: Option<Arc<dyn Home>>,
    pub(crate) id: u64,
}

impl Place {
    pub(crate) fn new<O: Opener>(shared: &Arc<Shared<O>>, id: u64) -> Self {
        let home: Arc<dyn Home> = Arc::<Shared<O>>::clone(shared);
        Self {
            home: Some(home),
            id,
        }
    }

    /// Leaves the place to the lease of the connection that was opened for it.
    pub(crate) fn hand_over(mut self) {
        self.home = None;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(home) = self.home.take() {
            home.free(self.id);
        }
    }
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Place").finish_non_exhaustive()
    }
}
