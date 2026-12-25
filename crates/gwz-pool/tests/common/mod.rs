//! A pool with a clock that only the test moves, and connections that open and
//! close when the test says so. Every borrower has a thread, but after each step
//! the test waits until all of them wait, so a run is the same every time.
#![allow(dead_code, reason = "each test program uses its own part")]

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Failure, FailureKind, Report};
use gwz_pool::{Clock, Key, Lease, Opener, Place, Pool, Rules};

pub fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

pub fn most(limit: usize) -> NonZeroUsize {
    NonZeroUsize::new(limit).expect("a limit")
}

/// `git` at a host, signing in with `identity`.
pub fn key(host: &str, identity: &str) -> Key {
    Key {
        scheme: "ssh",
        user: Some("git".into()),
        host: host.into(),
        port: 22,
        identity: identity.into(),
    }
}

/// A connection, known by its number.
#[derive(Debug)]
pub struct Wire {
    pub number: usize,
    pub key: Key,
}

struct Attempt {
    key: Key,
    since: Instant,
    parked: bool,
    outcome: Option<Result<usize, FailureKind>>,
}

pub struct State {
    pub now: Instant,
    /// Borrowers whose thread is doing something.
    running: usize,
    /// Set while a thread that could go on is kept back.
    held: bool,
    /// Borrowers in the queue: until when, and whether the thread waits yet.
    asleep: BTreeMap<usize, (Instant, bool)>,
    attempts: BTreeMap<usize, Attempt>,
    pub leases: BTreeMap<usize, Lease<Fake>>,
    pub failures: BTreeMap<usize, Failure>,
    /// Every connection that is open, until it is closed.
    pub open: BTreeMap<usize, Key>,
    /// Those being closed.
    pub closing: BTreeMap<usize, Place>,
    /// How many connections and attempts there ever were.
    pub opened: usize,
    pub tried: usize,
    /// How many borrowers got a connection.
    pub served: usize,
}

pub struct Hub {
    state: Mutex<State>,
    changed: Condvar,
}

/// A host that refuses everybody at once.
const NOBODY: &str = "nobody";

fn me() -> usize {
    let name = thread::current().name().map(str::to_owned);
    name.and_then(|n| n.parse().ok()).expect("a borrower")
}

impl Hub {
    pub fn lock(&self) -> MutexGuard<'_, State> {
        // A failed check leaves it locked while borrowers still run.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn rouse(&self, borrower: usize) {
        let mut state = self.lock();
        if let Some((_, parked)) = state.asleep.remove(&borrower) {
            state.running += usize::from(parked);
            self.changed.notify_all();
        }
    }

    pub fn decide_open(&self, borrower: usize) {
        self.decide(borrower, Ok(()));
    }

    fn decide(&self, borrower: usize, outcome: Result<(), FailureKind>) {
        let mut state = self.lock();
        let number = state.opened + 1;
        let attempt = state.attempts.get_mut(&borrower).expect("an attempt");
        if attempt.outcome.is_none() {
            attempt.outcome = Some(outcome.map(|()| number));
            let (parked, key) = (attempt.parked, attempt.key.clone());
            state.running += usize::from(parked);
            if outcome.is_ok() {
                state.opened = number;
                state.open.insert(number, key);
            }
            self.changed.notify_all();
        }
    }
}

pub struct Watch(Arc<Hub>);

impl Clock for Watch {
    fn now(&self) -> Instant {
        self.0.lock().now
    }

    fn sleep(&self, until: Instant, wake: &Cancel) {
        let borrower = me();
        {
            let mut state = self.0.lock();
            if state.now >= until {
                return;
            }
            state.asleep.insert(borrower, (until, false));
        }
        let hub = Arc::clone(&self.0);
        let _guard = wake.on_cancel(move || hub.rouse(borrower));
        let mut state = self.0.lock();
        if let Some((_, parked)) = state.asleep.get_mut(&borrower) {
            *parked = true;
            state.running -= 1;
            self.0.changed.notify_all();
            while state.held || state.asleep.contains_key(&borrower) {
                state = self
                    .0
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
    }
}

pub struct Fake(Arc<Hub>);

impl Opener for Fake {
    type Connection = Wire;
    type Proof = ();

    fn open(&self, key: &Key, (): &(), context: &CallContext) -> Result<Wire, Failure> {
        if key.host == NOBODY {
            return Err(Failure::new(FailureKind::ServerRefused, "nobody"));
        }
        let borrower = me();
        {
            let mut state = self.0.lock();
            state.tried += 1;
            let attempt = Attempt {
                key: key.clone(),
                since: state.now,
                parked: false,
                outcome: None,
            };
            state.attempts.insert(borrower, attempt);
        }
        let hub = Arc::clone(&self.0);
        let guard = context
            .cancel()
            .on_cancel(move || hub.decide(borrower, Err(FailureKind::Cancelled)));
        let mut state = self.0.lock();
        let attempt = state.attempts.get_mut(&borrower).expect("an attempt");
        if attempt.outcome.is_none() {
            attempt.parked = true;
            state.running -= 1;
            self.0.changed.notify_all();
        }
        while state.held || state.attempts[&borrower].outcome.is_none() {
            state = self
                .0
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(state);
        drop(guard);
        let attempt = self.0.lock().attempts.remove(&borrower);
        match attempt.and_then(|attempt| attempt.outcome) {
            Some(Ok(number)) => Ok(Wire {
                number,
                key: key.clone(),
            }),
            // It took no time to sign in.
            Some(Err(kind)) => {
                Err(Failure::new(kind, "the test says so").with_report(Report::default()))
            }
            None => unreachable!("waited for an outcome"),
        }
    }

    fn close(&self, wire: Wire, place: Place) {
        let twice = self.0.lock().closing.insert(wire.number, place);
        assert!(twice.is_none(), "closed twice");
    }
}

/// What a borrower is doing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Doing {
    Waiting,
    Opening,
    /// It has the connection of this number.
    Has(usize),
    Failed(FailureKind),
    Gone,
}

pub struct World {
    pub hub: Arc<Hub>,
    pub pool: Option<Arc<Pool<Fake>>>,
    pub start: Instant,
    cancels: Vec<Cancel>,
    threads: Vec<Option<thread::JoinHandle<()>>>,
}

impl World {
    pub fn new() -> Self {
        let start = Instant::now();
        let state = State {
            now: start,
            running: 0,
            held: false,
            asleep: BTreeMap::new(),
            attempts: BTreeMap::new(),
            leases: BTreeMap::new(),
            failures: BTreeMap::new(),
            open: BTreeMap::new(),
            closing: BTreeMap::new(),
            opened: 0,
            tried: 0,
            served: 0,
        };
        let hub = Arc::new(Hub {
            state: Mutex::new(state),
            changed: Condvar::new(),
        });
        let (opener, clock) = (Fake(Arc::clone(&hub)), Watch(Arc::clone(&hub)));
        Self {
            pool: Some(Arc::new(Pool::new(opener, clock, Rules::default()))),
            hub,
            start,
            cancels: Vec::new(),
            threads: Vec::new(),
        }
    }

    pub fn pool(&self) -> &Arc<Pool<Fake>> {
        self.pool.as_ref().expect("not dropped yet")
    }

    /// Waits until every borrower waits or is done.
    fn settle(&self) {
        let state = self.hub.lock();
        let (state, waited) = self
            .hub
            .changed
            .wait_timeout_while(state, secs(20), |state| state.running > 0)
            .unwrap_or_else(PoisonError::into_inner);
        assert!(!waited.timed_out(), "a borrower hangs");
        drop(state);
    }

    /// Starts to borrow, and says who it is.
    pub fn borrow(&mut self, key: &Key, limit: usize) -> usize {
        self.borrow_with(key, limit, Cancel::new())
    }

    pub fn borrow_with(&mut self, key: &Key, limit: usize, cancel: Cancel) -> usize {
        let borrower = self.cancels.len();
        self.cancels.push(cancel.clone());
        self.hub.lock().running += 1;
        let (hub, pool, key) = (Arc::clone(&self.hub), Arc::clone(self.pool()), key.clone());
        let thread = thread::Builder::new()
            .name(borrower.to_string())
            .stack_size(128 * 1024)
            .spawn(move || {
                let got = pool.borrow(&key, &(), most(limit), &CallContext::new(cancel, None));
                drop(pool);
                let mut state = hub.lock();
                match got {
                    Ok(lease) => {
                        state.served += 1;
                        state.leases.insert(borrower, lease);
                    }
                    Err(failure) => drop(state.failures.insert(borrower, failure)),
                }
                state.running -= 1;
                hub.changed.notify_all();
            })
            .expect("a thread");
        self.threads.push(Some(thread));
        self.settle();
        borrower
    }

    /// Borrows a connection and opens it at once if it is a new one.
    pub fn take(&mut self, key: &Key, limit: usize) -> usize {
        let borrower = self.borrow(key, limit);
        if self.doing(borrower) == Doing::Opening {
            self.opens(borrower);
        }
        assert!(matches!(self.doing(borrower), Doing::Has(_)));
        borrower
    }

    pub fn doing(&self, borrower: usize) -> Doing {
        let state = self.hub.lock();
        if let Some(lease) = state.leases.get(&borrower) {
            Doing::Has(lease.number)
        } else if let Some(failure) = state.failures.get(&borrower) {
            Doing::Failed(failure.kind())
        } else if state.attempts.contains_key(&borrower) {
            Doing::Opening
        } else if state.asleep.contains_key(&borrower) {
            Doing::Waiting
        } else {
            Doing::Gone
        }
    }

    /// The borrowers that are opening a connection, in the order they came.
    pub fn opening(&self) -> Vec<usize> {
        self.hub.lock().attempts.keys().copied().collect()
    }

    /// The borrowers in the queue, in the order they came.
    pub fn waiting(&self) -> Vec<usize> {
        self.hub.lock().asleep.keys().copied().collect()
    }

    /// When the borrower's present attempt began, counted from the start.
    pub fn began(&self, borrower: usize) -> Duration {
        self.hub.lock().attempts[&borrower].since - self.start
    }

    pub fn opens(&self, borrower: usize) {
        self.hub.decide_open(borrower);
        self.settle();
    }

    pub fn fails(&self, borrower: usize, kind: FailureKind) {
        self.hub.decide(borrower, Err(kind));
        self.settle();
    }

    /// The attempts of all these fail at the same time.
    pub fn all_fail(&self, borrowers: &[usize], kind: FailureKind) {
        for borrower in borrowers {
            self.hub.decide(*borrower, Err(kind));
        }
        self.settle();
    }

    /// Cancels the borrower's operation. A lease it has is dropped, which is
    /// what a cancelled user does.
    pub fn cancel(&self, borrower: usize) {
        self.cancels[borrower].cancel();
        self.settle();
        self.breaks(borrower);
    }

    /// Does `first`, and cancels the borrower before its thread can go on.
    pub fn cancels_as(&self, borrower: usize, first: impl FnOnce(&Self)) {
        self.hub.lock().held = true;
        first(self);
        self.cancels[borrower].cancel();
        self.hub.lock().held = false;
        self.hub.changed.notify_all();
        self.settle();
    }

    /// The borrower's lease, to give back without waiting for what follows.
    pub fn lease(&self, borrower: usize) -> Option<Lease<Fake>> {
        self.hub.lock().leases.remove(&borrower)
    }

    /// The server is not done yet with what the borrower asked.
    pub fn finishing(&self, borrower: usize) {
        let lease = self.lease(borrower).expect("a lease");
        lease.finishing();
        self.hub.lock().leases.insert(borrower, lease);
        self.settle();
    }

    pub fn cleans(&self, borrower: usize) {
        self.lease(borrower).expect("a lease").clean();
        self.settle();
    }

    /// The borrower drops its lease, if it has one.
    pub fn breaks(&self, borrower: usize) {
        drop(self.lease(borrower));
        self.settle();
    }

    /// The connection is closed now.
    pub fn closed(&self, number: usize) {
        let place = {
            let mut state = self.hub.lock();
            state.open.remove(&number).expect("it was open");
            state.closing.remove(&number).expect("it was closing")
        };
        drop(place);
        self.settle();
    }

    pub fn closing(&self) -> Vec<usize> {
        self.hub.lock().closing.keys().copied().collect()
    }

    /// Time passes. Whoever waits for a time that has come goes on.
    pub fn pass(&self, time: Duration) {
        let due: Vec<usize> = {
            let mut state = self.hub.lock();
            state.now += time;
            let now = state.now;
            let due = state.asleep.iter().filter(|(_, (until, _))| *until <= now);
            due.map(|(borrower, _)| *borrower).collect()
        };
        for borrower in due {
            self.hub.rouse(borrower);
        }
        self.settle();
    }

    /// Uses the pool for a host of its own, so that it closes what is due.
    pub fn tend(&self) {
        let context = CallContext::new(Cancel::new(), None);
        let refused = self
            .pool()
            .borrow(&key(NOBODY, "a"), &(), most(1), &context);
        refused.expect_err("it refuses at once");
        self.settle();
    }

    /// The server is silent on the connection of the borrower, who gives it up.
    pub fn died(&self, borrower: usize) {
        self.lease(borrower).expect("it has one").died();
        self.settle();
    }

    /// Waits for the threads of borrowers that are done.
    pub fn join(&mut self) {
        for thread in &mut self.threads {
            if thread.as_ref().is_some_and(thread::JoinHandle::is_finished) {
                thread
                    .take()
                    .expect("there")
                    .join()
                    .expect("no borrower panicked");
            }
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        for cancel in &self.cancels {
            cancel.cancel();
        }
        if thread::panicking() {
            return;
        }
        self.settle();
        // Outside the lock: a lease that is dropped asks for the time.
        let leases = std::mem::take(&mut self.hub.lock().leases);
        drop(leases);
        self.pool = None;
        let closing = std::mem::take(&mut self.hub.lock().closing);
        drop(closing);
        for thread in self.threads.drain(..).flatten() {
            drop(thread.join());
        }
    }
}
