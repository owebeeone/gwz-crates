//! The pool on the real clock, with threads that do not wait for each other.

use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Failure, FailureKind, Report};
use gwz_pool::{Key, Opener, Place, Pool, Rules, SystemClock};

const ONE: NonZeroUsize = NonZeroUsize::MIN;
/// What every call that takes a context promises, with some room for a busy machine.
const SOON: Duration = Duration::from_millis(200);

fn key(identity: &str) -> Key {
    Key {
        scheme: "ssh",
        user: Some("git".into()),
        host: "host".into(),
        port: 22,
        identity: identity.into(),
    }
}

fn unbounded() -> CallContext {
    CallContext::new(Cancel::new(), None)
}

/// Counts the connections that are open. It closes them on the spot.
#[derive(Clone, Default)]
struct Counter {
    open: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
    made: Arc<AtomicUsize>,
    /// What the next open does instead of working.
    trouble: Arc<Mutex<Option<Option<FailureKind>>>>,
    /// Whether the next close panics.
    slips: Arc<AtomicBool>,
}

impl Opener for Counter {
    type Connection = (usize, Key);
    type Proof = ();

    fn open(&self, key: &Key, (): &(), _: &CallContext) -> Result<(usize, Key), Failure> {
        let trouble = self.trouble.lock().expect("no panic while locked").take();
        match trouble {
            Some(Some(kind)) => {
                let slow = kind == FailureKind::TimedOut;
                let report = Report {
                    connecting: SOON,
                    signing_in: if slow { SOON } else { Duration::ZERO },
                    ..Report::default()
                };
                return Err(Failure::new(kind, "no").with_report(report));
            }
            Some(None) => panic!("expected by this test"),
            None => {}
        }
        let open = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(open, Ordering::SeqCst);
        thread::yield_now();
        Ok((self.made.fetch_add(1, Ordering::SeqCst), key.clone()))
    }

    fn close(&self, _: (usize, Key), place: Place) {
        assert!(
            !self.slips.swap(false, Ordering::SeqCst),
            "expected by this test"
        );
        self.open.fetch_sub(1, Ordering::SeqCst);
        drop(place);
    }
}

fn pool() -> (Counter, Arc<Pool<Counter>>) {
    pool_with(Rules::default())
}

fn pool_with(rules: Rules) -> (Counter, Arc<Pool<Counter>>) {
    let counter = Counter::default();
    let pool = Pool::new(counter.clone(), SystemClock, rules);
    (counter, Arc::new(pool))
}

#[test]
fn a_wait_ends_with_the_deadline_or_the_cancel() {
    let (counter, pool) = pool();
    let lease = pool
        .borrow(&key("a"), &(), ONE, &unbounded())
        .expect("free");
    let began = Instant::now();
    let context = unbounded().with_deadline(began + SOON);
    let failure = pool
        .borrow(&key("a"), &(), ONE, &context)
        .expect_err("held");
    assert_eq!(failure.kind(), FailureKind::TimedOut);
    assert!(began.elapsed() < SOON * 2);
    let report = failure.report().expect("a report");
    assert!(report.waiting >= SOON && report.attempts == 0);

    let cancel = Cancel::new();
    let context = CallContext::new(cancel.clone(), None);
    let canceller = thread::spawn(move || {
        thread::sleep(SOON);
        cancel.cancel();
        Instant::now()
    });
    let failure = pool
        .borrow(&key("a"), &(), ONE, &context)
        .expect_err("held");
    assert_eq!(failure.kind(), FailureKind::Cancelled);
    assert!(canceller.join().expect("canceller").elapsed() < SOON);
    lease.clean();
    assert_eq!(counter.open.load(Ordering::SeqCst), 1);
}

/// L13 with real threads: the return and the cancel meet at any moment.
#[test]
fn l13_a_return_and_a_cancel_at_the_same_moment_lose_nothing() {
    let (counter, pool) = pool();
    let (mut got, mut cancelled) = (0, 0);
    for round in 0..4000 {
        let lease = pool
            .borrow(&key("a"), &(), ONE, &unbounded())
            .expect("free");
        let cancel = Cancel::new();
        let context = CallContext::new(cancel.clone(), None);
        let start = Arc::new(Barrier::new(3));
        let (pool2, start2, start3) = (Arc::clone(&pool), Arc::clone(&start), Arc::clone(&start));
        let waiter = thread::spawn(move || {
            start2.wait();
            match pool2.borrow(&key("a"), &(), ONE, &context) {
                Ok(lease) => {
                    lease.clean();
                    true
                }
                Err(_) => false,
            }
        });
        let canceller = thread::spawn(move || {
            start3.wait();
            for _ in 0..round % 40 {
                thread::yield_now();
            }
            cancel.cancel();
        });
        start.wait();
        for _ in 0..round % 23 {
            thread::yield_now();
        }
        lease.clean();
        canceller.join().expect("canceller");
        if waiter.join().expect("waiter") {
            got += 1;
        } else {
            cancelled += 1;
        }
    }
    assert_eq!(counter.made.load(Ordering::SeqCst), 1, "never closed");
    assert!(got > 0 && cancelled > 0, "both happen: {got}, {cancelled}");
}

#[test]
fn many_threads_never_exceed_the_limit_and_are_all_served() {
    let (counter, pool) = pool();
    let limit = NonZeroUsize::new(4).expect("four");
    let workers: Vec<_> = (0..16)
        .map(|worker| {
            let pool = Arc::clone(&pool);
            thread::spawn(move || {
                for round in 0..400 {
                    let key = key(["a", "b", "c"][(worker + round) % 3]);
                    let lease = pool.borrow(&key, &(), limit, &unbounded()).expect("served");
                    assert_eq!(lease.1, key);
                    thread::yield_now();
                    match round % 5 {
                        0 => drop(lease),
                        1 => {
                            lease.finishing();
                            thread::yield_now();
                            lease.clean();
                        }
                        _ => lease.clean(),
                    }
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().expect("worker");
    }
    assert!(counter.most.load(Ordering::SeqCst) <= 4);
    drop(pool);
    assert_eq!(counter.open.load(Ordering::SeqCst), 0, "leaked");
}

#[test]
fn an_open_that_fails_or_panics_gives_its_place_back() {
    let (counter, pool) = pool();
    let next = |trouble| *counter.trouble.lock().expect("no panic") = Some(trouble);
    next(None);
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        pool.borrow(&key("a"), &(), ONE, &unbounded()).map(drop)
    }));
    assert!(panicked.is_err());
    next(Some(FailureKind::ServerIdentity));
    let failure = pool
        .borrow(&key("a"), &(), ONE, &unbounded())
        .expect_err("refused");
    assert_eq!(failure.kind(), FailureKind::ServerIdentity);
    let report = failure.report().expect("a report");
    assert_eq!((report.attempts, report.connecting), (1, SOON));
    let lease = pool
        .borrow(&key("a"), &(), ONE, &unbounded())
        .expect("free");
    assert!(!lease.report().reused);
}

/// The host did answer, so the next one need not wait before it tries.
#[test]
fn a_sign_in_that_takes_too_long_says_nothing_about_the_host() {
    let (counter, pool) = pool();
    for _ in 0..4 {
        *counter.trouble.lock().expect("no panic") = Some(Some(FailureKind::TimedOut));
        let context = unbounded().with_deadline(Instant::now() + SOON);
        let failure = pool.borrow(&key("a"), &(), ONE, &context);
        assert_eq!(failure.expect_err("too late").to_string(), "no");
    }
    let context = unbounded().with_deadline(Instant::now() + SOON);
    pool.borrow(&key("a"), &(), ONE, &context).expect("up");
}

/// It must not, but if it does, then no place is lost for good.
#[test]
fn a_close_that_panics_gives_every_place_back() {
    let idle = SOON / 2;
    let (counter, pool) = pool_with(Rules {
        idle,
        ..Rules::default()
    });
    let four = NonZeroUsize::new(4).expect("four");
    let borrow = || {
        let context = unbounded().with_deadline(Instant::now() + SOON * 5);
        pool.borrow(&key("a"), &(), four, &context)
    };
    let slips = |act: &dyn Fn()| {
        thread::sleep(idle);
        counter.slips.store(true, Ordering::SeqCst);
        assert!(catch_unwind(AssertUnwindSafe(act)).is_err());
    };
    let all = || (0..4).map(|_| borrow().expect("a place")).collect();
    let leases: Vec<_> = all();
    leases.into_iter().for_each(|lease| lease.clean());
    slips(&|| drop(borrow()));
    // One that is dropped while the others are due.
    let mut leases: Vec<_> = all();
    let last = Mutex::new(leases.pop());
    leases.into_iter().for_each(|lease| lease.clean());
    slips(&|| drop(last.lock().expect("no panic while locked").take()));
    let _: Vec<_> = all();
}

#[test]
fn a_time_without_an_end_is_a_long_one() {
    let long = Duration::MAX;
    let (counter, pool) = pool_with(Rules {
        idle: long,
        age: long,
        finishing: long,
        retest: long,
        down: long,
        lowered: long,
    });
    let two = NonZeroUsize::new(2).expect("two");
    let context = || unbounded().with_deadline(Instant::now() + SOON);
    let next = |kind| *counter.trouble.lock().expect("no panic") = Some(Some(kind));
    let borrow = |key: &Key| pool.borrow(key, &(), two, &context());
    let lease = borrow(&key("a")).expect("free");
    lease.finishing();
    assert_eq!(
        borrow(&key("a")).expect_err("waits").kind(),
        FailureKind::TimedOut
    );
    next(FailureKind::Busy);
    assert!(borrow(&key("b")).is_err(), "no room for a second one");
    lease.clean();
    borrow(&key("a")).expect("idle").clean();
    assert!(pool.tend() > Instant::now() + SOON * 1000);
    let other = Key {
        host: "other".into(),
        ..key("a")
    };
    next(FailureKind::Unreachable);
    assert!(borrow(&other).is_err(), "the next try never comes");
}

/// Nothing keeps the pool alive once it and its leases are gone.
#[test]
fn nothing_is_left_when_the_pool_is_gone() {
    let (counter, pool) = pool();
    let lease = pool
        .borrow(&key("a"), &(), ONE, &unbounded())
        .expect("free");
    drop(pool);
    lease.clean();
    assert_eq!(counter.open.load(Ordering::SeqCst), 0);
    assert_eq!(Arc::strong_count(&counter.open), 1, "the opener is dropped");
}
