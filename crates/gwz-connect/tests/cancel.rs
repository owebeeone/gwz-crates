//! The cancel signal through its public surface.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use gwz_connect::Cancel;

const BOUND: Duration = Duration::from_secs(5);

fn counter() -> (Arc<AtomicUsize>, impl FnOnce() + Send + 'static) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    (count, move || {
        seen.fetch_add(1, Ordering::SeqCst);
    })
}

#[test]
fn a_callback_runs_once_and_clones_share_the_signal() {
    let cancel = Cancel::new();
    let (count, callback) = counter();
    let _guard = cancel.on_cancel(callback);
    assert!(!cancel.is_cancelled());
    cancel.clone().cancel();
    cancel.cancel();
    assert!(cancel.is_cancelled());
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[test]
fn a_callback_registered_late_runs_at_once() {
    let cancel = Cancel::new();
    cancel.cancel();
    let (count, callback) = counter();
    let _guard = cancel.on_cancel(callback);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[test]
fn a_dropped_guard_removes_its_callback() {
    let cancel = Cancel::new();
    let (count, callback) = counter();
    drop(cancel.on_cancel(callback));
    cancel.cancel();
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn cancelling_tells_whether_anything_was_waiting_also_afterwards() {
    let cancel = Cancel::new();
    let _guard = cancel.on_cancel(counter().1);
    assert!(cancel.cancel());
    assert!(cancel.cancel());

    let cancel = Cancel::new();
    drop(cancel.on_cancel(counter().1));
    assert!(!cancel.cancel());
    let _late = cancel.on_cancel(counter().1);
    assert!(!cancel.cancel());
}

#[test]
fn a_callback_may_use_the_signal_and_drop_its_own_guard() {
    let cancel = Cancel::new();
    let own = Arc::new(Mutex::new(None));
    let (count, inner) = counter();
    let (again, held) = (cancel.clone(), Arc::clone(&own));
    let guard = cancel.on_cancel(move || {
        assert!(again.is_cancelled());
        drop(held.lock().expect("lock").take());
        drop(again.on_cancel(inner));
    });
    *own.lock().expect("lock") = Some(guard);
    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        cancel.cancel();
        done.send(()).expect("send");
    });
    finished.recv_timeout(BOUND).expect("no deadlock");
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[test]
fn a_panicking_callback_does_not_stop_the_others() {
    let cancel = Cancel::new();
    let first = cancel.on_cancel(|| panic!("expected by this test"));
    let (count, callback) = counter();
    let _second = cancel.on_cancel(callback);
    cancel.cancel();
    drop(first);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[test]
fn dropping_a_guard_waits_for_its_running_callback() {
    let cancel = Cancel::new();
    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let guard = cancel.on_cancel(move || {
        started.send(()).expect("send");
        released.recv_timeout(BOUND).expect("released");
    });
    let canceller = thread::spawn(move || cancel.cancel());
    has_started.recv_timeout(BOUND).expect("started");
    let (dropped, has_dropped) = mpsc::channel();
    let dropper = thread::spawn(move || {
        drop(guard);
        dropped.send(()).expect("send");
    });
    assert!(
        has_dropped
            .recv_timeout(Duration::from_millis(100))
            .is_err()
    );
    release.send(()).expect("send");
    has_dropped.recv_timeout(BOUND).expect("drop returned");
    dropper.join().expect("dropper");
    canceller.join().expect("canceller");
}

#[test]
fn under_contention_no_callback_runs_after_its_guard_is_gone() {
    const THREADS: usize = 8;
    // `cancel` catches a callback's panic, so the callbacks record a violation.
    let late = Arc::new(AtomicBool::new(false));
    for _ in 0..200 {
        let cancel = Cancel::new();
        let start = Arc::new(Barrier::new(THREADS + 1));
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                let (cancel, start) = (cancel.clone(), Arc::clone(&start));
                let late = Arc::clone(&late);
                thread::spawn(move || {
                    start.wait();
                    for _ in 0..20 {
                        let gone = Arc::new(AtomicBool::new(false));
                        let runs = Arc::new(AtomicUsize::new(0));
                        let (seen, ran) = (Arc::clone(&gone), Arc::clone(&runs));
                        let violated = Arc::clone(&late);
                        let guard = cancel.on_cancel(move || {
                            violated.fetch_or(seen.load(Ordering::SeqCst), Ordering::SeqCst);
                            thread::yield_now();
                            violated.fetch_or(seen.load(Ordering::SeqCst), Ordering::SeqCst);
                            ran.fetch_add(1, Ordering::SeqCst);
                        });
                        thread::yield_now();
                        drop(guard);
                        gone.store(true, Ordering::SeqCst);
                        assert!(runs.load(Ordering::SeqCst) <= 1);
                        // The callback has been consumed or removed, so it
                        // cannot be running.
                        assert_eq!(Arc::strong_count(&runs), 1);
                    }
                })
            })
            .collect();
        start.wait();
        cancel.cancel();
        for worker in workers {
            worker.join().expect("worker");
        }
    }
    assert!(!late.load(Ordering::SeqCst), "a drop did not wait");
}

/// A panic payload that panics again when it is dropped.
struct Spiteful;

impl Drop for Spiteful {
    fn drop(&mut self) {
        panic!("dropped payload");
    }
}

#[test]
fn a_panicking_callback_stops_nothing_before_or_after_cancel() {
    let cancel = Cancel::new();
    let ran = Arc::new(AtomicUsize::new(0));
    let first = cancel.on_cancel(|| std::panic::panic_any(Spiteful));
    let count = Arc::clone(&ran);
    let second = cancel.on_cancel(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    cancel.cancel();
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    let late = cancel.on_cancel(|| std::panic::panic_any(Spiteful));
    thread::spawn(move || drop((first, second, late)))
        .join()
        .expect("no guard waits for a callback that panicked");
}
