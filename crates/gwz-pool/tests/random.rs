//! Random schedules, the same on every run. After every step an account of its
//! own, which knows nothing of the pool's, checks what must always hold.
//!
//! `GWZ_POOL_CASE=<seed>` runs one case again and prints its steps.

mod common;

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::time::{Duration, Instant};

use common::{Doing, World, key, secs};
use gwz_connect::FailureKind;
use gwz_pool::{Key, Rules};

const SEED: u64 = 0x4757_5a50_2026_1225;
const CASES: u64 = 400;
const STEPS: usize = 250;

/// SplitMix64.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % end as u64) as usize
    }
}

fn group(key: &Key) -> (String, Option<String>) {
    (key.host.clone(), key.user.clone())
}

struct Borrower {
    key: Key,
    limit: usize,
    finishing: bool,
}

struct Case {
    random: Random,
    world: World,
    keys: Vec<Key>,
    limit: usize,
    mixed: bool,
    borrowers: Vec<Borrower>,
    /// Connections that came back clean, and when.
    idle: BTreeMap<usize, Instant>,
    /// When a host last failed: the pool may then hold borrowers back. Half of
    /// the cases have no failures, so that nothing excuses a wait in them.
    trouble: BTreeMap<String, Instant>,
    failures: bool,
    /// Whether somebody calls `tend`. Borrowers must be served without it.
    tended: bool,
    /// Since when a borrower waits although there is room.
    rooms: BTreeMap<usize, Instant>,
    trace: Vec<String>,
    seen: [usize; 6],
}

impl Case {
    fn new(seed: u64) -> Self {
        let mut random = Random(seed);
        let mut keys = Vec::new();
        for _ in 0..1 + random.below(5) {
            keys.push(Key {
                port: [22, 2222][random.below(2)],
                user: [Some("git".into()), Some("me".into()), None][random.below(3)].clone(),
                ..key(["x", "y"][random.below(2)], ["a", "b"][random.below(2)])
            });
        }
        Self {
            limit: 1 + random.below(5),
            mixed: random.below(4) == 0,
            failures: random.below(2) == 0,
            tended: random.below(2) == 0,
            random,
            world: World::new(),
            keys,
            borrowers: Vec::new(),
            idle: BTreeMap::new(),
            trouble: BTreeMap::new(),
            rooms: BTreeMap::new(),
            trace: Vec::new(),
            seen: [0; 6],
        }
    }

    fn now(&self) -> Instant {
        self.world.hub.lock().now
    }

    fn borrow(&mut self) {
        let key = self.keys[self.random.below(self.keys.len())].clone();
        let limit = if self.mixed {
            1 + self.random.below(self.limit)
        } else {
            self.limit
        };
        self.world.borrow(&key, limit);
        self.borrowers.push(Borrower {
            key,
            limit,
            finishing: false,
        });
    }

    fn pick(&mut self, from: &[usize]) -> Option<usize> {
        (!from.is_empty()).then(|| from[self.random.below(from.len())])
    }

    fn step(&mut self) {
        let action = self.random.below(20);
        let opening = self.world.opening();
        let holding: Vec<usize> = self.world.hub.lock().leases.keys().copied().collect();
        let what = match action {
            0..=5 if self.world.waiting().len() < 12 => {
                self.borrow();
                "borrow".to_owned()
            }
            6..=8 => self.pick(&opening).map_or_else(String::new, |b| {
                self.world.opens(b);
                format!("{b} opens")
            }),
            9 if self.failures => self.pick(&opening).map_or_else(String::new, |b| {
                let kind = [
                    FailureKind::Unreachable,
                    FailureKind::Busy,
                    FailureKind::TimedOut,
                    FailureKind::SignInRefused,
                ][self.random.below(4)];
                if kind != FailureKind::SignInRefused {
                    let now = self.now();
                    self.trouble.insert(self.borrowers[b].key.host.clone(), now);
                }
                self.world.fails(b, kind);
                self.seen[0] += 1;
                format!("{b} fails {kind:?}")
            }),
            10..=12 => self.pick(&holding).map_or_else(String::new, |b| {
                let Doing::Has(number) = self.world.doing(b) else {
                    unreachable!("it has a lease");
                };
                let now = self.now();
                self.idle.insert(number, now);
                self.world.cleans(b);
                self.seen[1] += 1;
                format!("{b} returns {number}")
            }),
            13 => self.pick(&holding).map_or_else(String::new, |b| {
                self.borrowers[b].finishing = true;
                self.world.finishing(b);
                self.seen[2] += 1;
                format!("{b} is finishing")
            }),
            14 => self.pick(&holding).map_or_else(String::new, |b| {
                if self.random.below(2) == 0 {
                    self.world.breaks(b);
                    return format!("{b} breaks");
                }
                self.world.died(b);
                format!("{b} finds its connection dead")
            }),
            15 | 16 => {
                let closing = self.world.closing();
                self.pick(&closing).map_or_else(String::new, |number| {
                    self.world.closed(number);
                    self.idle.remove(&number);
                    self.seen[3] += 1;
                    format!("closed {number}")
                })
            }
            17 => {
                let all: Vec<usize> = (0..self.borrowers.len())
                    .filter(|b| !matches!(self.world.doing(*b), Doing::Gone | Doing::Failed(_)))
                    .collect();
                self.pick(&all).map_or_else(String::new, |b| {
                    self.world.cancel(b);
                    self.seen[4] += 1;
                    format!("cancel {b}")
                })
            }
            18 | 19 => {
                let time = [1, 300, 1000, 5000, 30_000, 61_000][self.random.below(6)];
                self.world.pass(Duration::from_millis(time));
                if self.tended {
                    self.world.tend();
                }
                format!("{time} ms pass")
            }
            _ => String::new(),
        };
        let doing: Vec<(usize, Doing)> = (0..self.borrowers.len())
            .map(|b| (b, self.world.doing(b)))
            .filter(|(_, doing)| !matches!(doing, Doing::Gone | Doing::Failed(_)))
            .collect();
        self.trace.push(format!("{what}: {doing:?}"));
    }

    fn check(&mut self) {
        let rules = Rules::default();
        let state = self.world.hub.lock();
        let now = state.now;
        // Nobody is served on another key's connection, and nobody shares one.
        let mut lent = BTreeMap::new();
        for (borrower, lease) in &state.leases {
            assert_eq!(lease.key, self.borrowers[*borrower].key, "another's key");
            assert_eq!(state.open.get(&lease.number), Some(&lease.key), "closed");
            assert!(!state.closing.contains_key(&lease.number), "being closed");
            assert!(lent.insert(lease.number, *borrower).is_none(), "shared");
            self.idle.remove(&lease.number);
        }
        // Every connection is with somebody, being closed, or idle and not old.
        for number in state.open.keys() {
            if !lent.contains_key(number) && !state.closing.contains_key(number) {
                let since = self.idle.get(number).expect("nobody has it: leaked");
                let due = now >= *since + rules.idle;
                assert!(!(self.tended && due), "idle for too long");
            }
        }
        drop(state);
        let (opening, waiting) = (self.world.opening(), self.world.waiting());
        let state = self.world.hub.lock();
        let count = |key: &Key| {
            let trying = opening.iter().map(|b| &self.borrowers[*b].key);
            let all = state.open.values().chain(trying);
            all.filter(|other| group(other) == group(key)).count()
        };
        for key in &self.keys {
            assert!(count(key) <= self.limit, "above the limit");
        }
        // Whoever waits has a reason to.
        let rooms = &mut self.rooms;
        let mut finishing: Vec<&Key> = state
            .leases
            .iter()
            .filter(|(borrower, _)| self.borrowers[**borrower].finishing)
            .map(|(_, lease)| &lease.key)
            .collect();
        for borrower in opening.iter() {
            // It is held back for as long as somebody tries.
            if let Some(since) = self.trouble.get_mut(&self.borrowers[*borrower].key.host)
                && now < *since + rules.lowered + secs(10)
            {
                *since = now;
            }
        }
        for borrower in waiting {
            let Borrower { key, limit, .. } = &self.borrowers[borrower];
            let unused =
                |number: &usize| !lent.contains_key(number) && !state.closing.contains_key(number);
            let mut idle = state.open.iter().filter(|(n, _)| unused(n));
            assert!(idle.all(|(_, other)| other != key), "one is idle for it");
            let trouble = self.trouble.get(&key.host);
            if trouble.is_some_and(|since| now < *since + rules.lowered + secs(10)) {
                continue;
            }
            // One with a smaller limit may be next, and holds the others up.
            if self.mixed && count(key) > 0 {
                continue;
            }
            if count(key) < *limit
                && let Some(at) = finishing.iter().position(|other| *other == key)
            {
                finishing.remove(at);
                let since = *rooms.entry(borrower).or_insert(now);
                assert!(now < since + rules.finishing, "{borrower} waits too long");
                continue;
            }
            assert!(count(key) >= *limit, "{borrower} waits, and there is room");
            self.seen[5] += 1;
        }
    }

    /// From here on all goes well, so everybody has to be served.
    fn finish(&mut self) {
        for _ in 0..10_000 {
            let (opening, closing) = (self.world.opening(), self.world.closing());
            let holding: Vec<usize> = self.world.hub.lock().leases.keys().copied().collect();
            if let Some(b) = opening.first() {
                self.world.opens(*b);
            } else if let Some(number) = closing.first() {
                self.world.closed(*number);
            } else if let Some(b) = holding.first() {
                self.world.cleans(*b);
            } else if self.world.waiting().is_empty() {
                break;
            } else {
                self.world.pass(secs(1));
            }
        }
        assert_eq!(self.world.waiting(), [], "never served");
        self.world.pool = None;
        for number in self.world.closing() {
            self.world.closed(number);
        }
        let state = self.world.hub.lock();
        assert!(state.open.is_empty(), "leaked: {:?}", state.open.keys());
        assert_eq!(
            self.borrowers.len(),
            state.failures.len() + state.served,
            "every borrower got an answer"
        );
        drop(state);
        self.world.join();
    }

    fn run(&mut self) {
        for _ in 0..STEPS {
            self.step();
            self.check();
        }
        self.finish();
    }
}

fn run(seed: u64, show: bool) -> ([usize; 6], Vec<String>) {
    let mut case = Case::new(seed);
    let result = catch_unwind(AssertUnwindSafe(|| case.run()));
    if show || result.is_err() {
        let from = case
            .trace
            .len()
            .saturating_sub(if show { STEPS } else { 25 });
        eprintln!(
            "limit {}, mixed {}, {:?}",
            case.limit, case.mixed, case.keys
        );
        eprintln!("{}\nGWZ_POOL_CASE={seed}", case.trace[from..].join("\n"));
    }
    match result {
        Ok(()) => (case.seen, std::mem::take(&mut case.trace)),
        Err(panic) => resume_unwind(panic),
    }
}

/// Runs the cases of one part, so that the parts run at the same time.
fn part(number: u64) {
    if let Some(seed) = std::env::var_os("GWZ_POOL_CASE") {
        let seed = seed.to_str().and_then(|text| text.parse().ok());
        run(seed.expect("a number"), true);
        return;
    }
    let mut total = [0; 6];
    for index in 0..CASES {
        let mut seed = Random(SEED ^ (number << 32) ^ index);
        let seed = seed.below(usize::MAX) as u64;
        let first = run(seed, false);
        if index % 50 == 0 {
            assert!(first == run(seed, false), "not the same twice: {seed}");
        }
        for (sum, seen) in total.iter_mut().zip(first.0) {
            *sum += seen;
        }
    }
    assert!(total.iter().all(|seen| *seen > 1000), "{total:?}");
}

#[test]
fn random_schedules_1() {
    part(1);
}

#[test]
fn random_schedules_2() {
    part(2);
}

#[test]
fn random_schedules_3() {
    part(3);
}

#[test]
fn random_schedules_4() {
    part(4);
}
