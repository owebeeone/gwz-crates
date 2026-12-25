//! Every decision of the pool. Nothing in here waits, opens or closes: a change
//! is made under the pool's lock, and [`Book::settle`] then says what follows.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use gwz_connect::{Cancel, Failure, FailureKind};

use crate::{Key, Rules};

impl Key {
    /// Whether both count under one limit: the same host and user, on any port.
    fn shares_limit(&self, other: &Self) -> bool {
        self.host == other.host && self.user == other.user
    }

    /// Whether the same server answers both.
    fn same_server(&self, other: &Self) -> bool {
        self.host == other.host && self.port == other.port
    }
}

/// How often a host that could not be reached is tried again.
const RETESTS: u32 = 2;

enum State<C> {
    Opening,
    Lent,
    /// Lent, and about to come back.
    Finishing(Instant),
    Idle(Instant, C),
    Closing,
}

/// One place under a limit, from before its connection is opened until after it
/// is closed.
struct Held<C> {
    key: Arc<Key>,
    /// When the opening began, and then when it had succeeded.
    born: Instant,
    state: State<C>,
    /// It is taken for dead, and closed instead of lent.
    dead: bool,
}

/// What a borrower gets when its wait ends.
pub(crate) enum Grant<C> {
    /// A connection that was idle.
    Idle(u64, C),
    /// A place for a new connection.
    Open(u64),
    /// The host is down, for this reason.
    Down(FailureKind, Arc<str>),
}

struct Waiter<C> {
    key: Arc<Key>,
    limit: usize,
    /// How often a later borrower was served first.
    passed: usize,
    /// Until when it waits for a connection that is finishing.
    patience: Option<Instant>,
    /// When it has to look again, if nothing happens before.
    until: Option<Instant>,
    wake: Cancel,
    grant: Option<Grant<C>>,
}

/// A server that refused a connection while others of its host worked.
struct Lowered {
    key: Arc<Key>,
    limit: usize,
    until: Instant,
}

/// A server that could not be reached.
#[derive(Clone)]
struct Down {
    key: Arc<Key>,
    kind: FailureKind,
    /// What the last try said.
    said: Arc<str>,
    /// When the last try that counts failed.
    since: Instant,
    retests: u32,
    /// When the next borrower may try, or when it is forgotten after the last.
    next: Instant,
}

pub(crate) struct Book<C> {
    rules: Rules,
    /// Set once the pool is gone: nothing stays idle then.
    pub(crate) ended: bool,
    last: u64,
    places: BTreeMap<u64, Held<C>>,
    waiters: BTreeMap<u64, Waiter<C>>,
    lowered: Vec<Lowered>,
    down: Vec<Down>,
}

/// What has to be done once the lock is released.
pub(crate) struct Effects<C> {
    pub(crate) wake: Vec<Cancel>,
    pub(crate) close: Vec<(u64, C)>,
}

/// What earlier borrowers were promised, while the queue is gone through.
#[derive(Default)]
struct Promised {
    /// Finishing connections that one of them waits for.
    finishing: Vec<u64>,
    /// One key for each place that will be free and goes to one of them.
    places: Vec<Arc<Key>>,
    /// Limits under which one of them is next, whatever the others could use.
    next: Vec<Arc<Key>>,
}

impl<C> Book<C> {
    pub(crate) fn new(rules: Rules) -> Self {
        Self {
            rules,
            ended: false,
            last: 0,
            places: BTreeMap::new(),
            waiters: BTreeMap::new(),
            lowered: Vec::new(),
            down: Vec::new(),
        }
    }

    /// A number for a borrower or a place. Lower ones came first.
    pub(crate) fn number(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    /// Puts a borrower in the queue, where its number says.
    pub(crate) fn join(&mut self, borrower: u64, key: &Arc<Key>, limit: usize) {
        let waiter = Waiter {
            key: Arc::clone(key),
            limit,
            passed: 0,
            patience: None,
            until: None,
            wake: Cancel::new(),
            grant: None,
        };
        self.waiters.insert(borrower, waiter);
    }

    /// What `borrower` was granted, which takes it out of the queue, or what
    /// wakes it and when it has to look again.
    pub(crate) fn grant(&mut self, borrower: u64) -> Result<Grant<C>, (Cancel, Option<Instant>)> {
        let waiter = self
            .waiters
            .get_mut(&borrower)
            .expect("in the queue until it is granted something");
        match waiter.grant.take() {
            Some(grant) => {
                self.waiters.remove(&borrower);
                Ok(grant)
            }
            None => {
                waiter.wake = Cancel::new();
                Err((waiter.wake.clone(), waiter.until))
            }
        }
    }

    /// Takes a borrower out of the queue. What it was granted and did not take
    /// goes to the next.
    pub(crate) fn leave(&mut self, borrower: u64, now: Instant) {
        match self.waiters.remove(&borrower).and_then(|w| w.grant) {
            Some(Grant::Idle(place, connection)) => self.returned(place, connection, now),
            Some(Grant::Open(place)) => self.free(place),
            Some(Grant::Down(..)) | None => {}
        }
    }

    /// The connection for `place` is open, and lent to whoever opened it.
    pub(crate) fn opened(&mut self, place: u64, now: Instant) {
        self.set(place, State::Lent);
        if let Some(held) = self.places.get_mut(&place) {
            held.born = now;
            let key = Arc::clone(&held.key);
            self.down.retain(|down| !down.key.same_server(&key));
        }
    }

    pub(crate) fn finishing(&mut self, place: u64, now: Instant) {
        self.set(place, State::Finishing(now));
    }

    pub(crate) fn returned(&mut self, place: u64, connection: C, now: Instant) {
        self.set(place, State::Idle(now, connection));
    }

    /// The connection of `place` has died and nobody told, some time since it was lent
    /// at `lent`. What was idle then has most likely died with it.
    pub(crate) fn died(&mut self, place: u64, lent: Instant) {
        let Some(key) = self.places.get(&place).map(|held| Arc::clone(&held.key)) else {
            return;
        };
        for held in self.places.values_mut() {
            let idle = matches!(held.state, State::Idle(since, _) if since <= lent);
            held.dead |= idle && held.key.same_server(&key);
        }
    }

    pub(crate) fn closing(&mut self, place: u64) {
        self.set(place, State::Closing);
    }

    /// The connection of `place` is gone.
    pub(crate) fn free(&mut self, place: u64) {
        self.places.remove(&place);
    }

    fn set(&mut self, place: u64, state: State<C>) {
        if let Some(held) = self.places.get_mut(&place) {
            held.state = state;
        }
    }

    /// Opening for `place` failed, and nobody ended it. Frees the place and
    /// says whether the borrower is to try again.
    pub(crate) fn refused(&mut self, place: u64, failure: &Failure, now: Instant) -> bool {
        let kind = failure.kind();
        let Some(Held { key, born, .. }) = self.places.remove(&place) else {
            return false;
        };
        let again = match kind {
            FailureKind::Unreachable | FailureKind::Busy => true,
            FailureKind::TimedOut => false,
            _ => return false,
        };
        let works = |held: &&Held<C>| {
            held.key.shares_limit(&key) && !matches!(held.state, State::Opening | State::Closing)
        };
        let mut working = self.places.values().filter(works);
        if working.any(|held| held.key.same_server(&key)) {
            let working = self.places.values().filter(works).count();
            if again {
                // It serves others, so it is not down: it has enough of them.
                self.lowered.retain(|old| !old.key.shares_limit(&key));
                self.lowered.push(Lowered {
                    key,
                    limit: working,
                    until: now + self.rules.lowered,
                });
            }
            return again;
        }
        let others = self
            .places
            .values()
            .any(|held| matches!(held.state, State::Opening) && held.key.same_server(&key));
        let known = self.down.iter_mut().find(|d| d.key.same_server(&key));
        let Some(down) = known else {
            self.down.push(Down {
                key,
                kind,
                said: failure.to_string().into(),
                since: now,
                retests: 0,
                next: now + self.rules.retest,
            });
            return again;
        };
        // Tries that began before the first one failed say nothing new.
        if born <= down.since {
            return again && down.retests < RETESTS;
        }
        if again && others {
            // Perhaps it is only the load of those who still sign in.
            down.next = now + self.rules.retest;
        } else {
            (down.kind, down.since) = (kind, now);
            down.said = failure.to_string().into();
            down.retests += 1;
            down.next = now
                + if down.retests < RETESTS {
                    self.rules.retest * 2
                } else {
                    self.rules.down
                };
        }
        again && down.retests < RETESTS
    }

    /// Serves whoever can be served now. Called after every change.
    pub(crate) fn settle(&mut self, now: Instant) -> Effects<C> {
        let mut effects = Effects {
            wake: Vec::new(),
            close: Vec::new(),
        };
        let due: Vec<u64> = self
            .places
            .iter()
            .filter(|(_, held)| {
                let over = self.ended || held.dead || self.due(held) <= now;
                matches!(held.state, State::Idle(..)) && over
            })
            .map(|(place, _)| *place)
            .collect();
        for place in due {
            self.retire(place, &mut effects);
        }
        self.lowered.retain(|lowered| lowered.until > now);
        let places = &self.places;
        self.down.retain(|down| {
            let tried = places.values().any(|held| {
                matches!(held.state, State::Opening) && held.key.same_server(&down.key)
            });
            let last = down.retests >= RETESTS;
            now < down.next || !last && (tried || now < down.next + self.rules.down)
        });
        let mut promised = Promised::default();
        let queue: Vec<u64> = self.waiters.keys().copied().collect();
        for borrower in queue {
            let Some(waiter) = self.waiters.get(&borrower).filter(|w| w.grant.is_none()) else {
                continue;
            };
            let (key, limit) = (Arc::clone(&waiter.key), waiter.limit);
            let until = match self.serve(borrower, &key, limit, now, &mut promised, &mut effects) {
                Ok(grant) => {
                    if !matches!(grant, Grant::Down(..)) {
                        self.passed(borrower, &key);
                    }
                    if let Some(waiter) = self.waiters.get_mut(&borrower) {
                        waiter.grant = Some(grant);
                        effects.wake.push(waiter.wake.clone());
                    }
                    continue;
                }
                Err(until) => until,
            };
            if let Some(waiter) = self.waiters.get_mut(&borrower)
                && waiter.until != until
            {
                waiter.until = until;
                effects.wake.push(waiter.wake.clone());
            }
        }
        effects
    }

    /// What `borrower` gets now, or when to look again if nothing changes.
    fn serve(
        &mut self,
        borrower: u64,
        key: &Arc<Key>,
        limit: usize,
        now: Instant,
        promised: &mut Promised,
        effects: &mut Effects<C>,
    ) -> Result<Grant<C>, Option<Instant>> {
        if let Some(grant) = self.lend(key) {
            return Ok(grant);
        }
        let down = self.down.iter().find(|d| d.key.same_server(key)).cloned();
        if let Some(down) = down.as_ref().filter(|down| down.retests >= RETESTS) {
            return Ok(Grant::Down(down.kind, Arc::clone(&down.said)));
        }
        if let Some(until) = self.expect(borrower, key, now, promised) {
            return Err(Some(until));
        }
        let lowered = self.lowered.iter().find(|l| l.key.shares_limit(key));
        let limit = lowered.map_or(limit, |lowered| lowered.limit.min(limit));
        let (all, closing) = self.count(key);
        let taken = |keys: &[Arc<Key>]| keys.iter().filter(|k| k.shares_limit(key)).count();
        if all < limit && taken(&promised.next) == 0 {
            if let Some(down) = down {
                let testing = self.places.values().any(|held| {
                    matches!(held.state, State::Opening)
                        && held.key.same_server(key)
                        && held.born > down.since
                });
                if testing || now < down.next {
                    return Err((!testing).then_some(down.next));
                }
            }
            let place = self.number();
            let held = Held {
                key: Arc::clone(key),
                born: now,
                state: State::Opening,
                dead: false,
            };
            self.places.insert(place, held);
            return Ok(Grant::Open(place));
        }
        let look = lowered.map(|lowered| lowered.until);
        // No room. Without a place that will be free anyway, retire an idle
        // connection that nobody waits for, or any once it is this one's turn.
        let waiter = &self.waiters[&borrower];
        let turn = waiter.passed >= waiter.limit;
        if turn {
            promised.next.push(Arc::clone(key));
        }
        let mut staying = all - closing + taken(&promised.places);
        while staying >= limit {
            let Some(place) = self.spare(borrower, key, turn) else {
                return Err(look);
            };
            self.retire(place, effects);
            staying -= 1;
        }
        promised.places.push(Arc::clone(key));
        Err(look)
    }

    /// The idle connection for `key` that was used last, so that the others get
    /// old enough to go.
    fn lend(&mut self, key: &Key) -> Option<Grant<C>> {
        // Before L9a's reuse by a later operation (phase 7), the opener must be
        // asked here whether the identity still holds, outside the lock: by
        // `Pool::borrow`, when it takes this grant.
        let (_, place) = self
            .places
            .iter()
            .filter_map(|(place, held)| match held.state {
                State::Idle(since, _) if *held.key == *key => Some((since, *place)),
                _ => None,
            })
            .max()?;
        let held = self.places.get_mut(&place)?;
        match std::mem::replace(&mut held.state, State::Lent) {
            State::Idle(_, connection) => Some(Grant::Idle(place, connection)),
            _ => None,
        }
    }

    /// Whether to wait for a connection that is finishing, and until when.
    fn expect(
        &mut self,
        borrower: u64,
        key: &Key,
        now: Instant,
        promised: &mut Promised,
    ) -> Option<Instant> {
        let (place, since) = self
            .places
            .iter()
            .find_map(|(place, held)| match held.state {
                State::Finishing(since)
                    if *held.key == *key
                        && now < since + self.rules.finishing
                        && !promised.finishing.contains(place) =>
                {
                    Some((*place, since))
                }
                _ => None,
            })?;
        let end = now + self.rules.finishing;
        let patience = *self.waiters.get_mut(&borrower)?.patience.get_or_insert(end);
        if patience <= now {
            return None;
        }
        promised.finishing.push(place);
        Some(patience.min(since + self.rules.finishing))
    }

    /// The connection idle longest under the limit of `key`: any at all, or one
    /// that nobody behind `borrower` can use.
    fn spare(&self, borrower: u64, key: &Key, any: bool) -> Option<u64> {
        let idle = |held: &Held<C>| matches!(held.state, State::Idle(..));
        let wanted = |key: &Key| {
            let behind = self.waiters.range(borrower + 1..);
            let users = behind.filter(|(_, w)| w.grant.is_none() && *w.key == *key);
            let same = |held: &&Held<C>| idle(held) && *held.key == *key;
            users.count() >= self.places.values().filter(same).count()
        };
        self.places
            .iter()
            .filter_map(|(place, held)| match held.state {
                State::Idle(since, _) if held.key.shares_limit(key) => Some((since, *place, held)),
                _ => None,
            })
            .filter(|(_, _, held)| any || !wanted(&held.key))
            .map(|(since, place, _)| (since, place))
            .min()
            .map(|(_, place)| place)
    }

    /// How many places count under the limit of `key`, and how many of them are
    /// closing.
    fn count(&self, key: &Key) -> (usize, usize) {
        let under = || self.places.values().filter(|h| h.key.shares_limit(key));
        let closing = under().filter(|held| matches!(held.state, State::Closing));
        (under().count(), closing.count())
    }

    /// Everyone who came before `borrower` and still waits was passed over.
    fn passed(&mut self, borrower: u64, key: &Key) {
        for (_, waiter) in self.waiters.range_mut(..borrower) {
            if waiter.grant.is_none() && waiter.key.shares_limit(key) {
                waiter.passed += 1;
            }
        }
    }

    fn retire(&mut self, place: u64, effects: &mut Effects<C>) {
        if let Some(held) = self.places.get_mut(&place)
            && let State::Idle(_, connection) = std::mem::replace(&mut held.state, State::Closing)
        {
            effects.close.push((place, connection));
        }
    }

    /// When a connection is to be closed if it is idle then.
    fn due(&self, held: &Held<C>) -> Instant {
        let old = held.born + self.rules.age;
        match held.state {
            State::Idle(since, _) => old.min(since + self.rules.idle),
            _ => old,
        }
    }
}
