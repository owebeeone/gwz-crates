//! One test or more for each rule the pool keeps, on a clock the test moves.
//! The names L8 to L15 are those of the plan's list of learnings.

mod common;

use std::sync::Arc;

use common::{Doing, World, key, secs};
use gwz_connect::{Cancel, FailureKind};
use gwz_pool::{Key, Rules};

/// L8: what happens to one operation leaves the connections of others alone.
#[test]
fn l8_cancelling_one_operation_leaves_the_connections_of_others() {
    let mut world = World::new();
    let git = key("host", "a");
    let first = world.take(&git, 3);
    let second = world.take(&git, 3);
    let done = world.take(&git, 3);
    world.cleans(done);
    world.cancel(first);
    assert_eq!(world.closing(), [1], "only the one it held");
    assert_eq!(world.doing(second), Doing::Has(2));
    // The idle one outlives the operation that opened it, and serves another.
    let third = world.borrow(&git, 3);
    assert_eq!(world.doing(third), Doing::Has(3));
    assert!(world.hub.lock().leases[&third].report().reused);
    assert!(!world.hub.lock().leases[&second].report().reused);
}

#[test]
fn l8_a_cancelled_open_gives_its_place_to_the_next() {
    let mut world = World::new();
    let git = key("host", "a");
    let first = world.borrow(&git, 1);
    let second = world.borrow(&git, 1);
    let third = world.borrow(&git, 1);
    world.cancel(second);
    assert_eq!(world.doing(second), Doing::Failed(FailureKind::Cancelled));
    assert_eq!(world.doing(first), Doing::Opening);
    world.cancel(first);
    assert_eq!(world.doing(first), Doing::Failed(FailureKind::Cancelled));
    assert_eq!(world.doing(third), Doing::Opening);
}

/// L9: every part of the key counts.
#[test]
fn l9_a_connection_serves_only_an_equal_key() {
    let git = key("host", "a");
    let others = [
        key("host", "b"),
        key("other", "a"),
        Key {
            port: 2222,
            ..git.clone()
        },
        Key {
            user: Some("me".into()),
            ..git.clone()
        },
        Key {
            user: None,
            ..git.clone()
        },
        Key {
            scheme: "https",
            ..git.clone()
        },
    ];
    for other in others {
        let mut world = World::new();
        let first = world.take(&git, 8);
        world.cleans(first);
        let second = world.borrow(&other, 8);
        assert_eq!(world.doing(second), Doing::Opening, "{other:?}");
        world.opens(second);
        world.cleans(second);
        let third = world.borrow(&other, 8);
        assert_eq!(world.doing(third), Doing::Has(2));
        let fourth = world.borrow(&git, 8);
        assert_eq!(world.doing(fourth), Doing::Has(1));
    }
}

/// L10: a connection counts until it is closed, or back clean.
#[test]
fn l10_a_connection_counts_until_it_is_clean_or_closed() {
    let mut world = World::new();
    let git = key("host", "a");
    let push = world.take(&git, 1);
    let next = world.borrow(&git, 1);
    world.finishing(push);
    world.pass(secs(100));
    assert_eq!(world.doing(next), Doing::Waiting, "a hook is still running");
    world.cleans(push);
    assert_eq!(world.doing(next), Doing::Has(1));
    // One that does not come back clean serves nobody, and counts until closed.
    let last = world.borrow(&git, 1);
    world.finishing(next);
    world.breaks(next);
    world.pass(secs(100));
    assert_eq!(world.doing(last), Doing::Waiting);
    world.closed(1);
    assert_eq!(world.doing(last), Doing::Opening);
}

/// L10a: opens and closes all go on at the same time.
#[test]
fn l10a_no_open_or_close_waits_for_another() {
    let mut world = World::new();
    let git = key("host", "a");
    let old: Vec<usize> = (0..32).map(|_| world.take(&git, 64)).collect();
    for borrower in &old {
        world.breaks(*borrower);
    }
    assert_eq!(world.closing().len(), 32, "all begin to close at once");
    let new: Vec<usize> = (0..32).map(|_| world.borrow(&git, 64)).collect();
    assert_eq!(world.opening(), new, "all open at once, beside them");
    assert!(new.iter().all(|b| world.began(*b) == secs(0)));
    // Meanwhile the pool serves other hosts.
    let other = world.take(&key("other", "a"), 1);
    world.cleans(other);
}

/// L11: waiting a little for a connection that is about to be free is better
/// than opening another. The wait has an end.
#[test]
fn l11_a_borrower_waits_a_bounded_time_for_one_that_is_finishing() {
    let mut world = World::new();
    let git = key("host", "a");
    let first = world.take(&git, 8);
    world.finishing(first);
    let second = world.borrow(&git, 8);
    assert_eq!(world.doing(second), Doing::Waiting);
    // Each such connection is waited for by one borrower, and only if it fits.
    let third = world.borrow(&git, 8);
    let other = world.borrow(&key("host", "b"), 8);
    assert_eq!(world.opening(), [third, other]);
    world.pass(secs(1));
    world.cleans(first);
    assert_eq!(world.doing(second), Doing::Has(1));

    world.finishing(second);
    let fourth = world.borrow(&git, 8);
    world.pass(Rules::default().finishing - secs(1));
    assert_eq!(world.doing(fourth), Doing::Waiting);
    world.pass(secs(1));
    assert_eq!(world.doing(fourth), Doing::Opening);
    // It has been finishing for long, so nobody waits for it any more.
    let fifth = world.borrow(&git, 8);
    assert_eq!(world.doing(fifth), Doing::Opening);
}

#[test]
fn l11_the_wait_ends_when_the_connection_breaks_and_does_not_start_again() {
    let mut world = World::new();
    let git = key("host", "a");
    let (first, second) = (world.take(&git, 8), world.take(&git, 8));
    world.finishing(first);
    let waits = world.borrow(&git, 8);
    world.pass(secs(1));
    world.finishing(second);
    world.breaks(first);
    assert_eq!(world.doing(waits), Doing::Waiting, "for the second one");
    world.pass(secs(1));
    assert_eq!(world.doing(waits), Doing::Opening, "2 s in all");
}

#[test]
fn l11_the_wait_also_ends_for_one_that_was_in_the_queue_before() {
    let mut world = World::new();
    let git = key("host", "a");
    let (first, second) = (world.take(&git, 2), world.take(&git, 2));
    let waits = world.borrow(&git, 2);
    world.finishing(first);
    world.breaks(second);
    world.closed(2);
    assert_eq!(world.doing(waits), Doing::Waiting, "for the first one");
    world.pass(Rules::default().finishing);
    assert_eq!(world.doing(waits), Doing::Opening);
}

/// L12: a limit is a queue. The time for connecting starts when it is over.
#[test]
fn l12_sixty_four_requests_queue_under_a_limit_of_eight() {
    let mut world = World::new();
    let git = key("host", "a");
    let all: Vec<usize> = (0..64).map(|_| world.borrow(&git, 8)).collect();
    assert_eq!(world.opening(), all[..8]);
    for borrower in &all[..8] {
        world.opens(*borrower);
    }
    world.pass(secs(7200));
    for borrower in &all {
        assert!(matches!(world.doing(*borrower), Doing::Has(_)));
        world.breaks(*borrower);
        world.closed(world.closing()[0]);
        for next in world.opening() {
            assert_eq!(world.began(next), secs(7200), "only once it has a place");
            assert_eq!(next, borrower + 8, "in the order they came");
            world.opens(next);
            let state = world.hub.lock();
            assert_eq!(state.leases[&next].report().waiting, secs(7200));
            assert_eq!(state.leases[&next].report().attempts, 1);
        }
        assert!(world.hub.lock().open.len() <= 8);
    }
    assert!(world.hub.lock().failures.is_empty());
}

/// L13: a borrower either gets the connection or is cancelled. In neither case
/// is the connection lost, or closed under somebody else.
#[test]
fn l13_returning_and_cancelling_are_one_decision() {
    let git = key("host", "a");
    let mut world = World::new();
    let first = world.take(&git, 1);
    let second = world.borrow(&git, 1);
    let third = world.borrow(&git, 1);
    // Cancelled first: the connection passes it by.
    world.cancel(second);
    world.cleans(first);
    assert_eq!(world.doing(second), Doing::Failed(FailureKind::Cancelled));
    assert_eq!(world.doing(third), Doing::Has(1));
    // Returned first: a late cancel of the one who had it changes nothing.
    world.cleans(third);
    let fourth = world.borrow(&git, 1);
    world.cancel(third);
    assert_eq!(world.doing(fourth), Doing::Has(1));
    assert!(world.closing().is_empty());
}

#[test]
fn l13_what_a_cancelled_borrower_was_just_granted_goes_to_the_next() {
    let git = key("host", "a");
    let mut world = World::new();
    let first = world.take(&git, 1);
    let second = world.borrow(&git, 1);
    let third = world.borrow(&git, 1);
    world.cancels_as(second, |world| world.lease(first).expect("it").clean());
    assert_eq!(world.doing(second), Doing::Failed(FailureKind::Cancelled));
    assert_eq!(world.doing(third), Doing::Has(1));
    // The same for a place in which nothing is opened yet.
    let fourth = world.borrow(&git, 1);
    let fifth = world.borrow(&git, 1);
    world.breaks(third);
    world.cancels_as(fourth, |world| {
        let place = world.hub.lock().closing.remove(&1);
        drop(place);
    });
    assert_eq!(world.doing(fourth), Doing::Failed(FailureKind::Cancelled));
    assert_eq!(world.doing(fifth), Doing::Opening);
}

#[test]
fn l13_an_open_that_succeeds_for_a_cancelled_borrower_is_closed() {
    let mut world = World::new();
    let git = key("host", "a");
    let first = world.borrow(&git, 1);
    let second = world.borrow(&git, 1);
    world.cancels_as(first, |world| world.hub.decide_open(first));
    assert_eq!(world.doing(first), Doing::Failed(FailureKind::Cancelled));
    assert_eq!(world.closing(), [1]);
    assert_eq!(world.doing(second), Doing::Waiting);
    world.closed(1);
    assert_eq!(world.doing(second), Doing::Opening);
}

/// L14: 60 s idle, 10 minutes in all, and nothing in use is cut off.
#[test]
fn l14_idle_and_old_connections_are_closed() {
    let mut world = World::new();
    let git = key("host", "a");
    let first = world.take(&git, 8);
    world.pass(secs(100));
    world.cleans(first);
    world.pass(secs(59));
    world.tend();
    assert!(world.closing().is_empty(), "counted from its return");
    world.pass(secs(1));
    world.tend();
    assert_eq!(world.closing(), [1]);

    // Used every 50 s it lives 10 minutes, and then not a second more.
    let mut user = world.take(&git, 8);
    for _ in 0..11 {
        world.pass(secs(50));
        world.cleans(user);
        user = world.borrow(&git, 8);
        assert_eq!(world.doing(user), Doing::Has(2));
    }
    world.pass(secs(49));
    world.cleans(user);
    world.tend();
    assert_eq!(world.closing(), [1], "599 s old");
    let user = world.borrow(&git, 8);
    world.pass(secs(1000));
    world.tend();
    assert_eq!(world.closing(), [1], "in use, however old");
    world.cleans(user);
    assert_eq!(world.closing(), [1, 2]);
}

#[test]
fn l14_an_idle_connection_that_is_due_is_not_lent() {
    let mut world = World::new();
    let git = key("host", "a");
    let first = world.take(&git, 8);
    world.cleans(first);
    world.pass(secs(60));
    let second = world.borrow(&git, 8);
    assert_eq!(world.doing(second), Doing::Opening);
    assert_eq!(world.closing(), [1]);
}

#[test]
fn l14_the_connection_used_last_is_lent_first_so_that_the_others_can_go() {
    let mut world = World::new();
    let git = key("host", "a");
    let (first, second) = (world.take(&git, 8), world.take(&git, 8));
    world.cleans(second);
    world.pass(secs(1));
    world.cleans(first);
    let next = world.borrow(&git, 8);
    assert_eq!(world.doing(next), Doing::Has(1));
}

/// A network that changed is noticed once, and not again for each connection.
#[test]
fn l14_connections_that_were_idle_beside_a_dead_one_are_not_lent() {
    let mut world = World::new();
    let git = key("host", "a");
    let others = [key("other", "a"), key("host", "b")];
    let idle: Vec<_> = (0..4).map(|_| world.take(&git, 8)).collect();
    let [other, same_server] = others.map(|key| world.take(&key, 8));
    let later = world.take(&git, 8);
    let used = world.take(&git, 8);
    for user in [idle, vec![other, same_server]].concat() {
        world.cleans(user);
    }
    world.pass(secs(1));
    let unlucky = world.borrow(&git, 8);
    assert_eq!(world.doing(unlucky), Doing::Has(4));
    world.pass(secs(3));
    // The server answered on this one meanwhile.
    world.cleans(later);
    world.died(unlucky);
    assert_eq!(world.closing(), [1, 2, 3, 4, 6], "of that server, and old");
    let next = world.borrow(&git, 8);
    assert_eq!(world.doing(next), Doing::Has(7));
    assert_eq!(world.doing(used), Doing::Has(8));
}

/// L14a: one limit for a host and user, whatever the port.
#[test]
fn l14a_the_limit_counts_a_host_and_user_across_ports() {
    let mut world = World::new();
    let git = key("host", "a");
    let port = Key {
        port: 2222,
        ..git.clone()
    };
    let me = Key {
        user: Some("me".into()),
        ..git.clone()
    };
    world.take(&git, 2);
    world.take(&port, 2);
    let third = world.borrow(&git, 2);
    let fourth = world.borrow(&port, 2);
    assert_eq!(world.waiting(), [third, fourth]);
    world.take(&me, 2);
    world.take(&key("other", "a"), 2);
}

#[test]
fn l14a_a_host_that_refuses_for_load_gets_fewer_for_a_while() {
    let mut world = World::new();
    let git = key("host", "a");
    let all: Vec<usize> = (0..32).map(|_| world.borrow(&git, 32)).collect();
    for borrower in &all[..8] {
        world.opens(*borrower);
    }
    world.all_fail(&all[8..], FailureKind::Busy);
    assert_eq!(world.waiting(), all[8..], "nobody fails for it");
    for borrower in &all[..24] {
        assert!(matches!(world.doing(*borrower), Doing::Has(_)));
        world.cleans(*borrower);
        assert!(world.opening().is_empty(), "eight serve them all");
    }
    assert_eq!(world.hub.lock().open.len(), 8);
    // After a while it is tried with more again.
    let more: Vec<usize> = (0..8).map(|_| world.borrow(&git, 32)).collect();
    assert_eq!(world.waiting(), more);
    world.pass(Rules::default().lowered);
    assert_eq!(world.opening(), more);
}

/// Until one of the others has signed in, nobody can tell a host that refuses for
/// load from one that is down. So nobody fails, however long that takes.
#[test]
fn l14a_a_host_that_refuses_for_load_while_others_sign_in_is_not_down() {
    for kind in [FailureKind::Busy, FailureKind::Unreachable] {
        let mut world = World::new();
        let git = key("host", "a");
        let mut all: Vec<usize> = (0..32).map(|_| world.borrow(&git, 32)).collect();
        world.all_fail(&all[10..], kind);
        for _ in 0..8 {
            world.pass(secs(1) / 2);
            assert_eq!(world.opening(), all[..10]);
            world.pass(secs(1) / 2);
            assert_eq!(world.opening(), all[..11], "one tries for all");
            world.fails(all[10], kind);
        }
        all.push(world.borrow(&git, 32));
        assert_eq!(
            world.waiting(),
            all[10..],
            "nobody fails, not even a new one"
        );
        for borrower in &all[..10] {
            world.opens(*borrower);
        }
        world.all_fail(&world.opening(), kind);
        for borrower in &all {
            assert!(matches!(world.doing(*borrower), Doing::Has(_)));
            world.cleans(*borrower);
        }
        assert_eq!(world.hub.lock().opened, 10, "ten serve them all");
    }
}

/// When the others fail too, the host is down as soon as two tries say so.
#[test]
fn l14a_a_host_that_nobody_can_sign_in_to_is_down_after_two_retests() {
    let mut world = World::new();
    let git = key("host", "a");
    let all: Vec<usize> = (0..8).map(|_| world.borrow(&git, 8)).collect();
    world.all_fail(&all[2..], FailureKind::Busy);
    world.pass(secs(1));
    world.fails(all[2], FailureKind::Busy);
    world.all_fail(&all[..2], FailureKind::Busy);
    for pause in [1, 2] {
        assert_eq!(world.waiting(), all);
        world.pass(secs(pause));
        assert_eq!(world.opening(), all[..1]);
        world.fails(all[0], FailureKind::Busy);
    }
    for borrower in &all {
        assert_eq!(world.doing(*borrower), Doing::Failed(FailureKind::Busy));
    }
    let said = world.hub.lock().failures[&all[1]].to_string();
    assert_eq!(said, "the test says so, also when it was tried again");
}

/// The limit is for the host and user, so what is open on another port counts.
#[test]
fn l14a_a_refusal_lowers_the_limit_to_all_that_work() {
    let mut world = World::new();
    let git = key("host", "a");
    let port = Key {
        port: 2222,
        ..git.clone()
    };
    let users: Vec<usize> = (0..3).map(|_| world.take(&git, 8)).collect();
    let other = world.take(&port, 8);
    let refused = world.borrow(&port, 8);
    world.fails(refused, FailureKind::Busy);
    assert_eq!(world.doing(refused), Doing::Waiting);
    world.breaks(users[0]);
    world.closed(1);
    assert_eq!(world.doing(refused), Doing::Opening, "3 of 4 are left");
    world.opens(refused);
    world.cleans(other);
}

#[test]
fn l14a_a_refused_connect_is_tried_again_and_a_timeout_is_not() {
    let mut world = World::new();
    let git = key("host", "a");
    let first = world.borrow(&git, 8);
    world.fails(first, FailureKind::Unreachable);
    assert_eq!(world.doing(first), Doing::Waiting);
    world.pass(Rules::default().retest);
    world.opens(first);
    assert_eq!(world.hub.lock().leases[&first].report().attempts, 2);
    world.breaks(first);
    // It answered, so the next failure is a first one again.
    let second = world.borrow(&git, 8);
    world.fails(second, FailureKind::Unreachable);
    assert_eq!(world.doing(second), Doing::Waiting);

    let other = world.borrow(&key("other", "a"), 8);
    world.fails(other, FailureKind::TimedOut);
    assert_eq!(world.doing(other), Doing::Failed(FailureKind::TimedOut));
    let refused = world.borrow(&key("third", "a"), 8);
    world.fails(refused, FailureKind::SignInRefused);
    assert_eq!(
        world.doing(refused),
        Doing::Failed(FailureKind::SignInRefused)
    );
}

#[test]
fn l14a_the_members_of_a_dead_host_share_two_retests_and_fail_together() {
    for kind in [FailureKind::Unreachable, FailureKind::Busy] {
        let mut world = World::new();
        let git = key("host", "a");
        let port = Key {
            port: 2222,
            ..git.clone()
        };
        let all: Vec<usize> = (0..32).map(|_| world.borrow(&git, 8)).collect();
        world.all_fail(&all[..8], kind);
        assert_eq!(world.waiting(), all);
        // Another port is another server.
        world.take(&port, 8);
        for pause in [1, 2] {
            world.pass(secs(pause) - secs(1) / 2);
            assert!(world.opening().is_empty());
            world.pass(secs(1) / 2);
            assert_eq!(world.opening(), all[..1], "one tries for all");
            world.fails(all[0], kind);
        }
        for borrower in &all {
            assert_eq!(world.doing(*borrower), Doing::Failed(kind));
        }
        assert_eq!(world.hub.lock().tried, 8 + 1 + 2);
        // Those who come right after fail too, and later it is tried again.
        let late = world.borrow(&git, 8);
        assert_eq!(world.doing(late), Doing::Failed(kind));
        assert_eq!(
            world.hub.lock().failures[&late]
                .report()
                .map(|r| r.attempts),
            Some(0)
        );
        world.pass(Rules::default().down);
        let later = world.borrow(&git, 8);
        assert_eq!(world.doing(later), Doing::Opening);
    }
}

/// A refusal while others sign in may be their load. A host that says nothing at all is
/// not explained by it, so that counts.
#[test]
fn l14a_a_retest_without_an_answer_counts_while_others_sign_in() {
    let mut world = World::new();
    let git = key("host", "a");
    let all: Vec<usize> = (0..8).map(|_| world.borrow(&git, 8)).collect();
    world.all_fail(&all[2..], FailureKind::Busy);
    world.pass(secs(1));
    world.fails(all[2], FailureKind::TimedOut);
    assert_eq!(world.doing(all[2]), Doing::Failed(FailureKind::TimedOut));
    world.pass(secs(1));
    assert_eq!(world.opening(), all[..2], "after the first it takes longer");
    world.pass(secs(1));
    assert_eq!(world.opening(), [all[0], all[1], all[3]]);
    world.fails(all[3], FailureKind::TimedOut);
    for borrower in &all[2..] {
        assert_eq!(world.doing(*borrower), Doing::Failed(FailureKind::TimedOut));
    }
    assert_eq!(world.opening(), all[..2], "they may still get through");
    world.opens(all[0]);
}

/// Only who signs in to the same server can be the reason for its refusals.
#[test]
fn l14a_a_dead_host_fails_while_another_host_is_connected_to() {
    let mut world = World::new();
    let git = key("host", "a");
    let port = Key {
        port: 2222,
        ..git.clone()
    };
    let others = [world.borrow(&key("other", "a"), 8), world.borrow(&port, 8)];
    let all: Vec<usize> = (0..4).map(|_| world.borrow(&git, 8)).collect();
    world.all_fail(&all, FailureKind::Unreachable);
    for pause in [1, 2] {
        assert_eq!(world.waiting(), all);
        world.pass(secs(pause));
        world.fails(all[0], FailureKind::Unreachable);
    }
    for borrower in &all {
        let failed = Doing::Failed(FailureKind::Unreachable);
        assert_eq!(world.doing(*borrower), failed);
    }
    assert_eq!(world.opening(), others);
}

#[test]
fn l14a_a_cancelled_retest_passes_to_the_next() {
    let mut world = World::new();
    let git = key("host", "a");
    let all: Vec<usize> = (0..3).map(|_| world.borrow(&git, 8)).collect();
    world.all_fail(&all, FailureKind::Unreachable);
    world.pass(secs(1));
    assert_eq!(world.opening(), all[..1]);
    world.cancel(all[0]);
    assert_eq!(world.opening(), all[1..2]);
    world.opens(all[1]);
    assert_eq!(world.opening(), all[2..], "it answers, so all go on");
}

/// L15: a key that has every place cannot keep another one out.
#[test]
fn l15_one_credential_cannot_starve_another() {
    for limit in [1, 2, 8] {
        let mut world = World::new();
        let (a, b) = (key("host", "a"), key("host", "b"));
        let mut users: Vec<usize> = (0..limit).map(|_| world.take(&a, limit)).collect();
        let mut queue: Vec<usize> = Vec::new();
        let other = world.borrow(&b, limit);
        queue.extend((0..limit * 3).map(|_| world.borrow(&a, limit)));
        let mut later = 0;
        while world.closing().is_empty() {
            // There is always another request for `a`, and it is always quick.
            world.cleans(users.remove(0));
            if world.closing().is_empty() {
                users.push(queue.remove(0));
                later += 1;
            }
            assert!(later <= limit, "passed over too often");
        }
        assert_eq!(later, limit, "a few may go first, that saves connections");
        let place = world.closing()[0];
        world.closed(place);
        assert_eq!(world.doing(other), Doing::Opening);
        // Nor does it take more than one place for it.
        world.opens(other);
        assert_eq!(world.hub.lock().opened, limit + 1);
    }
}

/// An idle connection that nobody waits for makes way at once.
#[test]
fn l15_an_idle_connection_makes_way_for_another_key() {
    let mut world = World::new();
    let (a, b) = (key("host", "a"), key("host", "b"));
    let (first, second) = (world.take(&a, 2), world.take(&a, 2));
    world.cleans(second);
    world.pass(secs(1));
    world.cleans(first);
    let other = world.borrow(&b, 2);
    assert_eq!(world.closing(), [2], "the one idle longest, and only one");
    assert_eq!(world.doing(other), Doing::Waiting);
    world.closed(2);
    assert_eq!(world.doing(other), Doing::Opening);
}

/// Borrowers with a small limit get their turn beside those with a large one.
#[test]
fn a_small_limit_gets_its_turn_beside_a_large_one() {
    let mut world = World::new();
    let git = key("host", "a");
    let mut users: Vec<usize> = (0..4).map(|_| world.take(&git, 4)).collect();
    let small = world.borrow(&key("host", "b"), 1);
    let queue: Vec<usize> = (0..8).map(|_| world.borrow(&git, 4)).collect();
    for step in 0..12 {
        if world.doing(small) != Doing::Waiting {
            break;
        }
        assert!(step < 11, "it never gets its turn");
        world.cleans(users.remove(0));
        for number in world.closing() {
            world.closed(number);
        }
        let has = |b: &&usize| matches!(world.doing(**b), Doing::Has(_)) && !users.contains(b);
        let more: Vec<usize> = queue.iter().filter(has).copied().collect();
        users.extend(more);
    }
    assert!(world.hub.lock().open.is_empty(), "it is alone, as it asked");
    world.opens(small);
    world.breaks(small);
    world.closed(5);
    assert!(!world.opening().is_empty(), "and then the others go on");
}

#[test]
fn dropping_the_pool_closes_what_is_idle_and_later_what_was_lent() {
    let mut world = World::new();
    let git = key("host", "a");
    let (first, second) = (world.take(&git, 8), world.take(&git, 8));
    world.cleans(first);
    let weak = Arc::downgrade(world.pool());
    world.pool = None;
    assert!(weak.upgrade().is_none(), "no borrower's thread keeps it");
    assert_eq!(world.closing(), [1]);
    world.cleans(second);
    assert_eq!(world.closing(), [1, 2]);
}

#[test]
fn a_cancelled_call_opens_nothing() {
    let mut world = World::new();
    let cancel = Cancel::new();
    cancel.cancel();
    let borrower = world.borrow_with(&key("host", "a"), 8, cancel);
    assert_eq!(world.doing(borrower), Doing::Failed(FailureKind::Cancelled));
    assert_eq!(world.hub.lock().tried, 0);
}
