//! `Answers` against real `git`, with helpers that count how often they are asked.

mod home;

use std::sync::{Arc, Barrier};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel};
use gwz_credentials::{Answer, Answers, HelperError, Purpose};
use home::{Home, within};

const ADDRESS: &str = "https://example.com/a.git";
const MINUTE: Duration = Duration::from_secs(60);

type Given = Result<Arc<Answer>, Arc<HelperError>>;

fn home(name: &str, mode: &str) -> Home {
    let home = Home::new(&format!("answers-{name}"));
    home.config(&[home.helper(mode)], "");
    home
}

fn fetch(answers: &Answers, home: &Home, call: &CallContext, address: &str) -> Given {
    answers.ask(call, home.git(), address, None, Purpose::Fetch)
}

/// What `count` threads get that ask for the same at the same time.
fn at_once(count: usize, answers: &Answers, home: &Home) -> Vec<Given> {
    let start = Barrier::new(count);
    thread::scope(|scope| {
        let one = || {
            start.wait();
            fetch(answers, home, &within(60), ADDRESS)
        };
        let threads: Vec<_> = (0..count).map(|_| scope.spawn(one)).collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

/// Waits until a helper has been asked.
fn wait_for_helper(home: &Home) {
    let end = Instant::now() + Duration::from_secs(30);
    while home.asked().is_empty() {
        assert!(Instant::now() < end, "no helper was asked");
        sleep(Duration::from_millis(20));
    }
}

#[test]
fn threads_with_one_key_ask_once_and_share_the_answer() {
    let home = home("threads", "later:p");
    let answers = Answers::new(MINUTE);
    let given = at_once(32, &answers, &home);
    let first = given[0].as_ref().unwrap();
    assert_eq!(first.password.expose(), "p");
    assert!(
        given
            .iter()
            .all(|g| Arc::ptr_eq(g.as_ref().unwrap(), first))
    );
    assert_eq!(home.asked().len(), 1);
}

#[test]
fn the_key_is_origin_path_user_name_and_purpose() {
    use Purpose::{Fetch, Push};
    let home = home("keys", "answer:p");
    let answers = Answers::new(MINUTE);
    // Address, user name, purpose, and the number of the answer it must get.
    let asks = [
        (ADDRESS, None, Fetch, 0),
        ("HTTPS://EXAMPLE.com/a.git", None, Fetch, 0),
        ("https://example.com:443/a.git", None, Fetch, 0),
        ("https://example.com:/a.git", None, Fetch, 0),
        ("https://example.com/b.git", None, Fetch, 1),
        ("https://example.com/A.git", None, Fetch, 2),
        (ADDRESS, None, Push, 3),
        (ADDRESS, Some("one"), Fetch, 4),
        (ADDRESS, Some("two"), Fetch, 5),
        (ADDRESS, Some("One"), Fetch, 6),
        ("https://example.com:8443/a.git", None, Fetch, 7),
        ("http://example.com/a.git", None, Fetch, 8),
        ("http://example.com:80/a.git", None, Fetch, 8),
        ("https://example.org/a.git", None, Fetch, 9),
        (ADDRESS, Some("one"), Fetch, 4),
    ];
    let mut got: Vec<Arc<Answer>> = Vec::new();
    for (address, user, purpose, number) in asks {
        let answer = answers
            .ask(&within(60), home.git(), address, user, purpose)
            .unwrap();
        match got.get(number) {
            Some(first) => assert!(Arc::ptr_eq(first, &answer), "{address} {user:?}"),
            None => {
                assert!(!got.iter().any(|a| Arc::ptr_eq(a, &answer)), "{address}");
                got.push(answer);
            }
        }
        assert_eq!(
            home.asked().len(),
            got.len(),
            "{address} {user:?} {purpose:?}"
        );
    }
}

#[test]
fn a_refused_answer_is_not_offered_or_asked_for_again() {
    let home = home("refused", "answer:p");
    let answers = Answers::new(MINUTE);
    let other = "https://example.com/b.git";
    let first = fetch(&answers, &home, &within(60), ADDRESS).unwrap();
    let second = fetch(&answers, &home, &within(60), other).unwrap();
    // An answer of an earlier command, with the same text, is not the one kept.
    let older = fetch(&Answers::new(MINUTE), &home, &within(60), ADDRESS).unwrap();
    answers.refused(&older);
    let still = fetch(&answers, &home, &within(60), ADDRESS).unwrap();
    assert!(Arc::ptr_eq(&first, &still));

    answers.refused(&first);
    answers.refused(&first);
    let asked = home.asked().len();
    for _ in 0..2 {
        let error = fetch(&answers, &home, &within(60), ADDRESS).unwrap_err();
        assert!(matches!(*error, HelperError::Refused), "{error:?}");
    }
    let kept = fetch(&answers, &home, &within(60), other).unwrap();
    assert!(Arc::ptr_eq(&second, &kept));
    assert_eq!(home.asked().len(), asked);
}

#[test]
fn a_failure_is_asked_for_once() {
    let home = home("failing", "laterfail");
    let answers = Answers::new(MINUTE);
    let mut given = at_once(8, &answers, &home);
    given.push(fetch(&answers, &home, &within(60), ADDRESS));
    for result in given {
        let error = result.unwrap_err();
        assert!(
            matches!(*error, HelperError::Failed { code: Some(3), .. }),
            "{error:?}"
        );
    }
    assert_eq!(home.asked().len(), 1);
}

#[test]
fn a_helper_over_its_limit_is_not_asked_again() {
    let home = home("limit", "stall");
    let answers = Answers::new(Duration::from_secs(5));
    let mut given = at_once(4, &answers, &home);
    given.push(fetch(&answers, &home, &within(60), ADDRESS));
    for result in given {
        let error = result.unwrap_err();
        assert!(matches!(*error, HelperError::TimedOut), "{error:?}");
    }
    assert_eq!(home.asked().len(), 1);
}

#[test]
fn the_deadline_of_the_asking_caller_is_not_remembered() {
    let home = home("deadline", "first:p");
    let answers = Answers::new(MINUTE);
    let error = fetch(&answers, &home, &within(5), ADDRESS).unwrap_err();
    assert!(matches!(*error, HelperError::TimedOut), "{error:?}");
    let answer = fetch(&answers, &home, &within(60), ADDRESS).unwrap();
    assert_eq!(answer.password.expose(), "p");
    assert_eq!(home.asked().len(), 2);
}

#[test]
fn when_the_asking_caller_is_cancelled_one_that_waits_asks() {
    let home = home("handover", "first:p");
    let answers = Answers::new(MINUTE);
    let cancel = Cancel::new();
    let asker = CallContext::new(cancel.clone(), None);
    thread::scope(|scope| {
        let first = scope.spawn(|| fetch(&answers, &home, &asker, ADDRESS));
        wait_for_helper(&home);
        let waiting: Vec<_> = (0..3)
            .map(|_| scope.spawn(|| fetch(&answers, &home, &within(60), ADDRESS)))
            .collect();
        sleep(Duration::from_millis(500));
        cancel.cancel();
        let error = first.join().unwrap().unwrap_err();
        assert!(matches!(*error, HelperError::Cancelled), "{error:?}");
        let got: Vec<_> = waiting
            .into_iter()
            .map(|t| t.join().unwrap().unwrap())
            .collect();
        assert!(got.iter().all(|a| Arc::ptr_eq(a, &got[0])));
    });
    assert_eq!(home.asked().len(), 2);
}

#[test]
fn a_waiter_leaves_at_its_own_cancel_and_deadline() {
    let home = home("waiter", "stall");
    let answers = Answers::new(MINUTE);
    let cancel = Cancel::new();
    let asker = CallContext::new(cancel.clone(), None);
    // How long after its context ended each waiter came back.
    let mut cancelled = Vec::new();
    let mut late = Vec::new();
    thread::scope(|scope| {
        let first = scope.spawn(|| fetch(&answers, &home, &asker, ADDRESS));
        wait_for_helper(&home);
        for _ in 0..5 {
            let own = Cancel::new();
            let call = CallContext::new(own.clone(), None);
            let (theirs, there) = (&answers, &home);
            let waiter = scope.spawn(move || {
                let error = fetch(theirs, there, &call, ADDRESS).unwrap_err();
                (error, Instant::now())
            });
            sleep(Duration::from_millis(100));
            let began = Instant::now();
            own.cancel();
            let (error, ended) = waiter.join().unwrap();
            assert!(matches!(*error, HelperError::Cancelled), "{error:?}");
            cancelled.push(ended.saturating_duration_since(began));

            let deadline = Instant::now() + Duration::from_millis(100);
            let call = CallContext::new(Cancel::new(), Some(deadline));
            let error = fetch(&answers, &home, &call, ADDRESS).unwrap_err();
            assert!(matches!(*error, HelperError::TimedOut), "{error:?}");
            late.push(Instant::now().saturating_duration_since(deadline));
        }
        cancel.cancel();
        assert!(first.join().unwrap().is_err());
    });
    assert_eq!(home.asked().len(), 1);
    // The best of five, so that one pause of a busy machine does not count.
    for times in [cancelled, late] {
        let best = times.iter().min().unwrap();
        assert!(*best < Duration::from_millis(200), "{times:?}");
        assert!(
            times.iter().all(|t| *t < Duration::from_secs(5)),
            "{times:?}"
        );
    }
}

#[test]
fn nothing_shown_holds_the_address_the_name_or_the_password() {
    let marked = "https://marker-host.example/MARKER-path";
    let user = Some("MARKER-user");
    let home = home("marker", "answer:MARKER-password");
    let answers = Answers::new(MINUTE);
    let ask = |home: &Home, address: &str| {
        answers.ask(&within(60), home.git(), address, user, Purpose::Fetch)
    };
    let answer = ask(&home, marked).unwrap();
    let mut shown = format!("{answer:?} {answers:?}");
    answers.refused(&answer);
    let mut errors = vec![
        ask(&home, marked).unwrap_err(),
        ask(&home, "https://MARKER@example.com/x").unwrap_err(),
    ];
    home.config(&[home.helper("fail:3")], "");
    errors.push(ask(&home, "https://marker-host.example/MARKER-two").unwrap_err());
    let stopped = Cancel::new();
    stopped.cancel();
    let call = CallContext::new(stopped, None);
    errors.push(
        answers
            .ask(&call, home.git(), marked, user, Purpose::Push)
            .unwrap_err(),
    );
    for error in errors {
        shown.push_str(&format!(" {error} {error:?}"));
    }
    shown.push_str(&format!(" {answers:?}"));
    let shown = shown.to_lowercase();
    assert!(
        !shown.contains("marker") && !shown.contains("not-a-secret"),
        "{shown}"
    );
}

#[test]
fn dropping_it_drops_the_answers() {
    let home = home("dropped", "answer:p");
    let answers = Answers::new(MINUTE);
    let answer = fetch(&answers, &home, &within(60), ADDRESS).unwrap();
    let kept = Arc::downgrade(&answer);
    drop(answer);
    assert!(kept.upgrade().is_some());
    drop(answers);
    assert!(kept.upgrade().is_none());
}
