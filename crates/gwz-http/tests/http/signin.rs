//! Signing in with a user name and password: of the address, or of a credential helper.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Failure, FailureKind, IdentityKind, NameAlone, Service,
    SignInRules,
};
use gwz_http::Limits;

use crate::far::{Act, Mode, answer, context, good, list, open, read_all, serve};
use crate::guard::{Helper, basic, challenge, guarded, names, push, with_user};

/// The password that no text may show.
const MARKER: &str = "s3cretMARKER";

fn authorizations(requests: &[crate::far::Request]) -> Vec<bool> {
    let had = |request: &crate::far::Request| request.header("authorization").is_some();
    requests.iter().map(had).collect()
}

#[test]
fn a_helper_is_asked_after_a_refusal_and_once_for_a_path() {
    let server = serve(
        Mode::Plain,
        guarded(|target| {
            let password = if target.starts_with("/b/") {
                "other"
            } else {
                "pw1"
            };
            Some(format!("me:{password}"))
        }),
    );
    let helper = Helper::gives("once", "me", "pw1");
    let connector = helper.plain();
    let mut first = open(&connector, &server.address("a"), Service::UploadPackList).unwrap();
    assert_eq!(first.report().identity, Some(IdentityKind::Helper));
    read_all(&mut *first).unwrap();
    assert_eq!(helper.calls(), 1);
    assert_eq!(authorizations(&server.seen.requests()), [false, true]);
    // What was taken is sent at once, for the transfer and a later list.
    let mut fetch = open(&connector, &server.address("a"), Service::UploadPack).unwrap();
    fetch.write(&context(), b"want").unwrap();
    assert_eq!(read_all(&mut *fetch).unwrap(), b"got want");
    list(&connector, &server.address("a")).unwrap();
    assert_eq!(authorizations(&server.seen.requests())[2..], [true, true]);
    assert_eq!(helper.calls(), 1);

    for round in 0..2 {
        let failure = list(&connector, &server.address("b")).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::SignInRefused);
        let text = failure.to_string();
        assert!(
            text.starts_with("the server refused the user name"),
            "{text}"
        );
        assert!(text.ends_with("The server said: who are you"), "{text}");
        assert_eq!(helper.calls(), 2, "round {round}");
    }
    let tried = server.seen.requests();
    let tried = tried.iter().filter(|request| request.line.contains(" /b/"));
    let sent = tried.filter(|request| request.header("authorization").is_some());
    assert_eq!(sent.count(), 1, "a refused password was offered again");

    list(&connector, &server.address("c")).unwrap();
    assert_eq!(helper.calls(), 3);
}

#[test]
fn a_push_asks_for_itself() {
    let server = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
    let helper = Helper::gives("purpose", "me", "pw1");
    let connector = helper.plain();
    list(&connector, &server.address("a")).unwrap();
    let before = server.seen.requests().len();
    assert_eq!(
        push(&connector, &server.address("a"), b"refs", 4).unwrap(),
        b"got refs"
    );
    assert_eq!(helper.calls(), 2);
    // Not sent at once: the first request of a push is one the server may refuse.
    let requests = server.seen.requests();
    assert_eq!(authorizations(&requests[before..]), [false, true]);
    assert_eq!(requests[before].body, b"refs");
    assert_eq!(requests[before + 1].body, b"refs");
}

#[test]
fn many_callers_share_one_call_of_the_helper() {
    let server = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
    let helper = Helper::new("many", Some("sleep 1; echo username=me; echo password=pw1"));
    let connector = helper.plain();
    thread::scope(|scope| {
        for _ in 0..32 {
            scope.spawn(|| list(&connector, &server.address("a")).unwrap());
        }
    });
    assert_eq!(helper.calls(), 1);
}

#[test]
fn what_keeps_a_helper_from_answering_is_told_apart() {
    let server = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
    for (name, does, part) in [
        ("none", None, "no Git credential helper is configured"),
        ("declines", Some("exit 0"), "gave no user name and password"),
        ("fails", Some("exit 3"), "failed (exit code 3)"),
    ] {
        let helper = Helper::new(name, does);
        let failure = list(&helper.plain(), &server.address("a")).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::SignInRefused, "{failure}");
        assert!(failure.to_string().contains(part), "{name}: {failure}");
    }
}

/// A helper that would leave a file behind, if it were not ended first.
fn hanging(name: &str) -> (Helper, Helper) {
    let late = Helper::new(&format!("{name}-late"), None);
    let file = late.file("late").display().to_string().replace('\\', "/");
    let does = format!("sleep 3; echo late > '{file}'");
    let helper = Helper::new(name, Some(&does));
    (helper, late)
}

#[test]
fn a_cancel_returns_at_once_while_a_helper_hangs_and_ends_it() {
    let server = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
    let (helper, late) = hanging("cancel");
    let connector = helper.plain();
    let cancel = Cancel::new();
    let call = CallContext::new(cancel.clone(), None);
    let waiting = thread::spawn({
        let calls = helper.file("count");
        move || {
            let started = Instant::now();
            while !calls.exists() && started.elapsed() < Duration::from_secs(10) {
                thread::sleep(Duration::from_millis(10));
            }
            let cancelled = Instant::now();
            cancel.cancel();
            cancelled
        }
    });
    let address = server.address("a");
    let opened = connector.open(&call, &address, Service::UploadPackList, &Choice::default());
    let back = Instant::now();
    assert_eq!(opened.err().unwrap().kind(), FailureKind::Cancelled);
    let took = back - waiting.join().unwrap();
    assert!(took < Duration::from_millis(200), "{took:?}");
    thread::sleep(Duration::from_secs(4));
    assert!(!late.file("late").exists(), "the helper ran on");
}

#[test]
fn a_helper_that_takes_too_long_is_ended() {
    let server = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
    let (helper, late) = hanging("slow");
    let limits = Limits {
        sign_in: Duration::from_millis(700),
        ..Limits::default()
    };
    let started = Instant::now();
    let failure = list(&helper.connector(None, limits), &server.address("a")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
    assert!(started.elapsed() < Duration::from_secs(2));
    thread::sleep(Duration::from_secs(4));
    assert!(!late.file("late").exists(), "the helper ran on");
}

#[test]
fn a_new_round_does_not_start_the_time_of_a_sign_in_again() {
    let server = serve(Mode::Plain, |request| {
        let mut acts = vec![Act::Pause(Duration::from_millis(700))];
        acts.extend(match request.header("authorization") {
            None => challenge("Basic", ""),
            Some(_) => good(request),
        });
        acts
    });
    let helper = Helper::new(
        "rounds",
        Some("sleep 0.7; echo username=me; echo password=pw1"),
    );
    let limits = Limits {
        sign_in: Duration::from_secs(1),
        ..Limits::default()
    };
    let connector = helper.connector(None, limits);
    let failure = list(&connector, &server.address("a")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
    assert_eq!(failure.to_string(), "signing in took too long");
}

#[test]
fn a_redirect_does_not_start_the_time_of_a_sign_in_again() {
    let server = serve(Mode::Plain, |request| {
        let mut acts = vec![Act::Pause(Duration::from_millis(500))];
        let signed = request.header("authorization").is_some();
        acts.extend(match (signed, request.line.contains(" /to/")) {
            (false, _) => challenge("Basic", ""),
            (true, true) => good(request),
            (true, false) => {
                let to = "/to/info/refs?service=git-upload-pack";
                let head = format!("HTTP/1.1 302 x\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n");
                vec![Act::Send(head.into_bytes())]
            }
        });
        acts
    });
    let helper = Helper::gives("led", "me", "pw1");
    let limits = Limits {
        sign_in: Duration::from_millis(1300),
        ..Limits::default()
    };
    let connector = helper.connector(None, limits);
    let failure = list(&connector, &server.address("a")).unwrap_err();
    assert_eq!(failure.to_string(), "signing in took too long");
}

#[test]
fn the_user_and_password_of_the_address_come_first() {
    let server = serve(Mode::Plain, guarded(|_| Some("u@x:p:s#@".into())));
    let helper = Helper::gives("address", "other", "wrong");
    let connector = helper.plain();
    let address = with_user(&server, "u%40x:p%3As%23%40", "a");
    let mut exchange = open(&connector, &address, Service::UploadPackList).unwrap();
    assert_eq!(exchange.report().identity, Some(IdentityKind::Password));
    read_all(&mut *exchange).unwrap();
    assert_eq!(helper.calls(), 0);
    assert_eq!(authorizations(&server.seen.requests()), [false, true]);
}

/// The sign-ins that `server` got, in their order.
fn offered(server: &crate::far::Server) -> Vec<Option<String>> {
    let requests = server.seen.requests();
    let shown = |request: &crate::far::Request| request.header("authorization").map(str::to_owned);
    requests.iter().map(shown).collect()
}

/// How some servers take a token, and what Git sends for such an address.
#[test]
fn a_user_name_alone_is_sent_with_an_empty_password() {
    for (case, userinfo) in [("alone", "TOKEN123"), ("colon", "TOKEN123:")] {
        let server = serve(Mode::Plain, guarded(|_| Some("TOKEN123:".into())));
        let wrong = Helper::gives(&format!("{case}-wrong"), "other", "wrong");
        let none = Helper::new(&format!("{case}-none"), None);
        for helper in [&wrong, &none] {
            let connector = helper.plain();
            let address = with_user(&server, userinfo, "a");
            list(&connector, &address).unwrap();
            let mut fetch = open(&connector, &address, Service::UploadPack).unwrap();
            fetch.write(&context(), b"want").unwrap();
            assert_eq!(read_all(&mut *fetch).unwrap(), b"got want");
            for length in [4, 3 << 20] {
                push(&connector, &address, &vec![7; length], 1 << 16).unwrap();
            }
            assert_eq!(helper.calls(), 0);
        }
    }
}

#[test]
fn a_user_name_alone_is_not_sent_without_a_password_if_the_rules_say_so() {
    for (case, userinfo) in [("alone", "me"), ("colon", "me:")] {
        let server = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
        let helper = Helper::new(&format!("rule-{case}"), Some("echo password=pw1"));
        let connector = helper.plain();
        let connector = connector.ruled_by(|| Ok(names(NameAlone::AskHelper)));
        list(&connector, &with_user(&server, userinfo, "a")).unwrap();
        assert_eq!(offered(&server), [None, Some(basic("me:pw1"))], "{case}");
        assert_eq!(helper.calls(), 1);
    }
}

/// They are asked for when a remote is opened, until they are there, and then no more.
#[test]
fn rules_that_cannot_be_read_fail_the_call_before_anything_is_sent() {
    let server = serve(Mode::Plain, good);
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let connector = Helper::new("rules", None).plain().ruled_by(move || {
        match count.fetch_add(1, Ordering::SeqCst) {
            0 => Err(Failure::new(FailureKind::BadSetting, "no such word")),
            _ => Ok(SignInRules::default()),
        }
    });
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    let failure = list(&connector, &server.address("a")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::BadSetting);
    assert_eq!(server.seen.requests().len(), 0);
    for _ in 0..2 {
        list(&connector.clone(), &server.address("a")).unwrap();
    }
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[test]
fn a_helper_is_asked_once_after_what_the_address_holds_was_refused() {
    let (good, none) = (Some(basic("me:pw1")), None);
    for (case, userinfo) in [("name", "me"), ("empty", "me:"), ("stale", "me:stale")] {
        let server = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
        let helper = Helper::new(case, Some("echo password=pw1"));
        let connector = helper.plain();
        let address = with_user(&server, userinfo, "a");
        for _ in 0..2 {
            list(&connector, &address).unwrap();
        }
        let password = userinfo
            .split_once(':')
            .map_or("", |(_, password)| password);
        let own = Some(basic(&format!("me:{password}")));
        assert_eq!(
            offered(&server),
            [none.clone(), own, good.clone(), good.clone()]
        );
        assert_eq!(helper.calls(), 1);
        for length in [4, 3 << 20] {
            push(&connector, &address, &vec![7; length], 1 << 16).unwrap();
            let requests = server.seen.requests();
            let sent = requests.iter().filter(|request| {
                request.body.len() == length && request.header("authorization") == good.as_deref()
            });
            assert!(sent.count() >= 1);
        }
        let long = server.seen.requests();
        let long = long.iter().filter(|request| request.body.len() == 3 << 20);
        assert_eq!(long.count(), 1);
    }
}

#[test]
fn nothing_that_was_refused_is_offered_again() {
    let helper = "the server refused the user name and password from the Git credential helper";
    let no_helper = "and no Git credential helper is configured";
    for (case, userinfo, does, sent, part) in [
        ("both", "me:stale", Some("echo password=wrong"), 2, helper),
        // The helper has the same one as the address.
        ("same", "me:stale", Some("echo password=stale"), 1, helper),
        ("only", "me:stale", None, 1, no_helper),
        ("token", "TOKEN123", None, 1, no_helper),
        (
            "declined",
            "TOKEN123",
            Some("exit 0"),
            1,
            "without a password, and ",
        ),
    ] {
        let server = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
        let helper = Helper::new(&format!("again-{case}"), does);
        let connector = helper.plain();
        let address = with_user(&server, userinfo, "a");
        for _ in 0..2 {
            let failure = list(&connector, &address).unwrap_err();
            assert_eq!(failure.kind(), FailureKind::SignInRefused, "{failure}");
            let identity = failure.report().and_then(|report| report.identity);
            let known = [
                Some(IdentityKind::Password),
                Some(IdentityKind::Helper),
                None,
            ];
            assert!(known.contains(&identity), "{identity:?}");
            let text = failure.to_string();
            assert!(
                text.starts_with("the server refused the user name"),
                "{text}"
            );
            assert!(text.contains(part), "{case}: {text}");
            for secret in ["TOKEN123", "stale", "wrong"] {
                assert!(!text.contains(secret), "{case}: {text}");
            }
        }
        assert_eq!(offered(&server).iter().flatten().count(), sent, "{case}");
        assert!(helper.calls() <= 1);
    }
}

#[test]
fn a_user_name_in_the_address_goes_to_the_helper_and_wins() {
    let server = serve(Mode::Plain, guarded(|_| Some("named:pw1".into())));
    let helper = Helper::new("named", Some("echo password=pw1"));
    list(&helper.plain(), &with_user(&server, "named", "a")).unwrap();
    let other = Helper::gives("named-other", "other", "pw1");
    list(&other.plain(), &with_user(&server, "named", "b")).unwrap();
}

#[test]
fn a_server_that_lists_to_anybody_is_signed_in_to_on_the_transfer() {
    let server = serve(Mode::Plain, |request| {
        let open = request.line.starts_with("GET ");
        match open || request.header("authorization") == Some(&basic("me:pw1")) {
            true => good(request),
            false => challenge("Basic", ""),
        }
    });
    let helper = Helper::gives("transfer", "me", "pw1");
    let connector = helper.plain();
    list(&connector, &server.address("a")).unwrap();
    assert_eq!(helper.calls(), 0);
    assert_eq!(
        push(&connector, &server.address("a"), b"refs", 4).unwrap(),
        b"got refs"
    );
    assert_eq!(helper.calls(), 1);

    // One that is finished without a read signs in too.
    let silent = helper.plain();
    let mut exchange = open(&silent, &server.address("a"), Service::ReceivePack).unwrap();
    exchange.write(&context(), b"unread").unwrap();
    exchange.finish(&context()).unwrap();
    let last = server.seen.requests().pop().unwrap();
    assert_eq!(
        (last.body.as_slice(), last.header("authorization").is_some()),
        (&b"unread"[..], true)
    );
}

#[test]
fn a_long_push_signs_in_on_a_request_of_nothing_and_is_sent_once() {
    let server = serve(Mode::Plain, |request| {
        let open = request.line.starts_with("GET ");
        match open || request.header("authorization") == Some(&basic("me:pw1")) {
            true => good(request),
            false => challenge("Basic", ""),
        }
    });
    let helper = Helper::gives("long", "me", "pw1");
    let connector = helper.plain();
    let body = vec![b'x'; 3 << 20];
    let answer = push(&connector, &server.address("a"), &body, 100_000).unwrap();
    assert_eq!(answer.len(), body.len() + 4);
    let requests = server.seen.requests();
    let sizes: Vec<usize> = requests.iter().map(|request| request.body.len()).collect();
    assert_eq!(sizes, [4, 4, body.len()]);
    assert_eq!(requests[0].body, b"0000");
    assert_eq!(requests[2].body, body);
}

#[test]
fn a_long_push_that_is_refused_after_all_is_not_sent_again() {
    let server = serve(Mode::Plain, |request| {
        let probe = request.body == b"0000";
        match probe && request.header("authorization").is_some() {
            true => good(request),
            false => challenge("Basic", ""),
        }
    });
    let helper = Helper::gives("expired", "me", "pw1");
    let body = vec![b'x'; 2 << 20];
    let failure = push(&helper.plain(), &server.address("a"), &body, 1 << 16).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::SignInRefused, "{failure}");
    assert!(
        failure
            .to_string()
            .starts_with("the server refused the user name")
    );
    let requests = server.seen.requests();
    let long = requests.iter().filter(|request| request.body.len() != 4);
    assert!(long.count() <= 1);
}

#[test]
fn a_server_with_no_basic_and_one_that_forbids_are_not_asked_again() {
    let helper = Helper::gives("offers", "me", "pw1");
    // Not Negotiate, which Windows can answer.
    let other = serve(Mode::Plain, |_| challenge("Digest", "go away"));
    let failure = list(&helper.plain(), &other.address("a")).unwrap_err();
    assert_eq!(
        failure.to_string(),
        "the server asks for a way to sign in that gwz does not have here. \
         The server said: go away"
    );
    assert_eq!(helper.calls(), 0);
    let forbids = serve(Mode::Plain, |request| {
        match request.header("authorization") {
            None => challenge("Basic", ""),
            Some(_) => vec![answer(403, "text/plain", b"no write access")],
        }
    });
    let failure = list(&helper.plain(), &forbids.address("a")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::ServerRefused, "{failure}");
    assert!(failure.to_string().contains("(403)"), "{failure}");
    assert_eq!(forbids.seen.requests().len(), 2);
}

#[test]
fn no_text_shows_a_password() {
    // A server that repeats what it was sent.
    let server = serve(Mode::Plain, |request| {
        let sent = request.header("authorization").unwrap_or_default();
        let words = match sent.is_empty() {
            true => "who are you".to_owned(),
            false => format!("you sent {sent}, that is {MARKER} of userMARKER"),
        };
        match request.line.contains(" /forbid/") && !sent.is_empty() {
            true => vec![answer(403, "text/plain", words.as_bytes())],
            false => challenge("Basic", &words),
        }
    });
    let helper = Helper::gives("marker", "userMARKER", MARKER);
    let connector = helper.plain();
    let mut shown = format!("{connector:?}");
    for address in [
        server.address("helper"),
        server.address("helper"),
        server.address("forbid"),
        with_user(&server, &format!("userMARKER:{MARKER}"), "address"),
        with_user(&server, &format!("userMARKER:{MARKER}"), "forbid"),
        with_user(&server, "userMARKER", "named"),
    ] {
        let failure = list(&connector, &address).unwrap_err();
        shown += &format!("{failure} {failure:?} {:?} {address:?}", failure.report());
    }
    let failing = format!("echo password={MARKER} >&2; exit 1 # {MARKER}");
    let failing = Helper::new("marker-fails", Some(&failing));
    let failure = list(&failing.plain(), &server.address("helper")).unwrap_err();
    shown += &format!("{failure} {failure:?}");
    let header = basic(&format!("userMARKER:{MARKER}"));
    for secret in ["MARKER", &header[6..]] {
        assert!(!shown.contains(secret), "{shown}");
    }
}

#[test]
fn a_server_whose_realm_is_not_ascii_is_signed_in_to() {
    let server = serve(Mode::Plain, |request| {
        match request.header("authorization") == Some(&basic("me:pw1")) {
            true => good(request),
            false => challenge("Basic realm=\"Zugriff für Entwickler\"", ""),
        }
    });
    let helper = Helper::gives("realm", "me", "pw1");
    list(&helper.plain(), &server.address("a")).unwrap();
    assert_eq!(helper.calls(), 1);
    let nobody = Helper::new("realm-address", None);
    list(&nobody.plain(), &with_user(&server, "me:pw1", "b")).unwrap();
}

#[test]
fn a_push_that_was_signed_in_to_may_take_longer_than_a_sign_in() {
    let taken = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&taken);
    let server = serve(Mode::Plain, move |request| {
        if request.header("authorization").is_none() {
            return challenge("Basic", "");
        }
        count.fetch_add(1, Ordering::SeqCst);
        // Its hooks run before it says anything.
        let mut acts = vec![Act::Pause(Duration::from_millis(3500))];
        acts.extend(good(request));
        acts
    });
    let helper = Helper::gives("hook", "me", "pw1");
    let limits = Limits {
        sign_in: Duration::from_secs(3),
        silence: None,
        ..Limits::default()
    };
    let connector = helper.connector(None, limits);
    let answer = push(&connector, &server.address("a"), b"refs", 4);
    assert_eq!(answer.unwrap(), b"got refs");
    assert_eq!(taken.load(Ordering::SeqCst), 1);
}

#[test]
fn a_password_is_not_shown_after_another_call_was_refused_with_it() {
    let transfers = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&transfers);
    let server = serve(Mode::Plain, move |request| {
        if request.line.starts_with("GET ") {
            return guarded(|_| Some(format!("me:{MARKER}")))(request);
        }
        let sent = request.header("authorization").unwrap_or_default();
        let words = format!("you sent {sent}, that is {MARKER}");
        let mut acts = Vec::new();
        // One is refused while the other waits, with the same sign-in.
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            acts.push(Act::Pause(Duration::from_millis(600)));
        }
        acts.extend(challenge("Basic", &words));
        acts
    });
    let helper = Helper::gives("two", "me", MARKER);
    let connector = helper.plain();
    list(&connector, &server.address("a")).unwrap();
    let transfer = || {
        let mut fetch = open(&connector, &server.address("a"), Service::UploadPack).unwrap();
        fetch.write(&context(), b"want").unwrap();
        let failure = read_all(&mut *fetch).unwrap_err();
        format!("{failure} {failure:?}")
    };
    let shown = thread::scope(|scope| {
        let both = [scope.spawn(transfer), scope.spawn(transfer)];
        both.map(|one| one.join().unwrap())
    });
    assert_eq!(transfers.load(Ordering::SeqCst), 2);
    let header = basic(&format!("me:{MARKER}"));
    for secret in [MARKER, &header[6..]] {
        assert!(shown.iter().all(|text| !text.contains(secret)), "{shown:?}");
    }
}
