//! The sign-in with a stand-in for Windows, whose tokens a stand-in for a server checks.
//! What Windows makes of them is tested in `gwz-winauth`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, IdentityKind, Proxy, RefusedSession, Service,
    SignInRules,
};

use super::*;
use crate::auth::basic;
use crate::far::{
    Act, HOST, Mode, Request, Server, context, good, list, open, read_all, serve, settings, trusted,
};
use crate::guard::{Helper, push, with_user};
use crate::proxy_far::{Options, proxy};
use crate::{Http, Limits, Proxies, Settings};

/// Tells its server what it was told, in the clear.
struct Told(&'static str, String);

impl Steps for Told {
    fn step(&mut self, binding: Option<&[u8]>, received: Option<&[u8]>) -> Result<Vec<u8>, u32> {
        let binding = String::from_utf8_lossy(binding.unwrap_or(b"nothing")).into_owned();
        match received {
            None => Ok(format!("{} {} {binding}", self.0, self.1).into_bytes()),
            Some(b"challenge") => Ok(b"proof".to_vec()),
            Some(_) => Err(0x8009_0308),
        }
    }
}

fn stand_in(package: Package, host: &str) -> Result<Box<dyn Steps>, u32> {
    Ok(Box::new(Told(package.name(), host.to_owned())))
}

fn silent(_: Package, _: &str) -> Result<Box<dyn Steps>, u32> {
    thread::sleep(Duration::from_secs(3));
    Err(1)
}

fn none(_: Package, _: &str) -> Result<Box<dyn Steps>, u32> {
    Err(0x8009_030e)
}

/// What a server does with a session.
#[derive(Clone, Copy, PartialEq)]
enum Manner {
    /// Signs a connection in, as with NTLM.
    Connection,
    /// Wants a token with every request, as with Kerberos.
    EachRequest,
    /// Refuses the account.
    Refuses,
}

/// `WWW-Authenticate` with each of `offers`.
fn asks(offers: &[String]) -> Vec<Act> {
    let offers: String = offers
        .iter()
        .map(|offer| format!("WWW-Authenticate: {offer}\r\n"))
        .collect();
    let head = format!("HTTP/1.1 401 x\r\n{offers}Content-Length: 4\r\n\r\nwho?");
    vec![Act::Send(head.into_bytes())]
}

/// A server that offers `offers`, and takes Basic from `me:pw1` too.
fn far(mode: Mode, offers: &'static [&'static str], manner: Manner) -> Server {
    let signed: Mutex<HashMap<usize, bool>> = Mutex::default();
    serve(mode, move |request| {
        let all: Vec<String> = offers.iter().map(|&offer| offer.to_owned()).collect();
        let mut signed = signed.lock().unwrap();
        if signed.get(&request.connection) == Some(&true) {
            return good(request);
        }
        let Some(shown) = request.header("authorization") else {
            return asks(&all);
        };
        if shown.as_bytes() == basic("me", "pw1") {
            return good(request);
        }
        let (scheme, token) = shown.split_once(' ').unwrap();
        let token = decode(token.as_bytes()).unwrap();
        let begins = token.starts_with(format!("{scheme} {HOST} ").as_bytes());
        match (manner, signed.get(&request.connection)) {
            (Manner::EachRequest, None) if begins => good(request),
            (Manner::Connection | Manner::Refuses, None) if begins => {
                signed.insert(request.connection, false);
                let mut answer = format!("{scheme} ").into_bytes();
                encode(b"challenge", &mut answer);
                asks(&[String::from_utf8(answer).unwrap()])
            }
            (Manner::Connection, Some(false)) if token == b"proof" => {
                signed.insert(request.connection, true);
                good(request)
            }
            _ => {
                signed.remove(&request.connection);
                asks(&all)
            }
        }
    })
}

fn connector(helper: &Helper, begin: Begin) -> Http {
    let settings = Settings {
        git: helper.git.clone(),
        ..settings(None, Limits::default())
    };
    Http::with(settings, Some(begin))
}

/// Of each request: its connection, method, whether it has a token, and its length.
fn seen(server: &Server) -> Vec<(usize, String, bool, usize)> {
    let requests = server.seen.requests();
    let told = |request: Request| {
        let method = request.line.split(' ').next().unwrap().to_owned();
        let shown = request.header("authorization").is_some();
        (request.connection, method, shown, request.body.len())
    };
    requests.into_iter().map(told).collect()
}

fn row(
    connection: usize,
    method: &str,
    shown: bool,
    length: usize,
) -> (usize, String, bool, usize) {
    (connection, method.to_owned(), shown, length)
}

fn fetch(connector: &Http, server: &Server, path: &str) {
    let address = server.address(path);
    let mut exchange = open(connector, &address, Service::UploadPack).unwrap();
    exchange.write(&context(), b"want").unwrap();
    read_all(&mut *exchange).unwrap();
    exchange.finish(&context()).unwrap();
}

/// Ends every connection from the server's side, and lets the client hear of it.
fn hang_up(server: &Server) {
    server.seen.hang_up();
    thread::sleep(Duration::from_millis(20));
}

#[test]
fn one_connection_is_signed_in_once_and_serves_every_repository() {
    for offers in [&["NTLM"][..], &["Negotiate", "NTLM"], &["Basic", "ntlm"]] {
        let server = far(Mode::Plain, offers, Manner::Connection);
        let helper = Helper::gives("once", "me", "pw1");
        let connector = connector(&helper, stand_in);
        let address = server.address("a");
        let mut exchange = open(&connector, &address, Service::UploadPackList).unwrap();
        assert_eq!(exchange.report().identity, Some(IdentityKind::Session));
        read_all(&mut *exchange).unwrap();
        drop(exchange);
        fetch(&connector, &server, "a");
        fetch(&connector, &server, "a");
        list(&connector, &server.address("b")).unwrap();
        let expected = [
            row(0, "GET", false, 0),
            row(1, "GET", true, 0),
            row(1, "GET", true, 0),
            row(1, "POST", false, 4),
            row(1, "POST", false, 4),
            // The other repository might want no sign-in, and so is asked first.
            row(0, "GET", false, 0),
            row(1, "GET", false, 0),
        ];
        assert_eq!(seen(&server), expected, "{offers:?}");
        let requests = server.seen.requests();
        let shown = requests[1].header("authorization").unwrap();
        let both = offers.contains(&"Negotiate");
        let first = if both { "Negotiate " } else { "NTLM " };
        assert!(shown.starts_with(first), "{offers:?}");
        assert_eq!(helper.calls(), 0);
    }
}

#[test]
fn a_new_connection_is_signed_in_before_a_push_which_is_sent_once() {
    for length in [5000, 3 << 20] {
        let server = far(Mode::Plain, &["Negotiate"], Manner::Connection);
        let connector = connector(&Helper::new("push", None), stand_in);
        let address = server.address("a");
        let mut asked = open(&connector, &address, Service::ReceivePackList).unwrap();
        read_all(&mut *asked).unwrap();
        drop(asked);
        hang_up(&server);
        let body = vec![7; length];
        push(&connector, &address, &body, 1 << 16).unwrap();
        let mut sent = seen(&server).split_off(3);
        let last = sent.pop().unwrap();
        assert_eq!(last, row(2, "POST", false, length));
        // Two steps, and before a long one a request that shows it is taken.
        let mut expected = vec![row(2, "POST", true, 4), row(2, "POST", true, 4)];
        if length > crate::exchange::HELD {
            expected.push(row(2, "POST", false, 4));
        }
        assert_eq!(sent, expected);
    }
}

#[test]
fn a_server_that_takes_one_token_gets_one_with_each_request() {
    let server = far(Mode::Plain, &["Negotiate", "Basic"], Manner::EachRequest);
    let connector = connector(&Helper::new("each", None), stand_in);
    list(&connector, &server.address("a")).unwrap();
    fetch(&connector, &server, "a");
    push(&connector, &server.address("b"), b"refs", 4).unwrap();
    let body = vec![7; 3 << 20];
    push(&connector, &server.address("b"), &body, 1 << 16).unwrap();
    let requests = seen(&server);
    assert_eq!(requests.last(), Some(&row(1, "POST", true, body.len())));
    let without = requests.iter().filter(|(_, _, shown, _)| !shown);
    assert_eq!(without.count(), 2, "{requests:?}");
}

fn asks_helper(http: Http) -> Http {
    http.ruled_by(|| {
        Ok(SignInRules {
            refused_session: RefusedSession::AskHelper,
            ..SignInRules::default()
        })
    })
}

#[test]
fn a_refused_session_is_the_end_of_it() {
    let server = far(Mode::Plain, &["Negotiate", "Basic"], Manner::Refuses);
    let helper = Helper::gives("end", "me", "pw1");
    let warned: Arc<Mutex<Vec<String>>> = Arc::default();
    let warnings = Arc::clone(&warned);
    let connector = connector(&helper, stand_in)
        .warning(move |text| warnings.lock().unwrap().push(text.to_owned()));
    for requests in [3, 4] {
        let failure = list(&connector, &server.address("a")).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::SignInRefused);
        let text = failure.to_string();
        let expected = "the server refused the account that you are signed in to Windows with";
        assert!(text.starts_with(expected), "{text}");
        assert_eq!(seen(&server).len(), requests);
    }
    // Where it was not refused it is tried, on a connection that knows of no sign-in yet.
    list(&connector, &server.address("b")).unwrap_err();
    let connections: Vec<_> = seen(&server).iter().map(|row| row.0).collect();
    assert_eq!(connections, [0, 1, 1, 0, 0, 2, 2]);
    assert_eq!(helper.calls(), 0);
    // Told once for the server, beside the one for `http://`.
    let warned = warned.lock().unwrap();
    let [_, session] = &warned[..] else {
        panic!("{warned:?}");
    };
    let server = format!("{HOST}:{}: the server refused the account", server.port);
    assert!(session.starts_with(&server), "{session}");
    assert!(session.contains("https.refusedWindowsSession"), "{session}");
}

#[test]
fn after_a_refused_session_the_helper_is_asked_if_the_rules_say_so() {
    for (case, offers) in [
        ("one", &["NTLM", "Basic"][..]),
        ("two", &["Basic", "Negotiate", "NTLM"]),
    ] {
        let server = far(Mode::Plain, offers, Manner::Refuses);
        let helper = Helper::gives(&format!("asks-{case}"), "me", "pw1");
        let connector = asks_helper(connector(&helper, stand_in));
        let address = server.address("a");
        let mut exchange = open(&connector, &address, Service::UploadPackList).unwrap();
        assert_eq!(exchange.report().identity, Some(IdentityKind::Helper));
        read_all(&mut *exchange).unwrap();
        drop(exchange);
        // Nobody, two steps of the session, and the password on another connection.
        let connections: Vec<_> = seen(&server).iter().map(|row| row.0).collect();
        assert_eq!(connections, [0, 1, 1, 0], "{case}");
        fetch(&connector, &server, "a");
        assert_eq!(seen(&server).len(), 5);
        assert_eq!(helper.calls(), 1);
        for length in [4, 3 << 20] {
            push(&connector, &address, &vec![7; length], 1 << 16).unwrap();
        }
        assert_eq!(helper.calls(), 2);
        let all = seen(&server);
        assert_eq!(all.iter().filter(|row| row.3 == 3 << 20).count(), 1);
    }
}

#[test]
fn a_password_that_is_refused_after_the_session_ends_it() {
    let refused = "the server refused the user name and password from the Git credential helper";
    let none = "signed in to Windows with, and no Git credential helper is configured";
    let wrong = Helper::gives("both-wrong", "me", "other");
    for (helper, part) in [(wrong, refused), (Helper::new("both-none", None), none)] {
        let server = far(Mode::Plain, &["Negotiate", "Basic"], Manner::Refuses);
        let connector = asks_helper(connector(&helper, stand_in));
        for _ in 0..2 {
            let failure = list(&connector, &server.address("a")).unwrap_err();
            assert_eq!(failure.kind(), FailureKind::SignInRefused);
            let text = failure.to_string();
            assert!(text.contains(part), "{text}");
        }
        let shown = seen(&server).iter().filter(|row| row.2).count();
        assert!(shown <= 3, "{shown}");
        assert!(helper.calls() <= 1);
    }
}

/// Then no rule can help, and none is named.
#[test]
fn a_server_that_takes_only_the_session_is_told_as_refusing_it() {
    for rule in [|http| http, asks_helper] {
        let server = far(Mode::Plain, &["NTLM"], Manner::Refuses);
        let helper = Helper::gives("only-session", "me", "pw1");
        let connector = rule(connector(&helper, stand_in));
        for _ in 0..2 {
            let failure = list(&connector, &server.address("a")).unwrap_err();
            let expected = "the server refused the account that you are signed in to Windows with";
            assert_eq!(failure.to_string(), expected);
        }
        assert_eq!(seen(&server).len(), 4);
        assert_eq!(helper.calls(), 0);
    }
}

#[test]
fn a_name_in_the_address_is_for_a_password_where_the_server_takes_one() {
    let server = far(Mode::Plain, &["NTLM", "Basic"], Manner::Connection);
    let helper = Helper::new("name", Some("echo password=pw1"));
    let connector = connector(&helper, stand_in);
    list(&connector, &server.address("a")).unwrap();
    list(&connector, &with_user(&server, "me", "a")).unwrap();
    assert_eq!(helper.calls(), 1);
    let requests = seen(&server);
    // Not over the one that the session has signed in.
    let last = requests.last().unwrap();
    assert_eq!((last.0, last.2), (0, true), "{requests:?}");

    let server = far(Mode::Plain, &["NTLM"], Manner::Connection);
    list(&connector, &with_user(&server, "me", "a")).unwrap();
    let failure = list(&connector, &with_user(&server, "me:pw1", "b")).unwrap_err();
    let text = failure.to_string();
    assert!(text.contains("take the password out"), "{text}");
}

#[test]
fn without_a_session_a_password_is_what_is_left() {
    let server = far(Mode::Plain, &["Negotiate", "Basic"], Manner::Connection);
    let helper = Helper::gives("left", "me", "pw1");
    let settings = Settings {
        git: helper.git.clone(),
        ..settings(None, Limits::default())
    };
    list(&Http::with(settings.clone(), None), &server.address("a")).unwrap();
    assert_eq!(helper.calls(), 1);
    // One proxy may use one connection to the server for many people.
    let far = proxy(Options::default());
    let proxies = Proxies {
        all: Some(("all_proxy", Proxy(far.url("")))),
        ..Proxies::default()
    };
    let settings = Settings {
        proxies,
        ..settings
    };
    list(&Http::with(settings, Some(stand_in)), &server.address("a")).unwrap();
    assert_eq!(helper.calls(), 2);
}

/// The same repository, first without a proxy and then through one that passes requests on.
#[test]
fn a_session_that_was_taken_is_not_used_through_a_proxy_that_passes_requests_on() {
    let server = far(Mode::Plain, &["Negotiate", "Basic"], Manner::Connection);
    let helper = Helper::gives("ways", "me", "pw1");
    let connector = connector(&helper, stand_in);
    let address = server.address("a");
    list(&connector, &address).unwrap();
    assert_eq!(helper.calls(), 0);
    let far = proxy(Options::default());
    let choice = Choice {
        proxy: Some(Proxy(far.url(""))),
        ..Choice::default()
    };
    let service = Service::UploadPackList;
    let mut exchange = connector
        .open(&context(), &address, service, &choice)
        .unwrap();
    read_all(&mut *exchange).unwrap();
    assert_eq!(exchange.report().identity, Some(IdentityKind::Helper));
    assert_eq!(helper.calls(), 1);
    let heads = far.heads().join("\n").to_ascii_lowercase();
    assert!(heads.contains("authorization: basic"), "{heads}");
    assert!(!heads.contains("authorization: negotiate"), "{heads}");
}

#[test]
fn the_sign_in_is_tied_to_the_certificate() {
    let trust = trusted("tied");
    let server = far(
        Mode::Tls(trust.server.clone()),
        &["NTLM"],
        Manner::Connection,
    );
    let settings = settings(Some(&trust.file), Limits::default());
    list(&Http::with(settings, Some(stand_in)), &server.address("a")).unwrap();
    let requests = server.seen.requests();
    let shown = requests[1].header("authorization").unwrap();
    let token = decode(shown.strip_prefix("NTLM ").unwrap().as_bytes()).unwrap();
    let start = format!("NTLM {HOST} tls-server-end-point:");
    assert!(token.starts_with(start.as_bytes()));
    // Lossy, but not a word for nothing.
    assert!(token.len() > start.len() + 8);
}

#[test]
fn what_windows_says_no_to_is_told_with_its_number() {
    let server = far(Mode::Plain, &["Negotiate"], Manner::Connection);
    let connector = connector(&Helper::new("number", None), none);
    let failure = list(&connector, &server.address("a")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
    assert!(failure.to_string().ends_with("(0x8009030e)"), "{failure}");
}

#[test]
fn a_step_that_takes_long_holds_nobody() {
    let server = far(Mode::Plain, &["Negotiate"], Manner::Connection);
    let connector = connector(&Helper::new("long", None), silent);
    let cancel = Cancel::new();
    let call = CallContext::new(cancel.clone(), None);
    thread::scope(|scope| {
        scope.spawn(|| {
            thread::sleep(Duration::from_millis(300));
            cancel.cancel();
        });
        let started = Instant::now();
        let choice = Choice::default();
        let address = server.address("a");
        let opened = connector.open(&call, &address, Service::UploadPackList, &choice);
        assert_eq!(opened.map(drop).unwrap_err().kind(), FailureKind::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(1));
    });
    let limits = Limits {
        sign_in: Duration::from_millis(300),
        ..Limits::default()
    };
    let connector = Http::with(settings(None, limits), Some(silent));
    let failure = list(&connector, &server.address("a")).unwrap_err();
    assert_eq!(failure.to_string(), "signing in took too long");
}

#[test]
fn a_connection_that_ends_after_the_sign_in_is_told_as_lost_and_nothing_sent_twice() {
    // Closes on what follows the two steps, whatever it is.
    let inner = Mutex::new(HashMap::<usize, usize>::new());
    let server = serve(Mode::Plain, move |request| {
        let mut inner = inner.lock().unwrap();
        let count = inner.entry(request.connection).or_default();
        *count += 1;
        let long = request.body.len() > 4;
        match (request.header("authorization"), long) {
            (None, true) => vec![Act::Close],
            (None, false) => asks(&["NTLM".to_owned()]),
            (Some(_), _) if *count % 2 == 1 && request.connection > 0 => {
                asks(&["NTLM Y2hhbGxlbmdl".to_owned()])
            }
            _ => good(request),
        }
    });
    let connector = connector(&Helper::new("lost", None), stand_in);
    let address = server.address("a");
    let mut asked = open(&connector, &address, Service::ReceivePackList).unwrap();
    read_all(&mut *asked).unwrap();
    drop(asked);
    let failure = push(&connector, &address, &[7; 5000], 5000).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::ConnectionLost, "{failure}");
    let long = seen(&server).into_iter().filter(|(.., length)| *length > 4);
    assert_eq!(long.count(), 1);
}

#[test]
fn a_server_that_never_ends_the_sign_in_is_left() {
    let server = serve(Mode::Plain, |_| asks(&["NTLM Y2hhbGxlbmdl".to_owned()]));
    let connector = connector(&Helper::new("never", None), stand_in);
    let failure = list(&connector, &server.address("a")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::Protocol, "{failure}");
    assert_eq!(seen(&server).len(), 1 + STEPS);
}

#[test]
fn a_later_sign_in_has_its_deadline_too() {
    // The first connection that signs in is served, and the next one hears nothing.
    let server = serve(Mode::Plain, |request| {
        match (request.connection, request.header("authorization")) {
            (0, _) => asks(&["Negotiate".to_owned()]),
            (1, _) => good(request),
            _ => vec![Act::Hang],
        }
    });
    let limits = Limits {
        sign_in: Duration::from_millis(300),
        ..Limits::default()
    };
    let connector = Http::with(settings(None, limits), Some(stand_in));
    let address = server.address("a");
    list(&connector, &address).unwrap();
    hang_up(&server);
    let started = Instant::now();
    let failure = list(&connector, &address).unwrap_err();
    assert_eq!(failure.to_string(), "signing in took too long");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_connection_that_is_signed_in_serves_one_operation() {
    let server = far(Mode::Plain, &["NTLM"], Manner::Connection);
    let first = connector(&Helper::new("operations", None), stand_in);
    for connector in [&first, &first, &first.for_operation()] {
        list(connector, &server.address("a")).unwrap();
    }
    let signed: Vec<_> = seen(&server)
        .into_iter()
        .map(|row| (row.0, row.2))
        .collect();
    let expected = [
        (0, false),
        (1, true),
        (1, true),
        (1, false),
        (0, false),
        (2, true),
        (2, true),
    ];
    assert_eq!(signed, expected);
}
