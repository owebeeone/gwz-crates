//! Redirects of a list, and where a password goes after one.

use gwz_connect::{FailureKind, Service};

use crate::far::{
    Act, HOST, Mode, Request, Server, context, good, list, open, read_all, serve, trusted,
};
use crate::guard::{Helper, challenge, guarded, push, refusing, with_user};

fn redirect(status: u16, to: &str) -> Vec<Act> {
    let head = format!("HTTP/1.1 {status} x\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n");
    vec![Act::Send(head.into_bytes())]
}

fn target(request: &Request) -> &str {
    request.line.split(' ').nth(1).unwrap()
}

/// Sends lists of `/from/` to `base`, and answers everything else.
fn moves(base: String) -> impl Fn(&Request) -> Vec<Act> + Send + Sync {
    move |request| {
        let list = request.line.starts_with("GET ");
        match target(request).strip_prefix("/from/") {
            Some(rest) if list => redirect(301, &format!("{base}/{rest}")),
            _ => good(request),
        }
    }
}

fn url(server: &Server, path: &str) -> String {
    format!("http://{HOST}:{}/{path}", server.port)
}

fn lines(server: &Server) -> Vec<String> {
    let lines = server.seen.requests();
    lines.into_iter().map(|request| request.line).collect()
}

fn no_authorization(server: &Server) {
    for request in server.seen.requests() {
        assert_eq!(request.header("authorization"), None, "{}", request.line);
    }
}

#[test]
fn the_transfers_go_where_the_list_was_led() {
    for to in ["/to", "../../to", "/a/./../to"] {
        let server = serve(Mode::Plain, moves(to.to_owned()));
        let helper = Helper::new("follow", None);
        let connector = helper.plain();
        list(&connector, &server.address("from")).unwrap();
        let mut fetch = open(&connector, &server.address("from"), Service::UploadPack).unwrap();
        fetch.write(&context(), b"want").unwrap();
        read_all(&mut *fetch).unwrap();
        let lines = lines(&server);
        assert_eq!(lines[2], "POST /to/git-upload-pack HTTP/1.1", "{to}");
        // A push was led nowhere: it has a list of its own.
        push(&connector, &server.address("from"), b"refs", 4).unwrap();
        let last = server.seen.requests().pop().unwrap();
        assert_eq!(last.line, "POST /from/git-receive-pack HTTP/1.1");
    }
}

#[test]
fn another_host_is_listed_and_signed_in_to_nobody() {
    let open_host = serve(Mode::Plain, good);
    let closed = serve(Mode::Plain, guarded(|_| Some("me:pw1".into())));
    let helper = Helper::gives("elsewhere", "me", "pw1");
    let connector = helper.plain();

    let first = serve(Mode::Plain, moves(url(&open_host, "to")));
    let address = with_user(&first, "me:pw1", "from");
    list(&connector, &address).unwrap();
    push(&connector, &address, b"refs", 4).unwrap();
    no_authorization(&open_host);

    let first = serve(Mode::Plain, moves(url(&closed, "to")));
    for address in [first.address("from"), with_user(&first, "me:pw1", "from")] {
        let failure = list(&connector, &address).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::SignInRefused, "{failure}");
        assert!(failure.to_string().contains("another host"), "{failure}");
    }
    assert_eq!(helper.calls(), 0);
    no_authorization(&closed);
}

#[test]
fn a_password_that_was_sent_first_stays_behind() {
    let second = serve(Mode::Plain, good);
    let to = url(&second, "to");
    // It signs in first and is led away then.
    let first = serve(Mode::Plain, move |request| {
        match request.header("authorization") {
            None => challenge("Basic", ""),
            Some(_) => moves(to.clone())(request),
        }
    });
    let helper = Helper::gives("behind", "me", "pw1");
    list(&helper.plain(), &first.address("from")).unwrap();
    assert_eq!(lines(&second).len(), 1);
    no_authorization(&second);
}

#[test]
fn a_way_back_from_another_host_signs_in_to_nobody() {
    let first_port = std::sync::Arc::new(std::sync::OnceLock::<u16>::new());
    let back = std::sync::Arc::clone(&first_port);
    let second = serve(Mode::Plain, move |request| {
        let port = back.get().unwrap();
        redirect(
            302,
            &format!("http://{HOST}:{port}/back{}", &target(request)[3..]),
        )
    });
    let to = url(&second, "to");
    let first = serve(Mode::Plain, move |request| match target(request) {
        path if path.starts_with("/back") => challenge("Basic", ""),
        _ => moves(to.clone())(request),
    });
    first_port.set(first.port).unwrap();
    let helper = Helper::gives("back", "me", "pw1");
    let address = with_user(&first, "me:pw1", "from");
    list(&helper.plain(), &address).unwrap_err();
    assert_eq!(helper.calls(), 0);
    no_authorization(&first);
}

#[test]
fn a_sign_in_on_the_same_host_is_for_where_the_list_was_led() {
    let server = serve(Mode::Plain, |request| {
        match target(request).starts_with("/from/") {
            true => moves("/to".into())(request),
            false => guarded(|_| Some("me:pw1".into()))(request),
        }
    });
    let helper = Helper::gives("same", "me", "pw1");
    let connector = helper.plain();
    list(&connector, &server.address("from")).unwrap();
    let mut fetch = open(&connector, &server.address("from"), Service::UploadPack).unwrap();
    fetch.write(&context(), b"want").unwrap();
    read_all(&mut *fetch).unwrap();
    let last = server.seen.requests().pop().unwrap();
    assert!(last.header("authorization").is_some(), "{}", last.line);
}

#[test]
fn five_redirects_are_followed_and_not_six() {
    let server = serve(Mode::Plain, |request| {
        let (step, rest) = target(request)[1..].split_once('/').unwrap();
        match step.parse::<usize>().unwrap() {
            0 => good(request),
            left => redirect(307, &format!("/{}/{rest}", left - 1)),
        }
    });
    let helper = Helper::new("five", None);
    let connector = helper.plain();
    list(&connector, &server.address("5")).unwrap();
    let failure = list(&connector, &server.address("6")).unwrap_err();
    assert_eq!(failure.to_string(), "the server redirects too many times");
    let around = serve(Mode::Plain, |request| redirect(302, target(request)));
    let failure = list(&connector, &around.address("a")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::Protocol);
    assert_eq!(lines(&around).len(), 6);
}

#[test]
fn a_redirect_is_not_followed_where_it_may_not_be() {
    let helper = Helper::new("not", None);
    let connector = helper.plain();
    // The settings say no.
    let server = serve(Mode::Plain, moves("/to".into()));
    let mut refused =
        refusing(&connector, &server.address("from"), Service::UploadPackList).unwrap();
    let failure = read_all(&mut *refused).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::Protocol, "{failure}");
    assert_eq!(lines(&server).len(), 1);
    // A transfer is not redirected.
    let posts = serve(Mode::Plain, |request| {
        match request.line.starts_with("GET ") {
            true => good(request),
            false => redirect(307, "/to/git-upload-pack"),
        }
    });
    let mut fetch = open(&connector, &posts.address("a"), Service::UploadPack).unwrap();
    fetch.write(&context(), b"want").unwrap();
    let failure = read_all(&mut *fetch).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::Protocol, "{failure}");
    assert_eq!(lines(&posts).len(), 1);
    // To something that is no repository, or no address.
    for (to, part) in [
        ("/login", "no Git repository"),
        (
            "http://a%41/r/info/refs?service=git-upload-pack",
            "more than one way",
        ),
        (
            "ftp://h/r/info/refs?service=git-upload-pack",
            "more than one way",
        ),
    ] {
        let server = serve(Mode::Plain, move |_| redirect(302, to));
        let failure = list(&connector, &server.address("a")).unwrap_err();
        assert!(failure.to_string().contains(part), "{to}: {failure}");
        assert_eq!(lines(&server).len(), 1);
    }
}

#[test]
fn https_is_not_left_for_http() {
    let plain = serve(Mode::Plain, good);
    let trust = trusted("downgrade");
    let secure = serve(Mode::Tls(trust.server.clone()), moves(url(&plain, "to")));
    let helper = Helper::new("downgrade", None);
    let connector = helper.connector(Some(&trust.file), gwz_http::Limits::default());
    let failure = list(&connector, &secure.address("from")).unwrap_err();
    assert!(
        failure.to_string().contains("from https to http"),
        "{failure}"
    );
    assert!(lines(&plain).is_empty());
}
