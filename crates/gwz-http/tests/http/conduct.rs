//! What is sent, and what an answer that is no good is told as.

use std::sync::{Arc, Mutex};

use gwz_connect::{FailureKind, Service};

use crate::far::{
    Act, HOST, Mode, address, answer, connector, context, good, list, open, read_all, serve,
    trusted,
};

#[test]
fn requests_are_as_those_of_git() {
    let server = serve(Mode::Plain, good);
    let connector = connector(None);
    let with_password = format!("http://me:s3cret@{HOST}:{}/a/repo.git/", server.port);
    let with_password = address(&with_password);
    list(&connector, &with_password).unwrap();
    let mut push = open(&connector, &with_password, Service::ReceivePack).unwrap();
    push.write(&context(), b"refs").unwrap();
    read_all(&mut *push).unwrap();
    let requests = server.seen.requests();
    assert_eq!(
        requests[0].line,
        "GET /a/repo.git/info/refs?service=git-upload-pack HTTP/1.1"
    );
    assert_eq!(
        requests[1].line,
        "POST /a/repo.git/git-receive-pack HTTP/1.1"
    );
    for request in &requests {
        let host = format!("{HOST}:{}", server.port);
        assert_eq!(request.header("host"), Some(&*host));
        assert_eq!(request.header("user-agent"), Some("git/2.0 (gwz test)"));
        for absent in ["authorization", "git-protocol", "accept-encoding"] {
            assert_eq!(request.header(absent), None);
        }
        assert!(!request.head.contains("s3cret") && !request.line.contains("s3cret"));
    }
    let post = &requests[1];
    let kind = "application/x-git-receive-pack-request";
    assert_eq!(post.header("content-type"), Some(kind));
    let accepts = "application/x-git-receive-pack-result";
    assert_eq!(post.header("accept"), Some(accepts));
    assert_eq!(post.header("content-length"), Some("4"));
}

#[test]
fn a_refusal_is_told_by_its_kind_and_shows_no_password() {
    use FailureKind::{Busy, Protocol, ServerRefused, SignInRefused};
    for (status, kind, part) in [
        (401, SignInRefused, "way to sign in"),
        (403, ServerRefused, "refused access"),
        (404, ServerRefused, "not found"),
        (410, ServerRefused, "not found"),
        (451, ServerRefused, "legal reasons"),
        (400, Protocol, "status 400"),
        (405, Protocol, "status 405"),
        (408, Busy, "too busy"),
        (409, Protocol, "status 409"),
        (411, Protocol, "status 411"),
        (413, Protocol, "status 413"),
        (421, Protocol, "status 421"),
        (425, Busy, "too busy"),
        (429, Busy, "too busy"),
        (503, Busy, "too busy"),
        (301, Protocol, "redirect"),
        (500, Protocol, "status 500"),
        (502, Protocol, "status 502"),
        (200, Protocol, "no Git repository answers there"),
    ] {
        let server = serve(Mode::Plain, move |_| {
            vec![answer(status, "text/plain; charset=utf-8", b"go\x1b away")]
        });
        let connector = connector(None);
        let text = format!("http://me:s3cret@{HOST}:{}/hidden", server.port);
        let failure = list(&connector, &address(&text)).unwrap_err();
        assert_eq!(failure.kind(), kind, "{status}: {failure}");
        let shown = format!("{failure} {failure:?} {connector:?} {:?}", address(&text));
        assert!(failure.to_string().contains(part), "{status}: {failure}");
        assert!(
            failure.to_string().ends_with("The server said: go away")
                || [200, 301].contains(&status)
        );
        for secret in ["s3cret", "hidden", HOST] {
            assert!(!shown.contains(secret), "{status}: {shown}");
        }
    }
}

#[test]
fn only_short_plain_words_of_a_server_are_told() {
    for (kind, body) in [
        ("text/html", vec![b'a'; 20]),
        ("text/plain", vec![b'a'; 5000]),
    ] {
        let server = serve(Mode::Plain, move |_| vec![answer(404, kind, &body)]);
        let failure = list(&connector(None), &server.address("r")).unwrap_err();
        assert!(!failure.to_string().contains("aaa"), "{failure}");
    }
}

#[test]
fn an_address_that_cannot_be_sent_is_refused() {
    let server = serve(Mode::Plain, |_| vec![Act::Close]);
    let failure = list(&connector(None), &server.address("a b")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::BadSetting, "{failure}");
}

#[test]
fn it_serves_web_addresses_only() {
    use gwz_connect::{Connector, Shape};
    let connector = connector(None);
    for (text, served) in [
        ("https://h/r", true),
        ("http://h/r", true),
        ("ssh://h/r", false),
        ("git://h/r", false),
        ("h:r", false),
        ("/r", false),
    ] {
        let shape = connector.shape(&address(text));
        assert_eq!(shape, served.then_some(Shape::Requests), "{text}");
    }
}

#[test]
fn finishing_sends_what_was_written() {
    for service in [Service::ReceivePack, Service::UploadPack] {
        let server = serve(Mode::Plain, good);
        let connector = connector(None);
        let mut exchange = open(&connector, &server.address("r"), service).unwrap();
        exchange.write(&context(), b"refs and pack").unwrap();
        exchange.finish(&context()).unwrap();
        let requests = server.seen.requests();
        assert_eq!(requests.len(), 1, "{service:?}");
        assert_eq!(requests[0].body, b"refs and pack");
    }
    // What a server says against it is not lost.
    let server = serve(Mode::Plain, |_| vec![answer(500, "text/plain", b"")]);
    let connector = connector(None);
    let mut push = open(&connector, &server.address("r"), Service::ReceivePack).unwrap();
    push.write(&context(), b"refs").unwrap();
    let failure = push.finish(&context()).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::Protocol, "{failure}");
}

#[test]
fn an_answer_is_taken_by_its_content_type() {
    let page = serve(Mode::Plain, |_| {
        vec![answer(200, "text/html", b"<p>sign in")]
    });
    for service in [Service::UploadPack, Service::ReceivePack] {
        let connector = connector(None);
        let mut transfer = open(&connector, &page.address("r"), service).unwrap();
        transfer.write(&context(), b"want").unwrap();
        let failure = read_all(&mut *transfer).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::Protocol, "{failure}");
    }
    for kind in [
        "application/x-git-upload-pack-advertisement; charset=utf-8",
        "Application/X-Git-Upload-Pack-Advertisement",
    ] {
        let server = serve(Mode::Plain, move |_| vec![answer(200, kind, b"list")]);
        list(&connector(None), &server.address("r")).expect(kind);
    }
}

#[test]
fn a_query_is_joined_as_git_does_it_and_a_fragment_is_not_sent() {
    let server = serve(Mode::Plain, good);
    let connector = connector(None);
    list(&connector, &server.address("r?token=abc")).unwrap();
    list(&connector, &server.address("r#part")).unwrap();
    let lines: Vec<_> = server.seen.requests().into_iter().map(|r| r.line).collect();
    assert_eq!(
        lines,
        [
            "GET /r?token=abc/info/refs&service=git-upload-pack HTTP/1.1",
            "GET /r/info/refs?service=git-upload-pack HTTP/1.1",
        ]
    );
}

/// The part of [`the_environment_is_read`] that runs in a process of its own.
#[test]
fn the_environment_as_it_is_read() {
    if std::env::var_os("GWZ_HTTP_TEST_CHILD").is_none() {
        return;
    }
    let silence = Some(std::time::Duration::from_secs(3));
    let read = gwz_http::Settings::from_environment(silence, "v");
    assert_eq!(read.version, "v");
    assert_eq!(read.git_ssl_cainfo.as_deref(), Some("/git".as_ref()));
    assert_eq!(read.ssl_cert_file, None, "an empty variable is not set");
    assert_eq!(read.ssl_cert_dir.as_deref(), Some("/a:/b".as_ref()));
    assert_eq!(read.limits.silence, silence);
}

#[test]
fn the_environment_is_read() {
    let own = std::env::current_exe().unwrap();
    let output = std::process::Command::new(own)
        .args(["--exact", "conduct::the_environment_as_it_is_read"])
        .env("GWZ_HTTP_TEST_CHILD", "1")
        .env("GIT_SSL_CAINFO", "/git")
        .env("SSL_CERT_FILE", "")
        .env("SSL_CERT_DIR", "/a:/b")
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{shown}");
    assert!(shown.contains("1 passed"), "{shown}");
}

/// Other programs, such as a credential helper, could read another host in these.
#[test]
fn an_address_with_two_readings_of_its_host_is_refused_before_anything_is_sent() {
    let server = serve(Mode::Plain, |_| vec![answer(200, "text/plain", b"")]);
    let port = server.port;
    let refused = |text: &str| {
        let failure = list(&connector(None), &address(text)).unwrap_err();
        failure.kind() == FailureKind::BadSetting && failure.to_string().contains("more than one")
    };
    for text in [
        format!("http://{HOST}?a@{HOST}:{port}/r"),
        format!("http://{HOST}#@{HOST}:{port}/r"),
        format!("http://0127.0.0.1:{port}/r"),
        format!("http://127.0.0.01:{port}/r"),
        format!("http://me:s3cret@127.1:{port}/r"),
        format!("http://0X7f.0.0.1:{port}/r"),
        format!("http://127.0.0.0x1:{port}/r"),
        format!("http://2130706433:{port}/r"),
        format!("http://127.0.0.1.:{port}/r"),
        format!("http://256.0.0.1:{port}/r"),
    ] {
        assert!(refused(&text), "{text}");
    }
    assert!(server.seen.requests().is_empty());
    for host in [
        "127.0.0.1",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "0x7g.invalid",
        "3d-printer.invalid",
        "1.2.3.4a.invalid",
    ] {
        assert!(!refused(&format!("http://{host}:{port}/r")), "{host}");
    }
}

#[test]
fn a_warning_is_given_once_for_each_server_without_encryption() {
    let trust = trusted("warning");
    let [one, two] = [(); 2].map(|()| serve(Mode::Plain, |_| vec![answer(200, "text/plain", b"")]));
    let safe = serve(Mode::Tls(trust.server.clone()), |_| {
        vec![answer(200, "text/plain", b"")]
    });
    let texts = Arc::new(Mutex::new(Vec::new()));
    let told = Arc::clone(&texts);
    let http = connector(Some(&trust.file)).warning(move |text| {
        told.lock().unwrap().push(text.to_owned());
    });
    for (server, scheme) in [
        (&one, "http"),
        (&one, "http"),
        (&safe, "https"),
        (&two, "http"),
    ] {
        let port = server.port;
        let _ = list(
            &http.clone(),
            &address(&format!("{scheme}://me:s3cret@{HOST}:{port}/r")),
        );
    }
    let texts = texts.lock().unwrap();
    assert_eq!(texts.len(), 2, "{texts:?}");
    for (text, server) in texts.iter().zip([&one, &two]) {
        assert!(
            text.starts_with(&format!("http://{HOST}:{} is not", server.port)),
            "{text}"
        );
        assert!(!text.contains("s3cret") && !text.contains("me:"), "{text}");
    }
}
