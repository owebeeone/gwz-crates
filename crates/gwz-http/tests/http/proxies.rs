//! Proxies: which one serves an address, and how it is reached and signed in to.

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Choice, Connector, Failure, FailureKind, Proxy, Service};
use gwz_git_url::Address;
use gwz_http::{Http, Limits, Proxies, Settings};

use crate::far::{
    Act, Folder, HOST, LIST, Mode, Server, address, authority, chunk, context, good, head,
    issued_for, list, serve, settings,
};
use crate::proxy_far::{Manner, Options, Proxy as Far, proxy};

/// `u:s3cretPW`.
const SIGN_IN: &str = "Basic dTpzM2NyZXRQVw==";
const PASSWORD: &str = "s3cretPW";
const NAME: &str = "git.corp.test";

/// The servers that the proxies lead to, and the file of who vouches for them all.
struct World {
    plain: Server,
    secure: Server,
    a: Far,
    b: Far,
    /// Asks for [`SIGN_IN`].
    c: Far,
    /// Reached over TLS.
    t: Far,
    ca: std::path::PathBuf,
    _files: Folder,
}

impl World {
    fn new(name: &str) -> Self {
        let files = Folder::new(name);
        let ca = authority("the test's authority");
        let ca_file = files.write("ca.pem", &ca.cert.pem());
        let shown = issued_for(&ca, &[HOST, NAME, "localhost"]).server();
        Self {
            plain: serve(Mode::Plain, good),
            secure: serve(Mode::Tls(shown.clone()), good),
            a: proxy(Options::default()),
            b: proxy(Options::default()),
            c: proxy(Options {
                sign_in: Some(SIGN_IN.to_owned()),
                ..Options::default()
            }),
            t: proxy(Options {
                tls: Some(shown),
                ..Options::default()
            }),
            ca: ca_file,
            _files: files,
        }
    }

    fn url(&self, secure: bool, host: &str) -> String {
        let (scheme, port) = match secure {
            true => ("https", self.secure.port),
            false => ("http", self.plain.port),
        };
        format!("{scheme}://{host}:{port}/r0.git")
    }

    fn connector(&self, proxies: Proxies, limits: Limits) -> Http {
        Http::new(Settings {
            proxies,
            ..settings(Some(&self.ca), limits)
        })
    }
}

/// A connector whose environment names `value` as `all_proxy`.
fn through(world: &World, value: &str) -> Http {
    let proxies = Proxies {
        all: Some(("all_proxy", Proxy(value.to_owned()))),
        ..Proxies::default()
    };
    world.connector(proxies, Limits::default())
}

fn said(failure: &Failure) -> String {
    format!("{failure} {failure:?}")
}

const CASE: &str = "GWZ_TEST_PROXY_CASE";
const CONFIG: &str = "GWZ_TEST_PROXY_CONFIG";
const MACHINE: &str = "GWZ_TEST_PROXY_MACHINE";
const VARIABLES: [&str; 8] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];

/// The program of a case: it reads the environment as GWZ's programs do, and lists.
/// Run by [`the_cases_are_answered_as_git_answers_them`], and does nothing else.
#[test]
fn one_case_in_a_program_of_its_own() {
    let Ok(target) = std::env::var(CASE) else {
        return;
    };
    let mut settings = Settings::from_environment(Some(Duration::from_secs(5)), "test");
    // Never what this machine has.
    settings.proxies.machine = std::env::var(MACHINE).ok().map(|value| {
        let (listed, bypass) = value.split_once('|').unwrap_or((&value, ""));
        (listed.to_owned(), bypass.to_owned())
    });
    let choice = Choice {
        proxy: std::env::var(CONFIG).ok().map(Proxy),
        ..Choice::default()
    };
    let http = Http::new(settings);
    let address = address(&target);
    let listed = http
        .open(&context(), &address, Service::UploadPackList, &choice)
        .and_then(|mut exchange| {
            while exchange.read(&context(), &mut [0; 64])? > 0 {}
            Ok(())
        });
    match listed {
        Ok(()) => println!("\nRESULT ok"),
        Err(failure) => println!("\nRESULT {:?} {}", failure.kind(), said(&failure)),
    }
}

/// A case: its name, the address, the variables and the way that it goes.
type Case<'a> = (&'a str, &'a str, Vec<(&'a str, String)>, &'a str);

/// Runs a case, and tells which way it went and what was said.
fn run(world: &World, url: &str, variables: &[(&str, String)]) -> (String, String) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        "proxies::one_case_in_a_program_of_its_own",
        "--nocapture",
        "--test-threads=1",
    ]);
    for name in VARIABLES {
        command.env_remove(name);
    }
    for name in [CONFIG, MACHINE, "SSL_CERT_FILE", "SSL_CERT_DIR"] {
        command.env_remove(name);
    }
    command.env(CASE, url).env("GIT_SSL_CAINFO", &world.ca);
    command.envs(variables.iter().map(|(name, value)| (name, value)));
    for far in [&world.a, &world.b, &world.c, &world.t] {
        far.forget();
    }
    for server in [&world.plain, &world.secure] {
        server.seen.requests.lock().unwrap().clear();
    }
    let output = command.output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let result = text.lines().find_map(|line| line.strip_prefix("RESULT "));
    let result = result
        .unwrap_or_else(|| panic!("no result: {text}"))
        .to_owned();
    let proxies = [
        (&world.a, "A"),
        (&world.b, "B"),
        (&world.c, "C"),
        (&world.t, "T"),
    ];
    let via: String = proxies
        .iter()
        .filter(|(far, _)| !far.heads().is_empty())
        .map(|(_, name)| *name)
        .collect();
    let reached =
        !world.plain.seen.requests().is_empty() || !world.secure.seen.requests().is_empty();
    let way = match (via.as_str(), reached) {
        ("", true) => "direct".to_owned(),
        ("", false) => "none".to_owned(),
        (via, _) => format!("proxy {via}"),
    };
    let outcome = if result == "ok" { "ok" } else { "failed" };
    (format!("{way} {outcome}"), result)
}

#[test]
fn the_cases_are_answered_as_git_answers_them() {
    let world = World::new("cases");
    let (a, b) = (world.a.url(""), world.b.url(""));
    let (c, t) = (world.c.url("u:s3cretPW@"), world.t.url(""));
    let (c_bare, c_wrong) = (world.c.url(""), world.c.url("u:wrongPW@"));
    let (http, https) = (world.url(false, HOST), world.url(true, HOST));
    let (name, sname) = (world.url(false, NAME), world.url(true, NAME));
    let secure_port = world.secure.port;
    let local = world.url(true, "localhost");
    let one = |key: &'static str, value: &str| vec![(key, value.to_owned())];
    let two = |first: (&'static str, &str), second: (&'static str, &str)| {
        vec![
            (first.0, first.1.to_owned()),
            (second.0, second.1.to_owned()),
        ]
    };
    let conf = |value: &str| one(CONFIG, value);
    let conf_env = |value: &str, key, other: &str| two((CONFIG, value), (key, other));
    // Where the environment takes a name in any case, `HTTP_PROXY` is `http_proxy`.
    let shouted = if cfg!(windows) {
        "proxy A ok"
    } else {
        "direct ok"
    };
    let bare = format!("{HOST}:{}", world.a.port);
    let cases: Vec<Case> = vec![
        ("nothing set", &http, vec![], "direct ok"),
        ("nothing set, https", &https, vec![], "direct ok"),
        ("http.proxy plain", &name, conf(&a), "proxy A ok"),
        ("http.proxy CONNECT", &sname, conf(&a), "proxy A ok"),
        ("proxy sign-in plain", &name, conf(&c), "proxy C ok"),
        ("proxy sign-in CONNECT", &sname, conf(&c), "proxy C ok"),
        (
            "no sign-in to a proxy that asks",
            &sname,
            conf(&c_bare),
            "proxy C failed",
        ),
        (
            "wrong proxy password",
            &name,
            conf(&c_wrong),
            "proxy C failed",
        ),
        ("TLS proxy", &sname, conf(&t), "proxy T ok"),
        ("TLS proxy, plain server", &name, conf(&t), "proxy T ok"),
        (
            "config beats env",
            &sname,
            conf_env(&a, "https_proxy", &b),
            "proxy A ok",
        ),
        (
            "empty config beats env",
            &https,
            conf_env("", "https_proxy", &b),
            "direct ok",
        ),
        ("https_proxy", &sname, one("https_proxy", &a), "proxy A ok"),
        ("HTTPS_PROXY", &sname, one("HTTPS_PROXY", &a), "proxy A ok"),
        ("http_proxy", &name, one("http_proxy", &a), "proxy A ok"),
        (
            "HTTP_PROXY is not read",
            &http,
            one("HTTP_PROXY", &a),
            shouted,
        ),
        (
            "https_proxy not for http",
            &http,
            one("https_proxy", &a),
            "direct ok",
        ),
        (
            "http_proxy not for https",
            &https,
            one("http_proxy", &a),
            "direct ok",
        ),
        ("all_proxy", &sname, one("all_proxy", &a), "proxy A ok"),
        ("ALL_PROXY", &name, one("ALL_PROXY", &a), "proxy A ok"),
        (
            "https_proxy beats all_proxy",
            &sname,
            two(("https_proxy", &a), ("all_proxy", &b)),
            "proxy A ok",
        ),
        (
            "proxy with no scheme",
            &sname,
            one("https_proxy", &bare),
            "proxy A ok",
        ),
        (
            "no_proxy name",
            &https,
            conf_env(&a, "no_proxy", HOST),
            "direct ok",
        ),
        (
            "NO_PROXY name",
            &https,
            conf_env(&a, "NO_PROXY", HOST),
            "direct ok",
        ),
        (
            "no_proxy list",
            &https,
            two(("https_proxy", &a), ("no_proxy", "x.test, 127.0.0.1")),
            "direct ok",
        ),
        // No proxy and no such name: that it got nowhere shows the way.
        (
            "no_proxy suffix",
            &sname,
            conf_env(&a, "no_proxy", "corp.test"),
            "none failed",
        ),
        (
            "no_proxy .suffix",
            &sname,
            conf_env(&a, "no_proxy", ".corp.test"),
            "none failed",
        ),
        (
            "no_proxy suffix, trailing dot",
            &sname,
            conf_env(&a, "no_proxy", "corp.test."),
            "none failed",
        ),
        (
            "no_proxy *.suffix",
            &sname,
            conf_env(&a, "no_proxy", "*.corp.test"),
            "proxy A ok",
        ),
        (
            "no_proxy partial label",
            &sname,
            conf_env(&a, "no_proxy", "rp.test"),
            "proxy A ok",
        ),
        (
            "no_proxy same port",
            &https,
            conf_env(&a, "no_proxy", &format!("{HOST}:{secure_port}")),
            "proxy A ok",
        ),
        (
            "no_proxy other port",
            &https,
            conf_env(&a, "no_proxy", "127.0.0.1:1"),
            "proxy A ok",
        ),
        (
            "no_proxy name:port suffix",
            &sname,
            conf_env(&a, "no_proxy", &format!("{NAME}:{secure_port}")),
            "proxy A ok",
        ),
        (
            "no_proxy *",
            &https,
            conf_env(&a, "no_proxy", "*"),
            "direct ok",
        ),
        (
            "no_proxy CIDR",
            &https,
            conf_env(&a, "no_proxy", "127.0.0.0/8"),
            "direct ok",
        ),
    ];
    let mut wrong = Vec::new();
    for (label, url, variables, expected) in &cases {
        let (way, said) = run(&world, url, variables);
        if way != *expected {
            wrong.push(format!("{label}: {way}, expected {expected}: {said}"));
        }
        if way == "proxy C failed" {
            assert!(said.starts_with("ProxyRefused "), "{label}: {said}");
            assert!(!said.contains("proxy.internal.corp"), "{label}: {said}");
        }
    }
    // A setting that cannot be used: it is named, its value is not, and nothing is
    // asked of anybody.
    let socks = "socks5://u:s3cretPW@127.0.0.1:1";
    let htp = format!("htp://{HOST}:{}", world.a.port);
    let port = "http://u:s3cretPW@127.0.0.1:99999";
    let bracket = "http://u:s3cretPW@[bad";
    let unusable = [
        ("socks5 configured", conf(socks), "Git's configuration"),
        (
            "socks5 https_proxy",
            one("https_proxy", socks),
            "https_proxy",
        ),
        (
            "socks5h configured",
            conf("socks5h://127.0.0.1:1"),
            "Git's configuration",
        ),
        ("malformed port", conf(port), "Git's configuration"),
        ("malformed bracket", one("all_proxy", bracket), "all_proxy"),
        ("unknown scheme", conf(&htp), "Git's configuration"),
    ];
    for (label, variables, setting) in &unusable {
        let (way, said) = run(&world, &https, variables);
        let named = said.starts_with("BadSetting ") && said.contains(setting);
        let kept = !said.contains(PASSWORD) && !said.contains(HOST);
        if way != "none failed" || !named || !kept {
            wrong.push(format!("{label}: {way}: {said}"));
        }
    }
    // The machine proxy, by a value in the settings.
    let listed = format!("{HOST}:{}", world.a.port);
    let by_scheme = format!("http=127.0.0.1:1;https={listed}");
    let bypassed = format!("{listed}|*.x.test;127.*");
    let locals = format!("{listed}|<local>");
    let machine: Vec<Case> = vec![
        (
            "used when nothing else",
            &https,
            one(MACHINE, &listed),
            "proxy A ok",
        ),
        ("per scheme", &sname, one(MACHINE, &by_scheme), "proxy A ok"),
        (
            "env beats it",
            &sname,
            two((MACHINE, "127.0.0.1:1"), ("https_proxy", &b)),
            "proxy B ok",
        ),
        (
            "config beats it",
            &sname,
            two((MACHINE, "127.0.0.1:1"), (CONFIG, &b)),
            "proxy B ok",
        ),
        ("bypass list", &https, one(MACHINE, &bypassed), "direct ok"),
        ("<local> bypass", &local, one(MACHINE, &locals), "direct ok"),
        (
            "no_proxy applies",
            &https,
            two((MACHINE, &listed), ("no_proxy", HOST)),
            "direct ok",
        ),
    ];
    for (label, url, variables, expected) in &machine {
        let (way, said) = run(&world, url, variables);
        if way != *expected {
            wrong.push(format!(
                "machine, {label}: {way}, expected {expected}: {said}"
            ));
        }
    }
    for value in ["socks=127.0.0.1:1;gopher=x", "socks5://127.0.0.1:1"] {
        let (way, said) = run(&world, &https, &one(MACHINE, value));
        if way != "none failed" || !said.contains("machine proxy") {
            wrong.push(format!("machine, {value}: {way}: {said}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_proxy_is_told_the_way_and_the_server_nothing_of_the_password() {
    let world = World::new("secret");
    let c = through(&world, &world.c.url("u:s3cretPW@"));
    for (secure, line) in [
        (
            true,
            format!("CONNECT {NAME}:{} HTTP/1.1", world.secure.port),
        ),
        (
            false,
            format!(
                "GET http://{NAME}:{}/r0.git/info/refs?service=git-upload-pack HTTP/1.1",
                world.plain.port
            ),
        ),
    ] {
        world.c.forget();
        let target = address(&world.url(secure, NAME));
        list(&c, &target).unwrap();
        // And once more, to see the transfer too.
        let mut post = c
            .open(&context(), &target, Service::UploadPack, &Choice::default())
            .unwrap();
        post.write(&context(), b"want").unwrap();
        while post.read(&context(), &mut [0; 64]).unwrap() > 0 {}
        let heads = world.c.heads();
        assert!(heads[0].starts_with(&line), "{heads:?}");
        assert!(heads[0].contains(SIGN_IN), "{heads:?}");
        let server = if secure { &world.secure } else { &world.plain };
        let requests = server.seen.requests();
        assert_eq!(requests.len(), 2, "{requests:?}");
        for request in requests {
            assert_eq!(request.header("proxy-authorization"), None, "{request:?}");
            assert!(!format!("{request:?}").contains("dTpzM2Ny"));
            server.seen.requests.lock().unwrap().clear();
        }
    }
    // Another proxy, on the same connector's way to the same host, is told nothing.
    for secure in [true, false] {
        let choice = Choice {
            proxy: Some(Proxy(world.a.url(""))),
            ..Choice::default()
        };
        let target = address(&world.url(secure, NAME));
        let mut exchange = c
            .open(&context(), &target, Service::UploadPackList, &choice)
            .unwrap();
        while exchange.read(&context(), &mut [0; 64]).unwrap() > 0 {}
    }
    let told = world.a.heads().join("").to_ascii_lowercase();
    assert!(
        !told.is_empty() && !told.contains("proxy-authorization"),
        "{told}"
    );
}

#[test]
fn two_remotes_with_different_proxies_share_no_connection() {
    let world = World::new("apart");
    let http = world.connector(Proxies::default(), Limits::default());
    let with = |value: String| Choice {
        proxy: Some(Proxy(value)),
        ..Choice::default()
    };
    let choices = [
        with(world.a.url("")),
        with(world.b.url("")),
        Choice::default(),
        with(world.a.url("one:x@")),
        with(world.a.url("two:x@")),
    ];
    for secure in [true, false] {
        let target = address(&world.url(secure, HOST));
        let server = if secure { &world.secure } else { &world.plain };
        let before = (
            world.a.connections(),
            world.b.connections(),
            server.seen.connections(),
        );
        for _ in 0..3 {
            for choice in &choices {
                let mut exchange = http
                    .open(&context(), &target, Service::UploadPackList, choice)
                    .unwrap();
                while exchange.read(&context(), &mut [0; 64]).unwrap() > 0 {}
                exchange.finish(&context()).unwrap();
            }
        }
        // One connection for each way, used again for each later list.
        assert_eq!(world.a.connections() - before.0, 3);
        assert_eq!(world.b.connections() - before.1, 1);
        assert_eq!(server.seen.connections() - before.2, 5);
    }
}

fn say(status: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nX-Where: proxy.internal.corp\r\n\r\nproxy.internal.corp")
        .into_bytes()
}

#[test]
fn what_a_proxy_answers_to_connect_is_told_by_its_status_alone() {
    let world = World::new("refused");
    let huge = [b"HTTP/1.1 200 ok\r\nX: ".to_vec(), vec![b'a'; 20 * 1024]].concat();
    let endless = Manner::Flood(b"HTTP/1.1 200 ok\r\n".to_vec(), b"X: a\r\n".to_vec());
    use FailureKind::{Busy, ConnectionLost, Protocol, ProxyRefused, Unreachable};
    for (manner, kind, text) in [
        (Manner::Say(say("403 no")), ProxyRefused, "status 403"),
        (
            Manner::Say(say("407 who")),
            ProxyRefused,
            "user name and password",
        ),
        (Manner::Say(say("500 oh")), ProxyRefused, "status 500"),
        (
            Manner::Say(say("502 gone")),
            Unreachable,
            "could not reach the server",
        ),
        (Manner::Say(say("503 later")), Busy, "too busy"),
        (
            Manner::Say(b"SSH-2.0 proxy.internal.corp\r\n\r\n".to_vec()),
            Protocol,
            "not one of HTTP",
        ),
        (
            Manner::Say(b"HTTP/1.1 2".to_vec()),
            ConnectionLost,
            "was lost",
        ),
        (Manner::Say(huge), Protocol, "too long"),
        (endless, Protocol, "too long"),
    ] {
        let far = proxy(Options {
            manner,
            ..Options::default()
        });
        let http = through(&world, &far.url(""));
        let failure = list(&http, &address(&world.url(true, HOST))).unwrap_err();
        let said = said(&failure);
        assert_eq!(failure.kind(), kind, "{said}");
        assert!(said.contains(text), "{said}");
        assert!(said.contains("all_proxy"), "{said}");
        for secret in ["proxy.internal.corp", HOST] {
            assert!(!said.contains(secret), "{said}");
        }
        far.quiet();
    }
    assert!(world.secure.seen.requests().is_empty());
}

#[test]
fn a_proxy_that_is_not_there_or_not_trusted_is_called_the_proxy() {
    let world = World::new("identity");
    let target = address(&world.url(true, HOST));
    let gone = through(&world, "http://127.0.0.1:1");
    let failure = list(&gone, &target).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::Unreachable, "{failure}");
    assert!(failure.to_string().contains("to the proxy"), "{failure}");
    // The server's certificate is in order: it is the proxy's that nobody vouches for.
    let other = authority("another");
    let far = proxy(Options {
        tls: Some(issued_for(&other, &[HOST]).server()),
        ..Options::default()
    });
    let http = through(&world, &far.url(""));
    let failure = list(&http, &target).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::ServerIdentity, "{failure}");
    let said = failure.to_string();
    assert!(said.contains("the proxy's certificate"), "{said}");
    assert!(said.contains("http.proxySSLCAInfo"), "{said}");
    // And through a proxy the server's own is checked as ever.
    let distrusting = Folder::new("identity-other");
    let file = distrusting.write("ca.pem", &other.cert.pem());
    let http = Http::new(Settings {
        proxies: Proxies {
            all: Some(("all_proxy", Proxy(world.a.url("")))),
            ..Proxies::default()
        },
        ..settings(Some(&file), Limits::default())
    });
    let failure = list(&http, &target).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::ServerIdentity, "{failure}");
    assert!(
        failure.to_string().contains("the server's certificate"),
        "{failure}"
    );
}

#[test]
fn settings_and_choices_show_no_proxy() {
    let proxies = Proxies {
        https: Some((
            "https_proxy",
            Proxy("http://u:s3cretPW@proxy.corp:8".into()),
        )),
        no_proxy: Some("secret.corp".into()),
        machine: Some(("proxy.corp:8".into(), "other.corp".into())),
        ..Proxies::default()
    };
    let http = Http::new(Settings {
        proxies: proxies.clone(),
        ..settings(None, Limits::default())
    });
    let shown = format!("{proxies:?} {http:?}");
    for secret in [PASSWORD, "corp"] {
        assert!(!shown.contains(secret), "{shown}");
    }
}

/// Where a call through a proxy can wait. Each is a connector, an address and what
/// must have seen the end of its sockets.
struct Stop {
    at: &'static str,
    world: World,
    far: Option<Far>,
    target: Address,
    proxies: Proxies,
}

fn stops(test: &str) -> Vec<Stop> {
    let hang = || Options {
        manner: Manner::Hang,
        ..Options::default()
    };
    let mut all = Vec::new();
    for at in [
        "CONNECT",
        "half a CONNECT",
        "the proxy's TLS",
        "the server's TLS",
        "headers, tunnelled",
        "headers, plain",
        "the middle, tunnelled",
        "the middle, plain",
    ] {
        let mut world = World::new(&format!("stops-{test}-{}", all.len()));
        let secure = !at.ends_with("plain");
        if at.starts_with("headers") || at.starts_with("the middle") {
            let middle = at.starts_with("the middle");
            let act = move |_: &crate::far::Request| match middle {
                true => vec![head(LIST), chunk(b"li"), Act::Hang],
                false => vec![Act::Hang],
            };
            let shown = {
                let ca = authority("stops");
                world.ca = world._files.write("stops.pem", &ca.cert.pem());
                issued_for(&ca, &[HOST]).server()
            };
            world.secure = serve(Mode::Tls(shown), act);
            world.plain = serve(Mode::Plain, act);
        }
        if at == "the server's TLS" {
            world.secure = serve(Mode::Mute, |_| Vec::new());
        }
        let far = match at {
            "CONNECT" => Some(proxy(hang())),
            "half a CONNECT" => Some(proxy(Options {
                manner: Manner::Flood(b"HTTP/1.1 200".to_vec(), Vec::new()),
                ..Options::default()
            })),
            _ => None,
        };
        let url = match (&far, at) {
            (Some(far), _) => far.url(""),
            // It takes the connection and says nothing, as a TLS server that hangs.
            (None, "the proxy's TLS") => {
                let mute = serve(Mode::Mute, |_| Vec::new());
                let url = format!("https://{HOST}:{}", mute.port);
                std::mem::forget(mute);
                url
            }
            (None, _) => world.a.url(""),
        };
        let proxies = Proxies {
            all: Some(("all_proxy", Proxy(url))),
            ..Proxies::default()
        };
        let target = address(&world.url(secure, HOST));
        all.push(Stop {
            at,
            world,
            far,
            target,
            proxies,
        });
    }
    all
}

fn whole(http: &Http, context: &CallContext, target: &Address) -> Result<(), Failure> {
    let mut exchange = http.open(context, target, Service::UploadPackList, &Choice::default())?;
    while exchange.read(context, &mut [0; 64])? > 0 {}
    Ok(())
}

fn quiet(stop: &Stop) {
    stop.world.a.quiet();
    if let Some(far) = &stop.far {
        far.quiet();
    }
    stop.world.plain.seen.quiet();
    stop.world.secure.seen.quiet();
}

#[test]
fn cancel_ends_a_call_through_a_proxy_at_once_and_leaves_no_socket() {
    for stop in stops("cancel") {
        let http = stop
            .world
            .connector(stop.proxies.clone(), Limits::default());
        let cancel = Cancel::new();
        let context = CallContext::new(cancel.clone(), None);
        let due = Instant::now() + Duration::from_millis(150);
        let failure = thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(due.saturating_duration_since(Instant::now()));
                cancel.cancel();
            });
            whole(&http, &context, &stop.target).unwrap_err()
        });
        let late = Instant::now().saturating_duration_since(due);
        assert_eq!(
            failure.kind(),
            FailureKind::Cancelled,
            "{}: {failure}",
            stop.at
        );
        assert!(late < Duration::from_millis(200), "{}: {late:?}", stop.at);
        quiet(&stop);
    }
}

#[test]
fn silence_through_a_proxy_is_given_up_on_at_every_stage() {
    let limit = Duration::from_millis(400);
    for stop in stops("silence") {
        let limits = Limits {
            silence: Some(limit),
            ..Limits::default()
        };
        let http = stop.world.connector(stop.proxies.clone(), limits);
        let started = Instant::now();
        let failure = whole(&http, &context(), &stop.target).unwrap_err();
        let spent = started.elapsed();
        assert_eq!(
            failure.kind(),
            FailureKind::TimedOut,
            "{}: {failure}",
            stop.at
        );
        assert!(spent >= limit, "{}: {spent:?}", stop.at);
        assert!(spent < Duration::from_secs(3), "{}: {spent:?}", stop.at);
        drop(http);
        quiet(&stop);
    }
}

#[test]
fn the_limit_on_connecting_holds_through_a_proxy_that_never_ends_its_answer() {
    let world = World::new("trickle");
    let far = proxy(Options {
        manner: Manner::Hang,
        ..Options::default()
    });
    let proxies = Proxies {
        all: Some(("all_proxy", Proxy(far.url("")))),
        ..Proxies::default()
    };
    let limits = Limits {
        silence: None,
        connect: Duration::from_millis(600),
        ..Limits::default()
    };
    let http = world.connector(proxies, limits);
    let failure = whole(&http, &context(), &address(&world.url(true, HOST))).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
    far.quiet();
}
