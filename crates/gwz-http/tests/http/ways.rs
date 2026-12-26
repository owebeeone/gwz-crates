//! A redirect and a proxy together: each host has its own way, and no password of the
//! one reaches the other.

use gwz_connect::{Choice, Connector, Exchange, FailureKind, Proxy, Service};
use gwz_git_url::Address;
use gwz_http::{Http, Limits, Proxies, Settings};

use crate::far::{
    Act, Folder, HOST, Mode, Request, Server, address, authority, context, good, issued_for, list,
    read_all, serve, settings,
};
use crate::guard::{basic, challenge};
use crate::proxy_far::{Manner, Options, Proxy as Far, proxy};

/// A host that only a proxy can find.
const NAME: &str = "git.corp.test";
const PROXY_PASSWORD: &str = "s3cretPW";
const SERVER_PASSWORD: &str = "serverPW";

/// Two servers and a proxy that asks for a sign-in.
struct World {
    first: Server,
    second: Server,
    far: Far,
    ca: std::path::PathBuf,
    secure: bool,
    hosts: [&'static str; 2],
    _files: Folder,
}

fn redirect(to: &str) -> Vec<Act> {
    let head = format!("HTTP/1.1 301 x\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n");
    vec![Act::Send(head.into_bytes())]
}

impl World {
    /// The first server, on `hosts[0]`, asks for a sign-in and then leads lists of
    /// `/from/` to `/to/` of the second, on `hosts[1]`, which asks for one too where
    /// `both` says so.
    fn new(name: &str, secure: bool, hosts: [&'static str; 2], both: bool) -> Self {
        let files = Folder::new(name);
        let ca = authority("the test's authority");
        let ca_file = files.write("ca.pem", &ca.cert.pem());
        let shown = issued_for(&ca, &[HOST, NAME]).server();
        let mode = || match secure {
            true => Mode::Tls(shown.clone()),
            false => Mode::Plain,
        };
        let second = serve(mode(), move |request: &Request| match both {
            true => challenge("Basic", ""),
            false => good(request),
        });
        let scheme = if secure { "https" } else { "http" };
        let to = format!("{scheme}://{}:{}/to", hosts[1], second.port);
        let first = serve(mode(), move |request: &Request| {
            if request.header("authorization") != Some(&basic(&format!("me:{SERVER_PASSWORD}"))) {
                return challenge("Basic", "");
            }
            let rest = request
                .line
                .split(' ')
                .nth(1)
                .unwrap()
                .strip_prefix("/from/");
            match rest.filter(|_| request.line.starts_with("GET ")) {
                Some(rest) => redirect(&format!("{to}/{rest}")),
                None => good(request),
            }
        });
        let far = proxy(Options {
            sign_in: Some(basic(&format!("u:{PROXY_PASSWORD}"))),
            ..Options::default()
        });
        Self {
            first,
            second,
            far,
            ca: ca_file,
            secure,
            hosts,
            _files: files,
        }
    }

    fn address(&self, path: &str) -> Address {
        let scheme = if self.secure { "https" } else { "http" };
        let (host, port) = (self.hosts[0], self.first.port);
        address(&format!(
            "{scheme}://me:{SERVER_PASSWORD}@{host}:{port}/{path}"
        ))
    }

    /// Every host goes through the proxy but `HOST`.
    fn connector(&self) -> Http {
        let proxy = Proxy(self.far.url(&format!("u:{PROXY_PASSWORD}@")));
        Http::new(Settings {
            proxies: Proxies {
                all: Some(("all_proxy", proxy)),
                no_proxy: Some(HOST.to_owned()),
                ..Proxies::default()
            },
            ..settings(Some(&self.ca), Limits::default())
        })
    }

    /// What the proxy was asked about `server`.
    fn asked(&self, server: &Server) -> Vec<String> {
        let port = format!(":{}", server.port);
        let heads = self.far.heads().into_iter();
        let about = |head: &String| head.lines().next().unwrap().contains(&port);
        heads.filter(about).collect()
    }

    /// No server has seen anything of the proxy's sign-in, the second nothing of any,
    /// and the proxy has each password in its own header only, or not at all.
    fn kept_apart(&self) {
        let of_proxy = basic(&format!("u:{PROXY_PASSWORD}"));
        let of_server = basic(&format!("me:{SERVER_PASSWORD}"));
        for (server, is_first) in [(&self.first, true), (&self.second, false)] {
            for request in server.seen.requests() {
                assert_eq!(request.header("proxy-authorization"), None, "{request:?}");
                let shown = format!("{}{}", request.line, request.head);
                for secret in [PROXY_PASSWORD, &of_proxy[6..]] {
                    assert!(!shown.contains(secret), "{shown}");
                }
                if !is_first {
                    assert_eq!(request.header("authorization"), None, "{shown}");
                }
            }
        }
        for head in self.far.heads() {
            for line in head.lines() {
                let name = line.split(':').next().unwrap().to_ascii_lowercase();
                if line.contains(&of_proxy[6..]) {
                    assert_eq!(name, "proxy-authorization", "{head}");
                }
                if line.contains(&of_server[6..]) {
                    assert_eq!(name, "authorization", "{head}");
                    // Through a tunnel the proxy sees nothing of it.
                    assert!(!self.secure, "{head}");
                }
                assert!(!line.contains(SERVER_PASSWORD), "{head}");
                assert!(!line.contains(PROXY_PASSWORD), "{head}");
            }
        }
    }
}

fn whole(exchange: &mut dyn Exchange) {
    read_all(exchange).unwrap();
    exchange.finish(&context()).unwrap();
}

fn goes_each_way(secure: bool, hosts: [&'static str; 2]) {
    let world = World::new(&format!("ways-{secure}-{}", hosts[0]), secure, hosts, false);
    let connector = world.connector();
    let target = world.address("from");
    list(&connector, &target).unwrap();
    let proxied = hosts.map(|host| host == NAME);
    let case = format!("secure={secure} {hosts:?}");
    for (server, proxied) in [&world.first, &world.second].into_iter().zip(proxied) {
        assert_eq!(!world.asked(server).is_empty(), proxied, "{case}");
    }
    let led = world.second.seen.requests();
    assert_eq!(led.len(), 1, "{case}");
    assert!(led[0].line.starts_with("GET /to/info/refs"), "{case}");
    world.kept_apart();
    // The next exchange goes by the remembered way. A connection is shared only by the
    // same way, so one that went the other way would be seen at the proxy.
    let before = world.first.seen.requests().len();
    let mut fetch = connector
        .open(&context(), &target, Service::UploadPack, &Choice::default())
        .unwrap();
    fetch.write(&context(), b"want").unwrap();
    whole(&mut *fetch);
    let last = world.second.seen.requests().pop().unwrap();
    assert_eq!(last.line, "POST /to/git-upload-pack HTTP/1.1", "{case}");
    assert_eq!(world.first.seen.requests().len(), before, "{case}");
    assert_eq!(!world.asked(&world.second).is_empty(), proxied[1], "{case}");
    world.kept_apart();
}

#[test]
fn a_host_behind_a_proxy_leads_to_one_without() {
    for secure in [false, true] {
        goes_each_way(secure, [NAME, HOST]);
    }
}

#[test]
fn a_host_without_a_proxy_leads_to_one_behind_it() {
    for secure in [false, true] {
        goes_each_way(secure, [HOST, NAME]);
    }
}

#[test]
fn the_host_that_is_led_to_is_signed_in_to_by_nobody_on_either_way() {
    for secure in [false, true] {
        for hosts in [[NAME, HOST], [HOST, NAME]] {
            let name = format!("ways-both-{secure}-{}", hosts[0]);
            let world = World::new(&name, secure, hosts, true);
            let failure = list(&world.connector(), &world.address("from")).unwrap_err();
            assert_eq!(failure.kind(), FailureKind::SignInRefused, "{failure}");
            assert!(failure.to_string().contains("another address"), "{failure}");
            assert_eq!(world.second.seen.requests().len(), 1);
            world.kept_apart();
        }
    }
}

#[test]
fn a_remembered_way_takes_the_proxy_of_the_call() {
    let world = World::new("ways-own", false, [NAME, NAME], false);
    let other = proxy(Options::default());
    let connector = world.connector();
    let target = world.address("from");
    list(&connector, &target).unwrap();
    world.far.forget();
    let choice = Choice {
        proxy: Some(Proxy(other.url(""))),
        ..Choice::default()
    };
    let mut fetch = connector
        .open(&context(), &target, Service::UploadPack, &choice)
        .unwrap();
    fetch.write(&context(), b"want").unwrap();
    whole(&mut *fetch);
    assert!(world.far.heads().is_empty(), "{:?}", world.far.heads());
    let heads = other.heads();
    assert!(heads[0].starts_with("POST http://"), "{heads:?}");
    assert!(
        !heads[0]
            .to_ascii_lowercase()
            .contains("proxy-authorization")
    );
}

/// The failure of a list through a proxy with the setting `userinfo`, which answers by
/// itself with `status` and `words`.
fn answered_by_proxy(userinfo: &str, status: u16, words: &str) -> String {
    let answer = format!(
        "HTTP/1.1 {status} x\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{words}",
        words.len()
    );
    let far = proxy(Options {
        manner: Manner::Say(answer.into_bytes()),
        ..Options::default()
    });
    let connector = Http::new(Settings {
        proxies: Proxies {
            all: Some(("all_proxy", Proxy(far.url(userinfo)))),
            ..Proxies::default()
        },
        ..settings(None, Limits::default())
    });
    let failure = list(&connector, &address(&format!("http://{NAME}/r.git"))).unwrap_err();
    assert_ne!(failure.kind(), FailureKind::ConnectionLost, "{failure}");
    format!("{failure} {failure:?}")
}

#[test]
fn a_proxy_that_repeats_its_sign_in_is_not_quoted() {
    let userinfo = format!("corpalice:{PROXY_PASSWORD}@");
    let header = basic(&format!("corpalice:{PROXY_PASSWORD}"));
    for status in [403, 500, 502] {
        for secret in [&header[6..], PROXY_PASSWORD, "corpalice"] {
            let words = format!("access denied for {secret}");
            let shown = answered_by_proxy(&userinfo, status, &words);
            assert!(!shown.contains(secret), "{status}: {shown}");
        }
    }
    // One that nobody signs in to has nothing to repeat.
    let shown = answered_by_proxy("", 403, "closed on Sundays");
    assert!(shown.contains("said: closed on Sundays"), "{shown}");
}
