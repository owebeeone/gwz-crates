//! What the system itself settles: whom it trusts, and on Windows its proxy. These tests
//! change that for the whole machine, so they run only where the machine is thrown away
//! afterwards: in the workflow `machine.yml`, which says so in [`THROWN_AWAY`].

use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{FailureKind, Proxy};
use gwz_http::{Http, Limits, Proxies, Settings};

use crate::far::{
    Folder, HOST, Held, Mode, address, authority, good, issued, issued_for, list, serve, settings,
};
use crate::proxy_far::{Options, proxy};

const THROWN_AWAY: &str = "GWZ_TEST_MACHINE_IS_THROWN_AWAY";

fn thrown_away() {
    let said = std::env::var(THROWN_AWAY).is_ok_and(|value| value == "yes");
    assert!(said, "this test changes the machine: see {THROWN_AWAY}");
}

fn run(program: &str, arguments: &[&str]) -> bool {
    println!("{program} {arguments:?}");
    let mut command = Command::new(program);
    let mut child = command
        .args(arguments)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while Instant::now() < end {
        if let Some(status) = child.try_wait().unwrap() {
            println!("{status}");
            return status.success();
        }
        thread::sleep(Duration::from_millis(50));
    }
    println!("no end after 30 seconds: does it show a dialog?");
    let _ = child.kill();
    false
}

/// A program and its arguments.
struct Call(&'static str, Vec<String>);

impl Call {
    fn now(&self) -> bool {
        let arguments: Vec<&str> = self.1.iter().map(String::as_str).collect();
        run(self.0, &arguments)
    }
}

/// Made when the test ends, also if it fails.
struct Afterwards(Call);

impl Drop for Afterwards {
    fn drop(&mut self) {
        self.0.now();
    }
}

/// How this system starts to trust the authority in `file`, and how it stops.
fn trust(file: &str, name: &str) -> (Call, Afterwards) {
    let texts = |all: &[&str]| all.iter().map(|one| (*one).to_owned()).collect();
    if cfg!(windows) {
        let add = texts(&["-addstore", "Root", file]);
        let remove = texts(&["-delstore", "Root", name]);
        return (Call("certutil", add), Afterwards(Call("certutil", remove)));
    }
    let store = "/Library/Keychains/System.keychain";
    let add = "add-trusted-cert -d -r trustRoot -p ssl -k";
    let add: Vec<&str> = add.split(' ').collect();
    let add = [&["-n", "security"], &add[..], &[store, file]].concat();
    // `remove-trusted-cert` shows a dialog, also to root. Without the certificate its trust
    // setting names nobody.
    let remove = texts(&["-n", "security", "delete-certificate", "-c", name, store]);
    (Call("sudo", texts(&add)), Afterwards(Call("sudo", remove)))
}

fn reached(shown: &Held) -> Result<(), FailureKind> {
    let server = serve(Mode::Tls(shown.server()), good);
    let connector = Http::new(settings(None, Limits::default()));
    let result = list(&connector, &server.address("r"));
    result.map(drop).map_err(|failure| failure.kind())
}

/// An authority that a company put into the system's store, as it does on its machines.
#[test]
#[ignore = "changes whom the machine trusts"]
fn an_authority_in_the_systems_store_is_trusted_while_it_is_there() {
    thrown_away();
    let files = Folder::new("machine-authority");
    let name = format!("gwz throw-away authority {}", std::process::id());
    let ca = authority(&name);
    let file = files.write("ca.pem", &ca.cert.pem());
    let shown = issued(&ca, HOST, -1, 100);
    assert_eq!(reached(&shown), Err(FailureKind::ServerIdentity));
    let (add, remove) = trust(file.to_str().unwrap(), &name);
    assert!(add.now(), "the authority could not be added");
    assert_eq!(reached(&shown), Ok(()));
    let wrong = issued(&ca, "other.example", -1, 100);
    assert_eq!(reached(&wrong), Err(FailureKind::ServerIdentity));
    assert!(remove.0.now(), "the authority could not be removed");
    assert_eq!(reached(&shown), Err(FailureKind::ServerIdentity));
}

/// As an administrator sets it for all programs, with `netsh winhttp`.
#[test]
#[ignore = "changes the proxy of the machine"]
fn the_proxy_of_a_windows_machine_is_used() {
    thrown_away();
    const NAME: &str = "git.corp.test";
    let files = Folder::new("machine-proxy");
    let ca = authority("the test's authority");
    let named = files.write("ca.pem", &ca.cert.pem());
    let shown = issued_for(&ca, &[HOST, NAME]).server();
    let (plain, secure) = (serve(Mode::Plain, good), serve(Mode::Tls(shown), good));
    let (machine, own) = (proxy(Options::default()), proxy(Options::default()));
    // What `gwz` takes: the environment of this program, and the machine.
    let listed = |url: String, mine: Option<&str>| {
        let mut proxies = Proxies::from_environment();
        proxies.https = mine.map(|url| ("https_proxy", Proxy(url.to_owned())));
        let settings = settings(Some(&named), Limits::default());
        let connector = Http::new(Settings {
            proxies,
            ..settings
        });
        list(&connector, &address(&url)).map(drop)
    };
    let https = |host: &str| format!("https://{host}:{}/r0.git", secure.port);
    listed(https(NAME), None).expect_err("no proxy is set yet, and nobody has that name");

    let server = format!("proxy-server={HOST}:{}", machine.port);
    let bypass = format!("bypass-list={HOST}");
    let set = ["winhttp", "set", "proxy", &server, &bypass];
    let reset = ["winhttp", "reset", "proxy"].map(str::to_owned);
    let reset = Afterwards(Call("netsh", reset.to_vec()));
    assert!(run("netsh", &set), "the proxy could not be set");

    listed(https(NAME), None).unwrap();
    assert_eq!(machine.connections(), 1, "https");
    listed(format!("http://{NAME}:{}/r0.git", plain.port), None).unwrap();
    assert_eq!(machine.connections(), 2, "http");
    listed(https(HOST), None).unwrap();
    assert_eq!(machine.connections(), 2, "a host on its list of exceptions");
    listed(https(NAME), Some(&own.url(""))).unwrap();
    let both = (machine.connections(), own.connections());
    assert_eq!(both, (2, 1), "the user's own");

    assert!(reset.0.now(), "the proxy could not be put back");
    listed(https(NAME), None).expect_err("the proxy is not set any more");
    assert_eq!(machine.connections(), 2);
}
