//! What is sent before what, what a failure is called, and what is refused.

use std::sync::atomic::Ordering;
use std::thread;

use gwz_connect::{Connector, FailureKind, IdentityKind};
use gwz_git_url::{Platform, parse};
use gwz_ssh::{AgentPlace, Settings, Ssh};
use russh::Preferred;
use russh::keys::{Algorithm, HashAlg};

use crate::far::stand_in::{self, Mood};
use crate::far::{Act, At, Conduct, Far, HOST, RIGHT_HOST, address, context, fails, open, public};

fn good(name: &str) -> Far {
    Far::new(name, Mood::Signs, |_, _| Vec::new())
}

#[test]
fn a_server_that_is_not_trusted_learns_nothing_about_the_user() {
    let far = good("trust");
    let port = far.stops(At::Never, Act::Hang);
    let (right, other) = (public(RIGHT_HOST), public(3));
    for (lines, message) in [
        (String::new(), "is not in known_hosts"),
        (format!("[{HOST}]:{port} {other}\n"), "has changed"),
        (format!("@revoked {HOST} {right}\n"), "as revoked"),
        (
            format!("{HOST} {right}\n@revoked * {right}\n"),
            "as revoked",
        ),
        // The server has no key of the only kind that is listed.
        (format!("{HOST} ssh-rsa AAAA\n"), "no host key of a kind"),
    ] {
        far.know(&lines);
        let failure = fails(&far.connector(), &address(port, "/r"));
        let kind = match lines.is_empty() {
            true => FailureKind::UnknownServer,
            false => FailureKind::ServerIdentity,
        };
        assert_eq!(failure.kind(), kind, "{lines}");
        assert!(failure.to_string().contains(message), "{failure}");
    }
    let seen = &far.seen;
    assert_eq!(seen.connections.load(Ordering::SeqCst), 5);
    assert_eq!(
        seen.sign_ins.load(Ordering::SeqCst),
        0,
        "it told of the user"
    );
    let asked = far.agent.asked.load(Ordering::SeqCst);
    assert_eq!(
        asked, 0,
        "the agent was asked before the server was trusted"
    );

    far.know(&format!("[{HOST}]:{port} {right}\n"));
    let exchange = open(&far.connector(), &context(), &address(port, "/r")).unwrap();
    let report = exchange.report();
    assert_eq!(report.identity, Some(IdentityKind::Agent));
    assert_eq!((report.attempts, report.reused), (1, false));
}

#[test]
fn a_refusal_is_told_from_a_loss() {
    use FailureKind::{Busy, ConnectionLost, ServerRefused, SignInRefused};
    let far = good("loss");
    let check = |at, act, kind| {
        let failure = fails(&far.connector(), &address(far.stops(at, act), "/r"));
        assert_eq!(failure.kind(), kind, "{at:?} {act:?}: {failure}");
        // A server that has too many connections is tried again, twice.
        let attempts = if kind == Busy { 3 } else { 1 };
        let report = failure.report().unwrap();
        assert_eq!(report.attempts, attempts, "{at:?} {act:?}");
        assert!(!report.connecting.is_zero(), "the time of a failed try");
    };
    let rows = [
        (At::Accept, Act::Lose, Busy),
        (At::Accept, Act::Full, Busy),
        (At::Greeting, Act::Lose, Busy),
        (At::SignIn, Act::Lose, ConnectionLost),
        (At::SignIn, Act::Refuse, SignInRefused),
        (At::SignIn, Act::Goodbye, SignInRefused),
        (At::SignIn, Act::Busy, Busy),
        (At::Channel, Act::Lose, ConnectionLost),
        (At::Channel, Act::Refuse, ServerRefused),
        (At::Exec, Act::Lose, ConnectionLost),
        (At::Exec, Act::Refuse, ServerRefused),
    ];
    thread::scope(|scope| {
        for (at, act, kind) in rows {
            scope.spawn(move || check(at, act, kind));
        }
    });
}

#[test]
fn an_agent_that_does_not_help_is_said_to_be_the_cause() {
    for (mood, message) in [
        (Mood::Refuses, "nothing was signed"),
        (Mood::Babbles, "no usable answer"),
        (Mood::Leaves, "no usable answer"),
    ] {
        let far = Far::new(&format!("{mood:?}"), mood, |_, _| Vec::new());
        let port = far.stops(At::Never, Act::Hang);
        let failure = fails(&far.connector(), &address(port, "/r"));
        assert_eq!(failure.kind(), FailureKind::SignInRefused, "{mood:?}");
        assert!(failure.to_string().contains(message), "{failure}");
    }
    let far = good("nobody");
    let port = far.stops(At::Never, Act::Hang);
    let connector = Ssh::new(Settings {
        agent: AgentPlace::Only(stand_in::nowhere(&far.folder.join("none"))),
        ..far.settings()
    });
    let failure = fails(&connector, &address(port, "/r"));
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
    assert!(
        failure.to_string().contains("no SSH agent answers"),
        "{failure}"
    );
}

#[test]
fn a_path_that_no_server_should_see_is_refused_before_a_connection() {
    let far = good("path");
    let port = far.stops(At::Never, Act::Hang);
    let failure = fails(&far.connector(), &address(port, "/a%0Ab"));
    assert_eq!(failure.kind(), FailureKind::Protocol, "{failure}");
    assert_eq!(far.seen.connections.load(Ordering::SeqCst), 0);
}

#[test]
fn it_serves_ssh_and_nothing_else() {
    let connector = good("shape").connector();
    for (text, served) in [
        ("ssh://h.invalid/r", true),
        ("git+ssh://h.invalid/r", true),
        ("me@h.invalid:r", true),
        ("https://h.invalid/r", false),
        ("git://h.invalid/r", false),
        ("/a/b", false),
    ] {
        let shape = connector.shape(&parse(text, Platform::Unix));
        assert_eq!(shape.is_some(), served, "{text}");
    }
}

#[test]
fn the_user_is_that_of_the_address_or_git() {
    let far = good("user");
    let port = far.stops(At::Never, Act::Hang);
    for text in [
        format!("ssh://me@{HOST}:{port}/r"),
        format!("ssh://a%20b@{HOST}:{port}/r"),
        format!("ssh://{HOST}:{port}/r"),
    ] {
        open(&far.connector(), &context(), &parse(&text, Platform::Unix)).unwrap();
    }
    let mut users = far.seen.users.lock().unwrap().clone();
    users.dedup();
    assert_eq!(users, ["me", "a b", "git"]);
}

/// L18: host keys of the other kinds, listed in `known_hosts`, in a real handshake.
#[test]
fn an_rsa_and_an_ecdsa_host_key_are_checked() {
    let far = good("host-keys");
    let sha2 = [HashAlg::Sha512, HashAlg::Sha256].map(|hash| Algorithm::Rsa { hash: Some(hash) });
    for (kind, bits, algorithms) in [("rsa", "2048", Some(sha2.to_vec())), ("ecdsa", "256", None)] {
        let host = stand_in::made(&far.folder, kind, kind, bits);
        let listed = host.public_key().to_openssh().unwrap();
        far.know(&format!("{HOST} {listed}\n"));
        let port = far.serve(move || {
            // Not RSA with SHA-1.
            let knows = algorithms.clone().map(|key| Preferred {
                key: key.into(),
                ..Preferred::DEFAULT
            });
            Conduct {
                host: Some(host.clone()),
                knows,
                ..Conduct::new(At::Never, Act::Hang)
            }
        });
        let opened = open(&far.connector(), &context(), &address(port, "/r"));
        opened
            .map(drop)
            .unwrap_or_else(|failure| panic!("{kind}: {failure}"));
    }
}

/// L25: `~/.ssh/config` is not read, though it would lead elsewhere.
#[test]
fn the_ssh_config_of_the_user_is_not_read() {
    let far = good("config");
    let port = far.stops(At::Never, Act::Hang);
    // Nothing is to come here: it ends every connection.
    let elsewhere = far.stops(At::Accept, Act::Lose);
    let other = far.key_file("other", 3);
    let config = format!(
        "Host *\n  HostName nowhere.invalid\n  Port {elsewhere}\n  User other\n  \
         IdentityFile {}\n  IdentitiesOnly yes\n",
        other.display()
    );
    std::fs::write(far.folder.join(".ssh/config"), config).unwrap();
    // Without a user name, which a configuration could give.
    let text = format!("ssh://{HOST}:{port}/r");
    let exchange = open(&far.connector(), &context(), &parse(&text, Platform::Unix)).unwrap();
    assert_eq!(exchange.report().identity, Some(IdentityKind::Agent));
    assert_eq!(*far.seen.users.lock().unwrap().last().unwrap(), "git");
    // The key of the agent, and not the file.
    assert_eq!(far.offers(), [1]);
}
