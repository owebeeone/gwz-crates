//! What is sent before what, what a failure is called, and what is refused.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::thread;

use gwz_connect::{Choice, Connector, FailureKind, IdentityKind, Service};
use gwz_git_url::{Platform, parse};
use gwz_ssh::{Settings, Ssh};

use crate::far::stand_in::{self, Mood};
use crate::far::{Act, At, Far, HOST, RIGHT_HOST, address, context, fails, open, public};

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
        assert_eq!(failure.kind(), FailureKind::ServerIdentity, "{lines}");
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
        (Mood::Refuses, "did not sign"),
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
        agent: Some(stand_in::nowhere(&far.folder.join("none"))),
        ..far.settings()
    });
    let failure = fails(&connector, &address(port, "/r"));
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
    assert!(
        failure.to_string().contains("no SSH agent answers"),
        "{failure}"
    );
}

/// Nothing is tried in another way either: the shape says that it is served here.
#[test]
fn what_it_cannot_do_yet_is_refused_before_a_connection() {
    let far = good("cannot");
    let port = far.stops(At::Never, Act::Hang);
    let connector = far.connector();
    let refuse = |connector: &Ssh, text: &str, choice: &Choice, message: &str| {
        let address = parse(text, Platform::Unix);
        assert!(connector.shape(&address).is_some());
        let opened = connector.open(&context(), &address, Service::UploadPack, choice);
        let failure = opened.map(drop).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::SignInRefused, "{failure}");
        let text = format!("{failure} {failure:?}");
        assert!(text.contains(message), "{text}");
        assert!(!text.contains("marker"), "{text}");
        assert_eq!(failure.report().unwrap().attempts, 0);
    };
    let any = Choice::default();
    let chosen = Choice {
        identity: Some(PathBuf::from("marker")),
        ..Choice::default()
    };
    let with_password = format!("ssh://me:marker@{HOST}:{port}/r");
    let plain = format!("ssh://me@{HOST}:{port}/r");
    refuse(&connector, &with_password, &any, "password");
    let with_brackets = format!("[me:marker@{HOST}:{port}]:/r");
    refuse(&connector, &with_brackets, &any, "password");
    refuse(&connector, &plain, &chosen, "key file");
    let without = Ssh::new(Settings {
        agent: None,
        ..far.settings()
    });
    refuse(&without, &plain, &any, "SSH_AUTH_SOCK");
    let failure = fails(&connector, &address(port, "/a%0Ab"));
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
