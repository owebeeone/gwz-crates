//! Which keys and passwords are offered, in which order, and what is said of a refusal.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use gwz_connect::{Choice, Connector, Failure, FailureKind, IdentityKind, Report, Service};
use gwz_git_url::{Address, Platform, parse};
use gwz_ssh::{Limits, Settings, Ssh};
use russh::keys::HashAlg;

use crate::far::stand_in::{Held, Mood, key};
use crate::far::{Act, At, Conduct, Far, HOST, address, context, fails, open};

const HINT: &str = "--url-scheme https";
const SILENCE: Duration = Duration::from_millis(400);

fn holding(name: &str, keys: &[u8], mood: Mood) -> Far {
    let keys = keys.iter().map(|number| key(*number).into()).collect();
    Far::holding(name, keys, mood, |_, _| Vec::new())
}

/// A server that takes these keys and no other.
fn takes(far: &Far, keys: &'static [u8]) -> u16 {
    far.serve(move || Conduct {
        takes: Some(keys.to_vec()),
        ..Conduct::new(At::Never, Act::Hang)
    })
}

/// One exchange from its start to its end.
fn serve(connector: &Ssh, address: &Address, identity: Option<PathBuf>) -> Result<Report, Failure> {
    let choice = Choice {
        identity,
        ..Choice::default()
    };
    let opened = connector.open(&context(), address, Service::UploadPackList, &choice);
    let mut exchange = opened?;
    assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 0);
    exchange.finish(&context()).unwrap();
    Ok(exchange.report())
}

fn fingerprint(number: u8) -> String {
    let key = key(number);
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

fn asked(far: &Far) -> usize {
    far.agent.asked.load(Ordering::SeqCst)
}

#[test]
fn the_keys_of_the_agent_are_offered_in_order_until_one_is_accepted() {
    let far = holding("order", &[2, 3, 1, 4], Mood::Signs);
    let address = address(takes(&far, &[1, 4]), "/r");
    let connector = far.connector();
    let report = serve(&connector, &address, None).unwrap();
    assert_eq!(far.offers(), [2, 3, 1]);
    assert_eq!(report.identity, Some(IdentityKind::Agent));
    assert_eq!((report.attempts, asked(&far)), (1, 1));
    // L9: whatever the agent holds, the key was accepted once and that is enough.
    let again = serve(&connector, &address, None).unwrap();
    assert!(again.reused && far.offers().is_empty());
    assert_eq!(again.identity, Some(IdentityKind::Agent));
}

#[test]
fn a_refusal_names_every_key_that_was_offered() {
    let far = holding("refused", &[2, 3], Mood::Signs);
    let failure = fails(&far.connector(), &address(takes(&far, &[1]), "/r"));
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
    let text = failure.to_string();
    for number in [2, 3] {
        assert!(text.contains(&fingerprint(number)), "{text}");
    }
    assert!(text.contains(HINT), "{text}");
    assert_eq!(
        failure.report().unwrap().identity,
        Some(IdentityKind::Agent)
    );
    // Also when the server ends it, as `sshd` does after a number of keys.
    let failure = fails(
        &far.connector(),
        &address(far.stops(At::SignIn, Act::Goodbye), "/r"),
    );
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
    let text = failure.to_string();
    assert!(
        text.contains(&fingerprint(2)) && text.contains(HINT),
        "{text}"
    );
}

/// L24.
#[test]
fn only_a_clear_refusal_of_the_agent_leads_to_the_next_key() {
    let keys = || vec![Held::locked(key(2)), key(1).into()];
    let far = Far::holding("locked", keys(), Mood::Signs, |_, _| Vec::new());
    let port = far.stops(At::Never, Act::Hang);
    serve(&far.connector(), &address(port, "/r"), None).unwrap();
    assert_eq!(far.offers(), [2, 1]);
    let failure = fails(&far.connector(), &address(takes(&far, &[2]), "/r"));
    let text = failure.to_string();
    assert!(
        text.contains(&format!(
            "nothing was signed with ssh-ed25519 {}",
            fingerprint(2)
        )),
        "{text}"
    );
    assert!(text.contains(&format!("holds: ssh-ed25519 {}", fingerprint(1))));
    for mood in [Mood::SignsNonsense, Mood::LeavesWhenAskedToSign] {
        let far = holding(&format!("unclear-{mood:?}"), &[2, 1], mood);
        let failure = fails(
            &far.connector(),
            &address(far.stops(At::Never, Act::Hang), "/r"),
        );
        assert_eq!(failure.kind(), FailureKind::SignInRefused);
        assert!(failure.to_string().contains("no usable answer"));
        assert_eq!(far.offers(), [2], "{mood:?}");
    }
}

/// L20.
#[test]
fn a_chosen_key_is_the_only_one() {
    let far = holding("chosen", &[2, 1], Mood::Signs);
    let address = address(takes(&far, &[1, 3]), "/r");
    let connector = far.connector();
    let mine = far.key_file("mine", 3);
    let report = serve(&connector, &address, Some(mine)).unwrap();
    assert_eq!(report.identity, Some(IdentityKind::KeyFile));
    assert_eq!(far.offers(), [3]);
    let stranger = far.key_file("stranger", 4);
    let failure = serve(&connector, &address, Some(stranger)).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
    let text = failure.to_string();
    assert!(text.contains(&fingerprint(4)) && text.contains("no other was tried"));
    let offered = failure.report().unwrap().identity;
    assert_eq!(offered, Some(IdentityKind::KeyFile));
    assert_eq!((far.offers(), asked(&far)), (vec![4], 0));

    // The public half selects the one of the agent.
    let first = far.key_file("first.pub", 1);
    let report = serve(&connector, &address, Some(first)).unwrap();
    assert_eq!(report.identity, Some(IdentityKind::Agent));
    let second = far.key_file("second.pub", 2);
    let failure = serve(&connector, &address, Some(second)).unwrap_err();
    assert!(failure.to_string().contains(&fingerprint(2)), "{failure}");
    assert_eq!(far.offers(), [1, 2]);
    let missing = far.key_file("missing.pub", 5);
    let failure = serve(&connector, &address, Some(missing)).unwrap_err();
    assert!(failure.to_string().contains("does not hold the chosen key"));
    assert!(far.offers().is_empty());
}

/// L9: a connection serves only the key that opened it, whatever the file is called.
#[test]
fn a_replaced_key_file_gets_a_connection_of_its_own() {
    let far = holding("replaced", &[], Mood::Signs);
    let address = address(far.stops(At::Never, Act::Hang), "/r");
    let connector = far.connector();
    for (number, reused) in [(3, false), (3, true), (4, false), (3, true), (4, true)] {
        let file = far.key_file("key", number);
        let report = serve(&connector, &address, Some(file)).unwrap();
        assert_eq!(report.reused, reused, "{number}");
    }
    assert_eq!(far.offers(), [3, 4]);
    // Gone, though a connection for it is there.
    std::fs::remove_file(far.folder.join("key")).unwrap();
    let failure = serve(&connector, &address, Some(far.folder.join("key"))).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
    assert!(failure.to_string().contains("does not exist"), "{failure}");
    std::fs::write(far.folder.join("key"), "marker").unwrap();
    let failure = serve(&connector, &address, Some(PathBuf::from("~/key"))).unwrap_err();
    assert!(failure.to_string().contains("holds no key"), "{failure}");
    assert!(!format!("{failure} {failure:?}").contains("marker"));
    assert_eq!(far.seen.connections.load(Ordering::SeqCst), 2);
}

/// L25: it goes before every key, and only to a server that takes passwords.
#[test]
fn the_password_of_an_address_is_offered_first() {
    let far = holding("password", &[1], Mood::Signs);
    let port = far.serve(|| Conduct {
        password: Some("p@ss:word"),
        ..Conduct::new(At::Never, Act::Hang)
    });
    let connector = far.connector();
    let with = |password: &str| {
        let text = format!("ssh://me:{password}@{HOST}:{port}/r");
        serve(&connector, &parse(&text, Platform::Unix), None)
    };
    let sent = || std::mem::take(&mut *far.seen.passwords.lock().unwrap());
    for reused in [false, true] {
        let report = with("p%40ss:word").unwrap();
        assert_eq!(report.identity, Some(IdentityKind::Password));
        assert_eq!(report.reused, reused);
    }
    assert_eq!(sent(), ["p@ss:word"]);
    assert_eq!(asked(&far), 0);
    let brackets = parse(&format!("[me:p@ss:word@{HOST}:{port}]:/r"), Platform::Unix);
    assert!(serve(&connector, &brackets, None).unwrap().reused);
    // A wrong one never gets the connection of the right one. Then come the keys.
    let report = with("marker").unwrap();
    assert_eq!(report.identity, Some(IdentityKind::Agent));
    assert!(!report.reused);
    assert_eq!((sent(), far.offers()), (vec!["marker".to_owned()], vec![1]));
    // Neither does one without a password, and an empty one is none.
    assert!(
        !serve(&connector, &address(port, "/r"), None)
            .unwrap()
            .reused
    );
    assert!(with("").unwrap().reused);

    let port = takes(&far, &[3]);
    let text = format!("ssh://me:marker@{HOST}:{port}/r");
    let failure = fails(&connector, &parse(&text, Platform::Unix));
    assert!(sent().is_empty(), "sent to a server that takes none");
    assert!(!failure.to_string().contains("password"), "{failure}");
    let port = far.serve(|| Conduct {
        password: Some("another"),
        takes: Some(vec![3]),
        ..Conduct::new(At::Never, Act::Hang)
    });
    let text = format!("ssh://me:marker@{HOST}:{port}/r");
    let failure = fails(&connector, &parse(&text, Platform::Unix));
    let text = format!("{failure} {failure:?}");
    assert!(text.contains("refused the password in the address; the server refused"));
    assert!(text.contains(&fingerprint(1)) && !text.contains("marker"));
}

#[test]
fn a_server_may_want_two_keys() {
    let far = holding("two", &[2, 1], Mood::Signs);
    let wants = |keys| {
        far.serve(move || Conduct {
            keys,
            ..Conduct::new(At::Never, Act::Hang)
        })
    };
    open(&far.connector(), &context(), &address(wants(2), "/r")).unwrap();
    let failure = fails(&far.connector(), &address(wants(3), "/r"));
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
    assert!(failure.to_string().contains("wants more"), "{failure}");
}

/// The key that the server took is often not the one that the repository is open to.
#[test]
fn git_refusing_names_the_key_that_signed_in() {
    let far = holding("which", &[2, 1], Mood::Signs);
    let port = far.serve(|| Conduct {
        takes: Some(vec![1]),
        words: "Repository not found.",
        status: 1,
        ..Conduct::new(At::Never, Act::Hang)
    });
    let mut exchange = open(&far.connector(), &context(), &address(port, "/r")).unwrap();
    let failure = exchange.read(&context(), &mut [0; 8]).unwrap_err();
    let text = failure.to_string();
    assert!(text.contains(&fingerprint(1)) && !text.contains(&fingerprint(2)));
    assert!(text.ends_with("Repository not found."), "{text}");
}

fn within(far: &Far, limits: Limits) -> Ssh {
    Ssh::new(Settings {
        limits,
        ..far.settings()
    })
}

fn silent_for(silence: Duration) -> Limits {
    Limits {
        silence: Some(silence),
        ..Limits::default()
    }
}

/// L17: at the defaults, 9 s for one answer in the sign-in pass, and one of 18 s does not.
#[test]
fn a_slow_sign_in_has_twice_the_time() {
    let far = holding("slow", &[2, 1], Mood::Signs);
    let slow = |slow| {
        far.serve(move || Conduct {
            slow,
            takes: Some(vec![1]),
            ..Conduct::new(At::Never, Act::Hang)
        })
    };
    let connector = within(&far, silent_for(SILENCE));
    let started = Instant::now();
    open(&connector, &context(), &address(slow(SILENCE), "/r")).unwrap();
    assert!(started.elapsed() > SILENCE * 3, "three answers");

    let address = address(slow(SILENCE * 4), "/r");
    for _ in 0..3 {
        // At once each time: the host is not down.
        let started = Instant::now();
        let failure = fails(&connector, &address);
        assert_eq!(failure.kind(), FailureKind::TimedOut);
        assert!(failure.to_string().contains("the sign-in in time"));
        let spent = started.elapsed();
        assert!(spent >= SILENCE * 2 && spent < SILENCE * 4, "{spent:?}");
    }
}

/// L16, L16a: a person may think for longer than a server may be silent, though not for
/// ever, also when the server has no limit.
#[test]
fn an_agent_has_a_limit_of_its_own() {
    let late = Mood::SignsLate(SILENCE * 3);
    let far = holding("person", &[1], late);
    let address = address(far.stops(At::Never, Act::Hang), "/r");
    open(&within(&far, silent_for(SILENCE)), &context(), &address).unwrap();
    for (silence, mood) in [
        (Some(SILENCE), late),
        (None, late),
        (None, Mood::Silent),
        (None, Mood::SilentWhenAskedToSign),
    ] {
        let far = holding(&format!("nobody-{silence:?}-{mood:?}"), &[1], mood);
        let limits = Limits {
            silence,
            agent: SILENCE / 2,
            ..Limits::default()
        };
        let port = far.stops(At::Never, Act::Hang);
        let failure = fails(&within(&far, limits), &crate::far::address(port, "/r"));
        assert_eq!(failure.kind(), FailureKind::TimedOut);
        assert!(failure.to_string().contains("the SSH agent did not answer"));
    }
}

/// As `sshd` does after its `LoginGraceTime`.
#[test]
fn a_server_that_leaves_while_the_agent_waits_is_noticed() {
    let far = holding("deserted", &[1], Mood::SilentWhenAskedToSign);
    for (act, kind, text) in [
        (
            Act::Desert,
            FailureKind::ConnectionLost,
            "while the SSH agent was asked",
        ),
        (
            Act::DesertPolitely,
            FailureKind::SignInRefused,
            "the server left while ssh-ed25519",
        ),
    ] {
        let started = Instant::now();
        let port = far.stops(At::SignIn, act);
        let failure = fails(&far.connector(), &address(port, "/r"));
        assert_eq!(failure.kind(), kind, "{failure}");
        assert!(failure.to_string().contains(text), "{failure}");
        assert!(started.elapsed() < Duration::from_secs(2), "{act:?}");
    }
}
