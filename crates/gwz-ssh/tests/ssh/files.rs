//! How many open files the connections take. Of those a system may allow a program few:
//! 256 on macOS.

use std::env;
use std::num::NonZeroUsize;
use std::process::Command;
use std::sync::Barrier;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use gwz_connect::{Choice, Connector, Failure, FailureKind, Service};
use gwz_connect_testkit::Step;
use gwz_ssh::{AgentPlace, Limits, Settings, Ssh};

use crate::far::stand_in::Mood;
use crate::far::{Act, At, Far, address, context};

const MANY: usize = 32;

/// The limit of the shell holds for this test program, started once more and told what
/// to do. So the servers, which are here, do not count.
fn under(limit: usize, far: &Far, port: u16, hold: Duration) -> String {
    let output = Command::new("sh")
        .args([
            "-c",
            "ulimit -n $1 && exec \"$0\" --exact files::the_part_of_the_child --nocapture",
        ])
        .arg(env::current_exe().unwrap())
        .arg(limit.to_string())
        .env("GWZ_SSH_TEST_HOME", &far.folder)
        .env("GWZ_SSH_TEST_AGENT", &far.agent.place)
        .env("GWZ_SSH_TEST_PORT", port.to_string())
        .env("GWZ_SSH_TEST_HOLD", hold.as_millis().to_string())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    said.into_owned()
}

/// Opens many at once, and says what came of it. It has nothing to do on its own.
#[test]
fn the_part_of_the_child() {
    let Some(home) = env::var_os("GWZ_SSH_TEST_HOME") else {
        return;
    };
    let agent = env::var_os("GWZ_SSH_TEST_AGENT").unwrap();
    let port = env::var("GWZ_SSH_TEST_PORT").unwrap().parse().unwrap();
    let hold = env::var("GWZ_SSH_TEST_HOLD").unwrap().parse().unwrap();
    let connector = Ssh::new(Settings {
        home: home.into(),
        agent: AgentPlace::Only(agent.into()),
        git: None,
        limits: Limits::default(),
    });
    let choice = Choice {
        per_host: NonZeroUsize::new(MANY),
        ..Choice::default()
    };
    let start = Barrier::new(MANY);
    let open = || {
        start.wait();
        let place = address(port, "/r");
        let opened = connector.open(&context(), &place, Service::UploadPackList, &choice);
        let opened = opened?;
        thread::sleep(Duration::from_millis(hold));
        Ok(opened.report().attempts)
    };
    let all: Vec<Result<u32, Failure>> = thread::scope(|scope| {
        let all: Vec<_> = (0..MANY).map(|_| scope.spawn(open)).collect();
        all.into_iter().map(|one| one.join().unwrap()).collect()
    });
    let attempts: u32 = all.iter().flatten().sum();
    let failures: Vec<_> = all.iter().filter_map(|one| one.as_ref().err()).collect();
    println!("attempts: {attempts}\nfailures: {}", failures.len());
    for failure in failures {
        println!("{:?}: {failure}", failure.kind());
    }
}

/// Three for each at the most, those for the agent included, and a few for the program.
#[test]
fn many_connections_need_few_files() {
    if cfg!(windows) {
        // It has no such limit.
        return;
    }
    let far = Far::new("files", Mood::Signs, |_, _| vec![Step::Open, Step::Take]);
    let port = far.stops(At::Never, Act::Hang);
    // All are open together before the first is given up.
    let said = under(3 * MANY + 24, &far, port, Duration::from_secs(3));
    let good = format!("attempts: {MANY}\nfailures: 0\n");
    assert!(said.contains(&good), "{said}");
    assert_eq!(far.seen.most.load(Ordering::SeqCst), MANY);
}

/// Else the user looks for an agent or a server that is all right. The others wait for
/// what there is room for, as when a server is too busy.
#[test]
fn a_shortage_of_files_is_told_as_one() {
    if cfg!(windows) {
        return;
    }
    let far = Far::new("shortage", Mood::Signs, |_, _| vec![Step::Open, Step::Take]);
    let port = far.stops(At::Never, Act::Hang);
    let mut failed = Vec::new();
    for limit in [8, 12, 32] {
        let said = under(limit, &far, port, Duration::from_millis(100));
        let (_, said) = said.split_once("failures: ").unwrap();
        let (number, rest) = said.split_once('\n').unwrap();
        let number = number.parse().unwrap();
        failed.push(number);
        for failure in rest.lines().take(number) {
            let busy = format!(
                "{:?}: the system lets GWZ open no more files",
                FailureKind::Busy
            );
            assert!(failure.starts_with(&busy), "{limit}: {failure}");
        }
    }
    println!("{failed:?}");
    assert_eq!((failed[0], failed[2]), (MANY, 0), "{failed:?}");
}
