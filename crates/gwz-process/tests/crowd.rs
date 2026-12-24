//! Many starts at once. In a file of its own, so that it runs alone.

mod common;

use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::{call, part};

/// While programs that live on are started, a program that reads its input to
/// the end must see that end. With plain pipes on macOS one copy in some
/// thousands does not, which these rounds find about nine times in ten.
#[test]
fn children_do_not_hold_each_others_pipes() {
    for _ in 0..4 {
        copy_among_sleepers();
    }
}

fn copy_among_sleepers() {
    let end = Instant::now() + Duration::from_secs(20);
    let sleeper = if cfg!(windows) {
        "ping -n 40 127.0.0.1"
    } else {
        "sleep 40"
    };
    let start_sleepers = || {
        let mut started = Vec::new();
        for _ in 0..100 {
            let mut words = sleeper.split(' ');
            let mut command = Command::new(words.next().unwrap());
            command
                .args(words)
                .stdin(Stdio::null())
                .stdout(Stdio::null());
            started.push(command.spawn().unwrap());
        }
        started
    };
    let copy = || {
        for _ in 0..100 {
            let call = call().with_deadline(end);
            let output = part(&["copy"]).input("x").run(&call, 100);
            assert_eq!(output.unwrap().stdout, b"x");
        }
    };
    thread::scope(|scope| {
        let sleepers: Vec<_> = (0..4).map(|_| scope.spawn(start_sleepers)).collect();
        let copies: Vec<_> = (0..8).map(|_| scope.spawn(copy)).collect();
        let copied: Vec<_> = copies.into_iter().map(|thread| thread.join()).collect();
        for mut child in sleepers
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
        {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert!(copied.iter().all(Result::is_ok));
    });
}
