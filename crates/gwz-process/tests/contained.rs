//! Quiet children and handed-over ones, on every platform.

mod common;

use std::error::Error;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use common::{Folder, LONG, actor, call, eventually, kind, part};
use gwz_connect::{CallContext, Cancel, FailureKind};
use gwz_process::{ProcessError, Program, Terminal};

const LIMIT: usize = 100_000;

#[test]
fn output_status_directory_and_environment() {
    let output = part(&["fail", "3"]).run(&call(), LIMIT).unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        (&output.stdout[..], &output.stderr[..]),
        (&b"out"[..], &b"err"[..])
    );

    let folder = Folder::new("where");
    let folder = folder.path().canonicalize().unwrap();
    let program = part(&["where"])
        .current_dir(&folder)
        .env("GWZ_TEST", "a value");
    let output = program.run(&call(), LIMIT).unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let (directory, variable) = text.split_once('\n').unwrap();
    assert_eq!(
        std::path::Path::new(directory).canonicalize().unwrap(),
        folder
    );
    assert_eq!(variable, "a value");
}

#[test]
fn arguments_arrive_as_given() {
    let args = [
        "",
        "a b",
        r#"say "hi""#,
        r"C:\end\",
        r#"\\"x\"#,
        "%PATH%",
        "*",
        "é",
        "a\tb",
    ];
    let output = part(&["args"]).args(args).run(&call(), LIMIT).unwrap();
    assert_eq!(String::from_utf8(output.stdout).unwrap(), args.join("\n"));
}

#[test]
fn input_larger_than_a_pipe_comes_back_whole() {
    let input: Vec<u8> = (0..2_000_000u32).map(|n| (n % 251) as u8).collect();
    let output = part(&["copy"])
        .input(input.clone())
        .run(&call(), input.len())
        .unwrap();
    assert!(output.stdout == input);
    // Without input the program finds an empty one, not gwz's own.
    let output = part(&["copy"]).run(&call(), LIMIT).unwrap();
    assert!(output.status.success() && output.stdout.is_empty());
}

/// Unix only: a Windows test needs a handle that could be inherited.
#[test]
fn a_child_gets_no_descriptor_besides_its_streams() {
    if cfg!(unix) {
        let output = part(&["handle?", ""])
            .input("x")
            .run(&call(), LIMIT)
            .unwrap();
        // The tests themselves may have been started with more than three.
        let usual = Command::new(actor())
            .args(["handle?", ""])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, usual.stdout);
    }
}

#[test]
fn both_streams_are_read_at_once() {
    let output = part(&["write", "1000000"]).run(&call(), 1_000_000).unwrap();
    assert_eq!(
        (output.stdout.len(), output.stderr.len()),
        (1_000_000, 1_000_000)
    );
}

#[test]
fn too_much_output_stops_the_program() {
    let result = part(&["write", "2000000000"]).run(&call(), LIMIT);
    assert!(matches!(result, Err(ProcessError::Limit(_))));
    // Also when it ends before anybody could stop it.
    let result = part(&["fail", "0"]).run(&call(), 2);
    assert!(matches!(result, Err(ProcessError::Limit(_))));
    let output = part(&["fail", "0"]).run(&call(), 3).unwrap();
    assert_eq!(output.stdout, b"out");
}

#[test]
fn a_program_may_leave_its_input_unread() {
    let program = part(&["fail", "0"]).input(vec![b'x'; 2_000_000]);
    assert!(program.run(&call(), LIMIT).unwrap().status.success());
}

/// It keeps the output open, and the call returns all the same.
#[test]
fn success_leaves_what_the_child_started() {
    let folder = Folder::new("leave");
    let program = part(&["leave", folder.text(), "0"]).input(vec![b'x'; 2_000_000]);
    let output = program.run(&call(), LIMIT).unwrap();
    assert_eq!(output.stdout, b"done");
    thread::sleep(Duration::from_millis(200));
    assert!(folder.held("grandchild"));
    folder.stop_grandchild();
}

/// Nor does the call depend on room in the output, or on a pause in it.
#[test]
fn what_the_child_started_may_flood_the_output() {
    for round in 0..10 {
        let folder = Folder::new(&format!("flood-{round}"));
        let program = part(&["flood", folder.text()]);
        let (send, result) = channel();
        // Not a scope, which would wait for a call that hangs.
        thread::spawn(move || send.send(program.run(&call(), usize::MAX)));
        let output = result.recv_timeout(LONG).expect("the call ends").unwrap();
        assert!(output.status.success() && !output.stdout.is_empty());
        eventually("the grandchild lives on", || folder.held("grandchild"));
        folder.stop_grandchild();
    }
}

#[test]
fn failure_ends_what_the_child_started() {
    let folder = Folder::new("fail");
    let program = part(&["leave", folder.text(), "1"]);
    let output = program.run(&call(), LIMIT).unwrap();
    assert_eq!(
        (output.status.code(), &output.stdout[..]),
        (Some(1), &b"done"[..])
    );
    eventually("the grandchild is gone", || !folder.held("grandchild"));
}

#[test]
fn cancel_ends_the_child_and_what_it_started() {
    let folder = Folder::new("cancel");
    let call = call();
    let cancel = call.cancel().clone();
    thread::scope(|scope| {
        let run = scope.spawn(|| part(&["tree", folder.text()]).run(&call, LIMIT));
        folder.wait_for("child.ready");
        assert!(folder.held("child") && folder.held("grandchild"));
        cancel.cancel();
        assert_eq!(kind(run.join().unwrap()), FailureKind::Cancelled);
    });
    folder.assert_tree_gone();
}

#[test]
fn deadline_ends_the_child_and_what_it_started() {
    let folder = Folder::new("deadline");
    let call = call().with_deadline(Instant::now() + Duration::from_secs(6));
    let mut terminal = Terminal::default();
    let program = part(&["tree", folder.text()]);
    let result = program.run_on_terminal(&call, LIMIT, &mut terminal);
    assert_eq!(kind(result), FailureKind::TimedOut);
    folder.assert_tree_gone();
}

/// Unix only: on Windows a job cannot be left.
#[test]
fn a_child_that_leaves_its_group_is_ended() {
    let ways = if cfg!(unix) {
        &["session", "group"][..]
    } else {
        &[]
    };
    for to in ways {
        let folder = Folder::new(&format!("away-{to}"));
        let start = Instant::now();
        let call = call().with_deadline(start + Duration::from_secs(3));
        let program = part(&["away", to, folder.text()]);
        assert_eq!(kind(program.run(&call, LIMIT)), FailureKind::TimedOut);
        // By itself it lives for a minute.
        assert!(start.elapsed() < LONG);
        folder.assert_tree_gone();
    }
}

#[test]
fn killing_gwz_ends_the_child_and_what_it_started() {
    let folder = Folder::new("killed");
    let (actor, report) = (actor(), format!("{}/report", folder.text()));
    let mut gwz = Command::new(&actor)
        .args(["gwz", "quiet", "25", &report, actor.to_str().unwrap()])
        .args(["tree", folder.text()])
        .spawn()
        .unwrap();
    folder.wait_for("child.ready");
    gwz.kill().unwrap();
    gwz.wait().unwrap();
    folder.assert_tree_gone();
}

#[test]
fn an_ended_call_starts_nothing() {
    let folder = Folder::new("ended");
    let cancelled = CallContext::new(Cancel::new(), None);
    cancelled.cancel().cancel();
    let expired = call().with_deadline(Instant::now());
    for (call, expected) in [
        (&cancelled, FailureKind::Cancelled),
        (&expired, FailureKind::TimedOut),
    ] {
        let program = || part(&["leave", folder.text(), "0"]);
        assert_eq!(kind(program().run(call, LIMIT)), expected);
        assert_eq!(kind(program().hand_over(call)), expected);
        assert_eq!(kind(program().page(call)), expected);
        assert_eq!(kind(program().talk(call, |_, _| ())), expected);
    }
    assert!(!folder.path().join("grandchild").exists());
}

#[test]
fn errors_name_the_program_and_the_reason_only() {
    let program = || Program::new("gwz-no-such-program").arg("s3cret");
    let program = || program().env("X", "s3cret").input("s3cret");
    for result in [
        program().run(&call(), LIMIT).map(drop),
        program().hand_over(&call()).map(drop),
        program().page(&call()).map(drop),
        program().talk(&call(), |_, _| ()),
    ] {
        let error = result.unwrap_err();
        let ProcessError::NotStarted { program, source } = &error else {
            panic!("{error}");
        };
        assert_eq!(
            (program.as_str(), source.kind()),
            ("gwz-no-such-program", ErrorKind::NotFound)
        );
        assert!(error.source().is_some());
        let text = format!("{error} {error:?}");
        assert!(
            text.contains("gwz-no-such-program") && !text.contains("s3cret"),
            "{text}"
        );
    }
    let stopped =
        part(&["write", "2000000", "s3cret"]).run(&call().with_deadline(Instant::now()), 1);
    let text = stopped.unwrap_err().to_string();
    assert!(text.contains("actor") && !text.contains("s3cret"), "{text}");
}

#[test]
fn gwz_and_a_program_of_its_own_talk_while_it_runs() {
    let folder = Folder::new("talk");
    let file = format!("{}/ended", folder.text());
    let call = call();
    let told = part(&["partner", "polite", &file]).talk(&call, |mut output, mut input| {
        // Nothing but the end of its input ends it.
        call.cancel().cancel();
        let mut answer = [0; 5];
        for word in [b"first", b"again"] {
            input.write_all(word).unwrap();
            output.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, word);
        }
        assert!(!Path::new(&file).exists());
        "what was told"
    });
    assert_eq!(told.unwrap(), "what was told");
    assert!(Path::new(&file).exists(), "it was waited for");
}

/// Another program that is started meanwhile must not keep the input open.
#[test]
fn a_program_that_does_not_end_with_its_input_is_killed() {
    let folder = Folder::new("talk-deaf");
    let file = format!("{}/held", folder.text());
    let begin = Instant::now();
    let other = part(&["partner", "deaf", &file]).talk(&call(), |_, input| {
        let other = part(&["copy"]).talk(&call(), |mut output, theirs| {
            drop(input);
            folder.wait_for("held.ready");
            drop(theirs);
            output.read(&mut [0]).unwrap()
        });
        other.unwrap()
    });
    assert_eq!(other.unwrap(), 0);
    assert!(begin.elapsed() < LONG, "{:?}", begin.elapsed());
    eventually("it is killed", || !folder.held("held"));
}

#[test]
fn a_handed_over_program_is_never_ended() {
    let status = part(&["fail", "7"]).hand_over(&call()).unwrap();
    assert_eq!(status.code(), Some(7));

    let folder = Folder::new("handed");
    let call = call().with_deadline(Instant::now() + Duration::from_secs(2));
    thread::scope(|scope| {
        let run =
            scope.spawn(|| part(&["hold", &format!("{}/child", folder.text())]).hand_over(&call));
        folder.wait_for("child.ready");
        call.cancel().cancel();
        // Past the deadline as well.
        thread::sleep(Duration::from_millis(2200));
        assert!(folder.held("child"));
        std::fs::write(folder.path().join("child.stop"), "").unwrap();
        assert!(run.join().unwrap().unwrap().success());
    });
}

#[test]
fn a_pager_reads_what_is_written_and_may_quit_early() {
    let folder = Folder::new("pager");
    let call = call();
    let mut pager = part(&["save", &format!("{}/shown", folder.text())])
        .page(&call)
        .unwrap();
    pager.write_all(b"page").unwrap();
    assert!(pager.finish().unwrap().success());
    assert_eq!(folder.read("shown"), "page");

    let mut pager = part(&["fail", "0"]).page(&call).unwrap();
    let error = loop {
        if let Err(error) = pager.write_all(&[b'x'; 1000]) {
            break error;
        }
    };
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    assert!(pager.finish().unwrap().success());

    let mut pager = part(&["copy"]).page(&call).unwrap();
    call.cancel().cancel();
    assert!(pager.write_all(b"x").is_err());
    assert!(pager.finish().unwrap().success());
}
