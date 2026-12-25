//! Children that use the terminal, on a pseudo-terminal of the test's own.
#![cfg(unix)]
#![allow(
    unsafe_code,
    reason = "a new session needs a step between fork and exec"
)]

mod common;

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use common::{COMMIT, Folder, Repository, actor, eventually};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::process::{Pid, Signal, ioctl_tiocsctty, kill_process, setsid};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcgetpgrp, tcsetattr};

/// `sh` as the leader of a session of its own on a new terminal. It is in the
/// same process group as the gwz it starts.
struct Session {
    /// The only other owner, for a moment at a time, is what reads the screen.
    keyboard: Option<Arc<File>>,
    shell: Child,
    screen: Arc<Mutex<Vec<u8>>>,
    folder: Folder,
}

impl Session {
    /// Runs `script`, in which `gwz KIND SECONDS PROGRAM...` stands for gwz.
    fn new(name: &str, script: &str) -> Self {
        let folder = Folder::new(name);
        let mut keyboard = None;
        // With several made at once, macOS sometimes answers with error -6.
        eventually("a terminal", || {
            keyboard = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).ok();
            keyboard.is_some()
        });
        let keyboard = keyboard.unwrap();
        // A program that inherits it would keep the terminal from closing.
        fcntl_setfd(&keyboard, FdFlags::CLOEXEC).unwrap();
        grantpt(&keyboard).unwrap();
        unlockpt(&keyboard).unwrap();
        let path = ptsname(&keyboard, Vec::new()).unwrap();
        let mut open = OpenOptions::new();
        open.read(true).write(true);
        let terminal = open.open(path.to_str().unwrap()).unwrap();
        let script = format!(
            "gwz() {{ kind=$1 seconds=$2; shift 2; \
             \"$ACTOR\" gwz $kind $seconds \"$F/report\" \"$@\"; }}\n\
             {script}\necho \"<end $?>\"; sleep 30"
        );
        let mut shell = Command::new("/bin/sh");
        shell
            .args(["-c", &script])
            .env("ACTOR", actor())
            .env("F", folder.path())
            .env_remove("SSH_AUTH_SOCK")
            .stdin(terminal.try_clone().unwrap())
            .stdout(terminal.try_clone().unwrap())
            .stderr(terminal);
        // SAFETY: all are plain system calls.
        unsafe {
            shell.pre_exec(|| {
                // A script's background job ignores these, and so would all it
                // starts, these tests included.
                for signal in [libc::SIGINT, libc::SIGQUIT] {
                    libc::signal(signal, libc::SIG_DFL);
                }
                setsid()?;
                Ok(ioctl_tiocsctty(rustix::stdio::stdin())?)
            });
        }
        let shell = shell.spawn().unwrap();
        let modes = fcntl_getfl(&keyboard).unwrap() | OFlags::NONBLOCK;
        fcntl_setfl(&keyboard, modes).unwrap();
        let (keyboard, screen) = (Arc::new(File::from(keyboard)), Arc::default());
        let from = Arc::downgrade(&keyboard);
        let to: Arc<Mutex<Vec<u8>>> = Arc::clone(&screen);
        thread::spawn(move || {
            let mut buffer = [0; 1024];
            while let Some(from) = from.upgrade() {
                match from.as_ref().read(&mut buffer) {
                    Ok(count @ 1..) => to.lock().unwrap().extend_from_slice(&buffer[..count]),
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        drop(from);
                        thread::sleep(Duration::from_millis(5));
                    }
                    _ => return,
                }
            }
        });
        Self {
            keyboard: Some(keyboard),
            shell,
            screen,
            folder,
        }
    }

    fn type_keys(&mut self, keys: &str) {
        self.keyboard().write_all(keys.as_bytes()).unwrap();
    }

    /// What the script waits for.
    fn go(&self) {
        fs::write(self.folder.path().join("go"), "").unwrap();
    }

    fn keyboard(&self) -> &File {
        self.keyboard.as_ref().expect("it is open")
    }

    /// The end of the terminal, as when its window is closed.
    fn hang_up(&mut self) {
        let keyboard = self.keyboard.take().unwrap();
        eventually("the terminal is closed", || {
            Arc::strong_count(&keyboard) == 1
        });
        drop(keyboard);
    }

    /// The gwz that has lent the terminal: it started the watcher.
    fn gwz(&self) -> Pid {
        let watcher = tcgetpgrp(self.keyboard()).unwrap().as_raw_pid();
        let mut ps = Command::new("ps");
        ps.args(["-o", "ppid=", "-p", &watcher.to_string()]);
        let gwz = String::from_utf8(ps.output().unwrap().stdout).unwrap();
        Pid::from_raw(gwz.trim().parse().unwrap()).unwrap()
    }

    fn screen(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().unwrap()).into_owned()
    }

    fn wait_for(&self, text: &str) {
        eventually(text, || self.screen().contains(text));
    }

    fn echoes(&self) -> bool {
        let modes = tcgetattr(self.keyboard()).unwrap();
        modes.local_modes.contains(LocalModes::ECHO)
    }

    /// Whether the shell's group, with gwz in it, is in the foreground.
    fn is_foreground(&self) -> bool {
        tcgetpgrp(self.keyboard()) == Ok(Pid::from_child(&self.shell))
    }

    /// Waits for a program that asks, and has the terminal for it.
    fn wait_until_asked(&self) {
        self.folder.wait_for("asked");
        self.wait_for("Password: ");
        assert!(!self.echoes() && !self.is_foreground());
    }

    fn report(&self) -> String {
        self.folder.read("report")
    }

    fn assert_given_back(&self) {
        self.wait_for("<end ");
        assert!(self.echoes() && self.is_foreground());
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // The terminal goes with it, which ends what may be left in there.
        let _ = self.shell.kill();
        let _ = self.shell.wait();
    }
}

#[test]
fn a_program_may_ask_on_the_terminal() {
    let mut session = Session::new("ask", "gwz terminal 25 \"$ACTOR\" ask $F");
    session.wait_until_asked();
    session.type_keys("s3cret\n");
    assert_eq!(
        session.report(),
        "ended Some(0) [answer=s3cret] [] cancelled=false echo=true"
    );
    session.assert_given_back();
    assert!(!session.screen().contains("s3cret"));
}

/// gwz itself would die of the Ctrl-C if it got it, and write no report.
#[test]
fn ctrl_c_and_ctrl_backslash_end_the_program_and_cancel_the_call() {
    for (name, key) in [("ctrl-c", "\x03"), ("ctrl-backslash", "\x1c")] {
        let mut session = Session::new(name, "gwz terminal 25 \"$ACTOR\" ask $F");
        session.wait_until_asked();
        session.type_keys(key);
        let report = session.report();
        assert!(report.starts_with("Cancelled: "), "{report}");
        assert!(report.contains("cancelled=true echo=true"), "{report}");
        session.assert_given_back();
    }
}

/// The hangup kills gwz, which leads the session here. The tree ignores it.
#[test]
fn closing_the_terminal_ends_a_stubborn_tree() {
    let script = "exec \"$ACTOR\" gwz terminal 25 $F/report \"$ACTOR\" tree $F";
    let mut session = Session::new("closed", script);
    session.folder.wait_for("child.ready");
    assert!(!session.is_foreground());
    session.hang_up();
    session.folder.assert_tree_gone();
    assert!(!session.folder.path().join("report").exists());
}

/// The hangup kills the shell, and gwz is told nothing.
#[test]
fn closing_the_terminal_cancels_the_call() {
    let mut session = Session::new("orphan", "gwz terminal 25 \"$ACTOR\" tree $F");
    session.folder.wait_for("child.ready");
    session.hang_up();
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    session.folder.assert_tree_gone();
}

/// These ignore Ctrl-C and every other polite signal.
#[test]
fn ctrl_c_ends_a_stubborn_tree() {
    let mut session = Session::new("stubborn", "gwz terminal 25 \"$ACTOR\" tree $F");
    session.folder.wait_for("child.ready");
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    session.folder.assert_tree_gone();
    session.assert_given_back();
}

/// The program sees the Ctrl-C and succeeds, before gwz can stop it or after.
#[test]
fn ctrl_c_cancels_the_call_even_if_the_program_ends_first() {
    let child = "trap 'exit 1' INT; : >$F/asked; while :; do sleep 0.01; done";
    let script = format!(
        "export F; gwz terminal 25 sh -c '{}'",
        child.replace('\'', "'\\''")
    );
    let mut session = Session::new("ends-first", &script);
    session.folder.wait_for("asked");
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    assert!(report.contains("cancelled=true echo=true"), "{report}");
}

#[test]
fn a_deadline_puts_the_terminal_back() {
    let script = "gwz terminal 6 \"$ACTOR\" ask $F; echo '<back>'; read x; echo \"<read $x>\"";
    let mut session = Session::new("deadline-tty", script);
    session.wait_until_asked();
    session.type_keys("half-a-s3cret");
    let report = session.report();
    assert!(report.starts_with("TimedOut: "), "{report}");
    session.wait_for("<back>");
    // The shell does not get what was typed for the program.
    session.type_keys("mark\n");
    session.wait_for("<read mark>");
    session.assert_given_back();
    assert!(!session.screen().contains("s3cret"));
}

#[test]
fn killing_gwz_ends_the_program_and_restores_the_modes() {
    let session = Session::new("killed-tty", "gwz terminal 25 \"$ACTOR\" ask $F");
    session.wait_until_asked();
    let child = tcgetpgrp(session.keyboard()).unwrap();
    kill_process(session.gwz(), Signal::KILL).unwrap();
    eventually("the echo is back", || session.echoes());
    eventually("the group is gone", || {
        rustix::process::test_kill_process_group(child).is_err()
    });
}

/// A cancelled program has a second to end. A second Ctrl-C or a kill of gwz in
/// that second leaves only the watcher to end a program that goes on.
#[test]
fn killing_gwz_ends_a_program_that_was_told_to_end_and_did_not() {
    let folder = Folder::new("told");
    let child = "trap ': >told' TERM; echo $$ >pid; while :; do sleep 0.05; done";
    let mut gwz = Command::new(actor())
        .current_dir(folder.path())
        .args(["gwz", "quiet", "2", "report", "/bin/sh", "-c", child])
        .spawn()
        .unwrap();
    folder.wait_for("told");
    gwz.kill().unwrap();
    gwz.wait().unwrap();
    let child = Pid::from_raw(folder.read("pid").trim().parse().unwrap()).unwrap();
    eventually("the program is gone", || {
        rustix::process::test_kill_process(child).is_err()
    });
    assert!(!folder.path().join("report").exists());
}

/// The rest of its life it would sit there, stopped by the system.
#[test]
fn a_quiet_program_that_asks_is_stopped() {
    let session = Session::new("quiet-asks", "gwz quiet 25 sh -c 'read x </dev/tty'");
    let report = session.report();
    assert!(report.starts_with("sh was stopped: "), "{report}");
    assert!(report.contains("needs a terminal"), "{report}");
    session.assert_given_back();
}

#[test]
fn without_a_terminal_a_question_fails_at_once() {
    let folder = Folder::new("no-tty");
    let report = format!("{}/report", folder.text());
    let actor = actor();
    let mut gwz = Command::new(&actor);
    gwz.args([
        "gwz",
        "terminal",
        "25",
        &report,
        actor.to_str().unwrap(),
        "terminal?",
    ]);
    gwz.stdin(Stdio::null());
    // SAFETY: a plain system call.
    unsafe {
        gwz.pre_exec(|| {
            setsid()?;
            Ok(())
        });
    }
    assert!(gwz.status().unwrap().success());
    assert_eq!(
        folder.read("report"),
        "ended Some(0) [false] [] cancelled=false echo=false"
    );
}

#[test]
fn ctrl_z_stops_gwz_and_fg_continues_it() {
    let script = "\"$ACTOR\" shell $F/go \"$ACTOR\" gwz terminal 25 $F/report \"$ACTOR\" ask $F";
    let mut session = Session::new("ctrl-z", script);
    session.wait_until_asked();
    session.type_keys("\x1a");
    session.wait_for("<stopped>");
    assert!(session.echoes() && session.is_foreground());
    session.go();
    eventually("the program has the terminal", || {
        !session.echoes() && !session.is_foreground()
    });
    session.type_keys("s3cret\n");
    assert_eq!(
        session.report(),
        "ended Some(0) [answer=s3cret] [] cancelled=false echo=true"
    );
    session.wait_for("<end 0>");
    assert!(!session.screen().contains("s3cret"));
}

/// Not by the Ctrl-Z of the terminal, which gwz learns of from the program.
#[test]
fn a_gwz_that_was_stopped_from_outside_goes_on_after_fg() {
    let script = "\"$ACTOR\" shell $F/go \"$ACTOR\" gwz terminal 25 $F/report \"$ACTOR\" ask $F";
    for signal in [Signal::STOP, Signal::TSTP] {
        let mut session = Session::new(&format!("outside-{}", signal.as_raw()), script);
        session.wait_until_asked();
        // Time for gwz to see the modes the program has set.
        thread::sleep(Duration::from_secs(1));
        kill_process(session.gwz(), signal).unwrap();
        session.wait_for("<stopped>");
        // As a shell does for itself.
        let mut modes = tcgetattr(session.keyboard()).unwrap();
        modes.local_modes |= LocalModes::ECHO;
        tcsetattr(session.keyboard(), OptionalActions::Now, &modes).unwrap();
        // Not a typed `fg`: on Linux a program that waits for input when gwz
        // is stopped still gets the first keys.
        session.go();
        eventually("the program has the terminal", || {
            !session.echoes() && !session.is_foreground()
        });
        session.type_keys("s3cret\n");
        assert_eq!(
            session.report(),
            "ended Some(0) [answer=s3cret] [] cancelled=false echo=true"
        );
        session.wait_for("<end 0>");
        assert!(!session.screen().contains("s3cret"));
    }
}

/// The system stops it then, and nobody but gwz can continue it.
#[test]
fn a_program_may_ask_while_gwz_is_stopped() {
    let program = "echo '<ready>' >/dev/tty; until [ -e $F/ask ]; do sleep 0.1; done; \
                   read x </dev/tty; echo $x";
    let script = format!(
        "\"$ACTOR\" shell $F/go \"$ACTOR\" gwz terminal 25 $F/report sh -c \"{}\"",
        program.replace('$', "\\$")
    );
    let mut session = Session::new("asks-later", &script);
    session.wait_for("<ready>");
    let group = tcgetpgrp(session.keyboard()).unwrap().as_raw_pid();
    kill_process(session.gwz(), Signal::STOP).unwrap();
    session.wait_for("<stopped>");
    fs::write(session.folder.path().join("ask"), "").unwrap();
    eventually("the program is stopped", || {
        let ps = Command::new("ps").args(["-axo", "pgid=,stat="]).output();
        let all = String::from_utf8(ps.unwrap().stdout).unwrap();
        all.lines().any(|line| {
            let (of, state) = line.trim().split_once(' ').unwrap();
            of == group.to_string() && state.trim().starts_with('T')
        })
    });
    session.go();
    eventually("the program has the terminal", || !session.is_foreground());
    session.type_keys("answer\n");
    assert_eq!(
        session.report(),
        "ended Some(0) [answer\n] [] cancelled=false echo=true"
    );
}

#[test]
fn a_signed_commit_asks_for_the_passphrase() {
    let script = format!("gwz terminal 25 git -C \"$F/repo\" {COMMIT}");
    let mut session = Session::new(
        "sign",
        &format!("while ! [ -e $F/go ]; do :; done; {script}"),
    );
    let repository = Repository::with_signing_key(&session.folder);
    session.go();
    session.wait_for("passphrase");
    session.type_keys("s3cret\n");
    let report = session.report();
    assert!(report.starts_with("ended Some(0)"), "{report}");
    repository.assert_signed();
    session.assert_given_back();
    assert!(!session.screen().contains("s3cret"));
}

#[test]
fn a_program_may_ignore_ctrl_z() {
    let program = "trap '' TSTP; echo '<ready>' >/dev/tty; read x </dev/tty";
    let script = format!("gwz terminal 25 sh -c \"{program}\"");
    let mut session = Session::new("ignores", &script);
    session.wait_for("<ready>");
    session.type_keys("\x1a");
    // The screen shows it when the terminal has sent the signal.
    session.wait_for("^Z");
    session.type_keys("\n");
    assert!(session.report().starts_with("ended Some(0)"));
    session.assert_given_back();
}

/// `git` removes its lock file when it is told to end, but not when killed.
#[test]
fn a_deadline_in_a_commit_hook_leaves_no_commit_and_no_lock() {
    let script = format!("gwz quiet 6 git -C \"$F/repo\" {COMMIT}");
    let session = Session::new(
        "late",
        &format!("while ! [ -e $F/go ]; do :; done; {script}"),
    );
    let repository = Repository::with_stuck_hook(&session.folder);
    session.go();
    session.folder.wait_for("child.ready");
    assert!(repository.is_locked());
    let report = session.report();
    assert!(report.starts_with("TimedOut: "), "{report}");
    repository.assert_untouched();
    eventually("the hook is gone", || !session.folder.held("child"));
}

#[test]
fn ctrl_c_in_a_commit_hook_leaves_no_commit_and_no_lock() {
    let script = format!("gwz terminal 25 git -C \"$F/repo\" {COMMIT}");
    let mut session = Session::new(
        "hook",
        &format!("while ! [ -e $F/go ]; do :; done; {script}"),
    );
    let repository = Repository::with_stuck_hook(&session.folder);
    session.go();
    session.folder.wait_for("child.ready");
    assert!(repository.is_locked());
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    repository.assert_untouched();
    eventually("the hook is gone", || !session.folder.held("child"));
}

/// `git` itself is gone at once, and gwz used to kill the hook then.
#[test]
fn after_ctrl_c_a_commit_hook_may_put_back_what_it_changed() {
    let script = format!("gwz terminal 25 git -C \"$F/repo\" {COMMIT}");
    let mut session = Session::new(
        "tidy-hook",
        &format!("while ! [ -e $F/go ]; do :; done; {script}"),
    );
    let folder = session.folder.text();
    let hook = format!(
        "trap 'sleep 0.3; : >{folder}/tidied; exit 1' INT TERM\n: >{folder}/asked\n\
         while :; do sleep 0.01; done"
    );
    let repository = Repository::with_hook(&session.folder, &hook);
    session.go();
    session.folder.wait_for("asked");
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    assert!(session.folder.path().join("tidied").exists());
    repository.assert_untouched();
    session.assert_given_back();
}
