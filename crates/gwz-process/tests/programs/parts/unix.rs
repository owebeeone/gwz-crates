use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

use gwz_connect::Cancel;
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::process::{
    Pid, Signal, WaitOptions, getpgrp, kill_process_group, setpgid, setsid, waitpid,
};
use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr, tcsetpgrp};

/// Asks for a password on the terminal, without echo.
pub(crate) fn ask(directory: &str) {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .unwrap();
    let before = tcgetattr(&tty).unwrap();
    let mut quiet = before.clone();
    quiet.local_modes -= LocalModes::ECHO;
    tcsetattr(&tty, OptionalActions::Now, &quiet).unwrap();
    write!(tty, "Password: ").unwrap();
    fs::write(format!("{directory}/asked"), "").unwrap();
    let answer = crate::read_line(&tty);
    tcsetattr(&tty, OptionalActions::Now, &before).unwrap();
    print!("answer={answer}");
}

pub(crate) fn has_terminal() -> bool {
    OpenOptions::new().read(true).open("/dev/tty").is_ok()
}

/// Whether there is a terminal that shows what is typed.
pub(crate) fn echoes() -> bool {
    let tty = OpenOptions::new().read(true).open("/dev/tty");
    tty.is_ok_and(|tty| {
        tcgetattr(tty)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO)
    })
}

/// The descriptors that are open in this process.
pub(crate) fn is_open(_unused: &str) -> String {
    let open = fs::read_dir("/dev/fd").unwrap();
    let names = open.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<_> = names.collect();
    names.sort();
    names.join(" ")
}

pub(crate) fn ignore_polite_signals() {
    // SAFETY: ignoring a signal runs no code of this program.
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(signal, libc::SIG_IGN);
        }
    }
}

/// The output, set to fail when there is no room, as Node does.
pub(crate) fn output_that_never_waits() -> File {
    let output = std::io::stdout().as_fd().try_clone_to_owned().unwrap();
    let flags = fcntl_getfl(&output).unwrap();
    fcntl_setfl(&output, flags | OFlags::NONBLOCK).unwrap();
    output.into()
}

pub(crate) fn leave_group(to: &str) {
    if to == "session" {
        setsid().unwrap();
    } else {
        setpgid(None, None).unwrap();
    }
}

/// Nothing: a Ctrl-C that reaches this process kills it, which the tests see.
pub(crate) fn cancel_on_ctrl_c(_cancel: &Cancel) {}

/// What a shell does for a job: runs it in the foreground, takes the terminal
/// back when it stops, and continues it when the file `go` appears.
#[expect(clippy::zombie_processes, reason = "`waitpid` reaps it")]
pub(crate) fn shell(go: &str, job: &[&str]) {
    // SAFETY: ignoring a signal runs no code of this program.
    unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .unwrap();
    let mut command = Command::new(job[0]);
    command.args(&job[1..]).process_group(0);
    let theirs = tty.try_clone().unwrap();
    // SAFETY: all are plain system calls.
    unsafe {
        // Before the job starts, or it could find itself in the background.
        command.pre_exec(move || {
            tcsetpgrp(&theirs, getpgrp())?;
            libc::signal(libc::SIGTTOU, libc::SIG_DFL);
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    let job = Pid::from_child(&child);
    loop {
        tcsetpgrp(&tty, job).unwrap();
        let _ = kill_process_group(job, Signal::CONT);
        let (_, status) = waitpid(Some(job), WaitOptions::UNTRACED).unwrap().unwrap();
        tcsetpgrp(&tty, getpgrp()).unwrap();
        if !status.stopped() {
            return;
        }
        println!("<stopped>");
        while fs::remove_file(go).is_err() {
            sleep(Duration::from_millis(5));
        }
    }
}
