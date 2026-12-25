//! The child's process group: its watcher, the child, and ending them.
//!
//! The watcher starts first and leads the group. While it has not been reaped,
//! its process number, which is also the group's, cannot be given to anyone
//! else, so a signal to the group never reaches a stranger. The same holds for
//! the child, which can move to another group, and for a group that it leads.
//!
//! It is a shell script and not a copy of gwz (`fork`), because the copy would
//! hold gwz's memory, credentials included, and every open descriptor, and may
//! only make system calls. bash 3.2 (macOS) and dash (Debian) both die of a
//! Ctrl-C while they `read`, which is how gwz learns of one, and both run the
//! kill within 2 ms of gwz's end. It costs 2 to 5 ms beside the child's start.

use std::io::{self, PipeWriter, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::Sender;
use std::thread::Builder;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, getpgid, kill_current_process_group, kill_process,
    kill_process_group, waitid,
};

use super::screen::Screen;
use super::{Stream, pipe};
use crate::ProcessError;
use crate::error::Task;
use crate::run::{self, Events};

/// Waits for a line, which releases it, or for the end of its input, which
/// means that gwz has gone. It must not be stopped with the group, for then it
/// could do neither: a child may ignore Ctrl-Z and end while it is stopped. Nor
/// may it die when the terminal goes or when the group is told to end, for a child
/// may ignore that, and then gwz may go before it has killed the child.
const WATCH: &str = "trap '' HUP TERM TSTP TTIN TTOU; read x && exit 0; kill -9 0";
/// The same, and puts the terminal's modes back when gwz has gone. The empty
/// line tells gwz that the modes are saved.
const WATCH_TERMINAL: &str = "trap '' HUP TERM TSTP TTIN TTOU; m=$(stty -g </dev/tty) && \
     echo && read x && exit 0; stty \"$m\" </dev/tty; kill -9 0";

/// How long to wait for a stop signal gwz sent to itself to take effect.
const STOPPING: Duration = Duration::from_millis(50);

pub(crate) enum Event {
    /// The watcher has ended.
    Watcher(Option<ExitStatus>),
    /// This process, the child or the watcher, was stopped by this signal.
    Stopped(Pid, i32),
}

pub(crate) struct Group {
    watcher: Child,
    id: Pid,
    /// The watcher's input. The kernel closes it when gwz goes, however it goes.
    life: PipeWriter,
    screen: Option<Screen>,
    /// Not reaped before the group is dropped, so its number stays its own.
    program: Option<Child>,
    released: bool,
}

impl Group {
    /// Starts the watcher, then the program in its group.
    pub(crate) fn start(
        task: Task<'_>,
        mut command: Command,
        streams: [Stream; 3],
        terminal: bool,
        send: &Sender<run::Event>,
    ) -> Result<Self, ProcessError> {
        let (program, failed) = ("/bin/sh", |error| task.not_started(error));
        let mut group = Self::watch(terminal.then(Screen::open).flatten())
            .map_err(|error| Task { program, ..task }.not_started(error))?;
        let ended = |status| run::Event::Platform(Event::Watcher(status));
        report(group.id, send, ended).map_err(failed)?;
        group.look(task);
        let [stdin, stdout, stderr] = streams;
        command
            .stdin(stdin)
            .stdout(stdout)
            .stderr(stderr)
            .process_group(group.id.as_raw_pid());
        let child = command.spawn().map_err(failed)?;
        let id = Pid::from_child(&child);
        group.program = Some(child);
        report(id, send, run::Event::Exited).map_err(failed)?;
        Ok(group)
    }

    fn watch(screen: Option<Screen>) -> io::Result<Self> {
        let script = screen.as_ref().map_or(WATCH, |_| WATCH_TERMINAL);
        let (their_input, life) = pipe()?;
        let (mut saved, their_output) = pipe()?;
        let watcher = Command::new("/bin/sh")
            .args(["-c", script])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(their_input)
            .stdout(their_output)
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let group = Self {
            id: Pid::from_child(&watcher),
            watcher,
            life,
            screen,
            program: None,
            released: false,
        };
        if group.screen.is_some() {
            // It takes a few milliseconds, or ends at once if it cannot.
            saved.read_exact(&mut [0])?;
        }
        Ok(group)
    }

    /// An error means that the child must be ended.
    pub(crate) fn handle(&mut self, task: Task<'_>, event: Event) -> Result<(), ProcessError> {
        match event {
            Event::Stopped(id, _) if id == self.id => Ok(()),
            Event::Stopped(_, signal) => self.stopped(task, signal),
            Event::Watcher(status) => {
                if interrupted(status) {
                    // It reached the whole group, and not gwz.
                    task.call.cancel().cancel();
                    task.check()?;
                }
                Err(task.fail(ProcessError::Limit, "the process that guards it ended"))
            }
        }
    }

    /// Sees to it that the child has the terminal, at the start and whenever
    /// nothing has been reported for a while.
    pub(crate) fn look(&mut self, task: Task<'_>) {
        if matches!(self.lend(), Some(Err(_))) {
            // The terminal has gone, which nobody may have told gwz.
            task.call.cancel().cancel();
        }
    }

    /// The child was stopped: by Ctrl-Z, or because it asked for a terminal it
    /// does not have.
    fn stopped(&mut self, task: Task<'_>, signal: i32) -> Result<(), ProcessError> {
        if matches!(signal, libc::SIGTTIN | libc::SIGTTOU) {
            if self.lend() != Some(Ok(true)) {
                let reason = "it needs a terminal to ask the user something";
                return Err(task.fail(ProcessError::NoTerminal, reason));
            }
            self.signal(Signal::CONT);
        } else if let Some(screen) = &mut self.screen {
            // gwz stops as well, so that its shell takes the terminal back,
            // and goes on when the shell continues it.
            screen.pause(self.id, || {
                let _ = kill_current_process_group(Signal::TSTP);
                let _ = task.call.wait_until(Instant::now() + STOPPING);
            });
            self.signal(Signal::CONT);
        }
        // Otherwise somebody stopped it by hand, and can continue it.
        Ok(())
    }

    fn lend(&mut self) -> Option<Result<bool, Errno>> {
        self.screen.as_mut().map(|screen| screen.lend(self.id))
    }

    fn signal(&self, signal: Signal) {
        // It fails only when nobody is left.
        let _ = kill_process_group(self.id, signal);
        // The program may have left the group, and may lead one of its own.
        if let Some(id) = self.program.as_ref().map(Pid::from_child)
            && getpgid(Some(id)) != Ok(self.id)
            && kill_process_group(id, signal).is_err()
        {
            let _ = kill_process(id, signal);
        }
    }

    /// Ends a child that runs, and all it started.
    pub(crate) fn end(self, events: &Events, _cancelled: bool) {
        self.signal(Signal::TERM);
        // A stopped child gets the first signal only with the second.
        self.signal(Signal::CONT);
        events.exited_or(|| self.signal(Signal::KILL));
    }

    /// Sees to a child that has ended: when this is dropped, a successful one
    /// leaves what it started, a failed one does not. Returns whether Ctrl-C
    /// reached them.
    pub(crate) fn release(&mut self, events: &Events, status: Option<ExitStatus>) -> bool {
        self.released = status.is_some_and(|status| status.success());
        let Some(screen) = self.screen.take() else {
            return false;
        };
        screen.take_back(self.id, false);
        // The watcher ends by itself unless Ctrl-C killed it, so the way it
        // ended tells.
        let _ = self.life.write_all(b"\n");
        let end = Instant::now() + run::GRACE;
        while let Some(event) = events.next(end) {
            if let run::Event::Platform(Event::Watcher(status)) = event {
                return interrupted(status);
            }
        }
        false
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if !self.released {
            self.signal(Signal::KILL);
            // Once more: macOS signals the members it has listed, so a process
            // started at that moment can be missed.
            self.signal(Signal::KILL);
        }
        let _ = kill_process(self.id, Signal::KILL);
        if let Some(screen) = &self.screen {
            screen.take_back(self.id, true);
        }
        let _ = self.watcher.wait();
        // Without waiting for one that could not be ended.
        let _ = self.program.as_mut().map(Child::try_wait);
    }
}

/// Whether it ended by a signal the terminal sends to its foreground group.
fn interrupted(status: Option<ExitStatus>) -> bool {
    status.is_some_and(|status| matches!(status.signal(), Some(libc::SIGINT | libc::SIGQUIT)))
}

/// Reports each stop of a process, and its end. It does not reap it, so that
/// its number, which can also be that of a group, is not given to anyone else.
fn report(
    id: Pid,
    events: &Sender<run::Event>,
    ended: fn(Option<ExitStatus>) -> run::Event,
) -> io::Result<()> {
    let events = events.clone();
    let wait = move |options| waitid(WaitId::Pid(id), options);
    let (stops, end) = (WaitIdOptions::STOPPED, WaitIdOptions::EXITED);
    let report = move || {
        let status = loop {
            let status = match wait(stops | end | WaitIdOptions::NOWAIT) {
                Ok(Some(status)) => status,
                Ok(None) | Err(Errno::INTR) => continue,
                Err(_) => break None,
            };
            let Some(signal) = status.stopping_signal() else {
                let code = status.exit_status().map(|code| code << 8);
                break code.or(status.terminating_signal());
            };
            // Takes note of this stop, before there can be another.
            let _ = wait(stops | WaitIdOptions::NOHANG);
            let _ = events.send(run::Event::Platform(Event::Stopped(id, signal)));
        };
        let _ = events.send(ended(status.map(ExitStatus::from_raw)));
    };
    Builder::new().spawn(report).map(drop)
}
