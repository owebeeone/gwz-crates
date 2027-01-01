//! Running a contained child to its end. The parts that wait each have a
//! thread, and all report to one channel.

use std::cell::Cell;
use std::io::ErrorKind::{Interrupted, TimedOut};
use std::io::{self, PipeReader, Read, Write};
use std::process::{Command, ExitStatus, Output};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

use crate::ProcessError;
use crate::error::Task;
use crate::platform::{self, Contained, Stream, Tell, Told};

/// How long a child that was told to end may take, with what it started, to
/// remove lock files. One that was killed gets as long again, and is then left.
pub(crate) const GRACE: Duration = Duration::from_secs(1);
/// How often to look after a child of which nothing is reported.
const LOOK: Duration = Duration::from_millis(250);

pub(crate) enum Event {
    /// The child has ended, and has been reaped. `None` if its status is lost.
    Exited(Option<ExitStatus>),
    /// One of the output streams has ended: nobody holds it any more.
    Closed,
    /// The child wrote more than the caller allows.
    TooMuch,
    /// The call was cancelled. The context says so too; this ends the wait.
    Cancelled,
    /// Something that only one platform knows.
    #[allow(dead_code, reason = "Windows has no such event")]
    Platform(platform::Event),
}

/// The channel's receiving end, and what it has told.
pub(crate) struct Events {
    from: Receiver<Event>,
    running: Cell<bool>,
    streams: Cell<usize>,
}

impl Events {
    /// The next event, or `None` at `end`.
    pub(crate) fn next(&self, end: Instant) -> Option<Event> {
        let left = end.saturating_duration_since(Instant::now());
        let event = self.from.recv_timeout(left).ok()?;
        match event {
            Event::Exited(_) => self.running.set(false),
            Event::Closed => self.streams.set(self.streams.get() - 1),
            _ => {}
        }
        Some(event)
    }

    /// Waits for the end of a child that was told to end, and calls `kill` if
    /// that takes longer than the grace time. It returns in any case: a child
    /// may be one that gwz has no right to end.
    pub(crate) fn exited_or(&self, kill: impl FnOnce()) {
        if !self.settled() {
            kill();
            self.wait_until(|| !self.running.get());
        }
    }

    /// Waits for the end of the child and of what it started, which got the same
    /// signal: a hook puts back what it has changed after `git` itself has gone.
    /// A program is taken for ended when it no longer holds the output.
    pub(crate) fn settled(&self) -> bool {
        self.wait_until(|| !self.running.get() && self.streams.get() == 0)
    }

    fn wait_until(&self, holds: impl Fn() -> bool) -> bool {
        let end = Instant::now() + GRACE;
        while !holds() && self.next(end).is_some() {}
        holds()
    }
}

/// Runs the child. Whatever ends this early, a panic included, drops the
/// container, which ends the child and all it started.
pub(crate) fn run(
    task: Task<'_>,
    command: Command,
    input: Vec<u8>,
    limit: usize,
    terminal: bool,
) -> Result<Output, ProcessError> {
    let failed = |error| task.not_started(error);
    let (send, from) = channel();
    let events = Events {
        from,
        running: Cell::new(true),
        streams: Cell::new(2),
    };
    let cancelled = send.clone();
    let _guard = task.call.cancel().on_cancel(move || {
        let _ = cancelled.send(Event::Cancelled);
    });
    let stdin = write_input(input, terminal).map_err(failed)?;
    let (stdout, their_stdout) = Captured::new(limit, &send).map_err(failed)?;
    let (stderr, their_stderr) = Captured::new(limit, &send).map_err(failed)?;
    let streams = [stdin, their_stdout, their_stderr];

    let mut child = Contained::start(task, command, streams, terminal, &send)?;
    let status = match watch(task, &mut child, &events) {
        Ok(status) => status,
        Err(error) => {
            child.end(&events, task.call.cancel().is_cancelled());
            return Err(error);
        }
    };
    if child.release(&events, status) {
        task.call.cancel().cancel();
    }
    if !status.is_some_and(|status| status.success()) {
        // After a cancel, the failure is its effect.
        task.check().inspect_err(|_| _ = events.settled())?;
    }
    let output = Output {
        status: status.ok_or_else(|| task.fail(ProcessError::Limit, "its exit status was lost"))?,
        stdout: stdout.finish(),
        stderr: stderr.finish(),
    };
    if output.stdout.len().max(output.stderr.len()) > limit {
        return Err(task.fail(ProcessError::Limit, TOO_MUCH));
    }
    Ok(output)
}

const TOO_MUCH: &str = "it wrote more than the caller allows";

/// Waits for the child's end. An error means that it must be ended.
fn watch(
    task: Task<'_>,
    child: &mut Contained,
    events: &Events,
) -> Result<Option<ExitStatus>, ProcessError> {
    loop {
        let wait = task.call.remaining().map_or(LOOK, |left| left.min(LOOK));
        match events.next(Instant::now() + wait) {
            // Before the check: a cancel does not undo what the child has done.
            Some(Event::Exited(status)) => return Ok(status),
            Some(Event::TooMuch) => return Err(task.fail(ProcessError::Limit, TOO_MUCH)),
            Some(Event::Platform(event)) => child.handle(task, event)?,
            Some(Event::Cancelled | Event::Closed) => {}
            None => child.look(task),
        }
        task.check()?;
    }
}

/// The standard input of a child: `bytes`, written by a thread while the child
/// runs. The thread ends early if nobody is left to read them.
fn write_input(bytes: Vec<u8>, terminal: bool) -> io::Result<Stream> {
    if bytes.is_empty() {
        return platform::no_input(terminal);
    }
    let (theirs, mut ours) = platform::pipe()?;
    Builder::new().spawn(move || ours.write_all(&bytes))?;
    Ok(theirs.into())
}

/// One output stream of the child, read by a thread as it comes.
///
/// The stream does not end with the child when something the child started
/// still holds it. So the reader is told when the child has ended, and then
/// reads what is there at that moment: the rest of the child's output is in it.
struct Captured {
    reader: JoinHandle<Vec<u8>>,
    ended: Tell,
}

impl Captured {
    /// The stream, and the end for the child. Reports more than `limit` bytes.
    fn new(limit: usize, events: &Sender<Event>) -> io::Result<(Self, Stream)> {
        let (from, theirs) = platform::pipe()?;
        let (told, ended) = platform::teller()?;
        let events = events.clone();
        let reader = Builder::new().spawn(move || read(from, &told, limit, &events))?;
        Ok((Self { reader, ended }, theirs.into()))
    }

    /// The output. The child must have ended.
    fn finish(self) -> Vec<u8> {
        platform::tell(self.ended, &self.reader);
        self.reader.join().unwrap_or_default()
    }
}

/// Reads to the end, or to the end of what is there when `told`. Keeps one byte
/// more than `limit`, and reports it when it has that.
fn read(mut from: PipeReader, told: &Told, limit: usize, events: &Sender<Event>) -> Vec<u8> {
    let (mut data, mut buffer, mut left) = (Vec::new(), [0; 16 * 1024], None);
    loop {
        left = left.or_else(|| platform::left_if_told(&from, told));
        let most = left.map_or(buffer.len(), |left| buffer.len().min(left));
        if most == 0 {
            break;
        }
        let count = match from.read(&mut buffer[..most]) {
            // On Windows it is told by a read that is cut short.
            Err(error) if matches!(error.kind(), Interrupted | TimedOut) => continue,
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        left = left.map(|left| left - count);
        let room = limit.saturating_add(1) - data.len();
        data.extend_from_slice(&buffer[..count.min(room)]);
        if room > 0 && data.len() > limit {
            let _ = events.send(Event::TooMuch);
        }
    }
    let _ = events.send(Event::Closed);
    data
}
