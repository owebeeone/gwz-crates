//! Windows: the child is created inside a job object, with a list of the only
//! handles it may inherit.
#![allow(
    unsafe_code,
    reason = "std can set neither a job nor a handle list at creation, and knows no console modes"
)]

mod start;

use std::convert::Infallible;
use std::fs::{File, OpenOptions};
use std::io::{self, PipeReader};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::{Command, ExitStatus};
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, Builder, JoinHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::STATUS_CONTROL_C_EXIT;
use windows_sys::Win32::System::Console::{GetConsoleMode, GetConsoleWindow, SetConsoleMode};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};

use crate::ProcessError;
use crate::error::Task;
use crate::run::{self, Events};
use start::Job;

pub(crate) use std::io::pipe;
pub(crate) use std::os::windows::io::OwnedHandle as Stream;

/// Nothing happens here that the other platform does not know as well.
pub(crate) type Event = Infallible;

pub(crate) struct Contained {
    // Closed before the modes are put back.
    job: Job,
    _modes: Option<ConsoleModes>,
    console: bool,
}

impl Contained {
    pub(crate) fn start(
        task: Task<'_>,
        command: Command,
        streams: [Stream; 3],
        terminal: bool,
        send: &Sender<run::Event>,
    ) -> Result<Self, ProcessError> {
        let failed = |error| task.not_started(error);
        let contained = Self {
            job: Job::new().map_err(failed)?,
            _modes: terminal.then(ConsoleModes::save).flatten(),
            console: has_console(),
        };
        let process = start::start(&command, &contained.job, streams).map_err(failed)?;
        let send = send.clone();
        let report = move || {
            let _ = send.send(run::Event::Exited(exit_status(&process).ok()));
        };
        Builder::new().spawn(report).map_err(failed)?;
        Ok(contained)
    }

    pub(crate) fn handle(&mut self, _task: Task<'_>, event: Event) -> Result<(), ProcessError> {
        match event {}
    }

    pub(crate) fn look(&mut self, _task: Task<'_>) {}

    /// Ends a child that runs, and all it started: what is left after the grace time
    /// ends when this is dropped, which closes the job.
    pub(crate) fn end(self, events: &Events, cancelled: bool) {
        // A Ctrl-C reached the child as well, so it may be ending already.
        if !(cancelled && self.console) {
            self.job.end();
        }
        events.exited_or(|| self.job.end());
    }

    /// Sees to a child that has ended: when this is dropped, a successful one
    /// leaves what it started, a failed one does not. Returns whether it died of
    /// Ctrl-C, which the child can see before gwz's own handler runs.
    pub(crate) fn release(&mut self, _events: &Events, status: Option<ExitStatus>) -> bool {
        // Native programs end with the system's code for it; Git Bash programs,
        // `git` among them, with 130 or the signal's number in the second byte.
        let codes =
            [STATUS_CONTROL_C_EXIT, 130, 2 << 8].map(|code| ExitStatus::from_raw(code as u32));
        if status.is_some_and(|status| status.success()) {
            self.job.release();
        }
        self.console && status.is_some_and(|status| codes.contains(&status))
    }
}

/// Whether gwz has a console that somebody can see and type into.
fn has_console() -> bool {
    // SAFETY: takes no arguments and only asks.
    !unsafe { GetConsoleWindow() }.is_null()
}

/// The standard input of a child that is given none: the console, if it may
/// use it. `ssh-keygen` asks for a passphrase only if it finds that there.
pub(crate) fn no_input(terminal: bool) -> io::Result<Stream> {
    let name = if terminal && has_console() {
        "CONIN$"
    } else {
        "NUL"
    };
    Ok(OpenOptions::new().read(true).write(true).open(name)?.into())
}

/// Tells the reader of an output stream that the child has ended.
pub(crate) type Tell = Arc<AtomicBool>;
pub(crate) type Told = Tell;

pub(crate) fn teller() -> io::Result<(Told, Tell)> {
    let ended = Tell::default();
    Ok((Arc::clone(&ended), ended))
}

pub(crate) fn tell(ended: Tell, reader: &JoinHandle<Vec<u8>>) {
    ended.store(true, Ordering::SeqCst);
    while !reader.is_finished() {
        // SAFETY: the handle is open. It ends a read that waits, and does
        // nothing before the reader waits: hence the loop.
        unsafe { CancelSynchronousIo(reader.as_raw_handle()) };
        thread::sleep(Duration::from_millis(1));
    }
}

/// If the child has ended, how many bytes there are to read in `from`.
pub(crate) fn left_if_told(from: &PipeReader, told: &Told) -> Option<usize> {
    let mut left = 0;
    let (from, none) = (from.as_raw_handle(), null_mut());
    told.load(Ordering::SeqCst).then(|| {
        // SAFETY: the handle is open and `left` outlives the call. A pipe that
        // has ended leaves it zero.
        unsafe { PeekNamedPipe(from, none, 0, none.cast(), &mut left, none.cast()) };
        left as usize
    })
}

/// Waits for the end of the process.
fn exit_status(process: &OwnedHandle) -> io::Result<ExitStatus> {
    let mut code = 0;
    // SAFETY: the handle is open and `code` outlives the call.
    checked(unsafe {
        WaitForSingleObject(process.as_raw_handle(), INFINITE);
        GetExitCodeProcess(process.as_raw_handle(), &mut code)
    })?;
    Ok(ExitStatus::from_raw(code))
}

/// The system's reason when a call returned zero.
fn checked(result: i32) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The console's input modes, put back on drop: a child that was ended while
/// it asked for a password leaves the echo off.
struct ConsoleModes {
    input: File,
    modes: u32,
}

impl ConsoleModes {
    fn save() -> Option<Self> {
        let mut options = OpenOptions::new();
        let input = options.read(true).write(true).open("CONIN$").ok()?;
        let mut modes = 0;
        // SAFETY: the handle is open and `modes` outlives the call.
        let known = unsafe { GetConsoleMode(input.as_raw_handle(), &mut modes) };
        (known != 0).then_some(Self { input, modes })
    }
}

impl Drop for ConsoleModes {
    fn drop(&mut self) {
        // SAFETY: the handle is open.
        unsafe { SetConsoleMode(self.input.as_raw_handle(), self.modes) };
    }
}
