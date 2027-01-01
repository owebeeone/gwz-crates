use std::ffi::OsStr;
use std::io::{self, PipeReader, PipeWriter, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use gwz_connect::CallContext;

use crate::error::Task;
use crate::{ProcessError, platform, run};

/// The right to use the terminal. Unix has one foreground process group, so
/// only one child at a time may ask the user something.
///
/// Make one where the program starts and lend it to whoever needs it: the
/// exclusive borrow is what keeps a second terminal child from starting.
#[derive(Debug, Default)]
pub struct Terminal(());

/// A program to start once: its arguments, directory, environment and input.
///
/// A name without a directory is looked up in `PATH`. On Windows [`run`] and
/// [`run_on_terminal`] start `.exe` files only, and never one that merely lies
/// in the current directory.
///
/// [`run`]: Self::run
/// [`run_on_terminal`]: Self::run_on_terminal
pub struct Program {
    command: Command,
    input: Vec<u8>,
}

impl Program {
    /// A program with no arguments, gwz's directory and environment, and no input.
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            command: Command::new(program),
            input: Vec::new(),
        }
    }

    /// Adds one argument.
    pub fn arg(self, arg: impl AsRef<OsStr>) -> Self {
        self.args([arg])
    }

    /// Adds arguments.
    pub fn args(mut self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Self {
        self.command.args(args);
        self
    }

    /// Sets one variable on top of gwz's own environment.
    pub fn env(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.command.env(name, value);
        self
    }

    /// Sets the directory the program starts in.
    pub fn current_dir(mut self, directory: impl AsRef<Path>) -> Self {
        self.command.current_dir(directory);
        self
    }

    /// Sets what [`run`](Self::run) and [`run_on_terminal`](Self::run_on_terminal)
    /// write to the program's standard input, which then ends. A program that
    /// does not read all of it is not an error.
    pub fn input(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.input = bytes.into();
        self
    }

    /// Runs a program that never uses the terminal and returns its exit status
    /// and output. More than `limit` bytes on either stream stop the program.
    ///
    /// If it does ask the terminal something, it is stopped with
    /// [`ProcessError::NoTerminal`], or on Windows, where the console is shared,
    /// it gets its answer.
    ///
    /// The output returned may hold a credential, and its `Debug` form shows it.
    pub fn run(self, call: &CallContext, limit: usize) -> Result<Output, ProcessError> {
        self.begin(call, |task, command, input| {
            run::run(task, command, input, limit, false)
        })
    }

    /// Like [`run`](Self::run), for a program that may ask the user something
    /// on the terminal. Its output is still captured: such programs open the
    /// terminal themselves. Without [`input`](Self::input) it reads from the
    /// terminal.
    ///
    /// The terminal's modes are put back afterwards. Without a terminal this is
    /// [`run`](Self::run). When gwz is not in the terminal's foreground, a
    /// program that reads from it, its standard input included, is stopped with
    /// [`ProcessError::NoTerminal`].
    ///
    /// If Ctrl-C reaches the program, `call` is cancelled. When the program
    /// succeeds all the same, its output is returned and `call` is left
    /// cancelled, for the caller to find at its next check.
    pub fn run_on_terminal(
        self,
        call: &CallContext,
        limit: usize,
        _terminal: &mut Terminal,
    ) -> Result<Output, ProcessError> {
        self.begin(call, |task, command, input| {
            run::run(task, command, input, limit, true)
        })
    }

    /// What every start begins with.
    fn begin<T>(
        self,
        call: &CallContext,
        start: impl FnOnce(Task<'_>, Command, Vec<u8>) -> Result<T, ProcessError>,
    ) -> Result<T, ProcessError> {
        let program = &self.command.get_program().to_string_lossy().into_owned();
        let task = Task { call, program };
        task.check()?;
        start(task, self.command, self.input)
    }

    /// Gives the program gwz's own standard streams and terminal, and waits
    /// for it to end.
    ///
    /// gwz never ends it. Cancelling `call` before the start prevents the
    /// start; afterwards this waits on, for the terminal belongs to the
    /// program. Check `call` when this returns.
    pub fn hand_over(self, call: &CallContext) -> Result<ExitStatus, ProcessError> {
        self.start(call, |command| command.status())
    }

    /// Starts a pager: like [`hand_over`](Self::hand_over), but the program
    /// reads what the caller writes to the returned [`Pager`].
    pub fn page(self, call: &CallContext) -> Result<Pager, ProcessError> {
        self.start(call, |command| {
            // Not the platform's own pipe: at the end of a named one, as that is on
            // macOS, `less` waits for more.
            Ok(Pager {
                child: command.stdin(Stdio::piped()).spawn()?,
                call: call.clone(),
            })
        })
    }

    /// Runs a program of gwz's own that gwz speaks with: `talk` gets the program's
    /// standard output and input, and what it returns is returned. The program's
    /// error output is gwz's own.
    ///
    /// The program has to end when its input does, and so it also ends when gwz is
    /// killed. One that has not ended a second after `talk` has returned and dropped
    /// the input is killed. Until then gwz never ends it, and cancelling `call` only
    /// prevents the start: `talk` tells the program what it should know.
    ///
    /// It is in gwz's own process group, and so hears each Ctrl-C of the terminal.
    pub fn talk<T>(
        self,
        call: &CallContext,
        talk: impl FnOnce(PipeReader, PipeWriter) -> T,
    ) -> Result<T, ProcessError> {
        let (mut child, output, input) = self.start(call, |command| {
            let (theirs, input) = platform::pipe()?;
            let (output, their_output) = platform::pipe()?;
            command.stdin(theirs).stdout(their_output);
            Ok((command.spawn()?, output, input))
        })?;
        let result = talk(output, input);
        let end = Instant::now() + run::GRACE;
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < end {
            sleep(Duration::from_millis(2));
        }
        // gwz has no right to end one that runs as another user, and leaves it.
        let _ = child.kill().and_then(|()| child.wait());
        Ok(result)
    }

    /// Starts the program without a container. The streams that gwz gave it are
    /// closed here afterwards.
    fn start<T>(
        self,
        call: &CallContext,
        start: impl FnOnce(&mut Command) -> io::Result<T>,
    ) -> Result<T, ProcessError> {
        self.begin(call, |task, mut command, _| {
            start(&mut command).map_err(|error| task.not_started(error))
        })
    }
}

/// A running pager, started by [`Program::page`]. gwz never ends it.
///
/// Write to it, then call [`finish`](Self::finish). A write waits while the
/// user reads. It fails with [`io::ErrorKind::BrokenPipe`] once the user has
/// quit the pager, and without waiting once the call is cancelled or out of
/// time; the pager then still shows what it has.
#[must_use = "a pager keeps the terminal until it has been waited for"]
pub struct Pager {
    child: Child,
    call: CallContext,
}

impl Pager {
    /// Ends the pager's input and waits until the user quits it, which
    /// cancelling the call does not cut short.
    pub fn finish(mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }
}

impl Write for Pager {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.call.check().map_err(io::Error::other)?;
        let input = self.child.stdin.as_mut();
        input.map_or(Ok(0), |input| input.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
