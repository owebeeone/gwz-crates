//! Unix: the child runs in a process group of its own, led by a watcher.

mod group;
mod screen;

use std::fs::File;
use std::io::{self, IsTerminal, PipeReader, PipeWriter, Write};
use std::os::fd::AsFd;
use std::thread::JoinHandle;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::{Errno, ioctl_fionread};

pub(crate) use group::{Event, Group as Contained};
pub(crate) use std::os::fd::OwnedFd as Stream;

/// The standard input of a child that is given none: the terminal, if it may
/// use it. `ssh-keygen` asks for a passphrase only if it finds that there.
pub(crate) fn no_input(terminal: bool) -> io::Result<Stream> {
    if terminal {
        // Rather this than /dev/tty, by whose name another process, such as
        // gpg's agent, would not find the terminal.
        if io::stdin().is_terminal() {
            return io::stdin().as_fd().try_clone_to_owned();
        }
        if let Ok(tty) = File::open("/dev/tty") {
            return Ok(tty.into());
        }
    }
    Ok(File::open("/dev/null")?.into())
}

/// Tells the reader of an output stream, when dropped, that the child has
/// ended. It writes a byte: on macOS a `poll` can miss the close of a pipe.
pub(crate) struct Tell(PipeWriter);
pub(crate) type Told = PipeReader;

pub(crate) fn teller() -> io::Result<(Told, Tell)> {
    pipe().map(|(told, tell)| (told, Tell(tell)))
}

impl Drop for Tell {
    fn drop(&mut self) {
        let _ = self.0.write_all(&[0]);
    }
}

pub(crate) fn tell(_dropped: Tell, _reader: &JoinHandle<Vec<u8>>) {}

/// Waits until `from` can be read or the child has ended. Then it returns how
/// many bytes are there, which something the child left cannot hold up.
pub(crate) fn left_if_told(from: &PipeReader, told: &Told) -> Option<usize> {
    let mut ends = [from, told].map(|end| PollFd::new(end, PollFlags::IN));
    while poll(&mut ends, None) == Err(Errno::INTR) {}
    let told = !ends[1].revents().is_empty();
    told.then(|| ioctl_fionread(from).map_or(0, |left| left as usize))
}

cfg_if::cfg_if! {
    if #[cfg(target_vendor = "apple")] {
        /// A pipe that no child inherits by accident.
        ///
        /// macOS has no `pipe2`. Between `pipe` and setting close-on-exec, a
        /// child started on another thread inherits both ends, and this pipe's
        /// reader then waits for as long as that child lives. `open` sets the
        /// flag at once, so this opens a named pipe and removes its name.
        pub(crate) fn pipe() -> io::Result<(PipeReader, PipeWriter)> {
            use rustix::fs::{CWD, Mode, OFlags, fcntl_getfl, fcntl_setfl, mkfifoat, open, unlink};
            use std::hash::{BuildHasher, RandomState};

            let name = format!("gwz-pipe-{:016x}", RandomState::new().hash_one(0));
            let path = std::env::temp_dir().join(name);
            if mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).is_err() {
                // No usable temporary directory: the small risk remains.
                return io::pipe();
            }
            let ends = || {
                // Without NONBLOCK this would wait for a writer.
                let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
                let read = open(&path, flags, Mode::empty())?;
                let write = open(&path, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())?;
                fcntl_setfl(&read, fcntl_getfl(&read)? - OFlags::NONBLOCK)?;
                io::Result::Ok((read.into(), write.into()))
            };
            let ends = ends();
            unlink(&path)?;
            ends
        }
    } else {
        /// A pipe that no child inherits by accident.
        pub(crate) fn pipe() -> io::Result<(PipeReader, PipeWriter)> {
            io::pipe()
        }
    }
}
