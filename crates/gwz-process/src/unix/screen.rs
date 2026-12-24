//! The terminal: who is in its foreground, and its modes.
#![allow(unsafe_code, reason = "blocking one signal; see `in_background`")]

use std::os::fd::OwnedFd;

use rustix::fs::{Mode, OFlags, open};
use rustix::io;
use rustix::process::{Pid, Signal, getpgrp, kill_process_group};
use rustix::termios::{
    OptionalActions, QueueSelector, Termios, tcflush, tcgetattr, tcgetpgrp, tcsetattr, tcsetpgrp,
};

/// gwz's controlling terminal, lent to a child's group.
pub(super) struct Screen {
    tty: OwnedFd,
    own: Pid,
    modes: Termios,
    /// The modes the child had when gwz last looked.
    theirs: Option<Termios>,
}

impl Screen {
    /// The terminal, if there is one and gwz is in its foreground.
    pub(super) fn open() -> Option<Self> {
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let tty = open("/dev/tty", flags, Mode::empty()).ok()?;
        let screen = Self {
            own: getpgrp(),
            modes: tcgetattr(&tty).ok()?,
            theirs: None,
            tty,
        };
        (tcgetpgrp(&screen.tty) == Ok(screen.own)).then_some(screen)
    }

    /// Makes the child's group the foreground group, if gwz is in it now, also
    /// after a shell has stopped and continued gwz. Returns whether the child
    /// has the terminal, and an error if the terminal has gone.
    pub(super) fn lend(&mut self, group: Pid) -> io::Result<bool> {
        let foreground = tcgetpgrp(&self.tty)?;
        if foreground == group {
            self.theirs = tcgetattr(&self.tty).ok();
        } else if foreground == self.own {
            // First, so that what is typed for the child is not shown.
            if let Some(modes) = &self.theirs {
                let _ = tcsetattr(&self.tty, OptionalActions::Now, modes);
            }
            tcsetpgrp(&self.tty, group)?;
            // It was stopped if it asked meanwhile.
            let _ = kill_process_group(group, Signal::CONT);
        }
        Ok([group, self.own].contains(&foreground))
    }

    /// Takes the foreground back and restores the modes. `discard` drops what
    /// was typed and not read: half a passphrase must not reach the shell,
    /// which would show it. A terminal that a shell has taken stays there.
    pub(super) fn take_back(&self, group: Pid, discard: bool) {
        if !tcgetpgrp(&self.tty).is_ok_and(|now| [group, self.own].contains(&now)) {
            return;
        }
        in_background(|| {
            // Nothing can be done about a terminal that has gone.
            let _ = tcsetpgrp(&self.tty, self.own);
            if discard {
                let _ = tcflush(&self.tty, QueueSelector::IFlush);
            }
            let _ = tcsetattr(&self.tty, OptionalActions::Now, &self.modes);
        });
    }

    /// Takes the terminal back while `pause` runs, then lends it again with
    /// the modes the child had set, if gwz is in the foreground then.
    pub(super) fn pause(&mut self, group: Pid, pause: impl FnOnce()) {
        self.theirs = tcgetattr(&self.tty).ok();
        self.take_back(group, false);
        pause();
        let _ = self.lend(group);
    }
}

/// Runs `action` with SIGTTOU blocked on this thread. A process outside the
/// foreground group that changes the terminal is stopped by that signal unless
/// it is blocked or ignored, and ignoring it would change the whole program.
fn in_background(action: impl FnOnce()) {
    // SAFETY: a signal set is plain data, for which all zeros is a valid value,
    // and the calls below only read and write the two sets, which live here.
    let old = unsafe {
        let (mut block, mut old) = (std::mem::zeroed(), std::mem::zeroed());
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, libc::SIGTTOU);
        libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut old);
        old
    };
    action();
    // SAFETY: `old` is the mask this thread had, filled in above.
    unsafe {
        libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
    }
}
