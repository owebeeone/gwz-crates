//! Children on Windows, on a pseudo-console of the test's own and without one.
#![cfg(windows)]
#![allow(unsafe_code, reason = "std cannot start a program on a pseudo-console")]

mod common;

use std::fs::{self, File};
use std::io::{Read, Write, pipe};
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::thread;

use common::{COMMIT, Folder, Repository, actor, call, eventually, part};
use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::System::Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
};

/// gwz on a console of its own.
struct Session {
    console: HPCON,
    keyboard: File,
    screen: Arc<Mutex<Vec<u8>>>,
    gwz: OwnedHandle,
    folder: Folder,
}

impl Session {
    /// Starts gwz with `command`, in which `$F` stands for the folder.
    fn new(folder: Folder, kind: &str, seconds: u32, command: &str) -> Self {
        let (keys, keyboard) = pipe().unwrap();
        let (mut shown, output) = pipe().unwrap();
        let size = COORD { X: 200, Y: 30 };
        let mut console: HPCON = 0;
        // SAFETY: the pipes are open, and `console` outlives the call.
        let created = unsafe {
            let (keys, output) = (keys.as_raw_handle(), output.as_raw_handle());
            CreatePseudoConsole(size, keys, output, 0, &mut console)
        };
        assert_eq!(created, 0);
        let screen: Arc<Mutex<Vec<u8>>> = Arc::default();
        let to = Arc::clone(&screen);
        thread::spawn(move || {
            let mut buffer = [0; 1024];
            while let Ok(count @ 1..) = shown.read(&mut buffer) {
                to.lock().unwrap().extend_from_slice(&buffer[..count]);
            }
        });
        let command = command.replace("$F", folder.text());
        let (actor, folder_name) = (actor(), folder.text());
        let line = format!(
            "{} gwz {kind} {seconds} {folder_name}\\report {command}\0",
            actor.display()
        );
        let gwz = start_on(console, line.encode_utf16().collect());
        // SAFETY: `into_raw_handle` gives up the only owner.
        let keyboard = unsafe { File::from_raw_handle(keyboard.into_raw_handle()) };
        Self {
            console,
            keyboard,
            screen,
            gwz,
            folder,
        }
    }

    fn type_keys(&mut self, keys: &str) {
        self.keyboard.write_all(keys.as_bytes()).unwrap();
    }

    fn screen(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().unwrap()).into_owned()
    }

    fn wait_until_asked(&self) {
        self.folder.wait_for("asked");
        // The console shows a space at the end as a move of the cursor.
        eventually("the question", || self.screen().contains("Password:"));
    }

    fn report(&self) -> String {
        self.folder.read("report")
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: both were made by this session and are closed only here.
        unsafe {
            TerminateProcess(self.gwz.as_raw_handle(), 1);
            ClosePseudoConsole(self.console);
        }
    }
}

fn start_on(console: HPCON, mut line: Vec<u16>) -> OwnedHandle {
    let mut memory = [0usize; 64];
    let mut size = size_of_val(&memory);
    let list = memory.as_mut_ptr().cast();
    // SAFETY: the memory is larger than a list of one needs, or the first call
    // fails; all zeros is the start value of both structs; the rest outlives
    // the calls. Invalid streams make the program open the console's own.
    unsafe {
        assert_ne!(InitializeProcThreadAttributeList(list, 1, 0, &mut size), 0);
        let attribute = PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize;
        let value = console as *const _;
        let size = size_of::<HPCON>();
        let set = UpdateProcThreadAttribute(list, 0, attribute, value, size, null_mut(), null());
        assert_ne!(set, 0);
        let mut startup: STARTUPINFOEXW = std::mem::zeroed();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
        startup.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
        startup.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
        startup.lpAttributeList = list;
        let mut started: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessW(
            null(),
            line.as_mut_ptr(),
            null(),
            null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT,
            null(),
            null(),
            &raw const startup.StartupInfo,
            &mut started,
        );
        assert_ne!(created, 0, "{}", std::io::Error::last_os_error());
        drop(OwnedHandle::from_raw_handle(started.hThread));
        OwnedHandle::from_raw_handle(started.hProcess)
    }
}

fn actor_with(part: &str) -> String {
    format!("{} {part}", actor().display())
}

#[test]
fn a_program_may_ask_on_the_console() {
    let mut session = Session::new(Folder::new("ask"), "terminal", 25, &actor_with("ask $F"));
    session.wait_until_asked();
    session.type_keys("s3cret\r");
    assert_eq!(
        session.report(),
        "ended Some(0) [answer=s3cret] [] cancelled=false echo=true"
    );
    assert!(!session.screen().contains("s3cret"));
}

#[test]
fn ctrl_c_ends_the_program_and_cancels_the_call() {
    let mut session = Session::new(Folder::new("ctrl-c"), "terminal", 25, &actor_with("ask $F"));
    session.wait_until_asked();
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    assert!(report.contains("cancelled=true echo=true"), "{report}");
}

/// The program can end of it before gwz's own handler runs.
#[test]
fn a_program_that_dies_of_ctrl_c_cancels_the_call() {
    let mut session = Session::new(Folder::new("deaf"), "deaf", 25, &actor_with("ask $F"));
    session.wait_until_asked();
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
}

#[test]
fn after_ctrl_c_a_program_may_tidy_up() {
    let mut session = Session::new(Folder::new("tidy"), "quiet", 25, &actor_with("tidy $F"));
    session.folder.wait_for("asked");
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    assert!(session.folder.path().join("tidied").exists());
}

/// These ignore Ctrl-C.
#[test]
fn ctrl_c_ends_a_stubborn_tree() {
    let mut session = Session::new(Folder::new("stubborn"), "quiet", 25, &actor_with("tree $F"));
    session.folder.wait_for("child.ready");
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    session.folder.assert_tree_gone();
}

#[test]
fn a_deadline_puts_the_echo_back() {
    let session = Session::new(
        Folder::new("deadline-tty"),
        "terminal",
        6,
        &actor_with("ask $F"),
    );
    session.wait_until_asked();
    let report = session.report();
    assert!(report.starts_with("TimedOut: "), "{report}");
    assert!(report.ends_with("echo=true"), "{report}");
}

#[test]
fn a_signed_commit_asks_for_the_passphrase() {
    let folder = Folder::new("sign");
    let repository = Repository::with_signing_key(&folder);
    let command = format!("git -C $F\\repo {COMMIT}");
    let mut session = Session::new(folder, "terminal", 25, &command);
    eventually("the question", || session.screen().contains("passphrase"));
    session.type_keys("s3cret\r");
    let report = session.report();
    assert!(report.starts_with("ended Some(0)"), "{report}");
    repository.assert_signed();
    assert!(!session.screen().contains("s3cret"));
}

#[test]
fn ctrl_c_in_a_commit_hook_leaves_no_commit_and_no_lock() {
    let folder = Folder::new("hook");
    let repository = Repository::with_stuck_hook(&folder);
    let command = format!("git -C $F\\repo {COMMIT}");
    let mut session = Session::new(folder, "terminal", 25, &command);
    session.folder.wait_for("child.ready");
    assert!(repository.is_locked());
    session.type_keys("\x03");
    let report = session.report();
    assert!(report.starts_with("Cancelled: "), "{report}");
    repository.assert_untouched();
    eventually("the hook is gone", || !session.folder.held("child"));
}

/// Starts the actor's `gwz` as an editor or a service starts it, and returns
/// its report.
fn without_a_window(flags: u32, kind: &str, folder: &Folder, command: &[&str]) -> String {
    let report = folder.path().join("report");
    let _ = fs::remove_file(&report);
    let mut gwz = Command::new(actor());
    gwz.args(["gwz", kind, "20", report.to_str().unwrap()])
        .args(command)
        .creation_flags(flags);
    let path = std::env::var_os("PATH").unwrap();
    let path = std::iter::once(git_itself()).chain(std::env::split_paths(&path));
    gwz.env("PATH", std::env::join_paths(path).unwrap());
    assert!(gwz.status().unwrap().success());
    folder.read("report")
}

/// The folder of the real `git.exe`. The one in Git's `cmd` folder only starts
/// that, with a hidden console if there is none, and so hides the fault.
fn git_itself() -> PathBuf {
    let output = Command::new("git").arg("--exec-path").output().unwrap();
    let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    let folder = path.join("../../bin");
    assert!(folder.join("git.exe").exists(), "{}", folder.display());
    folder
}

/// Without a console at all, and with a hidden one.
const NO_WINDOW: [(&str, u32); 2] = [("detached", DETACHED_PROCESS), ("hidden", CREATE_NO_WINDOW)];

/// Such as a wrapper around `gpg`. If `git` has no console, the program in the
/// file gets none of the pipes, and waits.
#[test]
fn a_batch_file_can_sign_without_a_console_window() {
    for (name, flags) in NO_WINDOW {
        for kind in ["terminal", "quiet"] {
            let folder = Folder::new(&format!("batch-{name}-{kind}"));
            let repository = Repository::with_batch_signer(&folder, "sign");
            let repo = format!("{}\\repo", folder.text());
            let command = [&["git", "-C", &repo][..], &commit_words()].concat();
            let report = without_a_window(flags, kind, &folder, &command);
            assert!(
                report.starts_with("ended Some(0)"),
                "{name} {kind}: {report}"
            );
            repository.assert_signed();
        }
    }
}

#[test]
fn the_reason_of_a_failed_batch_signer_is_shown_without_a_console_window() {
    for (name, flags) in NO_WINDOW {
        for kind in ["terminal", "quiet"] {
            let folder = Folder::new(&format!("reason-{name}-{kind}"));
            let repository = Repository::with_batch_signer(&folder, "fail 3");
            let repo = format!("{}\\repo", folder.text());
            let command = [&["git", "-C", &repo][..], &commit_words()].concat();
            let report = without_a_window(flags, kind, &folder, &command);
            assert!(
                report.starts_with("ended Some(128)") && report.contains("data:\nerr"),
                "{name} {kind}: {report}"
            );
            repository.assert_untouched();
        }
    }
}

fn commit_words() -> Vec<&'static str> {
    COMMIT.split(' ').collect()
}

#[test]
fn a_child_inherits_only_its_three_streams() {
    let (secret, _writer) = pipe().unwrap();
    let handle: HANDLE = secret.as_raw_handle();
    // SAFETY: the handle is open.
    let set = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    assert_ne!(set, 0);
    let number = (handle as usize).to_string();
    let output = part(&["handle?", &number]).run(&call(), 100).unwrap();
    assert_eq!(output.stdout, b"false");
    // A child started past this crate does get it.
    let output = Command::new(actor())
        .args(["handle?", &number])
        .output()
        .unwrap();
    assert_eq!(output.stdout, b"true");
}

/// As a cloned repository could, with a `git.exe`.
#[test]
fn a_program_in_the_current_directory_is_not_found() {
    let folder = Folder::new("planted");
    fs::copy(actor(), folder.path().join("planted.exe")).unwrap();
    let report = format!("{}/report", folder.text());
    let status = Command::new(actor())
        .args(["gwz", "quiet", "25", &report, "planted", "terminal?"])
        .current_dir(folder.path())
        .status();
    assert!(status.unwrap().success());
    let report = folder.read("report");
    assert!(
        report.starts_with("could not start planted: program not found"),
        "{report}"
    );
}
