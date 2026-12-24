use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::ptr::null;

use gwz_connect::Cancel;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, GetConsoleMode, SetConsoleCtrlHandler, SetConsoleMode,
};
use windows_sys::Win32::System::Pipes::{PIPE_NOWAIT, SetNamedPipeHandleState};
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
};

/// Asks for a password on the console, without echo.
pub(crate) fn ask(directory: &str) {
    let console = |name| {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
            .unwrap()
    };
    let (input, mut output) = (console("CONIN$"), console("CONOUT$"));
    let mut modes = 0;
    // SAFETY: the handle is open and `modes` outlives the calls.
    unsafe {
        GetConsoleMode(input.as_raw_handle(), &mut modes);
        SetConsoleMode(input.as_raw_handle(), modes & !ENABLE_ECHO_INPUT);
    }
    write!(output, "Password: ").unwrap();
    fs::write(format!("{directory}/asked"), "").unwrap();
    let answer = crate::read_line(&input);
    if answer.is_empty() {
        // Ctrl-C ends the read a moment before it ends the program.
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
    // SAFETY: as above.
    unsafe { SetConsoleMode(input.as_raw_handle(), modes) };
    print!("answer={answer}");
}

pub(crate) fn has_terminal() -> bool {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .is_ok()
}

/// Whether there is a console that shows what is typed.
pub(crate) fn echoes() -> bool {
    let input = OpenOptions::new().read(true).write(true).open("CONIN$");
    input.is_ok_and(|input| {
        let mut modes = 0;
        // SAFETY: the handle is open and `modes` outlives the call.
        unsafe { GetConsoleMode(input.as_raw_handle(), &mut modes) };
        modes & ENABLE_ECHO_INPUT != 0
    })
}

/// Whether `handle`, a number, is an open pipe in this process.
pub(crate) fn is_open(handle: &str) -> bool {
    let handle = handle.parse::<usize>().unwrap() as HANDLE;
    // SAFETY: only asks about a handle, which need not be open.
    unsafe { GetFileType(handle) == FILE_TYPE_PIPE }
}

pub(crate) fn ignore_polite_signals() {
    // SAFETY: without a function this only sets the flag to ignore Ctrl-C.
    unsafe { SetConsoleCtrlHandler(None, 1) };
}

/// The output, set to take nothing when there is no room.
pub(crate) fn output_that_never_waits() -> File {
    let output = std::io::stdout().as_handle().try_clone_to_owned().unwrap();
    let handle = output.as_raw_handle();
    // SAFETY: the handle is open, and the mode outlives the call.
    let set = unsafe { SetNamedPipeHandleState(handle, &PIPE_NOWAIT, null(), null()) };
    assert_ne!(set, 0);
    output.into()
}

pub(crate) fn leave_group(_to: &str) {}

fn event_name() -> Vec<u16> {
    let name = format!("gwz-process-test-{}\0", std::process::id());
    name.encode_utf16().collect()
}

/// The handler gets no data of its own, so it finds the event by its name.
unsafe extern "system" fn on_ctrl_c(_kind: u32) -> i32 {
    // SAFETY: the name ends with a zero; a null handle only makes a call fail.
    unsafe { SetEvent(OpenEventW(EVENT_MODIFY_STATE, 0, event_name().as_ptr())) }
}

pub(crate) fn shell(_go: &str, _job: &[&str]) {}

pub(crate) fn cancel_on_ctrl_c(cancel: &Cancel) {
    // SAFETY: the name ends with a zero.
    let event = unsafe { CreateEventW(null(), 1, 0, event_name().as_ptr()) } as usize;
    let cancel = cancel.clone();
    std::thread::spawn(move || {
        // SAFETY: the event is never closed.
        unsafe { WaitForSingleObject(event as HANDLE, INFINITE) };
        cancel.cancel();
    });
    // SAFETY: the handler touches nothing of this program. The first call
    // clears an inherited flag to ignore Ctrl-C.
    unsafe {
        SetConsoleCtrlHandler(None, 0);
        SetConsoleCtrlHandler(Some(on_ctrl_c), 1);
    }
}
