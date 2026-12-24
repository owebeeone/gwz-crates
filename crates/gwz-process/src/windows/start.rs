//! Creating the child, and the job that holds it.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute,
};

use super::checked;

/// The job a child and all it starts belong to. Closing it ends them, and the
/// system closes it when gwz goes, however it goes.
pub(super) struct Job(OwnedHandle);

impl Job {
    pub(super) fn new() -> io::Result<Self> {
        // SAFETY: null means no security attributes and no name.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        checked(i32::from(!job.is_null()))?;
        // SAFETY: the handle is valid, and nobody else closes it.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(job) });
        job.set_limits(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)?;
        Ok(job)
    }

    fn set_limits(&self, flags: u32) -> io::Result<()> {
        // SAFETY: all zeros means no limits in this plain struct.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = flags;
        // SAFETY: the handle is open; the size is that of the struct pointed to.
        checked(unsafe {
            SetInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            )
        })
    }

    /// Lets what is left in the job live on.
    pub(super) fn release(self) {
        // It fails only for a wrong handle or struct.
        let _ = self.set_limits(0);
    }

    /// Ends everything in the job.
    pub(super) fn end(&self) {
        // SAFETY: the handle is open.
        unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) };
    }
}

/// Starts the program of `command` in `job`, with `streams` as its standard
/// streams and nothing else inherited. Without a console the child gets none
/// either: Windows' own `ssh-keygen` would wait for ever on a hidden one.
pub(super) fn start(
    command: &Command,
    job: &Job,
    streams: [OwnedHandle; 3],
    console: bool,
) -> io::Result<OwnedHandle> {
    let environment = environment(command);
    let path = environment.get(OsStr::new("PATH")).map(|(_, path)| path);
    let program = find(command.get_program(), path)?;
    let application = wide(program.as_os_str())?;
    let mut line = command_line(command)?;
    let mut block = Vec::new();
    for (name, value) in environment.values() {
        let entry = [name.as_os_str(), value.as_os_str()].join(OsStr::new("="));
        block.extend(wide(&entry)?);
    }
    // Two zeros end the block, also an empty one.
    block.extend([0, 0]);
    let directory = command.get_current_dir().map(|path| wide(path.as_os_str()));
    let directory = directory.transpose()?;

    let handles: [HANDLE; 3] = streams.each_ref().map(|stream| stream.as_raw_handle());
    for handle in handles {
        // SAFETY: the handle is open.
        checked(unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
    }
    let jobs: [HANDLE; 1] = [job.0.as_raw_handle()];
    let lists: [(u32, &[HANDLE]); 2] = [
        (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles),
        (PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs),
    ];
    let mut size = 0;
    // SAFETY: with a null list this only reports the size needed.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size) };
    let mut memory = vec![0usize; size.div_ceil(size_of::<usize>())];
    let attributes = memory.as_mut_ptr().cast();
    // SAFETY: the memory has the size the system asked for, and the lists live
    // to the end of this function.
    unsafe {
        checked(InitializeProcThreadAttributeList(
            attributes, 2, 0, &mut size,
        ))?;
        for (kind, list) in lists {
            let (kind, start) = (kind as usize, list.as_ptr().cast());
            let size = size_of_val(list);
            let (none, unused) = (null_mut(), null());
            checked(UpdateProcThreadAttribute(
                attributes, 0, kind, start, size, none, unused,
            ))?;
        }
    }

    // SAFETY: all zeros is the documented start value of both plain structs.
    let (mut startup, mut started): (STARTUPINFOEXW, PROCESS_INFORMATION) =
        unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attributes;
    let detached = if console { 0 } else { DETACHED_PROCESS };
    // SAFETY: every text ends with a zero; the texts, the attribute list and
    // the arrays it points to live to the end of this function.
    let created = checked(unsafe {
        CreateProcessW(
            application.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | detached,
            block.as_ptr().cast(),
            directory.as_ref().map_or(null(), |path| path.as_ptr()),
            &raw const startup.StartupInfo,
            &mut started,
        )
    });
    // SAFETY: the list was set up above and is not used again.
    unsafe { DeleteProcThreadAttributeList(attributes) };
    created?;
    // SAFETY: the system has just given both handles to this process.
    let (_thread, process) = unsafe {
        (
            OwnedHandle::from_raw_handle(started.hThread),
            OwnedHandle::from_raw_handle(started.hProcess),
        )
    };
    Ok(process)
}

/// gwz's environment with the caller's variables on top, by upper-case name:
/// names differ by more than case, and the block must be sorted that way.
fn environment(command: &Command) -> BTreeMap<OsString, (OsString, OsString)> {
    let set = command.get_envs();
    let set = set.filter_map(|(name, value)| Some((name.to_owned(), value?.to_owned())));
    std::env::vars_os()
        .chain(set)
        .map(|(name, value)| (name.to_ascii_uppercase(), (name, value)))
        .collect()
}

/// The file to start. The system's own search would look in the current
/// directory first, where a cloned repository may hold a `git.exe`, and would
/// hand a batch file to a shell that reads the arguments by other rules.
fn find(program: &OsStr, path: Option<&OsString>) -> io::Result<PathBuf> {
    let mut name = program.to_owned();
    if !Path::new(program)
        .extension()
        .is_some_and(|end| end.eq_ignore_ascii_case("exe"))
    {
        name.push(".exe");
    }
    if Path::new(program).components().count() > 1 {
        return Ok(name.into());
    }
    path.into_iter()
        .flat_map(std::env::split_paths)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join(&name))
        .find(|file| file.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "program not found"))
}

/// The command line, quoted by the rules of the C runtime, which `git` and the
/// programs beside it read it by.
fn command_line(command: &Command) -> io::Result<Vec<u16>> {
    let [quote, backslash, space] = ['"', '\\', ' '].map(|character| character as u16);
    let mut line = Vec::new();
    for word in std::iter::once(command.get_program()).chain(command.get_args()) {
        if !line.is_empty() {
            line.push(space);
        }
        line.push(quote);
        let mut backslashes = 0;
        for unit in word.encode_wide() {
            if unit == quote {
                // Those before a quote count double, and one more escapes it.
                line.extend(std::iter::repeat_n(backslash, backslashes + 1));
            }
            backslashes = if unit == backslash {
                backslashes + 1
            } else {
                0
            };
            line.push(unit);
        }
        line.extend(std::iter::repeat_n(backslash, backslashes));
        line.push(quote);
    }
    wide(&OsString::from_wide(&line))
}

/// The text with the zero that ends it for the system.
fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = text.encode_wide().collect();
    if wide.contains(&0) {
        let reason = "a name, argument or variable holds a zero character";
        return Err(io::Error::new(io::ErrorKind::InvalidInput, reason));
    }
    wide.push(0);
    Ok(wide)
}
