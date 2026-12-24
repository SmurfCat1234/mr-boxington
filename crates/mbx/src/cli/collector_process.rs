//! Starting the Windows collector with none of the build's handles.
//!
//! [`std::process::Command`] lets a child inherit every inheritable handle of
//! its parent, whatever its own stdio is. A compiler shim's inheritable
//! handles include the pipes Cargo reads the compiler's output from, and Cargo
//! waits for their end, so a collector started that way holds the build for
//! as long as it sweeps.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{Error, Result};
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::process::Command;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute,
};

/// Start `command` detached, with `stderr` or nothing as its stderr and no
/// other handle of this process. Its stdio settings are not used.
///
/// Returns the process id.
pub(super) fn spawn(command: &Command, stderr: Option<std::fs::File>) -> Result<u32> {
    let null_device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("NUL")?;
    // The list may not name a handle twice.
    let mut inherited: Vec<HANDLE> = vec![null_device.as_raw_handle()];
    inherited.extend(stderr.as_ref().map(|file| file.as_raw_handle()));
    for handle in &inherited {
        // SAFETY: both files outlive this function's use of their handles.
        if unsafe { SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(Error::last_os_error());
        }
    }

    let program = wide(command.get_program());
    let mut line = command_line(command)?;
    let environment = environment(command);
    let directory = command.get_current_dir().map(|path| wide(path.as_os_str()));
    let attributes = HandleList::new(&inherited)?;

    // SAFETY: zeroed is the documented starting state of both structures.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inherited[0];
    startup.StartupInfo.hStdOutput = inherited[0];
    startup.StartupInfo.hStdError = inherited[inherited.len() - 1];
    startup.lpAttributeList = attributes.as_ptr();
    // SAFETY: every pointer is to a live, NUL-terminated buffer or structure,
    // and the attribute list and the handles it names outlive the call.
    let started = unsafe {
        CreateProcessW(
            program.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_NEW_PROCESS_GROUP
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            directory.as_ref().map_or(null(), |path| path.as_ptr()),
            &startup.StartupInfo,
            &mut process,
        )
    };
    if started == 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: the call succeeded, so both handles are open and owned here.
    unsafe {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    Ok(process.dwProcessId)
}

/// An attribute list that limits inheritance to the handles it borrows.
struct HandleList<'a> {
    // Words, for the alignment the list needs.
    storage: Vec<usize>,
    _handles: &'a [HANDLE],
}

impl<'a> HandleList<'a> {
    fn new(handles: &'a [HANDLE]) -> Result<Self> {
        let mut bytes = 0;
        // SAFETY: a null list asks for the size, which is all this call does.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes) };
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        // SAFETY: the storage has the size just asked for.
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 1, 0, &mut bytes)
        } == 0
        {
            return Err(Error::last_os_error());
        }
        let list = Self {
            storage,
            _handles: handles,
        };
        // SAFETY: the list is initialized for one attribute and keeps a
        // pointer to `handles`, which it borrows for as long as it lives.
        if unsafe {
            UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(Error::last_os_error());
        }
        Ok(list)
    }

    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.storage.as_ptr().cast_mut().cast()
    }
}

impl Drop for HandleList<'_> {
    fn drop(&mut self) {
        // SAFETY: only an initialized list is ever constructed.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

/// The program and its arguments, each in quotes.
///
/// The collector's arguments are fixed words, so one that would need escaping
/// is refused rather than escaped.
fn command_line(command: &Command) -> Result<Vec<u16>> {
    let mut line = Vec::new();
    for word in std::iter::once(command.get_program()).chain(command.get_args()) {
        let word: Vec<u16> = word.encode_wide().collect();
        if word.contains(&0)
            || word.contains(&u16::from(b'"'))
            || word.ends_with(&[u16::from(b'\\')])
        {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        if !line.is_empty() {
            line.push(u16::from(b' '));
        }
        line.push(u16::from(b'"'));
        line.extend(word);
        line.push(u16::from(b'"'));
    }
    line.push(0);
    Ok(line)
}

/// This process's environment with the command's changes, as the block
/// `CreateProcessW` takes: names sorted without regard to case.
fn environment(command: &Command) -> Vec<u16> {
    let key = |name: &OsStr| name.to_ascii_uppercase();
    let mut variables: BTreeMap<OsString, (OsString, OsString)> = std::env::vars_os()
        .map(|(name, value)| (key(&name), (name, value)))
        .collect();
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => {
                variables.insert(key(name), (name.to_owned(), value.to_owned()));
            }
            None => {
                variables.remove(&key(name));
            }
        }
    }
    let mut block = Vec::new();
    for (name, value) in variables.values() {
        block.extend(name.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::time::Duration;

    #[test]
    fn collector_subprocess() {
        if std::env::var_os("MBX_TEST_COLLECTOR_HANDLES").is_some() {
            eprintln!("collector started");
            std::thread::sleep(Duration::from_secs(5));
            eprintln!("collector finished");
        }
    }

    #[test]
    fn a_running_collector_does_not_hold_the_pipes_of_the_build() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("sweep.log");
        let (mut reader, writer) = std::io::pipe().unwrap();
        // As a shim's own stdout is, which Cargo reads to its end.
        // SAFETY: `writer` is open.
        let inheritable = unsafe {
            SetHandleInformation(
                writer.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        };
        assert_ne!(inheritable, 0);

        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "cli::collector_process::tests::collector_subprocess",
                "--exact",
                "--nocapture",
            ])
            .env("MBX_TEST_COLLECTOR_HANDLES", "1");
        spawn(&command, Some(std::fs::File::create(&log).unwrap())).unwrap();
        drop(writer);

        let mut output = Vec::new();
        reader.read_to_end(&mut output).unwrap();
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(
            !logged.contains("collector finished"),
            "the pipe should end while the collector still runs: {logged}"
        );

        // It did start, and its stderr is the log.
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while !std::fs::read_to_string(&log)
            .unwrap()
            .contains("collector finished")
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the collector should finish"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
