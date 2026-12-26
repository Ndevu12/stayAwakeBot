//! Runs a program that opens a secret by a path that is a pipe, never a file or an argument.

use std::process::Command;

use super::{awaited, program_to_start, started, Finished, Invocation, RunError};

/// Run a program that reads a secret from the path it is given.
pub fn run_reading_secret(invocation: &Invocation, secret: &[u8], arguments: &dyn Fn(&str) -> Vec<String>) -> Result<Finished, RunError> {
    platform::run(invocation, secret, arguments)
}

fn command_for(invocation: &Invocation) -> Result<Command, RunError> {
    let mut command = Command::new(program_to_start(invocation)?);
    command.env_clear().envs(crate::own_search_path::with_program_path(&invocation.env, &[]));
    Ok(command)
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod platform {
    use std::io::{self, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::thread;

    use crate::programs::one_at_a_time::starting;

    use super::{awaited, command_for, started, Finished, Invocation, RunError};

    const SECRET_DESCRIPTOR: i32 = 3;
    const SECRET_PATH: &str = "/dev/fd/3";

    pub(super) fn run(invocation: &Invocation, secret: &[u8], arguments: &dyn Fn(&str) -> Vec<String>) -> Result<Finished, RunError> {
        let starting = starting();
        let (reader, mut writer) = io::pipe().map_err(RunError::Io)?;
        drop(starting);
        let descriptor = reader.as_raw_fd();
        if descriptor < SECRET_DESCRIPTOR {
            return Err(RunError::Io(io::Error::other("the secret's pipe took a standard descriptor")));
        }
        let invocation = Invocation { args: arguments(SECRET_PATH), ..invocation.clone() };
        let mut command = command_for(&invocation)?;
        // SAFETY: the closure runs in the child before exec and calls only dup2 and fcntl.
        unsafe {
            command.pre_exec(move || {
                let moved = if descriptor == SECRET_DESCRIPTOR {
                    libc::fcntl(descriptor, libc::F_SETFD, 0)
                } else {
                    libc::dup2(descriptor, SECRET_DESCRIPTOR)
                };
                if moved < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            });
        }
        let secret = secret.to_vec();
        let feeder = thread::spawn(move || {
            let _ = writer.write_all(&secret);
        });
        let done = started(command, &invocation).and_then(|mut running| awaited(&mut running, &invocation));
        drop(reader);
        let _ = feeder.join();
        done
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use std::fs::File;
    use std::io::{self, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_OUTBOUND};
    use windows_sys::Win32::System::IO::CancelSynchronousIo;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    use super::{awaited, command_for, started, Finished, Invocation, RunError};
    use crate::os_text::wide_nul_ended;

    const LISTENING: u32 = 4;
    const MOST_INSTANCES: u32 = 16;
    const BUFFER: u32 = 64 * 1024;
    const SDDL_REVISION_1: u32 = 1;
    const STOP_LIMIT: Duration = Duration::from_secs(2);
    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn pipe_name() -> String {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_nanos()).unwrap_or_default();
        format!(r"\\.\pipe\saw-secret-{}-{nanos}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// Owns a security descriptor that lets only this account reach the pipe.
    struct OwnerOnly(PSECURITY_DESCRIPTOR);

    impl OwnerOnly {
        fn new() -> io::Result<Self> {
            let sid = crate::windows_security::current_sid().ok_or_else(|| io::Error::other("this account's identity cannot be read"))?;
            let text = wide_nul_ended(&format!("D:P(A;;GA;;;{sid})"));
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: `text` is NUL-terminated and the descriptor is a local that receives the result.
            let made = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut descriptor, std::ptr::null_mut()) };
            if made == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(OwnerOnly(descriptor))
        }
    }

    impl Drop for OwnerOnly {
        fn drop(&mut self) {
            // SAFETY: the descriptor came from the conversion above and is freed once.
            unsafe { LocalFree(self.0) };
        }
    }

    fn instance(name: &[u16], first: bool, owner_only: &OwnerOnly) -> io::Result<File> {
        let attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: owner_only.0, bInheritHandle: 0 };
        let mode = PIPE_ACCESS_OUTBOUND | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        // SAFETY: `name` is NUL-terminated and `attributes` outlives the call.
        let handle = unsafe { CreateNamedPipeW(name.as_ptr(), mode, PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, MOST_INSTANCES, BUFFER, 0, 0, &attributes) };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle was just created and is owned only here.
        Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
    }

    /// Hand the secret to the first client of a pipe that is the program saw started.
    fn serve(pipe: File, secret: &[u8], program: u32) {
        let handle = pipe.as_raw_handle();
        // SAFETY: the handle is an open pipe instance that `pipe` owns.
        let connected = unsafe { ConnectNamedPipe(handle as _, std::ptr::null_mut()) } != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        let mut client = 0u32;
        // SAFETY: the handle is a connected pipe instance and `client` is a local.
        let known = connected && unsafe { GetNamedPipeClientProcessId(handle as _, &mut client) } != 0;
        if known && client == program {
            let mut pipe = pipe;
            if pipe.write_all(secret).is_ok() {
                let _ = pipe.sync_all();
            }
        }
    }

    /// Serve the secret on one instance after another until saw stops the pipe.
    fn serve_until_stopped(mut pipe: File, name: &[u16], secret: &[u8], program: u32, stopped: &AtomicBool) {
        loop {
            serve(pipe, secret, program);
            if stopped.load(Ordering::SeqCst) {
                return;
            }
            let Ok(next) = OwnerOnly::new().and_then(|owner_only| instance(name, false, &owner_only)) else { return };
            pipe = next;
        }
    }

    pub(super) fn run(invocation: &Invocation, secret: &[u8], arguments: &dyn Fn(&str) -> Vec<String>) -> Result<Finished, RunError> {
        let name = pipe_name();
        let wide_name = wide_nul_ended(&name);
        let owner_only = OwnerOnly::new().map_err(RunError::Io)?;
        let mut pipes = Vec::new();
        for index in 0..LISTENING {
            pipes.push(instance(&wide_name, index == 0, &owner_only).map_err(RunError::Io)?);
        }
        let invocation = Invocation { args: arguments(&name), ..invocation.clone() };
        let mut running = started(command_for(&invocation)?, &invocation)?;
        let program = running.child.id();
        let stopped = Arc::new(AtomicBool::new(false));
        let servers: Vec<_> = pipes
            .into_iter()
            .map(|pipe| {
                let (secret, name, stopped) = (secret.to_vec(), wide_name.clone(), Arc::clone(&stopped));
                thread::spawn(move || serve_until_stopped(pipe, &name, &secret, program, &stopped))
            })
            .collect();
        let done = awaited(&mut running, &invocation);
        stopped.store(true, Ordering::SeqCst);
        let stopping = Instant::now();
        let mut all_stopped = true;
        for server in servers {
            while !server.is_finished() && stopping.elapsed() < STOP_LIMIT {
                let _ = std::fs::OpenOptions::new().read(true).open(&name);
                // SAFETY: the handle is the server thread's own, open until it is joined.
                unsafe { CancelSynchronousIo(server.as_raw_handle() as _) };
                thread::sleep(Duration::from_millis(5));
            }
            if server.is_finished() {
                let _ = server.join();
            } else {
                all_stopped = false;
            }
        }
        if !all_stopped {
            std::mem::forget(running);
        }
        done
    }
}
