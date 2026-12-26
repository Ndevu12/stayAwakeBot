//! Writes a program a test starts at once.

use std::fs;
use std::io;
use std::path::Path;

/// Write a program through another process and give it a mode.
pub fn plant_program(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>, mode: u32) -> io::Result<()> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};
        let starting = super::one_at_a_time::starting();
        let mut writer = Command::new("/bin/sh").args(["-c", "cat > \"$1\"", "sh"]).arg(path).stdin(Stdio::piped()).spawn()?;
        drop(starting);
        let fed = writer.stdin.take().ok_or_else(|| io::Error::other("no input to the writer")).and_then(|mut input| input.write_all(bytes.as_ref()));
        let status = writer.wait()?;
        fed?;
        if !status.success() {
            return Err(io::Error::other(format!("{} was not written", path.display())));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::write(path, bytes)
    }
}
