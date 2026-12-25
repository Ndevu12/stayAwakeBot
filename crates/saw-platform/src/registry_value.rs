//! Reads, writes and removes one value of the Windows registry byte for byte, and tells running
//! programs that the environment changed.

use std::io;

use crate::registry::Hive;

pub const PLAIN_TEXT: u32 = 1;
pub const TEXT_WITH_VARIABLES: u32 = 2;

/// A value's type and its bytes, unread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawValue {
    pub kind: u32,
    pub data: Vec<u8>,
}

/// One named value that can be read and changed.
pub trait StoredValue {
    /// Read the value, none when there is none.
    fn read(&self) -> io::Result<Option<RawValue>>;
    /// Write the value with this type and these bytes.
    fn write(&self, value: &RawValue) -> io::Result<()>;
    /// Remove the value.
    fn remove(&self) -> io::Result<()>;
}

/// A value of a registry key.
#[derive(Debug, Clone)]
pub struct RegistryValue {
    pub hive: Hive,
    pub key: String,
    pub name: String,
}

impl RegistryValue {
    /// Name the PATH the system keeps for this user.
    pub fn users_path() -> RegistryValue {
        RegistryValue { hive: Hive::CurrentUser, key: "Environment".into(), name: "Path".into() }
    }

    /// Name the PATH the system keeps for every user, which comes before the user's own.
    pub fn machines_path() -> RegistryValue {
        RegistryValue { hive: Hive::LocalMachine, key: r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment".into(), name: "Path".into() }
    }
}

impl StoredValue for RegistryValue {
    fn read(&self) -> io::Result<Option<RawValue>> {
        platform::read(self)
    }

    fn write(&self, value: &RawValue) -> io::Result<()> {
        platform::write(self, value)
    }

    fn remove(&self) -> io::Result<()> {
        platform::remove(self)
    }
}

/// Tell the desktop that the environment changed. Gives whether it was told in time.
pub fn announce_environment_change() -> bool {
    platform::announce_environment_change()
}

#[cfg(not(windows))]
mod platform {
    use super::{RawValue, RegistryValue};
    use std::io;

    pub(super) fn read(_place: &RegistryValue) -> io::Result<Option<RawValue>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn write(_place: &RegistryValue, _value: &RawValue) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn remove(_place: &RegistryValue) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn announce_environment_change() -> bool {
        false
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use std::io;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, RegCloseKey, RegCreateKeyExW, RegDeleteValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE};

    use super::{RawValue, RegistryValue};
    use crate::registry::Hive;

    const MILLISECONDS_FOR_EACH_WINDOW: u32 = 1000;
    /// The reads tried of a value that grows between asking its size and reading it.
    const READS_OF_A_GROWING_VALUE: usize = 5;

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the key is open and is closed once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn root(hive: Hive) -> HKEY {
        match hive {
            Hive::CurrentUser => HKEY_CURRENT_USER,
            Hive::LocalMachine => HKEY_LOCAL_MACHINE,
        }
    }

    fn done(status: u32) -> io::Result<()> {
        if status == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(status as i32)) }
    }

    /// Open a key that is there, none for one that is not.
    fn opened(place: &RegistryValue, access: u32) -> io::Result<Option<Key>> {
        let name = wide(&place.key);
        let mut handle: HKEY = null_mut();
        // SAFETY: `name` is NUL-terminated and `handle` is a local.
        match unsafe { RegOpenKeyExW(root(place.hive), name.as_ptr(), 0, access, &mut handle) } {
            ERROR_FILE_NOT_FOUND => Ok(None),
            status => done(status).map(|()| Some(Key(handle))),
        }
    }

    pub(super) fn read(place: &RegistryValue) -> io::Result<Option<RawValue>> {
        let Some(key) = opened(place, KEY_QUERY_VALUE)? else { return Ok(None) };
        let name = wide(&place.name);
        for _ in 0..READS_OF_A_GROWING_VALUE {
            let (mut kind, mut size) = (0u32, 0u32);
            // SAFETY: `name` is NUL-terminated, the outputs are locals, and no buffer is given.
            match unsafe { RegQueryValueExW(key.0, name.as_ptr(), null(), &mut kind, null_mut(), &mut size) } {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                status => done(status)?,
            }
            let mut data = vec![0u8; size as usize];
            // SAFETY: `data` is a local of the length passed with it.
            match unsafe { RegQueryValueExW(key.0, name.as_ptr(), null(), &mut kind, data.as_mut_ptr(), &mut size) } {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => continue,
                status => done(status)?,
            }
            data.truncate(size as usize);
            return Ok(Some(RawValue { kind, data }));
        }
        Err(io::ErrorKind::ResourceBusy.into())
    }

    pub(super) fn write(place: &RegistryValue, value: &RawValue) -> io::Result<()> {
        let (key_name, name) = (wide(&place.key), wide(&place.name));
        let length = u32::try_from(value.data.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut handle: HKEY = null_mut();
        // SAFETY: `key_name` is NUL-terminated and `handle` is a local.
        done(unsafe {
            RegCreateKeyExW(root(place.hive), key_name.as_ptr(), 0, null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, null(), &mut handle, null_mut())
        })?;
        let key = Key(handle);
        // SAFETY: `name` is NUL-terminated and the data is of the length passed with it.
        done(unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, value.kind, value.data.as_ptr(), length) })
    }

    pub(super) fn remove(place: &RegistryValue) -> io::Result<()> {
        let Some(key) = opened(place, KEY_SET_VALUE)? else { return Ok(()) };
        let name = wide(&place.name);
        // SAFETY: `name` is NUL-terminated and the key is open.
        match unsafe { RegDeleteValueW(key.0, name.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            status => done(status),
        }
    }

    pub(super) fn announce_environment_change() -> bool {
        let changed = wide("Environment");
        let mut answer = 0usize;
        // SAFETY: `changed` is NUL-terminated and outlives the call, which waits for each window.
        unsafe {
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, changed.as_ptr() as isize, SMTO_ABORTIFHUNG, MILLISECONDS_FOR_EACH_WINDOW, &mut answer) != 0
        }
    }
}
