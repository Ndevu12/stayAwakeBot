//! On Windows, a value of a registry key of the test's own reads back byte for byte with its type,
//! and is gone once removed.

#![cfg(windows)]

use std::time::Duration;

use saw_platform::programs::{Runner, SystemRunner, process_id};
use saw_platform::registry::Hive;
use saw_platform::registry_value::{PLAIN_TEXT, RawValue, RegistryValue, StoredValue, TEXT_WITH_VARIABLES};

/// The test's own key, removed with what it holds at the end.
struct OwnKey(String);

impl Drop for OwnKey {
    fn drop(&mut self) {
        let reg = format!("{}\\System32\\reg.exe", saw_platform::system_programs::windows_system_root());
        let argv = [reg, "delete".into(), format!(r"HKCU\{}", self.0), "/f".into()];
        let _ = SystemRunner { timeout: Duration::from_secs(20) }.run(&argv, None);
    }
}

#[test]
fn a_value_reads_back_byte_for_byte_with_its_type() {
    let key = OwnKey(format!(r"Software\saw-test-{}", process_id()));
    let value = RegistryValue { hive: Hive::CurrentUser, key: key.0.clone(), name: "Path".into() };
    assert_eq!(value.read().unwrap(), None, "a key that is not there holds no value");
    value.remove().unwrap();
    for (kind, text) in [(PLAIN_TEXT, r"C:\a;%NAME%;"), (TEXT_WITH_VARIABLES, r"%USERPROFILE%\bin;C:\b"), (TEXT_WITH_VARIABLES, "")] {
        for ending in [&[0u16][..], &[0, 0]] {
            let data: Vec<u8> = text.encode_utf16().chain(ending.iter().copied()).flat_map(u16::to_le_bytes).collect();
            let written = RawValue { kind, data };
            value.write(&written).unwrap();
            assert_eq!(value.read().unwrap(), Some(written));
        }
    }
    value.remove().unwrap();
    assert_eq!(value.read().unwrap(), None);
}

#[test]
fn the_systems_path_is_read() {
    let path = RegistryValue::machines_path().read().unwrap().expect("Windows keeps a PATH for every user");
    assert!([PLAIN_TEXT, TEXT_WITH_VARIABLES].contains(&path.kind) && !path.data.is_empty());
}
